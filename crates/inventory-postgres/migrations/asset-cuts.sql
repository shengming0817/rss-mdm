-- Committed history visibility. XIDs are local to an installation incarnation.
-- ref: PostgreSQL REL_17_STABLE src/backend/utils/adt/xid8funcs.c.
CREATE FUNCTION mdm.capture_asset_cut(t uuid) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,mdm AS $$
DECLARE epoch uuid;
BEGIN
 IF t IS DISTINCT FROM nullif(current_setting('rss.tenant_id',true),'')::uuid THEN
  RAISE EXCEPTION 'asset tenant mismatch' USING ERRCODE='42501';
 END IF;
 IF current_setting('transaction_read_only') <> 'on' THEN
  RAISE EXCEPTION 'asset cut requires a read-only transaction' USING ERRCODE='25006';
 END IF;
 SELECT id INTO STRICT epoch FROM mdm.asset_epochs WHERE active;
 RETURN jsonb_build_object('tenant',t,'epoch',epoch,'snapshot',pg_current_snapshot()::text);
END $$;
REVOKE ALL ON FUNCTION mdm.capture_asset_cut(uuid) FROM PUBLIC;

-- Decode and validate each distinct cut once per bounded statement. Callers materialize
-- this one-row result and evaluate visibility from the outer event's epoch and XID.
CREATE FUNCTION mdm.asset_cut_context(cut jsonb)
RETURNS TABLE(epoch uuid,visibility pg_snapshot,ancestors uuid[])
LANGUAGE plpgsql STABLE SECURITY DEFINER ROWS 1 SET search_path=pg_catalog,mdm AS $$
BEGIN
 IF cut IS NULL THEN
  RETURN QUERY SELECT NULL::uuid,NULL::pg_snapshot,ARRAY[]::uuid[];
  RETURN;
 END IF;
 IF (cut->>'tenant')::uuid IS DISTINCT FROM nullif(current_setting('rss.tenant_id',true),'')::uuid THEN
  RAISE EXCEPTION 'asset cut tenant mismatch' USING ERRCODE='42501';
 END IF;
 IF jsonb_typeof(cut)<>'object' OR NOT (cut ?& ARRAY['tenant','epoch','snapshot'])
    OR cut-ARRAY['tenant','epoch','snapshot']<>'{}'::jsonb
    OR octet_length(cut->>'snapshot')>65536 THEN
  RAISE EXCEPTION 'invalid asset cut' USING ERRCODE='23514';
 END IF;
 epoch=(cut->>'epoch')::uuid;
 visibility=(cut->>'snapshot')::pg_snapshot;
 IF NOT EXISTS(SELECT FROM mdm.asset_epochs e WHERE e.id=epoch) THEN
  RAISE EXCEPTION 'unknown asset epoch' USING ERRCODE='23514';
 END IF;
 SELECT coalesce(array_agg(a.id),ARRAY[]::uuid[]) INTO ancestors FROM (
  WITH RECURSIVE lineage(id) AS (
   SELECT e.parent FROM mdm.asset_epochs e WHERE e.id=epoch
   UNION ALL SELECT e.parent FROM mdm.asset_epochs e JOIN lineage l ON e.id=l.id
  ) SELECT id FROM lineage WHERE id IS NOT NULL
 ) a;
 RETURN NEXT;
END $$;
REVOKE ALL ON FUNCTION mdm.asset_cut_context(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm.asset_cut_context(jsonb)
 TO mdm_runtime,mdm_access,mdm_identity_runtime,mdm_inventory_runtime,mdm_scope_runtime,mdm_policy_runtime,mdm_resource_runtime,mdm_telemetry_runtime,mdm_command_runtime;

-- A lower cut can miss its in-flight writers, later writers, and epochs outside
-- its lineage. Return index bounds only; the caller reads events under its RLS
-- and rechecks visibility using the original context. NULL denotes an empty cut.
CREATE FUNCTION mdm.asset_change_ranges(cut_epoch uuid, visibility pg_snapshot, ancestors uuid[])
RETURNS TABLE(event_epoch uuid, lo xid8, hi xid8)
LANGUAGE sql STABLE SECURITY DEFINER ROWS 3 SET search_path=pg_catalog,mdm AS $$
 SELECT cut_epoch,pg_snapshot_xmax(visibility),'18446744073709551615'::xid8 WHERE cut_epoch IS NOT NULL
 UNION ALL SELECT cut_epoch,x,x FROM pg_snapshot_xip(visibility) x
 UNION ALL SELECT e.id,'0'::xid8,'18446744073709551615'::xid8 FROM mdm.asset_epochs e
   WHERE e.id IS DISTINCT FROM cut_epoch AND NOT e.id=ANY(ancestors)
$$;
REVOKE ALL ON FUNCTION mdm.asset_change_ranges(uuid,pg_snapshot,uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm.asset_change_ranges(uuid,pg_snapshot,uuid[]) TO mdm_inventory_runtime,mdm_access;

-- One interpretation for decoded contexts and call sites with a JSON cut.
CREATE FUNCTION mdm.asset_context_contains(epoch uuid, visibility pg_snapshot, ancestors uuid[], event_epoch uuid, event_xid xid8) RETURNS boolean
LANGUAGE sql IMMUTABLE SECURITY DEFINER SET search_path=pg_catalog,mdm AS $$
 SELECT coalesce(CASE WHEN event_epoch=epoch THEN pg_visible_in_snapshot(event_xid,visibility)
  ELSE event_epoch=ANY(ancestors) END,false)
$$;
REVOKE ALL ON FUNCTION mdm.asset_context_contains(uuid,pg_snapshot,uuid[],uuid,xid8) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm.asset_context_contains(uuid,pg_snapshot,uuid[],uuid,xid8)
 TO mdm_runtime,mdm_access,mdm_identity_runtime,mdm_inventory_runtime,mdm_scope_runtime,mdm_policy_runtime,mdm_resource_runtime,mdm_telemetry_runtime,mdm_command_runtime;

CREATE FUNCTION mdm.asset_cut_contains(cut jsonb, event_epoch uuid, event_xid xid8) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,mdm AS $$
 SELECT mdm.asset_context_contains(c.epoch,c.visibility,c.ancestors,event_epoch,event_xid)
 FROM mdm.asset_cut_context(cut) c
$$;
REVOKE ALL ON FUNCTION mdm.asset_cut_contains(jsonb,uuid,xid8) FROM PUBLIC;

CREATE FUNCTION mdm.asset_visible(cut jsonb, event bigint) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,mdm AS $$
 SELECT coalesce((SELECT mdm.asset_cut_contains(cut,e.source_epoch,e.writer_xid)
  FROM mdm.asset_changes e
  WHERE e.tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid AND e.revision=event),false)
$$;
REVOKE ALL ON FUNCTION mdm.asset_visible(jsonb,bigint) FROM PUBLIC;

-- The existing stopped restore owner calls this after pg_restore, before writers.
-- Ordinary runtime roles receive no privilege on this function or the epoch table.
CREATE FUNCTION mdm.advance_asset_epoch(operation uuid) RETURNS uuid
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,mdm AS $$
DECLARE previous uuid; replacement uuid; largest bigint; allocated bigint; called boolean;
BEGIN
 IF operation IS NULL OR operation='00000000-0000-0000-0000-000000000000'::uuid THEN
  RAISE EXCEPTION 'restore operation required' USING ERRCODE='22023';
 END IF;
 LOCK TABLE mdm.asset_epochs IN EXCLUSIVE MODE;
 IF NOT EXISTS(SELECT FROM pg_sequence s JOIN pg_class c ON c.oid=s.seqrelid
  WHERE s.seqrelid='mdm.asset_event_ids'::regclass AND s.seqtypid='bigint'::regtype
   AND s.seqincrement=1 AND s.seqcache=1 AND NOT s.seqcycle AND s.seqmin=1
   AND s.seqmax=9223372036854775807 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='mdm.asset_epochs'::regclass)) THEN
  RAISE EXCEPTION 'asset event allocator contract' USING ERRCODE='23514';
 END IF;
 SELECT coalesce(max(revision),0) INTO largest FROM mdm.asset_changes;
 SELECT last_value,is_called INTO allocated,called FROM mdm.asset_event_ids;
 IF allocated<largest OR (allocated=largest AND NOT called) THEN
  RAISE EXCEPTION 'asset event allocator behind history' USING ERRCODE='23514';
 END IF;

 SELECT id INTO replacement FROM mdm.asset_epochs WHERE restore_operation=operation;
 IF FOUND THEN
  IF NOT EXISTS(SELECT FROM mdm.asset_epochs WHERE id=replacement AND active) THEN
   RAISE EXCEPTION 'restore operation superseded' USING ERRCODE='23514';
  END IF;
  RETURN replacement;
 END IF;
 SELECT id INTO STRICT previous FROM mdm.asset_epochs WHERE active;
 replacement=gen_random_uuid();
 UPDATE mdm.asset_epochs SET active=false WHERE id=previous;
 INSERT INTO mdm.asset_epochs(id,parent,restore_operation,active) VALUES(replacement,previous,operation,true);
 RETURN replacement;
END $$;
REVOKE ALL ON FUNCTION mdm.advance_asset_epoch(uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION mdm.capture_asset_cut(uuid) TO mdm_api;
GRANT EXECUTE ON FUNCTION mdm.capture_asset_cut(uuid),mdm.asset_cut_contains(jsonb,uuid,xid8),mdm.asset_visible(jsonb,bigint)
 TO mdm_runtime,mdm_access,mdm_identity_runtime,mdm_inventory_runtime,mdm_scope_runtime,mdm_policy_runtime,mdm_resource_runtime,mdm_telemetry_runtime,mdm_command_runtime;

-- Request coordinates use the active history epoch; Inventory retains write ownership.
GRANT SELECT(id,active) ON mdm.asset_epochs TO mdm_inventory_runtime,mdm_scope_runtime,mdm_policy_runtime;
