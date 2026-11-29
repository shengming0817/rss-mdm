-- Closing admission and acknowledging an accepted report serialize on the same stream row.
CREATE TABLE rss_da.report_retirements (
    tenant_id uuid NOT NULL, device uuid NOT NULL, registration_epoch uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('status','application')),
    stream_revision bigint NOT NULL CHECK (stream_revision > 0),
    closed_at bigint, final_sequence bigint, history_seconds bigint CHECK(history_seconds BETWEEN 1 AND 31622400),
    delivered_at bigint, delivered_sequence bigint, retired_at bigint,
    PRIMARY KEY (tenant_id,device,registration_epoch,kind),
    CHECK ((closed_at IS NULL) = (history_seconds IS NULL) AND (closed_at IS NULL) = (final_sequence IS NULL)),
    CHECK ((delivered_at IS NULL) = (delivered_sequence IS NULL))
);
CREATE INDEX report_closures ON rss_da.report_retirements(tenant_id,closed_at,device,kind)
    WHERE closed_at IS NOT NULL AND retired_at IS NULL AND delivered_sequence=final_sequence;

CREATE FUNCTION rss_da.close_report_streams() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    INSERT INTO rss_da.report_retirements AS r
        (tenant_id,device,registration_epoch,kind,stream_revision,closed_at,final_sequence,history_seconds)
    SELECT tenant_id,device,registration_epoch,kind,stream_revision,
           ceil(extract(epoch FROM clock_timestamp()))::bigint,(receipt->>'sequence')::bigint,
           current_setting('rss.da_report_history_seconds')::bigint
    FROM rss_da.report_heads
    WHERE tenant_id=OLD.tenant_id AND device=OLD.id AND registration_epoch=OLD.epoch
    ON CONFLICT (tenant_id,device,registration_epoch,kind) DO UPDATE
        SET closed_at=excluded.closed_at, final_sequence=excluded.final_sequence, history_seconds=excluded.history_seconds
        WHERE r.closed_at IS NULL AND r.stream_revision=excluded.stream_revision;
    RETURN NULL;
END $$;
CREATE TRIGGER close_reports AFTER UPDATE OF state ON rss_da.devices FOR EACH ROW
    WHEN (OLD.purpose='da_device' AND OLD.state='active' AND NEW.state<>'active')
    EXECUTE FUNCTION rss_da.close_report_streams();

CREATE FUNCTION rss_da.confirm_report_delivery() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    INSERT INTO rss_da.report_retirements AS r
        (tenant_id,device,registration_epoch,kind,stream_revision,delivered_at,delivered_sequence)
    VALUES (NEW.tenant_id,NEW.device,NEW.registration_epoch,NEW.kind,NEW.stream_revision,
            ceil(extract(epoch FROM clock_timestamp()))::bigint,NEW.sequence)
    ON CONFLICT (tenant_id,device,registration_epoch,kind) DO UPDATE
        SET delivered_at=greatest(r.delivered_at,excluded.delivered_at),delivered_sequence=excluded.delivered_sequence
        WHERE r.stream_revision=excluded.stream_revision AND coalesce(r.delivered_sequence,0)<excluded.delivered_sequence;
    IF NOT FOUND THEN RAISE EXCEPTION 'report delivery sequence mismatch'; END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER confirm_report AFTER UPDATE OF delivery_pending ON rss_da.report_history FOR EACH ROW
    WHEN (OLD.delivery_pending AND NOT NEW.delivery_pending) EXECUTE FUNCTION rss_da.confirm_report_delivery();

-- Only the cold-backup operator can publish an independently sealed baseline.
CREATE TABLE rss_da.report_backups (
    tenant_id uuid NOT NULL, backup uuid NOT NULL, manifest text NOT NULL CHECK(manifest ~ '^[0-9a-f]{64}$'),
    installation uuid NOT NULL, target bytea NOT NULL, lineage bytea NOT NULL, storage_epoch bigint NOT NULL,
    definition bytea NOT NULL, through_position bigint NOT NULL CHECK (through_position>=0),
    PRIMARY KEY (tenant_id,backup)
);
CREATE TABLE rss_da.report_reclaims (
    tenant_id uuid NOT NULL, operation uuid NOT NULL, backup uuid NOT NULL, device uuid NOT NULL,
    registration_epoch uuid NOT NULL, kind text NOT NULL, page_limit integer NOT NULL CHECK(page_limit BETWEEN 1 AND 1024),
    cutoff bigint NOT NULL, through_position bigint NOT NULL,
    cursor_after bigint, pages bigint NOT NULL DEFAULT 0, complete boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id,operation), FOREIGN KEY (tenant_id,backup) REFERENCES rss_da.report_backups
);
CREATE TABLE rss_da.report_reclaim_pages (
    tenant_id uuid NOT NULL, operation uuid NOT NULL, page bigint NOT NULL,
    receipt jsonb NOT NULL, audit_key text NOT NULL,
    PRIMARY KEY (tenant_id,operation,page), FOREIGN KEY (tenant_id,operation) REFERENCES rss_da.report_reclaims
);
DO $$
DECLARE name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['report_retirements','report_backups','report_reclaims','report_reclaim_pages'] LOOP
        EXECUTE format('ALTER TABLE rss_da.%I ENABLE ROW LEVEL SECURITY',name);
        EXECUTE format('ALTER TABLE rss_da.%I FORCE ROW LEVEL SECURITY',name);
        EXECUTE format('CREATE POLICY tenant ON rss_da.%I USING (tenant_id=nullif(current_setting(''rss.tenant_id'',true),'''')::uuid) WITH CHECK (tenant_id=nullif(current_setting(''rss.tenant_id'',true),'''')::uuid)',name);
        EXECUTE format('REVOKE ALL ON rss_da.%I FROM PUBLIC',name);
    END LOOP;
END $$;
REVOKE ALL ON FUNCTION rss_da.close_report_streams(),rss_da.confirm_report_delivery() FROM PUBLIC;
CREATE FUNCTION rss_da.retire_drained_report() RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE r rss_da.report_retirements; stream text; t uuid := nullif(current_setting('rss.tenant_id',true),'')::uuid;
BEGIN
    PERFORM rss_transactional_messaging.check_execution();
    SELECT * INTO r FROM rss_da.report_retirements q WHERE tenant_id=t AND closed_at IS NOT NULL
        AND retired_at IS NULL AND delivered_sequence=final_sequence AND NOT EXISTS(
            SELECT FROM rss_da.report_history h WHERE (h.tenant_id,h.device,h.registration_epoch,h.kind)=
            (q.tenant_id,q.device,q.registration_epoch,q.kind) AND h.delivery_pending)
        ORDER BY closed_at,device,kind LIMIT 1 FOR UPDATE OF q SKIP LOCKED;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT s.scope INTO STRICT stream FROM rss_observation.streams s JOIN rss_da.installation_binding i ON i.instance_id::text=s.source_id
        JOIN rss_observation.batches b ON (b.tenant_id,b.scope)=(s.tenant_id,s.scope) AND b.batch_id=r.final_sequence::text AND b.applicable
        WHERE s.tenant_id=t AND s.object_id=r.device::text||':'||r.kind AND s.registration_id=r.registration_epoch::text
          AND s.dataset_id=r.kind AND s.epoch_id=r.registration_epoch::text AND s.activation_revision=r.stream_revision;
    PERFORM rss_observation.retire(stream,r.stream_revision);
    UPDATE rss_da.report_retirements SET retired_at=floor(extract(epoch FROM clock_timestamp()))::bigint
        WHERE tenant_id=t AND device=r.device AND registration_epoch=r.registration_epoch AND kind=r.kind;
    RETURN true;
END $$;
REVOKE ALL ON FUNCTION rss_da.retire_drained_report() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION rss_da.retire_drained_report() TO da_report_projection;

-- One independent approval slot per operation. The writer transaction ID is allocated
-- by PostgreSQL; an abandoned grant cannot be redeemed by a later backend or transaction.
CREATE TABLE rss_da.report_reclaim_approvals (
    tenant_id uuid NOT NULL, operation uuid NOT NULL, writer_xid xid8 NOT NULL,
    request jsonb NOT NULL, audit_digest bytea CHECK(octet_length(audit_digest)=32), payload_bytes integer CHECK(payload_bytes>0),
    CHECK ((audit_digest IS NULL)=(payload_bytes IS NULL)),
    PRIMARY KEY(tenant_id,operation)
);
ALTER TABLE rss_da.report_reclaim_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE rss_da.report_reclaim_approvals FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON rss_da.report_reclaim_approvals
    USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid)
    WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON rss_da.report_reclaim_approvals FROM PUBLIC;

CREATE FUNCTION rss_da.approve_report_page(t uuid, op uuid, writer text, coordinates jsonb, witness bytea, payload_size integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user<>'da_observation_maintenance' OR pg_xact_status(writer::xid8) IS DISTINCT FROM 'in progress'
       OR jsonb_typeof(coordinates)<>'array' OR jsonb_array_length(coordinates)<>10 OR coordinates->>0<>t::text
       OR coordinates->>2<>op::text THEN RAISE EXCEPTION USING ERRCODE='DA001',MESSAGE='invalid page approval'; END IF;
    PERFORM set_config('rss.tenant_id',t::text,true);
    IF (witness IS NULL)<>(payload_size IS NULL) THEN RAISE EXCEPTION USING ERRCODE='DA001',MESSAGE='incomplete page witness'; END IF;
    IF witness IS NULL THEN
        INSERT INTO rss_da.report_reclaim_approvals AS a VALUES(t,op,writer::xid8,coordinates,NULL,NULL)
        ON CONFLICT(tenant_id,operation) DO UPDATE SET writer_xid=excluded.writer_xid,request=excluded.request,audit_digest=NULL,payload_bytes=NULL
        WHERE pg_xact_status(a.writer_xid) IS DISTINCT FROM 'in progress';
    ELSE
        UPDATE rss_da.report_reclaim_approvals SET audit_digest=witness,payload_bytes=payload_size WHERE tenant_id=t AND operation=op
        AND writer_xid=writer::xid8 AND request=coordinates AND audit_digest IS NULL;
    END IF;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='DA003',MESSAGE='page approval in conflict'; END IF;
END $$;
REVOKE ALL ON FUNCTION rss_da.approve_report_page(uuid,uuid,text,jsonb,bytea,integer) FROM PUBLIC;
GRANT USAGE ON SCHEMA rss_da TO da_observation_maintenance;
GRANT EXECUTE ON FUNCTION rss_da.approve_report_page(uuid,uuid,text,jsonb,bytea,integer) TO da_observation_maintenance;

-- One call settles one page. A retry must name the same operation, immutable inputs and page.
CREATE FUNCTION rss_da.reclaim_report_page(t uuid, inst uuid, op uuid, proof uuid, digest text,
    dev uuid, reg uuid, dataset text, page_no bigint, page_size integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE b rss_da.report_backups; r rss_da.report_retirements; job rss_da.report_reclaims;
    s rss_observation.streams; actual bigint; checkpoint bigint; received bigint; result record;
    receipt jsonb; audit_key text; current_time_seconds bigint := floor(extract(epoch FROM clock_timestamp()))::bigint;
BEGIN
    IF t IS DISTINCT FROM nullif(current_setting('rss.tenant_id',true),'')::uuid
        OR page_size IS NULL OR page_size NOT BETWEEN 1 AND 1024 OR page_no IS NULL OR page_no<1
        OR op IS NULL OR op='00000000-0000-0000-0000-000000000000'::uuid THEN
        RAISE EXCEPTION USING ERRCODE='DA005',MESSAGE='invalid report reclaim request';
    END IF;
    PERFORM rss_transactional_messaging.check_execution();
    IF to_regclass('public.da_restore_operation') IS NOT NULL THEN
        IF NOT (SELECT count(complete)=1 AND coalesce(bool_and(complete),false) FROM public.da_restore_operation) THEN
            RAISE EXCEPTION USING ERRCODE='DA001',MESSAGE='cold restore incomplete';
        END IF;
    END IF;
    IF NOT EXISTS(SELECT FROM rss_da.report_reclaim_approvals WHERE tenant_id=t AND operation=op
        AND writer_xid=pg_current_xact_id() AND request=jsonb_build_array(t,inst,op,proof,digest,dev,reg,dataset,page_no,page_size)) THEN
        RAISE EXCEPTION USING ERRCODE='DA001',MESSAGE='independent page approval required';
    END IF;
    SELECT * INTO b FROM rss_da.report_backups WHERE tenant_id=t AND backup=proof AND manifest=digest
        AND installation=inst AND target=decode(current_setting('rss.storage_target'),'hex')
        AND lineage=decode(current_setting('rss.storage_lineage'),'hex') AND storage_epoch=current_setting('rss.execution_epoch')::bigint;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='DA004',MESSAGE='backup does not cover this installation'; END IF;
    SELECT * INTO r FROM rss_da.report_retirements WHERE tenant_id=t AND device=dev AND registration_epoch=reg
        AND kind=dataset FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='DA005',MESSAGE='unknown report stream coordinates'; END IF;
    IF r.retired_at IS NULL OR r.delivered_sequence IS DISTINCT FROM r.final_sequence
        OR greatest(r.closed_at,r.delivered_at)+r.history_seconds>current_time_seconds THEN
        RAISE EXCEPTION USING ERRCODE='DA002',MESSAGE='report retention window open';
    END IF;
    SELECT * INTO s FROM rss_observation.streams WHERE tenant_id=t AND object_id=dev::text||':'||dataset
        AND registration_id=reg::text AND source_id=inst::text AND dataset_id=dataset AND epoch_id=reg::text
        AND retired AND activation_revision=r.stream_revision;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='DA005',MESSAGE='unknown retired observation stream'; END IF;
    SELECT log_position,received_at INTO actual,received FROM rss_observation.batches WHERE tenant_id=t AND scope=s.scope
        AND batch_id=r.final_sequence::text AND applicable;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='DA004',MESSAGE='final report missing'; END IF;
    IF received+(s.policy::jsonb->>'retrySeconds')::numeric+(s.policy::jsonb->>'safetySeconds')::numeric>current_time_seconds THEN
        RAISE EXCEPTION USING ERRCODE='DA002',MESSAGE='report safety window open';
    END IF;
    SELECT position INTO checkpoint FROM rss_projection.checkpoints WHERE tenant_id=t
        AND source_id='da.observation.v1' AND projection_id='da-inventory' AND generation='da-report-assets-v1'
        AND NOT replay AND definition_identity=b.definition FOR SHARE;
    IF NOT FOUND OR actual>b.through_position OR checkpoint IS NULL OR actual>checkpoint OR EXISTS (
        SELECT FROM rss_projection.checkpoints WHERE tenant_id=t AND source_id='da.observation.v1'
        AND (projection_id,generation)<>('da-inventory','da-report-assets-v1')) THEN
        RAISE EXCEPTION USING ERRCODE='DA004',MESSAGE='protected projection coverage incomplete';
    END IF;
    IF page_no=1 THEN
        INSERT INTO rss_da.report_reclaims(tenant_id,operation,backup,device,registration_epoch,kind,page_limit,cutoff,through_position)
        VALUES(t,op,proof,dev,reg,dataset,page_size,current_time_seconds,actual) ON CONFLICT DO NOTHING;
    END IF;
    SELECT * INTO job FROM rss_da.report_reclaims WHERE tenant_id=t AND operation=op FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='DA003',MESSAGE='unknown operation for this page'; END IF;
    IF (job.backup,job.device,job.registration_epoch,job.kind,job.page_limit,job.through_position)
        IS DISTINCT FROM (proof,dev,reg,dataset,page_size,actual) THEN RAISE EXCEPTION USING ERRCODE='DA003',MESSAGE='report operation conflict'; END IF;
    IF page_no<=job.pages THEN
        SELECT p.receipt INTO STRICT receipt FROM rss_da.report_reclaim_pages p WHERE tenant_id=t AND operation=op AND page=page_no;
        RETURN jsonb_build_object('receipt',receipt,'new',false);
    END IF;
    IF job.complete OR page_no<>job.pages+1 THEN RAISE EXCEPTION USING ERRCODE='DA003',MESSAGE='unexpected reclaim page'; END IF;
    SELECT * INTO STRICT result FROM rss_observation.reclaim(s.scope,job.cutoff,actual,job.cursor_after,page_size);
    job.complete := result.scanned<page_size OR result.last_examined>=r.final_sequence;
    audit_key := 'report-reclaim:'||op||':'||page_no;
    receipt := jsonb_build_object('tenant',t,'installation',inst,'device',dev,'registrationEpoch',reg,'kind',dataset,
        'operation',op,'backup',proof,'manifest',digest,'protectedThrough',actual,'cutoff',job.cutoff,'page',page_no,
        'actor','da_observation_maintenance','recordedAt',current_time_seconds,'after',job.cursor_after,'lastExamined',result.last_examined,'scanned',result.scanned,'reclaimed',result.reclaimed,
        'releasedBytes',result.released_bytes,'complete',job.complete);
    INSERT INTO rss_da.report_reclaim_pages VALUES(t,op,page_no,receipt,audit_key);
    UPDATE rss_da.report_reclaims SET pages=page_no,complete=job.complete,cursor_after=coalesce(result.last_examined,job.cursor_after)
    WHERE tenant_id=t AND operation=op;
    RETURN jsonb_build_object('receipt',receipt,'new',true);
END $$;
-- Audit V1 length-prefixes each UTF-8 field. Only the fixed reclaim event shape
-- is accepted here; the source contract digest comes from the installed product.
CREATE FUNCTION rss_da.audit_v1_fields(VARIADIC fields text[]) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE SET search_path=pg_catalog AS $$
    SELECT string_agg(int4send(octet_length(bytes))||bytes,''::bytea ORDER BY ord)
    FROM (SELECT ord,convert_to(value,'UTF8') AS bytes FROM unnest(fields) WITH ORDINALITY AS f(value,ord)) parts
$$;
CREATE FUNCTION rss_da.reclaim_audit_header(t uuid, event text, recorded bigint, device uuid, op uuid) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE SET search_path=pg_catalog AS $$
    SELECT convert_to('rss.audit.record','UTF8')||decode('00','hex')||int2send(1::smallint)||uuid_send(t)
        ||rss_da.audit_v1_fields('da.business',event,'mdm.audit.fact')||int4send(1)
        ||rss_da.audit_v1_fields('__PRODUCT_FACT_SCHEMA_DIGEST__','service','da_observation_maintenance',
                                 'report.history.reclaim','device',device::text)
        ||decode('01','hex')||int8send(recorded)||int8send(recorded)
        ||decode('000001','hex')||rss_da.audit_v1_fields(op::text)
$$;
REVOKE ALL ON FUNCTION rss_da.audit_v1_fields(text[]),rss_da.reclaim_audit_header(uuid,text,bigint,uuid,uuid) FROM PUBLIC;
-- Compare the actual canonical bytes with the independent witness in the original
-- writer transaction. Ledger installations also require the linked entry in the audit chain.
CREATE FUNCTION rss_da.require_reclaim_audit() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
    SET search_path=pg_catalog,pg_temp AS $$
DECLARE a rss_audit.records; linked boolean;
BEGIN
    SELECT r.* INTO a FROM rss_audit.records r JOIN rss_da.report_reclaim_approvals w
        ON w.tenant_id=r.tenant_id AND w.operation=NEW.operation AND w.writer_xid=pg_current_xact_id()
            AND w.audit_digest=sha256(r.canonical)
        WHERE r.xmin=pg_current_xact_id()::xid
          AND w.payload_bytes BETWEEN 1 AND octet_length(r.canonical)-4
          AND substring(r.canonical FROM octet_length(r.canonical)-w.payload_bytes-3 FOR 4)=int4send(w.payload_bytes)
          AND substring(r.canonical FROM 1 FOR octet_length(r.canonical)-w.payload_bytes-4)
              =rss_da.reclaim_audit_header(NEW.tenant_id,r.event_id,r.recorded_at,(NEW.receipt->>'device')::uuid,NEW.operation)
          AND convert_from(substring(r.canonical FROM octet_length(r.canonical)-w.payload_bytes+1),'UTF8')::jsonb
              =jsonb_build_object('origin','background','status',200,'result','success','device',NEW.receipt->>'device',
                  'operation',NEW.operation,'details',NEW.receipt,'instance',NULL,'operationLocator',NULL,'registrationRequest',NULL,
                  'software',NULL,'plan',NULL,'writeOutcome',NULL,'sensitiveAction',NULL)
          AND r.tenant_id=NEW.tenant_id AND r.source_id='da.business'
            AND r.event_id='e-'||encode(sha256(convert_to(NEW.audit_key,'UTF8')),'hex');
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='DA001',MESSAGE='missing approved page audit'; END IF;
    IF to_regnamespace('rss_ledger') IS NOT NULL THEN
        SELECT EXISTS(SELECT FROM rss_ledger.entries WHERE xmin=pg_current_xact_id()::xid AND tenant_id=a.tenant_id AND chain_id='rss.audit.v1'
            AND seq=a.ledger_sequence AND record_id='v1:'||a.source_id||':'||a.event_id AND payload=a.canonical) INTO linked;
        IF NOT linked THEN RAISE EXCEPTION USING ERRCODE='DA001',MESSAGE='missing page audit ledger entry'; END IF;
    END IF;
    RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER require_report_reclaim_audit AFTER INSERT ON rss_da.report_reclaim_pages
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION rss_da.require_reclaim_audit();
REVOKE ALL ON FUNCTION rss_da.reclaim_report_page(uuid,uuid,uuid,uuid,text,uuid,uuid,text,bigint,integer),rss_da.require_reclaim_audit() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION rss_da.reclaim_report_page(uuid,uuid,uuid,uuid,text,uuid,uuid,text,bigint,integer) TO da_access;
