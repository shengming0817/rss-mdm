BEGIN;
CREATE TABLE mdm_planning.configuration_source_dispatch (
 expected_epoch bigint NOT NULL CHECK(expected_epoch>0),
 tenant_id uuid PRIMARY KEY,
 from_cut jsonb, to_cut jsonb,
 event_after bigint NOT NULL DEFAULT 0 CHECK(event_after>=0),
 page_through bigint CHECK(page_through>event_after),
 cursor uuid,
 relation_consumed bigint NOT NULL DEFAULT 0 CHECK(relation_consumed>=0),
 relation_watermark bigint NOT NULL DEFAULT 0 CHECK(relation_watermark>=relation_consumed),
 relation_cursor bigint CHECK(relation_cursor>=relation_consumed),
 failure text CHECK(failure='automation_suspended'),
 failure_generation bigint NOT NULL DEFAULT 0 CHECK(failure_generation>=0)
);
CREATE FUNCTION mdm_planning.accept_configuration_inputs() RETURNS void LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
 SELECT rss_transactional_messaging.check_execution();
 INSERT INTO mdm_planning.configuration_source_dispatch(tenant_id,expected_epoch)
 VALUES(current_setting('rss.tenant_id')::uuid,current_setting('rss.execution_epoch')::bigint) ON CONFLICT DO NOTHING;
 -- A same-generation wake must not lock a checkpoint that a peer worker is advancing.
 UPDATE mdm_planning.configuration_source_dispatch AS d SET expected_epoch=current_setting('rss.execution_epoch')::bigint,
   to_cut=NULL, event_after=0, page_through=NULL, cursor=NULL, relation_watermark=d.relation_consumed, relation_cursor=NULL, failure=NULL
 WHERE d.tenant_id=current_setting('rss.tenant_id')::uuid AND d.expected_epoch<current_setting('rss.execution_epoch')::bigint
$$;
REVOKE ALL ON FUNCTION mdm_planning.accept_configuration_inputs() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_planning.accept_configuration_inputs() TO mdm_policy_runtime;
ALTER TABLE mdm_planning.configuration_source_dispatch ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_planning.configuration_source_dispatch FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_planning.configuration_source_dispatch USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
GRANT SELECT,INSERT ON mdm_planning.configuration_source_dispatch TO mdm_policy_runtime;
GRANT UPDATE(from_cut,to_cut,event_after,page_through,cursor,relation_consumed,relation_watermark,relation_cursor,failure,failure_generation) ON mdm_planning.configuration_source_dispatch TO mdm_policy_runtime;
GRANT SELECT ON mdm.asset_changes,mdm_access.asset_authority_history TO mdm_policy_runtime;
COMMIT;

CREATE POLICY work_discovery ON mdm_planning.configuration_source_dispatch FOR SELECT TO mdm_owner USING(true);
CREATE POLICY work_discovery ON mdm_planning.configuration_devices FOR SELECT TO mdm_owner USING(true);
CREATE POLICY work_discovery ON mdm_planning.configuration_operations FOR SELECT TO mdm_owner USING(true);
CREATE FUNCTION mdm_planning.configuration_work_scopes(after_tenant uuid) RETURNS TABLE(tenant_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT tenant_id FROM (SELECT tenant_id FROM mdm_planning.configuration_source_dispatch UNION SELECT tenant_id FROM mdm_planning.configuration_devices) work
 WHERE after_tenant IS NULL OR tenant_id>after_tenant ORDER BY tenant_id LIMIT 32
$$;
CREATE FUNCTION mdm_planning.configuration_relay_scopes(after_tenant uuid, after_epoch bigint, storage_target bytea, storage_lineage bytea) RETURNS TABLE(tenant_id uuid, expected_epoch bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT DISTINCT r.tenant_id,r.expected_epoch FROM mdm_planning.configuration_operations r
 WHERE (after_tenant IS NULL OR (r.tenant_id,r.expected_epoch)>(after_tenant,after_epoch))
 AND EXISTS (SELECT FROM rss_transactional_messaging.outbox o WHERE o.tenant_id=r.tenant_id
 AND o.domain='mdm.policy.configuration.v1' AND o.message_id='dispatch.'||r.id::text
 AND (o.source_epoch,o.source_target,o.source_lineage)=(r.expected_epoch,storage_target,storage_lineage)
 AND o.status NOT IN ('published','resolved')) ORDER BY tenant_id,expected_epoch LIMIT 32
$$;
ALTER FUNCTION mdm_planning.configuration_work_scopes(uuid) OWNER TO mdm_owner;
ALTER FUNCTION mdm_planning.configuration_relay_scopes(uuid,bigint,bytea,bytea) OWNER TO mdm_owner;
REVOKE ALL ON FUNCTION mdm_planning.configuration_work_scopes(uuid),mdm_planning.configuration_relay_scopes(uuid,bigint,bytea,bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA mdm_planning TO mdm_access;
GRANT EXECUTE ON FUNCTION mdm_planning.configuration_work_scopes(uuid),mdm_planning.configuration_relay_scopes(uuid,bigint,bytea,bytea) TO mdm_access;
