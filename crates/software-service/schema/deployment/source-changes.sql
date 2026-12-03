BEGIN;
CREATE TABLE mdm_software_deployment.device_source_dispatch (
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
CREATE FUNCTION mdm_software_deployment.accept_deployment_inputs() RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM rss_transactional_messaging.check_execution();
 -- An already accepted generation needs no checkpoint write or row lock.
 IF EXISTS(SELECT FROM mdm_software_deployment.device_source_dispatch WHERE tenant_id=current_setting('rss.tenant_id')::uuid
  AND expected_epoch=current_setting('rss.execution_epoch')::bigint) THEN RETURN; END IF;
 INSERT INTO mdm_software_deployment.device_source_dispatch AS d(tenant_id,expected_epoch)
 VALUES(current_setting('rss.tenant_id')::uuid,current_setting('rss.execution_epoch')::bigint)
 ON CONFLICT(tenant_id) DO UPDATE SET
  expected_epoch=excluded.expected_epoch,
  to_cut=CASE WHEN d.expected_epoch<excluded.expected_epoch THEN NULL ELSE d.to_cut END,
  event_after=CASE WHEN d.expected_epoch<excluded.expected_epoch THEN 0 ELSE d.event_after END,
  page_through=CASE WHEN d.expected_epoch<excluded.expected_epoch THEN NULL ELSE d.page_through END,
  cursor=CASE WHEN d.expected_epoch<excluded.expected_epoch THEN NULL ELSE d.cursor END,
  relation_watermark=CASE WHEN d.expected_epoch<excluded.expected_epoch THEN d.relation_consumed ELSE d.relation_watermark END,
  relation_cursor=CASE WHEN d.expected_epoch<excluded.expected_epoch THEN NULL ELSE d.relation_cursor END,
  failure=CASE WHEN d.expected_epoch<excluded.expected_epoch THEN NULL ELSE d.failure END
 WHERE d.expected_epoch<=excluded.expected_epoch;
 IF NOT FOUND THEN RAISE EXCEPTION 'input checkpoint epoch rejected'; END IF;
END;$$;
REVOKE ALL ON FUNCTION mdm_software_deployment.accept_deployment_inputs() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_software_deployment.accept_deployment_inputs() TO mdm_command_runtime;
ALTER TABLE mdm_software_deployment.device_source_dispatch ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_software_deployment.device_source_dispatch FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_software_deployment.device_source_dispatch USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
GRANT SELECT ON mdm_software_deployment.device_source_dispatch TO mdm_command_runtime;
GRANT UPDATE(from_cut,to_cut,event_after,page_through,cursor,relation_consumed,relation_watermark,relation_cursor,failure,failure_generation) ON mdm_software_deployment.device_source_dispatch TO mdm_command_runtime;
GRANT SELECT ON mdm.asset_changes,mdm_access.asset_authority_history TO mdm_command_runtime;
CREATE FUNCTION mdm_software_deployment.accept_policy_work(p_policy uuid,p_invalidate boolean) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM rss_transactional_messaging.check_execution();
 INSERT INTO mdm_software_deployment.policy_recovery AS r(tenant_id,policy,expected_epoch)
 VALUES(current_setting('rss.tenant_id')::uuid,p_policy,current_setting('rss.execution_epoch')::bigint)
 ON CONFLICT(tenant_id,policy) DO UPDATE SET
  expected_epoch=excluded.expected_epoch,
  input_revision=r.input_revision+CASE WHEN p_invalidate OR r.expected_epoch<excluded.expected_epoch THEN 1 ELSE 0 END,
  input_window=CASE WHEN r.expected_epoch<excluded.expected_epoch THEN r.input_consumed ELSE r.input_window END,
  recovery_after=CASE WHEN r.expected_epoch<excluded.expected_epoch THEN NULL ELSE r.recovery_after END,
  dispatch_revision=r.dispatch_revision+CASE WHEN r.expected_epoch<excluded.expected_epoch THEN 1 ELSE 0 END,
  dispatch_window=CASE WHEN r.expected_epoch<excluded.expected_epoch THEN r.dispatch_consumed ELSE r.dispatch_window END,
  dispatch_after=CASE WHEN r.expected_epoch<excluded.expected_epoch THEN NULL ELSE r.dispatch_after END
 WHERE r.expected_epoch<=excluded.expected_epoch;
 IF NOT FOUND THEN RAISE EXCEPTION 'policy checkpoint epoch rejected'; END IF;
END;$$;
REVOKE ALL ON FUNCTION mdm_software_deployment.accept_policy_work(uuid,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_software_deployment.accept_policy_work(uuid,boolean) TO mdm_command_runtime,mdm_policy_runtime;
COMMIT;

-- Read-only discovery of original owner work; business execution remains fenced.
CREATE POLICY work_discovery ON mdm_software_deployment.device_source_dispatch FOR SELECT TO mdm_owner USING(true);
CREATE POLICY work_discovery ON mdm_software_deployment.device_recovery FOR SELECT TO mdm_owner USING(true);
CREATE POLICY work_discovery ON mdm_software_deployment.policy_recovery FOR SELECT TO mdm_owner USING(true);
CREATE POLICY work_discovery ON mdm_software_deployment.action_runs FOR SELECT TO mdm_owner USING(true);
CREATE POLICY work_discovery ON mdm_software_deployment.agent_install_inputs FOR SELECT TO mdm_owner USING(true);
CREATE POLICY work_discovery ON mdm_software_deployment.operations FOR SELECT TO mdm_owner USING(true);
CREATE FUNCTION mdm_software_deployment.work_scopes(after_tenant uuid) RETURNS TABLE(tenant_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT tenant_id FROM ((SELECT DISTINCT tenant_id FROM mdm_software_deployment.device_source_dispatch WHERE after_tenant IS NULL OR tenant_id>after_tenant ORDER BY tenant_id LIMIT 32) UNION (SELECT DISTINCT tenant_id FROM mdm_software_deployment.device_recovery WHERE after_tenant IS NULL OR tenant_id>after_tenant ORDER BY tenant_id LIMIT 32) UNION (SELECT DISTINCT tenant_id FROM mdm_software_deployment.policy_recovery WHERE after_tenant IS NULL OR tenant_id>after_tenant ORDER BY tenant_id LIMIT 32) UNION (SELECT DISTINCT tenant_id FROM mdm_software_deployment.action_runs WHERE after_tenant IS NULL OR tenant_id>after_tenant ORDER BY tenant_id LIMIT 32) UNION (SELECT DISTINCT tenant_id FROM mdm_software_deployment.agent_install_inputs WHERE after_tenant IS NULL OR tenant_id>after_tenant ORDER BY tenant_id LIMIT 32) UNION (SELECT DISTINCT tenant_id FROM mdm_devices.retirements WHERE after_tenant IS NULL OR tenant_id>after_tenant ORDER BY tenant_id LIMIT 32) UNION (SELECT DISTINCT tenant_id FROM mdm_policy.assignments WHERE after_tenant IS NULL OR tenant_id>after_tenant ORDER BY tenant_id LIMIT 32)) work ORDER BY tenant_id LIMIT 32
$$;
CREATE FUNCTION mdm_software_deployment.work_epoch(t uuid,entity text) RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT min(expected_epoch) FROM (SELECT expected_epoch FROM mdm_software_deployment.action_runs WHERE tenant_id=t AND entity='run:'||id::text UNION ALL SELECT expected_epoch FROM mdm_devices.retirements WHERE tenant_id=t AND entity='retirement:'||id::text) original WHERE expected_epoch IS NOT NULL HAVING count(DISTINCT expected_epoch)=1
$$;
CREATE FUNCTION mdm_software_deployment.work_relay_scopes(after_tenant uuid,after_epoch bigint,storage_target bytea,storage_lineage bytea) RETURNS TABLE(tenant_id uuid,expected_epoch bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT tenant_id,expected_epoch FROM (SELECT DISTINCT r.tenant_id,r.expected_epoch FROM mdm_software_deployment.operations r WHERE (after_tenant IS NULL OR (r.tenant_id,r.expected_epoch)>(after_tenant,after_epoch)) AND EXISTS (SELECT FROM rss_transactional_messaging.outbox o WHERE o.tenant_id=r.tenant_id AND o.domain='mdm.software.deployment.v1' AND o.message_id='dispatch.'||r.id::text AND (o.source_epoch,o.source_target,o.source_lineage)=(r.expected_epoch,storage_target,storage_lineage) AND o.status NOT IN ('published','resolved')) UNION SELECT DISTINCT r.tenant_id,r.expected_epoch FROM mdm_software_deployment.action_runs r WHERE (after_tenant IS NULL OR (r.tenant_id,r.expected_epoch)>(after_tenant,after_epoch)) AND EXISTS (SELECT FROM rss_transactional_messaging.outbox o WHERE o.tenant_id=r.tenant_id AND o.domain='mdm.software.deployment.v1' AND o.message_id='action.'||r.id::text AND (o.source_epoch,o.source_target,o.source_lineage)=(r.expected_epoch,storage_target,storage_lineage) AND o.status NOT IN ('published','resolved'))) work ORDER BY tenant_id,expected_epoch LIMIT 32
$$;
ALTER FUNCTION mdm_software_deployment.work_scopes(uuid) OWNER TO mdm_owner;
ALTER FUNCTION mdm_software_deployment.work_epoch(uuid,text) OWNER TO mdm_owner;
ALTER FUNCTION mdm_software_deployment.work_relay_scopes(uuid,bigint,bytea,bytea) OWNER TO mdm_owner;
REVOKE ALL ON FUNCTION mdm_software_deployment.work_scopes(uuid),mdm_software_deployment.work_epoch(uuid,text),mdm_software_deployment.work_relay_scopes(uuid,bigint,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_software_deployment.work_scopes(uuid),mdm_software_deployment.work_epoch(uuid,text),mdm_software_deployment.work_relay_scopes(uuid,bigint,bytea,bytea) TO mdm_access;

CREATE FUNCTION mdm_software_deployment.artifact_scope(operation uuid) RETURNS TABLE(tenant_id uuid,expected_epoch bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT tenant_id,expected_epoch FROM mdm_software_deployment.operations WHERE id=operation ORDER BY tenant_id LIMIT 2
$$;
REVOKE ALL ON FUNCTION mdm_software_deployment.artifact_scope(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_software_deployment.artifact_scope(uuid) TO mdm_access;
