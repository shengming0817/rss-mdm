BEGIN;
CREATE SCHEMA mdm_content_connections;
CREATE TABLE mdm_content_connections.heads (
 tenant_id uuid PRIMARY KEY, revision bigint NOT NULL CHECK(revision>=0)
);
CREATE TABLE mdm_content_connections.versions (
 tenant_id uuid NOT NULL, revision bigint NOT NULL CHECK(revision>0), operation_id uuid NOT NULL,
 target jsonb NOT NULL CHECK(jsonb_typeof(target)='object' AND octet_length(target::text)<=4096),
 storage_target text NOT NULL, storage_lineage text NOT NULL, execution_epoch bigint NOT NULL, credentials bytea NOT NULL,
 fingerprint_key text NOT NULL, fingerprint bytea NOT NULL CHECK(octet_length(fingerprint)=32),
 state text NOT NULL DEFAULT 'pending' CHECK(state IN('pending','qualified','rejected')),
 failure_reason text, attempted_at timestamptz,
 private_ca bytea NOT NULL,
 qualified_at bigint, expires_at bigint, revoked boolean NOT NULL DEFAULT false,
 PRIMARY KEY(tenant_id,revision), UNIQUE(tenant_id,operation_id),
 CHECK(state<>'qualified' OR (private_ca IS NOT NULL AND qualified_at IS NOT NULL))
);
ALTER TABLE mdm_content_connections.heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_content_connections.heads FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_content_connections.heads USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
ALTER TABLE mdm_content_connections.versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_content_connections.versions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_content_connections.versions USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
-- Only the deployment login discovers cross-tenant work. Every operation runs tenant scoped.
CREATE POLICY deployment_work ON mdm_content_connections.heads FOR SELECT TO mdm_owner USING(current_user='mdm_owner' AND session_user='mdm_owner');
CREATE POLICY deployment_work ON mdm_content_connections.versions FOR SELECT TO mdm_owner USING(current_user='mdm_owner' AND session_user='mdm_owner');
CREATE INDEX connection_work ON mdm_content_connections.versions(tenant_id,revision)
 WHERE NOT revoked AND (state='pending' OR failure_reason IN ('activation_pending','activation_unconfirmed','activation_waiting_for_maintenance'));
REVOKE ALL ON SCHEMA mdm_content_connections FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA mdm_content_connections FROM PUBLIC;
GRANT USAGE ON SCHEMA mdm_content_connections TO mdm_access,mdm_content_runtime;
GRANT SELECT ON ALL TABLES IN SCHEMA mdm_content_connections TO mdm_access,mdm_content_runtime;
-- The deployment definition also contains private administrator file references.
CREATE TABLE mdm_content_connections.profiles (
 tenant_id uuid NOT NULL, id text NOT NULL, target jsonb NOT NULL, verifier jsonb NOT NULL, private_ca bytea NOT NULL,
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,target)
);
ALTER TABLE mdm_content_connections.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_content_connections.profiles FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_content_connections.profiles USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_content_connections.profiles FROM PUBLIC,mdm_access,mdm_content_runtime;
-- Deployment-only projection shared by qualification and migration admission.
CREATE VIEW mdm_content_connections.approved_materials WITH (security_invoker=true) AS
 SELECT v.tenant_id,v.revision,v.operation_id,v.state,v.revoked,v.expires_at,p.verifier,p.private_ca
 FROM mdm_content_connections.versions v
 JOIN mdm_content_connections.profiles p ON p.tenant_id=v.tenant_id AND p.target=v.target AND p.private_ca=v.private_ca;
REVOKE ALL ON mdm_content_connections.approved_materials FROM PUBLIC,mdm_access,mdm_content_runtime;
-- Only this bounded insertion capability is delegated. Runtime cannot claim provider qualification.
CREATE FUNCTION mdm_content_connections.reserve(p_revision bigint,p_operation uuid,p_target jsonb,p_credentials bytea,p_fingerprint_key text,p_fingerprint bytea,p_expires bigint) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $reserve$
DECLARE tenant uuid := nullif(current_setting('rss.tenant_id',true),'')::uuid; current_revision bigint;
BEGIN
 IF tenant IS NULL OR p_operation='00000000-0000-0000-0000-000000000000' OR p_revision<0 OR p_revision=9223372036854775807 OR octet_length(p_target::text)>4096 OR octet_length(p_credentials)>32768 OR octet_length(p_fingerprint)<>32 THEN RAISE EXCEPTION 'invalid connection reservation'; END IF;
 INSERT INTO mdm_content_connections.heads VALUES(tenant,0) ON CONFLICT DO NOTHING;
 SELECT revision INTO current_revision FROM mdm_content_connections.heads WHERE tenant_id=tenant FOR UPDATE;
 IF current_revision<>p_revision THEN RAISE EXCEPTION 'connection revision conflict'; END IF;
 INSERT INTO mdm_content_connections.versions(tenant_id,revision,operation_id,target,storage_target,storage_lineage,execution_epoch,credentials,fingerprint_key,fingerprint,expires_at,private_ca)
 SELECT tenant,p_revision+1,p_operation,p_target,current_setting('rss.storage_target'),current_setting('rss.storage_lineage'),current_setting('rss.execution_epoch')::bigint,p_credentials,p_fingerprint_key,p_fingerprint,p_expires,private_ca
 FROM mdm_content_connections.profiles WHERE tenant_id=tenant AND target=p_target;
 IF NOT FOUND THEN RAISE EXCEPTION 'profile unavailable'; END IF;
 UPDATE mdm_content_connections.versions SET state='rejected', failure_reason='superseded'
 WHERE tenant_id=tenant AND revision=current_revision AND state='pending';
 UPDATE mdm_content_connections.versions SET failure_reason=NULL
 WHERE tenant_id=tenant AND revision=current_revision AND state='qualified' AND failure_reason IN ('activation_pending','activation_unconfirmed','activation_waiting_for_maintenance');
 PERFORM pg_notify('mdm_work','storage_connections');
 UPDATE mdm_content_connections.heads SET revision=p_revision+1 WHERE tenant_id=tenant;
END $reserve$;
ALTER FUNCTION mdm_content_connections.reserve(bigint,uuid,jsonb,bytea,text,bytea,bigint) OWNER TO mdm_owner;
REVOKE ALL ON FUNCTION mdm_content_connections.reserve(bigint,uuid,jsonb,bytea,text,bytea,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_content_connections.reserve(bigint,uuid,jsonb,bytea,text,bytea,bigint) TO mdm_access;
COMMIT;
