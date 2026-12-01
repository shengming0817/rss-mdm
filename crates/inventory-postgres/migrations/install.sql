CREATE SCHEMA mdm;
CREATE TABLE mdm.inventory (
 tenant_id uuid NOT NULL,
 journal text NOT NULL,
 generation text NOT NULL,
 scope text NOT NULL,
 coverage text NOT NULL,
 field text NOT NULL CHECK(length(field)<=128 AND field ~ '^(device|custom|channel)\.[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$'),
 value text CHECK(octet_length(value) BETWEEN 1 AND 16777216),
 batch_id text NOT NULL,
 observed_at bigint NOT NULL,
 received_at bigint NOT NULL,
 state text NOT NULL CHECK(state IN ('known','null','deleted','unsupported','unknown_conflict','unknown_incomplete','unknown_native','unknown_limit')),
 last_known text,
 last_known_batch text,
 last_known_observed bigint,
 last_known_received bigint,
 registration uuid NOT NULL,
 source text NOT NULL,
 epoch text NOT NULL,
 collection_sequence bigint NOT NULL CHECK(collection_sequence>=0),
 field_scope text NOT NULL CHECK(octet_length(field_scope) BETWEEN 1 AND 32768),
 CONSTRAINT inventory_value_state CHECK((state='known')=(value IS NOT NULL)),
 PRIMARY KEY(tenant_id,journal,generation,scope,field,field_scope)
);
ALTER TABLE mdm.inventory ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm.inventory FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm.inventory
 USING (tenant_id = nullif(current_setting('rss.tenant_id',true),'')::uuid)
 WITH CHECK (tenant_id = nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON SCHEMA mdm FROM PUBLIC;
REVOKE ALL ON mdm.inventory FROM PUBLIC;
GRANT USAGE ON SCHEMA mdm,rss_observation,rss_projection TO mdm_runtime;
GRANT USAGE ON SCHEMA rss_observation TO mdm_observation_maintenance;
GRANT EXECUTE ON FUNCTION rss_observation.reclaim(text,bigint,bigint,numeric,integer) TO mdm_observation_maintenance;
GRANT SELECT,INSERT,UPDATE,DELETE ON mdm.inventory TO mdm_runtime;
CREATE VIEW mdm.inventory_presence WITH (security_barrier=true) AS
SELECT DISTINCT tenant_id,journal,generation,scope FROM mdm.inventory
WHERE tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid
 AND field_scope='{"kind":"device"}';
REVOKE ALL ON mdm.inventory_presence FROM PUBLIC;

GRANT SELECT ON rss_observation.objects,rss_observation.streams,rss_observation.batches,rss_observation.journals,
 rss_projection.sources,rss_projection.events,rss_projection.checkpoints,rss_projection.receipts TO mdm_runtime;
GRANT EXECUTE ON FUNCTION
 rss_observation.activate(text,numeric,text,text),rss_observation.lock_stream(text),
 rss_observation.commit_batch(text,text,numeric,bytea,bytea,bigint,text,text,numeric,boolean),
 rss_projection.assert_tenant(uuid),
 rss_projection.initialize(uuid,text,text,text,bigint,boolean,bigint,text[],bytea[],bytea),
 rss_projection.takeover(uuid,text,text,text,uuid,bytea),
 rss_projection.lock_event(uuid,text,text,text,bigint,uuid,bigint,bigint,text,bytea,bytea),
 rss_projection.finish_event(uuid,text,text,text,bigint,uuid,bigint,bigint,text,bytea,bytea),
 rss_projection.lock_batch(uuid,text,text,text,bigint,uuid,bigint,bigint[],text[],bytea[],bytea),
 rss_projection.finish_batch(uuid,text,text,text,bigint,uuid,bigint,bigint[],text[],bytea[],bytea)
 TO mdm_runtime;

CREATE INDEX inventory_source ON mdm.inventory(tenant_id,registration,source,epoch);
CREATE TABLE mdm.manual_assignments (
 tenant_id uuid NOT NULL, device uuid NOT NULL, field text NOT NULL CHECK(length(field)<=128 AND field ~ '^(device|custom|channel)\.[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$'),
 revision bigint NOT NULL CHECK(revision>0), fact jsonb NOT NULL CHECK(octet_length(fact::text)<=16777216),
 PRIMARY KEY(tenant_id,device,field)
);
ALTER TABLE mdm.manual_assignments ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm.manual_assignments FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm.manual_assignments
 USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm.manual_assignments FROM PUBLIC;


-- Product-owned asset history. No timer, lease, or execution authority lives here.
CREATE TABLE mdm.asset_epochs (
 id uuid PRIMARY KEY, parent uuid REFERENCES mdm.asset_epochs(id),
 restore_operation uuid UNIQUE, active boolean NOT NULL,
 CHECK(parent IS DISTINCT FROM id)
);
CREATE UNIQUE INDEX one_active_asset_epoch ON mdm.asset_epochs(active) WHERE active;
INSERT INTO mdm.asset_epochs(id,active) VALUES(gen_random_uuid(),true);
REVOKE ALL ON mdm.asset_epochs FROM PUBLIC;
-- Allocation happens after the actual source row/endpoint lock. CACHE 1 preserves
-- same-object allocation order; this sequence is never a committed frontier.
CREATE SEQUENCE mdm.asset_event_ids AS bigint NO CYCLE CACHE 1;
REVOKE ALL ON SEQUENCE mdm.asset_event_ids FROM PUBLIC;
CREATE TABLE mdm.asset_changes (
 expected_epoch bigint NOT NULL CHECK(expected_epoch>0),
 tenant_id uuid NOT NULL, revision bigint NOT NULL CHECK(revision>0),
 source_epoch uuid NOT NULL REFERENCES mdm.asset_epochs(id), writer_xid xid8 NOT NULL,
 kind text NOT NULL CHECK(kind IN ('inventory','derived','manual','device','source','credential','collection','catalog')),
 identity jsonb NOT NULL CHECK(octet_length(identity::text)<=65536),
 fields text[] NOT NULL,
 PRIMARY KEY(tenant_id,revision)
);
CREATE INDEX asset_changes_writer ON mdm.asset_changes(tenant_id,source_epoch,writer_xid,revision);
CREATE INDEX asset_changes_device ON mdm.asset_changes(tenant_id,((identity->>'device')::uuid))
 WHERE identity->>'device' IS NOT NULL;
CREATE TABLE mdm.inventory_history (
 tenant_id uuid NOT NULL, scope_digest bytea NOT NULL CHECK(octet_length(scope_digest)=32),
 field text NOT NULL, revision bigint NOT NULL,
 document jsonb,
 field_scope text NOT NULL CHECK(octet_length(field_scope) BETWEEN 1 AND 32768),
 PRIMARY KEY(tenant_id,scope_digest,field,field_scope,revision),
 FOREIGN KEY(tenant_id,revision) REFERENCES mdm.asset_changes(tenant_id,revision),
 CHECK(document IS NULL OR octet_length(document::text)<=33554432)
);
CREATE INDEX inventory_history_event ON mdm.inventory_history(tenant_id,revision) INCLUDE(field);
CREATE TABLE mdm.manual_history (
 tenant_id uuid NOT NULL, device uuid NOT NULL, field text NOT NULL, revision bigint NOT NULL,
 document jsonb, PRIMARY KEY(tenant_id,device,field,revision),
 FOREIGN KEY(tenant_id,revision) REFERENCES mdm.asset_changes(tenant_id,revision),
 CHECK(document IS NULL OR octet_length(document::text)<=33554432)
);
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['asset_changes','inventory_history','manual_history'] LOOP
  EXECUTE format('ALTER TABLE mdm.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE mdm.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY tenant ON mdm.%I USING(tenant_id=nullif(current_setting(''rss.tenant_id'',true),'''')::uuid) WITH CHECK(tenant_id=nullif(current_setting(''rss.tenant_id'',true),'''')::uuid)',t);
  EXECUTE format('REVOKE ALL ON mdm.%I FROM PUBLIC',t);
 END LOOP;
END $$;

-- Fixed product event encoding of the public RSS message-wire-v1 frames.
-- ref: rss crates/transactional-messaging/message-wire-v1.md@aa7d4d72a06046691a07237c63a336d8100e9900.
-- These private helpers do not acquire a partition or settle the caller's transaction.
CREATE FUNCTION mdm.input_frame(tag integer, value bytea) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT set_byte(decode('00','hex'),0,tag) || int8send(octet_length(value)::bigint) || value
$$;
REVOKE ALL ON FUNCTION mdm.input_frame(integer,bytea) FROM PUBLIC;

CREATE FUNCTION mdm.append_input_event(t uuid, id text, route text, contract text, digest text, payload jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,mdm AS $$
DECLARE message bytea; outcome text;
BEGIN
 IF t IS DISTINCT FROM nullif(current_setting('rss.tenant_id',true),'')::uuid
    OR octet_length(payload::text)>(CASE WHEN route='asset.changed' AND contract='mdm.asset.changed' THEN 1048576 ELSE 131072 END) THEN
  RAISE EXCEPTION 'invalid product input event' USING ERRCODE='23514';
 END IF;
 message=mdm.input_frame(0,convert_to('rss-transactional-message-v1','UTF8'))
  ||mdm.input_frame(1,convert_to(id,'UTF8'))||mdm.input_frame(2,uuid_send(t))
  ||mdm.input_frame(3,int8send(floor(extract(epoch FROM clock_timestamp()))::bigint))
  ||mdm.input_frame(4,decode('00','hex'))
  ||mdm.input_frame(5,convert_to('mdm-assets','UTF8'))
  ||mdm.input_frame(6,convert_to(route,'UTF8'))
  ||mdm.input_frame(7,convert_to(contract,'UTF8'))
  ||mdm.input_frame(8,int4send(1))||mdm.input_frame(9,convert_to(digest,'UTF8'))
  ||mdm.input_frame(10,decode('00','hex'))||mdm.input_frame(14,decode('00','hex'))
  ||mdm.input_frame(15,int8send(0))||mdm.input_frame(18,convert_to(payload::text,'UTF8'));
 outcome=rss_transactional_messaging.append_outbox(message,'{"trace":null,"tenant_authority":null}'::jsonb);
 IF outcome NOT IN ('inserted','already_present') THEN
  RAISE EXCEPTION 'asset input event conflict' USING ERRCODE='23514';
 END IF;
 PERFORM pg_notify('mdm_work','asset_inputs');
END $$;
REVOKE ALL ON FUNCTION mdm.append_input_event(uuid,text,text,text,text,jsonb) FROM PUBLIC;
GRANT USAGE ON SCHEMA rss_transactional_messaging TO mdm_owner;
GRANT EXECUTE ON FUNCTION rss_transactional_messaging.append_outbox(bytea,jsonb) TO mdm_owner;

-- Fact history and its single transport event share the original source transaction.
CREATE FUNCTION mdm.record_asset_change(t uuid,k text,i jsonb,f text[]) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,mdm AS $$
DECLARE v bigint; epoch uuid; identity jsonb; fields text[]; payload jsonb;
BEGIN
 IF t IS DISTINCT FROM nullif(current_setting('rss.tenant_id',true),'')::uuid THEN
  RAISE EXCEPTION 'asset tenant mismatch' USING ERRCODE='42501';
 END IF;
 SELECT id INTO STRICT epoch FROM mdm.asset_epochs WHERE active;
 v=nextval('mdm.asset_event_ids');
 identity=jsonb_build_object('fact',i->>'fact','device',i->>'device',
  'registrationEpoch',i->>'registrationEpoch','previousRegistrationEpoch',i->>'previousRegistrationEpoch',
  'source',i->>'source','sourceEpoch',i->>'sourceEpoch','previousSourceEpoch',i->>'previousSourceEpoch',
  'scope',i->>'scope','fieldScope',i->>'fieldScope','operation',i->>'operation');
 IF identity->>'fact' IS NULL OR identity->>'operation' IS NULL OR identity->>'operation' NOT IN ('created','updated','deleted','revoked','failed') THEN
  RAISE EXCEPTION 'invalid asset fact coordinates' USING ERRCODE='23514';
 END IF;
 fields=ARRAY(SELECT field FROM (SELECT DISTINCT field FROM unnest(f) field) fields ORDER BY field COLLATE "C");
 INSERT INTO mdm.asset_changes(tenant_id,revision,source_epoch,writer_xid,kind,identity,fields,expected_epoch)
 VALUES(t,v,epoch,pg_current_xact_id(),k,identity,fields,current_setting('rss.execution_epoch')::bigint);
 payload=jsonb_build_object('v',1,'executionEpoch',current_setting('rss.execution_epoch')::bigint,'tenant',t,'revision',v,'historyEpoch',epoch,'kind',k,'identity',identity,'fields',to_jsonb(fields));
 PERFORM mdm.append_input_event(t,'asset.changed.v1:'||epoch::text||':'||v::text,
  'asset.changed','mdm.asset.changed','sha256:70edf1cbaa0b9999ff801d38ae32face8eb6ebaabf5a7cb346abac82759f0fe1',payload);
 -- Existing device/software lifecycle consumers still use this hint; this chain uses Outbox.
 PERFORM pg_notify('mdm_work','assets_changed');
 RETURN v;
END $$;
REVOKE ALL ON FUNCTION mdm.record_asset_change(uuid,text,jsonb,text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm.record_asset_change(uuid,text,jsonb,text[]) TO mdm_runtime;

CREATE FUNCTION mdm.capture_inventory_history() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,mdm AS $$
DECLARE r jsonb; d jsonb; v bigint; t uuid; s bytea;
BEGIN
 IF TG_OP='UPDATE' AND NEW IS NOT DISTINCT FROM OLD THEN RETURN NEW; END IF;
 IF TG_OP='DELETE' THEN r=to_jsonb(OLD); d=NULL; ELSE r=to_jsonb(NEW); d=r; END IF;
 t=(r->>'tenant_id')::uuid;
 s=sha256(convert_to(jsonb_build_array(r->>'journal',r->>'generation',r->>'scope')::text,'UTF8'));
 v=mdm.record_asset_change(t,'inventory',jsonb_build_object('fact',encode(s,'hex')||':'||(r->>'field')||':'||encode(sha256(convert_to(r->>'field_scope','UTF8')),'hex'),'device',r->>'registration','source',r->>'source','sourceEpoch',r->>'epoch','scope',r->>'scope','fieldScope',r->>'field_scope','operation',CASE WHEN TG_OP='DELETE' OR r->>'state'='deleted' THEN 'deleted' WHEN TG_OP='INSERT' THEN 'created' ELSE 'updated' END),CASE WHEN TG_OP='UPDATE' AND (to_jsonb(NEW)-ARRAY['batch_id','observed_at','received_at','collection_sequence','last_known_batch','last_known_observed','last_known_received'])=(to_jsonb(OLD)-ARRAY['batch_id','observed_at','received_at','collection_sequence','last_known_batch','last_known_observed','last_known_received']) THEN ARRAY[]::text[] ELSE ARRAY[r->>'field'] END);
 INSERT INTO mdm.inventory_history(tenant_id,scope_digest,field,revision,document,field_scope) VALUES(t,s,r->>'field',v,d,r->>'field_scope');
 RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION mdm.capture_inventory_history() FROM PUBLIC;
CREATE TRIGGER inventory_history AFTER INSERT OR UPDATE OR DELETE ON mdm.inventory
 FOR EACH ROW EXECUTE FUNCTION mdm.capture_inventory_history();

CREATE FUNCTION mdm.capture_manual_history() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,mdm AS $$
DECLARE r jsonb; d jsonb; v bigint; t uuid;
BEGIN
 IF TG_OP='UPDATE' AND NEW IS NOT DISTINCT FROM OLD THEN RETURN NEW; END IF;
 IF TG_OP='DELETE' THEN r=to_jsonb(OLD); d=NULL; ELSE r=to_jsonb(NEW); d=r; END IF;
 t=(r->>'tenant_id')::uuid;
 v=mdm.record_asset_change(t,'manual',jsonb_build_object('fact',jsonb_build_array(r->>'device',r->>'field')::text,'device',r->>'device','source','manual','operation',CASE WHEN TG_OP='DELETE' OR r->'fact'->'state'->>'kind'='deleted' THEN 'deleted' WHEN TG_OP='INSERT' THEN 'created' ELSE 'updated' END),ARRAY[r->>'field']);
 INSERT INTO mdm.manual_history VALUES(t,(r->>'device')::uuid,r->>'field',v,d);
 RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION mdm.capture_manual_history() FROM PUBLIC;
CREATE TRIGGER manual_history AFTER INSERT OR UPDATE OR DELETE ON mdm.manual_assignments
 FOR EACH ROW EXECUTE FUNCTION mdm.capture_manual_history();


CREATE TABLE mdm.field_versions (
 tenant_id uuid NOT NULL, field text COLLATE "C" NOT NULL, version bigint NOT NULL CHECK(version>0),
 revision bigint NOT NULL, definition jsonb,
 PRIMARY KEY(tenant_id,field,version),
 FOREIGN KEY(tenant_id,revision) REFERENCES mdm.asset_changes(tenant_id,revision),
 CHECK(definition IS NULL OR octet_length(definition::text)<=1048576)
);
CREATE INDEX field_versions_event ON mdm.field_versions(tenant_id,revision,field);
CREATE TABLE mdm.collection_definitions (
 tenant_id uuid NOT NULL, dataset text NOT NULL, version text NOT NULL CHECK(length(version) BETWEEN 1 AND 128),
 source text NOT NULL CHECK(source IN ('mdm.windows','mdm.apple','agent.builtin','agent.script','agent.osquery','agent.native')),
 fingerprint text NOT NULL CHECK(fingerprint ~ '^[0-9a-f]{64}$'),
 coverage text NOT NULL, definition jsonb NOT NULL CHECK(octet_length(definition::text)<=4194304),
 CONSTRAINT collection_field_scopes CHECK(
 NOT (definition ? 'scope') AND jsonb_typeof(definition->'fields')='array'
 AND jsonb_array_length(definition->'fields') BETWEEN 1 AND 4096
 AND NOT jsonb_path_exists(definition, '$.fields[*] ? (!exists(@.scope) || !exists(@.definition))')),
 PRIMARY KEY(tenant_id,dataset,source,version), UNIQUE(tenant_id,coverage,source)
);
CREATE TABLE mdm.collection_results (
 tenant_id uuid NOT NULL,run text NOT NULL CHECK(length(run) BETWEEN 1 AND 256),
 scope text NOT NULL,coverage text NOT NULL,sequence bigint NOT NULL CHECK(sequence>=0),
 observed_at bigint NOT NULL,digest text NOT NULL CHECK(digest ~ '^[0-9a-f]{64}$'),
 document bytea NOT NULL CHECK(octet_length(document)<=33554432),trusted boolean NOT NULL,
 PRIMARY KEY(tenant_id,scope,run)
);
-- Minimal immutable locator evidence outlives ordinary raw/result retention.
-- It deliberately has no cascading dependency on the raw collection result.
CREATE TABLE mdm.device_hardware_evidence (
 tenant_id uuid NOT NULL, scope text NOT NULL, run text NOT NULL,
 device uuid NOT NULL, source text NOT NULL, epoch text NOT NULL, coverage text NOT NULL,
 sequence bigint NOT NULL CHECK(sequence>=0),
 result_digest text NOT NULL CHECK(result_digest ~ '^[0-9a-f]{64}$'), observed_at bigint NOT NULL,
 serial_number text, hardware_uuid text,
 CHECK(serial_number IS NOT NULL OR hardware_uuid IS NOT NULL),
 PRIMARY KEY(tenant_id,scope,run)
);
CREATE INDEX device_hardware_device ON mdm.device_hardware_evidence(tenant_id,device);
CREATE INDEX device_hardware_serial ON mdm.device_hardware_evidence(tenant_id,serial_number COLLATE "C",device) WHERE serial_number IS NOT NULL;
CREATE INDEX device_hardware_uuid ON mdm.device_hardware_evidence(tenant_id,hardware_uuid COLLATE "C",device) WHERE hardware_uuid IS NOT NULL;
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['field_versions','collection_definitions','collection_results','device_hardware_evidence'] LOOP
  EXECUTE format('ALTER TABLE mdm.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE mdm.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY tenant ON mdm.%I USING(tenant_id=nullif(current_setting(''rss.tenant_id'',true),'''')::uuid) WITH CHECK(tenant_id=nullif(current_setting(''rss.tenant_id'',true),'''')::uuid)',t);
  EXECUTE format('REVOKE ALL ON mdm.%I FROM PUBLIC',t);
 END LOOP;
END $$;
GRANT SELECT ON mdm.field_versions,mdm.collection_definitions,mdm.collection_results TO mdm_runtime;
GRANT SELECT ON mdm.field_versions,mdm.collection_definitions TO mdm_api;
-- Shared append primitive: publishing and owner-only initial seeds retain identical history.
CREATE FUNCTION mdm.append_field_version(t uuid, f text, v bigint, d jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $append$
DECLARE r bigint;
BEGIN
 r=mdm.record_asset_change(t,'catalog',jsonb_build_object('fact',f,'operation',CASE WHEN d IS NULL THEN 'deleted' WHEN v=1 THEN 'created' ELSE 'updated' END),ARRAY[f]);
 INSERT INTO mdm.field_versions(tenant_id,field,version,revision,definition) VALUES(t,f,v,r,d);
END;
$append$;
REVOKE ALL ON FUNCTION mdm.append_field_version(uuid,text,bigint,jsonb) FROM PUBLIC;

CREATE TABLE mdm.retention_policies (
 tenant_id uuid NOT NULL,key text NOT NULL CHECK(length(key) BETWEEN 1 AND 64),
 revision bigint NOT NULL CHECK(revision>0),definition jsonb NOT NULL CHECK(jsonb_typeof(definition)='object'),
 PRIMARY KEY(tenant_id,key,revision)
);
ALTER TABLE mdm.retention_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm.retention_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm.retention_policies USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm.retention_policies FROM PUBLIC;
GRANT SELECT,INSERT ON mdm.retention_policies TO mdm_inventory_runtime;
GRANT SELECT ON mdm.retention_policies TO mdm_telemetry_runtime;

GRANT USAGE ON SCHEMA rss_transactional_messaging TO mdm_runtime,da_runtime;
GRANT EXECUTE ON FUNCTION rss_transactional_messaging.check_execution() TO mdm_runtime,da_runtime;
