-- Product admission metadata only. Pending content belongs to RSS Outbox.
CREATE SCHEMA mdm_telemetry;
REVOKE ALL ON SCHEMA mdm_telemetry FROM PUBLIC;
-- Decode field order once at intake. JSON array framing preserves field boundaries and duplicates.
CREATE FUNCTION mdm_telemetry.field_set_digest(input text[]) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE SET search_path=pg_catalog AS $$
    SELECT sha256(convert_to(jsonb_agg(field ORDER BY field COLLATE "C")::text,'UTF8'))
    FROM unnest(input) AS field
$$;
REVOKE ALL ON FUNCTION mdm_telemetry.field_set_digest(text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_telemetry.field_set_digest(text[]) TO mdm_telemetry_runtime;
CREATE TABLE mdm_telemetry.batches (
    expected_epoch bigint NOT NULL CHECK(expected_epoch>0),
    tenant_id uuid NOT NULL
  , id uuid NOT NULL
  , device uuid NOT NULL
  , credential uuid NOT NULL
  , source text NOT NULL CHECK (source IN ('agent.native', 'agent.script', 'agent.osquery'))
  , epoch uuid NOT NULL
  , policy uuid NOT NULL
  , policy_version uuid NOT NULL
  , input_digest bytea NOT NULL CHECK (octet_length(input_digest) = 32)
  , context_digest bytea NOT NULL CHECK (octet_length(context_digest) = 32)
  , fields text[] NOT NULL CHECK (cardinality(fields) BETWEEN 1 AND 64)
  , field_set_digest bytea GENERATED ALWAYS AS (mdm_telemetry.field_set_digest(fields)) STORED NOT NULL
  , received_at bigint NOT NULL CHECK (received_at >= 0)
  , delivery text NOT NULL CHECK (delivery IN ('pending', 'published', 'unknown', 'blocked'))
  , first_observed bigint NOT NULL
  , last_observed bigint NOT NULL CHECK (last_observed >= first_observed)
  , quality jsonb NOT NULL CHECK (jsonb_typeof(quality) = 'object')
  , observations uuid[] NOT NULL CHECK (cardinality(observations) BETWEEN 1 AND 4096)
  , current_assets boolean NOT NULL
  , PRIMARY KEY (tenant_id, id)
);
CREATE INDEX batches_stream_history ON mdm_telemetry.batches(tenant_id,device,source,epoch,policy,policy_version,field_set_digest);
CREATE INDEX pending_registration
  ON mdm_telemetry.batches (tenant_id
                          , device)
  WHERE delivery <> 'published';
CREATE TABLE mdm_telemetry.rate_windows (
 tenant_id uuid NOT NULL, minute bigint NOT NULL, batches bigint NOT NULL CHECK(batches>0), bytes bigint NOT NULL CHECK(bytes>0),
 PRIMARY KEY(tenant_id)
);
ALTER TABLE mdm_telemetry.batches ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_telemetry.batches FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_telemetry.batches USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
ALTER TABLE mdm_telemetry.rate_windows ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_telemetry.rate_windows FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_telemetry.rate_windows USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON ALL TABLES IN SCHEMA mdm_telemetry FROM PUBLIC;
GRANT USAGE ON SCHEMA mdm_telemetry TO mdm_telemetry_runtime;
GRANT SELECT,INSERT ON mdm_telemetry.batches TO mdm_telemetry_runtime;
GRANT UPDATE(delivery,current_assets) ON mdm_telemetry.batches TO mdm_telemetry_runtime;
GRANT SELECT,INSERT,UPDATE ON mdm_telemetry.rate_windows TO mdm_telemetry_runtime;

-- Device receipts and tenant diagnostics observe the same durable end of automatic delivery.
-- Only a pending observation becomes blocked. A destination's unknown or published outcome wins.
CREATE VIEW mdm_telemetry.batch_receipts WITH (security_invoker=true) AS
 SELECT b.tenant_id,b.id,b.device,b.input_digest,b.received_at,b.first_observed,b.last_observed,
        b.fields,b.quality,b.delivery<>'published' AS unpublished,
        CASE WHEN o.message_id IS NULL THEN b.delivery ELSE 'blocked' END AS delivery
 FROM mdm_telemetry.batches b
 LEFT JOIN rss_transactional_messaging.outbox o
   ON b.delivery='pending' AND o.tenant_id=b.tenant_id AND o.domain='mdm-telemetry'
  AND o.message_id=b.id::text AND o.status IN ('dead_letter','resolved');
GRANT SELECT ON mdm_telemetry.batch_receipts TO mdm_telemetry_runtime;

-- Confirmed progress of the catalog projection; definitions remain owned by Inventory/RSS.
CREATE TABLE mdm_telemetry.definition_progress (
 tenant_id uuid NOT NULL, field text NOT NULL, version bigint NOT NULL CHECK(version>=0), digest bytea CHECK(octet_length(digest)=32), retired_through bigint NOT NULL DEFAULT 0 CHECK(retired_through>=0 AND retired_through<=version),
 PRIMARY KEY(tenant_id,field), CHECK((version=0)=(digest IS NULL))
);
ALTER TABLE mdm_telemetry.definition_progress ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_telemetry.definition_progress FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_telemetry.definition_progress USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_telemetry.definition_progress FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_telemetry.definition_progress TO mdm_telemetry_runtime;
GRANT UPDATE(version,digest,retired_through) ON mdm_telemetry.definition_progress TO mdm_telemetry_runtime;

-- Admission cardinality only: no sampled values and no second series store.
CREATE TABLE mdm_telemetry.resources (
 tenant_id uuid NOT NULL, device uuid NOT NULL, field text NOT NULL, resource text NOT NULL,
 PRIMARY KEY(tenant_id,device,field,resource)
);
ALTER TABLE mdm_telemetry.resources ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_telemetry.resources FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_telemetry.resources USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_telemetry.resources FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_telemetry.resources TO mdm_telemetry_runtime;

-- Idempotent management intent and the last confirmed bounded step, never sampled data.
CREATE TABLE mdm_telemetry.maintenance (
 tenant_id uuid NOT NULL, id uuid NOT NULL, binding bytea NOT NULL CHECK(octet_length(binding)=32),
 request jsonb NOT NULL, result jsonb, PRIMARY KEY(tenant_id,id)
);
ALTER TABLE mdm_telemetry.maintenance ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_telemetry.maintenance FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_telemetry.maintenance USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_telemetry.maintenance FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_telemetry.maintenance TO mdm_telemetry_runtime;
GRANT UPDATE(result) ON mdm_telemetry.maintenance TO mdm_telemetry_runtime;


-- Disposable proof of a verified publication prefix. An accepted operation has its
-- own audited maintenance row; receipt readers never observe this working state.
CREATE TABLE mdm_telemetry.stream_checks (
 tenant_id uuid NOT NULL, id uuid NOT NULL, binding bytea NOT NULL CHECK(octet_length(binding)=32),
 device uuid NOT NULL, source text NOT NULL, epoch uuid NOT NULL,
 catalog_revision bigint NOT NULL, byte_limit bigint NOT NULL CHECK(byte_limit>0),
 policy uuid, version uuid, found boolean NOT NULL, expires_at timestamptz NOT NULL,
 reclaimable boolean NOT NULL DEFAULT false,
 CHECK((policy IS NULL)=(version IS NULL) AND (policy IS NOT NULL OR NOT found)),
 PRIMARY KEY(tenant_id,id)
);
CREATE INDEX stream_checks_prefix ON mdm_telemetry.stream_checks(tenant_id,device,source,epoch,policy,version);
CREATE INDEX stream_checks_expiry ON mdm_telemetry.stream_checks(tenant_id,expires_at);
ALTER TABLE mdm_telemetry.stream_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_telemetry.stream_checks FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_telemetry.stream_checks USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_telemetry.stream_checks FROM PUBLIC;
GRANT SELECT,INSERT,DELETE ON mdm_telemetry.stream_checks TO mdm_telemetry_runtime;
GRANT UPDATE(catalog_revision,byte_limit,policy,version,found,expires_at,reclaimable) ON mdm_telemetry.stream_checks TO mdm_telemetry_runtime;

-- The device fence is the same endpoint key used by Registration::lock_devices_in.
-- BEFORE INSERT sees the previous membership, including prior rows of a bulk insert.
CREATE FUNCTION mdm_telemetry.invalidate_batch_prefix() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP <> 'INSERT' THEN
   PERFORM pg_advisory_xact_lock(@OLD_ENDPOINT_KEY@);
   UPDATE mdm_telemetry.stream_checks SET policy=NULL,version=NULL,found=false WHERE (tenant_id,device,source,epoch)=(OLD.tenant_id,OLD.device,OLD.source,OLD.epoch)
     AND (policy,version)>=(OLD.policy,OLD.policy_version);
 END IF;
 IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
 PERFORM pg_advisory_xact_lock(@NEW_ENDPOINT_KEY@);
 IF EXISTS (SELECT FROM mdm_telemetry.stream_checks WHERE (tenant_id,device,source,epoch)=(NEW.tenant_id,NEW.device,NEW.source,NEW.epoch)
             AND (policy,version)>=(NEW.policy,NEW.policy_version))
 AND NOT EXISTS (SELECT FROM mdm_telemetry.batches WHERE (tenant_id,device,source,epoch,policy,policy_version)=
     (NEW.tenant_id,NEW.device,NEW.source,NEW.epoch,NEW.policy,NEW.policy_version)
     AND field_set_digest=mdm_telemetry.field_set_digest(NEW.fields)) THEN
   UPDATE mdm_telemetry.stream_checks SET policy=NULL,version=NULL,found=false WHERE (tenant_id,device,source,epoch)=(NEW.tenant_id,NEW.device,NEW.source,NEW.epoch)
     AND (policy,version)>=(NEW.policy,NEW.policy_version);
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION mdm_telemetry.invalidate_batch_prefix() FROM PUBLIC;
CREATE TRIGGER invalidate_batch_prefix BEFORE INSERT OR DELETE OR UPDATE OF tenant_id,device,source,epoch,policy,policy_version,fields ON mdm_telemetry.batches
 FOR EACH ROW EXECUTE FUNCTION mdm_telemetry.invalidate_batch_prefix();

-- Product writers append frozen definitions. A privileged in-place correction must
-- fence active verifiers too, including the very first checkpoint in a tenant.
CREATE FUNCTION mdm_telemetry.invalidate_frozen_prefix() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(@OLD_CATALOG_KEY@);
 UPDATE mdm_telemetry.stream_checks SET policy=NULL,version=NULL,found=false WHERE tenant_id=OLD.tenant_id;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 IF NEW.tenant_id<>OLD.tenant_id THEN
   PERFORM pg_advisory_xact_lock(@NEW_CATALOG_KEY@);
   UPDATE mdm_telemetry.stream_checks SET policy=NULL,version=NULL,found=false WHERE tenant_id=NEW.tenant_id;
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION mdm_telemetry.invalidate_frozen_prefix() FROM PUBLIC;
-- Scheduling coordinates only; immutable field history and RSS remain authoritative.
CREATE TABLE mdm_telemetry.retention_targets (
 tenant_id uuid NOT NULL,id bytea NOT NULL CHECK(octet_length(id)=32),
 device uuid NOT NULL,field text NOT NULL,version bigint NOT NULL CHECK(version>0),resource text NOT NULL,
 stream jsonb NOT NULL,dimensions jsonb NOT NULL,
 due_at bigint NOT NULL CHECK(due_at>=0),next_check bigint NOT NULL CHECK(next_check>=0),
 phase smallint NOT NULL CHECK(phase IN(0,1,2)),result jsonb,PRIMARY KEY(tenant_id,id)
);
CREATE INDEX retention_due ON mdm_telemetry.retention_targets(tenant_id,next_check,id);
ALTER TABLE mdm_telemetry.retention_targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_telemetry.retention_targets FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_telemetry.retention_targets USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_telemetry.retention_targets FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_telemetry.retention_targets TO mdm_telemetry_runtime;
GRANT UPDATE(due_at,next_check,phase,result) ON mdm_telemetry.retention_targets TO mdm_telemetry_runtime;

-- Reception identity only. Values remain exclusively in the pending Outbox and destination owners.
CREATE TABLE mdm_telemetry.observation_receipts (
 tenant_id uuid NOT NULL,id uuid NOT NULL,digest bytea NOT NULL CHECK(octet_length(digest)=32),
 PRIMARY KEY(tenant_id,id)
);
ALTER TABLE mdm_telemetry.observation_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_telemetry.observation_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_telemetry.observation_receipts USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_telemetry.observation_receipts FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_telemetry.observation_receipts TO mdm_telemetry_runtime;

-- App-owned fixed installation/admission identity, shared by every tenant replica.
CREATE TABLE mdm_telemetry.storage_binding (
 expected_epoch bigint NOT NULL CHECK(expected_epoch>0),tenant_id uuid PRIMARY KEY,binding bytea NOT NULL CHECK(octet_length(binding)=32),
 resource_id uuid, revision bigint NOT NULL DEFAULT 0 CHECK(revision>=0), operation_id uuid,
 material bytea, pending jsonb, probe_ready boolean NOT NULL DEFAULT false, qualified uuid,
 CHECK(pending IS NOT NULL OR (NOT probe_ready AND qualified IS NULL)),
 CHECK(qualified IS NULL OR (probe_ready AND qualified=(pending->>'operation_id')::uuid)),
 CHECK((revision=0 AND resource_id IS NULL AND operation_id IS NULL AND material IS NULL)
 OR (revision>0 AND resource_id IS NOT NULL AND operation_id IS NOT NULL))
);
ALTER TABLE mdm_telemetry.storage_binding ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_telemetry.storage_binding FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_telemetry.storage_binding USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_telemetry.storage_binding FROM PUBLIC;
GRANT SELECT,INSERT(tenant_id,binding,expected_epoch) ON mdm_telemetry.storage_binding TO mdm_telemetry_runtime;
GRANT UPDATE(qualified) ON mdm_telemetry.storage_binding TO mdm_telemetry_runtime;

-- Operator-owned idempotency and recovery record. Runtime readers have no privileges here.
CREATE TABLE mdm_telemetry.reader_operations (
 operation_id uuid PRIMARY KEY, tenant_id uuid NOT NULL, resource_id uuid NOT NULL,
 revision bigint NOT NULL CHECK(revision>0), request_mac jsonb NOT NULL,
 action text NOT NULL CHECK(action IN ('reader','retire','select')),
 state text NOT NULL CHECK(state IN ('applying','qualifying','cancelling','cancelled','published'))
);
ALTER TABLE mdm_telemetry.reader_operations ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_telemetry.reader_operations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_telemetry.reader_operations
 USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_telemetry.reader_operations FROM PUBLIC;

-- Device-reported bounded diagnostics, not field coverage or sampled values.
CREATE TABLE mdm_telemetry.gap_reports (
    tenant_id uuid NOT NULL
  , id uuid NOT NULL
  , device uuid NOT NULL
  , input_digest bytea NOT NULL CHECK (octet_length(input_digest) = 32)
  , report jsonb NOT NULL CHECK (jsonb_typeof(report) = 'object')
  , received_at bigint NOT NULL CHECK (received_at >= 0)
  , expires_at bigint NOT NULL CHECK (expires_at > received_at)
  , PRIMARY KEY (tenant_id, id)
);
CREATE INDEX gap_expiry ON mdm_telemetry.gap_reports(tenant_id,expires_at,id);
CREATE INDEX gap_registration
  ON mdm_telemetry.gap_reports (tenant_id
                              , device);
CREATE INDEX gap_device_receipt ON mdm_telemetry.gap_reports(tenant_id,device,received_at,id);
ALTER TABLE mdm_telemetry.gap_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_telemetry.gap_reports FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_telemetry.gap_reports USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_telemetry.gap_reports FROM PUBLIC;
GRANT SELECT,INSERT,DELETE ON mdm_telemetry.gap_reports TO mdm_telemetry_runtime;

-- Retained maintenance evidence is readable without enabling a telemetry backend.
GRANT USAGE ON SCHEMA mdm_telemetry TO mdm_access;
GRANT SELECT ON mdm_telemetry.maintenance TO mdm_access;

CREATE POLICY work_discovery ON mdm_telemetry.batches FOR SELECT TO mdm_owner USING(true);
CREATE POLICY work_discovery ON mdm_telemetry.storage_binding FOR SELECT TO mdm_owner USING(true);
CREATE FUNCTION mdm_telemetry.work_scopes(after_tenant uuid,after_epoch bigint) RETURNS TABLE(tenant_id uuid,expected_epoch bigint,probe boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT work.tenant_id,work.expected_epoch,EXISTS(SELECT FROM mdm_telemetry.storage_binding AS b WHERE b.tenant_id=work.tenant_id AND b.probe_ready AND b.qualified IS NULL) FROM (
  (SELECT DISTINCT tenant_id,expected_epoch FROM mdm_telemetry.batches WHERE after_tenant IS NULL OR (tenant_id,expected_epoch)>(after_tenant,after_epoch) ORDER BY tenant_id,expected_epoch LIMIT 32)
  UNION (SELECT tenant_id,expected_epoch FROM mdm_telemetry.storage_binding WHERE after_tenant IS NULL OR (tenant_id,expected_epoch)>(after_tenant,after_epoch) ORDER BY tenant_id,expected_epoch LIMIT 32)
 ) work ORDER BY tenant_id,expected_epoch LIMIT 32
$$;
ALTER FUNCTION mdm_telemetry.work_scopes(uuid,bigint) OWNER TO mdm_owner;
REVOKE ALL ON FUNCTION mdm_telemetry.work_scopes(uuid,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_telemetry.work_scopes(uuid,bigint) TO mdm_access;
