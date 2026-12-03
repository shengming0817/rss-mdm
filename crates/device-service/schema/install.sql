-- Fresh-install product associations. Registration remains an independent owner.
BEGIN;
CREATE SCHEMA mdm_devices;
REVOKE ALL ON SCHEMA mdm_devices FROM PUBLIC;
CREATE TABLE mdm_devices.associations (
 tenant_id uuid NOT NULL REFERENCES public.mdm_tenants(tenant_id),
 id uuid NOT NULL, version bigint NOT NULL CHECK(version>0),
 state text NOT NULL CHECK(state IN ('confirmed','needs_verification','revoked')),
 evidence text NOT NULL CHECK(length(evidence) BETWEEN 1 AND 2048),
 hardware jsonb NOT NULL,
 confirmed_by text NOT NULL, confirmed_at bigint NOT NULL,
 revoked_by text, revoked_at bigint, reason text,
 PRIMARY KEY(tenant_id,id),
 CHECK((state='revoked')=(revoked_at IS NOT NULL)),
 CHECK((state='revoked')=(revoked_by IS NOT NULL)),
 CHECK((state='revoked')=(reason IS NOT NULL))
);
CREATE TABLE mdm_devices.members (
    tenant_id uuid NOT NULL
  , association_id uuid NOT NULL
  , device uuid NOT NULL
  , channel text NOT NULL CHECK (channel IN ('mdm', 'agent'))
  , released boolean NOT NULL DEFAULT FALSE
  , PRIMARY KEY (tenant_id, association_id, channel)
  , UNIQUE (tenant_id, association_id, device)
  , FOREIGN KEY (tenant_id, association_id) REFERENCES mdm_devices.associations (tenant_id, id)
  , FOREIGN KEY (tenant_id, device) REFERENCES mdm_access.devices (tenant_id, id)
  , FOREIGN KEY (tenant_id, device, channel) REFERENCES mdm_access.devices (tenant_id, id, channel)
);
CREATE UNIQUE INDEX one_unreleased_association ON mdm_devices.members(tenant_id,device) WHERE NOT released;
CREATE TABLE mdm_devices.operations (
 tenant_id uuid NOT NULL, operation_id uuid NOT NULL, actor text NOT NULL, instance text NOT NULL,
 digest bytea NOT NULL CHECK(octet_length(digest)=32), result jsonb NOT NULL,
 PRIMARY KEY(tenant_id,operation_id),
 FOREIGN KEY(tenant_id) REFERENCES public.mdm_tenants(tenant_id)
);
ALTER TABLE mdm_devices.associations ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_devices.associations FORCE ROW LEVEL SECURITY;
ALTER TABLE mdm_devices.members ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_devices.members FORCE ROW LEVEL SECURITY;
ALTER TABLE mdm_devices.operations ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_devices.operations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_devices.associations USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
CREATE POLICY tenant ON mdm_devices.members USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
CREATE POLICY tenant ON mdm_devices.operations USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_devices.associations,mdm_devices.members,mdm_devices.operations FROM PUBLIC;
GRANT USAGE ON SCHEMA mdm_devices TO mdm_access,mdm_inventory_runtime,mdm_scope_runtime,mdm_policy_runtime,mdm_telemetry_runtime,mdm_command_runtime;
GRANT SELECT,INSERT ON mdm_devices.associations,mdm_devices.members,mdm_devices.operations TO mdm_access;
GRANT SELECT ON mdm_devices.associations,mdm_devices.members TO mdm_inventory_runtime,mdm_scope_runtime,mdm_policy_runtime,mdm_telemetry_runtime;
GRANT UPDATE(version,state,evidence,hardware,confirmed_by,confirmed_at,revoked_by,revoked_at,reason) ON mdm_devices.associations TO mdm_access;
GRANT UPDATE (released)
  ON TABLE mdm_devices.members
  TO mdm_access;
CREATE TABLE mdm_devices.checkpoints (
 expected_epoch bigint NOT NULL CHECK(expected_epoch>0),
 tenant_id uuid PRIMARY KEY REFERENCES public.mdm_tenants(tenant_id), from_cut jsonb,to_cut jsonb,
 event_after bigint NOT NULL DEFAULT 0 CHECK(event_after>=0),page_through bigint CHECK(page_through>event_after),cursor uuid,rebuild_after uuid,rebuilding boolean NOT NULL DEFAULT true,object_revision bigint NOT NULL DEFAULT 0 CHECK(object_revision>=0),current_cut uuid,
 relation_revision bigint NOT NULL DEFAULT 0 CHECK(relation_revision>=0)
);
CREATE FUNCTION mdm_devices.accept_device_inputs() RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM rss_transactional_messaging.check_execution();
 -- An already accepted generation needs no checkpoint write or row lock.
 IF EXISTS(SELECT FROM mdm_devices.checkpoints WHERE tenant_id=current_setting('rss.tenant_id')::uuid
  AND expected_epoch=current_setting('rss.execution_epoch')::bigint) THEN RETURN; END IF;
 INSERT INTO mdm_devices.checkpoints AS d(tenant_id,expected_epoch)
 VALUES(current_setting('rss.tenant_id')::uuid,current_setting('rss.execution_epoch')::bigint)
 ON CONFLICT(tenant_id) DO UPDATE SET
  expected_epoch=excluded.expected_epoch,
  to_cut=CASE WHEN d.expected_epoch<excluded.expected_epoch THEN NULL ELSE d.to_cut END,
  event_after=CASE WHEN d.expected_epoch<excluded.expected_epoch THEN 0 ELSE d.event_after END,
  page_through=CASE WHEN d.expected_epoch<excluded.expected_epoch THEN NULL ELSE d.page_through END,
  cursor=CASE WHEN d.expected_epoch<excluded.expected_epoch THEN NULL ELSE d.cursor END,
  rebuild_after=CASE WHEN d.expected_epoch<excluded.expected_epoch THEN NULL ELSE d.rebuild_after END
 WHERE d.expected_epoch<=excluded.expected_epoch;
 IF NOT FOUND THEN RAISE EXCEPTION 'input checkpoint epoch rejected'; END IF;
END;$$;
REVOKE ALL ON FUNCTION mdm_devices.accept_device_inputs() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_devices.accept_device_inputs() TO mdm_access;
ALTER TABLE mdm_devices.checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_devices.checkpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_devices.checkpoints USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_devices.checkpoints FROM PUBLIC;
GRANT SELECT ON mdm_devices.checkpoints TO mdm_access;
GRANT USAGE ON SCHEMA mdm TO mdm_access;
GRANT SELECT ON mdm.inventory_history,mdm.manual_history,mdm.field_versions,mdm.collection_definitions TO mdm_access;
CREATE FUNCTION mdm_devices.advance_relation_revision() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 PERFORM mdm_devices.accept_device_inputs();
 UPDATE mdm_devices.checkpoints SET relation_revision=relation_revision+1 WHERE tenant_id=NEW.tenant_id;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION mdm_devices.advance_relation_revision() FROM PUBLIC;
CREATE TRIGGER association_revision AFTER INSERT OR UPDATE ON mdm_devices.associations FOR EACH ROW EXECUTE FUNCTION mdm_devices.advance_relation_revision();
CREATE TRIGGER association_member_revision AFTER INSERT OR UPDATE ON mdm_devices.members FOR EACH ROW EXECUTE FUNCTION mdm_devices.advance_relation_revision();
-- One product-owned retirement intent. Execution attempts remain in their owners.
CREATE TABLE mdm_devices.retirements (
 expected_epoch bigint NOT NULL CHECK(expected_epoch>0),
 origin jsonb NOT NULL CHECK(origin IN ('"system"','"policy"','"human"','"ai"')),
 tenant_id uuid NOT NULL REFERENCES public.mdm_tenants(tenant_id),
 id uuid NOT NULL, policy uuid NOT NULL, version uuid NOT NULL,
 object_kind smallint NOT NULL CHECK(object_kind IN(0,1)), object_id uuid NOT NULL CHECK(object_id <> '00000000-0000-0000-0000-000000000000'::uuid), occurrence text NOT NULL,
 target jsonb NOT NULL, authority jsonb NOT NULL,
 delivery_seconds integer NOT NULL CHECK(delivery_seconds BETWEEN 60 AND 604800),
 created_at bigint NOT NULL, forced_at bigint, forced_by jsonb,
 cleanup_after uuid,
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,version,object_kind,object_id,occurrence),
 CHECK(length(occurrence) BETWEEN 1 AND 256),
 CHECK(octet_length(target::text)<=1048576), CHECK(octet_length(authority::text)<=65536),
 CHECK((forced_at IS NULL)=(forced_by IS NULL))
);
CREATE TABLE mdm_devices.retirement_channels (
    tenant_id uuid NOT NULL
  , operation uuid NOT NULL
  , device uuid NOT NULL
  , channel text NOT NULL CHECK (channel IN ('mdm', 'agent'))
  , stage text NOT NULL CHECK (stage IN ('cleanup', 'unenroll', 'revoke', 'complete'))
  , effect text NOT NULL CHECK (effect IN ('pending', 'confirmed', 'unknown', 'blocked'))
  , execution uuid
  , blocking_execution uuid
  , reason text
  , PRIMARY KEY (tenant_id, operation, device)
  , FOREIGN KEY (tenant_id, operation) REFERENCES mdm_devices.retirements (tenant_id, id)
  , FOREIGN KEY (tenant_id, device) REFERENCES mdm_access.devices (tenant_id, id)
);
ALTER TABLE mdm_devices.retirements ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_devices.retirements FORCE ROW LEVEL SECURITY;
ALTER TABLE mdm_devices.retirement_channels ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_devices.retirement_channels FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_devices.retirements USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
CREATE POLICY tenant ON mdm_devices.retirement_channels USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_devices.retirements,mdm_devices.retirement_channels FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_devices.retirements,mdm_devices.retirement_channels TO mdm_access,mdm_policy_runtime,mdm_command_runtime;
GRANT SELECT ON mdm_devices.retirements,mdm_devices.retirement_channels,mdm_devices.associations,mdm_devices.members TO mdm_command_runtime;
GRANT UPDATE(cleanup_after) ON mdm_devices.retirements TO mdm_command_runtime;
GRANT UPDATE(forced_at,forced_by) ON mdm_devices.retirements TO mdm_access;
GRANT UPDATE(stage,effect,execution,blocking_execution,reason) ON mdm_devices.retirement_channels TO mdm_access,mdm_policy_runtime,mdm_command_runtime;
CREATE INDEX pending_retirement_channels ON mdm_devices.retirement_channels(tenant_id,operation) WHERE stage<>'complete';

CREATE TABLE mdm_devices.retirement_work (
    tenant_id uuid NOT NULL
  , operation uuid NOT NULL
  , device uuid NOT NULL
  , execution uuid NOT NULL
  , PRIMARY KEY (tenant_id, execution)
  , FOREIGN KEY (tenant_id, operation, device) REFERENCES mdm_devices.retirement_channels (tenant_id, operation, device)
);
ALTER TABLE mdm_devices.retirement_work ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_devices.retirement_work FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_devices.retirement_work USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_devices.retirement_work FROM PUBLIC;
GRANT SELECT ON mdm_devices.retirement_work TO mdm_access,mdm_inventory_runtime,mdm_scope_runtime,mdm_policy_runtime,mdm_telemetry_runtime,mdm_command_runtime;
GRANT INSERT ON mdm_devices.retirement_work TO mdm_command_runtime;
CREATE TABLE mdm_devices.asset_states (
 tenant_id uuid NOT NULL,device uuid NOT NULL,state text NOT NULL CHECK(state IN('active','archived','deleted')),
 PRIMARY KEY(tenant_id,device),FOREIGN KEY(tenant_id,device) REFERENCES mdm_access.devices(tenant_id,id)
);
ALTER TABLE mdm_devices.asset_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_devices.asset_states FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_devices.asset_states USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_devices.asset_states FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_devices.asset_states TO mdm_access;
GRANT UPDATE(state) ON mdm_devices.asset_states TO mdm_access;
CREATE TABLE mdm_devices.retirement_policies (
 tenant_id uuid NOT NULL,policy uuid NOT NULL,version uuid NOT NULL,operation uuid NOT NULL,
 PRIMARY KEY(tenant_id,policy,version,operation),
 FOREIGN KEY(tenant_id,operation) REFERENCES mdm_devices.retirements(tenant_id,id)
);
ALTER TABLE mdm_devices.retirement_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_devices.retirement_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_devices.retirement_policies USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_devices.retirement_policies FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_devices.retirement_policies TO mdm_access,mdm_policy_runtime,mdm_command_runtime;
GRANT SELECT ON mdm_devices.retirement_policies TO mdm_command_runtime;
COMMIT;

-- A source-sharing grant depends on this exact confirmed association, not peer liveness.
-- This lets one transport retire without destroying the surviving transport's custody.
CREATE FUNCTION mdm_devices.association_grant_current(p_id uuid,p_version bigint,p_device uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT EXISTS(SELECT FROM mdm_devices.associations a JOIN mdm_devices.members m
  ON(m.tenant_id,m.association_id)=(a.tenant_id,a.id)
  WHERE a.tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid
   AND a.id=p_id AND a.version=p_version AND a.state='confirmed' AND NOT m.released
   AND m.device=p_device)
$$;
REVOKE ALL ON FUNCTION mdm_devices.association_grant_current(uuid,bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_devices.association_grant_current(uuid,bigint,uuid) TO mdm_access,mdm_command_runtime,mdm_identity_runtime;
