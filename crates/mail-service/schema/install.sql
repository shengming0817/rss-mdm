BEGIN;
CREATE SCHEMA mdm_mail;
CREATE TABLE mdm_mail.heads(tenant_id uuid PRIMARY KEY,revision bigint NOT NULL CHECK(revision>=0),selected_revision bigint);
CREATE TABLE mdm_mail.versions(
 tenant_id uuid NOT NULL,revision bigint NOT NULL CHECK(revision>0),operation_id uuid NOT NULL,
 fingerprint_key text NOT NULL,fingerprint bytea NOT NULL CHECK(octet_length(fingerprint)=32),
 profile text NOT NULL CHECK(length(profile) BETWEEN 1 AND 128),sender text NOT NULL,recipient text NOT NULL,
 credentials bytea NOT NULL,endpoint jsonb NOT NULL,
 state text NOT NULL DEFAULT 'pending' CHECK(state IN('pending','submitting','accepted','failed','unknown')),
 attempted_at bigint,accepted_at bigint,failure_reason text CHECK(failure_reason IN('profile_unavailable','tls_or_authentication_failed','submission_unknown','rejected_by_server')),
 PRIMARY KEY(tenant_id,revision),UNIQUE(tenant_id,operation_id),FOREIGN KEY(tenant_id) REFERENCES mdm_mail.heads(tenant_id)
);
ALTER TABLE mdm_mail.heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_mail.heads FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_mail.heads USING(tenant_id=NULLIF(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=NULLIF(current_setting('rss.tenant_id',true),'')::uuid);
ALTER TABLE mdm_mail.versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_mail.versions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_mail.versions USING(tenant_id=NULLIF(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=NULLIF(current_setting('rss.tenant_id',true),'')::uuid);
CREATE POLICY insert_only ON mdm_mail.heads AS RESTRICTIVE FOR INSERT WITH CHECK(current_user::text='mdm_owner'::text OR (revision=0 AND selected_revision IS NULL));
CREATE POLICY insert_only ON mdm_mail.versions AS RESTRICTIVE FOR INSERT WITH CHECK(current_user::text='mdm_owner'::text OR (state='pending'::text AND attempted_at IS NULL AND accepted_at IS NULL AND failure_reason IS NULL));
REVOKE ALL ON SCHEMA mdm_mail FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA mdm_mail FROM PUBLIC;
GRANT USAGE ON SCHEMA mdm_mail TO mdm_access;
GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA mdm_mail TO mdm_access;
GRANT UPDATE(revision) ON mdm_mail.heads TO mdm_access;
CREATE TABLE mdm_mail.profiles (
 tenant_id uuid NOT NULL, id text NOT NULL, endpoint jsonb NOT NULL, PRIMARY KEY(tenant_id,id)
);
ALTER TABLE mdm_mail.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_mail.profiles FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_mail.profiles USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_mail.profiles FROM PUBLIC,mdm_access;
GRANT SELECT ON mdm_mail.profiles TO mdm_access;
-- Always bind the approved endpoint in the reservation transaction, including direct inserts.
CREATE FUNCTION mdm_mail.bind_profile() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $bind$
BEGIN
 SELECT endpoint INTO STRICT NEW.endpoint FROM mdm_mail.profiles WHERE tenant_id=NEW.tenant_id AND id=NEW.profile;
 RETURN NEW;
END $bind$;
CREATE TRIGGER bind_profile BEFORE INSERT ON mdm_mail.versions FOR EACH ROW EXECUTE FUNCTION mdm_mail.bind_profile();
CREATE VIEW mdm_mail.operation_receipts WITH (security_invoker=true) AS
 SELECT v.tenant_id,v.operation_id,v.revision,v.profile,v.attempted_at,v.accepted_at,v.failure_reason,
 CASE WHEN v.state IN ('pending','failed') AND v.revision<h.revision THEN 'superseded' ELSE v.state END AS state
 FROM mdm_mail.versions v JOIN mdm_mail.heads h USING(tenant_id);
GRANT SELECT ON mdm_mail.operation_receipts TO mdm_access;
COMMIT;
