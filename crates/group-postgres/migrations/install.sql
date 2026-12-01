-- Install once as the external schema owner, after RSS transactional messaging.
CREATE SCHEMA mdm_group;
REVOKE ALL ON SCHEMA mdm_group FROM PUBLIC;
CREATE TABLE mdm_group.groups (
 tenant_id uuid NOT NULL,
 id uuid NOT NULL CHECK(id <> '00000000-0000-0000-0000-000000000000'),
 kind text NOT NULL CHECK(kind IN ('static','dynamic','system')),
 system_selector text CHECK(system_selector IN ('all_active','windows','macos')),
 CONSTRAINT groups_system_shape_check CHECK((kind='system')=(system_selector IS NOT NULL)),
 UNIQUE(tenant_id,system_selector),
 presentation jsonb NOT NULL CHECK(jsonb_typeof(presentation)='object' AND presentation ?& ARRAY['name','description'] AND octet_length(presentation::text)<=131072
   AND jsonb_typeof(presentation->'name')='string' AND octet_length(presentation->>'name') BETWEEN 1 AND 4096
   AND jsonb_typeof(presentation->'description')='string' AND octet_length(presentation->>'description')<=4096),
 revision bigint NOT NULL CHECK(revision>0),
 calculation_revision bigint NOT NULL DEFAULT 0 CHECK(calculation_revision>=0),
 input_revision bigint NOT NULL DEFAULT 0 CHECK(input_revision>=0),
 input_cut jsonb,
 member_version bigint NOT NULL CHECK(member_version>=0 AND member_version<=calculation_revision),
 member_count bigint NOT NULL CHECK(member_count >= 0),
 member_set uuid,
 rule_version text CHECK(octet_length(rule_version) BETWEEN 1 AND 256),
 deleted boolean NOT NULL DEFAULT false,
 asset_context text NOT NULL CONSTRAINT groups_asset_context_check CHECK(asset_context IN ('endpoint','associated_device')),
 CONSTRAINT groups_context_kind_check CHECK(kind='dynamic' OR asset_context='endpoint'),
 PRIMARY KEY(tenant_id,id),
 CHECK((kind IN ('static','system') AND rule_version IS NULL) OR (kind='dynamic' AND rule_version IS NOT NULL))
);
CREATE TABLE mdm_group.rules (
 group_ids uuid[] NOT NULL CHECK(cardinality(group_ids)<=256),
 tenant_id uuid NOT NULL, group_id uuid NOT NULL,
 version text NOT NULL CHECK(octet_length(version) BETWEEN 1 AND 256),
 document bytea NOT NULL CHECK(octet_length(document) BETWEEN 1 AND 67108864),
 digest bytea NOT NULL CHECK(octet_length(digest)=32),
 PRIMARY KEY(tenant_id,group_id,version),
 FOREIGN KEY(tenant_id,group_id) REFERENCES mdm_group.groups(tenant_id,id)
);
ALTER TABLE mdm_group.groups ADD FOREIGN KEY(tenant_id,id,rule_version)
 REFERENCES mdm_group.rules(tenant_id,group_id,version) DEFERRABLE INITIALLY DEFERRED;
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['groups','rules'] LOOP
  EXECUTE format('ALTER TABLE mdm_group.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE mdm_group.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY tenant ON mdm_group.%I USING(tenant_id=nullif(current_setting(''rss.tenant_id'',true),'''')::uuid) WITH CHECK(tenant_id=nullif(current_setting(''rss.tenant_id'',true),'''')::uuid)',t);
  EXECUTE format('REVOKE ALL ON mdm_group.%I FROM PUBLIC',t);
 END LOOP;
END $$;
GRANT USAGE ON SCHEMA mdm_group TO mdm_group_runtime;
GRANT SELECT,INSERT ON mdm_group.groups,mdm_group.rules TO mdm_group_runtime;
GRANT UPDATE(presentation,revision,member_version,member_count,rule_version,deleted,calculation_revision,input_revision,input_cut) ON mdm_group.groups TO mdm_group_runtime;

CREATE TABLE mdm_group.operations (
 expected_epoch bigint NOT NULL CHECK(expected_epoch>0),
 tenant_id uuid NOT NULL,id uuid NOT NULL,group_id uuid NOT NULL,digest bytea NOT NULL CHECK(octet_length(digest)=32),
 request bytea NOT NULL CHECK(octet_length(request)<=16777216),receipt bytea NOT NULL CHECK(octet_length(receipt)<=65536),
 receipt_digest bytea NOT NULL CHECK(octet_length(receipt_digest)=32),as_of bigint NOT NULL CHECK(as_of>=0),
 PRIMARY KEY(tenant_id,id),FOREIGN KEY(tenant_id,group_id) REFERENCES mdm_group.groups(tenant_id,id)
);
ALTER TABLE mdm_group.operations ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_group.operations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_group.operations USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid) WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
GRANT SELECT,INSERT ON mdm_group.operations TO mdm_group_runtime;

CREATE TABLE mdm_group.member_runs (
 tenant_id uuid NOT NULL, id uuid NOT NULL, group_id uuid NOT NULL,
 base_revision bigint NOT NULL CHECK(base_revision>0), base_calculation bigint NOT NULL CHECK(base_calculation>=0), floor_revision bigint NOT NULL CHECK(floor_revision>=0), rule_version text,
 input_version text NOT NULL CHECK(octet_length(input_version) BETWEEN 1 AND 100000),
 fingerprint bytea NOT NULL CHECK(octet_length(fingerprint)=32),
 input bytea NOT NULL CHECK(octet_length(input)<=16777216),
 phase text NOT NULL CHECK(phase IN ('reading','diff','ready','published','superseded')),
 cursor_kind smallint, cursor uuid, diff_cursor_kind smallint, diff_cursor uuid, CONSTRAINT member_runs_cursor_pair CHECK((cursor_kind IS NULL)=(cursor IS NULL)), CONSTRAINT member_runs_diff_cursor_pair CHECK((diff_cursor_kind IS NULL)=(diff_cursor IS NULL)), CHECK(cursor_kind IN(0,1)), CHECK(diff_cursor_kind IN(0,1)),
 semantics_changed boolean NOT NULL DEFAULT false,
 processed_count bigint NOT NULL DEFAULT 0 CHECK(processed_count >= 0),
 object_count bigint NOT NULL DEFAULT 0 CHECK(object_count >= 0),
 member_count bigint NOT NULL DEFAULT 0 CHECK(member_count >= 0),
 added bigint NOT NULL DEFAULT 0 CHECK(added>=0), removed bigint NOT NULL DEFAULT 0 CHECK(removed>=0),
 as_of bigint NOT NULL CHECK(as_of>=0), receipt bytea,
 authority_version bigint CHECK(authority_version>=0),
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,group_id,id), UNIQUE(tenant_id,id,group_id,base_calculation),
 FOREIGN KEY(tenant_id,group_id) REFERENCES mdm_group.groups(tenant_id,id),
 CHECK((phase='published')=(receipt IS NOT NULL)),
 CHECK((phase='published')=(authority_version IS NOT NULL))
);
CREATE INDEX member_runs_active ON mdm_group.member_runs(tenant_id,group_id,base_calculation,id)
 WHERE phase IN ('reading','diff','ready');
CREATE INDEX member_runs_history ON mdm_group.member_runs(tenant_id,group_id,base_calculation) WHERE phase='published';
ALTER TABLE mdm_group.groups ADD FOREIGN KEY(tenant_id,id,member_set)
 REFERENCES mdm_group.member_runs(tenant_id,group_id,id) DEFERRABLE INITIALLY DEFERRED;
CREATE TABLE mdm_group.member_rows (
 tenant_id uuid NOT NULL, run_id uuid NOT NULL, group_id uuid NOT NULL, base_calculation bigint NOT NULL,
 object_kind smallint NOT NULL CHECK(object_kind IN(0,1)), object_id uuid NOT NULL CHECK(object_id <> '00000000-0000-0000-0000-000000000000'::uuid),
 decision text CHECK(decision IN ('match','no_match','missing','conflict')), evidence bytea CHECK(octet_length(evidence)<=1048576),
 evidence_digest bytea CHECK(octet_length(evidence_digest)=32),
 CHECK ((evidence IS NULL)=(evidence_digest IS NULL) AND (evidence IS NULL)=(decision IS NULL)),
 PRIMARY KEY(tenant_id,run_id,object_kind,object_id),
 FOREIGN KEY(tenant_id,run_id,group_id,base_calculation) REFERENCES mdm_group.member_runs(tenant_id,id,group_id,base_calculation)
);
CREATE INDEX member_rows_history ON mdm_group.member_rows(tenant_id,group_id,object_kind,object_id,base_calculation DESC);
CREATE TABLE mdm_group.member_pages (
 tenant_id uuid NOT NULL, run_id uuid NOT NULL, first_kind smallint NOT NULL CHECK(first_kind IN(0,1)), first_id uuid NOT NULL,
 last_kind smallint NOT NULL CHECK(last_kind IN(0,1)), last_id uuid NOT NULL, fingerprint bytea NOT NULL CHECK(octet_length(fingerprint)=32),
 PRIMARY KEY(tenant_id,run_id,first_kind,first_id),
 FOREIGN KEY(tenant_id,run_id) REFERENCES mdm_group.member_runs(tenant_id,id)
);
CREATE TABLE mdm_group.member_changes (
 tenant_id uuid NOT NULL, run_id uuid NOT NULL, object_kind smallint NOT NULL CHECK(object_kind IN(0,1)), object_id uuid NOT NULL CHECK(object_id <> '00000000-0000-0000-0000-000000000000'::uuid),
 group_id uuid NOT NULL, revision bigint NOT NULL CHECK(revision>0),
 added boolean NOT NULL, PRIMARY KEY(tenant_id,run_id,object_kind,object_id),
 FOREIGN KEY(tenant_id,run_id) REFERENCES mdm_group.member_runs(tenant_id,id)
);
CREATE INDEX member_changes_history ON mdm_group.member_changes(tenant_id,group_id,object_kind,object_id,revision DESC);
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['member_runs','member_rows','member_pages','member_changes'] LOOP
  EXECUTE format('ALTER TABLE mdm_group.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE mdm_group.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY tenant ON mdm_group.%I USING(tenant_id=nullif(current_setting(''rss.tenant_id'',true),'''')::uuid) WITH CHECK(tenant_id=nullif(current_setting(''rss.tenant_id'',true),'''')::uuid)',t);
  EXECUTE format('REVOKE ALL ON mdm_group.%I FROM PUBLIC',t);
  EXECUTE format('GRANT SELECT,INSERT ON mdm_group.%I TO mdm_group_runtime',t);
 END LOOP;
END $$;
GRANT UPDATE(semantics_changed,phase,cursor_kind,cursor,diff_cursor_kind,diff_cursor,object_count,processed_count,member_count,added,removed,receipt,authority_version) ON mdm_group.member_runs TO mdm_group_runtime;
GRANT UPDATE(member_set) ON mdm_group.groups TO mdm_group_runtime;


CREATE INDEX member_changes_object ON mdm_group.member_changes(tenant_id,object_kind,object_id,group_id,revision DESC);
CREATE INDEX groups_dynamic ON mdm_group.groups(tenant_id,id) WHERE kind IN ('dynamic','system') AND NOT deleted;

-- The requested run and earlier published decisions back to the most recent full
-- baseline are the only visible versions. The caller selects the latest version
-- per key before interpreting a missing decision. SQL inlining preserves key seeks.
CREATE FUNCTION mdm_group.decision_history(t uuid, wanted uuid)
RETURNS TABLE(object_kind smallint,object_id uuid,run_id uuid,base_calculation bigint,decision text,bytes integer)
LANGUAGE sql STABLE SECURITY INVOKER AS $$
 SELECT r.object_kind,r.object_id,r.run_id,r.base_calculation,r.decision,octet_length(r.evidence)
 FROM mdm_group.member_runs w
 JOIN mdm_group.member_rows r ON (r.tenant_id,r.group_id)=(w.tenant_id,w.group_id)
 JOIN mdm_group.member_runs b ON (b.tenant_id,b.id)=(r.tenant_id,r.run_id)
 WHERE w.tenant_id=t AND w.id=wanted AND r.base_calculation BETWEEN w.floor_revision AND w.base_calculation
 AND (r.run_id=wanted OR (r.base_calculation<w.base_calculation AND b.phase='published'))
$$;
REVOKE ALL ON FUNCTION mdm_group.decision_history(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_group.decision_history(uuid,uuid) TO mdm_group_runtime,mdm_scope_runtime,mdm_policy_runtime;

CREATE FUNCTION mdm_group.group_current(p_group uuid) RETURNS boolean
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog'
    AS $$
SELECT coalesce((SELECT NOT g.deleted AND
 (g.kind='static' AND g.member_set IS NULL OR b.phase='published' AND b.rule_version IS NOT DISTINCT FROM g.rule_version)
 FROM mdm_group.groups g LEFT JOIN mdm_group.member_runs b ON(b.tenant_id,b.id)=(g.tenant_id,g.member_set)
 WHERE g.tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid AND g.id=p_group),false);
$$;

REVOKE ALL ON FUNCTION mdm_group.group_current(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_group.group_current(uuid) TO mdm_group_runtime;

-- A negative candidate requires a complete current NoMatch proof. Unknown, an
-- absent dynamic decision, or an unfinished definition must remain eligible.
CREATE FUNCTION mdm_group.input_candidate_groups(p_groups uuid[], p_devices uuid[]) RETURNS SETOF uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF cardinality(p_groups)>16 OR cardinality(p_devices)>1000 THEN
  RAISE EXCEPTION 'group input candidate capacity' USING ERRCODE='22023';
 END IF;
 RETURN QUERY
 SELECT g.id FROM mdm_group.groups g
 WHERE g.tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid
 AND g.id=ANY(p_groups) AND NOT g.deleted AND g.asset_context='endpoint'
 AND (NOT mdm_group.group_current(g.id) OR EXISTS(
  SELECT FROM unnest(p_devices) device WHERE CASE WHEN g.kind='static' THEN
   coalesce((SELECT m.added FROM mdm_group.member_changes m
    JOIN mdm_group.member_runs b ON(b.tenant_id,b.id)=(m.tenant_id,m.run_id)
    WHERE m.tenant_id=g.tenant_id AND m.group_id=g.id AND m.object_kind=0 AND m.object_id=device
     AND b.phase='published' AND m.revision<=g.calculation_revision
    ORDER BY m.revision DESC LIMIT 1),false)
  ELSE (SELECT r.decision FROM mdm_group.decision_history(g.tenant_id,g.member_set) r
    WHERE r.object_kind=0 AND r.object_id=device ORDER BY r.base_calculation DESC LIMIT 1) IS DISTINCT FROM 'no_match' END));
END $$;
REVOKE ALL ON FUNCTION mdm_group.input_candidate_groups(uuid[],uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_group.input_candidate_groups(uuid[],uuid[]) TO mdm_group_runtime;

CREATE INDEX rules_references ON mdm_group.rules USING gin(group_ids);

-- Group graph validation; Inventory owns the task lifecycle.
CREATE TABLE mdm_group.definition_walk (
 tenant_id uuid NOT NULL, task_id uuid NOT NULL, node_id uuid NOT NULL,
 graph_revision bigint NOT NULL CHECK(graph_revision>=0), visited boolean NOT NULL DEFAULT false,
 PRIMARY KEY(tenant_id,task_id,node_id)
);
CREATE INDEX group_definition_walk_pending ON mdm_group.definition_walk(tenant_id,task_id,graph_revision,node_id) WHERE NOT visited;
ALTER TABLE mdm_group.definition_walk ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_group.definition_walk FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_group.definition_walk
 USING(tenant_id=NULLIF(current_setting('rss.tenant_id',true),'')::uuid)
 WITH CHECK(tenant_id=NULLIF(current_setting('rss.tenant_id',true),'')::uuid);
GRANT SELECT,INSERT,DELETE ON mdm_group.definition_walk TO mdm_group_runtime;
GRANT UPDATE(graph_revision,visited) ON mdm_group.definition_walk TO mdm_group_runtime;

CREATE TABLE mdm_group.graph_clock (
 tenant_id uuid PRIMARY KEY, revision bigint NOT NULL CHECK(revision>0)
);
ALTER TABLE mdm_group.graph_clock ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_group.graph_clock FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_group.graph_clock
 USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_group.graph_clock,mdm_group.definition_walk FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_group.graph_clock TO mdm_group_runtime;
GRANT UPDATE(revision) ON mdm_group.graph_clock TO mdm_group_runtime;

CREATE TABLE mdm_group.source_state (
 tenant_id uuid NOT NULL, group_id uuid NOT NULL,
 definition_version bigint NOT NULL CHECK(definition_version>0),
 authority_version bigint NOT NULL DEFAULT 0 CHECK(authority_version>=0),
 PRIMARY KEY(tenant_id,group_id),
 FOREIGN KEY(tenant_id,group_id) REFERENCES mdm_group.groups(tenant_id,id)
);
ALTER TABLE mdm_group.source_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_group.source_state FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON mdm_group.source_state
 USING(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid);
REVOKE ALL ON mdm_group.source_state FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_group.source_state TO mdm_group_runtime;
GRANT UPDATE(definition_version,authority_version) ON mdm_group.source_state TO mdm_group_runtime;

-- Reference readers serialize with Group writers without receiving mutation privileges.
-- ref: PostgreSQL src/backend/utils/adt/lockfuncs.c (transaction advisory lifetime).
CREATE FUNCTION mdm_group.lock_reference_target(p_group uuid) RETURNS SETOF mdm_group.groups
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE t uuid := nullif(current_setting('rss.tenant_id',true),'')::uuid;
BEGIN
 IF t IS NULL THEN RAISE EXCEPTION 'group tenant missing' USING ERRCODE='42501'; END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('group:'||t::text||':'||p_group::text,2387)) THEN
  RAISE EXCEPTION 'group reference busy' USING ERRCODE='40001';
 END IF;
 RETURN QUERY SELECT g.* FROM mdm_group.groups g WHERE g.tenant_id=t AND g.id=p_group FOR UPDATE NOWAIT;
EXCEPTION WHEN lock_not_available THEN RAISE EXCEPTION 'group reference busy' USING ERRCODE='40001';
END $$;
REVOKE ALL ON FUNCTION mdm_group.lock_reference_target(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_group.lock_reference_target(uuid) TO mdm_group_runtime;
GRANT USAGE ON SCHEMA mdm_group TO mdm_scope_runtime,mdm_policy_runtime;
GRANT SELECT ON mdm_group.groups,mdm_group.source_state,mdm_group.member_runs,mdm_group.member_rows,mdm_group.member_changes TO mdm_scope_runtime,mdm_policy_runtime;
