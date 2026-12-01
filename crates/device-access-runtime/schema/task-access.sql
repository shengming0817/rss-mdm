-- Effective privileges on the two DA task tables, using the consumer's deployment LOGIN.
-- Row sets are bit masks: 1 = DA device, 2 = RSS Agent, 3 = both within the current tenant.
WITH tasks(relation,marker) AS (VALUES
 ('rss_da.access_runs'::regclass,'da_target'), ('rss_da.credential_runs'::regclass,'da_execution')
), memberships(capability,group_name) AS (VALUES
 ('device','da_access'), ('management','da_identity_runtime'), ('agent','da_command_runtime'),
 ('policy','da_policy_runtime'), ('timeline','mdm_access'), ('management','mdm_identity_runtime'),
 ('agent','mdm_command_runtime'), ('host_policy','mdm_policy_runtime')
), active AS (
 SELECT DISTINCT capability FROM memberships JOIN pg_roles ON rolname=group_name
 WHERE pg_has_role(current_user,oid,'USAGE')
 AND (group_name NOT LIKE 'mdm_%' OR to_regnamespace('mdm_access') IS NOT NULL)
), rights(marker,capability,reads,inserts,updates,columns) AS (VALUES
 ('da_target','device',3,0,1,ARRAY['state','result','da_journal']),
 ('da_target','management',3,1,0,ARRAY[]::text[]),
 ('da_target','agent',2,2,2,ARRAY['state','result','gateway_accepted']),
 ('da_target','policy',2,2,2,ARRAY['state','result']),
 ('da_target','host_policy',2,0,0,ARRAY[]::text[]),
 ('da_target','timeline',3,0,0,ARRAY[]::text[]),
 ('da_execution','device',3,0,1,ARRAY['state','result','da_received_at','da_permit_until','da_escrow_digest']),
 ('da_execution','management',1,1,1,ARRAY['state']),
 ('da_execution','agent',2,2,2,ARRAY['state','result','source_objects','gateway_accepted']),
 ('da_execution','policy',2,2,2,ARRAY['state','result','source_objects']),
 ('da_execution','host_policy',2,2,2,ARRAY['state','result','source_objects']),
 ('da_execution','timeline',3,0,0,ARRAY[]::text[])
), granted AS (
 SELECT * FROM rights JOIN active USING(capability)
), expected AS (
 SELECT relation,marker,bit_or(reads) AS reads,bit_or(inserts) AS inserts,bit_or(updates) AS updates
 FROM tasks JOIN granted USING(marker) GROUP BY relation,marker
), predicates AS (
 SELECT t.*,p.polcmd,p.polpermissive,pg_get_expr(p.polqual,p.polrelid) AS using_expr,
        pg_get_expr(coalesce(p.polwithcheck,p.polqual),p.polrelid) AS check_expr
 FROM tasks t JOIN pg_policy p ON p.polrelid=t.relation
 WHERE 0::oid=ANY(p.polroles) OR EXISTS (
   SELECT FROM pg_roles r WHERE r.oid=ANY(p.polroles) AND pg_has_role(current_user,r.oid,'USAGE'))
), scopes AS (
 SELECT relation,operation,bit_or(CASE
   WHEN NOT polpermissive THEN 4
   WHEN expr=tenant THEN 3
   WHEN expr=format('(%s AND (%I IS NULL))',tenant,marker) THEN 2
   WHEN expr=format('(%s AND (%I IS NOT NULL))',tenant,marker) THEN 1
   ELSE 4 END) AS lanes
 FROM predicates CROSS JOIN (VALUES
  ('(tenant_id = (NULLIF(current_setting(''rss.tenant_id''::text, true), ''''::text))::uuid)')) bound(tenant)
 CROSS JOIN LATERAL (VALUES ('r','select',using_expr),('a','insert',check_expr),
   ('w','update_using',using_expr),('w','update_check',check_expr)) op(cmd,operation,expr)
 WHERE polcmd::text IN ('*',cmd) GROUP BY relation,operation
)
SELECT EXISTS(SELECT FROM active WHERE capability=$1)
 AND NOT EXISTS(SELECT FROM expected e
   WHERE NOT row_security_active(e.relation) OR NOT has_table_privilege(current_user,e.relation,'SELECT')
   OR has_table_privilege(current_user,e.relation,'DELETE,TRUNCATE,REFERENCES,TRIGGER')
   OR has_any_column_privilege(current_user,e.relation,'REFERENCES')
   OR has_table_privilege(current_user,e.relation,'INSERT')<>(e.inserts<>0)
   OR has_any_column_privilege(current_user,e.relation,'INSERT')<>(e.inserts<>0)
   OR EXISTS(SELECT FROM pg_attribute a WHERE a.attrelid=e.relation AND a.attnum>0 AND NOT a.attisdropped
     AND has_column_privilege(current_user,e.relation,a.attnum,'UPDATE')<>EXISTS(
       SELECT FROM granted g WHERE g.marker=e.marker AND a.attname::text=ANY(g.columns)))
   OR EXISTS(SELECT FROM (VALUES ('select',e.reads),('insert',e.inserts),
       ('update_using',e.updates),('update_check',e.updates)) op(operation,lanes)
     LEFT JOIN scopes s ON s.relation=e.relation AND s.operation=op.operation
     WHERE coalesce(s.lanes,0)<>op.lanes))
