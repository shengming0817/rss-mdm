-- Run with a deployed business LOGIN; its effective grants can include other product roles.
WITH tasks(relation,marker,updates) AS (VALUES
 ('rss_da.access_runs'::regclass,'da_target',
   CASE $1 WHEN 'device' THEN ARRAY['state','result','da_journal']
           WHEN 'agent' THEN ARRAY['state','result','gateway_accepted'] ELSE ARRAY[]::text[] END),
 ('rss_da.credential_runs'::regclass,'da_execution',
   CASE $1 WHEN 'device' THEN ARRAY['state','result','da_received_at','da_permit_until','da_escrow_digest']
           WHEN 'agent' THEN ARRAY['state','result','source_objects','gateway_accepted'] ELSE ARRAY['state'] END)
), predicates AS (
 SELECT t.*,p.polcmd,
        lower(regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g')) AS reads,
        lower(regexp_replace(pg_get_expr(coalesce(p.polwithcheck,p.polqual),p.polrelid),'[[:space:]()]','','g')) AS writes
 FROM tasks t JOIN pg_policy p ON p.polrelid=t.relation AND p.polpermissive
 WHERE 0::oid=ANY(p.polroles) OR EXISTS(
   SELECT FROM pg_roles r WHERE r.oid=ANY(p.polroles) AND pg_has_role(current_user,r.oid,'USAGE'))
), bounds AS (
 SELECT *, 'tenant_id=nullifcurrent_setting''rss.tenant_id''::text,true,''''::text::uuid' AS tenant
 FROM predicates
)
SELECT NOT EXISTS (
 SELECT FROM tasks t WHERE NOT row_security_active(t.relation)
 OR NOT has_table_privilege(current_user,t.relation,'SELECT')
 OR ($1<>'device' AND NOT has_table_privilege(current_user,t.relation,'INSERT'))
 OR EXISTS(SELECT FROM unnest(t.updates) col WHERE NOT has_column_privilege(current_user,t.relation,col,'UPDATE'))
 OR EXISTS(SELECT FROM bounds b, LATERAL unnest(ARRAY[b.reads,b.writes]) expr
    WHERE b.relation=t.relation AND expr IS NOT NULL
    AND expr NOT IN (b.tenant,b.tenant||'and'||b.marker||'isnull',b.tenant||'and'||b.marker||'isnotnull'))
 OR EXISTS(SELECT FROM (VALUES ('r'),('a'),('w')) op(cmd)
    WHERE (op.cmd='r' OR (op.cmd='a' AND $1<>'device') OR (op.cmd='w' AND cardinality(t.updates)>0))
    AND NOT EXISTS(SELECT FROM bounds b WHERE b.relation=t.relation AND b.polcmd::text IN ('*',op.cmd)
      AND coalesce(b.reads,b.writes) IN (b.tenant,b.tenant||'and'||b.marker||CASE $1 WHEN 'agent' THEN 'isnull' ELSE 'isnotnull' END)))
)
