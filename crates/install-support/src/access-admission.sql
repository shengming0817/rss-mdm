WITH contract AS (
 SELECT DISTINCT * FROM jsonb_to_recordset($2->'tables')
 AS t(schema text, "table" text, delete_policy text, insert_policy text, update_policy text)
), owned AS (
 SELECT t.schema,t."table",c.oid,c.relrowsecurity,c.relforcerowsecurity,t.delete_policy,t.insert_policy,t.update_policy
 FROM contract t JOIN pg_namespace n ON n.nspname=t.schema
 JOIN pg_class c ON c.relnamespace=n.oid AND c.relname=t."table" AND c.relkind='r'
), functions AS (
 SELECT * FROM jsonb_to_recordset($2->'functions') AS f(name text, search_path text, security_definer boolean)
)
SELECT 'missing table '||t.schema||'.'||t."table" FROM contract t WHERE NOT EXISTS(SELECT FROM owned c WHERE c.schema=t.schema AND c."table"=t."table")
UNION ALL SELECT 'RLS '||c.oid::regclass::text FROM owned c WHERE NOT relrowsecurity OR NOT relforcerowsecurity OR NOT row_security_active(oid)
UNION ALL SELECT 'view '||c.oid::regclass::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE c.relkind='v' AND $2->'external_relations' ? (n.nspname||'.'||c.relname)
 AND (NOT coalesce(c.reloptions @> ARRAY['security_barrier=true'],false) OR pg_has_role(current_user,c.relowner,'USAGE'))
UNION ALL SELECT 'function '||f.name FROM functions f WHERE (SELECT count(*) FROM pg_proc p
 JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname||'.'||p.proname=f.name
 AND p.prokind='f' AND (NOT p.prosecdef OR NOT pg_has_role(current_user,p.proowner,'USAGE'))
 AND p.prosecdef=coalesce(f.security_definer,true) AND p.proconfig @> ARRAY[f.search_path])<>1
UNION ALL SELECT 'policy '||c.oid::regclass::text FROM owned c WHERE
  EXISTS(SELECT FROM pg_policy p WHERE p.polrelid=c.oid AND p.polpermissive AND p.polname<>'tenant'
   AND (0::oid=ANY(p.polroles) OR EXISTS(SELECT FROM pg_roles r WHERE r.oid=ANY(p.polroles) AND pg_has_role(current_user,r.oid,'USAGE'))))
  OR
  (SELECT count(*) FROM pg_policy WHERE polrelid=c.oid AND (0::oid=ANY(polroles) OR $1::text::regrole::oid=ANY(polroles)))<>1+(c.delete_policy IS NOT NULL AND c.delete_policy<>'tenant')::int+(c.insert_policy IS NOT NULL)::int+(c.update_policy IS NOT NULL)::int
  OR NOT EXISTS(SELECT 1 FROM pg_policy p WHERE p.polrelid=c.oid AND p.polname='tenant' AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid] AND lower(replace(regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g'),'::text',''))='tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid' AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid))
  OR c.update_policy IS NOT NULL AND NOT pg_has_role(current_user,$1::text::regrole,'USAGE')
  OR c.update_policy IS NOT NULL AND NOT EXISTS(SELECT 1 FROM pg_policy p WHERE p.polrelid=c.oid AND p.polname='targeted_update' AND p.polcmd='w' AND NOT p.polpermissive AND p.polroles=ARRAY[$1::text::regrole::oid] AND lower(regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g'))=c.update_policy AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid))
  OR c.insert_policy IS NOT NULL AND NOT EXISTS(SELECT 1 FROM pg_policy p WHERE p.polrelid=c.oid AND p.polname='insert_only' AND p.polcmd='a' AND NOT p.polpermissive AND p.polroles=ARRAY[0::oid] AND p.polqual IS NULL AND lower(regexp_replace(pg_get_expr(p.polwithcheck,p.polrelid),'[[:space:]()]','','g'))=c.insert_policy)
  OR c.delete_policy IS NOT NULL AND c.delete_policy<>'tenant' AND NOT EXISTS(SELECT 1 FROM pg_policy p WHERE p.polrelid=c.oid AND p.polname='expired_only' AND p.polcmd='d' AND NOT p.polpermissive AND p.polroles=ARRAY[0::oid] AND p.polwithcheck IS NULL AND lower(regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g'))=c.delete_policy)
LIMIT 1
