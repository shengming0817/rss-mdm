WITH tables AS (
 SELECT c.* FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='mdm_software_composition' AND c.relkind='r'
)
SELECT
 (SELECT array_agg(relname::text ORDER BY relname)=ARRAY['authorities','bindings','projections','slots','subjects','targets','withdrawals'] FROM tables)
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='mdm_software_composition' AND c.relkind NOT IN('r','i'))
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname='mdm_software_composition' AND p.proname<>'work_scopes')
 AND NOT EXISTS(SELECT 1 FROM tables t WHERE NOT t.relrowsecurity OR NOT t.relforcerowsecurity
 OR (SELECT count(*) FROM pg_policy WHERE polrelid=t.oid AND (polroles=ARRAY[0::oid] OR EXISTS(SELECT 1 FROM unnest(polroles) r WHERE pg_has_role(current_user,r,'MEMBER'))))<>1
 OR NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=t.oid AND polname='tenant' AND polcmd='*' AND polpermissive AND polroles=ARRAY[0::oid]
 AND lower(replace(regexp_replace(pg_get_expr(polqual,polrelid),'[[:space:]()]','','g'),'::text',''))='tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid'
 AND lower(replace(regexp_replace(pg_get_expr(polwithcheck,polrelid),'[[:space:]()]','','g'),'::text',''))='tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid'))
 AND NOT EXISTS(SELECT FROM (VALUES ('mdm_software.sources'),('mdm_software.versions'),
 ('mdm_software.materials'),('mdm_content.manifests'),('mdm_content.settings')) required(relation)
 LEFT JOIN pg_class c ON c.oid=to_regclass(required.relation)
 WHERE c.oid IS NULL OR NOT c.relrowsecurity OR NOT c.relforcerowsecurity)
