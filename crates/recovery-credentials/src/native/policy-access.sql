WITH required(relation,col) AS (VALUES
 ('mdm_recovery_tasks.operations','tenant_id'),
 ('mdm_recovery_tasks.operations','id'),
 ('mdm_recovery_tasks.operations','device'),
 ('mdm_recovery_tasks.operations','request'),
 ('mdm_recovery_tasks.operations','input_context')
), relations AS (SELECT DISTINCT relation FROM required)
SELECT NOT EXISTS(SELECT FROM relations r LEFT JOIN pg_class c ON c.oid=to_regclass(r.relation)
  WHERE c.oid IS NULL OR c.relkind<>'r' OR NOT c.relrowsecurity OR NOT c.relforcerowsecurity
   OR (SELECT count(*) FROM pg_policy WHERE polrelid=c.oid AND polroles && (ARRAY[0::oid] || ARRAY(SELECT oid FROM pg_roles WHERE rolname=current_user OR pg_has_role(current_user,oid,'MEMBER'))))<>1
   OR NOT EXISTS(SELECT FROM pg_policy p WHERE p.polrelid=c.oid AND p.polname='tenant' AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
    AND lower(replace(regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g'),'::text',''))='tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid'
    AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)))
 AND NOT EXISTS(SELECT FROM required r LEFT JOIN pg_attribute a ON a.attrelid=to_regclass(r.relation) AND a.attname=r.col AND a.attnum>0 AND NOT a.attisdropped WHERE a.attnum IS NULL)
;
