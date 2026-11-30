WITH required(relation) AS (VALUES
 ('mdm_planning.configuration_claims'),
 ('mdm_planning.configuration_devices'),
 ('mdm_planning.configuration_objects'),
 ('mdm_planning.configuration_operations'),
 ('mdm_planning.configuration_receipts'),
 ('mdm_planning.configuration_recovery'),
 ('mdm_apple.native_commands'),
 ('mdm_windows.native_commands'),
 ('mdm_access.command_authorities'),
 ('mdm_flow.native_protection')
)
SELECT current_setting('transaction_isolation')='read committed'
 AND NOT EXISTS(SELECT FROM required r LEFT JOIN pg_class c ON c.oid=to_regclass(r.relation)
 WHERE c.oid IS NULL OR c.relkind<>'r' OR NOT c.relrowsecurity OR NOT c.relforcerowsecurity
 OR (SELECT count(*) FROM pg_policy WHERE polrelid=c.oid AND polroles && (ARRAY[0::oid] || ARRAY(SELECT oid FROM pg_roles WHERE rolname=current_user OR pg_has_role(current_user,oid,'MEMBER'))))<>1
 OR NOT EXISTS(SELECT FROM pg_policy p WHERE p.polrelid=c.oid AND p.polname='tenant' AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
 AND lower(replace(regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g'),'::text',''))='tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid'
 AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)))
