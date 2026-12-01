-- Immutable associations and narrow cross-owner request/task coordinates only.
WITH expected(name,reads) AS (VALUES
 ('mdm_devices.unmanage_runs',NULL::text[]),
 ('mdm_script.runs',NULL::text[]),
 ('mdm_inventory.collection_tasks',NULL::text[]),
 ('mdm_planning.configuration_operations',NULL::text[]),
 ('mdm_assets.operations',NULL::text[]),
 ('mdm_devices.control_requests',NULL::text[]),
 ('mdm_devices.control_operations',NULL::text[]),
 ('mdm_policy.versions',NULL::text[]),
 ('mdm_software_deployment.operations',NULL::text[]),
 ('mdm_software_deployment.action_runs',NULL::text[]),
 ('mdm_registration_tasks.operations',NULL::text[]),
 ('mdm_registration_tasks.runs',NULL::text[]),
 ('mdm_recovery_tasks.operations',NULL::text[]),
 ('mdm_recovery_tasks.runs',NULL::text[]),
 ('mdm_software_deployment.requests',ARRAY['tenant_id','actor','id','operation']::text[]),
 ('mdm_registration_tasks.requests',ARRAY['tenant_id','actor','id','operation']::text[]),
 ('mdm_recovery_tasks.requests',ARRAY['tenant_id','actor','id','operation']::text[]),
 ('rss_da.access_runs',NULL::text[]),
 ('rss_da.credential_runs',NULL::text[])
), relations AS (
 SELECT c.*,e.reads FROM expected e JOIN pg_class c ON c.oid=to_regclass(e.name)
), source_acls(relid,col,acl) AS (
 SELECT oid,NULL::name,relacl FROM relations
 UNION ALL
 SELECT c.oid,a.attname,a.attacl FROM relations c JOIN pg_attribute a ON a.attrelid=c.oid WHERE a.attacl IS NOT NULL
), source_writes(relid,grantee,privilege,col) AS (VALUES
 -- These are the writer capabilities that overlap Timeline's source reads.
 ('mdm_assets.operations'::regclass,'mdm_inventory_runtime'::regrole,'INSERT',NULL::name),
 ('rss_da.access_runs'::regclass,'mdm_identity_runtime'::regrole,'INSERT',NULL),
 ('rss_da.credential_runs'::regclass,'mdm_identity_runtime'::regrole,'INSERT',NULL),
 ('rss_da.credential_runs'::regclass,'mdm_identity_runtime'::regrole,'UPDATE','state')
), management_read AS (
 SELECT oid FROM pg_policy
 WHERE polrelid=to_regclass('rss_da.credential_runs') AND polname='credential_host_management_read'
 AND NOT polpermissive AND polcmd='r' AND polroles=ARRAY['mdm_identity_runtime'::regrole::oid]
 AND pg_get_expr(polqual,polrelid)=$policy$((da_execution IS NOT NULL) OR pg_has_role(CURRENT_USER, 'mdm_access'::name, 'USAGE'::text))$policy$
)
SELECT (SELECT count(*) FROM relations)=(SELECT count(*) FROM expected)
 AND NOT EXISTS(SELECT 1 FROM relations c WHERE c.relkind<>'r' OR NOT c.relrowsecurity OR NOT c.relforcerowsecurity
  OR NOT row_security_active(c.oid) OR pg_has_role(current_user,c.relowner,'USAGE')
  OR has_table_privilege(current_user,c.oid,'TRUNCATE,REFERENCES,TRIGGER') OR has_any_column_privilege(current_user,c.oid,'REFERENCES')
  OR has_table_privilege('mdm_access',c.oid,'INSERT,UPDATE,DELETE') OR has_any_column_privilege('mdm_access',c.oid,'INSERT,UPDATE')
  OR NOT has_schema_privilege(current_user,c.relnamespace,'USAGE')
  OR CASE WHEN c.reads IS NULL THEN NOT has_table_privilege(current_user,c.oid,'SELECT') ELSE
   has_table_privilege(current_user,c.oid,'SELECT')
   OR (SELECT count(*) FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped AND a.attname::text=ANY(c.reads))<>cardinality(c.reads)
   OR EXISTS(SELECT 1 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
    AND has_column_privilege(current_user,c.oid,a.attnum,'SELECT') IS DISTINCT FROM (a.attname::text=ANY(c.reads))) END)
 AND NOT EXISTS(SELECT FROM source_acls s CROSS JOIN LATERAL aclexplode(s.acl) a
  WHERE a.grantee=0 OR (pg_has_role(current_user,a.grantee,'USAGE') AND
   (a.is_grantable OR (a.privilege_type IN ('INSERT','UPDATE','DELETE')
    AND NOT EXISTS(SELECT FROM source_writes w WHERE (w.relid,w.grantee,w.privilege)=(s.relid,a.grantee,a.privilege_type)
     AND (w.col IS NULL OR w.col=s.col))))))
 AND EXISTS(SELECT FROM management_read)
 AND NOT EXISTS(SELECT 1 FROM relations c WHERE
 EXISTS(SELECT FROM pg_policy p WHERE p.polrelid=c.oid AND p.polname<>'tenant'
  AND p.polcmd IN ('*','r') AND p.oid NOT IN(SELECT oid FROM management_read)
  AND (0::oid=ANY(p.polroles) OR EXISTS(SELECT FROM pg_roles r WHERE r.oid=ANY(p.polroles) AND pg_has_role(current_user,r.oid,'USAGE'))))
 OR NOT EXISTS(SELECT 1 FROM pg_policy p WHERE p.polrelid=c.oid AND p.polname='tenant'
 AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
 AND lower(replace(regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g'),'::text',''))='tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid'
 AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)))
