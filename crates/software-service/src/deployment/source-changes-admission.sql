WITH expected_columns(name,type,required) AS (VALUES
 ('expected_epoch','bigint',true),('tenant_id','uuid',true),('from_cut','jsonb',false),('to_cut','jsonb',false),('event_after','bigint',true),('page_through','bigint',false),('cursor','uuid',false),
 ('relation_consumed','bigint',true),('relation_watermark','bigint',true),('relation_cursor','bigint',false),
 ('failure','text',false),('failure_generation','bigint',true)
)
SELECT EXISTS(SELECT 1 FROM pg_class c WHERE c.oid=to_regclass('mdm_software_deployment.device_source_dispatch')
 AND c.relkind='r' AND c.relrowsecurity AND c.relforcerowsecurity
 AND (SELECT count(*) FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped)=(SELECT count(*) FROM expected_columns)
 AND NOT EXISTS(SELECT 1 FROM expected_columns e LEFT JOIN pg_attribute a ON a.attrelid=c.oid AND a.attname=e.name AND a.attnum>0 AND NOT a.attisdropped
  WHERE a.attname IS NULL OR a.atttypid<>to_regtype(e.type) OR a.attnotnull<>e.required OR (e.name='cursor' AND a.attcollation<>0))
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='p' AND k.convalidated AND NOT k.condeferrable
  AND k.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=c.oid AND attname='tenant_id')])
 AND (SELECT count(*) FROM pg_policy p WHERE p.polrelid=c.oid AND polroles && (ARRAY[0::oid] || ARRAY(SELECT oid FROM pg_roles WHERE rolname=current_user OR pg_has_role(current_user,oid,'MEMBER'))))=1
 AND EXISTS(SELECT 1 FROM pg_policy p WHERE p.polrelid=c.oid AND p.polname='tenant' AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
  AND lower(replace(regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g'),'::text',''))='tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid'
  AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)))
