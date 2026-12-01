-- Product effect and delivery acknowledgement on this worker's actual connection.
WITH assets AS (SELECT 'rss_da.inventory_assets'::regclass AS oid),
     history AS (SELECT 'rss_da.report_history'::regclass AS oid)
SELECT current_user=session_user
  AND NOT EXISTS (SELECT FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication))
  AND NOT pg_has_role(current_user,'da_owner','MEMBER')
  AND has_schema_privilege(current_user,'rss_da','USAGE')
  AND NOT has_schema_privilege(current_user,'rss_da','CREATE')
  AND has_function_privilege(current_user,'rss_da.retire_drained_report()','EXECUTE')
  AND has_table_privilege(current_user,assets.oid,'SELECT') AND has_table_privilege(current_user,assets.oid,'INSERT')
  AND NOT EXISTS (SELECT FROM unnest(ARRAY['sequence','position','received_at','facts']) AS c(col)
                  WHERE NOT has_column_privilege(current_user,assets.oid,c.col,'UPDATE'))
  AND has_table_privilege(current_user,history.oid,'SELECT')
  AND has_column_privilege(current_user,history.oid,'delivery_pending','UPDATE')
  AND (current_user::text=$1 OR (NOT has_any_column_privilege(current_user,history.oid,'INSERT')
                                 AND NOT has_table_privilege(current_user,history.oid,'DELETE')))
  AND NOT has_any_column_privilege(current_user,assets.oid,'REFERENCES')
  AND NOT has_any_column_privilege(current_user,history.oid,'REFERENCES')
  -- No runtime capability may discard all tenants' data or rewrite a committed asset's identity.
  AND NOT has_table_privilege(current_user,assets.oid,'DELETE,TRUNCATE,TRIGGER,MAINTAIN')
  AND NOT has_table_privilege(current_user,history.oid,'TRUNCATE,TRIGGER,MAINTAIN')
  AND NOT EXISTS (SELECT FROM pg_attribute a WHERE a.attnum>0 AND NOT a.attisdropped AND
      ((a.attrelid=assets.oid AND a.attname NOT IN ('sequence','position','received_at','facts'))
       OR (a.attrelid=history.oid AND a.attname<>'delivery_pending'))
      AND has_column_privilege(current_user,a.attrelid,a.attnum,'UPDATE'))
  AND (SELECT relrowsecurity AND relforcerowsecurity AND relowner<>(SELECT oid FROM pg_roles WHERE rolname=current_user) FROM pg_class WHERE oid=assets.oid)
  AND (SELECT count(*)=1 AND bool_and(polcmd='*' AND polpermissive AND polroles=ARRAY[0::oid] AND
    replace(lower(regexp_replace(pg_get_expr(polqual,polrelid),'[[:space:]()]','','g')),'::text','')='tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid'
    AND pg_get_expr(polqual,polrelid)=pg_get_expr(polwithcheck,polrelid)) FROM pg_policy WHERE polrelid=assets.oid)
FROM assets,history
