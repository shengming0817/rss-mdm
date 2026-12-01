-- Privileged kernels: exact bodies come from the corresponding owner's installation SQL.
WITH expected(signature,language,result,definer,returns_set,volatility,names,config,body) AS (VALUES
 ('mdm_planning.configuration_device_key(uuid)','sql','text',false,false,'i',ARRAY['p_device']::text[],ARRAY['search_path=pg_catalog']::text[],$1::text),
 ('mdm_planning.configuration_windows_pending_operations(uuid,uuid)','sql','record',true,true,'v',ARRAY['p_device','p_after','id','device','input_context','request','authority']::text[],ARRAY['search_path=pg_catalog']::text[],$2::text)
)
SELECT e.signature FROM expected e
LEFT JOIN pg_proc p ON p.oid=to_regprocedure(e.signature)
LEFT JOIN pg_language l ON l.oid=p.prolang
LEFT JOIN pg_roles r ON r.oid=p.proowner
WHERE p.oid IS NULL OR l.lanname<>e.language OR p.prorettype<>to_regtype(e.result)
 OR p.prokind<>'f' OR p.prosecdef<>e.definer OR p.proretset<>e.returns_set
 OR p.provolatile::text<>e.volatility OR p.proleakproof OR p.prosrc<>e.body
 OR coalesce(p.proargnames,ARRAY[]::text[]) IS DISTINCT FROM e.names OR p.proconfig IS DISTINCT FROM e.config
 OR p.proowner<>(SELECT nspowner FROM pg_namespace WHERE oid=p.pronamespace)
 OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole
ORDER BY e.signature LIMIT 1
