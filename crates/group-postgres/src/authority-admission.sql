-- Only authorization/fencing kernels; bodies come directly from their owner's installation SQL.
WITH expected(signature,language,result,definer,returns_set,volatility,names,config,body,roles) AS (VALUES
 ('mdm_group.decision_history(uuid,uuid)', 'sql', 'record', false, true, 's', ARRAY['t','wanted','object_kind','object_id','run_id','base_calculation','decision','bytes']::text[], NULL::text[], $7::text, ARRAY['mdm_group_runtime','mdm_scope_runtime','mdm_policy_runtime']::text[]),
 ('mdm_group.input_candidate_groups(uuid[],uuid[])', 'plpgsql', 'uuid', true, true, 's', ARRAY['p_groups','p_devices']::text[], ARRAY['search_path=pg_catalog']::text[], $6::text, ARRAY['mdm_group_runtime']::text[]),
 ('mdm_group.group_current(uuid)', 'sql', 'boolean', true, false, 'v', ARRAY['p_group']::text[], ARRAY['search_path=pg_catalog']::text[], $1::text, ARRAY['mdm_access','mdm_inventory_runtime','mdm_scope_runtime','mdm_policy_runtime','mdm_group_runtime','mdm_command_runtime','mdm_owner']::text[]),
 ('mdm_group.lock_reference_target(uuid)', 'plpgsql', 'mdm_group.groups', true, true, 'v', ARRAY['p_group']::text[], ARRAY['search_path=pg_catalog']::text[], $2::text, ARRAY['mdm_group_runtime','mdm_owner']::text[]),
 ('mdm_group.scope_dependencies(uuid)', 'sql', 'uuid', true, true, 's', ARRAY['p_group']::text[], ARRAY['search_path=pg_catalog']::text[], $3::text, ARRAY['mdm_owner','da_owner']::text[]),
 ('mdm_group.lock_scope_dependencies(uuid[])', 'sql', 'void', true, false, 'v', ARRAY['p_groups']::text[], ARRAY['search_path=pg_catalog']::text[], $4::text, ARRAY['mdm_group_runtime','mdm_scope_runtime','mdm_policy_runtime','mdm_owner','da_owner']::text[]),
 ('mdm_group.scope_source(uuid)', 'sql', 'record', true, true, 's', ARRAY['p_group','id','deleted','definition_version']::text[], ARRAY['search_path=pg_catalog']::text[], $5::text, ARRAY['mdm_owner','da_owner']::text[])
)
SELECT e.signature FROM expected e
LEFT JOIN pg_proc p ON p.oid=to_regprocedure(e.signature)
LEFT JOIN pg_language l ON l.oid=p.prolang
LEFT JOIN pg_roles r ON r.oid=p.proowner
WHERE p.oid IS NULL OR l.lanname<>e.language OR p.prorettype<>to_regtype(e.result)
 OR p.prokind<>'f' OR p.prosecdef<>e.definer OR p.proretset<>e.returns_set
 OR p.provolatile::text<>e.volatility OR p.proleakproof OR p.prosrc<>e.body
 OR coalesce(p.proargnames,ARRAY[]::text[]) IS DISTINCT FROM e.names OR p.proconfig IS DISTINCT FROM e.config
 OR r.oid<>(SELECT relowner FROM pg_class WHERE oid='mdm_group.groups'::regclass) OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole
 OR (e.signature='mdm_group.decision_history(uuid,uuid)' AND (
     p.proisstrict OR pg_get_function_result(p.oid)<>'TABLE(object_kind smallint, object_id uuid, run_id uuid, base_calculation bigint, decision text, bytes integer)'
     OR EXISTS(SELECT FROM unnest(e.roles) required(role) WHERE NOT has_function_privilege(required.role,p.oid,'EXECUTE'))))
 OR pg_has_role(current_user,r.oid,'MEMBER')
 OR EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
 WHERE a.grantee=0 OR (a.grantee<>p.proowner AND (a.is_grantable OR a.privilege_type<>'EXECUTE' OR NOT pg_get_userbyid(a.grantee)=ANY(e.roles))))
ORDER BY e.signature LIMIT 1
