-- Installation checks the schema and the grants it supplies. A deployment LOGIN
-- can inherit any combination of the business roles.
WITH required(schema_name, table_names) AS (VALUES
    ('mdm_content', ARRAY['bindings','generations','manifests','migrations','objects','pins','settings','uploads']),
    ('mdm_publication', ARRAY['operations']),
    ('mdm_resource', ARRAY['aggregates','artifact_refs','field_refs','immutable','profile_refs','requests']),
    ('mdm_software', ARRAY['materials','sources','versions']),
    ('mdm_software_composition', ARRAY['authorities','bindings','projections','slots','subjects','targets','withdrawals']),
    ('mdm_software_release', ARRAY['aggregates','immutable','requests'])
), tables AS (
    SELECT schema_name, t.name, to_regclass(format('%I.%I',schema_name,t.name)) AS oid,
           CASE WHEN schema_name='mdm_software_composition' AND t.name IN ('targets','withdrawals','subjects','projections') THEN 'mdm_owner'
                WHEN schema_name='mdm_content' AND t.name='settings' THEN 'mdm_tenant_registry' END AS discovery_role
    FROM required CROSS JOIN LATERAL unnest(table_names) t(name)
), invalid_policy AS (
    SELECT t.* FROM tables t LEFT JOIN pg_class c ON c.oid=t.oid
    WHERE c.oid IS NULL OR c.relkind<>'r' OR NOT c.relrowsecurity OR NOT c.relforcerowsecurity
       OR (SELECT count(*) FROM pg_policy WHERE polrelid=t.oid) <> 1 + (t.discovery_role IS NOT NULL)::int
       OR NOT EXISTS (
           SELECT FROM pg_policy p WHERE p.polrelid=t.oid AND p.polname='tenant' AND p.polcmd='*'
             AND p.polpermissive AND p.polroles=ARRAY[0::oid]
             AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)
             AND lower(replace(regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g'),'::text',''))
                 = 'tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid'
       )
       OR (t.discovery_role IS NOT NULL AND NOT EXISTS (
           SELECT FROM pg_policy p WHERE p.polrelid=t.oid AND p.polname=CASE t.discovery_role WHEN 'mdm_owner' THEN 'work_discovery' ELSE 'registry_bound_tenants' END
             AND p.polcmd='r' AND p.polpermissive AND p.polroles=ARRAY[t.discovery_role::regrole::oid]
             AND pg_get_expr(p.polqual,p.polrelid)='true' AND p.polwithcheck IS NULL
       ))
), keys(schema_name,name,columns) AS (
    SELECT s, name, columns FROM unnest(ARRAY['mdm_resource','mdm_software_release']) s
    CROSS JOIN (VALUES ('aggregates','tenant_id, id'),('immutable','tenant_id, owner, kind, key'),('requests','tenant_id, id')) k(name,columns)
    UNION ALL VALUES
      ('mdm_publication','operations','tenant_id, actor, id'),
      ('mdm_resource','artifact_refs','tenant_id, owner, version, sha256, length'),
      ('mdm_resource','field_refs','tenant_id, owner, version, field'),
      ('mdm_resource','profile_refs','tenant_id, owner, version, target, target_version')
), table_grants AS (
    SELECT t.schema_name,t.name,g.capability,unnest(g.actions) AS action
    FROM tables t JOIN (VALUES
        ('mdm_software_driver','mdm_software_composition',ARRAY['SELECT','INSERT']),
        ('mdm_software_driver','mdm_software_release',ARRAY['SELECT','INSERT']),
        ('mdm_software_driver','mdm_software',ARRAY['SELECT']),
        ('mdm_content_runtime','mdm_content',ARRAY['SELECT']),
        ('mdm_software_runtime','mdm_publication',ARRAY['SELECT','INSERT'])
    ) g(capability,schema_name,actions) USING(schema_name)
    UNION ALL
    SELECT schema_name,name,'mdm_content_runtime',unnest(CASE
        WHEN name IN ('uploads','manifests','objects','pins') THEN ARRAY['INSERT','UPDATE','DELETE']
        ELSE ARRAY['INSERT'] END)
    FROM tables WHERE schema_name='mdm_content' AND name<>'migrations'
    UNION ALL
    SELECT 'mdm_resource',name,'mdm_software_driver','SELECT'
    FROM unnest(ARRAY['aggregates','immutable']) name
    UNION ALL VALUES
        ('mdm_software','versions','mdm_software_driver','INSERT'),
        ('mdm_software','materials','mdm_software_driver','INSERT'),
        ('mdm_software_composition','projections','mdm_software_driver','DELETE')
), column_grants AS (
    SELECT schema_name,name,capability,action,unnest(columns) AS col
    FROM (VALUES
        ('mdm_content','settings','mdm_tenant_registry','SELECT',ARRAY['tenant_id']),
        ('mdm_resource','artifact_refs','mdm_content_runtime','SELECT',ARRAY['tenant_id','sha256','archived']),
        ('mdm_software','versions','mdm_software_driver','UPDATE',ARRAY['lifecycle']),
        ('mdm_software_release','aggregates','mdm_software_driver','UPDATE',ARRAY['revision','document','digest','directory']),
        ('mdm_software_composition','authorities','mdm_software_driver','UPDATE',ARRAY['record']),
        ('mdm_software_composition','slots','mdm_software_driver','UPDATE',ARRAY['operation','cursor']),
        ('mdm_software_composition','targets','mdm_software_driver','UPDATE',ARRAY['attempted','acknowledged','call_generation']),
        ('mdm_software_composition','withdrawals','mdm_software_driver','UPDATE',ARRAY['complete']),
        ('mdm_software_composition','projections','mdm_software_driver','UPDATE',ARRAY['publication'])
    ) g(schema_name,name,capability,action,columns)
), failures(issue) AS (
    SELECT format('tenant policy: %I.%I',schema_name,name) FROM invalid_policy
    UNION ALL
    SELECT format('primary key: %I.%I',schema_name,name) FROM keys k
    WHERE NOT EXISTS (SELECT FROM pg_constraint p WHERE p.conrelid=to_regclass(format('%I.%I',schema_name,name))
                      AND p.contype='p' AND p.convalidated AND pg_get_constraintdef(p.oid)='PRIMARY KEY ('||k.columns||')')
    UNION ALL
    SELECT format('directory column: %I.aggregates',schema_name) FROM tables t
    WHERE t.name='aggregates' AND NOT EXISTS (SELECT FROM pg_attribute a WHERE a.attrelid=t.oid
              AND a.attname='directory' AND a.atttypid='jsonb'::regtype AND a.attnotnull AND NOT a.attisdropped)
    UNION ALL
    SELECT format('%I needs USAGE on %I',g.capability,g.schema_name)
    FROM (SELECT capability,schema_name FROM table_grants UNION SELECT capability,schema_name FROM column_grants) g
    LEFT JOIN pg_roles r ON r.rolname=g.capability LEFT JOIN pg_namespace n ON n.nspname=g.schema_name
    WHERE has_schema_privilege(r.oid,n.oid,'USAGE') IS NOT TRUE
    UNION ALL
    SELECT format('%I needs %s on %I.%I',g.capability,g.action,g.schema_name,g.name)
    FROM table_grants g JOIN tables t USING(schema_name,name) LEFT JOIN pg_roles r ON r.rolname=g.capability
    WHERE has_table_privilege(r.oid,t.oid,g.action) IS NOT TRUE
    UNION ALL
    SELECT format('%I needs %s on %I.%I.%I',g.capability,g.action,g.schema_name,g.name,g.col)
    FROM column_grants g JOIN tables t USING(schema_name,name) LEFT JOIN pg_roles r ON r.rolname=g.capability
    LEFT JOIN pg_attribute a ON a.attrelid=t.oid AND a.attname=g.col AND a.attnum>0 AND NOT a.attisdropped
    WHERE has_column_privilege(r.oid,t.oid,a.attnum,g.action) IS NOT TRUE
    UNION ALL
    SELECT 'mdm_software_driver needs a row lock on mdm_resource.aggregates'
    FROM tables t LEFT JOIN pg_roles r ON r.rolname='mdm_software_driver'
    WHERE t.schema_name='mdm_resource' AND t.name='aggregates'
      AND has_any_column_privilege(r.oid,t.oid,'UPDATE') IS NOT TRUE
)
SELECT issue FROM failures LIMIT 1
