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
           schema_name='mdm_software_composition' AND t.name IN ('targets','withdrawals','subjects','projections') AS discovery
    FROM required CROSS JOIN LATERAL unnest(table_names) t(name)
), invalid_policy AS (
    SELECT t.* FROM tables t LEFT JOIN pg_class c ON c.oid=t.oid
    WHERE c.oid IS NULL OR c.relkind<>'r' OR NOT c.relrowsecurity OR NOT c.relforcerowsecurity
       OR (SELECT count(*) FROM pg_policy WHERE polrelid=t.oid) <> 1 + t.discovery::int
       OR NOT EXISTS (
           SELECT FROM pg_policy p WHERE p.polrelid=t.oid AND p.polname='tenant' AND p.polcmd='*'
             AND p.polpermissive AND p.polroles=ARRAY[0::oid]
             AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)
             AND lower(replace(regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g'),'::text',''))
                 = 'tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid'
       )
       OR (t.discovery AND NOT EXISTS (
           SELECT FROM pg_policy p WHERE p.polrelid=t.oid AND p.polname='work_discovery'
             AND p.polcmd='r' AND p.polpermissive AND p.polroles=ARRAY['mdm_owner'::regrole::oid]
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
    SELECT 'publication receipt grant' WHERE NOT has_table_privilege('mdm_software_runtime','mdm_publication.operations','SELECT')
                                          OR NOT has_table_privilege('mdm_software_runtime','mdm_publication.operations','INSERT')
    UNION ALL
    SELECT 'content reference read grant' FROM unnest(ARRAY['tenant_id','sha256','archived']) col
    WHERE NOT has_column_privilege('mdm_content_runtime','mdm_resource.artifact_refs',col,'SELECT')
)
SELECT issue FROM failures LIMIT 1
