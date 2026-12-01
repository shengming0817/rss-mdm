-- Full installation only. These tenant policies describe data access independently
-- of which ordinary login the deployment assigns to each business connection.
WITH required(schema_name, table_names) AS (VALUES
    ('mdm_content', ARRAY['bindings','generations','manifests','migrations','objects','pins','settings','uploads']),
    ('mdm_publication', ARRAY['operations']),
    ('mdm_resource', ARRAY['aggregates','artifact_refs','field_refs','immutable','profile_refs','requests']),
    ('mdm_software', ARRAY['materials','sources','versions']),
    ('mdm_software_composition', ARRAY['authorities','bindings','projections','slots','subjects','targets','withdrawals']),
    ('mdm_software_release', ARRAY['aggregates','immutable','requests'])
)
SELECT NOT EXISTS (
    SELECT FROM required r CROSS JOIN LATERAL unnest(r.table_names) AS t(name)
    LEFT JOIN pg_class c ON c.oid = to_regclass(format('%I.%I', r.schema_name, t.name))
    WHERE c.oid IS NULL OR c.relkind <> 'r' OR NOT c.relrowsecurity OR NOT c.relforcerowsecurity
       OR (SELECT count(*) FROM pg_policy WHERE polrelid = c.oid) <> 1
       OR NOT EXISTS (
           SELECT FROM pg_policy p
           WHERE p.polrelid = c.oid AND p.polname = 'tenant' AND p.polcmd = '*'
             AND p.polpermissive AND p.polroles = ARRAY[0::oid]
             AND pg_get_expr(p.polqual,p.polrelid) = pg_get_expr(p.polwithcheck,p.polrelid)
             AND lower(replace(regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g'),'::text',''))
                 = 'tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid'
       )
)
