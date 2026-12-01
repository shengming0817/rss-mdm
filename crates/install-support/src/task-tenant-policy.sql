WITH owned AS (
    SELECT c.* FROM unnest($1::text[]) t(name)
    LEFT JOIN pg_class c ON c.oid=to_regclass(t.name)
)
SELECT current_setting('transaction_isolation')='read committed' AND NOT EXISTS (
    SELECT FROM owned c WHERE c.oid IS NULL OR c.relkind<>'r'
    OR NOT c.relrowsecurity OR NOT c.relforcerowsecurity OR NOT row_security_active(c.oid)
    OR NOT EXISTS (
        SELECT FROM pg_policy p WHERE p.polrelid=c.oid AND p.polname='tenant'
        AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
        AND lower(replace(regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g'),'::text','')) =
            'tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid'
        AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)
    )
    OR EXISTS (
        SELECT FROM pg_policy p WHERE p.polrelid=c.oid AND p.polpermissive AND p.polname<>'tenant'
        AND (0::oid=ANY(p.polroles) OR EXISTS(
            SELECT FROM pg_roles r WHERE r.oid=ANY(p.polroles) AND pg_has_role(current_user,r.oid,'USAGE')
        ))
    )
)
