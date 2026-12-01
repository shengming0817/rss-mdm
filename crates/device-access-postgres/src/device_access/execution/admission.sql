WITH owned(relation) AS(VALUES('rss_da.access_runs'),('rss_da.access_policy_recovery'))
SELECT current_setting('transaction_isolation')='read committed'
 AND NOT EXISTS(SELECT FROM owned o LEFT JOIN pg_class c ON c.oid=to_regclass(o.relation)
 WHERE c.oid IS NULL OR c.relkind<>'r' OR NOT c.relrowsecurity OR NOT c.relforcerowsecurity OR NOT row_security_active(c.oid))
