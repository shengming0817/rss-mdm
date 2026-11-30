SELECT current_user=session_user AND current_user='da_observation_maintenance'
 AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
 AND NOT EXISTS(SELECT FROM pg_auth_members WHERE member=r.oid OR roleid=r.oid)
 AND (to_regnamespace('rss_ledger') IS NOT NULL)=$1
 AND has_function_privilege(current_user,'rss_da.approve_report_page(uuid,uuid,text,jsonb,bytea,integer)','EXECUTE')
 AND NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
    WHERE n.nspname IN ('rss_da','rss_observation','rss_projection','rss_audit','rss_ledger')
      AND p.oid<>'rss_da.approve_report_page(uuid,uuid,text,jsonb,bytea,integer)'::regprocedure
      AND has_function_privilege(current_user,p.oid,'EXECUTE'))
 AND NOT EXISTS(SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname IN ('rss_da','rss_observation','rss_projection','rss_audit','rss_ledger') AND c.relkind='r'
      AND (has_any_column_privilege(current_user,c.oid,'SELECT,UPDATE,INSERT') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))
FROM pg_roles r WHERE rolname=current_user
