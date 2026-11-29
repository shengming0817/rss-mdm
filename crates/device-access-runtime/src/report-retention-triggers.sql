WITH expected(relation, name, function, flags, columns, deferred) AS (VALUES
 ('rss_da.devices'::regclass,'close_reports','rss_da.close_report_streams()'::regprocedure,17,ARRAY['state'],false),
 ('rss_da.report_history'::regclass,'confirm_report','rss_da.confirm_report_delivery()'::regprocedure,17,ARRAY['delivery_pending'],false),
 ('rss_da.report_reclaim_pages'::regclass,'require_report_reclaim_audit','rss_da.require_reclaim_audit()'::regprocedure,5,ARRAY[]::text[],true)
)
SELECT NOT EXISTS(SELECT FROM expected e WHERE NOT EXISTS(
 SELECT FROM pg_trigger t WHERE t.tgrelid=e.relation AND t.tgname=e.name AND t.tgfoid=e.function
   AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=e.flags AND t.tgnargs=0
   AND ARRAY(SELECT attname::text FROM pg_attribute WHERE attrelid=e.relation AND attnum=ANY(t.tgattr) ORDER BY attnum)=e.columns
   AND (t.tgconstraint<>0)=e.deferred AND t.tgdeferrable=e.deferred AND t.tginitdeferred=e.deferred
   AND (t.tgqual IS NULL)=e.deferred
))
