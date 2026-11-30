-- Host-owned immutable tenant cursor secret; Access is the sole runtime writer.
WITH target AS (
 SELECT * FROM pg_class WHERE oid=to_regclass('public.mdm_cursor_keys')
)
SELECT (SELECT count(*)=1 AND bool_and(relkind='r' AND relpersistence='p'
  AND relrowsecurity AND relforcerowsecurity AND pg_get_userbyid(relowner)='mdm_owner') FROM target)
 AND (SELECT count(*)=2 AND bool_and(attnotnull AND
  ((attname='tenant_id' AND atttypid='uuid'::regtype) OR (attname='secret' AND atttypid='bytea'::regtype)))
  FROM pg_attribute WHERE attrelid='public.mdm_cursor_keys'::regclass AND attnum>0 AND NOT attisdropped)
 AND EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='public.mdm_cursor_keys'::regclass
  AND contype='c' AND convalidated AND pg_get_constraintdef(oid)='CHECK ((octet_length(secret) = 32))')
 AND EXISTS(SELECT 1 FROM pg_index i WHERE i.indrelid='public.mdm_cursor_keys'::regclass
  AND i.indisprimary AND i.indisunique AND i.indisvalid AND i.indisready AND i.indimmediate
  AND i.indpred IS NULL AND i.indexprs IS NULL
  AND (SELECT array_agg(a.attname::text ORDER BY k.ordinality)
   FROM unnest(i.indkey::smallint[]) WITH ORDINALITY k(num,ordinality)
   JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.num
   WHERE k.ordinality<=i.indnkeyatts)=ARRAY['tenant_id'])
 AND (SELECT count(*)=1 AND bool_and(polname='tenant' AND polcmd='*' AND polpermissive AND polroles=ARRAY[0::oid]
  AND lower(replace(regexp_replace(pg_get_expr(polqual,polrelid),'[[:space:]()]','','g'),'::text',''))='tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid'
  AND pg_get_expr(polqual,polrelid)=pg_get_expr(polwithcheck,polrelid))
  FROM pg_policy WHERE polrelid='public.mdm_cursor_keys'::regclass)
 AND NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.mdm_cursor_keys'::regclass AND NOT tgisinternal)
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite WHERE ev_class='public.mdm_cursor_keys'::regclass)
