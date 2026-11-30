WITH required(relation,col) AS (VALUES
 ('mdm_apple.attempts','tenant_id'),
 ('mdm_apple.attempts','operation'),
 ('mdm_apple.attempts','phase'),
 ('mdm_apple.attempts','state'),
 ('mdm_apple.declarations','tenant_id'),
 ('mdm_apple.declarations','operation'),
 ('mdm_apple.declarations','device'),
 ('mdm_apple.declarations','user_key'),
 ('mdm_apple.declarations','owner'),
 ('mdm_apple.declarations','retired_at'),
 ('mdm_apple.declarations','snapshot'),
 ('mdm_apple.profiles','tenant_id'),
 ('mdm_apple.profiles','operation'),
 ('mdm_apple.profiles','device'),
 ('mdm_apple.profiles','user_key'),
 ('mdm_apple.profiles','identifier'),
 ('mdm_apple.profiles','profile'),
 ('mdm_apple.profiles','version'),
 ('mdm_apple.profiles','present'),
 ('mdm_apple.profiles','manifest'),
 ('mdm_apple.profiles','manifest_digest'),
 ('mdm_apple.profiles','manifest_cipher_digest'),
 ('mdm_apple.profiles','dispatched_at'),
 ('mdm_apple.profiles','observed_at'),
 ('mdm_apple.profiles','retired_at')
), relations AS (SELECT DISTINCT relation FROM required)
SELECT NOT EXISTS(SELECT FROM relations r LEFT JOIN pg_class c ON c.oid=to_regclass(r.relation)
  WHERE c.oid IS NULL OR c.relkind<>'r' OR NOT c.relrowsecurity OR NOT c.relforcerowsecurity
   OR (SELECT count(*) FROM pg_policy WHERE polrelid=c.oid AND polroles && (ARRAY[0::oid] || ARRAY(SELECT oid FROM pg_roles WHERE rolname=current_user OR pg_has_role(current_user,oid,'MEMBER'))))<>1
   OR NOT EXISTS(SELECT FROM pg_policy p WHERE p.polrelid=c.oid AND p.polname='tenant' AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
    AND lower(replace(regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g'),'::text',''))='tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid'
    AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)))
 AND NOT EXISTS(SELECT FROM required r LEFT JOIN pg_attribute a ON a.attrelid=to_regclass(r.relation) AND a.attname=r.col AND a.attnum>0 AND NOT a.attisdropped WHERE a.attnum IS NULL)
;
