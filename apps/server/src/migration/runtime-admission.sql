SELECT EXISTS (SELECT FROM pg_class WHERE oid=to_regclass('public.mdm_migrations')
 AND relkind='r' AND relpersistence='p' AND relowner='mdm_owner'::regrole)
