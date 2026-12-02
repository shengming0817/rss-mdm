-- Private T2 database. The row trigger runs after PostgreSQL has locked the
-- conflicting tuple, before the UPDATE and array writes. Its xmin is the writer xid.
CREATE EXTENSION IF NOT EXISTS pg_walinspect;
CREATE TABLE public.trial_hold (batch text PRIMARY KEY);
CREATE TABLE public.trial_fields (batch text, row_key jsonb, locked_at timestamptz);
GRANT SELECT, UPDATE ON public.trial_hold TO mdm_runtime;
GRANT INSERT ON public.trial_fields TO mdm_runtime;
CREATE FUNCTION public.observe_field_lock() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO public.trial_fields VALUES (NEW.batch_id,
    jsonb_build_array(NEW.tenant_id, NEW.journal, NEW.generation, NEW.scope, NEW.field, NEW.field_scope), clock_timestamp());
  PERFORM 1 FROM public.trial_hold WHERE batch = NEW.batch_id FOR SHARE;
  RETURN NEW;
END $$;
CREATE TRIGGER observe_field BEFORE UPDATE ON mdm.inventory FOR EACH ROW
  WHEN (NEW.field = 'custom.load.payload') EXECUTE FUNCTION public.observe_field_lock();
