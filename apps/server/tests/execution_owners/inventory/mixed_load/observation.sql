-- Private T2 database. The row trigger runs after PostgreSQL has locked the
-- conflicting tuple, before the UPDATE and array writes. Its xmin is the writer xid.
CREATE EXTENSION IF NOT EXISTS pg_walinspect;
CREATE TABLE public.trial_hold (batch text PRIMARY KEY);
CREATE TABLE public.trial_fields (batch text, row_key jsonb, locked_at timestamptz, began timestamptz);
CREATE TABLE public.trial_arrays (tenant uuid, version text, first_ordinal bigint, items bigint CHECK(items BETWEEN 1 AND 128), bind_bytes bigint CHECK(bind_bytes <= 1048576 OR items = 1));
GRANT SELECT, UPDATE ON public.trial_hold TO mdm_runtime;
GRANT INSERT ON public.trial_fields, public.trial_arrays TO mdm_runtime;
CREATE FUNCTION public.observe_field_lock() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO public.trial_fields VALUES (NEW.batch_id,
    jsonb_build_array(NEW.tenant_id, NEW.journal, NEW.generation, NEW.scope, NEW.field, NEW.field_scope), clock_timestamp(), transaction_timestamp());
  PERFORM 1 FROM public.trial_hold WHERE batch = NEW.batch_id FOR SHARE;
  RETURN NEW;
END $$;
CREATE TRIGGER observe_field BEFORE UPDATE ON mdm.inventory FOR EACH ROW
  WHEN (NEW.field = 'custom.load.payload') EXECUTE FUNCTION public.observe_field_lock();
CREATE FUNCTION public.observe_array_bind() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  -- Five parameter lengths, text tenant/version, three PG binary array headers.
  -- Each item has three length words and two bigint values alongside its payload.
  INSERT INTO public.trial_arrays
    SELECT tenant_id, version, min(ordinal), count(*), 5*4+36+octet_length(version)+3*20
      + sum(3*4+2*8+octet_length(payload))
    FROM inserted GROUP BY tenant_id, version;
  RETURN NULL;
END $$;
CREATE TRIGGER observe_array AFTER INSERT ON mdm.array_items
  REFERENCING NEW TABLE AS inserted FOR EACH STATEMENT EXECUTE FUNCTION public.observe_array_bind();
