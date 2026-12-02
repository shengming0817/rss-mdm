CREATE TABLE public.trial_arrays (tenant uuid, version text, first_ordinal bigint, items bigint CHECK(items BETWEEN 1 AND 128), bind_bytes bigint CHECK(bind_bytes <= 1048576 OR items = 1));
GRANT INSERT ON public.trial_arrays TO mdm_runtime, mdm_inventory_runtime;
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
