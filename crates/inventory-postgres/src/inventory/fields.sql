INSERT INTO mdm.inventory AS stored (
    tenant_id, journal, generation, scope, coverage, batch_id, observed_at,
    registration, source, epoch, collection_sequence, field, field_scope,
    received_at, state, value, value_version, last_known, last_known_version,
    last_known_batch, last_known_observed, last_known_received
)
SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
       f.field, f.scope, f.received, f.state, f.value, f.version, f.value, f.version,
       CASE WHEN f.state = 'known' THEN $6::text END,
       CASE WHEN f.state = 'known' THEN $7::bigint END,
       CASE WHEN f.state = 'known' THEN f.received END
FROM unnest($12::text[], $13::text[], $14::bigint[], $15::text[], $16::text[], $17::text[])
     WITH ORDINALITY AS f(field, scope, received, state, value, version, ordinal)
ORDER BY f.ordinal
ON CONFLICT (tenant_id, journal, generation, scope, field, field_scope) DO UPDATE SET
    coverage = excluded.coverage,
    collection_sequence = excluded.collection_sequence,
    batch_id = excluded.batch_id,
    observed_at = excluded.observed_at,
    received_at = excluded.received_at,
    state = excluded.state,
    value = excluded.value,
    value_version = excluded.value_version,
    last_known = CASE WHEN excluded.state = 'known' THEN excluded.last_known ELSE stored.last_known END,
    last_known_version = CASE WHEN excluded.state = 'known' THEN excluded.last_known_version ELSE stored.last_known_version END,
    last_known_batch = CASE WHEN excluded.state = 'known' THEN excluded.last_known_batch ELSE stored.last_known_batch END,
    last_known_observed = CASE WHEN excluded.state = 'known' THEN excluded.last_known_observed ELSE stored.last_known_observed END,
    last_known_received = CASE WHEN excluded.state = 'known' THEN excluded.last_known_received ELSE stored.last_known_received END
WHERE stored.collection_sequence <= excluded.collection_sequence
RETURNING field
