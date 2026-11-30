WITH latest AS (
    SELECT DISTINCT ON (b.scope) s.object_id,s.registration_id,s.source_id,s.dataset_id,
        b.sequence,b.log_position
    FROM rss_observation.batches b JOIN rss_observation.streams s USING(tenant_id,scope)
    WHERE b.tenant_id=$1 AND b.applicable AND b.log_position<=$2
    ORDER BY b.scope,b.log_position DESC
), assets AS (
    SELECT * FROM rss_da.inventory_assets WHERE tenant_id=$1
)
SELECT NOT EXISTS(
    SELECT FROM latest l FULL JOIN assets a ON l.object_id=a.device::text||':'||a.kind
        AND l.registration_id=a.registration_epoch::text AND l.source_id=a.installation::text AND l.dataset_id=a.kind
    WHERE a.position IS DISTINCT FROM l.log_position OR a.sequence IS DISTINCT FROM l.sequence
       OR a.installation IS DISTINCT FROM $3 OR a.generation IS DISTINCT FROM $4
)
