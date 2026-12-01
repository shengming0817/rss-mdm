-- Probe a bounded number of event identities using the transaction index. For
-- small windows only those events require inspection. Larger windows seek the
-- device index after the last key and stop when the page has enough matches.
, sample AS MATERIALIZED (SELECT revision FROM window_events LIMIT 1025),
  small AS (SELECT count(*)<=1024 AS use_sample FROM sample),
  relevant AS NOT MATERIALIZED (
    SELECT x.revision,x.source_epoch,x.writer_xid,(x.identity->>'device')::uuid AS device
    FROM mdm.asset_changes x WHERE x.tenant_id=$1::uuid
      AND x.identity->>'device' IS NOT NULL AND (x.identity->>'device')::uuid>$5
      AND (x.kind IN ('device','source','credential') OR x.fields && $4 OR
        (x.kind='inventory' AND cardinality(x.fields)=0 AND EXISTS(
          SELECT FROM mdm.inventory_history h WHERE (h.tenant_id,h.revision)=(x.tenant_id,x.revision) AND h.field=ANY($4))))
  )
SELECT DISTINCT device FROM (
 SELECT hit.device FROM sample s CROSS JOIN LATERAL
   (SELECT r.device FROM relevant r WHERE r.revision=s.revision LIMIT 1) hit
 WHERE (SELECT use_sample FROM small)
 UNION ALL
 SELECT page.device FROM a,b,LATERAL (
   SELECT DISTINCT r.device FROM relevant r
   WHERE NOT (SELECT use_sample FROM small)
     AND mdm.asset_context_contains(b.epoch,b.visibility,b.ancestors,r.source_epoch,r.writer_xid)
     AND NOT mdm.asset_context_contains(a.epoch,a.visibility,a.ancestors,r.source_epoch,r.writer_xid)
   ORDER BY r.device LIMIT $6
 ) page
) keys ORDER BY device LIMIT $6
