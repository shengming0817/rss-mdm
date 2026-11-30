-- Only pending receipts take their terminal state from the matching Outbox message.
WITH batch_receipts AS (
 SELECT b.tenant_id,b.id,b.device,b.input_digest,b.received_at,b.first_observed,b.last_observed,
        b.fields,b.quality,b.delivery<>'published' AS unpublished,
        CASE WHEN o.message_id IS NULL THEN b.delivery ELSE 'blocked' END AS delivery
 FROM mdm_telemetry.batches b
 LEFT JOIN rss_transactional_messaging.outbox o
   ON b.delivery='pending' AND o.tenant_id=b.tenant_id AND o.domain='mdm-telemetry'
  AND o.message_id=b.id::text AND o.status IN ('dead_letter','resolved')
)
