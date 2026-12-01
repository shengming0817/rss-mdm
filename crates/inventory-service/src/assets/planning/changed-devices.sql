, selected AS MATERIALIZED (
 SELECT * FROM ranges r WHERE $5::uuid IS NULL OR (r.epoch,r.lo)>($5,$6::text::xid8)
 OR ((r.epoch,r.lo)=($5,$6::text::xid8) AND $7::text IS NOT NULL)
 ORDER BY epoch,lo LIMIT 1
), events AS MATERIALIZED (
 SELECT x.* FROM selected r CROSS JOIN LATERAL (
   SELECT e.* FROM mdm.asset_changes e WHERE e.tenant_id=$1::uuid AND e.source_epoch=r.epoch
    AND e.writer_xid BETWEEN r.lo AND r.hi
    AND (e.writer_xid,e.revision) > (
      CASE WHEN (r.epoch,r.lo)=($5,$6::text::xid8) THEN coalesce($7::text::xid8,r.lo) ELSE r.lo END,
      CASE WHEN (r.epoch,r.lo)=($5,$6::text::xid8) THEN coalesce($8::bigint,0) ELSE 0 END)
   ORDER BY e.writer_xid,e.revision LIMIT $9
 ) x
), last_event AS (SELECT writer_xid::text,revision FROM events ORDER BY events.writer_xid DESC,revision DESC LIMIT 1)
SELECT r.epoch,r.lo::text,(SELECT writer_xid FROM last_event),(SELECT revision FROM last_event),
 (SELECT count(*) FROM events),EXISTS(SELECT FROM ranges n WHERE (n.epoch,n.lo)>(r.epoch,r.lo)),
 ARRAY(SELECT DISTINCT (x.identity->>'device')::uuid AS device FROM events x
   WHERE (r.visibility IS NULL OR pg_visible_in_snapshot(x.writer_xid,r.visibility)) AND x.identity->>'device' IS NOT NULL
   AND (x.kind IN ('device','source','credential') OR x.fields && $4 OR
     (x.kind='inventory' AND cardinality(x.fields)=0 AND EXISTS(
       SELECT FROM mdm.inventory_history h WHERE (h.tenant_id,h.revision)=(x.tenant_id,x.revision) AND h.field=ANY($4))))
   ORDER BY device)
FROM selected r
