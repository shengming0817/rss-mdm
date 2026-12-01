, window_events AS (
 SELECT hit.* FROM ranges r CROSS JOIN LATERAL (
   SELECT x.* FROM mdm.asset_changes x WHERE x.tenant_id=$1::uuid AND x.source_epoch=r.epoch AND x.writer_xid BETWEEN r.lo AND r.hi
   AND (r.visibility IS NULL OR pg_visible_in_snapshot(x.writer_xid,r.visibility))
   ORDER BY x.writer_xid,x.revision OFFSET 0
 ) hit
 )
