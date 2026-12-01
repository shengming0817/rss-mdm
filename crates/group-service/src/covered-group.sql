WITH lower_cut AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($2)),
upper_cut AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($3))
SELECT EXISTS(
 SELECT FROM lower_cut k CROSS JOIN LATERAL mdm.asset_change_ranges(k.epoch,k.visibility,k.ancestors) r
 CROSS JOIN upper_cut u
 CROSS JOIN LATERAL (
  SELECT FROM mdm.asset_changes e WHERE e.tenant_id=$1::uuid AND e.source_epoch=r.event_epoch
  AND e.writer_xid BETWEEN r.lo AND CASE WHEN r.event_epoch=u.epoch
       THEN least(r.hi,pg_snapshot_xmax(u.visibility)) ELSE r.hi END
   AND NOT mdm.asset_context_contains(k.epoch,k.visibility,k.ancestors,e.source_epoch,e.writer_xid)
   AND mdm.asset_context_contains(u.epoch,u.visibility,u.ancestors,e.source_epoch,e.writer_xid)
   AND (e.kind IN ('device','source','credential') OR EXISTS(
     SELECT FROM mdm_assets.group_fields f
     WHERE f.tenant_id=e.tenant_id AND f.group_id=$4::uuid AND f.field=ANY(e.fields)))
  LIMIT 1
 ) dirty WHERE r.event_epoch=u.epoch OR r.event_epoch=ANY(u.ancestors)
)
