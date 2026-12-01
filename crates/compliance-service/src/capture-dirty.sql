WITH groups AS MATERIALIZED (
    SELECT * FROM jsonb_to_recordset($2::jsonb) g(id uuid,cut jsonb)
), cuts AS MATERIALIZED (
    SELECT c.cut,k.* FROM (SELECT DISTINCT cut FROM groups) c
    CROSS JOIN LATERAL mdm.asset_cut_context(c.cut) k
)
SELECT g.id FROM groups g JOIN cuts k ON k.cut=g.cut
WHERE EXISTS (
 SELECT FROM mdm.asset_change_ranges(k.epoch,k.visibility,k.ancestors) r
 CROSS JOIN LATERAL (
  SELECT FROM mdm.asset_changes e WHERE e.tenant_id=$1::uuid AND e.source_epoch=r.event_epoch
  AND e.writer_xid BETWEEN r.lo AND r.hi
   AND NOT mdm.asset_context_contains(k.epoch,k.visibility,k.ancestors,e.source_epoch,e.writer_xid)
   AND (e.kind IN ('device','source','credential') OR EXISTS(
     SELECT FROM mdm_assets.group_fields f
     WHERE f.tenant_id=e.tenant_id AND f.group_id=g.id AND f.field=ANY(e.fields)))
  LIMIT 1
 ) dirty
)
