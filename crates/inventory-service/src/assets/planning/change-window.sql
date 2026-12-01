-- Indexable, disjoint candidates for visible(to) minus visible(from). A writer
-- still active at the old snapshot may commit behind its xmax. A restored
-- ancestor is completely visible in its descendant, including such late commits.
-- ref: PostgreSQL REL_17_6 src/backend/utils/adt/xid8funcs.c
WITH a AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($2)),
     b AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($3)),
     window_events AS (
 SELECT x.* FROM a,b,mdm.asset_changes x
 WHERE x.tenant_id=$1::uuid AND x.source_epoch=a.epoch
 AND x.writer_xid>=pg_snapshot_xmax(a.visibility)
 AND (a.epoch=ANY(b.ancestors) OR (a.epoch=b.epoch AND x.writer_xid<pg_snapshot_xmax(b.visibility)
      AND pg_visible_in_snapshot(x.writer_xid,b.visibility)))
 UNION ALL
 SELECT x.* FROM a,b,LATERAL pg_snapshot_xip(a.visibility) AS pending(xid),mdm.asset_changes x
 WHERE x.tenant_id=$1::uuid AND x.source_epoch=a.epoch AND x.writer_xid=pending.xid
 AND (a.epoch=ANY(b.ancestors) OR (a.epoch=b.epoch AND pg_visible_in_snapshot(x.writer_xid,b.visibility)))
 UNION ALL
 SELECT x.* FROM a,b,LATERAL unnest(array_append(b.ancestors,b.epoch)) AS introduced(epoch),mdm.asset_changes x
 WHERE introduced.epoch<>a.epoch AND NOT introduced.epoch=ANY(a.ancestors)
 AND x.tenant_id=$1::uuid AND x.source_epoch=introduced.epoch
 AND (introduced.epoch<>b.epoch OR pg_visible_in_snapshot(x.writer_xid,b.visibility))
)
