-- ref: PostgreSQL REL_17_6 src/backend/utils/adt/xid8funcs.c
WITH a AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($2) LIMIT 1),
     b AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($3) LIMIT 1),
     -- The lower epoch gains new writers and formerly in-flight writers. Each
     -- newly introduced epoch contributes its own disjoint range. Only the
     -- current epoch has a snapshot visibility ceiling after a restore.
     ranges(epoch,lo,hi,visibility) AS (
 SELECT a.epoch, pg_snapshot_xmax(a.visibility), CASE WHEN a.epoch=b.epoch THEN pg_snapshot_xmax(b.visibility) ELSE '18446744073709551615'::xid8 END,
        CASE WHEN a.epoch=b.epoch THEN b.visibility END FROM a,b WHERE a.epoch=b.epoch OR a.epoch=ANY(b.ancestors)
 UNION ALL
 SELECT a.epoch,pending.xid,pending.xid,CASE WHEN a.epoch=b.epoch THEN b.visibility END
 FROM a,b,LATERAL pg_snapshot_xip(a.visibility) pending(xid) WHERE a.epoch=b.epoch OR a.epoch=ANY(b.ancestors)
 UNION ALL
 SELECT introduced.epoch,'0'::xid8, CASE WHEN introduced.epoch=b.epoch THEN pg_snapshot_xmax(b.visibility) ELSE '18446744073709551615'::xid8 END,
        CASE WHEN introduced.epoch=b.epoch THEN b.visibility END FROM a,b,LATERAL unnest(array_append(b.ancestors,b.epoch)) introduced(epoch)
 WHERE introduced.epoch<>a.epoch AND NOT introduced.epoch=ANY(a.ancestors)
 )
