WITH a AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($1)),
                b AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($2))
                SELECT a.epoch=ANY(b.ancestors) OR (a.epoch=b.epoch AND pg_snapshot_xmax(a.visibility)<=pg_snapshot_xmax(b.visibility)
                AND NOT EXISTS(SELECT FROM pg_snapshot_xip(b.visibility) x WHERE pg_visible_in_snapshot(x,a.visibility))) FROM a,b
