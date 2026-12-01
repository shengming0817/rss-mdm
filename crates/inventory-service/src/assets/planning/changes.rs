//! Keyset readers over two tenant-bound committed cuts.
//! ref: PostgreSQL src/backend/utils/adt/xid8funcs.c (REL_17_6)
use super::*;

impl SnapshotReader {
    /// A delta can only inherit a baseline whose visible transactions remain visible.
    pub async fn covers_cut_in(&self, tx: &mut PgTransaction<'_>, from: &AssetCut, to: &AssetCut) -> Result<bool> {
        self.check_in(tx,from)?;
        self.check_in(tx,to)?;
        let from = from.to_json();
        let to = to.to_json();
        Ok(tx.with_connection(move |c| Box::pin(async move {
            sqlx::query_scalar("WITH a AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($1)),
                b AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($2))
                SELECT a.epoch=ANY(b.ancestors) OR (a.epoch=b.epoch AND pg_snapshot_xmax(a.visibility)<=pg_snapshot_xmax(b.visibility)
                AND NOT EXISTS(SELECT FROM pg_snapshot_xip(b.visibility) x WHERE pg_visible_in_snapshot(x,a.visibility))) FROM a,b")
                .bind(from).bind(to).fetch_one(c).await
        })).await?)
    }

    /// A changed root definition invalidates all objects of a rule that reads that root.
    pub async fn catalog_changed_in(&self, tx: &mut PgTransaction<'_>, from: &AssetCut, to: &AssetCut, roots: &[String]) -> Result<bool> {
        self.check_in(tx,from)?;
        self.check_in(tx,to)?;
        if roots.is_empty() { return Ok(false); }
        let (tenant,from,to,roots) = (tx.tenant_id().to_string(),from.to_json(),to.to_json(),roots.to_vec());
        Ok(tx.with_connection(move |c| Box::pin(async move {
            sqlx::query_scalar("WITH a AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($2)),
                b AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($3))
                SELECT EXISTS(SELECT FROM mdm.asset_changes x WHERE x.tenant_id=$1::uuid AND x.kind='catalog' AND x.fields && $4
                AND (SELECT mdm.asset_context_contains(epoch,visibility,ancestors,x.source_epoch,x.writer_xid) FROM b)
                AND NOT (SELECT mdm.asset_context_contains(epoch,visibility,ancestors,x.source_epoch,x.writer_xid) FROM a))")
                .bind(tenant).bind(from).bind(to).bind(roots).fetch_one(c).await
        })).await?)
    }

    /// Distinct changed endpoint keys, independent of their existence in the target cut.
    pub async fn changed_devices_in(&self, tx: &mut PgTransaction<'_>, from: &AssetCut, to: &AssetCut,
        roots: &[String], after: Option<rss_mdm_agent_wire::DeviceId>, limit: usize) -> Result<Vec<rss_mdm_agent_wire::DeviceId>> {
        self.check_in(tx,from)?;
        self.check_in(tx,to)?;
        if !(1..=1024).contains(&limit) { return Err(Error::Malformed.into()); }
        let (tenant,from,to,roots) = (tx.tenant_id().to_string(),from.to_json(),to.to_json(),roots.to_vec());
        Ok(tx.with_connection(move |c| Box::pin(async move {
            sqlx::query_scalar("WITH a AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($2)),
                b AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($3))
                SELECT DISTINCT (x.identity->>'device')::uuid AS device FROM mdm.asset_changes x
                WHERE x.tenant_id=$1::uuid AND x.identity->>'device' IS NOT NULL
                AND (x.identity->>'device')::uuid > $5 AND (x.kind IN ('device','source','credential') OR x.fields && $4)
                AND (SELECT mdm.asset_context_contains(epoch,visibility,ancestors,x.source_epoch,x.writer_xid) FROM b)
                AND NOT (SELECT mdm.asset_context_contains(epoch,visibility,ancestors,x.source_epoch,x.writer_xid) FROM a)
                ORDER BY device LIMIT $6")
                .bind(tenant).bind(from).bind(to).bind(roots).bind(after.map_or(Uuid::nil(), |d| d.into_uuid()))
                .bind(limit as i64).fetch_all(c).await
        })).await?)
    }
}
