//! Keyset readers over two tenant-bound committed cuts.
//! ref: PostgreSQL src/backend/utils/adt/xid8funcs.c (REL_17_6)
use super::*;

/// A position in the frozen event ranges. The transaction number is PostgreSQL xid8 text.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ChangeCursor {
    epoch: Uuid,
    lower: String,
    position: Option<(String, i64)>,
}
/// One bounded scan of owner events. A page may contain no relevant devices and still have a successor.
pub struct ChangedDevices {
    pub devices: Vec<rss_mdm_agent_wire::DeviceId>,
    pub next: Option<ChangeCursor>,
}

impl SnapshotReader {
    /// A delta can only inherit a baseline whose visible transactions remain visible.
    pub async fn covers_cut_in(
        &self,
        tx: &mut PgTransaction<'_>,
        from: &AssetCut,
        to: &AssetCut,
    ) -> Result<bool> {
        self.check_in(tx, from)?;
        self.check_in(tx, to)?;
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
    pub async fn catalog_changed_in(
        &self,
        tx: &mut PgTransaction<'_>,
        from: &AssetCut,
        to: &AssetCut,
        roots: &[String],
    ) -> Result<bool> {
        self.check_in(tx, from)?;
        self.check_in(tx, to)?;
        if roots.is_empty() {
            return Ok(false);
        }
        let (tenant, from, to, roots) = (
            tx.tenant_id().to_string(),
            from.to_json(),
            to.to_json(),
            roots.to_vec(),
        );
        Ok(tx
            .with_connection(move |c| {
                Box::pin(async move {
                    sqlx::query_scalar(concat!(include_str!("change-ranges.sql"), include_str!("change-window.sql"),
                "SELECT EXISTS(SELECT FROM window_events WHERE kind='catalog' AND fields && $4)"))
                .bind(tenant).bind(from).bind(to).bind(roots).fetch_one(c).await
                })
            })
            .await?)
    }

    /// Time can invalidate personnel evidence even when neither cut gains an asset event.
    pub async fn personnel_expiry_in(
        &self,
        tx: &mut PgTransaction<'_>,
        cut: &AssetCut,
        roots: &[String],
        first: i64,
        second: i64,
    ) -> Result<bool> {
        self.check_in(tx, cut)?;
        let (tenant, cut, roots) = (tx.tenant_id().to_string(), cut.to_json(), roots.to_vec());
        Ok(tx.with_connection(move |c| Box::pin(async move {
            sqlx::query_scalar("SELECT EXISTS(SELECT FROM mdm_assets.personnel_history h
                WHERE h.tenant_id=$1::uuid AND h.field=ANY($3) AND h.valid_until>$4 AND h.valid_until<=$5
                AND mdm.asset_visible($2,h.revision) AND h.value IS NOT NULL AND NOT EXISTS(
                SELECT FROM mdm_assets.personnel_history n WHERE (n.tenant_id,n.device,n.field)=(h.tenant_id,h.device,h.field)
                AND n.revision>h.revision AND mdm.asset_visible($2,n.revision)))")
                .bind(tenant).bind(cut).bind(roots).bind(first.min(second)).bind(first.max(second)).fetch_one(c).await
        })).await?)
    }

    /// Scan at most one page of events, including repeated devices and unrelated fields.
    /// The caller durably deduplicates the returned keys across pages.
    pub async fn changed_devices_in(
        &self,
        tx: &mut PgTransaction<'_>,
        from: &AssetCut,
        to: &AssetCut,
        roots: &[String],
        after: Option<ChangeCursor>,
        limit: usize,
    ) -> Result<ChangedDevices> {
        self.check_in(tx, from)?;
        self.check_in(tx, to)?;
        if !(1..=1024).contains(&limit) {
            return Err(Error::Malformed.into());
        }
        let (tenant, from, to, roots) = (
            tx.tenant_id().to_string(),
            from.to_json(),
            to.to_json(),
            roots.to_vec(),
        );
        let (epoch, lower, position) = after
            .map(|c| (Some(c.epoch), Some(c.lower), c.position))
            .unwrap_or_default();
        let (writer, revision) = position.unzip();
        let result = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    sqlx::query_as::<
                        _,
                        (
                            Uuid,
                            String,
                            Option<String>,
                            Option<i64>,
                            i64,
                            bool,
                            Vec<Uuid>,
                        ),
                    >(concat!(
                        include_str!("change-ranges.sql"),
                        include_str!("changed-devices.sql")
                    ))
                    .bind(tenant)
                    .bind(from)
                    .bind(to)
                    .bind(roots)
                    .bind(epoch)
                    .bind(lower)
                    .bind(writer)
                    .bind(revision)
                    .bind(limit as i64)
                    .fetch_optional(c)
                    .await
                })
            })
            .await?;
        let Some((epoch, lower, writer, revision, count, later, keys)) = result else {
            return Ok(ChangedDevices {
                devices: vec![],
                next: None,
            });
        };
        let full = count == limit as i64;
        let next = (full || later).then(|| ChangeCursor {
            epoch,
            lower,
            position: if full { writer.zip(revision) } else { None },
        });
        Ok(ChangedDevices {
            devices: keys
                .into_iter()
                .map(crate::database::device_id)
                .collect::<std::result::Result<_, _>>()?,
            next,
        })
    }
}
