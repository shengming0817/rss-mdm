//! The cold snapshot owns the exact receipt set and settled assets for each protected tenant.
use crate::{Error, Result, config::Installation};
use rss_mdm_device_access_postgres::reports::inventory;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use uuid::Uuid;

pub(super) const FILE: &str = "report-baselines.json";

#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Baseline {
    tenant: Uuid,
    installation: Uuid,
    target: [u8; 16],
    lineage: [u8; 16],
    storage_epoch: i64,
    definition: [u8; 32],
    through: i64,
    receipts_sha256: [u8; 32],
    assets: u64,
    assets_sha256: [u8; 32],
}

pub(super) async fn snapshot(
    c: &mut PgConnection,
    install: &Installation,
) -> Result<Vec<Baseline>> {
    let mut baselines = Vec::new();
    for (tenant, storage_epoch) in install.tenants()? {
        let tenant = Uuid::parse_str(&tenant.to_string()).map_err(|_| Error::Configuration)?;
        let definition: [u8; 32] = Sha256::digest(inventory::INSTALL_SQL).into();
        let checkpoints: Vec<(String,String,Vec<u8>,bool,Option<i64>,Option<i64>)> = sqlx::query_as(
            "SELECT projection_id,generation,definition_identity,replay,start_position,position
             FROM rss_projection.checkpoints WHERE tenant_id=$1 AND source_id='da.observation.v1' LIMIT 2")
            .bind(tenant).fetch_all(&mut *c).await.map_err(|_|Error::Storage)?;
        let through = match checkpoints.as_slice() {
            [] => 0,
            [(id, g, d, false, None, position)]
                if id == "da-inventory"
                    && g == inventory::GENERATION
                    && d.as_slice() == definition =>
            {
                position.unwrap_or(0)
            }
            _ => return Err(Error::Admission),
        };
        let (floor, head) = sqlx::query_as::<_, (i64, i64)>(
            "SELECT expired_through,last_position FROM rss_observation.journals WHERE tenant_id=$1",
        )
        .bind(tenant)
        .fetch_optional(&mut *c)
        .await
        .map_err(|_| Error::Storage)?
        .unwrap_or((0, 0));
        if !(floor..=head).contains(&through) {
            return Err(Error::Admission);
        }

        // Each committed position needs its original dedup identity and fingerprint. Read only
        // headers; the membership proof continues to work after the provider expires raw bytes.
        let mut receipts = Sha256::new();
        let mut after = 0;
        while after < through {
            let rows: Vec<(i64, Vec<u8>, Option<Vec<u8>>)> = sqlx::query_as(
                "SELECT b.log_position,b.fingerprint,r.fingerprint FROM rss_observation.batches b
                 JOIN rss_observation.streams s ON (s.tenant_id,s.scope)=(b.tenant_id,b.scope)
                 LEFT JOIN rss_projection.receipts r ON r.tenant_id=b.tenant_id AND r.source_id='da.observation.v1'
                  AND r.projection_id='da-inventory' AND r.generation=$4 AND r.event_id=encode(b.fingerprint,'hex') AND NOT r.baseline
                 WHERE b.tenant_id=$1 AND b.applicable AND b.log_position>$2 AND b.log_position<=$3
                  AND s.source_id=$5 AND s.dataset_id IN ('status','application') AND s.epoch_id=s.registration_id
                 ORDER BY b.log_position LIMIT 512")
                .bind(tenant).bind(after).bind(through).bind(inventory::GENERATION).bind(install.instance.to_string())
                .fetch_all(&mut *c).await.map_err(|_|Error::Storage)?;
            if rows.is_empty() {
                return Err(Error::Admission);
            }
            for (position, identity, fingerprint) in rows {
                let fingerprint = fingerprint.ok_or(Error::Admission)?;
                if position != after + 1 || identity.len() != 32 || fingerprint.len() != 32 {
                    return Err(Error::Admission);
                }
                receipts.update(position.to_be_bytes());
                receipts.update(identity);
                receipts.update(fingerprint);
                after = position;
            }
        }
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM rss_projection.receipts WHERE tenant_id=$1 AND source_id='da.observation.v1' AND projection_id='da-inventory' AND generation=$2")
            .bind(tenant).bind(inventory::GENERATION).fetch_one(&mut *c).await.map_err(|_|Error::Storage)?;
        if count != through {
            return Err(Error::Admission);
        }
        // Exactly one current asset per observed stream, at its latest settled event.
        let matches: bool = sqlx::query_scalar(include_str!("report-assets.sql"))
            .bind(tenant)
            .bind(through)
            .bind(install.instance)
            .bind(inventory::GENERATION)
            .fetch_one(&mut *c)
            .await
            .map_err(|_| Error::Storage)?;
        if !matches {
            return Err(Error::Admission);
        }
        let mut assets = Sha256::new();
        let mut asset_count = 0;
        after = 0;
        loop {
            let rows:Vec<(i64,Vec<u8>)>=sqlx::query_as(
                "SELECT position,sha256(convert_to(to_jsonb(a)::text,'UTF8')) FROM rss_da.inventory_assets a
                 WHERE tenant_id=$1 AND position>$2 ORDER BY position LIMIT 512")
                .bind(tenant).bind(after).fetch_all(&mut *c).await.map_err(|_|Error::Storage)?;
            if rows.is_empty() {
                break;
            }
            for (position, hash) in rows {
                after = position;
                assets.update(hash);
                asset_count += 1;
            }
        }
        baselines.push(Baseline {
            tenant,
            installation: install.instance,
            target: install.target,
            lineage: install.lineage,
            storage_epoch,
            definition,
            through,
            receipts_sha256: receipts.finalize().into(),
            assets: asset_count,
            assets_sha256: assets.finalize().into(),
        });
    }
    Ok(baselines)
}

pub(super) async fn publish(
    c: &mut PgConnection,
    operation: Uuid,
    digest: &str,
    baselines: &[Baseline],
) -> Result<()> {
    for b in baselines {
        let stored:Option<i64>=sqlx::query_scalar(
            "INSERT INTO rss_da.report_backups AS prior(tenant_id,backup,manifest,installation,target,lineage,storage_epoch,definition,through_position)
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(tenant_id,backup) DO UPDATE SET manifest=excluded.manifest
             WHERE (prior.manifest,prior.installation,prior.target,prior.lineage,prior.storage_epoch,prior.definition,prior.through_position)
               =(excluded.manifest,excluded.installation,excluded.target,excluded.lineage,excluded.storage_epoch,excluded.definition,excluded.through_position)
             RETURNING through_position")
            .bind(b.tenant).bind(operation).bind(digest).bind(b.installation).bind(b.target.as_slice()).bind(b.lineage.as_slice())
            .bind(b.storage_epoch).bind(b.definition.as_slice()).bind(b.through).fetch_optional(&mut *c).await.map_err(|_|Error::Storage)?;
        if stored != Some(b.through) {
            return Err(Error::Admission);
        }
    }
    Ok(())
}
