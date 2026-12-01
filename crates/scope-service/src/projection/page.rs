use super::*;
use crate::channels::targets::{FrozenEvidence, qualification};
use crate::results::SOURCE_ROW_LIMIT;
use crate::transaction::checked_input;
use futures::TryStreamExt;
use rss_mdm_agent_wire::DeviceId;
use rss_mdm_inventory::Channel;
use rss_mdm_inventory_service::objects::DeviceObject;
use rss_mdm_registration_service::device::endpoints::PrimaryRegistration;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const PAGE_SIZE: usize = 64;

struct Target {
    channel: Channel,
    device: DeviceId,
    evidence: FrozenEvidence,
    has_source: bool,
}

impl Target {
    fn observe(&mut self, row: sqlx::postgres::PgRow) -> std::result::Result<(), sqlx::Error> {
        self.has_source = true;
        let source = usize::try_from(row.try_get::<i32, _>("source")?)
            .map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
        let sqlx::types::Json(input): sqlx::types::Json<DeviceObject> = row.try_get("input")?;
        self.evidence.observe(
            source,
            row.try_get::<bool, _>("unknown")? || !input.verified,
        );
        Ok(())
    }
}

impl ScopeProjection {
    pub(super) async fn project(
        &self,
        tx: &mut PgTransaction<'_>,
        run: Uuid,
        frozen: &ScopeInput,
        progress: &sqlx::postgres::PgRow,
    ) -> Result<()> {
        let sql = crate::storage_profile::sql(self.profile());
        let tenant = tx.tenant_id();
        let after_channel: Option<String> = progress.try_get("projection_cursor_channel")?;
        let after: Option<Uuid> = progress.try_get("projection_cursor")?;
        if after_channel.is_some() != after.is_some() {
            return Err(Error::Conflict.into());
        }
        let mut keys = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    sqlx::query_as::<_, (String, Uuid)>(sql.projection_keys)
                        .bind(tenant.to_string())
                        .bind(run)
                        .bind(after_channel)
                        .bind(after)
                        .bind((PAGE_SIZE + 1) as i64)
                        .fetch_all(c)
                        .await
                })
            })
            .await?;
        let mut more = keys.len() > PAGE_SIZE;
        keys.truncate(PAGE_SIZE);

        let mut targets = Vec::with_capacity(keys.len());
        for (name, id) in &keys {
            let channel = match name.as_str() {
                "agent" => Channel::Agent,
                "mdm" => Channel::Mdm,
                _ => return Err(Error::Malformed.into()),
            };
            targets.push(Target {
                channel,
                device: stored(DeviceId::try_from(*id))?,
                evidence: FrozenEvidence::default(),
                has_source: false,
            });
        }
        if !targets.is_empty() {
            let (channels, devices): (Vec<_>, Vec<_>) = keys.into_iter().unzip();
            let complete = tx
                .with_connection_context(&mut targets, move |targets, c| {
                    Box::pin(async move {
                        let mut rows = sqlx::query(sql.projection_sources)
                            .bind(tenant.to_string())
                            .bind(run)
                            .bind(channels)
                            .bind(devices)
                            .bind((SOURCE_ROW_LIMIT + 1) as i64)
                            .fetch(c);
                        let mut count = 0;
                        while let Some(row) = rows.try_next().await? {
                            let index = usize::try_from(row.try_get::<i64, _>("ordinal")? - 1)
                                .map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
                            // The extra row identifies the first target whose evidence is incomplete.
                            if count == SOURCE_ROW_LIMIT {
                                return Ok(index);
                            }
                            count += 1;
                            targets
                                .get_mut(index)
                                .ok_or(sqlx::Error::RowNotFound)?
                                .observe(row)?;
                        }
                        Ok(targets.len())
                    })
                })
                .await?;
            if complete == 0 {
                return Err(Error::Unavailable(Failure::Capacity).into());
            }
            more |= complete < targets.len();
            targets.truncate(complete);
        }
        let next = targets
            .last()
            .map(|t| (t.channel.as_str(), t.device.into_uuid()));
        let mut hashes: BTreeMap<String, String> =
            stored(serde_json::from_value(progress.try_get("channel_hashes")?))?;
        let mut updates = Vec::with_capacity(targets.len());
        for target in targets {
            // The containment join selects this exact (channel, device). Strictly decoded
            // PrimaryRegistration has precisely those two fields, even across duplicate sources.
            if !target.has_source {
                return Err(Error::Unavailable(Failure::Storage).into());
            }
            let identity = PrimaryRegistration {
                channel: target.channel,
                device: target.device,
            };
            let explanation = target
                .evidence
                .explain(tenant, frozen, &target.device)
                .map_err(source_error)?;
            let (matched, pending) = qualification(explanation.as_ref(), 1);
            let channel = target.channel.as_str();
            let hash = hashes.get_mut(channel).ok_or(Error::Malformed)?;
            let bytes = checked_input(serde_json::to_vec(&serde_json::json!([
                target.device,
                matched,
                pending,
                identity
            ])))?;
            let mut digest = Sha256::new();
            digest.update(hash.as_bytes());
            digest.update((bytes.len() as u64).to_be_bytes());
            digest.update(bytes);
            *hash = format!("{:x}", digest.finalize());
            updates.push(serde_json::json!({"channel":channel,"device":target.device,"matched":matched,"pending":pending,"target":identity}));
        }
        let previous: Option<Uuid> = progress.try_get("previous_resolution")?;
        let epoch: i64 = progress.try_get("next_entry")?;
        let hashes = checked_input(serde_json::to_value(hashes))?;
        tx.with_connection(move |c| {
            Box::pin(async move {
                let count = updates.len();
                if count > 0 {
                    let written = sqlx::query(sql.projection_write)
                        .bind(tenant.to_string())
                        .bind(run)
                        .bind(Value::Array(updates))
                        .bind(previous)
                        .bind(epoch)
                        .execute(&mut *c)
                        .await?;
                    if written.rows_affected() != count as u64 {
                        return Err(sqlx::Error::RowNotFound);
                    }
                }
                sqlx::query(sql.projection_progress)
                    .bind(tenant.to_string())
                    .bind(run)
                    .bind(next.as_ref().map(|r| r.0))
                    .bind(next.as_ref().map(|r| r.1))
                    .bind(if more { "project" } else { "ready" })
                    .bind(hashes)
                    .execute(c)
                    .await?;
                Ok(())
            })
        })
        .await?;
        Ok(())
    }
}
