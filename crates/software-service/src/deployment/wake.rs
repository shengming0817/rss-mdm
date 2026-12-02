use crate::deployment::{Error, transaction::*};
use rss_transactional_messaging_postgres::PgTransaction;
use sha2::{Digest, Sha256};

pub(crate) fn agent_install_key(
    device: &rss_mdm_agent_wire::DeviceId,
    epoch: rss_transactional_messaging::fence::Epoch,
) -> String {
    format!(
        "agent-install:{:x}:{}",
        Sha256::digest(device.to_string().as_bytes()),
        epoch.get()
    )
}

pub(crate) fn agent_install_target(
    entity: &str,
) -> Option<(&str, rss_transactional_messaging::fence::Epoch)> {
    let (digest, number) = entity.strip_prefix("agent-install:")?.split_once(':')?;
    let epoch = rss_transactional_messaging::fence::Epoch::new(number.parse().ok()?).ok()?;
    (digest.len() == 64
        && digest
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        && number == epoch.get().to_string())
    .then_some((digest, epoch))
}

pub async fn wake_native_in(
    reconcile: &rss_reconcile_postgres::PgMessagingStore,
    source: std::sync::Arc<dyn crate::deployment::scope::Sources>,
    tx: &mut PgTransaction<'_>,
    device: &rss_mdm_agent_wire::DeviceId,
) -> Result<()> {
    wake_native_batch_in(reconcile, source, tx, &[device.to_owned()]).await
}

/// Coalesced source changes update only interested devices. All wakes and the
/// caller's input checkpoint use this transaction; RSS remains the wake owner.
pub async fn wake_native_batch_in(
    reconcile: &rss_reconcile_postgres::PgMessagingStore,
    source: std::sync::Arc<dyn crate::deployment::scope::Sources>,
    tx: &mut PgTransaction<'_>,
    devices: &[rss_mdm_agent_wire::DeviceId],
) -> Result<()> {
    let epoch = tx.expected_epoch().get();

    if devices.len() > 1024 {
        return Err(Error::Malformed.into());
    }
    let devices = devices
        .iter()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if devices.is_empty() {
        return Ok(());
    }
    let tenant = tx.tenant_id().to_string();
    let selected = devices.clone();
    let rows = tx.with_connection(move |c| Box::pin(async move {
        sqlx::query_as::<_, (uuid::Uuid,Option<uuid::Uuid>,bool)>("SELECT wanted.device,d.retirement,c.device IS NOT NULL FROM unnest($2::uuid[]) wanted(device) LEFT JOIN mdm_access.devices d ON d.tenant_id=$1::uuid AND d.id=wanted.device LEFT JOIN mdm_software_deployment.agent_install_inputs c ON c.tenant_id=$1::uuid AND c.device=wanted.device AND c.expected_epoch=current_setting('rss.execution_epoch')::bigint ORDER BY wanted.device")
            .bind(tenant).bind(selected.iter().map(|id| id.into_uuid()).collect::<Vec<_>>()).fetch_all(c).await.and_then(|rows| rows.into_iter().map(|(id, retirement, present)| Ok((crate::deployment::database::device_id(id)?, retirement, present))).collect::<std::result::Result<Vec<_>, sqlx::Error>>())
    })).await?;
    let retirements = rows
        .iter()
        .filter_map(|(_, id, _)| *id)
        .collect::<std::collections::BTreeSet<_>>();
    let mut interested = rows
        .iter()
        .filter(|(_, _, present)| *present)
        .map(|(device, _, _)| *device)
        .collect::<std::collections::BTreeSet<_>>();
    let missing = rows
        .iter()
        .filter(|(_, _, present)| !*present)
        .map(|(device, _, _)| *device)
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        let tenant = tx.tenant_id();
        let selected = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    Ok(crate::deployment::sources::candidates::PolicyCandidates {
                        objects: source.clone(),
                    }
                    .native_interests_on(c, tenant, &missing)
                    .await)
                })
            })
            .await?
            .map_err(Error::from)?;
        interested.extend(selected);
    }
    let tenant = tx.tenant_id().to_string();
    let interested = interested.into_iter().collect::<Vec<_>>();
    let expected = interested.len();
    let updated = tx.with_connection(move |c| Box::pin(async move {
        sqlx::query_scalar::<_, uuid::Uuid>("INSERT INTO mdm_software_deployment.agent_install_inputs(tenant_id,device,expected_epoch) SELECT $1::uuid,device,$3 FROM unnest($2::uuid[]) wanted(device) ORDER BY device ON CONFLICT(tenant_id,device,expected_epoch) DO UPDATE SET input_revision=mdm_software_deployment.agent_install_inputs.input_revision+1 RETURNING device")
            .bind(tenant).bind(interested.iter().map(|id| id.into_uuid()).collect::<Vec<_>>()).bind(epoch).fetch_all(c).await.and_then(crate::deployment::database::device_ids)
    })).await?;
    if updated.len() != expected {
        return Err(Error::Conflict.into());
    }
    let mut targets = retirements
        .into_iter()
        .map(|id| format!("retirement:{id}"))
        .chain(
            updated
                .iter()
                .map(|device| agent_install_key(device, tx.expected_epoch())),
        )
        .collect::<Vec<_>>();
    targets.sort();
    for entity in &targets {
        if let Some(id) = entity.strip_prefix("retirement:") {
            let id = uuid::Uuid::parse_str(id).map_err(|_| Error::Malformed)?;
            let tenant = tx.tenant_id().to_string();
            let original: i64 = tx.with_connection(move |c| Box::pin(async move {
                sqlx::query_scalar("SELECT expected_epoch FROM mdm_devices.retirements WHERE tenant_id=$1::uuid AND id=$2").bind(tenant).bind(id).fetch_one(c).await
            })).await?;
            if original < epoch {
                continue;
            }
            if original != epoch {
                return Err(Error::Conflict.into());
            }
        }
        let target =
            rss_reconcile::Target::new(crate::deployment::recovery_scope(tx.tenant_id()), entity)
                .map_err(|_| Error::Malformed)?;
        let resources = crate::deployment::recovery::resources_in(tx, target.entity()).await?;
        reconcile
            .wake_in(tx, &target, &resources, (), |_, _| {
                Box::pin(async { Ok(()) })
            })
            .await?;
    }
    if !targets.is_empty() {
        crate::deployment::worker_wake::notify_in(
            tx,
            crate::deployment::worker_wake::Work::CommandRecovery,
        )
        .await?;
    }
    Ok(())
}
