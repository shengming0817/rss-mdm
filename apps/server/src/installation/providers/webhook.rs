//! Real bounded HTTPS receiver confirmation. Ordinary HTTP callers cannot manufacture qualification.
use super::reconcile::scope;
use crate::installation::{Error, Result, install::Input, local::Journal};
use rss_mdm_webhook_service::materials;
use serde::{Deserialize, Serialize};
use sqlx::{Connection, PgConnection};
use std::time::Duration;
use uuid::Uuid;
async fn probe(attempt: &materials::ConfirmationAttempt<'_>) -> Result<Vec<u8>> {
    let network = attempt.network();
    let mut http = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tls_built_in_root_certs(false)
        .resolve_to_addrs(&network.hostname, &network.addresses)
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(10));
    for der in &network.roots {
        http = http
            .add_root_certificate(reqwest::Certificate::from_der(der).map_err(|_| Error::Input)?);
    }
    let http = http.build().map_err(|_| Error::Input)?;
    let mut response = http
        .post(attempt.endpoint())
        .header("content-type", "application/json")
        .header("webhook-id", attempt.operation_id().to_string())
        .header("webhook-timestamp", attempt.timestamp().to_string())
        .header("webhook-signature", attempt.signature())
        .body(attempt.body().to_vec())
        .send()
        .await
        .map_err(|_| Error::Storage)?;
    if !response.status().is_success() || response.content_length().is_some_and(|n| n > 4096) {
        return Err(Error::Storage);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Storage)? {
        if bytes.len() + chunk.len() > 4096 {
            return Err(Error::Storage);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Export {
    pub installation: Input,
    pub operation_id: Uuid,
    pub tenant: Uuid,
    pub reference: String,
    pub revision: i64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportReceipt {
    pub operation_id: Uuid,
    pub tenant: Uuid,
    pub reference: String,
    pub revision: i64,
    pub key_digest: String,
}
pub async fn export(input: Export) -> Result<ExportReceipt> {
    if input.operation_id.is_nil() {
        return Err(Error::Input);
    }
    let root = Journal::open(&input.installation.directory)?;
    if root
        .load::<Option<Uuid>>("backup-operation.json")?
        .flatten()
        .is_some()
    {
        return Err(Error::Busy);
    }
    let journal = Journal::open(
        &input
            .installation
            .directory
            .join(format!("webhook-delivery-{}", input.operation_id)),
    )?;
    journal.secret(
        "request.json",
        &serde_json::to_vec(&input).map_err(|_| Error::Input)?,
    )?;
    let config: crate::config::Config =
        serde_json::from_value(crate::installation::runtime_files::current(&root)?)
            .map_err(|_| Error::Input)?;
    let tenant = input.tenant;
    let mut c = PgConnection::connect_with(
        &input
            .installation
            .database("mdm_owner")?
            .options()
            .map_err(|_| Error::Input)?,
    )
    .await
    .map_err(|_| Error::Storage)?;
    crate::migration::verify_identity(
        &mut c,
        &crate::migration::Installation {
            instance_id: config.identity.instance_id.clone(),
            target: config.storage_binding.target,
            lineage: config.storage_binding.lineage,
            audit_mode: config.audit.mode(),
        },
    )
    .await
    .map_err(|_| Error::Conflict)?;
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    scope(&mut tx, tenant).await?;
    let protection = config.native_protector().map_err(|_| Error::Corrupt)?;
    let (material, secret) = materials::export(
        &mut tx,
        tenant,
        &input.reference,
        input.revision,
        &protection,
    )
    .await
    .map_err(|_| Error::Conflict)?;
    tx.rollback().await.map_err(|_| Error::Storage)?;
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Delivery<'a> {
        tenant_id: Uuid,
        reference: &'a str,
        revision: i64,
        configuration_sha256: &'a str,
        secret: &'a str,
        confirmation_message: String,
    }
    let delivery = Delivery {
        tenant_id: tenant,
        reference: &material.reference,
        revision: material.revision,
        configuration_sha256: &material.configuration_sha256,
        secret: &secret,
        confirmation_message: String::from_utf8(materials::confirmation_message(tenant, &material))
            .map_err(|_| Error::Corrupt)?,
    };
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&delivery).map_err(|_| Error::Corrupt)?);
    journal.secret("delivery.json", &bytes)?;
    c.close().await.map_err(|_| Error::Storage)?;
    Ok(ExportReceipt {
        operation_id: input.operation_id,
        tenant: input.tenant,
        reference: input.reference,
        revision: input.revision,
        key_digest: material.key_digest,
    })
}

pub(crate) async fn qualify(
    config: &crate::config::Config,
    c: &mut PgConnection,
    tenant: Uuid,
    operation: Uuid,
) -> Result<materials::Observation> {
    let protection = config.native_protector().map_err(|_| Error::Corrupt)?;
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    scope(&mut tx, tenant).await?;
    let material = materials::by_operation(&mut tx, tenant, operation)
        .await
        .map_err(|_| Error::Storage)?
        .ok_or(Error::Input)?;
    let policies = config
        .webhooks
        .compile_for(tenant, &material.network_reference)
        .map_err(|_| Error::Corrupt)?;
    if material.confirmed || material.revoked {
        return Ok(material.observe(tenant, &policies));
    }
    let now = crate::clock::Clock::unix_seconds(&crate::clock::SystemClock)
        .map_err(|_| Error::Storage)?;
    let attempt = materials::begin_confirmation(
        &mut tx,
        tenant,
        &material.reference,
        material.revision,
        &policies,
        now,
        &protection,
    )
    .await
    .map_err(|_| Error::Storage)?;
    tx.commit().await.map_err(|_| Error::Storage)?;
    if let Some(attempt) = attempt {
        let response = probe(&attempt).await;
        let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
        scope(&mut tx, tenant).await?;
        materials::finish_confirmation(
            &mut tx,
            &attempt,
            response.as_ref().ok().map(Vec::as_slice),
            &protection,
        )
        .await
        .map_err(|_| Error::Conflict)?;
        tx.commit().await.map_err(|_| Error::Storage)?;
    }
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    scope(&mut tx, tenant).await?;
    let current = materials::by_operation(&mut tx, tenant, operation)
        .await
        .map_err(|_| Error::Storage)?
        .ok_or(Error::Input)?;
    Ok(current.observe(tenant, &policies))
}
