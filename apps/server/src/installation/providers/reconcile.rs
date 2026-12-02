//! 部署进程消费领域待办；运行服务不持有供应方管理员凭据。
use super::storage::{self, Trust};
use crate::installation::{Error, Result, install::Input};
use rss_mdm_content_service::connections;
use rss_request_context::TenantId;
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

async fn scope(c: &mut PgConnection, tenant: Uuid) -> Result<()> {
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(tenant.to_string())
        .execute(c)
        .await
        .map_err(|_| Error::Storage)?;
    Ok(())
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub installation: Input,
    pub tenant: Uuid,
}
/// Explicit tenant material maintenance using the installation's shared keys and original owners.
pub async fn run(request: Request) -> Result<()> {
    let input = &request.installation;
    if request.tenant.is_nil() {
        return Err(Error::Input);
    }
    let root = crate::installation::local::Journal::open(&input.directory)?;
    let config: crate::config::Config =
        serde_json::from_value(crate::installation::runtime_files::current(&root)?)
            .map_err(|_| Error::Corrupt)?;
    let mut c = PgConnection::connect_with(
        &input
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
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM public.mdm_tenants WHERE tenant_id=$1 AND NOT deleted AND tenant_id<>(SELECT management_tenant_id FROM public.mdm_installation))")
        .bind(request.tenant).fetch_one(&mut c).await.map_err(|_|Error::Storage)?;
    if !exists {
        return Err(Error::Input);
    }
    wns_tenant(&config, &mut c, request.tenant).await?;
    super::mail::qualify_tenant(input, &config, &mut c, request.tenant).await?;
    super::webhook::qualify_tenant(&config, &mut c, request.tenant).await?;
    c.close().await.map_err(|_| Error::Storage)
}

pub(crate) const SCAN_CONNECTIONS: u32 = 2;
const TENANT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(75);

/// One fair pass from the existing installation maintenance container. No provider is needed at startup.
pub async fn storage_connections(input: Input) -> Result<()> {
    let root = crate::installation::local::Journal::open(&input.directory)?;
    let config: crate::config::Config =
        serde_json::from_value(crate::installation::runtime_files::requested(&root)?)
            .map_err(|_| Error::Corrupt)?;
    // Waiting for work and contacting a provider must not hold the installation replay lock.
    drop(root);
    let path = input.directory.join("s3-trust/origins.json");
    let trusts: Vec<Trust> = if path.try_exists().map_err(|_| Error::Storage)? {
        crate::config::load(&path).map_err(|_| Error::Input)?
    } else {
        Vec::new()
    };
    let options = input
        .database("mdm_owner")?
        .options()
        .map_err(|_| Error::Input)?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(SCAN_CONNECTIONS)
        .acquire_timeout(std::time::Duration::from_secs(6))
        .connect_with(options.options([("lock_timeout", "2000"), ("statement_timeout", "6000")]))
        .await
        .map_err(|_| Error::Storage)?;
    let mut wake = sqlx::postgres::PgListener::connect_with(&pool)
        .await
        .map_err(|_| Error::Storage)?;
    wake.listen("mdm_work").await.map_err(|_| Error::Storage)?;
    let mut c = pool.acquire().await.map_err(|_| Error::Storage)?;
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
    // Each pass is finite. Attempt times rotate slow candidates behind untouched tenants.
    let tenants = pending_storage_tenants(&mut c).await?;
    let deadline =
        rss_request_context::Clock::now(&crate::lifecycle::RuntimeTimer) + TENANT_TIMEOUT * 2;
    for tenant in tenants {
        if rss_request_context::Clock::now(&crate::lifecycle::RuntimeTimer) >= deadline {
            break;
        }
        let cutoff = deadline
            .min(rss_request_context::Clock::now(&crate::lifecycle::RuntimeTimer) + TENANT_TIMEOUT);
        match tokio::time::timeout_at(
            cutoff.into(),
            storage_tenant(&input, &config, &mut c, tenant, &trusts),
        )
        .await
        {
            Ok(Ok(())) => (),
            Ok(Err(error)) => eprintln!("S3 tenant maintenance failed for {tenant}: {error}"),
            Err(_) => eprintln!("S3 tenant maintenance timed out for {tenant}"),
        }
    }
    drop(c);
    // LISTEN precedes discovery, so a registration during the scan wakes the next pass.
    // The timeout also recovers missed notifications and transient provider failures.
    let notified = async {
        loop {
            if wake.recv().await.map_err(|_| Error::Storage)?.payload() == "storage_connections" {
                return Ok(());
            }
        }
    };
    let result = tokio::time::timeout(std::time::Duration::from_secs(30), notified)
        .await
        .unwrap_or(Ok(()));
    drop(wake);
    pool.close().await;
    result
}
/// A history entry remains readable and can be an explicit migration target.
/// Only the current connection head may consume the automatic maintenance page.
pub(crate) async fn pending_storage_tenants(c: &mut PgConnection) -> Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT v.tenant_id FROM mdm_content_connections.heads h JOIN mdm_content_connections.versions v USING(tenant_id,revision) JOIN public.mdm_tenants t USING(tenant_id)
         WHERE NOT t.deleted AND NOT v.revoked AND (v.state='pending' OR
           v.failure_reason IN ('activation_pending','activation_unconfirmed','activation_waiting_for_maintenance') OR
           (v.failure_reason='migration_required' AND v.expires_at<=extract(epoch FROM clock_timestamp())))
         ORDER BY v.attempted_at NULLS FIRST,v.tenant_id,v.revision LIMIT 8")
        .fetch_all(c).await.map_err(|_| Error::Storage)
}

async fn storage_tenant(
    input: &Input,
    config: &crate::config::Config,
    c: &mut PgConnection,
    tenant: Uuid,
    trusts: &[Trust],
) -> Result<()> {
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    scope(&mut tx, tenant).await?;
    sqlx::query("UPDATE mdm_content_connections.versions v SET attempted_at=clock_timestamp(),
          state=CASE WHEN expires_at<=extract(epoch FROM clock_timestamp()) THEN 'rejected' ELSE state END,
          failure_reason=CASE WHEN expires_at<=extract(epoch FROM clock_timestamp()) THEN 'credentials_expired' ELSE failure_reason END
          FROM mdm_content_connections.heads h WHERE h.tenant_id=$1 AND h.tenant_id=v.tenant_id AND h.revision=v.revision AND v.state='qualified' AND v.failure_reason IS NOT NULL")
        .bind(tenant).execute(&mut *tx).await.map_err(|_| Error::Storage)?;
    let operations: Vec<Uuid> = sqlx::query_scalar("SELECT v.operation_id FROM mdm_content_connections.versions v JOIN mdm_content_connections.heads h USING(tenant_id,revision) WHERE v.tenant_id=$1 AND v.state='pending' AND NOT v.revoked").bind(tenant).fetch_all(&mut *tx).await.map_err(|_| Error::Storage)?;
    tx.commit().await.map_err(|_| Error::Storage)?;
    let protection = config.native_protector().map_err(|_| Error::Corrupt)?;
    for operation in operations {
        if !storage_attempt(c, tenant, operation).await? {
            continue;
        }
        if let Err(error) =
            storage_operation(input, c, tenant, operation, protection.as_ref(), trusts).await
        {
            storage_failure(c, tenant, operation, error).await?;
        }
    }

    activate_latest(c, tenant, protection.as_ref(), input, config).await?;

    Ok(())
}

async fn wns_tenant(
    runtime: &crate::config::Config,
    c: &mut PgConnection,
    tenant: Uuid,
) -> Result<()> {
    let key = runtime.native_protector().map_err(|_| Error::Corrupt)?;
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    scope(&mut tx, tenant).await?;
    let revision:Option<i64>=sqlx::query_scalar("SELECT v.revision FROM mdm_wns.versions v JOIN mdm_wns.heads h USING(tenant_id,revision) WHERE v.tenant_id=$1 AND NOT revoked AND qualified_at IS NULL AND (attempted_at IS NULL OR attempted_at<extract(epoch FROM clock_timestamp())-60)").bind(tenant).fetch_optional(&mut *tx).await.map_err(|_|Error::Storage)?;
    let Some(revision) = revision else {
        tx.rollback().await.map_err(|_| Error::Storage)?;
        return Ok(());
    };
    let push = rss_mdm_windows_channel::wns_materials::load(
        &mut tx,
        &tenant.to_string(),
        revision,
        &key,
        crate::clock::monotonic(),
        false,
    )
    .await
    .map_err(|_| Error::Corrupt)?;
    tx.rollback().await.map_err(|_| Error::Storage)?;
    let result = push.validate_credentials().await;
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    scope(&mut tx, tenant).await?;
    if result.is_err() {
        sqlx::query("UPDATE mdm_wns.versions SET attempted_at=floor(extract(epoch FROM clock_timestamp()))::bigint,failure_reason='oauth_validation_failed' WHERE tenant_id=$1 AND revision=$2 AND qualified_at IS NULL").bind(tenant).bind(revision).execute(&mut *tx).await.map_err(|_|Error::Storage)?;
    }
    if result.is_ok() {
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| Error::Storage)?;
        rss_mdm_windows_channel::wns_materials::qualify(
            &mut tx,
            &tenant.to_string(),
            revision,
            now,
        )
        .await
        .map_err(|_| Error::Conflict)?;
    }
    tx.commit().await.map_err(|_| Error::Storage)?;

    Ok(())
}

fn trusted_origin<'a>(trusts: &'a [Trust], endpoint: &str) -> Result<Option<&'a Trust>> {
    let mut matching = trusts.iter().filter(|trust| trust.endpoint == endpoint);
    let selected = matching.next();
    if matching.next().is_some() {
        return Err(Error::Input);
    }
    Ok(selected)
}

async fn storage_operation(
    input: &Input,
    c: &mut PgConnection,
    tenant: Uuid,
    operation: Uuid,
    protection: &rss_mdm_native_protection::Protector,
    trusts: &[Trust],
) -> Result<()> {
    let id = TenantId::parse(&tenant.to_string()).map_err(|_| Error::Corrupt)?;

    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    scope(&mut tx, tenant).await?;
    let pending = connections::pending(&mut tx, id, operation, protection)
        .await
        .map_err(connection_error)?;
    connections::lock_candidate(&mut tx, id, pending.receipt.revision, "pending")
        .await
        .map_err(connection_error)?;
    let target = &pending.receipt.target;
    let Some(trust) = trusted_origin(trusts, &target.endpoint)? else {
        sqlx::query("UPDATE mdm_content_connections.versions SET failure_reason='origin_not_admitted' WHERE tenant_id=$1 AND operation_id=$2 AND state='pending'").bind(tenant).bind(operation).execute(&mut *tx).await.map_err(|_| Error::Storage)?;
        tx.commit().await.map_err(|_| Error::Storage)?;
        return Ok(());
    };
    let metadata = connections::Metadata {
        target: target.clone(),
        private_ca: crate::config::read(&trust.ca_file, 1024 * 1024, false)
            .map_err(|_| Error::Input)?
            .to_vec(),
    };
    reqwest::Certificate::from_pem_bundle(&metadata.private_ca)
        .ok()
        .filter(|roots| !roots.is_empty() && roots.len() <= 16)
        .ok_or(Error::Input)?;
    tx.commit().await.map_err(|_| Error::Storage)?;
    let result = storage::prepare(
        &input.directory,
        target,
        &trust.boundary_verifier,
        &metadata.private_ca,
        tenant,
        operation,
        &pending.credentials,
    )
    .await;
    if crate::config::read(&trust.ca_file, 1024 * 1024, false)
        .map_err(|_| Error::Input)?
        .as_slice()
        != metadata.private_ca
    {
        return Err(Error::Input);
    }
    finish_qualification(
        c,
        id,
        tenant,
        operation,
        pending.receipt.revision,
        &metadata,
        result,
    )
    .await
}

async fn finish_qualification(
    c: &mut PgConnection,
    id: TenantId,
    tenant: Uuid,
    operation: Uuid,
    revision: i64,
    metadata: &connections::Metadata,
    result: Result<i64>,
) -> Result<()> {
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    scope(&mut tx, tenant).await?;
    connections::lock_candidate(&mut tx, id, revision, "pending")
        .await
        .map_err(connection_error)?;
    match result {
        Ok(observed_at) => {
            connections::qualify(&mut tx, id, operation, metadata, observed_at)
                .await
                .map_err(connection_error)?;
        }
        Err(Error::Conflict) => {
            sqlx::query("UPDATE mdm_content_connections.versions SET state='rejected',failure_reason='qualification_rejected' WHERE tenant_id=$1 AND operation_id=$2 AND state='pending'")
                .bind(tenant).bind(operation).execute(&mut *tx).await.map_err(|_| Error::Storage)?;
        }
        Err(_) => {
            sqlx::query("UPDATE mdm_content_connections.versions SET failure_reason='provider_qualification_failed' WHERE tenant_id=$1 AND operation_id=$2 AND state='pending'")
                .bind(tenant).bind(operation).execute(&mut *tx).await.map_err(|_| Error::Storage)?;
        }
    }
    tx.commit().await.map_err(|_| Error::Storage)?;
    Ok(())
}

fn connection_error(error: rss_mdm_content_service::Error) -> Error {
    match error {
        rss_mdm_content_service::Error::Conflict => Error::Conflict,
        rss_mdm_content_service::Error::Configuration
        | rss_mdm_content_service::Error::Malformed => Error::Input,
        rss_mdm_content_service::Error::Metadata | rss_mdm_content_service::Error::Invariant => {
            Error::Corrupt
        }
        _ => Error::Storage,
    }
}
async fn storage_attempt(c: &mut PgConnection, tenant: Uuid, operation: Uuid) -> Result<bool> {
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    scope(&mut tx, tenant).await?;
    let state: Option<String> = sqlx::query_scalar("UPDATE mdm_content_connections.versions SET attempted_at=clock_timestamp(),state=CASE WHEN expires_at<=extract(epoch FROM statement_timestamp()) THEN 'rejected' ELSE state END,failure_reason=CASE WHEN expires_at<=extract(epoch FROM statement_timestamp()) THEN 'credentials_expired' ELSE failure_reason END WHERE tenant_id=$1 AND operation_id=$2 AND state='pending' AND NOT revoked RETURNING state")
        .bind(tenant).bind(operation).fetch_optional(&mut *tx).await.map_err(|_| Error::Storage)?;
    tx.commit().await.map_err(|_| Error::Storage)?;
    Ok(state.as_deref() == Some("pending"))
}
async fn storage_failure(
    c: &mut PgConnection,
    tenant: Uuid,
    operation: Uuid,
    error: Error,
) -> Result<()> {
    let (rejected, reason) = match error {
        Error::Storage | Error::DatabaseAccess(_) => return Err(error),
        Error::Conflict => (true, "qualification_rejected"),
        Error::Corrupt => (false, "credential_material_unavailable"),
        Error::Input | Error::Capacity(_) | Error::MinimumCapacity { .. } => {
            (false, "provider_configuration_unavailable")
        }
        Error::Busy => (false, "operation_busy"),
    };
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    scope(&mut tx, tenant).await?;
    sqlx::query("UPDATE mdm_content_connections.versions SET failure_reason=$3,state=CASE WHEN $4 THEN 'rejected' ELSE state END WHERE tenant_id=$1 AND operation_id=$2 AND state='pending'")
        .bind(tenant).bind(operation).bind(reason).bind(rejected).execute(&mut *tx).await.map_err(|_| Error::Storage)?;
    tx.commit().await.map_err(|_| Error::Storage)
}

async fn activate_latest(
    c: &mut PgConnection,
    tenant: Uuid,
    protection: &rss_mdm_native_protection::Protector,
    input: &Input,
    config: &crate::config::Config,
) -> Result<()> {
    // Qualification and activation have different external failure boundaries. Retry the
    // latest qualified material even when a previous process stopped after qualification.
    let id = TenantId::parse(&tenant.to_string()).map_err(|_| Error::Corrupt)?;
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    scope(&mut tx, tenant).await?;
    let qualified:Option<(i64,i64)>=sqlx::query_as("SELECT v.revision,v.execution_epoch FROM mdm_content_connections.versions v JOIN mdm_content_connections.heads h USING(tenant_id,revision) WHERE tenant_id=$1 AND state='qualified' AND v.failure_reason IS NOT NULL AND NOT revoked AND (expires_at IS NULL OR expires_at>extract(epoch FROM clock_timestamp()))")
        .bind(tenant).fetch_optional(&mut *tx).await.map_err(|_|Error::Storage)?;
    tx.commit().await.map_err(|_| Error::Storage)?;
    if let Some((revision, epoch)) = qualified {
        let result = connections::prepare_activation(
            c,
            id,
            revision,
            protection,
            std::sync::Arc::new(crate::lifecycle::RuntimeTimer),
            config.content.as_ref().is_some_and(|c| c.storage.is_none()),
        )
        .await;
        let reason = match result {
            Ok(connections::Activation::Current) => None,
            Ok(connections::Activation::MigrationRequired) => Some("migration_required"),
            Ok(connections::Activation::WaitingForMaintenance) => {
                Some("activation_waiting_for_maintenance")
            }
            Ok(connections::Activation::Prepared(prepared)) => {
                use crate::installation::content_storage::{Publication, publish};
                use rss_transactional_messaging::fence::{Epoch, ExecutionBinding};
                let binding = ExecutionBinding::new(
                    config
                        .storage_binding
                        .identity()
                        .map_err(|_| Error::Input)?,
                    id,
                    Epoch::new(epoch).map_err(|_| Error::Corrupt)?,
                );
                let operation = prepared.operation;
                publish(
                    config,
                    &input.database("mdm_owner")?,
                    binding,
                    operation,
                    Publication::Connection(prepared),
                )
                .await?;
                return Ok(());
            }
            Err(_) => Some("activation_unconfirmed"),
        };
        let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
        scope(&mut tx, tenant).await?;
        sqlx::query("UPDATE mdm_content_connections.versions SET failure_reason=$3 WHERE tenant_id=$1 AND revision=$2 AND state='qualified' AND failure_reason IS NOT NULL AND failure_reason IS DISTINCT FROM $3 AND revision=(SELECT revision FROM mdm_content_connections.heads WHERE tenant_id=$1)")
            .bind(tenant).bind(revision).bind(reason).execute(&mut *tx).await.map_err(|_|Error::Storage)?;
        tx.commit().await.map_err(|_| Error::Storage)?;
    }

    Ok(())
}
