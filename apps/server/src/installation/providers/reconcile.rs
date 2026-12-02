//! 部署进程消费领域待办；运行服务不持有供应方管理员凭据。
use super::storage;
use crate::installation::{Error, Result, install::Input, local::Journal};
use rss_mdm_content_service::connections;
use rss_request_context::TenantId;
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

pub(super) async fn scope(c: &mut PgConnection, tenant: Uuid) -> Result<()> {
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(tenant.to_string())
        .execute(c)
        .await
        .map_err(|_| Error::Storage)?;
    Ok(())
}
#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Installation {
    pub(super) directory: std::path::PathBuf,
    owner_database: crate::config::Database,
}

impl Installation {
    pub(super) async fn connect(
        &self,
        root: &Journal,
        tenant: Uuid,
        load: fn(&Journal) -> Result<serde_json::Value>,
    ) -> Result<(crate::config::Config, PgConnection)> {
        if tenant.is_nil() || self.owner_database.user != "mdm_owner" {
            return Err(Error::Input);
        }
        let config = configuration(root, load)?;
        let mut c =
            PgConnection::connect_with(&self.owner_database.options().map_err(|_| Error::Input)?)
                .await
                .map_err(|_| Error::Storage)?;
        verify(&mut c, &config, tenant).await?;
        Ok((config, c))
    }
}

fn configuration(
    root: &Journal,
    load: fn(&Journal) -> Result<serde_json::Value>,
) -> Result<crate::config::Config> {
    for marker in [
        "backup-operation.json",
        "configuration-operation.json",
        "protection-operation.json",
    ] {
        if root.load::<Option<Uuid>>(marker)?.flatten().is_some() {
            return Err(Error::Busy);
        }
    }
    serde_json::from_value(load(root)?).map_err(|_| Error::Corrupt)
}
async fn verify_installation(c: &mut PgConnection, config: &crate::config::Config) -> Result<()> {
    if !crate::migration::owner_admitted(&mut *c)
        .await
        .map_err(|_| Error::Storage)?
    {
        return Err(Error::Input);
    }
    crate::migration::verify_identity(
        &mut *c,
        &crate::migration::Installation {
            instance_id: config.identity.instance_id.clone(),
            target: config.storage_binding.target,
            lineage: config.storage_binding.lineage,
            audit_mode: config.audit.mode(),
        },
    )
    .await
    .map_err(|_| Error::Conflict)?;
    Ok(())
}
async fn verify(c: &mut PgConnection, config: &crate::config::Config, tenant: Uuid) -> Result<()> {
    verify_installation(c, config).await?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM public.mdm_tenants WHERE tenant_id=$1 AND NOT deleted AND tenant_id<>(SELECT management_tenant_id FROM public.mdm_installation))")
            .bind(tenant).fetch_one(&mut *c).await.map_err(|_|Error::Storage)?;
    if !exists {
        return Err(Error::Input);
    }
    Ok(())
}

#[derive(Clone, Copy, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Integration {
    S3,
    Smtp,
    Wns,
    Webhook,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub installation: Installation,
    pub tenant: Uuid,
    pub integration: Integration,
    pub operation_id: Uuid,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    tenant: Uuid,
    integration: Integration,
    operation_id: Uuid,
    revision: i64,
    state: String,
    failure_reason: Option<String>,
}

pub async fn run(request: &Request) -> Result<Receipt> {
    if request.operation_id.is_nil() {
        return Err(Error::Input);
    }
    tokio::time::timeout(TENANT_TIMEOUT, async {
        let root = Journal::open_shared(&request.installation.directory)?;
        let (config, mut c) = request
            .installation
            .connect(
                &root,
                request.tenant,
                crate::installation::runtime_files::current,
            )
            .await?;
        let receipt = execute(request, &config, &mut c).await?;
        c.close().await.map_err(|_| Error::Storage)?;
        Ok(receipt)
    })
    .await
    .map_err(|_| Error::Storage)?
}

pub(crate) fn execute<'a>(
    request: &'a Request,
    config: &'a crate::config::Config,
    c: &'a mut PgConnection,
) -> futures::future::BoxFuture<'a, Result<Receipt>> {
    Box::pin(async move {
        let tenant = request.tenant;
        let operation = request.operation_id;
        let coordinate = serde_json::to_string(&(tenant, request.integration, operation))
            .map_err(|_| Error::Input)?;
        // The dedicated connection owns this lock across the external call and final settlement.
        let locked: bool =
            sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended($1,3451))")
                .bind(coordinate)
                .fetch_one(&mut *c)
                .await
                .map_err(|_| Error::Storage)?;
        if !locked {
            return Err(Error::Busy);
        }
        let query = match request.integration {
            Integration::S3 => {
                Box::pin(storage_material(
                    &request.installation,
                    config,
                    c,
                    tenant,
                    operation,
                ))
                .await?;
                "SELECT revision,CASE WHEN revoked THEN 'revoked' ELSE state END,failure_reason FROM mdm_content_connections.versions WHERE tenant_id=$1 AND operation_id=$2"
            }
            Integration::Smtp => {
                super::mail::qualify(config, c, tenant, operation).await?;
                "SELECT v.revision,CASE WHEN v.state IN('pending','failed') AND v.revision<h.revision THEN 'superseded' ELSE v.state END,v.failure_reason
             FROM mdm_mail.versions v JOIN mdm_mail.heads h USING(tenant_id) WHERE v.tenant_id=$1 AND v.operation_id=$2"
            }
            Integration::Wns => {
                wns(config, c, tenant, operation).await?;
                "SELECT v.revision,CASE WHEN revoked THEN 'revoked' WHEN qualified_at IS NOT NULL THEN 'qualified' WHEN v.revision<h.revision THEN 'superseded' ELSE 'pending' END,failure_reason
             FROM mdm_wns.versions v JOIN mdm_wns.heads h USING(tenant_id) WHERE v.tenant_id=$1 AND v.operation_id=$2"
            }
            Integration::Webhook => {
                super::webhook::qualify(config, c, tenant, operation).await?;
                "SELECT revision,CASE WHEN revoked THEN 'revoked' WHEN confirmed THEN 'confirmed' ELSE 'pending' END,failure_reason FROM mdm_webhook.key_materials WHERE tenant_id=$1 AND operation_id=$2"
            }
        };
        let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
        scope(&mut tx, tenant).await?;
        let (revision, state, failure_reason) = sqlx::query_as(query)
            .bind(tenant)
            .bind(operation)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| Error::Storage)?
            .ok_or(Error::Input)?;
        tx.commit().await.map_err(|_| Error::Storage)?;
        Ok(Receipt {
            tenant,
            integration: request.integration,
            operation_id: operation,
            revision,
            state,
            failure_reason,
        })
    })
}

async fn wns(
    runtime: &crate::config::Config,
    c: &mut PgConnection,
    tenant: Uuid,
    operation: Uuid,
) -> Result<()> {
    let key = runtime.native_protector().map_err(|_| Error::Corrupt)?;
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    scope(&mut tx, tenant).await?;
    let revision:Option<i64>=sqlx::query_scalar("SELECT v.revision FROM mdm_wns.versions v JOIN mdm_wns.heads h USING(tenant_id,revision) WHERE v.tenant_id=$1 AND v.operation_id=$2 AND NOT revoked AND qualified_at IS NULL AND (attempted_at IS NULL OR attempted_at<extract(epoch FROM clock_timestamp())-60)").bind(tenant).bind(operation).fetch_optional(&mut *tx).await.map_err(|_|Error::Storage)?;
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

pub(crate) const SCAN_CONNECTIONS: u32 = 2;
const TENANT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(75);

/// One fair pass from the existing installation maintenance container. No provider is needed at startup.
pub async fn storage_connections(input: Input) -> Result<()> {
    let installation = Installation {
        directory: input.directory.clone(),
        owner_database: input.database("mdm_owner")?,
    };
    let options = installation
        .owner_database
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
    let snapshot = {
        let root = Journal::open_shared(&installation.directory)?;
        configuration(&root, crate::installation::runtime_files::requested)?
    };
    verify_installation(&mut c, &snapshot).await?;
    let operations = pending_storage_operations(&mut c).await?;
    drop(c);
    let deadline =
        rss_request_context::Clock::now(&crate::lifecycle::RuntimeTimer) + TENANT_TIMEOUT * 2;
    for (tenant, operation_id) in operations {
        if rss_request_context::Clock::now(&crate::lifecycle::RuntimeTimer) >= deadline {
            break;
        }
        let cutoff = deadline
            .min(rss_request_context::Clock::now(&crate::lifecycle::RuntimeTimer) + TENANT_TIMEOUT);
        let request = Request {
            installation: installation.clone(),
            tenant,
            operation_id,
            integration: Integration::S3,
        };
        let attempt = async {
            let root = Journal::open_shared(&installation.directory)?;
            let config = configuration(&root, crate::installation::runtime_files::requested)?;
            // Detaching releases the session lock even when the per-operation timeout cancels this future.
            let mut c = pool.acquire().await.map_err(|_| Error::Storage)?.detach();
            verify(&mut c, &config, tenant).await?;
            let receipt = execute(&request, &config, &mut c).await?;
            c.close().await.map_err(|_| Error::Storage)?;
            Ok::<_, Error>(receipt)
        };
        match tokio::time::timeout_at(cutoff.into(), attempt).await {
            Ok(Ok(receipt)) => println!(
                "{}",
                serde_json::to_string(&receipt).expect("public material receipt")
            ),
            Ok(Err(error)) => {
                eprintln!("S3 maintenance failed for {tenant}/{operation_id}: {error}")
            }
            Err(_) => eprintln!("S3 maintenance timed out for {tenant}/{operation_id}"),
        }
    }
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
pub(crate) async fn pending_storage_operations(c: &mut PgConnection) -> Result<Vec<(Uuid, Uuid)>> {
    sqlx::query_as(
        "SELECT v.tenant_id,v.operation_id FROM mdm_content_connections.heads h JOIN mdm_content_connections.versions v USING(tenant_id,revision) JOIN public.mdm_tenants t USING(tenant_id)
         WHERE NOT t.deleted AND NOT v.revoked AND (v.state='pending' OR
           v.failure_reason IN ('activation_pending','activation_unconfirmed','activation_waiting_for_maintenance') OR
           (v.failure_reason='migration_required' AND v.expires_at<=extract(epoch FROM clock_timestamp())))
         ORDER BY v.attempted_at NULLS FIRST,v.tenant_id,v.revision LIMIT 8")
        .fetch_all(c).await.map_err(|_| Error::Storage)
}

async fn storage_material(
    installation: &Installation,
    config: &crate::config::Config,
    c: &mut PgConnection,
    tenant: Uuid,
    operation: Uuid,
) -> Result<()> {
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    scope(&mut tx, tenant).await?;
    sqlx::query("UPDATE mdm_content_connections.versions v SET attempted_at=clock_timestamp(),
        state=CASE WHEN expires_at<=extract(epoch FROM statement_timestamp()) THEN 'rejected' ELSE state END,
        failure_reason=CASE WHEN expires_at<=extract(epoch FROM statement_timestamp()) THEN 'credentials_expired' ELSE failure_reason END
        FROM mdm_content_connections.heads h WHERE h.tenant_id=v.tenant_id AND h.revision=v.revision
        AND v.tenant_id=$1 AND v.operation_id=$2 AND v.state='qualified' AND v.failure_reason IS NOT NULL")
        .bind(tenant).bind(operation).execute(&mut *tx).await.map_err(|_| Error::Storage)?;
    let approved: Option<(sqlx::types::Json<storage::Verifier>,Vec<u8>)>=sqlx::query_as("SELECT verifier,private_ca FROM mdm_content_connections.approved_materials WHERE tenant_id=$1 AND operation_id=$2")
    .bind(tenant).bind(operation).fetch_optional(&mut *tx).await.map_err(|_| Error::Storage)?;
    let Some((sqlx::types::Json(verifier), ca)) = approved else {
        sqlx::query("UPDATE mdm_content_connections.versions v SET failure_reason='profile_unavailable', attempted_at=clock_timestamp()
          WHERE v.tenant_id=$1 AND v.operation_id=$2 AND NOT v.revoked AND v.state IN('qualified','pending')
            AND NOT EXISTS(SELECT FROM mdm_content.settings s JOIN mdm_content.generations g ON g.tenant_id=s.tenant_id AND g.id=s.active_generation
                           WHERE s.tenant_id=v.tenant_id AND (g.descriptor->'value'->'storage'->>'revision')::bigint=v.revision)")
            .bind(tenant).bind(operation).execute(&mut *tx).await.map_err(|_| Error::Storage)?;
        return tx.commit().await.map_err(|_| Error::Storage);
    };
    tx.commit().await.map_err(|_| Error::Storage)?;
    let protection = config.native_protector().map_err(|_| Error::Corrupt)?;
    if storage_attempt(c, tenant, operation).await? {
        let result = storage_operation(
            &installation.directory,
            c,
            tenant,
            operation,
            &verifier,
            &ca,
            &protection,
        )
        .await;
        if let Err(error) = result {
            storage_failure(c, tenant, operation, error).await?;
        }
    }
    activate(
        c,
        tenant,
        operation,
        &protection,
        &installation.owner_database,
        config,
    )
    .await
}

async fn storage_operation(
    directory: &std::path::Path,
    c: &mut PgConnection,
    tenant: Uuid,
    operation: Uuid,
    verifier: &storage::Verifier,
    ca: &[u8],
    protection: &rss_mdm_native_protection::Protector,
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
    let metadata = connections::Metadata {
        target: pending.receipt.target.clone(),
        private_ca: ca.to_vec(),
    };
    tx.commit().await.map_err(|_| Error::Storage)?;
    let result = Box::pin(storage::prepare(
        directory,
        &metadata.target,
        verifier,
        ca,
        tenant,
        operation,
        &pending.credentials,
    ))
    .await;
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

async fn activate(
    c: &mut PgConnection,
    tenant: Uuid,
    operation: Uuid,
    protection: &rss_mdm_native_protection::Protector,
    owner_database: &crate::config::Database,
    config: &crate::config::Config,
) -> Result<()> {
    // Qualification and activation have different external failure boundaries. Retry the
    // latest qualified material even when a previous process stopped after qualification.
    let id = TenantId::parse(&tenant.to_string()).map_err(|_| Error::Corrupt)?;
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    scope(&mut tx, tenant).await?;
    let qualified:Option<(i64,i64)>=sqlx::query_as("SELECT v.revision,v.execution_epoch FROM mdm_content_connections.versions v JOIN mdm_content_connections.heads h USING(tenant_id,revision) WHERE tenant_id=$1 AND operation_id=$2 AND state='qualified' AND v.failure_reason IS NOT NULL AND NOT revoked AND (expires_at IS NULL OR expires_at>extract(epoch FROM clock_timestamp()))")
        .bind(tenant).bind(operation).fetch_optional(&mut *tx).await.map_err(|_|Error::Storage)?;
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
                    owner_database,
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
