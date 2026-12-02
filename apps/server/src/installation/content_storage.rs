//! Explicit installation-owner content maintenance; never an HTTP request's copy loop.
use super::{Error, Result};
use rss_mdm_audit_integration::{AuditIntent, AuditStore, Fact, RequestAudit, budget::AuditBudget};
use rss_mdm_content_service::migration::{self, Phase, Receipt};
use rss_request_context::TenantId;
use serde::Deserialize;
use std::{path::PathBuf, sync::Arc, time::Duration};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub runtime_file: PathBuf,
    pub tenant: uuid::Uuid,
    pub owner_database: crate::config::Database,
    pub operation_id: uuid::Uuid,
}
pub async fn maintain(input: Input) -> Result<Receipt> {
    let config: crate::config::Config =
        crate::config::load(&input.runtime_file).map_err(|_| Error::Input)?;
    if input.owner_database.user != "mdm_owner" || input.operation_id.is_nil() {
        return Err(Error::Input);
    }
    let tenant = TenantId::parse(&input.tenant.to_string()).map_err(|_| Error::Input)?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(6))
        .connect_with(input.owner_database.options().map_err(|_| Error::Input)?)
        .await
        .map_err(|_| Error::Storage)?;
    let result = async {
        let mut c = pool.acquire().await.map_err(|_| Error::Storage)?;
        if !crate::migration::owner_admitted(&mut c)
            .await
            .map_err(|_| Error::Storage)?
        {
            return Err(Error::Input);
        }
        crate::migration::verify_current_manifest(&mut c)
            .await
            .map_err(|_| Error::Conflict)?;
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
        drop(c);
        let source = rss_mdm_content_service::Store::open(
            config.native_protector().map_err(|_| Error::Input)?,
            config.content.as_ref().ok_or(Error::Input)?,
            Arc::new(crate::lifecycle::RuntimeTimer),
            pool.clone(),
        )
        .map_err(|_| Error::Conflict)?;
        let operation = migration::prepare(
            config
                .storage_binding
                .execution(tenant)
                .map_err(|_| Error::Input)?,
            &source,
            input.operation_id,
        )
        .await
        .map_err(|_| Error::Storage)?;
        if operation.blocked_reason.is_some()
            || !matches!(operation.phase, Phase::Ready | Phase::Committed)
        {
            return Ok(operation);
        }
        publish(
            &config,
            &config.access_database,
            config
                .storage_binding
                .execution(tenant)
                .map_err(|_| Error::Input)?,
            input.operation_id,
            Publication::Migration,
        )
        .await?
        .ok_or(Error::Corrupt)
    }
    .await;
    pool.close().await;
    result
}
// Publication runs one source transaction and admits one reader on a separate pool.
pub(crate) const PUBLISH_POOL_LIMIT: u32 = 1;
pub(super) enum Publication {
    Migration,
    Connection(Box<rss_mdm_content_service::connections::PreparedActivation>),
}
pub(super) async fn publish(
    config: &crate::config::Config,
    database: &crate::config::Database,
    binding: rss_transactional_messaging::fence::ExecutionBinding,
    operation: uuid::Uuid,
    publication: Publication,
) -> Result<Option<Receipt>> {
    let tenant = binding.tenant();
    let (action, key_prefix) = match &publication {
        Publication::Migration => ("storage_migration_commit", "storage-migration-commit"),
        Publication::Connection(_) => ("storage_binding_commit", "storage-binding-commit"),
    };
    let runtime = crate::identity::open_runtime(
        database,
        &config.storage_binding.target,
        &config.storage_binding.lineage,
        PUBLISH_POOL_LIMIT,
    )
    .await
    .map_err(|_| Error::Storage)?;
    let audit_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(PUBLISH_POOL_LIMIT)
        .acquire_timeout(Duration::from_secs(6))
        .connect_with(config.access_options().map_err(|_| Error::Input)?)
        .await
        .map_err(|_| Error::Storage)?;
    let result = async {
            let budget = AuditBudget::new(Duration::from_secs(6));
            let audit_store = AuditStore::new(
                audit_pool.clone(),
                config.audit.integrity().map_err(|_| Error::Input)?,
                runtime.clone(),
                binding,
                &budget.control(),
            )
            .await
            .map_err(|_| Error::Storage)?;
            let audit = RequestAudit::new(rss_mdm_audit_integration::Origin::Background,
                rss_mdm_audit_integration::StorageProfile::Mdm,
                binding,
                action,
                AuditIntent::Management,
            );
            audit.identify_service("content-storage-maintenance");
            audit.owned_operation(rss_mdm_audit_integration::operation::OperationOwner::StorageConnection,
                operation,
                action,
                AuditIntent::Management,
            );
            let result = audit_store
                .write(
            audit.binding().map_err(|_|Error::Conflict)?,
                    &budget.source_control(),
                    (&audit_store, &audit, operation, Some(publication)),
                    move |(store, audit, operation, publication), tx| {
                        Box::pin(async move {
                            let operation = *operation;
                            let publication = publication.take().ok_or(rss_mdm_content_service::service::Error::Invariant)?;
                            let (receipt, replayed) = tx
                                .with_connection(move |c| {
                                    Box::pin(async move {
                                        match publication {
                                            Publication::Migration => migration::cutover_on(c,tenant,operation).await.map(|(r,replayed)|(Some(r),replayed)),
                                            Publication::Connection(prepared) => prepared.publish_on(c).await.map(|()|(None,false)),
                                        }.map_err(rss_mdm_content_service::service::Error::from)
                                    })
                                })
                                .await?;
                            if !replayed {
                                let fact = Fact::business(
                                    audit, rss_mdm_audit_integration::operation::OperationOwner::StorageConnection,
                                    &format!("{key_prefix}:{operation}"),
                                    200,
                                    "success",
                                    None,
                                )?;
                                store.append(tx, &fact).await?;
                            }
                            audit.mark_commit_started();
                            Ok::<_, rss_mdm_content_service::service::Error>(receipt)
                        })
                    },
                )
                .await;
            let settled = result.fold(
                |receipt| { audit.mark_committed(); Ok(receipt) },
                |_| Err(Error::Storage),
                |_| { audit.mark_rolled_back(); Err(Error::Conflict) },
                |_| { audit.mark_rollback_failed(); Err(Error::Storage) },
                |_| Err(Error::Storage),
                |_| Err(Error::Storage),
            );
            audit.finalize(settled.as_ref().err().map(|_| rss_mdm_audit_integration::FailureReason::Transaction));
            settled
        }
        .await;
    audit_pool.close().await;
    runtime.close().await;
    result
}
