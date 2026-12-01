//! Private connection ownership and tenant transaction configuration.
//! Capability admission checks are composed here on the same connection.
//! ref: sqlx v0.9.0 sqlx-core/src/transaction.rs
use crate::{Error, Failure};
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};

use std::time::Duration;
pub(crate) struct Database {
    inventory: std::sync::Arc<rss_mdm_inventory_service::Store>,
    registration: std::sync::Arc<rss_mdm_registration_service::Store>,
    authorization: std::sync::Arc<rss_mdm_authorization_service::Store>,
    pool: PgPool,
    pub(crate) long_operations: std::sync::Arc<tokio::sync::Semaphore>,
}
impl Database {
    pub(crate) fn archive_pool(&self) -> PgPool {
        self.pool.clone()
    }
    pub(crate) fn authorization_store(
        &self,
    ) -> std::sync::Arc<rss_mdm_authorization_service::Store> {
        self.authorization.clone()
    }
    pub(crate) fn apple_store(&self) -> std::sync::Arc<rss_mdm_apple_channel::Store> {
        std::sync::Arc::new(rss_mdm_apple_channel::Store::from_pool(
            self.pool.clone(),
            self.registration.clone(),
            self.authorization.clone(),
        ))
    }
    pub(crate) fn windows_store(&self) -> std::sync::Arc<rss_mdm_windows_channel::Store> {
        std::sync::Arc::new(rss_mdm_windows_channel::Store::from_pool(
            self.pool.clone(),
            self.registration.clone(),
            self.authorization.clone(),
        ))
    }
    pub(crate) fn inventory(&self) -> std::sync::Arc<rss_mdm_inventory_service::Store> {
        self.inventory.clone()
    }
    pub(crate) fn registration(&self) -> std::sync::Arc<rss_mdm_registration_service::Store> {
        self.registration.clone()
    }

    pub async fn connect(
        options: PgConnectOptions,
        audit: &crate::config::AuditConfig,
    ) -> Result<Self, Error> {
        let options_pool = PgPoolOptions::new();
        #[cfg(test)]
        let options_pool =
            options_pool.acquire_time_level("debug".parse().expect("static SQLx log level"));
        let pool = options_pool
            .max_connections(crate::background::ACCESS_CONNECTIONS)
            .acquire_timeout(Duration::from_secs(1))
            .connect_with(options)
            .await
            .map_err(db)?;
        if let Err(e) = admission(&pool, audit).await {
            pool.close().await;
            return Err(e);
        }
        Ok(Self {
            inventory: std::sync::Arc::new(rss_mdm_inventory_service::Store::from_pool(
                rss_mdm_install_support::StorageProfile::Mdm,
                pool.clone(),
            )),
            registration: std::sync::Arc::new(rss_mdm_registration_service::Store::from_pool(
                rss_mdm_install_support::StorageProfile::Mdm,
                pool.clone(),
                std::sync::Arc::new(crate::registration_lifecycle::Bridge),
            )),
            authorization: std::sync::Arc::new(rss_mdm_authorization_service::Store::from_pool(
                rss_mdm_install_support::StorageProfile::Mdm,
                pool.clone(),
                std::sync::Arc::new(crate::lifecycle::RuntimeTimer),
            )),
            // Long-running operations can call back into this same four-connection pool.
            long_operations: std::sync::Arc::new(tokio::sync::Semaphore::new(
                (crate::background::ACCESS_CONNECTIONS - 1) as usize,
            )),
            pool,
        })
    }
    /// Host assembly shares this pool with Audit; Database remains its shutdown owner.
    pub(crate) async fn audit_store(
        &self,
        config: &crate::config::AuditConfig,
        write_budget: rss_audit_postgres::WriteBudget,
        runtime: std::sync::Arc<rss_transactional_messaging_postgres::PgRuntime>,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
    ) -> Result<std::sync::Arc<rss_mdm_audit_integration::AuditStore>, Error> {
        let budget = rss_mdm_audit_integration::budget::AuditBudget::new(Duration::from_secs(2));
        let control = budget.control();
        rss_mdm_audit_integration::AuditStore::with_budget(
            self.pool.clone(),
            config.integrity()?,
            write_budget,
            runtime,
            binding,
            &control,
        )
        .await
        .map(std::sync::Arc::new)
        .map_err(Error::from)
    }
    pub(crate) fn timeline(
        &self,
        audit: std::sync::Arc<rss_mdm_audit_integration::AuditStore>,
        key: &[u8],
        budget: rss_mdm_timeline_service::QueryBudget,
    ) -> Result<std::sync::Arc<rss_mdm_timeline_service::Timeline>, Error> {
        rss_mdm_timeline_service::Timeline::new(
            rss_mdm_install_support::StorageProfile::Mdm,
            self.pool.clone(),
            audit,
            key,
            std::sync::Arc::new(crate::assembly::timeline_associations::Producers),
            budget,
        )
        .map(std::sync::Arc::new)
        .map_err(|_| Error::Unavailable(Failure::Database))
    }

    pub async fn close(&self) {
        self.pool.close().await;
    }
}

pub(crate) fn db(error: sqlx::Error) -> Error {
    if let Some(code) = error.as_database_error().and_then(|cause| cause.code()) {
        tracing::warn!(target: "rss_mdm_app::storage_diagnostic", sqlstate = %code, "MDM database operation failed");
    }
    Error::Unavailable(Failure::Database)
}

fn access_contracts(audit: &crate::config::AuditConfig) -> Vec<&'static str> {
    let mut contracts = vec![
        include_str!("../schema/da-agent-access.json"),
        include_str!("../schema/windows-wake-access.json"),
        crate::administration::first_use::ACCESS_CONTRACT,
        crate::administration::user_profiles::ACCESS_CONTRACT,
        crate::administration::tenants::ACCESS_CONTRACT,
        crate::cursor_keys::ACCESS_CONTRACT,
        rss_mdm_mail_service::ACCESS_CONTRACT,
        rss_mdm_telemetry_service::DIAGNOSTIC_ACCESS_CONTRACT,
        rss_mdm_content_service::connections::ACCESS_CONTRACT,
        rss_mdm_webhook_service::ACCESS_CONTRACT,
        rss_mdm_authorization_service::ACCESS_CONTRACT,
        rss_mdm_authorization_service::session::PLATFORM_SUBJECT_ACCESS,
        rss_mdm_registration_service::ACCESS_CONTRACT,
        rss_mdm_software_service::agent_packages::ACCESS_CONTRACT,
        rss_mdm_software_service::source_snapshots::ACCESS_CONTRACT,
        r#"{"tables":[],"functions":[],"external_relations":["mdm_initialization.baselines"]}"#,
        rss_mdm_device_service::control::ACCESS_CONTRACT,
        rss_mdm_software_service::deployment::ACCESS_CONTRACT,
        rss_mdm_registration_service::enrollment::tasks::ACCESS_CONTRACT,
        rss_mdm_script_service::ACCESS_CONTRACT,
        rss_mdm_policy_service::configuration::ACCESS_CONTRACT,
        rss_mdm_task_trust::ACCESS_CONTRACT,
        rss_mdm_inventory_service::ACCESS_CONTRACT,
        rss_mdm_group_service::ACCESS_CONTRACT,
        rss_mdm_software_service::management::publication::ACCESS_CONTRACT,
        rss_mdm_compliance_postgres::WORK_ACCESS_CONTRACT,
        rss_mdm_registration_service::installation::WORK_ACCESS_CONTRACT,
        rss_mdm_recovery_credentials::native::WORK_ACCESS_CONTRACT,
        rss_mdm_agent_channel::ACCESS_CONTRACT,
        rss_mdm_windows_channel::ACCESS_CONTRACT,
        rss_mdm_pki_service::ACCESS_CONTRACT,
        rss_mdm_apple_channel::ACCESS_CONTRACT,
        rss_mdm_audit_integration::ACCESS_CONTRACT,
        rss_mdm_policy_postgres::ACCESS_CONTRACT,
        rss_mdm_software_service::deployment::NATIVE_SOURCE_ACCESS_CONTRACT,
        rss_mdm_scope_postgres::ACCESS_CONTRACT,
        rss_mdm_group_postgres::ACCESS_CONTRACT,
        rss_mdm_timeline_service::ACCESS_CONTRACT,
        rss_mdm_device_service::ACCESS_CONTRACT,
        rss_mdm_certificate_archive_service::ACCESS_CONTRACT,
        rss_mdm_recovery_credentials::ACCESS_CONTRACT,
    ];
    if matches!(audit, crate::config::AuditConfig::Ledger { .. }) {
        contracts.push(rss_mdm_audit_integration::LEDGER_ACCESS_CONTRACT);
    }
    contracts
}

fn storage_admission_error(error: impl std::fmt::Display) -> Error {
    eprintln!("storage admission: {error}");
    Error::Unavailable(Failure::AccessAdmission)
}

async fn verify_runtime_storage(connection: &mut sqlx::PgConnection) -> Result<(), Error> {
    crate::migration::verify_runtime_installation(connection)
        .await
        .map_err(storage_admission_error)?;
    rss_mdm_authorization_service::verify_authority(
        rss_mdm_install_support::StorageProfile::Mdm,
        connection,
    )
    .await
    .map_err(storage_admission_error)?;
    rss_mdm_registration_service::verify_authority(connection)
        .await
        .map_err(storage_admission_error)?;
    rss_mdm_device_service::verify_authority(connection)
        .await
        .map_err(storage_admission_error)?;
    rss_mdm_scope_postgres::verify_authority(
        rss_mdm_install_support::StorageProfile::Mdm,
        connection,
    )
    .await
    .map_err(storage_admission_error)?;
    rss_mdm_policy_postgres::verify_authority(
        rss_mdm_install_support::StorageProfile::Mdm,
        connection,
    )
    .await
    .map_err(storage_admission_error)?;
    verify_task_storage(connection).await?;
    rss_mdm_apple_channel::verify_authority(connection)
        .await
        .map_err(storage_admission_error)?;
    rss_mdm_inventory_service::verify_authority(
        rss_mdm_install_support::StorageProfile::Mdm,
        connection,
    )
    .await
    .map_err(storage_admission_error)?;
    rss_mdm_scope_postgres::verify_access(rss_mdm_install_support::StorageProfile::Mdm, connection)
        .await
        .map_err(storage_admission_error)?;
    rss_mdm_scope_postgres::verify_projection_access(
        rss_mdm_install_support::StorageProfile::Mdm,
        connection,
    )
    .await
    .map_err(storage_admission_error)?;
    Ok(())
}

async fn verify_task_storage(connection: &mut sqlx::PgConnection) -> Result<(), Error> {
    rss_mdm_agent_channel::signature_retirement::verify_authority(
        rss_mdm_install_support::StorageProfile::Mdm,
        connection,
    )
    .await
    .map_err(storage_admission_error)?;
    rss_mdm_policy_service::configuration::verify_authority(connection)
        .await
        .map_err(storage_admission_error)?;
    rss_mdm_script_service::verify_storage(connection)
        .await
        .map_err(storage_admission_error)?;
    rss_mdm_inventory_service::collection::execution::verify_storage(connection)
        .await
        .map_err(storage_admission_error)?;
    rss_mdm_device_service::control::verify_authority(connection)
        .await
        .map_err(storage_admission_error)?;
    Ok(())
}

pub(crate) async fn admission(
    pool: &PgPool,
    audit: &crate::config::AuditConfig,
) -> Result<(), Error> {
    let mut tx = pool.begin().await.map_err(db)?;
    sqlx::query("SET LOCAL statement_timeout='1s'")
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    verify_runtime_storage(&mut tx).await?;
    let contracts = access_contracts(audit);
    let valid =
        rss_mdm_install_support::access_admission::verify(&mut tx, "mdm_access", &contracts)
            .await
            .map_err(db)?;
    crate::administration::tenants::verify_read_profile(&mut tx).await?;
    crate::cursor_keys::verify(&mut tx).await?;
    let instance: String =
        sqlx::query_scalar("SELECT instance_id::text FROM public.mdm_installation")
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
    rss_identity_postgres::verify_storage_on(
        &mut tx,
        rss_identity_core::InstanceId::parse(&instance)
            .map_err(|_| Error::Unavailable(Failure::AccessAdmission))?,
    )
    .await
    .map_err(|_| Error::Unavailable(Failure::AccessAdmission))?;

    rss_mdm_inventory_postgres::verify_collections(&mut tx)
        .await
        .map_err(|error| {
            let _ = error;
            Error::Unavailable(Failure::Database)
        })?;
    rss_mdm_inventory_postgres::verify_asset_history(&mut tx)
        .await
        .map_err(db)?;
    verify_content_access(&mut tx).await?;
    if !valid {
        return Err(Error::Unavailable(Failure::AccessAdmission));
    }
    verify_reader_access(&mut tx).await?;
    tx.rollback().await.map_err(db)
}

async fn verify_reader_access(tx: &mut sqlx::PgConnection) -> Result<(), Error> {
    for (owner, statement) in [
        ("apple", rss_mdm_apple_channel::ACCESS_ADMISSION_SQL),
        (
            "source",
            rss_mdm_software_service::deployment::NATIVE_SOURCE_ADMISSION_SQL,
        ),
        (
            "policy",
            rss_mdm_policy_postgres::access_admission_sql(
                rss_mdm_install_support::StorageProfile::Mdm,
            ),
        ),
        ("timeline", rss_mdm_timeline_service::ACCESS_ADMISSION_SQL),
    ] {
        let valid: bool = sqlx::query_scalar(statement)
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
        if !valid {
            let _ = owner;
            return Err(Error::Unavailable(Failure::AccessAdmission));
        }
    }
    Ok(())
}

impl Database {
    pub(crate) fn agent_store(&self) -> rss_mdm_agent_channel::Store {
        rss_mdm_agent_channel::Store::from_pool(
            rss_mdm_install_support::StorageProfile::Mdm,
            self.pool.clone(),
        )
    }
}

async fn verify_content_access(tx: &mut sqlx::PgConnection) -> Result<(), Error> {
    if !rss_mdm_content_service::connections::verify_reservation(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable(Failure::AccessAdmission))?
    {
        return Err(Error::Unavailable(Failure::AccessAdmission));
    }
    if !rss_mdm_content_service::migration::verify_contract(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable(Failure::AccessAdmission))?
    {
        return Err(Error::Unavailable(Failure::AccessAdmission));
    }
    Ok(())
}
