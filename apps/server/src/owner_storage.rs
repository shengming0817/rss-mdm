//! Host-owned connection resources. Business capabilities perform their own admission.
use crate::{ConfigIssue, Error, Failure};
use rss_request_context::TenantId;
use rss_transactional_messaging::fence::{Epoch, ExecutionBinding, StorageIdentity};
use rss_transactional_messaging_postgres::{PgConfig, PgPassword, PgPrivateCa, PgRuntime};
use std::{sync::Arc, time::Duration};

#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StorageBinding {
    pub target: [u8; 16],
    pub lineage: [u8; 16],
    pub epoch: i64,
}
impl StorageBinding {
    pub(crate) fn identity(&self) -> Result<StorageIdentity, Error> {
        StorageIdentity::new(self.target, self.lineage)
            .map_err(|_| Error::Configuration(ConfigIssue::BusinessDatabase))
    }
    pub(crate) fn execution(&self, tenant: TenantId) -> Result<ExecutionBinding, Error> {
        Ok(ExecutionBinding::new(
            self.identity()?,
            tenant,
            Epoch::new(self.epoch)
                .map_err(|_| Error::Configuration(ConfigIssue::BusinessDatabase))?,
        ))
    }
}
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Databases {
    pub inventory: crate::config::Database,
    pub scope: crate::config::Database,
    pub policy: crate::config::Database,
    pub resource: crate::config::Database,
    pub software: crate::config::Database,
    pub content: crate::config::Database,
    pub telemetry: crate::config::Database,
    pub scheduler: crate::config::Database,
    pub wns: crate::config::Database,
}
impl Databases {
    pub(crate) fn validate(&self, base: &crate::config::Database) -> Result<(), Error> {
        for database in [
            &self.inventory,
            &self.scope,
            &self.policy,
            &self.resource,
            &self.software,
            &self.content,
            &self.telemetry,
            &self.scheduler,
            &self.wns,
        ] {
            if !database.same_database(base) {
                return Err(Error::Configuration(ConfigIssue::BusinessDatabase));
            }
        }
        Ok(())
    }
}
pub(crate) struct OwnerRuntime {
    pub runtime: Arc<PgRuntime>,
    pub audit: Arc<rss_mdm_audit_integration::AuditStore>,
}
impl OwnerRuntime {
    pub(crate) async fn open(
        database: &crate::config::Database,
        binding: ExecutionBinding,
        connections: u32,
        audit: Arc<rss_mdm_audit_integration::AuditStore>,
        name: &'static str,
        mut acquire: impl FnMut(Resource),
    ) -> Result<Self, Error> {
        let invalid = || Error::Configuration(ConfigIssue::BusinessDatabase);
        let pg = PgConfig::new(
            &database.host,
            database.port,
            &database.name,
            &database.user,
            PgPassword::new(crate::config::secret(&database.password_file)?.as_str()),
            PgPrivateCa::from_pem(
                crate::config::read(&database.ca_file, 1024 * 1024, false)?.to_vec(),
            )
            .map_err(|_| invalid())?,
        )
        .with_pool_limits(0, connections);
        let runtime = Arc::new(
            PgRuntime::connect(pg, crate::lifecycle::RuntimeTimer, binding.storage())
                .await
                .map_err(|_| Error::Unavailable(Failure::Database))?,
        );
        acquire(Resource::new(runtime.clone(), name));
        let budget = rss_mdm_audit_integration::budget::AuditBudget::new(Duration::from_secs(5));
        let audit = Arc::new(
            audit
                .on_runtime(runtime.clone(), binding, &budget.control())
                .await?,
        );
        Ok(Self { runtime, audit })
    }
}
pub(crate) struct Resource {
    runtime: Arc<PgRuntime>,
    name: &'static str,
}
impl Resource {
    pub(crate) fn new(runtime: Arc<PgRuntime>, name: &'static str) -> Self {
        Self { runtime, name }
    }
}
impl rss_runtime::ManagedResource for Resource {
    fn name(&self) -> &str {
        self.name
    }
    fn shutdown_timeout(&self) -> Duration {
        Duration::from_secs(5)
    }
    async fn shutdown(&self) -> Result<(), rss_runtime::ShutdownError> {
        self.runtime.close().await;
        Ok(())
    }
}
