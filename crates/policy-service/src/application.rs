//! Policy application context, with explicit transaction and audit participants.

pub(crate) use crate::{Error, Failure};

pub(crate) use rss_transactional_messaging_postgres::{PgRuntime, PgTransaction};
pub(crate) use std::sync::Arc;
pub(crate) use uuid::Uuid;

pub struct Application {
    pub(crate) profile: rss_mdm_install_support::StorageProfile,
    pub audit_store: Arc<rss_mdm_audit_integration::AuditStore>,
    pub(crate) automation_observation: rss_mdm_command_projection::Health,
    pub(crate) projection:
        Option<rss_mdm_command_projection::Projection<crate::configuration::Transactions>>,
    pub(crate) automation_task: std::sync::OnceLock<rss_runtime::TaskStatus>,
    pub runtime: Arc<PgRuntime>,
    pub reconcile_messaging: rss_reconcile_postgres::PgMessagingStore,
    pub(crate) cursor_key: ring::hmac::Key,
    pub objects: Arc<dyn rss_mdm_inventory_service::objects::ObjectReader>,

    pub clock: Arc<dyn crate::clock::Clock>,
    pub configuration: Option<std::sync::Arc<crate::configuration::Transactions>>,
}
pub(crate) use crate::transaction::*;
pub struct Dependencies<'a> {
    pub profile: rss_mdm_install_support::StorageProfile,
    pub audit_store: Arc<rss_mdm_audit_integration::AuditStore>,
    pub runtime: Arc<PgRuntime>,
    pub probe: rss_transactional_messaging::fence::ExecutionBinding,
    pub clock: Arc<dyn crate::clock::Clock>,
    pub cursor_key: &'a [u8],
    pub objects: Arc<dyn rss_mdm_inventory_service::objects::ObjectReader>,
    pub configuration: Option<std::sync::Arc<crate::configuration::Transactions>>,
}
impl Application {
    pub fn profile(&self) -> rss_mdm_install_support::StorageProfile {
        self.profile
    }
    pub async fn new(dependencies: Dependencies<'_>) -> std::result::Result<Self, Error> {
        let Dependencies {
            profile,
            audit_store,
            runtime,
            probe,
            clock,
            cursor_key,
            objects,
            configuration,
        } = dependencies;

        let reconcile_messaging = Box::pin(rss_reconcile_postgres::PgMessagingStore::new(
            runtime.clone(),
            probe,
            deadline(),
        ))
        .await
        .map_err(|_| Error::Unavailable(Failure::PolicyAdmission))?;
        let projection = match &configuration {
            Some(owner) => Some(
                rss_mdm_command_projection::Projection::new(
                    owner.runtime.clone(),
                    owner.protection.clone(),
                    crate::configuration::messaging_domain(),
                    crate::configuration::projection::GROUP,
                    owner.clone(),
                    probe.storage(),
                )
                .await
                .map_err(|_| Error::Unavailable(Failure::PolicyAdmission))?
                .with_original_binding(),
            ),
            None => None,
        };
        Ok(Self {
            profile,
            audit_store: audit_store.clone(),
            automation_observation: rss_mdm_command_projection::Health::new(
                crate::worker::jobs::domain(profile),
                projection.is_some(),
                false,
            ),
            projection,
            automation_task: std::sync::OnceLock::new(),
            cursor_key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, cursor_key),
            objects,
            configuration,
            reconcile_messaging,
            runtime,

            clock,
        })
    }
}

pub(crate) use rss_mdm_audit_integration::RequestAudit;

impl Application {
    pub fn automation_state(&self) -> Option<rss_runtime::TaskState> {
        self.automation_task
            .get()
            .map(rss_runtime::TaskStatus::current)
    }
}

pub(crate) async fn admit_in(
    profile: rss_mdm_install_support::StorageProfile,
    tx: &mut PgTransaction<'_>,
) -> Result<()> {
    crate::storage::verify_contract(
        profile,
        tx,
        crate::storage_profile::sql(profile).admission,
        Failure::PolicyAdmission,
    )
    .await
}
