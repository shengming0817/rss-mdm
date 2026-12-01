//! Fixed Device controls and accepted unmanage work: authority, delivery, evidence and recovery.
pub mod action_admission;
pub mod action_contract;
mod database;
pub mod device_control;
mod error;
pub mod frozen;
pub mod model;
mod permissions;
pub mod protection;
pub mod sources;
pub mod transaction;
pub mod unmanage;
pub mod worker_wake;
pub use error::Error;
mod diagnostic;
pub use diagnostic::{ConfigIssue, Failure};
pub use model::{
    AttemptPhase, Change, Create, DispatchFailure, DispatchV1, NativeTarget, Task, TaskSummary,
};
use rss_mdm_authorization_service as authorization;

mod target;
pub use target::Target;

use rss_mdm_inventory_service::collection;
use rss_mdm_registration_service::device;
pub mod actions;
mod apple;
pub mod health;
mod input_storage;
mod retirement;
mod windows_wake;
pub use retirement::retire_in;
/// Privileges for participation in the registration owner’s original transaction.
pub const ACCESS_CONTRACT: &str = include_str!("access-contract.json");

pub mod authorization_decision;
mod protocol;
pub use protocol::settle_one as settle_windows_receipt_in;
mod projection;
pub mod recovery;

mod service;
pub mod storage;

use rss_device_command as dc;
use rss_device_command::Store;
use rss_request_context::TenantId;
use rss_transactional_messaging_postgres::{PgError, PgRuntime, PgTransaction};
use std::{sync::Arc, time::Duration};
use uuid::Uuid;

const DOMAIN: &str = "mdm.commands.v1";
pub fn messaging_domain() -> rss_transactional_messaging::message::MessagingDomain {
    rss_transactional_messaging::message::MessagingDomain::parse(DOMAIN).expect("fixed domain")
}
pub fn recovery_scope(tenant: TenantId) -> rss_reconcile::Scope {
    rss_reconcile::Scope::new(tenant, DOMAIN).expect("fixed scope")
}

pub struct Service {
    pub(crate) read_pool: sqlx::PgPool,
    pub(crate) storage: rss_transactional_messaging::fence::StorageIdentity,
    pub(crate) worker_budget: Arc<rss_mdm_work_page::capacity::Capacity>,
    pub(crate) recovery_batch: rss_device_command::BatchLimit,
    projection: rss_mdm_work_page::projection::Projection<
        rss_mdm_work_page::projection::dispatch::Effect<transactions::Transactions>,
    >,
    pub(crate) reconcile: rss_mdm_work_page::scheduler::Scheduler,
    pub(crate) readiness: rss_mdm_work_page::projection::Health,

    pub(crate) transactions: Arc<transactions::Transactions>,
}
pub mod capacity;
pub struct Dependencies {
    pub read_pool: sqlx::PgPool,
    pub retirement: Arc<dyn rss_mdm_registration_service::Retirement>,
    pub worker_budget: Arc<rss_mdm_work_page::capacity::Capacity>,
    pub capacity: Arc<dyn capacity::DeviceCapacity>,
    pub task_cleanup: Arc<dyn crate::control::task_cleanup::TaskCleanup>,
    pub configuration_cleanup: Arc<dyn crate::control::configuration_cleanup::ConfigurationCleanup>,
    pub recovery_batch: rss_device_command::BatchLimit,
    pub lock_pins: Option<Arc<dyn crate::control::lock_pin::LockPins>>,
    pub source: Arc<crate::planning::PlanningObjects>,
    pub protection: Arc<rss_mdm_native_protection::Protector>,
    pub agent_store: Arc<dyn agent_facts::Store>,
    pub apple_profiles: Arc<dyn apple_facts::AppleProfiles>,
    pub windows_results: Arc<dyn crate::control::windows_results::Store>,
    pub apple_results: Arc<dyn apple_facts::AppleResults>,
    pub policy_reader: rss_mdm_policy_postgres::PolicyReader,
    pub audit_store: Arc<rss_mdm_audit_integration::AuditStore>,
    pub runtime: Arc<PgRuntime>,
    pub store: rss_device_command_postgres::PgStore,
    pub reconcile: rss_mdm_work_page::scheduler::Scheduler,
    pub reconcile_messaging: rss_reconcile_postgres::PgMessagingStore,
    pub probe: rss_transactional_messaging::fence::ExecutionBinding,
    pub instance: String,
}
impl Service {
    /// The production durable store, including owner health and settlement semantics.
    pub fn recovery_store(
        &self,
    ) -> impl rss_reconcile::DurableStore<Claim = rss_reconcile_postgres::PgClaim> + '_ {
        health::ObservedStore(self)
    }

    pub async fn new(dependencies: Dependencies) -> std::result::Result<Self, PgError> {
        let storage = dependencies.probe.storage();
        let transactions = Arc::new(transactions::Transactions {
            retirement: dependencies.retirement,
            capacity: dependencies.capacity,
            lock_pins: dependencies.lock_pins,

            source: dependencies.source,
            protection: dependencies.protection,
            agent_store: dependencies.agent_store,
            apple_profiles: dependencies.apple_profiles,
            task_cleanup: dependencies.task_cleanup,
            configuration_cleanup: dependencies.configuration_cleanup,
            windows_results: dependencies.windows_results,
            apple_results: dependencies.apple_results,
            policy_reader: dependencies.policy_reader,
            audit_store: dependencies.audit_store,
            runtime: dependencies.runtime,
            store: dependencies.store,
            reconcile_messaging: dependencies.reconcile_messaging,
            instance: dependencies.instance,
        });
        let projection = rss_mdm_work_page::projection::Projection::new(
            transactions.runtime.clone(),
            transactions.protection.clone(),
            messaging_domain(),
            projection::GROUP,
            rss_mdm_work_page::projection::dispatch::Effect::new(transactions.clone(), storage),
        )
        .await?;
        Ok(Self {
            read_pool: dependencies.read_pool,
            storage,
            transactions,
            projection,
            recovery_batch: dependencies.recovery_batch,
            worker_budget: dependencies.worker_budget,
            readiness: rss_mdm_recovery_observation::Readiness::new(DOMAIN, true, true),
            reconcile: dependencies.reconcile,
        })
    }

    pub fn health(&self) -> rss_mdm_recovery_observation::Health {
        self.readiness.health()
    }
}

pub use transaction::*;

use rss_mdm_audit_integration::RequestAudit;

pub mod missing;

pub mod authority;

pub mod agent_facts;
pub mod apple_business;
pub mod apple_facts;
pub mod windows_business;
pub mod windows_results;

pub use service::{AcceptedReceipt, ChangedReceipt, target};

pub mod directory;
pub mod timeline;

mod error_projection;

pub mod wake;

pub mod input_preparation;
pub use input_preparation::{action_permission, authorize_action};
mod transactions;

pub mod queries;

pub const INSTALL_SQL: &str = include_str!("../../schema/control-install.sql");
pub const RELATIONS_SQL: &str = concat!(
    include_str!("../../schema/control-relations.sql"),
    "\n",
    include_str!("../../schema/control-command-runtime.sql")
);

pub mod credential_inputs;

mod storage_authority;
pub use storage_authority::verify_authority;

pub mod source_changes;
/// Device-owned input checkpoint and privileges.
pub const SOURCE_CHANGES_SQL: &str = include_str!("../../schema/control-source-changes.sql");

impl crate::control::transactions::Transactions {
    pub(crate) async fn required_command(
        &self,
        tx: &mut PgTransaction<'_>,
        op: &storage::Operation,
    ) -> Result<dc::Command> {
        self.store
            .load(tx, op.scope, &op.command_id()?)
            .await?
            .ok_or_else(|| Error::Unavailable(Failure::CommandInvariant).into())
    }
}

/// Native registration reads frozen Device authority through this narrow profile.
pub mod configuration_cleanup;

pub mod task_cleanup;

pub mod lock_pin;
