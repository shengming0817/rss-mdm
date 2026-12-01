//! The sole production Observation -> Inventory runner. No product claim or checkpoint engine.
use crate::{
    Error, Failure, Store,
    collection::{DurableReport, Run},
};
use rss_observation::{
    Access, Authority, JournalReadGrant, LifecycleGrant, ObservationStore, ReadGrant, Scope,
    VerifiedBatch,
};
use rss_observation_postgres::{PgSource, PgStore as Observation};
use rss_projection::{BatchLimit, Control, GenerationStart, ReplayBound, RunLimit};
use rss_projection_postgres::{CloseOutcome, PgStore as Projection};
use rss_request_context::{Deadline, TenantId};
use rss_runtime::{
    ManagedResource, ManagedTask, ManagedTaskRegistration, ShutdownError, TaskStatus,
};
use rss_transactional_messaging::fence::{Epoch, ExecutionBinding, StorageIdentity};
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
mod delivery;
pub mod diagnostics;
use delivery::{IDLE, Scan};
use std::collections::{BTreeMap, BTreeSet};
/// Resource bounds for this owner, compiled by the host before opening pools.
#[derive(Clone, Copy)]
pub struct Policy {
    startup: Duration,
    pass: Duration,
    drain: Duration,
    delivery: BatchLimit,
    delivery_bytes: i64,
    max_page: BatchLimit,
    page_bytes: u32,
    max_events: std::num::NonZeroU64,
}
impl Policy {
    #[allow(clippy::too_many_arguments, reason = "independent host budgets")]
    pub fn new(
        startup: Duration,
        pass: Duration,
        drain: Duration,
        delivery: u32,
        delivery_bytes: u64,
        batch: u32,
        page_bytes: u32,
        events: u64,
    ) -> Result<Self, Error> {
        if pass > drain
            || [startup, pass, drain]
                .iter()
                .any(|v| v.is_zero() || v.as_millis() > i64::MAX as u128)
        {
            return Err(Error::Malformed);
        }
        let delivery_bytes = i64::try_from(delivery_bytes).map_err(|_| Error::Malformed)?;
        if delivery_bytes == 0 || page_bytes < rss_observation::Batch::MAX_ENCODED_BYTES {
            return Err(Error::Malformed);
        }
        Ok(Self {
            startup,
            pass,
            drain,
            delivery_bytes,
            delivery: BatchLimit::new(delivery).map_err(|_| Error::Malformed)?,
            page_bytes,
            max_page: BatchLimit::new(batch).map_err(|_| Error::Malformed)?,
            max_events: std::num::NonZeroU64::new(events).ok_or(Error::Malformed)?,
        })
    }
}

#[derive(
    schemars::JsonSchema, Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ProjectionStatus {
    Projected,
    Pending,
    PendingReceipt,
    Unconfirmed,
    NotApplicable,
}
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ReceiptStatus {
    Found {
        batch_id: String,
        received_at: u64,
        #[schemars(schema_with = "observation_decision_schema")]
        decision: Box<rss_observation::Decision>,
    },
    Expired,
    NotFound,
    NoBatch,
}
/// Observation receipt state without report data; safe for operation diagnostics.
#[derive(Clone, Copy, serde::Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptState {
    Found,
    Expired,
    NotFound,
    NoBatch,
}
impl ReceiptStatus {
    pub fn state(&self) -> ReceiptState {
        match self {
            Self::Found { .. } => ReceiptState::Found,
            Self::Expired => ReceiptState::Expired,
            Self::NotFound => ReceiptState::NotFound,
            Self::NoBatch => ReceiptState::NoBatch,
        }
    }
}
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
pub struct DeliveryStatus {
    pub receipt: ReceiptStatus,
    pub projection: ProjectionStatus,
}
impl DeliveryStatus {
    pub(crate) const NO_BATCH: Self = Self {
        receipt: ReceiptStatus::NoBatch,
        projection: ProjectionStatus::NotApplicable,
    };

    fn from_lookup(
        lookup: rss_observation::LookupOutcome,
        projected: bool,
        snapshot: bool,
    ) -> Self {
        use rss_observation::LookupOutcome;
        let (receipt, unresolved) = match lookup {
            LookupOutcome::Found(record) => {
                let decision = record.decision();
                let projection = if decision.outcome().is_applicable() {
                    ProjectionStatus::Pending
                } else {
                    ProjectionStatus::NotApplicable
                };
                (
                    ReceiptStatus::Found {
                        batch_id: record.batch().id().as_str().to_owned(),
                        received_at: record.received_at(),
                        decision: Box::new(decision.clone()),
                    },
                    projection,
                )
            }
            LookupOutcome::Expired => (ReceiptStatus::Expired, ProjectionStatus::Unconfirmed),
            LookupOutcome::NotFound if snapshot => {
                (ReceiptStatus::NotFound, ProjectionStatus::PendingReceipt)
            }
            LookupOutcome::NotFound => (ReceiptStatus::NotFound, ProjectionStatus::NotApplicable),
        };
        Self {
            receipt,
            projection: if projected {
                ProjectionStatus::Projected
            } else {
                unresolved
            },
        }
    }
}

#[derive(Clone)]
pub struct Clock {
    now: Arc<dyn rss_observation::Clock>,
    origin: Instant,
    policy: Policy,
}
impl Clock {
    pub fn new(now: Arc<dyn rss_observation::Clock>, policy: Policy) -> Self {
        Self {
            policy,
            origin: now.now(),
            now,
        }
    }
    fn deadline(&self) -> Deadline {
        Deadline::at(self.now.now() + self.policy.pass)
    }
    pub fn startup_cutoff(&self) -> Duration {
        rss_projection::Timer::now(self) + self.policy.startup
    }
}
impl rss_observation::Clock for Clock {
    fn now(&self) -> Instant {
        self.now.now()
    }
}
impl rss_projection::Timer for Clock {
    fn now(&self) -> Duration {
        self.now.now().saturating_duration_since(self.origin)
    }
    async fn sleep_until(&self, deadline: Duration) {
        tokio::time::sleep_until((self.origin + deadline).into()).await;
    }
}
#[derive(Default)]
pub struct Readiness {
    initialized: AtomicBool,
    stopping: AtomicBool,
    failed: std::sync::Mutex<BTreeSet<(uuid::Uuid, i64)>>,
    projection_retry: std::sync::Mutex<BTreeMap<uuid::Uuid, Instant>>,
    task: OnceLock<TaskStatus>,
}
impl Readiness {
    pub fn health(&self) -> diagnostics::Health {
        diagnostics::Health {
            initialized: self.initialized.load(Ordering::Acquire)
                && self.failed.lock().expect("inventory faults").is_empty()
                && self
                    .projection_retry
                    .lock()
                    .expect("projection retry")
                    .is_empty(),
            stopping: self.stopping.load(Ordering::Acquire),
            task: self.task.get().map(TaskStatus::current),
        }
    }
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::Release);
    }
}
pub struct ObservationResource {
    pub store: Arc<Observation<Clock>>,
    clock: Clock,
}
impl ObservationResource {
    pub async fn open(options: PgConnectOptions, clock: Clock) -> Result<Self, Error> {
        let deadline = Deadline::at(clock.now.now() + clock.policy.startup);
        let pool = pool(PgPoolOptions::new(), options, clock.policy.startup).await?;
        match Observation::new(pool.clone(), clock.clone(), deadline).await {
            Ok(store) => Ok(Self {
                store: Arc::new(store),
                clock,
            }),
            Err(_) => {
                close_pool(&pool, clock.policy.drain).await?;
                Err(unavailable())
            }
        }
    }
}
impl ManagedResource for ObservationResource {
    fn name(&self) -> &str {
        "inventory-observation"
    }
    fn shutdown_timeout(&self) -> Duration {
        self.clock.policy.drain
    }
    async fn shutdown(&self) -> Result<(), ShutdownError> {
        self.store
            .close(Deadline::at(self.clock.now.now() + self.clock.policy.drain))
            .await
            .map_err(|_| shutdown_error())
    }
}
pub struct ProjectionResource {
    pub store: Arc<Projection>,
    clock: Clock,
}
impl ProjectionResource {
    pub async fn open(
        options: PgConnectOptions,
        clock: Clock,
        control: &Control<'_, Clock>,
    ) -> Result<Self, Error> {
        let pool = control
            .run(async {
                let options_pool = if tracing::enabled!(target:"rss_mdm.inventory_wait",tracing::Level::DEBUG) {
                    PgPoolOptions::new().acquire_time_level("debug".parse().expect("SQLx debug level"))
                } else {PgPoolOptions::new()};
                pool(options_pool,options, clock.policy.startup)
                    .await
                    .map_err(|_| rss_projection::Error::new(rss_projection::ErrorKind::Unavailable))
            })
            .await
            .map_err(|_| unavailable())?;
        let result = async {
            control
                .run(async {
                    rss_mdm_inventory_postgres::verify_admission(&pool)
                        .await
                        .map_err(|_| {
                            rss_projection::Error::new(rss_projection::ErrorKind::Unavailable)
                        })
                })
                .await?;
            Projection::new(pool.clone(), control).await
        }
        .await;
        match result {
            Ok(store) => Ok(Self {
                store: Arc::new(store),
                clock,
            }),
            Err(_) => {
                close_pool(&pool, clock.policy.drain).await?;
                Err(unavailable())
            }
        }
    }
}
impl ManagedResource for ProjectionResource {
    fn name(&self) -> &str {
        "inventory-projection"
    }
    fn shutdown_timeout(&self) -> Duration {
        self.clock.policy.drain
    }
    async fn shutdown(&self) -> Result<(), ShutdownError> {
        let token = CancellationToken::new();
        let control = Control::new(
            &self.clock,
            rss_projection::Timer::now(&self.clock) + self.clock.policy.drain,
            &token,
        );
        if self.store.close(&control).await == CloseOutcome::Drained {
            Ok(())
        } else {
            Err(shutdown_error())
        }
    }
}
async fn pool(
    builder: PgPoolOptions,
    options: PgConnectOptions,
    timeout: Duration,
) -> Result<PgPool, Error> {
    tokio::time::timeout(
        timeout,
        builder
            .max_connections(4)
            .acquire_timeout(timeout)
            .connect_with(options),
    )
    .await
    .map_err(|_| unavailable())?
    .map_err(|_| unavailable())
}
async fn close_pool(pool: &PgPool, timeout: Duration) -> Result<(), Error> {
    tokio::time::timeout(timeout, pool.close())
        .await
        .map_err(|_| unavailable())
}
fn unavailable() -> Error {
    Error::Unavailable(Failure::InventoryRuntime)
}
fn shutdown_error() -> ShutdownError {
    ShutdownError::new(std::io::Error::other("inventory runtime unavailable"))
}

/// Journal authority is scoped to the discovered owner and the worker lifetime.
struct JournalAuthority<'a> {
    tenant: TenantId,
    token: &'a CancellationToken,
}
impl Authority for JournalAuthority<'_> {
    fn authorize(&self, request: Access<'_>) -> Result<(), rss_observation::Error> {
        if !self.token.is_cancelled()
            && matches!(request, Access::ReadJournal { tenant } if tenant == self.tenant)
        {
            Ok(())
        } else {
            Err(rss_observation::ErrorKind::Unauthorized.into())
        }
    }
}
struct ReportAuthority<'a>(&'a DurableReport);
impl Authority for ReportAuthority<'_> {
    fn authorize(&self, request: Access<'_>) -> Result<(), rss_observation::Error> {
        let allowed = match request {
            Access::Activate { scope } => scope == self.0.scope(),
            Access::Submit { scope, coverage } => {
                scope == self.0.scope() && coverage == self.0.batch().coverage()
            }
            _ => false,
        };
        if allowed {
            Ok(())
        } else {
            Err(rss_observation::ErrorKind::Unauthorized.into())
        }
    }
}
struct ReadAuthority<'a>(&'a Scope);
impl Authority for ReadAuthority<'_> {
    fn authorize(&self, request: Access<'_>) -> Result<(), rss_observation::Error> {
        if matches!(request, Access::Read { scope } if scope == self.0) {
            Ok(())
        } else {
            Err(rss_observation::ErrorKind::Unauthorized.into())
        }
    }
}
#[derive(Debug, Clone, Copy, serde::Serialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
#[error("inventory worker failed at {self:?}")]
pub enum WorkerFailure {
    JournalAuthority,
    ReportAuthority,
    ObservationActivate,
    ObservationReceive,
    DeliveryProgress,
    PendingReports,
    ProjectionInitialize,
    HistoryExpired,
    ProjectionTakeover,
    ProjectionCompose,
    ProjectionRun,
}

struct ProjectionHandles {
    source: Arc<PgSource<Clock, rss_observation_postgres::LocalPages>>,
    execution: rss_projection_postgres::PgProjection<rss_mdm_inventory_postgres::Inventory<Clock>>,
    page_size: AtomicU32,
}
impl ProjectionHandles {
    fn limit(&self, policy: Policy) -> RunLimit {
        let batch = rss_projection::PageBudget::new(
            self.page_size.load(Ordering::Relaxed),
            rss_projection::Event::MAX_PAYLOAD_BYTES,
        )
        .expect("bounded projection page");
        RunLimit::new(batch, policy.max_events.get()).expect("nonzero run budget")
    }
    fn next_page(&self, report: &rss_projection::Report, policy: Policy, elapsed: bool) {
        use rss_projection::{ErrorKind, Stop};
        match &report.stop {
            Stop::Failed(e)
                if e.kind() == ErrorKind::Deadline
                    || e.diagnostic().and_then(|d| d.sqlstate()) == Some("57014")
                    || (elapsed
                        && matches!(
                            e.kind(),
                            ErrorKind::CommitUnknown
                                | ErrorKind::RollbackFailed
                                | ErrorKind::Unavailable
                        )) =>
            {
                // The next run reloads the durable checkpoint, including after a lost
                // COMMIT response. Only shrink its page, never infer transaction state.
                let size = self.page_size.load(Ordering::Relaxed);
                self.page_size.store(size.div_ceil(2), Ordering::Relaxed);
            }
            Stop::CaughtUp => self
                .page_size
                .store(policy.max_page.get(), Ordering::Relaxed),
            _ => {}
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ProjectionWait {
    Ready,
    Idle,
    Blocked,
}
impl ProjectionWait {
    fn from_report(report: &rss_projection::Report) -> Result<Self, &rss_projection::Error> {
        let advanced = report.applied != 0 || report.duplicates != 0 || report.filtered != 0;
        match &report.stop {
            rss_projection::Stop::Failed(e)
                if advanced && e.kind() == rss_projection::ErrorKind::Deadline =>
            {
                Ok(Self::Ready)
            }
            rss_projection::Stop::EventLimit => Ok(Self::Ready),
            rss_projection::Stop::CaughtUp => Ok(Self::Idle),
            rss_projection::Stop::PayloadBudget { .. } => Ok(Self::Blocked),
            rss_projection::Stop::Failed(error) => Err(error),
        }
    }
    fn schedule(
        self,
        tenant: uuid::Uuid,
        now: Instant,
        retries: &mut BTreeMap<uuid::Uuid, Instant>,
    ) -> Instant {
        if self == Self::Blocked {
            let due = now + IDLE;
            retries.insert(tenant, due);
            return due;
        }
        retries.remove(&tenant);
        if self == Self::Ready { now } else { now + IDLE }
    }
}

#[derive(Default)]
struct DeliveryState {
    scan: Scan,
    retry: Option<Instant>,
}
pub struct InventoryRuntime {
    scans: std::sync::Mutex<BTreeMap<(uuid::Uuid, i64), DeliveryState>>,

    observation: Arc<Observation<Clock>>,
    projection: Arc<Projection>,
    delivery: crate::collection::store::Delivery,
    storage: StorageIdentity,
    expected_epoch: Epoch,

    clock: Clock,
    pub readiness: Arc<Readiness>,
    long_operations: Arc<tokio::sync::Semaphore>,
    projections: std::sync::Mutex<std::collections::BTreeMap<uuid::Uuid, Arc<ProjectionHandles>>>,
    latest_projection:
        std::sync::Mutex<std::collections::HashMap<TenantId, diagnostics::ProjectionObservation>>,
}
impl InventoryRuntime {
    #[allow(
        clippy::too_many_arguments,
        reason = "keep execution scope and existing operation inputs explicit"
    )]
    pub fn new(
        observation: Arc<Observation<Clock>>,
        projection: Arc<Projection>,
        access: Arc<Store>,
        long_operations: Arc<tokio::sync::Semaphore>,
        audit_store: Arc<rss_mdm_audit_integration::AuditStore>,
        storage: StorageIdentity,
        expected_epoch: Epoch,
        clock: Clock,
        readiness: Arc<Readiness>,
    ) -> Self {
        Self {
            observation,
            projection,
            delivery: crate::collection::store::Delivery::new(access, audit_store),
            scans: Default::default(),
            storage,
            expected_epoch,

            clock,
            readiness,
            long_operations,
            projections: Default::default(),
            latest_projection: Default::default(),
        }
    }
    pub fn registration(
        self: Arc<Self>,
        notify: Arc<tokio::sync::Notify>,
    ) -> ManagedTaskRegistration {
        let (task, status) = ManagedTask::prepare("mdm-inventory", self.clock.policy.drain);
        self.readiness
            .task
            .set(status)
            .expect("one inventory worker");
        task.into_registration(move |token| async move {
            let result = self.work(&token, &notify).await;
            self.readiness.initialized.store(false, Ordering::Release);
            if token.is_cancelled() {
                return Ok(());
            }
            result.map_err(|phase| {
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"mdm_inventory_failure","phase":phase})
                );
                ShutdownError::new(phase)
            })
        })
    }
    async fn work(
        self: &Arc<Self>,
        token: &CancellationToken,
        notify: &tokio::sync::Notify,
    ) -> Result<(), WorkerFailure> {
        let idle = IDLE;
        rss_mdm_work_page::run_grouped(
            std::num::NonZeroUsize::new(2).unwrap(),
            idle,
            token,
            notify,
            (
                |(tenant, _)| tenant,
                |after| self.discover(after),
            ),
            |(tenant, epoch)| {
                let owner = self.clone();
                let stop = token.clone();
                async move {
                    let started=owner.clock.now.now();
                    let _slot = tokio::select! { biased;
                        () = stop.cancelled() => return Ok(idle),
                        slot = owner.long_operations.acquire() => slot.expect("live access pool"),
                    };
                    tracing::debug!(target:"rss_mdm.inventory_wait", permit_us=owner.clock.now.now().saturating_duration_since(started).as_micros() as u64, "Inventory dispatch permit");
                    owner.work_scope(tenant, epoch, &stop).await.map_err(|phase| {
                        eprintln!("inventory work for {tenant} deferred: {phase}")
                    })
                }
            },
            |failed| self.readiness.initialized.store(!failed, Ordering::Release),
        )
        .await;
        Ok(())
    }

    async fn discover(
        &self,
        after: Option<(uuid::Uuid, i64)>,
    ) -> Result<Vec<(uuid::Uuid, i64)>, ()> {
        let rows = self.delivery.scopes(after).await.map_err(|_| ())?;
        let last = rows.last().copied();
        // Forget retired bindings in the interval actually covered by this durable page.
        let visible = |key: &(uuid::Uuid, i64)| {
            after.is_some_and(|a| *key <= a)
                || last.is_some_and(|end| *key > end)
                || rows.binary_search(key).is_ok()
        };
        self.scans
            .lock()
            .expect("inventory scan positions")
            .retain(|key, _| visible(key));
        self.readiness
            .failed
            .lock()
            .expect("inventory faults")
            .retain(visible);
        self.readiness
            .projection_retry
            .lock()
            .expect("projection retry")
            .retain(|tenant, _| {
                after.is_some_and(|a| *tenant <= a.0)
                    || last.is_some_and(|b| *tenant >= b.0)
                    || rows.binary_search_by_key(tenant, |key| key.0).is_ok()
            });
        Ok(rows)
    }

    async fn work_scope(
        &self,
        tenant: uuid::Uuid,
        epoch: i64,
        token: &CancellationToken,
    ) -> Result<Duration, WorkerFailure> {
        let tenant_id =
            TenantId::parse(&tenant.to_string()).map_err(|_| WorkerFailure::ReportAuthority)?;
        let original = ExecutionBinding::new(
            self.storage,
            tenant_id,
            Epoch::new(epoch).map_err(|_| WorkerFailure::ReportAuthority)?,
        );
        let key = (tenant, epoch);
        // work-page admits only one operation per tenant. Take the cursor across awaits.
        let mut state = self
            .scans
            .lock()
            .expect("inventory scan positions")
            .remove(&key)
            .unwrap_or_default();
        let now = self.clock.now.now();
        let delivery_next = if let Some(at) = state.retry.filter(|at| *at > now) {
            at
        } else {
            match self.deliver_slice(original, &mut state.scan, token).await {
                Ok(pass) => {
                    state.retry = None;
                    tracing::debug!(target:"rss_mdm.inventory_wait",%tenant,epoch,at_us=self.clock.now.now().saturating_duration_since(self.clock.origin).as_micros() as u64,wait_us=pass.next.saturating_duration_since(self.clock.now.now()).as_micros() as u64,acked=pass.acked,examined=pass.examined,admitted_bytes=pass.bytes,"Inventory delivery slice");
                    pass.next
                }
                Err(phase) => {
                    eprintln!(
                        "{}",
                        serde_json::json!({"event":"mdm_inventory_delivery_deferred","tenant":tenant,"phase":phase})
                    );
                    let at = self.clock.now.now() + IDLE;
                    state.retry = Some(at);
                    at
                }
            }
        };
        let delivery_failed = state.retry.is_some() || state.scan.failed();
        if state.retry.is_some() || !state.scan.is_idle() {
            self.scans
                .lock()
                .expect("inventory scan positions")
                .insert(key, state);
        }
        self.record_fault(key, delivery_failed);
        if token.is_cancelled() {
            return Ok(IDLE);
        }
        let retry = self
            .readiness
            .projection_retry
            .lock()
            .expect("projection retry")
            .get(&tenant)
            .copied();
        let projection_next = if let Some(at) = retry.filter(|at| *at > self.clock.now.now()) {
            at
        } else {
            let result = self.project(tenant, tenant_id, token).await;
            let now = self.clock.now.now();
            let mut retries = self
                .readiness
                .projection_retry
                .lock()
                .expect("projection retry");
            result.unwrap_or_else(|phase| {
                eprintln!("{}",serde_json::json!({"event":"mdm_projection_deferred","tenant":tenant,"phase":phase}));
                ProjectionWait::Blocked
            }).schedule(tenant, now, &mut retries)
        };
        Ok(delivery_next
            .min(projection_next)
            .saturating_duration_since(self.clock.now.now()))
    }

    fn record_fault(&self, key: (uuid::Uuid, i64), failed: bool) {
        let mut faults = self.readiness.failed.lock().expect("inventory faults");
        if failed {
            faults.insert(key);
        } else {
            faults.remove(&key);
        }
    }

    async fn project(
        &self,
        tenant: uuid::Uuid,
        tenant_id: TenantId,
        token: &CancellationToken,
    ) -> Result<ProjectionWait, WorkerFailure> {
        // A new projection operation may consume already committed facts from an older
        // execution. Its authorization does not rebind any unfinished collection run.
        let current = ExecutionBinding::new(self.storage, tenant_id, self.expected_epoch);
        let guard = tokio::select! { biased;
            () = token.cancelled() => return Ok(ProjectionWait::Idle),
            guard = self.delivery.execution(current) => guard.map_err(|_| WorkerFailure::ReportAuthority)?,
        };
        if token.is_cancelled() {
            return Ok(ProjectionWait::Idle);
        }
        let drain = CancellationToken::new();
        // Discovery groups all epochs of a tenant together. Keep the first claim
        // for the lifetime of this registration, including after a fence.
        let cached = self
            .projections
            .lock()
            .expect("projection handles")
            .get(&tenant)
            .cloned();
        let handles = match cached {
            Some(handles) => handles,
            None => {
                let handles = Arc::new(self.projection_handles(current, token).await.inspect_err(
                    |failure| {
                        if matches!(failure, WorkerFailure::HistoryExpired) {
                            self.latest_projection
                                .lock()
                                .expect("projection observation")
                                .insert(
                                    tenant_id,
                                    diagnostics::ProjectionObservation {
                                        run: None,
                                        started_at: self.clock.now.now(),
                                        last_completed_at: None,
                                    },
                                );
                        }
                    },
                )?);
                self.projections
                    .lock()
                    .expect("projection handles")
                    .insert(tenant, handles.clone());
                handles
            }
        };
        if token.is_cancelled() {
            return Ok(ProjectionWait::Idle);
        }
        let deadline = self.clock.deadline();
        let control = Control::new(
            &self.clock,
            deadline
                .instant()
                .saturating_duration_since(self.clock.origin),
            &drain,
        );
        let run = rss_projection::run_batched(
            handles.source.as_ref(),
            &handles.execution,
            &control,
            handles.limit(self.clock.policy),
        );
        {
            let mut latest = self
                .latest_projection
                .lock()
                .expect("projection observation");
            let last_completed_at = latest.get(&tenant_id).and_then(|p| p.last_completed_at);
            latest.insert(
                tenant_id,
                diagnostics::ProjectionObservation {
                    run: Some(run.observation()),
                    started_at: self.clock.now.now(),
                    last_completed_at,
                },
            );
        }
        let report = run.await;
        handles.next_page(
            &report,
            self.clock.policy,
            self.clock.now.now() >= deadline.instant(),
        );
        if let Some(latest) = self
            .latest_projection
            .lock()
            .expect("projection observation")
            .get_mut(&tenant_id)
        {
            latest.last_completed_at = Some(self.clock.now.now());
        }
        // The source guard also covers duplicate-event checkpoint advancement, which
        // intentionally skips the application effect. It has no writes to commit.
        let _ = guard.rollback().await;
        tracing::debug!(target:"rss_mdm.inventory_wait",%tenant,at_us=self.clock.now.now().saturating_duration_since(self.clock.origin).as_micros() as u64,applied=report.applied,duplicates=report.duplicates,filtered=report.filtered,stop=?report.stop,"Inventory projection slice");
        if report.applied > 0 {
            eprintln!(
                "{}",
                serde_json::json!({"event":"mdm_inventory_progress","tenant":tenant,"applied":report.applied})
            );
        }
        Ok(ProjectionWait::from_report(&report).unwrap_or_else(|error| {
            eprintln!("{}",serde_json::json!({"event":"mdm_projection_deferred","tenant":tenant,"phase":WorkerFailure::ProjectionRun,"kind":format!("{:?}",error.kind()),"sqlstate":error.diagnostic().and_then(|d| d.sqlstate())}));
            ProjectionWait::Blocked
        }))
    }
    async fn projection_handles(
        &self,
        binding: ExecutionBinding,
        token: &CancellationToken,
    ) -> Result<ProjectionHandles, WorkerFailure> {
        let scope = rss_mdm_inventory_postgres::projection_scope(binding.tenant());
        let source = Arc::new(
            PgSource::new(
                self.observation.clone(),
                JournalReadGrant::verify(
                    &JournalAuthority {
                        tenant: binding.tenant(),
                        token,
                    },
                    binding.tenant(),
                )
                .map_err(|_| WorkerFailure::JournalAuthority)?,
                scope.source().clone(),
                self.clock.policy.page_bytes,
            )
            .map(PgSource::into_local)
            .map_err(|_| WorkerFailure::JournalAuthority)?,
        );
        let control = Control::new(&self.clock, self.clock.startup_cutoff(), token);
        let definition = rss_mdm_inventory_postgres::definition();
        // The durable generation is available through receipt_status. Both pending
        // and settled carry the same checkpoint, independent of the queried event ID.
        let probe =
            rss_projection::ReceiptQuery::new(scope.clone(), definition, scope.generation())
                .map_err(|_| WorkerFailure::ProjectionInitialize)?;
        match self
            .projection
            .receipt_status(&probe, &control)
            .await
            .map_err(|_| WorkerFailure::ProjectionInitialize)?
        {
            rss_projection::ReceiptStatus::Uninitialized => {
                if source
                    .bounds(&control)
                    .await
                    .map_err(|_| WorkerFailure::ProjectionInitialize)?
                    .expired_through
                    .is_some()
                {
                    return Err(WorkerFailure::HistoryExpired);
                }
                self.projection
                    .initialize(
                        &scope,
                        &definition,
                        GenerationStart::beginning(),
                        ReplayBound::Live,
                        &control,
                    )
                    .await
                    .map_err(|_| WorkerFailure::ProjectionInitialize)?;
            }
            rss_projection::ReceiptStatus::Pending(checkpoint)
            | rss_projection::ReceiptStatus::Settled(checkpoint) => {
                if checkpoint.bound != ReplayBound::Live {
                    return Err(WorkerFailure::ProjectionInitialize);
                }
            }
        }
        let claim = self
            .projection
            .takeover(&scope, &definition, &control)
            .await
            .map_err(|_| WorkerFailure::ProjectionTakeover)?;
        let execution = self
            .projection
            .projection(
                claim,
                rss_mdm_inventory_postgres::Inventory::new(source.clone(), binding),
            )
            .map_err(|_| WorkerFailure::ProjectionCompose)?;
        Ok(ProjectionHandles {
            source,
            execution,
            page_size: AtomicU32::new(self.clock.policy.max_page.get()),
        })
    }
    /// Called only after product permission and current scope resolution. Inspect authoritative RSS facts.
    pub async fn inspect(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        run: &Run,
        deadline: Deadline,
        cancellation: rss_request_context::Cancellation<'_>,
    ) -> Result<DeliveryStatus, Error> {
        if run.scope.tenant() != binding.tenant() {
            return Err(Error::Forbidden);
        }
        let Some(batch) = run.batch() else {
            return Ok(DeliveryStatus::NO_BATCH);
        };
        self.inspect_report(binding.tenant(), &run.scope, batch, deadline, cancellation)
            .await
    }

    pub async fn inspect_report(
        &self,
        tenant: rss_request_context::TenantId,
        scope: &Scope,
        batch: &rss_observation::Batch,
        deadline: Deadline,
        cancellation: rss_request_context::Cancellation<'_>,
    ) -> Result<DeliveryStatus, Error> {
        if scope.tenant() != tenant {
            return Err(Error::Forbidden);
        }
        let token = CancellationToken::new();
        let work = async {
            let grant = ReadGrant::verify(&ReadAuthority(scope), scope.clone())
                .map_err(|_| unavailable())?;
            let receipt = self
                .observation
                .lookup(&grant, batch.id(), deadline)
                .await
                .map_err(|_| unavailable())?;
            if matches!(&receipt,rss_observation::LookupOutcome::Found(record) if record.scope()!=scope || record.batch()!=batch)
            {
                return Err(unavailable());
            }
            let event = batch
                .fingerprint(scope)
                .map_err(|_| unavailable())?
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            let control = Control::new(
                &self.clock,
                deadline
                    .instant()
                    .saturating_duration_since(self.clock.origin),
                &token,
            );
            let query = rss_projection::ReceiptQuery::new(
                rss_mdm_inventory_postgres::projection_scope(tenant),
                rss_mdm_inventory_postgres::definition(),
                event,
            )
            .map_err(|_| unavailable())?;
            let projected = self
                .projection
                .receipt_status(&query, &control)
                .await
                .map_err(|_| unavailable())?
                .is_settled();
            Ok(DeliveryStatus::from_lookup(
                receipt,
                projected,
                matches!(batch.body(), rss_observation::Body::Snapshot(_)),
            ))
        };
        tokio::select! { biased;
            () = cancellation.cancelled() => { token.cancel(); Err(unavailable()) },
            result = work => result,
        }
    }
}

#[cfg(test)]
#[path = "../tests/runtime.rs"]
mod unit;

// Narrow schema adapter for the actual RSS serializer, not an alternate observation DTO.
// ref: rss@3de9b9eb7c43fad5ed39a02e41a035464224d3fb crates/observation/src/state.rs.
fn observation_decision_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    use rss_observation::NeedSnapshot as N;
    let need = serde_json::json!({"type":"string","enum":[N::MissingBaseline,N::BaselineMismatch,N::Gap,N::BaselineExpired,N::Partial,N::CollectionFailed]});
    let id = serde_json::json!({"type":"string","minLength":1,"maxLength":256});
    let uint = serde_json::json!({"type":"integer","format":"uint64","minimum":0});
    let baseline = serde_json::json!({"type":"object","required":["id","coverage","expiresAt"],"properties":{
        "id":id,"coverage":rss_mdm_inventory::coverage_schema(generator),"expiresAt":uint
    },"additionalProperties":false});
    let state = serde_json::json!({"type":"object","required":["version","revision","highWater","cursor","baseline","need"],"properties":{
        "version":{"type":"integer","const":1},"revision":uint,
        "highWater":{"anyOf":[uint,{"type":"null"}]},"cursor":{"anyOf":[uint,{"type":"null"}]},
        "baseline":{"anyOf":[baseline,{"type":"null"}]},"need":{"anyOf":[need,{"type":"null"}]}
    },"additionalProperties":false});
    let outcome = serde_json::json!({"oneOf":[
        {"type":"string","enum":[rss_observation::SyncOutcome::Snapshot,rss_observation::SyncOutcome::Delta,rss_observation::SyncOutcome::Stale]},
        {"type":"object","required":["needSnapshot"],"properties":{"needSnapshot":need},"additionalProperties":false}
    ]});
    schemars::json_schema!({"type":"object","required":["version","before","after","outcome"],"properties":{
        "version":{"type":"integer","const":1},"before":state,"after":state,"outcome":outcome
    },"additionalProperties":false,"x-rss-owner":"rss-observation::Decision"})
}
