//! Bounded lifecycle for the two fixed product local projection lanes.
mod observations;
use crate::delivery_capacity::{Capacity, PROJECTION_SLOTS, Slot};
use crate::{Error, Failure};
use futures::{Stream, StreamExt};
use observations::Evidence;
use rss_transactional_messaging::transaction::IngressValidator;
use rss_transactional_messaging::{
    fence::ExecutionBinding,
    inbox::ConsumerGroup,
    message::MessagingDomain,
    policy::{DeliveryBudget, LeaseRenewalPolicy, OperationDeadline},
};
use rss_transactional_messaging_postgres::PgConsumerEffect;
use rss_transactional_messaging_postgres::{
    PgConfig, PgError, PgLocalProjection, PgPassword, PgPrivateCa, PgProjectionOutcome,
    PgRecoveryCapture, PgRuntime,
};
use std::{num::NonZeroUsize, sync::Arc, time::Duration};

// RSS reserves one connection in each dedicated projection pool for lease renewal.
pub(crate) use crate::delivery_capacity::PROJECTION_CONNECTIONS as CONNECTIONS;

#[derive(Default)]
pub(crate) struct Health {
    task: std::sync::OnceLock<rss_runtime::TaskStatus>,
    observed: std::sync::atomic::AtomicBool,
    failed: std::sync::atomic::AtomicBool,
    observations: std::sync::Mutex<observations::Observations>,
}
impl Health {
    pub(crate) fn state(&self) -> Option<rss_runtime::TaskState> {
        self.task.get().map(rss_runtime::TaskStatus::current)
    }
    pub(crate) fn observed(&self) -> bool {
        self.observed.load(std::sync::atomic::Ordering::Acquire)
    }
    pub(crate) fn failed(&self) -> bool {
        self.failed.load(std::sync::atomic::Ordering::Acquire)
            || self
                .observations
                .lock()
                .expect("projection observations")
                .failed()
    }
}
pub(crate) struct Lane<'a> {
    database: &'a crate::config::Database,
    domain: &'static str,
    consumer: &'static str,
    name: &'static str,
    scopes: &'static str,
    tenant_tables: &'static [&'static str],
}
impl<'a> Lane<'a> {
    pub(crate) fn scope_group(config: &'a crate::config::Config) -> Self {
        Self {
            database: &config.scope_group_database,
            tenant_tables: &["mdm_scope.group_changes", "mdm_scope.asset_dispatch"],
            domain: rss_mdm_scope_service::group_changes::DOMAIN,
            consumer: rss_mdm_scope_service::group_changes::CONSUMER,
            name: "scope-group-delivery",
            scopes: "SELECT * FROM mdm_group.delivery_scopes($1,$2)",
        }
    }
    pub(crate) fn asset_input(config: &'a crate::config::Config) -> Self {
        Self {
            database: &config.asset_input_database,
            tenant_tables: &[
                "mdm_assets.group_dispatch",
                "mdm_devices.checkpoints",
                "mdm_compliance.dispatch",
                "mdm_scope.asset_dispatch",
                "mdm_planning.configuration_source_dispatch",
                "mdm_devices.control_source_dispatch",
                "mdm_software_deployment.device_source_dispatch",
            ],
            domain: crate::asset_inputs::DOMAIN,
            consumer: crate::asset_inputs::CONSUMER,
            name: "asset-input-delivery",
            scopes: "SELECT * FROM mdm_devices.asset_delivery_scopes($1,$2)",
        }
    }
}
pub(crate) struct Delivery<H, V> {
    name: &'static str,
    health: Arc<Health>,
    runtime: Arc<PgRuntime>,
    storage: rss_transactional_messaging::fence::StorageIdentity,
    read_pool: sqlx::PgPool,
    scopes: &'static str,
    projection: PgLocalProjection<H, rss_mdm_native_protection::Protector>,
    validator: V,
    writer: rss_transactional_messaging_postgres::PgOutboxWriter,
    #[cfg(test)]
    claim_fault: std::sync::Mutex<Option<rss_transactional_messaging_postgres::PgTransactionFault>>,
}
fn deadline() -> OperationDeadline {
    OperationDeadline::from_remaining(Duration::from_secs(6))
}
// Claimed effects drain to their durable outcome. Advisory reads may end as soon as shutdown begins.
async fn read_while_running<T>(
    stop: &tokio_util::sync::CancellationToken,
    read: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::select! { biased; () = stop.cancelled() => None, result = read => Some(result) }
}
fn unavailable() -> Error {
    Error::Unavailable(Failure::Database)
}
impl<H, V> Delivery<H, V>
where
    H: PgConsumerEffect<Vec<u8>> + Send + Sync + 'static,
    V: IngressValidator<Vec<u8>> + Send + Sync + 'static,
{
    pub(crate) fn open<'a>(
        config: &'a crate::config::Config,
        read_pool: sqlx::PgPool,
        protection: Arc<rss_mdm_native_protection::Protector>,
        health: Arc<Health>,
        lane: Lane<'a>,
        bind: impl FnOnce(
            Arc<PgRuntime>,
            rss_transactional_messaging::fence::ExecutionBinding,
            rss_reconcile_postgres::PgMessagingStore,
        ) -> (H, V)
        + Send
        + 'a,
    ) -> futures::future::BoxFuture<'a, Result<Arc<Self>, Error>> {
        Box::pin(async move {
            let db = lane.database;
            let binding = config.management_binding()?;
            let pg = PgConfig::new(
                &db.host,
                db.port,
                &db.name,
                &db.user,
                PgPassword::new(crate::config::secret(&db.password_file)?.as_str()),
                PgPrivateCa::from_pem(
                    crate::config::read(&db.ca_file, 1024 * 1024, false)?.to_vec(),
                )
                .map_err(|_| Error::Malformed)?,
            )
            .with_pool_limits(0, CONNECTIONS);
            let startup_error = |stage, error| {
                let failure = PollFailure::storage(stage, error);
                tracing::error!(target: "rss_mdm_app::storage_diagnostic", lane=lane.name,
                    stage, reason=failure.reason(), "projection startup failed");
                unavailable()
            };
            let runtime = Arc::new(
                PgRuntime::connect(pg, crate::lifecycle::RuntimeTimer, binding.storage())
                    .await
                    .map_err(|e| startup_error("connect", e))?,
            );
            let result = async {
                let tables = lane.tenant_tables;
                let active = runtime.local_tx(binding, deadline(), move |tx| Box::pin(async move {
                    tx.with_connection(move |c| Box::pin(async move {
                        sqlx::query_scalar::<_,bool>(
                            "SELECT bool_and(pg_catalog.row_security_active(t::regclass)) FROM unnest(
                             $1::text[] || ARRAY['rss_transactional_messaging.inbox','rss_transactional_messaging.outbox',
                             'rss_transactional_messaging.outbox_partitions','rss_transactional_messaging.consumer_dead_letter',
                             'rss_transactional_messaging.tenant_epoch','rss_reconcile.targets','rss_reconcile.resources',
                             'rss_reconcile.target_resources','rss_reconcile.scans']) AS t")
                            .bind(tables).fetch_one(c).await
                    })).await
                })).await.fold(Ok,Err,Err,Err,Err,Err).map_err(|e| startup_error("tenant_rls", e))?;
                if !active {
                    tracing::error!(target: "rss_mdm_app::storage_diagnostic",lane=lane.name,
                        stage="tenant_rls",reason="inactive", "projection startup failed");
                    return Err(Error::Configuration(crate::ConfigIssue::BusinessDatabase));
                }
                let messaging = Box::pin(rss_reconcile_postgres::PgMessagingStore::new(
                    runtime.clone(),
                    binding,
                    deadline(),
                ))
                .await
                .map_err(|e| startup_error("messaging", e))?;
                let (effect, validator) = bind(runtime.clone(), binding, messaging);
                let capture = PgRecoveryCapture::new(runtime.clone(), protection, deadline())
                    .await
                    .map_err(|e| startup_error("recovery_capture", e.into()))?;
                let projection = PgLocalProjection::new(
                    capture,
                    ConsumerGroup::parse(lane.consumer).expect("constant consumer"),
                    MessagingDomain::parse(lane.domain).expect("constant domain"),
                    effect,
                    DeliveryBudget::new(
                        Duration::from_secs(30),
                        Duration::from_secs(6),
                        Duration::from_secs(6),
                        Duration::from_secs(2),
                    )
                    .map_err(|_| Error::Malformed)?,
                    LeaseRenewalPolicy::from_ttl(Duration::from_secs(30))
                        .map_err(|_| Error::Malformed)?,
                )
                .map_err(|e| startup_error("projection", e))?;
                Ok(Arc::new(Self {
                    name: lane.name,
                    #[cfg(test)]
                    claim_fault: std::sync::Mutex::new(None),
                    health,
                    runtime: runtime.clone(),
                    storage: binding.storage(),
                    read_pool,
                    scopes: lane.scopes,
                    projection,
                    validator,
                    writer: rss_transactional_messaging_postgres::PgOutboxWriter::new(runtime.clone(), MessagingDomain::parse(lane.domain).expect("constant domain")),
                }))
            }
            .await;
            if result.is_err() {
                runtime.close().await;
            }
            result
        })
    }

    #[cfg(test)]
    pub(crate) fn inject_claim_fault(
        &self,
        fault: rss_transactional_messaging_postgres::PgTransactionFault,
    ) {
        *self.claim_fault.lock().expect("claim fault") = Some(fault);
    }
    #[cfg(test)]
    pub(crate) fn recovery_failed(&self) -> bool {
        self.health.failed()
    }
    #[cfg(test)]
    pub(crate) fn inject_projection_fault(
        &self,
        fault: rss_transactional_messaging_postgres::PgTransactionFault,
        before: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), PgError> {
        self.projection.inject_next_projection_fault(fault, before)
    }
    #[cfg(test)]
    pub(crate) fn unresolved_transactions(&self) -> Vec<&'static str> {
        self.health
            .observations
            .lock()
            .expect("projection observations")
            .statuses()
    }
    async fn poll(
        &self,
        binding: ExecutionBinding,
        cancel: &tokio_util::sync::CancellationToken,
        mut slots: Vec<Slot>,
    ) -> Result<usize, PollFailure> {
        let Some(dead) = read_while_running(
            cancel,
            self.projection.has_dead_letters(binding, deadline()),
        )
        .await
        else {
            return Ok(0);
        };
        if dead.map_err(|e| PollFailure::storage("dead_letters", e))? {
            return Err(PollFailure::RecoveryRequired("dead_letters"));
        }
        if cancel.is_cancelled() {
            return Ok(0);
        }
        #[cfg(test)]
        if let Some(fault) = self.claim_fault.lock().expect("claim fault").take() {
            self.runtime.inject_next_transaction_fault(fault);
        }
        let batch = self
            .projection
            .project_batch(
                binding,
                &self.validator,
                NonZeroUsize::new(slots.len()).expect("admitted projection"),
                OperationDeadline::from_remaining(Duration::from_secs(1)),
                Duration::from_secs(6),
            )
            .await
            .map_err(|e| self.source_failure(binding, "claim", e))?;
        // RSS may claim fewer heads than requested. Its stream bounds tell us
        // how many reservations can be returned before a slow effect completes.
        if let Some(upper) = batch.size_hint().1 {
            slots.truncate(upper);
        }
        let outcomes = batch
            .map(|item| {
                let slot = slots.pop().expect("claimed head has an execution slot");
                async move {
                    let _slot = slot;
                    self.outcome(binding, item, cancel).await
                }
            })
            .buffer_unordered(PROJECTION_SLOTS);
        tokio::pin!(outcomes);
        let mut progress = 0;
        let mut failure = None;
        while let Some(result) = outcomes.next().await {
            match result {
                Ok(committed) => progress += usize::from(committed),
                Err(error) => failure = failure.max(Some(error)),
            }
        }
        failure.map_or(Ok(progress), Err)
    }

    async fn outcome(
        &self,
        binding: ExecutionBinding,
        item: rss_transactional_messaging_postgres::PgProjectionItem,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<bool, PollFailure> {
        let message = item.message_id().clone();
        match item.into_outcome() {
            Ok(PgProjectionOutcome::Attempt(attempt)) => {
                let (outcome, recovery, cleanup) = attempt.into_parts();
                use rss_transactional_messaging::observability::TransactionalMessagingTransactionStatus as Status;
                use rss_transactional_messaging::transaction::LocalTxAttempt as A;
                let status = outcome.status();
                if status == Status::Committed && cleanup.is_none() {
                    return Ok(true);
                }
                let business = outcome.fold(
                    |_| A::committed(()),
                    |e| A::not_started(Some(e)),
                    |e| A::rolled_back(Some(e)),
                    || A::rollback_failed(None),
                    || A::commit_unknown(None),
                    || A::fenced(None),
                );
                self.health
                    .observations
                    .lock()
                    .expect("projection observations")
                    .record(
                        Evidence::Consumer {
                            binding,
                            message,
                            business,
                            recovery: Box::new(recovery),
                            cleanup,
                        },
                        self.name,
                    );
                // Cancellation ends advisory reads, never changes an already observed transaction.
                self.verify_one(cancel).await;
                Err(match status {
                    Status::CommitUnknown | Status::RollbackFailed => {
                        PollFailure::RecoveryRequired("effect")
                    }
                    Status::PermissionDenied => PollFailure::PermissionDenied("effect"),
                    _ => PollFailure::Unavailable("effect"),
                })
            }
            Ok(PgProjectionOutcome::InProgress) => Ok(false),
            Ok(
                PgProjectionOutcome::SourceCorrupt
                | PgProjectionOutcome::DeliveryExpired
                | PgProjectionOutcome::Rejected(_),
            ) => {
                tracing::error!(target: "rss_mdm_app::storage_diagnostic", event="mdm_projection_failure", worker=self.name, tenant=%binding.tenant(), epoch=binding.epoch().get(), message_id=message.as_str(), status="dead_lettered", "projection ingress isolated");
                Err(PollFailure::RecoveryRequired("ingress"))
            }
            Err(e) => Err(self.source_failure(binding, "delivery", e)),
        }
    }
    fn source_failure(
        &self,
        binding: ExecutionBinding,
        stage: &'static str,
        error: PgError,
    ) -> PollFailure {
        if let PgError::Outbox(failure) = error {
            self.health
                .observations
                .lock()
                .expect("projection observations")
                .record(
                    Evidence::Source {
                        binding,
                        stage,
                        failure,
                    },
                    self.name,
                );
            PollFailure::RecoveryRequired(stage)
        } else {
            PollFailure::storage(stage, error)
        }
    }
    async fn verify_one(&self, cancel: &tokio_util::sync::CancellationToken) {
        let next = self
            .health
            .observations
            .lock()
            .expect("projection observations")
            .next();
        let Some(original) = next else {
            return;
        };
        let confirmed = match original.evidence.as_ref() {
            Evidence::Consumer { recovery, .. } => {
                matches!(
                    read_while_running(
                        cancel,
                        self.projection.resolve(
                            recovery,
                            OperationDeadline::from_remaining(Duration::from_secs(1))
                        )
                    )
                    .await,
                    Some(Ok(Some(_)))
                )
            }
            Evidence::Source { failure, .. } => {
                self.verify_source(failure, &original.source, cancel).await
            }
        };
        if confirmed {
            self.health
                .observations
                .lock()
                .expect("projection observations")
                .confirmed(&original);
            tracing::info!(
                target: "rss_mdm_app::storage_diagnostic",
                event = "mdm_projection_recovered",
                worker = self.name,
                "original projection durable receipt confirmed"
            );
        }
    }

    async fn verify_source(
        &self,
        failure: &rss_transactional_messaging_postgres::PgOutboxFailure,
        source: &Option<rss_transactional_messaging::outbox::OutboxMessage>,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> bool {
        let settled = match failure.recovery() {
            Some(recovery) => matches!(
                read_while_running(
                    cancel,
                    self.projection.resolve_outbox_settlement(
                        recovery,
                        OperationDeadline::from_remaining(Duration::from_secs(1)),
                    )
                )
                .await
                .map(|a| a.into_result()),
                Some(Ok(Some(_)))
            ),
            None => false,
        };
        if settled {
            true
        } else if let Some(message) = source {
            // A later claim may complete the goal even when the original claim or
            // Retry settlement has no terminal receipt. Preserve the original outcome.
            read_while_running(
                cancel,
                rss_mdm_work_page::relay::published(&self.runtime, &self.writer, message),
            )
            .await
                == Some(true)
        } else {
            false
        }
    }

    async fn batch(
        &self,
        key: (uuid::Uuid, i64),
        stop: &tokio_util::sync::CancellationToken,
        budget: &Arc<Capacity>,
    ) -> Result<Duration, PollFailure> {
        let Some(slots) = budget.acquire(self.name, key.0, stop).await else {
            return Ok(Duration::ZERO);
        };
        let tenant = rss_request_context::TenantId::parse(&key.0.to_string())
            .map_err(|_| PollFailure::Unavailable("binding"))?;
        let epoch = rss_transactional_messaging::fence::Epoch::new(key.1)
            .map_err(|_| PollFailure::Unavailable("binding"))?;
        let binding = ExecutionBinding::new(self.storage, tenant, epoch);
        if self.poll(binding, stop, slots).await? > 0 {
            return Ok(Duration::ZERO);
        }
        // The advisory read uses this same pool. Keep its renewal connection available.
        let Some(_slots) = budget.acquire(self.name, key.0, stop).await else {
            return Ok(Duration::ZERO);
        };
        read_while_running(stop, self.next_delay(binding))
            .await
            .transpose()
            .map(|delay| delay.unwrap_or_default())
            .map_err(|e| PollFailure::storage("next_wakeup", e))
    }
    pub(crate) async fn next_delay(
        &self,
        binding: ExecutionBinding,
    ) -> Result<Duration, rss_transactional_messaging_postgres::PgError> {
        let wake = self.projection.next_wakeup(binding, deadline()).await?;
        if wake.due_now() {
            return Ok(Duration::from_millis(100));
        }
        Ok(wake.next_deadline().map_or(Duration::from_secs(60), |d| {
            d.instant()
                .saturating_duration_since(rss_request_context::Clock::now(
                    &crate::lifecycle::RuntimeTimer,
                ))
        }))
    }
    pub(crate) fn registration(
        self: Arc<Self>,
        notify: Arc<tokio::sync::Notify>,
    ) -> rss_runtime::ManagedTaskRegistration {
        let (task, status) = rss_runtime::ManagedTask::prepare(self.name, Duration::from_secs(8));
        let _ = self.health.task.set(status);
        task.into_registration(move |stop| async move {
            let budget = Capacity::projection();
            let result: Result<(), std::convert::Infallible> = rss_mdm_work_page::run_partitioned(
                (budget.total(), budget.batches_per_binding()),
                Duration::from_secs(60),
                &stop,
                &notify,
                (
                    |key: (uuid::Uuid, i64)| key.0,
                    |after: Option<(uuid::Uuid, i64)>| {
                        let lane = &self;
                        let cancel = &stop;
                        async move {
                            lane.verify_one(cancel).await;
                            sqlx::query_as(lane.scopes)
                                .bind(after.map(|key| key.0))
                                .bind(after.map(|key| key.1))
                                .fetch_all(&lane.read_pool)
                                .await
                                .map_err(|error| {
                                    let code = error.as_database_error().and_then(|e| e.code());
                                    tracing::error!(target: "rss_mdm_app::storage_diagnostic",
                                        lane = lane.name,
                                        stage = "discovery",
                                        reason = if code.as_deref()==Some("42501") { "permission_denied" } else { "unavailable" },
                                        sqlstate = code.as_deref(),
                                        "projection discovery failed"
                                    );
                                    rss_mdm_work_page::Failure::Retry
                                })
                        }
                    },
                ),
                |key| {
                    let lane = self.clone();
                    let budget = budget.clone();
                    let cancel = stop.clone();
                    async move {
                        lane.batch(key, &cancel, &budget).await.map_err(|error| {
                            tracing::error!(target: "rss_mdm_app::storage_diagnostic",
                                event="local_delivery_unavailable", worker=lane.name, tenant=%key.0, epoch=key.1,
                                stage=error.stage(), reason=error.reason(),
                                recoveryRequired=matches!(error, PollFailure::RecoveryRequired(_)),
                                "local projection failed");
                            rss_mdm_work_page::Failure::Retry
                        })
                    }
                },
                |failed| {
                    self.health
                        .failed
                        .store(failed || self.health.observations.lock().expect("projection observations").failed(), std::sync::atomic::Ordering::Release);
                    self.health
                        .observed
                        .store(true, std::sync::atomic::Ordering::Release);
                },
            )
            .await;
            match result { Ok(()) => Ok(()), Err(never) => match never {} }
        })
    }
}
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum PollFailure {
    Unavailable(&'static str),
    PermissionDenied(&'static str),
    RecoveryRequired(&'static str),
}
impl PollFailure {
    fn storage(stage: &'static str, error: PgError) -> Self {
        match error {
            PgError::PermissionDenied(_) => Self::PermissionDenied(stage),
            _ => Self::Unavailable(stage),
        }
    }
    fn stage(self) -> &'static str {
        match self {
            Self::Unavailable(stage)
            | Self::PermissionDenied(stage)
            | Self::RecoveryRequired(stage) => stage,
        }
    }
    fn reason(self) -> &'static str {
        match self {
            Self::PermissionDenied(_) => "permission_denied",
            Self::RecoveryRequired(_) => "recovery_required",
            Self::Unavailable(_) => "unavailable",
        }
    }
}

pub(crate) struct Resource<H, V>(pub Arc<Delivery<H, V>>);
impl<H, V> rss_runtime::ManagedResource for Resource<H, V>
where
    H: PgConsumerEffect<Vec<u8>> + Send + Sync + 'static,
    V: IngressValidator<Vec<u8>> + Send + Sync + 'static,
{
    fn name(&self) -> &str {
        self.0.name
    }
    fn shutdown_timeout(&self) -> Duration {
        Duration::from_secs(8)
    }
    async fn shutdown(&self) -> Result<(), rss_runtime::ShutdownError> {
        self.0.runtime.close().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::read_while_running;
    #[tokio::test]
    async fn shutdown_ends_receipt_reads_and_skips_late_recovery_queries() {
        let stop = tokio_util::sync::CancellationToken::new();
        let read = read_while_running(&stop, std::future::pending::<()>());
        tokio::pin!(read);
        assert!(futures::poll!(&mut read).is_pending());
        stop.cancel();
        assert_eq!(read.await, None);
        let late = read_while_running(&stop, async {
            panic!("receipt read started after shutdown")
        })
        .await;
        assert_eq!(late, None::<()>);
    }
}
