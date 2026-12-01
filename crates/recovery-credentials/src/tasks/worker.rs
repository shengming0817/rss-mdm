//! Durable credential work uses the host's store, runtime and shared process concurrency budget.
use crate::tasks::{Error, Service};
use rss_mdm_audit_integration::RequestAudit;
use rss_reconcile::{ActualState, DesiredState, ReconcileDiff, ReconcileStep, Reconciler};
use rss_transactional_messaging::outbox::OutboxRelayStore;
use rss_transactional_messaging_postgres::{PgOutboxStore, PgTransaction};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use uuid::Uuid;
pub struct Worker {
    read_pool: sqlx::PgPool,
    storage: rss_transactional_messaging::fence::StorageIdentity,
    readiness: rss_mdm_recovery_observation::Readiness<
        rss_transactional_messaging_postgres::PgOutboxRecovery,
    >,
    service: Arc<Service>,
    store: rss_mdm_work_page::scheduler::Scheduler,
    outbox: Arc<PgOutboxStore<()>>,
    budget: Arc<rss_mdm_work_page::capacity::Capacity>,
}
impl Worker {
    pub fn profile(&self) -> rss_mdm_install_support::StorageProfile {
        self.service.profile()
    }
    pub fn new(
        read_pool: sqlx::PgPool,
        storage: rss_transactional_messaging::fence::StorageIdentity,
        profile: rss_mdm_install_support::StorageProfile,
        service: Arc<Service>,
        store: rss_mdm_work_page::scheduler::Scheduler,
        budget: Arc<rss_mdm_work_page::capacity::Capacity>,
    ) -> std::result::Result<Self, Error> {
        let delivery = rss_transactional_messaging::policy::DeliveryBudget::new(
            Duration::from_secs(60),
            Duration::from_secs(6),
            Duration::from_secs(6),
            Duration::from_secs(6),
        )
        .map_err(|_| Error::Invariant)?;
        let outbox = Arc::new(
            PgOutboxStore::new(
                service.transactions.runtime.clone(),
                crate::tasks::actions::production::messaging_domain(profile),
                delivery,
            )
            .map_err(|_| Error::Unavailable)?,
        );
        let readiness = rss_mdm_recovery_observation::Readiness::new(
            match profile {
                rss_mdm_install_support::StorageProfile::Mdm => "mdm.recovery.credentials.v1",
                rss_mdm_install_support::StorageProfile::Da => "da.recovery.credentials.v1",
            },
            service.accepts_new_work(),
            false,
        );
        Ok(Self {
            read_pool,
            storage,
            readiness,
            service,
            store,
            outbox,
            budget,
        })
    }
    pub fn registration(
        self: Arc<Self>,
        policy: rss_reconcile::Policy,
        drain: std::time::Duration,
        notify: Arc<tokio::sync::Notify>,
    ) -> rss_runtime::ManagedTaskRegistration {
        let profile = self.service.profile();

        let (task, status) = rss_runtime::ManagedTask::prepare(
            match profile {
                rss_mdm_install_support::StorageProfile::Mdm => "mdm-credential-recovery",
                rss_mdm_install_support::StorageProfile::Da => "da-credential-recovery",
            },
            drain,
        );
        self.readiness.bind(status);
        task.into_registration(move |stop| async move {
            let profile = self.service.profile();
            let service = self.as_ref();
            let owner = self.clone();
            let budget = self.budget.clone();
            let result = rss_mdm_work_page::reconcile::run(
                &budget,
                policy,
                &stop,
                &notify,
                |after| async move {
                    let discovered = tokio::time::timeout(
                        Duration::from_secs(5),
                        sqlx::query_scalar(match service.service.profile() {
                            rss_mdm_install_support::StorageProfile::Mdm => {
                                "SELECT tenant_id FROM mdm_recovery_tasks.runs_work_scopes($1)"
                            }
                            rss_mdm_install_support::StorageProfile::Da => {
                                "SELECT tenant_id FROM rss_da.credential_runs_work_scopes($1)"
                            }
                        })
                        .bind(after)
                        .fetch_all(&service.read_pool),
                    )
                    .await
                    .map_err(|_| rss_reconcile::ErrorKind::Deadline)
                    .and_then(|page| page.map_err(|error| crate::discovery::classify(&error)));
                    service
                        .readiness
                        .discovery(discovered.as_ref().map(|_| ()).map_err(|kind| *kind));
                    discovered
                },
                move |tenant, slots, stop| {
                    let owner = owner.clone();
                    async move {
                        let tenant = rss_request_context::TenantId::parse(&tenant.to_string())
                            .map_err(|_| {
                                rss_reconcile::Error::new(rss_reconcile::ErrorKind::InvalidInput)
                            })?;
                        let scope = crate::tasks::wake::scope(profile, tenant);
                        rss_mdm_work_page::reconcile::batch(
                            (&owner.recovery_store(), owner.as_ref()),
                            slots,
                            &scope,
                            policy,
                            &stop,
                            |event| {
                                owner.readiness.observe(&event);
                            },
                        )
                        .await
                    }
                },
            )
            .await
            .map_err(rss_runtime::ShutdownError::new);
            self.readiness.stop();
            result
        })
    }
    pub fn health(&self) -> rss_mdm_recovery_observation::Health {
        self.readiness.health()
    }
    pub fn recovery_store(
        &self,
    ) -> impl rss_reconcile::DurableStore<Claim = rss_reconcile_postgres::PgClaim> + '_ {
        rss_mdm_recovery_observation::ObservedStore::new(&self.store, &self.readiness)
    }
    pub fn record_relay_health<T>(&self, result: &std::result::Result<T, Error>) {
        self.readiness.relay_round(
            result
                .as_ref()
                .map(|_| ())
                .map_err(|e| failure(e.clone()).kind()),
        );
    }
    pub async fn claim_relay(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        limit: std::num::NonZeroUsize,
    ) -> rss_transactional_messaging::transaction::LocalTxAttempt<
        Vec<(
            rss_transactional_messaging::outbox::OutboxMessage,
            impl Future<Output = rss_mdm_work_page::relay::Attempt<Error>> + Send + '_,
        )>,
        rss_transactional_messaging::outbox::OutboxFailure,
    > {
        if !self.service.accepts_new_work() {
            return rss_transactional_messaging::transaction::LocalTxAttempt::not_started(
                rss_transactional_messaging::outbox::OutboxFailure::new(
                    rss_transactional_messaging::error::MessagingError::new(
                        rss_transactional_messaging::error::MessagingErrorKind::Permanent,
                        Error::Forbidden,
                    ),
                    Vec::new(),
                ),
            );
        }
        let claims = self
            .outbox
            .claim_partition_heads(binding, limit, crate::tasks::transaction::deadline())
            .await;
        claims.map(|claims| {
            claims
                .into_iter()
                .map(|claim| {
                    (
                        rss_transactional_messaging::outbox::OutboxMessage::new(
                            binding,
                            PgOutboxStore::<()>::message(&claim),
                        ),
                        self.relay_claim(binding, claim),
                    )
                })
                .collect()
        })
    }
    async fn relay_claim(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        claim: rss_transactional_messaging_postgres::PgOutboxClaim,
    ) -> rss_mdm_work_page::relay::Attempt<Error> {
        use rss_transactional_messaging::transaction::LocalTxAttempt;
        let message = PgOutboxStore::<()>::message(&claim);

        let id = message
            .message_id()
            .as_str()
            .strip_prefix("credential.")
            .and_then(|s| Uuid::parse_str(s).ok());
        let business = match id {
            Some(id) => {
                self.service
                    .accept_action_dispatch(binding, id, message.fingerprint().as_bytes().to_vec())
                    .await
            }
            None => LocalTxAttempt::not_started(Error::Invariant),
        };
        rss_mdm_work_page::relay::settle(
            &self.outbox,
            claim,
            business,
            permanent,
            crate::tasks::transaction::deadline(),
        )
        .await
    }
}
fn permanent(e: &Error) -> bool {
    matches!(
        e,
        Error::Malformed | Error::Forbidden | Error::Unauthorized | Error::Invariant
    )
}
fn failure(e: Error) -> rss_reconcile::Error {
    let kind = match e {
        Error::CommitUnknown => rss_reconcile::ErrorKind::CommitUnknown,
        Error::RollbackFailed => rss_reconcile::ErrorKind::RollbackFailed,
        Error::Conflict => rss_reconcile::ErrorKind::Fenced,
        ref e if permanent(e) => rss_reconcile::ErrorKind::Permanent,
        _ => rss_reconcile::ErrorKind::Transient,
    };
    rss_reconcile::Error::new(kind)
}
impl Reconciler<rss_reconcile_postgres::PgClaim> for Worker {
    type State = bool;
    async fn observe<T: rss_reconcile::Timer>(
        &self,
        claim: &rss_reconcile_postgres::PgClaim,
        control: &rss_reconcile::Control<'_, T>,
    ) -> std::result::Result<ReconcileStep<ReconcileDiff<bool>>, rss_reconcile::Error> {
        let binding = self.execution(claim, control).await?;
        let profile = self.service.profile();

        control.check()?;
        if claim.target().scope().reconciler()
            != (match profile {
                rss_mdm_install_support::StorageProfile::Mdm => "mdm.recovery.credentials.v1",
                rss_mdm_install_support::StorageProfile::Da => "da.recovery.credentials.v1",
            })
        {
            return Err(failure(Error::Invariant));
        }
        let service = &self.service;
        let pending = crate::tasks::transaction::inspect_budget(
            &service.transactions.runtime,
            binding,
            rss_transactional_messaging::policy::OperationDeadline::from_remaining(
                control.remaining(),
            ),
            (service.as_ref(), claim.target().entity()),
            |ctx, tx| Box::pin(async move { pending_in(profile, ctx.0, tx, ctx.1).await }),
        )
        .await
        .map_err(failure)?;
        control.check()?;
        Ok(ReconcileStep::Ready(ReconcileDiff::between(
            DesiredState::present(false),
            ActualState::present(pending),
        )))
    }
    async fn apply<T: rss_reconcile::Timer>(
        &self,
        claim: &rss_reconcile_postgres::PgClaim,
        _: ReconcileDiff<bool>,
        control: &rss_reconcile::Control<'_, T>,
    ) -> std::result::Result<ReconcileStep<()>, rss_reconcile::Error> {
        let binding = self.execution(claim, control).await?;
        let profile = self.service.profile();

        control.check()?;
        let service = &self.service;
        if claim.target().scope().reconciler()
            != (match profile {
                rss_mdm_install_support::StorageProfile::Mdm => "mdm.recovery.credentials.v1",
                rss_mdm_install_support::StorageProfile::Da => "da.recovery.credentials.v1",
            })
        {
            return Err(failure(Error::Invariant));
        }
        let audit = RequestAudit::new(
            rss_mdm_audit_integration::Origin::Background,
            profile,
            binding,
            "command_reconcile",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        audit.identify_service("credential-recovery");
        let error = Mutex::new(None);
        let attempt = service
            .transactions
            .runtime
            .local_tx_with_context(
                binding,
                rss_transactional_messaging::policy::OperationDeadline::from_remaining(
                    control.remaining(),
                ),
                (service, claim, &audit, &error),
                |ctx, tx| {
                    Box::pin(async move {
                        let (service, claim, audit, error) = ctx;
                        if let Err(e) = service.transactions.audit_store.bind_in(tx).await {
                            return Err(crate::tasks::transaction::rejection(e.into(), error));
                        }
                        let ready = match prepare_in(profile, service, tx, claim.target().entity())
                            .await
                        {
                            Ok(v) => v,
                            Err(e) => return Err(crate::tasks::transaction::rejection(e, error)),
                        };
                        if !matches!(ready, Prepared::Deferred) {
                            let resources = match crate::tasks::wake::resources_in(
                                profile,
                                tx,
                                claim.target().entity(),
                            )
                            .await
                            {
                                Ok(v) => v,
                                Err(e) => {
                                    return Err(crate::tasks::transaction::rejection(e, error));
                                }
                            };
                            service
                                .transactions
                                .reconcile_messaging
                                .bind_in(tx, claim.target(), &resources)
                                .await?;
                        }
                        let settlement_audit = *audit;
                        let outcome = service
                            .transactions
                            .reconcile_messaging
                            .protect_in(
                                tx,
                                claim,
                                (service, claim.target().entity(), audit, error, ready),
                                |ctx, tx| {
                                    Box::pin(async move {
                                        let (service, entity, _audit, error, ready) = ctx;
                                        if matches!(ready, Prepared::Deferred) {
                                            return Ok(
                                                rss_reconcile_postgres::ProtectedStep::Deferred(
                                                    Duration::from_millis(50),
                                                ),
                                            );
                                        }
                                        match advance_in(
                                            binding, profile, service, tx, entity, ready,
                                        )
                                        .await
                                        {
                                            Ok(delay) => Ok(match delay {
                                                Some(after) => {
                                                    rss_reconcile_postgres::ProtectedStep::Deferred(
                                                        after,
                                                    )
                                                }
                                                None => {
                                                    rss_reconcile_postgres::ProtectedStep::Ready(())
                                                }
                                            }),
                                            Err(e) => {
                                                Err(crate::tasks::transaction::rejection(e, error))
                                            }
                                        }
                                    })
                                },
                            )
                            .await;
                        if outcome.is_ok() {
                            settlement_audit.mark_commit_started();
                        }
                        outcome
                    })
                },
            )
            .await;
        let result = crate::tasks::transaction::settle(attempt, &audit, error);
        audit.finalize(
            result
                .as_ref()
                .err()
                .map(|_| rss_mdm_audit_integration::FailureReason::Transaction),
        );
        result.map_err(failure)
    }
}
enum Prepared {
    Deferred,
    Ready,
    Policy(Option<Box<crate::tasks::policy_recovery::Prepared>>),
}
async fn prepare_in(
    profile: rss_mdm_install_support::StorageProfile,
    service: &Service,
    tx: &mut PgTransaction<'_>,
    entity: &str,
) -> crate::tasks::transaction::Result<Prepared> {
    service.transactions.validate_in(tx)?;
    if !service.accepts_new_work() && entity.starts_with("policy:") {
        return Ok(Prepared::Policy(None));
    }
    if let Some(id) = entity
        .strip_prefix("policy:")
        .and_then(|s| Uuid::parse_str(s).ok())
    {
        return Ok(Prepared::Policy(
            crate::tasks::policy_recovery::prepare_in(profile, &service.transactions, tx, id)
                .await?
                .map(Box::new),
        ));
    }
    let device = if let Some(id) = entity
        .strip_prefix("run:")
        .and_then(|s| Uuid::parse_str(s).ok())
    {
        Some(
            crate::tasks::storage::read_run(profile, tx, id)
                .await?
                .target
                .device,
        )
    } else {
        None
    };
    if let Some(device) = device {
        let tenant = tx.tenant_id().to_string();
        let locked = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    Ok(
                        rss_mdm_registration_service::lifecycle::try_lock_devices_in(
                            profile,
                            c,
                            &tenant,
                            &[device],
                        )
                        .await,
                    )
                })
            })
            .await??;
        return Ok(if locked {
            Prepared::Ready
        } else {
            Prepared::Deferred
        });
    }
    Ok(Prepared::Ready)
}
async fn advance_in(
    binding: rss_transactional_messaging::fence::ExecutionBinding,
    profile: rss_mdm_install_support::StorageProfile,
    service: &Service,
    tx: &mut PgTransaction<'_>,
    entity: &str,
    prepared: &Prepared,
) -> crate::tasks::transaction::Result<Option<Duration>> {
    if let Prepared::Policy(policy) = prepared {
        return match policy {
            Some(policy) => Ok(crate::tasks::policy_recovery::advance_in(
                profile,
                &service.transactions,
                tx,
                policy,
            )
            .await?
            .then_some(Duration::from_millis(20))),
            None => Ok(None),
        };
    }
    if let Some(id) = entity
        .strip_prefix("run:")
        .and_then(|s| Uuid::parse_str(s).ok())
    {
        crate::tasks::actions::recovery::recover_one(binding, profile, service, tx, id).await?;
        return Ok(pending_in(profile, service, tx, entity)
            .await?
            .then_some(Duration::from_secs(5)));
    }
    Err(Error::Invariant.into())
}
// Read durable owner facts so RSS can finish the current epoch as converged.
// A concurrent wake increments the epoch and cannot be consumed by this observation.
async fn pending_in(
    profile: rss_mdm_install_support::StorageProfile,
    service: &Service,
    tx: &mut PgTransaction<'_>,
    entity: &str,
) -> crate::tasks::transaction::Result<bool> {
    service.transactions.validate_in(tx)?;
    if !service.accepts_new_work() && entity.starts_with("policy:") {
        return Ok(false);
    }
    let tenant = tx.tenant_id().to_string();
    if let Some(id) = entity
        .strip_prefix("policy:")
        .and_then(|s| Uuid::parse_str(s).ok())
    {
        return Ok(tx
            .with_connection(move |c| {
                Box::pin(async move {
                    sqlx::query_scalar(
                        crate::storage_profile::sql(profile).tasks_worker_pending_in_1,
                    )
                    .bind(tenant)
                    .bind(id)
                    .fetch_one(c)
                    .await
                })
            })
            .await?);
    }
    if let Some(id) = entity
        .strip_prefix("run:")
        .and_then(|s| Uuid::parse_str(s).ok())
    {
        return Ok(tx
            .with_connection(move |c| {
                Box::pin(async move {
                    sqlx::query_scalar(
                        crate::storage_profile::sql(profile).tasks_worker_pending_in_2,
                    )
                    .bind(tenant)
                    .bind(id)
                    .fetch_one(c)
                    .await
                })
            })
            .await?);
    }

    Err(Error::Invariant.into())
}

impl Worker {
    async fn execution<T: rss_reconcile::Timer>(
        &self,
        claim: &rss_reconcile_postgres::PgClaim,
        control: &rss_reconcile::Control<'_, T>,
    ) -> std::result::Result<
        rss_transactional_messaging::fence::ExecutionBinding,
        rss_reconcile::Error,
    > {
        control.check()?;
        let tenant = claim.target().scope().tenant();
        let epoch: i64 = sqlx::query_scalar(match self.service.profile() {
            rss_mdm_install_support::StorageProfile::Mdm => {
                "SELECT mdm_recovery_tasks.runs_work_epoch($1::uuid,$2)"
            }
            rss_mdm_install_support::StorageProfile::Da => {
                "SELECT rss_da.credential_runs_work_epoch($1::uuid,$2)"
            }
        })
        .bind(tenant.to_string())
        .bind(claim.target().entity())
        .fetch_one(&self.read_pool)
        .await
        .map_err(|_| failure(Error::Unavailable))?;
        let epoch = rss_transactional_messaging::fence::Epoch::new(epoch)
            .map_err(|_| failure(Error::Invariant))?;
        Ok(rss_transactional_messaging::fence::ExecutionBinding::new(
            self.storage,
            tenant,
            epoch,
        ))
    }
    pub async fn relay_page(
        &self,
        after: Option<(Uuid, i64)>,
    ) -> std::result::Result<Vec<(Uuid, i64)>, Error> {
        // The settlement owner remains active; this deployment admits no new dispatch.
        if !self.service.accepts_new_work() {
            return Ok(Vec::new());
        }
        let result = sqlx::query_as(match self.service.profile() {rss_mdm_install_support::StorageProfile::Mdm=>"SELECT tenant_id,expected_epoch FROM mdm_recovery_tasks.runs_work_relay_scopes($1,$2)",rss_mdm_install_support::StorageProfile::Da=>"SELECT tenant_id,expected_epoch FROM rss_da.credential_runs_work_relay_scopes($1,$2)"})
            .bind(after.map(|x|x.0)).bind(after.map(|x|x.1)).fetch_all(&self.read_pool).await.map_err(|_| Error::Unavailable);
        self.record_relay_health(&result);
        result
    }
    pub fn relay_check(
        &self,
    ) -> Option<(
        rss_mdm_work_page::relay::Check<'_>,
        &rss_transactional_messaging_postgres::PgRuntime,
        &rss_transactional_messaging_postgres::PgOutboxStore<()>,
    )> {
        Some((
            self.readiness.relay_check()?,
            &self.service.transactions.runtime,
            &self.outbox,
        ))
    }
    pub fn relay_mark(&self) -> u128 {
        self.readiness.relay_mark()
    }
    pub fn observe_claim(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        started: u128,
        outcome: std::result::Result<
            (),
            std::sync::Arc<
                rss_transactional_messaging::transaction::LocalTxFailure<
                    rss_transactional_messaging::outbox::OutboxFailure,
                >,
            >,
        >,
    ) {
        self.readiness.relay_claim(binding, started, outcome);
    }
    pub fn observe_relay(
        &self,
        message: &rss_transactional_messaging::outbox::OutboxMessage,
        started: u128,
        attempt: &rss_mdm_work_page::relay::Attempt<Error>,
    ) {
        self.readiness.relay_attempt(
            message,
            started,
            attempt.diagnostic(|e| failure(e.clone()).kind()),
        );
    }
    pub async fn verify_relay(&self) {
        let Some((probe, runtime, store)) = self.relay_check() else {
            return;
        };

        let id = probe
            .message
            .id
            .as_str()
            .strip_prefix("credential.")
            .and_then(|id| Uuid::parse_str(id).ok());
        rss_mdm_work_page::relay::verify(
            probe,
            runtime,
            store,
            crate::storage_profile::sql(self.profile()).relay_receipt,
            id,
        )
        .await;
    }
}
