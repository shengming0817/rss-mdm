use super::*;
use rss_mdm_audit_integration::Fact;
use rss_mdm_audit_integration::activity::ActivityDelivery;
use rss_reconcile::{ActualState, DesiredState, ReconcileDiff, ReconcileStep, Reconciler};
use rss_transactional_messaging::outbox::OutboxRelayStore;
use sqlx::Row;
use std::sync::Mutex;

/// Losing the command binding during a read leaves the separate scheduler claim
/// available for a fenced deferral, so the current generation can use the device.
pub(super) fn preflight_failure(error: Error) -> rss_reconcile::Error {
    match error {
        Error::Conflict => rss_reconcile::Error::new(rss_reconcile::ErrorKind::BindingChanged),
        other => failure(other),
    }
}
fn failure(error: Error) -> rss_reconcile::Error {
    if matches!(error, Error::Unavailable(Failure::NativeInputIntegrity)) {
        eprintln!(
            "{}",
            serde_json::json!({"event":"mdm_command_recovery_integrity_failure","reason":"native_input_integrity"})
        );
    }
    rss_reconcile::Error::new(match error {
        Error::CommitUnknown => rss_reconcile::ErrorKind::CommitUnknown,
        Error::RollbackFailed => rss_reconcile::ErrorKind::RollbackFailed,
        Error::Unavailable(Failure::CommandInvariant | Failure::NativeInputIntegrity) => {
            rss_reconcile::ErrorKind::Permanent
        }
        Error::Conflict => rss_reconcile::ErrorKind::Fenced,
        Error::Malformed | Error::Forbidden | Error::Unauthorized => {
            rss_reconcile::ErrorKind::Permanent
        }
        _ => rss_reconcile::ErrorKind::Transient,
    })
}
fn diagnostic(event: rss_reconcile::Observation) {
    let (phase, error, target) = match event {
        rss_reconcile::Observation::Deferred { .. } => return,
        rss_reconcile::Observation::AttemptFailed {
            target,
            stage,
            error,
        } => (
            format!("{stage:?}"),
            error,
            Some(target.entity().to_owned()),
        ),
        rss_reconcile::Observation::ScanFailed { error, .. } => ("scan".to_owned(), error, None),
    };
    eprintln!(
        "{}",
        serde_json::json!({"event":"mdm_command_recovery_failure","phase":phase,"target":target,"reason":format!("{:?}",error.kind())})
    );
}
fn permanent(error: &Error) -> bool {
    matches!(
        error,
        Error::Unavailable(Failure::CommandInvariant | Failure::NativeInputIntegrity)
            | Error::Malformed
            | Error::Forbidden
            | Error::Unauthorized
    )
}
impl SoftwareService {
    pub fn registration(
        self: Arc<Self>,
        policy: rss_reconcile::Policy,
        drain: std::time::Duration,
        signals: Arc<crate::deployment::worker_wake::Signals>,
    ) -> rss_runtime::ManagedTaskRegistration {
        let (task, status) = rss_runtime::ManagedTask::prepare("mdm-command-recovery", drain);
        self.readiness.bind(status);
        task.into_registration(move |cancel| async move {
            self.run_worker(policy, &cancel, &signals).await
        })
    }
    pub async fn run_worker(
        self: &Arc<Self>,
        policy: rss_reconcile::Policy,
        cancel: &tokio_util::sync::CancellationToken,
        signals: &crate::deployment::worker_wake::Signals,
    ) -> std::result::Result<(), rss_runtime::ShutdownError> {
        let service = self.as_ref();
        let owner = self.clone();
        let budget = self.worker_budget.clone();
        let result = rss_mdm_work_page::reconcile::run(
            &budget,
            policy,
            cancel,
            signals.command_recovery(),
            |after| async move {
                let discovered = tokio::time::timeout(
                    Duration::from_secs(5),
                    sqlx::query_scalar(
                        "SELECT tenant_id FROM mdm_software_deployment.work_scopes($1)",
                    )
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
                    let tenant = TenantId::parse(&tenant.to_string()).map_err(|_| {
                        rss_reconcile::Error::new(rss_reconcile::ErrorKind::InvalidInput)
                    })?;
                    let scope = recovery_scope(tenant);
                    rss_mdm_work_page::reconcile::batch(
                        (&owner.recovery_store(), owner.as_ref()),
                        slots,
                        &scope,
                        policy,
                        &stop,
                        |event| {
                            owner.readiness.observe(&event);
                            diagnostic(event);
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
        execution: rss_transactional_messaging::fence::ExecutionBinding,
        limit: std::num::NonZeroUsize,
    ) -> rss_transactional_messaging::transaction::LocalTxAttempt<
        Vec<(
            rss_transactional_messaging::outbox::OutboxMessage,
            impl Future<Output = rss_mdm_recovery_observation::RelayAttempt<Error>> + Send + '_,
        )>,
        rss_transactional_messaging::outbox::OutboxFailure,
    > {
        let claims = self
            .outbox
            .claim_partition_heads(execution, limit, deadline())
            .await;
        claims.map(|claims| {
            claims
                .into_iter()
                .map(|claim| {
                    (
                        rss_transactional_messaging::outbox::OutboxMessage::new(
                            execution,
                            PgOutboxStore::<()>::message(&claim),
                        ),
                        self.relay_claim(execution, claim),
                    )
                })
                .collect()
        })
    }
    async fn relay_claim(
        &self,
        execution: rss_transactional_messaging::fence::ExecutionBinding,
        claim: rss_transactional_messaging_postgres::PgOutboxClaim,
    ) -> rss_mdm_recovery_observation::RelayAttempt<Error> {
        use rss_transactional_messaging::transaction::LocalTxAttempt;
        let message = PgOutboxStore::<()>::message(&claim);
        let action = message.message_id().as_str().starts_with("action.");
        let id = message
            .message_id()
            .as_str()
            .strip_prefix(if action { "action." } else { "dispatch." })
            .and_then(|s| Uuid::parse_str(s).ok());
        let business = match id {
            Some(id) => {
                if action {
                    self.accept_action_dispatch(
                        execution,
                        id,
                        message.fingerprint().as_bytes().to_vec(),
                    )
                    .await
                } else {
                    self.accept_dispatch(execution, id, message.fingerprint().as_bytes().to_vec())
                        .await
                }
            }
            None => LocalTxAttempt::not_started(Error::Unavailable(Failure::CommandInvariant)),
        };
        rss_mdm_work_page::relay::settle(&self.outbox, claim, business, permanent, deadline()).await
    }
    pub async fn accept_dispatch(
        &self,
        execution: rss_transactional_messaging::fence::ExecutionBinding,
        id: Uuid,
        fingerprint: Vec<u8>,
    ) -> rss_transactional_messaging::transaction::LocalTxAttempt<(), Error> {
        let audit = RequestAudit::new(
            rss_mdm_audit_integration::Origin::Background,
            rss_mdm_audit_integration::StorageProfile::Mdm,
            execution,
            "command_dispatch",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        audit.owned_operation(
            rss_mdm_audit_integration::operation::OperationOwner::SoftwareDeployment,
            id,
            "command_dispatch",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        audit.identify_service("command-dispatch");
        let result=rss_mdm_audit_integration::command_transaction::Transaction::<crate::deployment::transaction::Fault>::run_attempt(&self.transactions.audit_store,&self.transactions.runtime,execution,&audit,crate::deployment::transaction::deadline(),(self,id,fingerprint,&audit),|ctx,tx|Box::pin(async move {
            let (service,id,fingerprint,audit) = ctx;
            service.transactions.audit_store.prepare_in(tx,audit,&[]).await?;
            let operation_id=*id;
            let tenant=tx.tenant_id().to_string();let id=id.to_string();let fingerprint=fingerprint.clone();
            let old=tx.with_connection(move|c|Box::pin(async move {
                let old=sqlx::query_scalar::<_,bool>("SELECT gateway_accepted FROM mdm_software_deployment.operations WHERE tenant_id=$1::uuid AND id=$2::uuid AND dispatch_fingerprint=$3 FOR UPDATE").bind(&tenant).bind(&id).bind(&fingerprint).fetch_optional(&mut *c).await?;
                if old==Some(false) {sqlx::query("UPDATE mdm_software_deployment.operations SET gateway_accepted=true WHERE tenant_id=$1::uuid AND id=$2::uuid").bind(tenant).bind(id).execute(c).await?;}
                Ok(old)
            })).await?.ok_or(Error::Unavailable(Failure::CommandStorage))?;
            if old {audit.management_result(rss_mdm_audit_integration::ManagementResult::Replayed);}
            if !old {
                let operation=storage::load(tx,&service.transactions.protection,operation_id).await?;
                let mut activity=crate::deployment::timeline::native_activity(&operation,service.transactions.required_command(tx,&operation).await?.status(),rss_mdm_audit_integration::activity::ActivityPhase::Dispatched);
                activity.delivery=Some(ActivityDelivery::Dispatched);
                let fact=Fact::business(audit, rss_mdm_audit_integration::operation::OperationOwner::SoftwareDeployment, &format!("command:{}:dispatch",operation.id), 200, "success", None)?.with_activity(&activity)?;
                service.transactions.audit_store.append_in(tx, &fact).await?;
                if matches!(&operation.request.task, crate::deployment::Task::Windows { .. }) {
                    crate::deployment::worker_wake::notify_in(tx, crate::deployment::worker_wake::Work::WindowsPush).await?;
                }
            }
            if !old { crate::deployment::worker_wake::notify_in(tx, crate::deployment::worker_wake::Work::Apple).await?; }
            Ok(())
        })).await;
        audit.finalize(
            result
                .as_ref()
                .into_result()
                .err()
                .map(|_| rss_mdm_audit_integration::FailureReason::Transaction),
        );
        result
    }
}
async fn device(
    tx: &mut PgTransaction<'_>,
    entity: &str,
) -> Result<Option<rss_mdm_agent_wire::DeviceId>> {
    let tenant = tx.tenant_id().to_string();
    let entity = entity.to_owned();
    Ok(tx.with_connection(move|c|Box::pin(async move {sqlx::query_scalar("SELECT device FROM mdm_access.command_authorities WHERE tenant_id=$1::uuid AND mdm_software_deployment.recovery_key(device)=$2").bind(tenant).bind(entity).fetch_optional(c).await.and_then(|id| id.map(crate::deployment::database::device_id).transpose())})).await?)
}
async fn agent_install_device(
    tx: &mut PgTransaction<'_>,
    digest: &str,
) -> Result<Option<rss_mdm_agent_wire::DeviceId>> {
    let tenant = tx.tenant_id().to_string();
    let digest = digest.to_owned();
    Ok(tx.with_connection(move |c| Box::pin(async move {
        sqlx::query_scalar("SELECT device FROM mdm_software_deployment.agent_install_inputs WHERE tenant_id=$1::uuid AND mdm_software_deployment.recovery_key(device)=$2")
            .bind(tenant).bind(digest).fetch_optional(c).await.and_then(|id| id.map(crate::deployment::database::device_id).transpose())
    })).await?)
}
pub(crate) async fn resources_in(
    tx: &mut PgTransaction<'_>,
    entity: &str,
) -> Result<rss_reconcile::ResourceSet> {
    use rss_mdm_registration_service::lifecycle::resources::{self, Work};
    if let Some(id) = entity
        .strip_prefix("retirement:")
        .and_then(|s| Uuid::parse_str(s).ok())
    {
        let tenant = tx.tenant_id().to_string();
        let devices: Vec<rss_mdm_agent_wire::DeviceId> = tx.with_connection(move |c| Box::pin(async move {
            sqlx::query_scalar("SELECT device FROM mdm_devices.retirement_channels WHERE tenant_id=$1::uuid AND operation=$2 ORDER BY device")
                .bind(tenant).bind(id).fetch_all(c).await.and_then(crate::deployment::database::device_ids)
        })).await?;
        return Ok(resources::devices(tx.tenant_id(), &devices)?);
    }
    if let Some(actions::run_recovery::Work::Run(id)) = actions::run_recovery::Work::parse(entity) {
        let tenant = tx.tenant_id().to_string();
        let device: rss_mdm_agent_wire::DeviceId = tx.with_connection(move |c| Box::pin(async move {
            sqlx::query_scalar("SELECT device FROM mdm_software_deployment.action_runs WHERE tenant_id=$1::uuid AND id=$2")
                .bind(tenant).bind(id).fetch_one(c).await.and_then(crate::deployment::database::device_id)
        })).await?;
        return Ok(resources::device(tx.tenant_id(), &device, Work::Exclusive));
    }
    if let Some(work) = actions::scheduled::Work::parse(entity) {
        return Ok(resources::device(
            tx.tenant_id(),
            &work.device,
            Work::Exclusive,
        ));
    }
    if let Some(digest) = entity.strip_prefix("agent-install:") {
        return Ok(match agent_install_device(tx, digest).await? {
            Some(device) => resources::device(tx.tenant_id(), &device, Work::Exclusive),
            None => rss_reconcile::ResourceSet::empty(tx.tenant_id()),
        });
    }
    if entity == "inputs" || actions::recovery::policy_id(entity).is_some() {
        return Ok(rss_reconcile::ResourceSet::empty(tx.tenant_id()));
    }
    Ok(match device(tx, entity).await? {
        Some(device) => resources::device(tx.tenant_id(), &device, Work::Exclusive),
        None => rss_reconcile::ResourceSet::empty(tx.tenant_id()),
    })
}

pub(crate) async fn backlog_in(tx: &mut PgTransaction<'_>, entity: &str) -> Result<bool> {
    if let Some(digest) = entity.strip_prefix("agent-install:") {
        return match agent_install_device(tx, digest).await? {
            Some(device) => crate::deployment::agent_install::inputs_pending(tx, &device).await,
            None => Ok(false),
        };
    }
    let tenant = tx.tenant_id().to_string();
    let entity = entity.to_owned();
    Ok(tx.with_connection(move |c| Box::pin(async move {
        sqlx::query_scalar("SELECT EXISTS(SELECT FROM mdm_software_deployment.device_recovery WHERE tenant_id=$1::uuid AND mdm_software_deployment.recovery_key(device)=$2 AND recovery_after IS NOT NULL) OR EXISTS(SELECT FROM mdm_software_deployment.operations o LEFT JOIN rss_device_command.commands c ON(c.tenant_id,c.command_id)=(o.tenant_id,o.id::text) WHERE o.tenant_id=$1::uuid AND mdm_software_deployment.recovery_key(o.device)=$2 AND (c.command_id IS NULL OR c.version<>o.observed_command_version OR c.outbox_domain IS DISTINCT FROM $3 OR c.device_id IS DISTINCT FROM (SELECT a.command_device FROM mdm_access.command_authorities a WHERE a.tenant_id=o.tenant_id AND a.device=o.device))) OR EXISTS(SELECT FROM rss_device_command.commands c JOIN mdm_access.command_authorities a ON(a.tenant_id,a.command_device)=(c.tenant_id,c.device_id) LEFT JOIN mdm_software_deployment.operations o ON(o.tenant_id,o.id::text,o.device)=(c.tenant_id,c.command_id,a.device) WHERE c.tenant_id=$1::uuid AND mdm_software_deployment.recovery_key(a.device)=$2 AND c.outbox_domain=$3 AND o.id IS NULL)")
            .bind(tenant).bind(entity).bind(messaging_domain().as_str().to_owned()).fetch_one(c).await
    })).await?)
}
pub(crate) enum PreparedRecovery {
    Empty,

    Native(actions::run_recovery::Work, Uuid),
    Policy(Uuid),
    Scheduled(actions::scheduled::Work, Uuid),
    AgentInstall(rss_mdm_agent_wire::DeviceId),
    Device(rss_mdm_agent_wire::DeviceId),
}
/// Discover only this bounded operation under existing owner fences. No effect precedes claim validation.
/// None is normal endpoint contention; a prepared value retains its business locks for apply.
#[expect(
    clippy::cognitive_complexity,
    reason = "preparation keeps current authorization and protocol state in one bounded transaction"
)]
pub(crate) async fn prepare(
    service: &SoftwareService,
    tx: &mut PgTransaction<'_>,
    entity: &str,
    audit: &RequestAudit,
) -> Result<Option<PreparedRecovery>> {
    if entity.starts_with("scheduled:") && actions::scheduled::Work::parse(entity).is_none() {
        return Err(Error::Unavailable(Failure::CommandInvariant).into());
    }
    let tenant = tx.tenant_id();
    // Independent devices do not take an unrelated tenant-wide read/write fence.
    // Device locks precede the claim lock; asset-producing callbacks use the
    // commit-ordered history owner and abort rather than wait in reverse order.
    let partitions = [];
    let prepared = if let Some(work) = actions::run_recovery::Work::parse(entity) {
        let t = tenant.to_string();
        let device: rss_mdm_agent_wire::DeviceId = tx.with_connection(move |c| Box::pin(async move {
            match work {
                actions::run_recovery::Work::Run(id) => sqlx::query_scalar("SELECT device FROM mdm_software_deployment.action_runs WHERE tenant_id=$1::uuid AND id=$2").bind(t).bind(id).fetch_one(c).await.and_then(crate::deployment::database::device_id),
            }
        })).await?;
        if !actions::run_recovery::try_lock_device(tx, &device).await? {
            return Ok(None);
        }
        {
            let actions::run_recovery::Work::Run(id) = work;
            actions::storage::load_run(tx, id).await?;
        }
        let run_id = Uuid::new_v4();

        PreparedRecovery::Native(work, run_id)
    } else if let Some(work) = actions::scheduled::Work::parse(entity) {
        if let Some(device) =
            actions::scheduled::device_in(&service.transactions.policy_reader, tx, &work).await?
        {
            if !actions::run_recovery::try_lock_device(tx, &device).await? {
                return Ok(None);
            }
            PreparedRecovery::Scheduled(work, Uuid::new_v4())
        } else {
            PreparedRecovery::Empty
        }
    } else if let Some(id) = actions::recovery::policy_id(entity) {
        crate::deployment::sources::storage::lock(tx, id).await?;
        PreparedRecovery::Policy(id)
    } else {
        let installation = entity.strip_prefix("agent-install:");
        let device = match installation {
            Some(digest) => agent_install_device(tx, digest).await?,
            None => device(tx, entity).await?,
        };
        if let Some(device) = device {
            if !actions::run_recovery::try_lock_device(tx, &device).await? {
                return Ok(None);
            }

            if installation.is_some() {
                // Input dispatch updates this row before waking the target. Keep
                // that owner order before protecting the same target here.
                let tenant = tx.tenant_id().to_string();
                let selected = device;
                tx.with_connection(move |c| Box::pin(async move {
                    sqlx::query("SELECT input_revision FROM mdm_software_deployment.agent_install_inputs WHERE tenant_id=$1::uuid AND device=$2 FOR UPDATE")
                        .bind(tenant).bind(selected.into_uuid()).fetch_one(c).await?;
                    Ok(())
                })).await?;
                PreparedRecovery::AgentInstall(device)
            } else {
                PreparedRecovery::Device(device)
            }
        } else {
            PreparedRecovery::Empty
        }
    };

    service
        .transactions
        .audit_store
        .prepare_in(tx, audit, &partitions)
        .await?;
    Ok(Some(prepared))
}
#[expect(
    clippy::cognitive_complexity,
    reason = "closed native recovery transitions preserve original claim, epoch and settlement outcomes"
)]
pub(crate) async fn apply_prepared(
    service: &SoftwareService,
    tx: &mut PgTransaction<'_>,
    prepared: PreparedRecovery,
    audit: &RequestAudit,
) -> Result<bool> {
    match prepared {
        PreparedRecovery::Empty => Ok(false),
        PreparedRecovery::Native(work, run_id) => {
            actions::run_recovery::step(audit.binding()?, service, tx, work, run_id).await
        }
        PreparedRecovery::Policy(id) => actions::recovery::discover_in(service, tx, id)
            .await
            .map(|()| false),
        PreparedRecovery::Scheduled(work, run) => {
            actions::scheduled::advance_in(audit.binding()?, service, tx, &work, run)
                .await
                .map(|()| false)
        }
        PreparedRecovery::AgentInstall(device) => {
            service
                .transactions
                .reconcile_agent_install_in(tx, &device, audit)
                .await?;
            let tenant = tx.tenant_id().to_string();
            tx.with_connection(move|c|Box::pin(async move{sqlx::query("UPDATE mdm_software_deployment.agent_install_inputs SET observed_revision=input_revision WHERE tenant_id=$1::uuid AND device=$2").bind(tenant).bind(device.into_uuid()).execute(c).await?;Ok(())})).await?;
            Ok(false)
        }
        PreparedRecovery::Device(name) => {
            let tenant = tx.tenant_id().to_string();
            let key = name;
            let registration = storage::current_registration(
                tx,
                &name,
                rss_mdm_registration_service::Purpose::Primary,
            )
            .await;
            if registration.is_ok() {
                rss_mdm_registration_service::command_authority::resolve_in(
                    &service.transactions.store,
                    tx,
                    &name,
                )
                .await?;
            }
            let row=tx.with_connection(move|c|Box::pin(async move {sqlx::query("SELECT CAST(a.command_device AS text), a.generation, a.epoch, CASE WHEN r.authority_epoch = a.epoch THEN r.recovery_after END AS recovery_after FROM mdm_access.command_authorities AS a LEFT JOIN mdm_software_deployment.device_recovery AS r USING (tenant_id, device) WHERE a.tenant_id = CAST($1 AS uuid) AND a.device = $2 FOR UPDATE OF a").bind(tenant).bind(key.into_uuid()).fetch_one(c).await})).await?;
            let scope = dc::Scope::new(
                tx.tenant_id(),
                stored(dc::DeviceId::parse(
                    &row.try_get::<String, _>("command_device")?,
                ))?,
            );
            let after = row
                .try_get::<Option<String>, _>("recovery_after")?
                .map(|s| stored(dc::CommandId::parse(&s)))
                .transpose()?;
            let candidates =
                command_candidates_in(tx, scope, &name, after.as_ref(), service.recovery_batch)
                    .await?;
            let ids = candidates
                .operations
                .iter()
                .map(|(id, _)| dc::CommandId::parse(&id.to_string()))
                .collect::<std::result::Result<Vec<_>, _>>();
            let ids = stored(ids)?;
            let page = stored(dc::ExactCommandIds::new(&ids))?;
            let mut commands = service
                .transactions
                .store
                .recover_exact(tx, scope, page)
                .await?
                .into_iter()
                .collect::<Option<Vec<_>>>()
                .ok_or(Error::Unavailable(Failure::CommandInvariant))?;
            // Registration can cancel the page before its originally live operations are reauthorized.
            let mut active: Vec<_> = commands
                .iter_mut()
                .filter(|c| !c.status().is_terminal())
                .collect();
            if matches!(registration, Err(Fault::Request(Error::Conflict))) {
                for command in &mut active {
                    let transition = service
                        .transactions
                        .store
                        .cancel(tx, scope, command.spec().id(), command.spec().coordinate())
                        .await?;
                    if transition.outcome == dc::Outcome::OutOfOrder {
                        return Err(Error::Conflict.into());
                    }
                    **command = transition.command;
                }
            } else {
                registration?;
            }
            for command in active {
                let operation = storage::load(
                    tx,
                    &service.transactions.protection,
                    stored(Uuid::parse_str(command.spec().id().as_str()))?,
                )
                .await?;
                let now = storage::now(tx).await?;
                if !storage::authority_decision(
                    &service.transactions.source,
                    &service.transactions.lifecycle,
                    &service.transactions.protection,
                    tx,
                    &operation,
                    now,
                )
                .await?
                .is_authorized()
                    && !command.status().is_terminal()
                {
                    let transition = service
                        .transactions
                        .store
                        .cancel(tx, scope, command.spec().id(), command.spec().coordinate())
                        .await?;
                    if transition.outcome == dc::Outcome::OutOfOrder {
                        return Err(Error::Conflict.into());
                    }
                    *command = transition.command;
                }
            }
            for ((id, previous_version), command) in candidates.operations.into_iter().zip(commands)
            {
                let operation = storage::load(tx, &service.transactions.protection, id).await?;
                if operation.scope != command.spec().scope()
                    || operation.command_id()? != *command.spec().id()
                {
                    return Err(Error::Unavailable(Failure::CommandInvariant).into());
                }
                if command.version() == previous_version {
                    continue;
                }
                if command.status().is_terminal() {
                    crate::deployment::wake::wake_native_in(
                        &service.transactions.reconcile_messaging,
                        service.transactions.source.clone(),
                        tx,
                        &operation.device,
                    )
                    .await?;
                }
                let fact_audit = audit.transaction_copy();
                fact_audit.identify_service("command-recovery");
                fact_audit.owned_operation(
                    rss_mdm_audit_integration::operation::OperationOwner::SoftwareDeployment,
                    id,
                    "command_reconcile",
                    rss_mdm_audit_integration::AuditIntent::Management,
                );
                fact_audit.target_device(&operation.device);
                let fact = Fact::business(&fact_audit, rss_mdm_audit_integration::operation::OperationOwner::SoftwareDeployment, &format!("command:{id}:recover:{}", command.version()), 200, "success", None)?
                    .with_details(serde_json::json!({"previousVersion":previous_version,"after":service::status(command.status()),"version":command.version()}))?
                    .with_activity(&crate::deployment::timeline::native_activity(&operation, command.status(), rss_mdm_audit_integration::activity::ActivityPhase::Reconciled))?;
                fact_audit.finalize(None);
                service
                    .transactions
                    .audit_store
                    .append_in(tx, &fact)
                    .await?;
                let tenant = tx.tenant_id().to_string();
                let version = command.version();
                tx.with_connection(move |c| Box::pin(async move {
                    sqlx::query("UPDATE mdm_software_deployment.operations SET observed_command_version=$3 WHERE tenant_id=$1::uuid AND id=$2")
                        .bind(tenant).bind(id).bind(version).execute(c).await?;
                    Ok(())
                })).await?;
            }
            let cursor = candidates.after;
            let tenant = tx.tenant_id().to_string();
            tx.with_connection(move|c|Box::pin(async move {sqlx::query("UPDATE mdm_software_deployment.device_recovery r SET authority_epoch=a.epoch,recovery_after=$3 FROM mdm_access.command_authorities a WHERE r.tenant_id=$1::uuid AND r.device=$2 AND (a.tenant_id,a.device)=(r.tenant_id,r.device)").bind(tenant).bind(name.into_uuid()).bind(cursor).execute(c).await?;Ok(())})).await?;
            Ok(false)
        }
    }
}
impl Reconciler<rss_reconcile_postgres::PgClaim> for SoftwareService {
    type State = bool;
    fn observe<T: rss_reconcile::Timer>(
        &self,
        claim: &rss_reconcile_postgres::PgClaim,
        control: &rss_reconcile::Control<'_, T>,
    ) -> impl std::future::Future<
        Output = std::result::Result<ReconcileStep<ReconcileDiff<bool>>, rss_reconcile::Error>,
    > + Send {
        Box::pin(async move {
            let execution = self.binding_for(claim, control).await?;
            control.check()?;
            if claim.target().scope().reconciler() != DOMAIN {
                return Err(rss_reconcile::Error::new(
                    rss_reconcile::ErrorKind::Invariant,
                ));
            }
            let audit = RequestAudit::new(
                rss_mdm_audit_integration::Origin::Background,
                rss_mdm_audit_integration::StorageProfile::Mdm,
                execution,
                "management_read",
                rss_mdm_audit_integration::AuditIntent::Routine,
            );
            let active=crate::deployment::Transaction::inspect(&self.transactions.runtime,execution,(self,claim.target().entity()),|ctx,tx|Box::pin(async move {
            let (service,entity) = *ctx;
            if entity.starts_with("scheduled:") && actions::scheduled::Work::parse(entity).is_none() { return Err(Error::Unavailable(Failure::CommandInvariant).into()); }
            if entity == "inputs" { return crate::deployment::source_changes::pending_in(tx, service.transactions.source.clone()).await; }
            if let Some(work)=actions::run_recovery::Work::parse(entity) { return actions::run_recovery::needs_step(service,tx,work).await; }
            if let Some(work)=actions::scheduled::Work::parse(entity) { return Ok(actions::scheduled::device_in(&service.transactions.policy_reader, tx,&work).await?.is_some()); }
            if let Some(id)=actions::recovery::policy_id(entity){return actions::recovery::active(tx,id).await;}
            if let Some(digest)=entity.strip_prefix("agent-install:") {
                let Some(device)=agent_install_device(tx,digest).await? else {return Ok(false)};
                return crate::deployment::agent_install::inputs_pending(tx,&device).await;
            }
            let Some(device)=device(tx,entity).await? else{return Ok(false)};
            let tenant=tx.tenant_id().to_string();
            Ok(tx.with_connection(move |c| Box::pin(async move {
                sqlx::query_scalar("SELECT EXISTS(SELECT FROM mdm_software_deployment.device_recovery WHERE tenant_id=$1::uuid AND device=$2 AND recovery_after IS NOT NULL) OR EXISTS(SELECT FROM mdm_software_deployment.operations o LEFT JOIN rss_device_command.commands c ON(c.tenant_id,c.command_id)=(o.tenant_id,o.id::text) WHERE o.tenant_id=$1::uuid AND o.device=$2 AND(c.terminal_at IS NULL OR (c.command_id IS NULL OR c.version<>o.observed_command_version OR c.outbox_domain IS DISTINCT FROM $3 OR c.device_id IS DISTINCT FROM (SELECT a.command_device FROM mdm_access.command_authorities a WHERE a.tenant_id=o.tenant_id AND a.device=o.device)))) OR EXISTS(SELECT FROM rss_device_command.commands c JOIN mdm_access.command_authorities a ON(a.tenant_id,a.command_device)=(c.tenant_id,c.device_id) LEFT JOIN mdm_software_deployment.operations o ON(o.tenant_id,o.id::text,o.device)=(c.tenant_id,c.command_id,a.device) WHERE c.tenant_id=$1::uuid AND a.device=$2 AND c.outbox_domain=$3 AND o.id IS NULL)")
                    .bind(tenant).bind(device.into_uuid()).bind(messaging_domain().as_str().to_owned()).fetch_one(c).await
            })).await?)
        })).await;
            audit.finalize(
                active
                    .as_ref()
                    .err()
                    .map(|_| rss_mdm_audit_integration::FailureReason::Transaction),
            );
            let active = active.map_err(preflight_failure)?;
            Ok(ReconcileStep::Ready(ReconcileDiff::between(
                DesiredState::present(false),
                ActualState::present(active),
            )))
        })
    }
    fn apply<T: rss_reconcile::Timer>(
        &self,
        claim: &rss_reconcile_postgres::PgClaim,
        _: ReconcileDiff<bool>,
        control: &rss_reconcile::Control<'_, T>,
    ) -> impl std::future::Future<
        Output = std::result::Result<ReconcileStep<()>, rss_reconcile::Error>,
    > + Send {
        Box::pin(async move {
            let execution = self.binding_for(claim, control).await?;

            if claim.target().scope().reconciler() != DOMAIN {
                return Err(rss_reconcile::Error::new(
                    rss_reconcile::ErrorKind::Invariant,
                ));
            }
            if claim.target().entity() == "inputs" {
                return self.apply_inputs(execution, claim, control).await;
            }
            {
                let audit = RequestAudit::new(
                    rss_mdm_audit_integration::Origin::Background,
                    rss_mdm_audit_integration::StorageProfile::Mdm,
                    execution,
                    "management_write",
                    rss_mdm_audit_integration::AuditIntent::Management,
                );
                let error = Mutex::new(None);
                control.check()?;
                let attempt = self
                    .transactions
                    .runtime
                    .local_tx_with_context(
                        execution,
                        rss_transactional_messaging::policy::OperationDeadline::from_remaining(
                            control.remaining(),
                        ),
                        (self, claim, (self, claim.target().entity(), &audit, &error)),
                        |(service, claim, context), tx| {
                            Box::pin(async move {
                                if let Err(e) = service.transactions.audit_store.bind_in(tx).await {
                                    return Err(Transaction::rejection(
                                        Fault::Request(e.into()),
                                        context.3,
                                    ));
                                }
                                let prepared =
                                    match prepare(service, tx, context.1, context.2).await {
                                        Ok(prepared) => prepared,
                                        Err(error) => {
                                            return Err(Transaction::rejection(error, context.3));
                                        }
                                    };

                                if prepared.is_some() {
                                    let resources = resources_in(tx, claim.target().entity())
                                        .await
                                        .map_err(|e| Transaction::rejection(e, context.3))?;
                                    service
                                        .transactions
                                        .reconcile_messaging
                                        .bind_in(tx, claim.target(), &resources)
                                        .await?;
                                }
                                let settlement_audit = context.2;
                                let outcome = service
                                    .transactions
                                    .reconcile_messaging
                                    .protect_in(tx, claim, (context, prepared), |ctx, tx| {
                                        Box::pin(async move {
                                            let ((service, _, audit, failure), prepared) = ctx;
                                            let Some(prepared) = prepared.take() else {
                                                // Normal endpoint contention yields without counting a failed attempt.
                                                return Ok(
                                                    rss_reconcile_postgres::ProtectedStep::Deferred(
                                                        Duration::from_millis(50),
                                                    ),
                                                );
                                            };
                                            match apply_prepared(service, tx, prepared, audit).await
                                            {
                                                Ok(more) => Ok(
                                                    rss_reconcile_postgres::ProtectedStep::Ready(
                                                        more,
                                                    ),
                                                ),
                                                Err(e) => Err(Transaction::rejection(e, failure)),
                                            }
                                        })
                                    })
                                    .await;
                                if outcome.is_ok() {
                                    settlement_audit.mark_commit_started();
                                }
                                outcome
                            })
                        },
                    )
                    .await;
                let result = Transaction::settle(attempt, &audit, error);
                audit.finalize(
                    result
                        .as_ref()
                        .err()
                        .map(|_| rss_mdm_audit_integration::FailureReason::Transaction),
                );
                result.map_err(failure).map(|step| match step {
                    ReconcileStep::Ready(_) => ReconcileStep::Ready(()),
                    ReconcileStep::Deferred(after) => ReconcileStep::Deferred(after),
                })
            }
        })
    }
}

struct CommandCandidates {
    operations: Vec<(Uuid, i64)>,
    after: Option<String>,
}
/// Both directions are bounded in the owner's command-ID order. Missing or mismatched
/// relationships reject the original transaction; recovery never repairs orphan commands.
async fn command_candidates_in(
    tx: &mut PgTransaction<'_>,
    scope: dc::Scope,
    device: &rss_mdm_agent_wire::DeviceId,
    after: Option<&dc::CommandId>,
    limit: rss_device_command::BatchLimit,
) -> Result<CommandCandidates> {
    let rows_limit = i64::from(limit.get()) + 1;
    let limit = usize::from(limit.get());
    let tenant = tx.tenant_id().to_string();
    let device = device.to_owned();
    let after = after.map(|id| id.as_str().to_owned());
    let command_device = scope.device().as_uuid();
    let domain = messaging_domain().as_str().to_owned();
    let mut rows: Vec<(String, Option<Uuid>, Option<i64>)> = tx.with_connection(move |c| Box::pin(async move {
        sqlx::query_as(r#"WITH candidates AS (
          (SELECT o.id::text AS command_id, CASE WHEN c.device_id=$4 AND c.outbox_domain=$5 THEN o.id END AS operation, o.observed_command_version AS observed
           FROM mdm_software_deployment.operations o LEFT JOIN rss_device_command.commands c ON(c.tenant_id,c.command_id)=(o.tenant_id,o.id::text)
           WHERE o.tenant_id=$1::uuid AND o.device=$2 AND ($3::text IS NULL OR o.id::text COLLATE "C">$3 COLLATE "C")
             AND (c.terminal_at IS NULL OR c.version<>o.observed_command_version OR c.device_id IS DISTINCT FROM $4 OR c.outbox_domain IS DISTINCT FROM $5)
           ORDER BY o.id::text COLLATE "C" LIMIT $6)
          UNION ALL
          (SELECT c.command_id,NULL::uuid,NULL::bigint FROM rss_device_command.commands c
           LEFT JOIN mdm_software_deployment.operations o ON(o.tenant_id,o.id::text,o.device)=(c.tenant_id,c.command_id,$2)
           WHERE c.tenant_id=$1::uuid AND c.device_id=$4 AND c.outbox_domain=$5 AND o.id IS NULL
             AND ($3::text IS NULL OR c.command_id COLLATE "C">$3 COLLATE "C")
           ORDER BY c.command_id COLLATE "C" LIMIT $6)
        ) SELECT command_id,operation,observed FROM candidates ORDER BY command_id COLLATE "C" LIMIT $6"#)
        .bind(tenant).bind(device.into_uuid()).bind(after).bind(command_device).bind(domain).bind(rows_limit).fetch_all(c).await
    })).await?;
    let more = rows.len() > limit;
    rows.truncate(limit);
    let after = if more {
        rows.last().map(|r| r.0.clone())
    } else {
        None
    };
    let operations = rows
        .into_iter()
        .map(|(_, id, observed)| {
            Ok((
                id.ok_or(Error::Unavailable(Failure::CommandInvariant))?,
                observed.ok_or(Error::Unavailable(Failure::CommandInvariant))?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(CommandCandidates { operations, after })
}

impl SoftwareService {
    pub(super) async fn binding_for<T: rss_reconcile::Timer>(
        &self,
        claim: &rss_reconcile_postgres::PgClaim,
        control: &rss_reconcile::Control<'_, T>,
    ) -> std::result::Result<
        rss_transactional_messaging::fence::ExecutionBinding,
        rss_reconcile::Error,
    > {
        control.check()?;
        let tenant = claim.target().scope().tenant();
        let entity = claim.target().entity();
        let epoch = if let Some(work) = actions::scheduled::Work::parse(entity) {
            work.epoch
        } else {
            let epoch: i64 =
                sqlx::query_scalar("SELECT mdm_software_deployment.work_epoch($1::uuid,$2)")
                    .bind(tenant.to_string())
                    .bind(entity)
                    .fetch_one(&self.read_pool)
                    .await
                    .map_err(|_| failure(Error::Unavailable(Failure::CommandStorage)))?;
            rss_transactional_messaging::fence::Epoch::new(epoch)
                .map_err(|_| failure(Error::Unavailable(Failure::CommandInvariant)))?
        };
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
        let result = sqlx::query_as(
            "SELECT tenant_id,expected_epoch FROM mdm_software_deployment.work_relay_scopes($1,$2)",
        )
        .bind(after.map(|x| x.0))
        .bind(after.map(|x| x.1))
        .fetch_all(&self.read_pool)
        .await
        .map_err(|_| Error::Unavailable(Failure::CommandStorage));
        self.record_relay_health(&result);
        result
    }
    pub fn relay_check(
        &self,
    ) -> Option<(
        rss_mdm_recovery_observation::RelayCheck<'_>,
        &rss_transactional_messaging_postgres::PgRuntime,
        &rss_transactional_messaging_postgres::PgOutboxStore<()>,
    )> {
        Some((
            self.readiness.relay_check()?,
            &self.transactions.runtime,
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
        attempt: &rss_mdm_recovery_observation::RelayAttempt<Error>,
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
        let action = probe.message.id.as_str().starts_with("action.");
        let Some(id) = probe
            .message
            .id
            .as_str()
            .strip_prefix(if action { "action." } else { "dispatch." })
            .and_then(|id| Uuid::parse_str(id).ok())
        else {
            return;
        };
        rss_mdm_work_page::relay::verify(probe, runtime, store, if action { "SELECT gateway_accepted FROM mdm_software_deployment.action_runs WHERE tenant_id=$1::uuid AND id=$2::uuid AND dispatch_fingerprint=$3" } else { "SELECT gateway_accepted FROM mdm_software_deployment.operations WHERE tenant_id=$1::uuid AND id=$2::uuid AND dispatch_fingerprint=$3" }, id).await;
    }
}
