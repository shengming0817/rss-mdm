use super::*;
use rss_mdm_audit_integration::{
    AuditStore,
    activity::{ActivityDelivery, ActivityPhase},
    operation::OperationOwner,
};
use rss_mdm_command_projection::{
    self as projection,
    dispatch::{Decision, Envelope, Owner, Publication, check_command},
    gate::{Dispatch, Gate, Routes},
};
use rss_transactional_messaging::{
    error::{MessagingError, MessagingErrorKind},
    fence::ExecutionBinding,
    transaction::RejectKind,
};

pub(super) const GROUP: &str = "mdm.software-deployment.dispatch";
const NATIVE: Gate =
    rss_mdm_command_projection::command_gate!("mdm_software_deployment.operations");
const ACTION: Gate =
    rss_mdm_command_projection::command_gate!("mdm_software_deployment.action_runs");

fn storage_error(error: Fault) -> PgError {
    match error {
        Fault::Storage(e) => e,
        Fault::Sql(e) => e.into(),
        Fault::Request(e) => MessagingError::new(MessagingErrorKind::Transient, e).into(),
    }
}

impl Owner for transactions::Transactions {
    const ROUTES: Routes = Routes::NativeAndAction;
    fn table(&self, dispatch: Dispatch) -> (&'static Gate, OperationOwner) {
        match dispatch {
            Dispatch::Native(_) => (&NATIVE, OperationOwner::SoftwareDeployment),
            Dispatch::Action(_) => (&ACTION, OperationOwner::SoftwareAction),
        }
    }
    fn audit(&self) -> &AuditStore {
        &self.audit_store
    }

    async fn try_lock_device(
        &self,
        tx: &mut PgTransaction<'_>,
        device: Uuid,
    ) -> std::result::Result<bool, PgError> {
        let device =
            rss_mdm_agent_wire::DeviceId::try_from(device).map_err(|_| PgError::EffectInvariant)?;
        actions::run_recovery::try_lock_device(tx, &device)
            .await
            .map_err(storage_error)
    }
    async fn publication(
        &self,
        tx: &mut PgTransaction<'_>,
        dispatch: Dispatch,
    ) -> std::result::Result<Publication<'_>, PgError> {
        match dispatch {
            Dispatch::Native(id) => Ok(Publication::Command(
                &self.store,
                storage::load(tx, &self.protection, id)
                    .await
                    .map_err(storage_error)?
                    .scope,
            )),
            Dispatch::Action(_) => Ok(Publication::Run),
        }
    }
    async fn inspect(
        &self,
        tx: &mut PgTransaction<'_>,
        dispatch: Dispatch,
        message: &Envelope,
    ) -> std::result::Result<Decision, PgError> {
        let now = self.store.now(tx).await?;
        match dispatch {
            Dispatch::Native(id) => {
                let op = storage::load(tx, &self.protection, id)
                    .await
                    .map_err(storage_error)?;
                if let Some(reason) = check_command(
                    &self.store,
                    tx,
                    op.scope,
                    op.id,
                    op.coordinate,
                    message,
                    now,
                )
                .await?
                {
                    return Ok(Decision::Reject(reason));
                }
                let authorization = storage::authority_decision(
                    &self.source,
                    &self.lifecycle,
                    &self.protection,
                    tx,
                    &op,
                    now / 1_000_000,
                )
                .await
                .map_err(storage_error)?;
                if !authorization.is_authorized() {
                    return Err(MessagingError::new(
                        MessagingErrorKind::Transient,
                        std::io::Error::other("native dispatch eligibility unconfirmed"),
                    )
                    .into());
                }
                let mut activity = timeline::native_activity(
                    &op,
                    dc::Status::Published,
                    ActivityPhase::Dispatched,
                );
                activity.delivery = Some(ActivityDelivery::Dispatched);
                if matches!(op.request.task, Task::Windows { .. }) {
                    worker_wake::notify_in(tx, worker_wake::Work::WindowsPush).await?;
                }
                worker_wake::notify_in(tx, worker_wake::Work::Apple).await?;
                Ok(Decision::accept(activity))
            }
            Dispatch::Action(id) => {
                let run = actions::storage::read_run(tx, id)
                    .await
                    .map_err(storage_error)?;
                let now = now / 1_000_000;
                if now >= run.deadline
                    || run.state.cancellation != rss_mdm_task_state::Cancellation::None
                    || run.state.execution != rss_mdm_task_state::Execution::NotStarted
                {
                    return Ok(Decision::Reject(RejectKind::Permanent));
                }
                let plan = actions::storage::load_source(self, tx, run.source)
                    .await
                    .map_err(storage_error)?;
                // Publishing the accepted self-service intent makes it visible to the Offer
                // path, which owns advancement of pending scope and rollout and rechecks eligibility.
                let waiting = run
                    .invocation
                    .as_ref()
                    .is_some_and(|i| i.pending_scope.is_some() && i.matches_plan(&plan));
                if !waiting
                    && !plan
                        .authorized_run_in(self, tx, &run, now)
                        .await
                        .map_err(storage_error)?
                {
                    return Err(MessagingError::new(
                        MessagingErrorKind::Transient,
                        std::io::Error::other("action dispatch eligibility unconfirmed"),
                    )
                    .into());
                }
                Ok(Decision::accept(actions::activity::run(
                    &run,
                    ActivityPhase::Dispatched,
                )))
            }
        }
    }
}

impl SoftwareService {
    pub async fn retired_relay_binding(&self, binding: ExecutionBinding) -> bool {
        let started = self.readiness.relay_mark();
        if matches!(
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                rss_mdm_work_page::epoch::successor(&self.read_pool, binding)
            )
            .await,
            Ok(Ok(Some(_)))
        ) {
            self.readiness.relay_claim(binding, started, Ok(()));
            return true;
        }
        false
    }
    pub async fn project_batch<S: Send>(
        &self,
        binding: ExecutionBinding,
        slots: Vec<S>,
    ) -> std::result::Result<projection::BatchProgress, projection::BatchFailure> {
        self.projection.batch(&self.readiness, binding, slots).await
    }
    pub async fn verify_relay(&self) {
        if let Some(probe) = self.readiness.relay_check() {
            self.projection.verify(probe).await;
        }
    }
    #[cfg(feature = "integration")]
    pub fn inject_projection_fault(
        &self,
        fault: rss_transactional_messaging_postgres::PgTransactionFault,
    ) -> std::result::Result<(), PgError> {
        self.projection.inject(fault)
    }
}
