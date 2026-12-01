use super::transaction::Fault;
use super::{Service, storage};
use rss_mdm_audit_integration::{AuditStore, operation::OperationOwner};
use rss_mdm_command_projection::{
    dispatch::{Decision, Envelope, Owner, Publication, eligibility_unconfirmed, matches_run},
    gate::{Dispatch, Gate, Routes, RunRoute},
};
use rss_mdm_install_support::StorageProfile;
use rss_transactional_messaging::{
    error::{MessagingError, MessagingErrorKind},
    transaction::RejectKind,
};
use rss_transactional_messaging_postgres::{PgError, PgTransaction};
use uuid::Uuid;

pub(super) const ROUTE: RunRoute = RunRoute {
    prefix: "access",
    route: "agent.task",
    audit_prefix: "action",
};
pub(super) const GROUP: &str = "mdm.registration.access.dispatch";
const GATE: Gate =
    rss_mdm_command_projection::command_gate!("rss_da.access_runs", " AND da_target IS NULL");

impl Owner for Service {
    const ROUTES: Routes = Routes::Run(ROUTE);
    const SERVICE: &'static str = "command-dispatch";
    fn profile(&self) -> StorageProfile {
        StorageProfile::Da
    }
    fn table(&self, _: Dispatch) -> (&'static Gate, OperationOwner) {
        (&GATE, OperationOwner::DeviceAccessTask)
    }
    fn audit(&self) -> &AuditStore {
        &self.transactions.audit_store
    }
    async fn publication(
        &self,
        _: &mut PgTransaction<'_>,
        _: Dispatch,
    ) -> Result<Publication<'_>, PgError> {
        Ok(Publication::Run)
    }
    async fn try_lock_device(
        &self,
        tx: &mut PgTransaction<'_>,
        device: Uuid,
    ) -> Result<bool, PgError> {
        rss_mdm_registration_service::lifecycle::try_lock_endpoint(tx, device).await
    }
    async fn inspect(
        &self,
        tx: &mut PgTransaction<'_>,
        dispatch: Dispatch,
        message: &Envelope,
    ) -> Result<Decision, PgError> {
        self.transactions.runtime.validate_transaction(tx)?;
        self.inspect_dispatch(tx, dispatch.id(), message)
            .await
            .map_err(|e| match e {
                Fault::Storage(e) => e,
                Fault::Sql(e) => e.into(),
                Fault::Request(e) => MessagingError::new(MessagingErrorKind::Transient, e).into(),
            })
    }
}

impl Service {
    async fn inspect_dispatch(
        &self,
        tx: &mut PgTransaction<'_>,
        id: Uuid,
        message: &Envelope,
    ) -> Result<Decision, Fault> {
        let now = storage::now(tx).await?;
        if !self.accepts_new_work() {
            return Err(eligibility_unconfirmed().into());
        }
        let run = storage::read_run(tx, id).await?;
        if !matches_run(message, run.policy_version, run.id, run.target.device) {
            return Ok(Decision::Reject(RejectKind::Invariant));
        }
        if now >= run.deadline
            || run.state.cancellation != rss_mdm_task_state::Cancellation::None
            || run.state.execution != rss_mdm_task_state::Execution::NotStarted
        {
            return Ok(Decision::Reject(RejectKind::Permanent));
        }
        let plan = super::admission::load(tx, id).await?;
        if plan.binding.policy_version != run.policy_version {
            return Ok(Decision::Reject(RejectKind::Invariant));
        }
        use super::admission::Admission;
        match plan
            .admission_in(&self.transactions, tx, &run.target)
            .await?
        {
            Admission::Withdrawn => return Ok(Decision::Reject(RejectKind::Permanent)),
            Admission::TransportUnavailable => return Err(eligibility_unconfirmed().into()),
            Admission::Allowed => {}
        }
        Ok(Decision::accept(super::activity::run(
            &run,
            rss_mdm_audit_integration::activity::ActivityPhase::Dispatched,
        )))
    }
}
