use super::{ScriptService, storage};
use crate::transaction::Fault;
use rss_mdm_audit_integration::{AuditStore, operation::OperationOwner};
use rss_mdm_command_projection::{
    dispatch::{Decision, Envelope, Owner, Publication, eligibility_unconfirmed, matches_run},
    gate::{Dispatch, Gate, Routes, RunRoute},
};
use rss_transactional_messaging::{
    error::{MessagingError, MessagingErrorKind},
    transaction::RejectKind,
};
use rss_transactional_messaging_postgres::{PgError, PgTransaction};
use uuid::Uuid;

pub(super) const ROUTE: RunRoute = RunRoute {
    prefix: "script",
    route: "agent.script",
    audit_prefix: "script",
};
pub(super) const GROUP: &str = "mdm.script.dispatch";
const GATE: Gate = rss_mdm_command_projection::command_gate!("mdm_script.runs");

impl Owner for ScriptService {
    const ROUTES: Routes = Routes::Run(ROUTE);
    const SERVICE: &'static str = "script-dispatch";

    fn table(&self, _: Dispatch) -> (&'static Gate, OperationOwner) {
        (&GATE, OperationOwner::Script)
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

impl ScriptService {
    async fn inspect_dispatch(
        &self,
        tx: &mut PgTransaction<'_>,
        id: Uuid,
        message: &Envelope,
    ) -> Result<Decision, Fault> {
        let now = storage::now(tx).await?;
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
        let plan = super::policy::read_in(&self.transactions, tx, run.policy_version).await?;
        if !plan.active {
            return Ok(Decision::Reject(RejectKind::Permanent));
        }
        let eligible = if let Some(invocation) = &run.invocation
            && let Some(scope) = invocation.pending_scope
        {
            let original = matches!(&invocation.authorization, rss_mdm_agent_wire::runtime::TaskAuthorization::SelfService { policy_id, policy_version, .. } if *policy_id == plan.owner && *policy_version == plan.id)
                && run.resource_id == plan.frozen.resource.id
                && scope == plan.policy.definition.scope
                && plan
                    .frozen
                    .definition
                    .validate_parameters(&serde_json::json!(invocation.parameters))
                    .is_ok();
            if !original {
                return Ok(Decision::Reject(RejectKind::Invariant));
            }
            use rss_mdm_policy::pages::TaskAdmissionState;
            match plan
                .qualification_in(&self.transactions, tx, &run.target.device, now)
                .await?
            {
                Ok(_) => {
                    plan.run_admission_in(&self.transactions, tx, &run.target)
                        .await?
                }
                // Offer owns advancement of this exact invocation after its Scope is published.
                Err(reason) => match reason.state() {
                    TaskAdmissionState::ScopePending => true,
                    TaskAdmissionState::OutsideScope | TaskAdmissionState::ScheduleEnded => {
                        return Ok(Decision::Reject(RejectKind::Permanent));
                    }
                    _ => false,
                },
            }
        } else {
            plan.authorized_run_in(&self.transactions, tx, &run).await?
        };
        if !eligible {
            return Err(eligibility_unconfirmed().into());
        }
        Ok(Decision::accept(super::activity::run(
            &run,
            rss_mdm_audit_integration::activity::ActivityPhase::Dispatched,
        )))
    }
}
