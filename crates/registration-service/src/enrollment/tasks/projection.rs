use super::{Service, admission, policy, storage, transaction::Fault};
use rss_mdm_audit_integration::{
    AuditStore, StorageProfile, activity::ActivityPhase, operation::OperationOwner,
};
use rss_mdm_command_projection::{
    dispatch::{Decision, Envelope, Owner, Publication, eligibility_unconfirmed},
    gate::{Dispatch, Gate, Routes},
};
use rss_transactional_messaging::{
    error::{MessagingError, MessagingErrorKind},
    transaction::RejectKind,
};
use rss_transactional_messaging_postgres::{PgError, PgTransaction};
use uuid::Uuid;

const MDM: Gate = rss_mdm_command_projection::command_gate!("mdm_registration_tasks.runs");
const DA: Gate = rss_mdm_command_projection::command_gate!("rss_da.enrollment_runs");
pub(super) fn group(profile: StorageProfile) -> &'static str {
    match profile {
        StorageProfile::Mdm => "mdm.registration.enrollment.dispatch",
        StorageProfile::Da => "da.registration.enrollment.dispatch",
    }
}
fn storage_error(error: Fault) -> PgError {
    match error {
        Fault::Storage(e) => e,
        Fault::Sql(e) => e.into(),
        Fault::Request(e) => MessagingError::new(MessagingErrorKind::Transient, e).into(),
    }
}

impl Owner for Service {
    const ROUTES: Routes = Routes::Run(rss_mdm_command_projection::gate::RunRoute {
        prefix: "enrollment",
        route: "agent.enrollment",
        audit_prefix: "enrollment",
    });
    const SERVICE: &'static str = "enrollment-dispatch";
    fn profile(&self) -> StorageProfile {
        Service::profile(self)
    }
    fn table(&self, _: Dispatch) -> (&'static Gate, OperationOwner) {
        (
            match self.profile() {
                StorageProfile::Mdm => &MDM,
                StorageProfile::Da => &DA,
            },
            OperationOwner::EnrollmentTask,
        )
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
        let profile = self.profile();
        let tenant = tx.tenant_id().to_string();
        let device =
            rss_mdm_agent_wire::DeviceId::try_from(device).map_err(|_| PgError::EffectInvariant)?;
        tx.with_connection(move |c| {
            Box::pin(async move {
                Ok(crate::lifecycle::try_lock_devices_in(profile, c, &tenant, &[device]).await)
            })
        })
        .await?
        .map_err(|e| storage_error(e.into()))
    }
    async fn inspect(
        &self,
        tx: &mut PgTransaction<'_>,
        dispatch: Dispatch,
        message: &Envelope,
    ) -> Result<Decision, PgError> {
        let run = storage::read_run(self.profile(), tx, dispatch.id())
            .await
            .map_err(storage_error)?;
        let payload = serde_json::from_slice::<serde_json::Value>(message.payload());
        if payload.ok()
            != Some(admission::dispatch_payload(
                run.policy_version,
                run.id,
                run.target.device,
            ))
        {
            return Ok(Decision::Reject(RejectKind::Invariant));
        }
        let now = storage::now(tx).await.map_err(storage_error)?;
        if now >= run.deadline
            || run.state.cancellation != rss_mdm_task_state::Cancellation::None
            || run.state.execution != rss_mdm_task_state::Execution::NotStarted
        {
            return Ok(Decision::Reject(RejectKind::Permanent));
        }
        let plan = policy::read_in(&self.transactions, tx, run.policy_version)
            .await
            .map_err(storage_error)?;
        let eligible = if let Some(invocation) = run.invocation.as_ref()
            && let Some(scope) = invocation.pending_scope
        {
            // Publishing an admitted invocation exposes it to Offer, which advances its pending scope.
            let original = matches!(&invocation.authorization, rss_mdm_agent_wire::runtime::TaskAuthorization::SelfService {
                policy_id, policy_version, .. } if *policy_id == plan.owner && *policy_version == plan.id);
            original
                && scope == plan.policy.definition.scope
                && plan
                    .scope_admission_in(&self.transactions, tx, &run.target.device, now)
                    .await
                    .map_err(storage_error)?
                    != crate::participants::scope::ScopeAdmission::Excluded
                && plan
                    .run_admission_in(&self.transactions, tx, &run.target)
                    .await
                    .map_err(storage_error)?
        } else {
            plan.authorized_run_in(&self.transactions, tx, &run)
                .await
                .map_err(storage_error)?
        };
        if !eligible {
            return Err(eligibility_unconfirmed());
        }
        Ok(Decision::accept(super::activity::run(
            &run,
            ActivityPhase::Dispatched,
        )))
    }
}
