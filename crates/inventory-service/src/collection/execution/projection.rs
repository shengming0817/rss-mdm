use super::{CollectionService, storage};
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
    prefix: "collection",
    route: "collection.task",
    audit_prefix: "collection",
};
pub(super) const GROUP: &str = "mdm.collection.dispatch";
const GATE: Gate = rss_mdm_command_projection::command_gate!("mdm_inventory.collection_tasks");

impl Owner for CollectionService {
    const ROUTES: Routes = Routes::Run(ROUTE);
    const SERVICE: &'static str = "collection-dispatch";

    fn table(&self, _: Dispatch) -> (&'static Gate, OperationOwner) {
        (&GATE, OperationOwner::CollectionExecution)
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

impl CollectionService {
    async fn inspect_dispatch(
        &self,
        tx: &mut PgTransaction<'_>,
        id: Uuid,
        message: &Envelope,
    ) -> Result<Decision, Fault> {
        let now = storage::now(tx).await?;
        let eligible = match storage::channel_in(tx, id).await?.as_str() {
            "agent" => {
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
                let plan =
                    super::policy::read_in(&self.transactions, tx, run.policy_version).await?;
                plan.authorized_agent_in(&self.transactions, tx, &run)
                    .await?
            }
            "mdm" => {
                let run = storage::native_run(tx, id).await?;
                if !matches_run(message, run.policy_version, run.id, run.target.device) {
                    return Ok(Decision::Reject(RejectKind::Invariant));
                }
                if now >= run.deadline || run.delivery != super::model::NativeDelivery::Queued {
                    return Ok(Decision::Reject(RejectKind::Permanent));
                }
                let plan =
                    super::policy::read_in(&self.transactions, tx, run.policy_version).await?;
                if !matches!(
                    plan.frozen,
                    super::frozen::Published::NativeCollection { .. }
                ) {
                    return Ok(Decision::Reject(RejectKind::Invariant));
                }
                // The durable wake exposes this queued run to native prepare, which revalidates
                // current device capabilities for as long as the original run is eligible.
                true
            }
            _ => return Ok(Decision::Reject(RejectKind::Invariant)),
        };
        if !eligible {
            return Err(eligibility_unconfirmed().into());
        }
        super::wake::run_in(&self.transactions.reconcile_messaging, tx, id).await?;
        Ok(Decision::Accept(None))
    }
}
