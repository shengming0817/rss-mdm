use super::*;
use rss_mdm_audit_integration::{
    AuditStore,
    activity::{ActivityDelivery, ActivityPhase},
    operation::OperationOwner,
};
use rss_mdm_command_projection::{
    self as projection,
    dispatch::{Decision, Envelope, Owner, Publication, check_command, eligibility_unconfirmed},
    gate::{Dispatch, Gate, Routes},
};
use rss_transactional_messaging::{
    error::{MessagingError, MessagingErrorKind},
    fence::ExecutionBinding,
};

pub(super) const GROUP: &str = "mdm.registration.installation.dispatch";
const OPERATIONS: Gate =
    rss_mdm_command_projection::command_gate!("mdm_registration_tasks.operations");

fn storage_error(error: Fault) -> PgError {
    match error {
        Fault::Storage(e) => e,
        Fault::Sql(e) => e.into(),
        Fault::Request(e) => MessagingError::new(MessagingErrorKind::Transient, e).into(),
    }
}

impl Owner for Transactions {
    const ROUTES: Routes = Routes::Native;
    fn table(&self, _: Dispatch) -> (&'static Gate, OperationOwner) {
        (&OPERATIONS, OperationOwner::Installation)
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
        recovery::try_lock_device(tx, &device)
            .await
            .map_err(storage_error)
    }
    async fn publication(
        &self,
        tx: &mut PgTransaction<'_>,
        dispatch: Dispatch,
    ) -> std::result::Result<Publication<'_>, PgError> {
        let operation = storage::load(tx, &self.protection, dispatch.id())
            .await
            .map_err(storage_error)?;
        Ok(Publication::Command(&self.store, operation.scope))
    }
    async fn inspect(
        &self,
        tx: &mut PgTransaction<'_>,
        dispatch: Dispatch,
        message: &Envelope,
    ) -> std::result::Result<Decision, PgError> {
        let op = match storage::load(tx, &self.protection, dispatch.id()).await {
            Ok(op) => op,
            Err(Fault::Request(Error::Unavailable(Failure::NativeInputIntegrity))) => {
                return Ok(Decision::Reject(
                    rss_transactional_messaging::transaction::RejectKind::Invariant,
                ));
            }
            Err(error) => return Err(storage_error(error)),
        };
        if !rss_mdm_command_projection::dispatch::DispatchV1::matches(
            message,
            op.device,
            op.id,
            op.coordinate,
        ) || op.request.operation_id != op.id
        {
            return Ok(Decision::Reject(
                rss_transactional_messaging::transaction::RejectKind::Invariant,
            ));
        }
        let now = self.store.now(tx).await?;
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
        let authority = &op.authority;
        let tenant = tx.tenant_id();
        if authority.installation().device != op.device
            || matches!(authority, authority::Authority::Cleanup { operation, .. } if *operation != op.id)
        {
            return Ok(Decision::Reject(
                rss_transactional_messaging::transaction::RejectKind::Invariant,
            ));
        }
        let ready = tx
            .with_connection_context(&mut (&self.materials, authority), move |ctx, c| {
                Box::pin(async move { Ok(ctx.1.dispatch_ready(ctx.0, c, tenant).await) })
            })
            .await?
            .map_err(|e| storage_error(e.into()))?;
        if !ready
            || !storage::receipt_valid(tx, &op)
                .await
                .map_err(storage_error)?
            || !storage::authority_valid(self.materials.clone(), tx, &op)
                .await
                .map_err(storage_error)?
        {
            return Err(eligibility_unconfirmed());
        }
        let mut activity =
            timeline::native_activity(&op, dc::Status::Published, ActivityPhase::Dispatched);
        activity.delivery = Some(ActivityDelivery::Dispatched);
        if matches!(op.request.task, Task::Windows { .. }) {
            worker_wake::notify_in(tx, worker_wake::Work::WindowsPush).await?;
        }
        worker_wake::notify_in(tx, worker_wake::Work::Apple).await?;
        Ok(Decision::accept(activity))
    }
}

impl Service {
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
