use super::*;
use rss_mdm_audit_integration::{
    AuditStore,
    activity::{ActivityDelivery, ActivityPhase},
    operation::OperationOwner,
};
use rss_mdm_command_projection::{
    dispatch::{Decision, Envelope, Owner, Publication, check_command, eligibility_unconfirmed},
    gate::{Dispatch, Gate, Routes},
};
use rss_transactional_messaging::error::{MessagingError, MessagingErrorKind};
use rss_transactional_messaging_postgres::PgError;

pub(crate) const GROUP: &str = "mdm.policy.configuration.dispatch";
const OPERATIONS: Gate =
    rss_mdm_command_projection::command_gate!("mdm_planning.configuration_operations");

fn storage_error(error: Fault) -> PgError {
    match error {
        Fault::Storage(e) => e,
        Fault::Sql(e) => e.into(),
        Fault::Request(e) => MessagingError::new(MessagingErrorKind::Transient, e).into(),
    }
}

impl Owner for Transactions {
    const SERVICE: &'static str = "configuration-dispatch";
    const ROUTES: Routes = Routes::Native;
    fn table(&self, _: Dispatch) -> (&'static Gate, OperationOwner) {
        (&OPERATIONS, OperationOwner::Configuration)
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
        if !storage::authority_decision(&self.source, &self.protection, tx, &op, now / 1_000_000)
            .await
            .map_err(storage_error)?
            .is_authorized()
        {
            return Err(eligibility_unconfirmed());
        }
        if !tx
            .with_connection_context(&mut (&self.source, &op.authority), |ctx, c| {
                Box::pin(async move { Ok(ctx.1.dispatch_ready(ctx.0, c).await) })
            })
            .await?
            .map_err(|e| storage_error(e.into()))?
        {
            return Err(eligibility_unconfirmed());
        }
        let mut activity =
            recovery::activity(&op, dc::Status::Published, ActivityPhase::Dispatched);
        activity.delivery = Some(ActivityDelivery::Dispatched);
        tx.with_connection(|c| {
            Box::pin(async move {
                sqlx::query(
                    "SELECT pg_notify('mdm_work','apple'), pg_notify('mdm_work','windows_push')",
                )
                .execute(c)
                .await?;
                Ok(())
            })
        })
        .await?;
        Ok(Decision::accept(activity))
    }
}
