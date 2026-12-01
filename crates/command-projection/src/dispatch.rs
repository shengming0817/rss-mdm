//! The two command owners supply their business facts. RSS owns the transaction and its receipts.
use super::gate::{Dispatch, Gate, Source};
use rss_device_command::{self as dc, Store};
use rss_device_command_postgres::PgStore;
use rss_mdm_audit_integration::{
    AuditIntent, AuditStore, Fact, Origin, RequestAudit, StorageProfile, activity::Activity,
    operation::OperationOwner,
};
use rss_transactional_messaging::{
    fence::{ExecutionBinding, StorageIdentity},
    message::{MessageEnvelope, MessageFingerprint},
    policy::OperationDeadline,
    transaction::{RejectKind, TerminalDisposition},
};
use rss_transactional_messaging_postgres::{
    PgConsumerEffect, PgConsumerEffectFailure, PgError, PgTransaction,
};
use std::sync::Arc;
use uuid::Uuid;

pub type Envelope = MessageEnvelope<Vec<u8>>;
pub enum Decision {
    Accept(Box<Activity>),
    Reject(RejectKind),
}

impl Decision {
    pub fn accept(activity: Activity) -> Self {
        Self::Accept(Box::new(activity))
    }
}

pub trait Owner: Send + Sync {
    fn table(dispatch: Dispatch) -> (&'static Gate, OperationOwner);
    fn store(&self) -> &PgStore;
    fn audit(&self) -> &AuditStore;
    fn try_lock_device(
        &self,
        tx: &mut PgTransaction<'_>,
        device: Uuid,
    ) -> impl Future<Output = Result<bool, PgError>> + Send;
    fn native_scope(
        &self,
        tx: &mut PgTransaction<'_>,
        id: Uuid,
    ) -> impl Future<Output = Result<dc::Scope, PgError>> + Send;
    fn inspect(
        &self,
        tx: &mut PgTransaction<'_>,
        dispatch: Dispatch,
        message: &Envelope,
    ) -> impl Future<Output = Result<Decision, PgError>> + Send;
}

pub(crate) struct Effect<T> {
    owner: Arc<T>,
    storage: StorageIdentity,
}
impl<T> Effect<T> {
    pub(crate) fn new(owner: Arc<T>, storage: StorageIdentity) -> Self {
        Self { owner, storage }
    }
}

pub fn command_matches(command: &dc::Command, envelope: &Envelope) -> bool {
    matches!(&command.record().delivery, dc::Delivery::Outbox(expected)
        if &expected.domain == envelope.metadata().domain() && &expected.message_id == envelope.id()
            && expected.fingerprint == MessageFingerprint::of(envelope))
}

pub fn invariant() -> PgError {
    rss_transactional_messaging::error::MessagingError::new(
        rss_transactional_messaging::error::MessagingErrorKind::Invariant,
        std::io::Error::other("command projection owner receipt is inconsistent"),
    )
    .into()
}

impl<T: Owner> Effect<T> {
    async fn source(
        &self,
        gate: &Gate,
        tx: &mut PgTransaction<'_>,
        id: Uuid,
        message: &Envelope,
    ) -> Result<Source, PgError> {
        let device = gate.device(tx, id).await?;
        // Ledger may already be held. Yield a contended endpoint before taking the owner row.
        if !self.owner.try_lock_device(tx, device).await? {
            return Err(rss_transactional_messaging::error::MessagingError::new(
                rss_transactional_messaging::error::MessagingErrorKind::Transient,
                std::io::Error::other("device is busy"),
            )
            .into());
        }
        gate.source(tx, id, MessageFingerprint::of(message), device)
            .await
    }

    async fn accept(
        &self,
        tx: &mut PgTransaction<'_>,
        message: &Envelope,
    ) -> Result<TerminalDisposition, PgError> {
        let Some(dispatch) = Dispatch::parse(message.id()) else {
            return Ok(TerminalDisposition::Rejected(RejectKind::Invariant));
        };
        if !dispatch.matches_route(message) {
            return Ok(TerminalDisposition::Rejected(RejectKind::Invariant));
        }
        let id = dispatch.id();
        let (gate, operation) = T::table(dispatch);
        let binding = ExecutionBinding::new(self.storage, tx.tenant_id(), tx.expected_epoch());
        let audit = RequestAudit::new(
            Origin::Background,
            StorageProfile::Mdm,
            binding,
            "command_dispatch",
            AuditIntent::Management,
        );
        audit.owned_operation(operation, id, "command_dispatch", AuditIntent::Management);
        audit.identify_service("command-dispatch");
        let prefix = match dispatch {
            Dispatch::Native(_) => "command",
            Dispatch::Action(_) => {
                audit.target(&id.to_string());
                "action"
            }
        };
        let accepted = async {
            self.owner.audit().prepare_in(tx, &audit, &[]).await?;
            match self.source(gate, tx, id, message).await? {
                Source::Accepted => return Err(invariant()),
                Source::FingerprintMismatch => {
                    return Ok(TerminalDisposition::Rejected(RejectKind::Invariant));
                }
                Source::Pending => {}
            }
            let activity = match self.owner.inspect(tx, dispatch, message).await? {
                Decision::Accept(activity) => activity,
                Decision::Reject(reason) => return Ok(TerminalDisposition::Rejected(reason)),
            };
            gate.accept(tx, id).await?;
            let key = format!("{prefix}:{id}:dispatch");
            let fact = Fact::business(&audit, operation, &key, 200, "success", None)
                .and_then(|f| f.with_activity(&activity))
                .map_err(|_| invariant())?;
            self.owner.audit().append_in(tx, &fact).await?;
            Ok(TerminalDisposition::Succeeded)
        }
        .await;
        audit.finalize(
            accepted
                .as_ref()
                .err()
                .map(|_| rss_mdm_audit_integration::FailureReason::Transaction),
        );
        accepted
    }
}
impl<T: Owner> PgConsumerEffect<Vec<u8>> for Effect<T> {
    async fn apply(
        &self,
        tx: &mut PgTransaction<'_>,
        message: &Envelope,
        _: OperationDeadline,
    ) -> Result<TerminalDisposition, PgConsumerEffectFailure> {
        self.accept(tx, message)
            .await
            .map_err(PgConsumerEffectFailure::infrastructure)
    }

    async fn after_local_publish(
        &self,
        tx: &mut PgTransaction<'_>,
        message: &Envelope,
    ) -> Result<(), PgError> {
        let dispatch = Dispatch::parse(message.id()).ok_or_else(invariant)?;
        let (gate, _) = T::table(dispatch);
        if !matches!(
            self.source(gate, tx, dispatch.id(), message).await?,
            Source::Accepted
        ) {
            return Err(invariant());
        }
        if let Dispatch::Native(id) = dispatch {
            let scope = self.owner.native_scope(tx, id).await?;
            let ids = [dc::CommandId::parse(&id.to_string()).map_err(|_| invariant())?];
            let ids = dc::ExactCommandIds::new(&ids).map_err(|_| invariant())?;
            let commands = self.owner.store().recover_exact(tx, scope, ids).await?;
            let [Some(command)] = commands.as_slice() else {
                return Err(invariant());
            };
            if !command_matches(command, message) || command.record().dispatched_at.is_none() {
                return Err(invariant());
            }
        }
        Ok(())
    }
}
