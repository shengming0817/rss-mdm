//! Command owners supply their business facts. RSS owns the transaction and its receipts.
use super::gate::{Dispatch, Gate, Routes, Source};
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
#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DispatchV1 {
    device: rss_mdm_agent_wire::DeviceId,
    operation_id: Uuid,
    generation: i64,
    epoch: i64,
}
impl DispatchV1 {
    fn new(
        device: rss_mdm_agent_wire::DeviceId,
        operation_id: Uuid,
        coordinate: dc::Coordinate,
    ) -> Self {
        Self {
            device,
            operation_id,
            generation: coordinate.generation(),
            epoch: coordinate.epoch(),
        }
    }

    pub fn message(
        domain: rss_transactional_messaging::message::MessagingDomain,
        tenant: rss_request_context::TenantId,
        device: rss_mdm_agent_wire::DeviceId,
        operation_id: Uuid,
        coordinate: dc::Coordinate,
        created_at: rss_contract::Timepoint,
    ) -> rss_transactional_messaging::outbox::PendingMessage<Vec<u8>> {
        use rss_contract::{ContractId, ContractVersion, SchemaDigest};
        use rss_transactional_messaging::{message::*, outbox::PendingMessage};
        use sha2::{Digest, Sha256};
        static CONTRACT: std::sync::LazyLock<ContractIdentity> = std::sync::LazyLock::new(|| {
            ContractIdentity::new(
                ContractId::parse("mdm.command-dispatch").expect("fixed contract"),
                ContractVersion::from_major(1).expect("fixed version"),
                SchemaDigest::parse(&format!(
                    "sha256:{:x}",
                    Sha256::digest(include_bytes!("dispatch-v1.json"))
                ))
                .expect("SHA-256 digest"),
            )
        });
        PendingMessage::new(MessageEnvelope::new(
            MessageId::parse(&format!("dispatch.{operation_id}")).expect("canonical dispatch UUID"),
            MessageMetadata::new(
                AuthoredMessageMetadata::new(
                    tenant,
                    created_at,
                    domain,
                    MessageRoute::parse("device.command").expect("fixed route"),
                    CONTRACT.clone(),
                ),
                MessageMetadataExtensions::default(),
            ),
            serde_json::to_vec(&Self::new(device, operation_id, coordinate))
                .expect("dispatch contains only UUIDs and integers"),
        ))
    }

    pub fn matches(
        message: &Envelope,
        device: rss_mdm_agent_wire::DeviceId,
        operation_id: Uuid,
        coordinate: dc::Coordinate,
    ) -> bool {
        serde_json::from_slice(message.payload()).ok()
            == Some(Self::new(device, operation_id, coordinate))
    }
}

/// Product fields frozen by the Agent task producer and checked against the locked run.
pub fn run_payload(
    policy: Uuid,
    task: Uuid,
    device: rss_mdm_agent_wire::DeviceId,
) -> serde_json::Value {
    serde_json::json!({"version": 1, "policyVersion": policy, "taskId": task, "device": device})
}

pub fn matches_run(
    message: &Envelope,
    policy: Uuid,
    task: Uuid,
    device: rss_mdm_agent_wire::DeviceId,
) -> bool {
    serde_json::from_slice::<serde_json::Value>(message.payload()).ok()
        == Some(run_payload(policy, task, device))
}

pub enum Decision {
    Accept(Option<Box<Activity>>),
    Reject(RejectKind),
}

impl Decision {
    pub fn accept(activity: Activity) -> Self {
        Self::Accept(Some(Box::new(activity)))
    }
}

/// Evidence required in addition to the accepted business row.
pub enum Publication<'a> {
    Run,
    Command(&'a PgStore, dc::Scope),
}

pub trait Owner: Send + Sync {
    const ROUTES: Routes;
    const SERVICE: &'static str = "command-dispatch";
    fn profile(&self) -> StorageProfile {
        StorageProfile::Mdm
    }
    fn table(&self, dispatch: Dispatch) -> (&'static Gate, OperationOwner);
    fn audit(&self) -> &AuditStore;
    fn try_lock_device(
        &self,
        tx: &mut PgTransaction<'_>,
        device: Uuid,
    ) -> impl Future<Output = Result<bool, PgError>> + Send;
    fn publication(
        &self,
        tx: &mut PgTransaction<'_>,
        dispatch: Dispatch,
    ) -> impl Future<Output = Result<Publication<'_>, PgError>> + Send;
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

/// Verify the frozen identity and classify only confirmed command facts as terminal.
pub async fn check_command(
    store: &PgStore,
    tx: &mut PgTransaction<'_>,
    scope: dc::Scope,
    operation: Uuid,
    coordinate: dc::Coordinate,
    message: &Envelope,
    now: i64,
) -> Result<Option<RejectKind>, PgError> {
    let id = dc::CommandId::parse(&operation.to_string()).map_err(|_| PgError::EffectInvariant)?;
    let Some(command) = store.load(tx, scope, &id).await? else {
        return Ok(Some(RejectKind::Invariant));
    };
    if !command_matches(&command, message) || command.spec().coordinate() != coordinate {
        return Ok(Some(RejectKind::Invariant));
    }
    if command.status().is_terminal() || now >= command.spec().deadline() {
        return Ok(Some(RejectKind::Permanent));
    }
    if command.status() != dc::Status::Queued {
        return Err(PgError::EffectInvariant);
    }
    Ok(None)
}

pub fn eligibility_unconfirmed() -> PgError {
    rss_transactional_messaging::error::MessagingError::new(
        rss_transactional_messaging::error::MessagingErrorKind::Transient,
        std::io::Error::other("dispatch eligibility unconfirmed"),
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
            return Err(PgError::ResourceBusy);
        }
        gate.source(tx, id, MessageFingerprint::of(message), device)
            .await
    }

    async fn accept(
        &self,
        tx: &mut PgTransaction<'_>,
        message: &Envelope,
    ) -> Result<TerminalDisposition, PgError> {
        let Some(dispatch) = T::ROUTES.parse(message.id()) else {
            return Ok(TerminalDisposition::Rejected(RejectKind::Invariant));
        };
        if !T::ROUTES.matches_route(dispatch, message) {
            return Ok(TerminalDisposition::Rejected(RejectKind::Invariant));
        }
        let id = dispatch.id();
        let (gate, operation) = self.owner.table(dispatch);
        let binding = ExecutionBinding::new(self.storage, tx.tenant_id(), tx.expected_epoch());
        let audit = RequestAudit::new(
            Origin::Background,
            self.owner.profile(),
            binding,
            "command_dispatch",
            AuditIntent::Management,
        );
        audit.owned_operation(operation, id, "command_dispatch", AuditIntent::Management);
        audit.identify_service(T::SERVICE);
        let prefix = match dispatch {
            Dispatch::Native(_) => "command",
            Dispatch::Action(_) => {
                audit.target(&id.to_string());
                match T::ROUTES {
                    Routes::Run(route) => route.audit_prefix,
                    _ => "action",
                }
            }
        };
        // RSS owns this transaction. The batch reports its canonical settlement after the ACK.
        audit.finalize(None);

        self.owner.audit().prepare_in(tx, &audit, &[]).await?;
        match self.source(gate, tx, id, message).await? {
            Source::Accepted => return Err(PgError::EffectInvariant),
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
        let mut fact = Fact::business(&audit, operation, &key, 200, "success", None)
            .map_err(|_| PgError::EffectInvariant)?;
        if let Some(activity) = activity {
            fact = fact
                .with_activity(&activity)
                .map_err(|_| PgError::EffectInvariant)?;
        }
        self.owner.audit().append_in(tx, &fact).await?;
        Ok(TerminalDisposition::Succeeded)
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
        let dispatch = T::ROUTES
            .parse(message.id())
            .ok_or(PgError::EffectInvariant)?;
        let (gate, _) = self.owner.table(dispatch);
        if !matches!(
            self.source(gate, tx, dispatch.id(), message).await?,
            Source::Accepted
        ) {
            return Err(PgError::EffectInvariant);
        }
        if let Publication::Command(store, scope) = self.owner.publication(tx, dispatch).await? {
            let id = dispatch.id();
            let ids =
                [dc::CommandId::parse(&id.to_string()).map_err(|_| PgError::EffectInvariant)?];
            let ids = dc::ExactCommandIds::new(&ids).map_err(|_| PgError::EffectInvariant)?;
            let commands = store.recover_exact(tx, scope, ids).await?;
            let [Some(command)] = commands.as_slice() else {
                return Err(PgError::EffectInvariant);
            };
            if !command_matches(command, message) || command.record().dispatched_at.is_none() {
                return Err(PgError::EffectInvariant);
            }
        }
        Ok(())
    }
}
