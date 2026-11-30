//! A second host can publish a failed message while its binding still has other work.
use crate::Observations;
use rss_reconcile::Scope;
use rss_transactional_messaging::{
    fence::ExecutionBinding,
    message::{MessageFingerprint, MessageId, MessagingDomain},
    outbox::PendingMessage,
};
use std::sync::Mutex;

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RelayMessage {
    pub domain: MessagingDomain,
    pub id: MessageId,
    pub fingerprint: MessageFingerprint,
}
impl<P> From<&PendingMessage<P>> for RelayMessage {
    fn from(message: &PendingMessage<P>) -> Self {
        Self {
            domain: message.envelope().metadata().domain().clone(),
            id: message.message_id().clone(),
            fingerprint: message.fingerprint(),
        }
    }
}

/// Captures the failed observation before the caller begins a durable read.
pub struct RelayCheck<'a> {
    state: &'a Mutex<Observations>,
    scope: Scope,
    epoch: i64,
    sequence: u128,
    pub message: RelayMessage,
}
impl<'a> RelayCheck<'a> {
    pub fn begin(
        state: &'a Mutex<Observations>,
        domain: &str,
        binding: ExecutionBinding,
    ) -> Option<Self> {
        let scope = Scope::new(binding.tenant(), domain).expect("registered owner domain");
        let epoch = binding.epoch().get();
        let (message, sequence) = state
            .lock()
            .expect("relay observations")
            .next_relay_check(&scope, epoch)?;
        Some(Self {
            state,
            scope,
            epoch,
            sequence,
            message,
        })
    }

    /// Call only after reading a published receipt for this exact message.
    pub fn published(self) {
        self.state
            .lock()
            .expect("relay observations")
            .confirm_publication(self.scope, self.epoch, self.message, self.sequence);
    }
}

/// The original business attempt and its independent source settlement.
/// Keeping both facts prevents cleanup failures from replacing business certainty.
pub struct RelayAttempt<E> {
    pub business: rss_transactional_messaging::transaction::LocalTxAttempt<(), E>,
    pub settlement: Option<
        std::sync::Arc<
            rss_transactional_messaging::transaction::LocalTxAttempt<
                (),
                rss_transactional_messaging::outbox::OutboxFailure,
            >,
        >,
    >,
    pub recovery: Option<std::sync::Arc<rss_transactional_messaging_postgres::PgOutboxRecovery>>,
}
impl<E> RelayAttempt<E> {
    pub fn diagnostic(
        &self,
        classify: impl FnOnce(&E) -> rss_reconcile::ErrorKind,
    ) -> RelayAttempt<rss_reconcile::ErrorKind> {
        RelayAttempt {
            business: self.business.as_ref().map(|()| ()).map_err(classify),
            settlement: self.settlement.clone(),
            recovery: self.recovery.clone(),
        }
    }
    pub fn kind(
        &self,
        classify: impl FnOnce(&E) -> rss_reconcile::ErrorKind,
    ) -> Option<rss_reconcile::ErrorKind> {
        let business = attempt_kind(self.business.as_ref(), classify);
        let settlement = self
            .settlement
            .as_ref()
            .and_then(|attempt| attempt_kind(attempt.as_ref().as_ref(), |e| outbox_kind(e.kind())));
        // Every unknown remains visible, including a failed cleanup after a business rejection.
        [settlement, business]
            .into_iter()
            .flatten()
            .find(|kind| {
                matches!(
                    kind,
                    rss_reconcile::ErrorKind::CommitUnknown
                        | rss_reconcile::ErrorKind::RollbackFailed
                )
            })
            .or(settlement)
            .or(business)
    }
}
pub fn outbox_kind(
    kind: rss_transactional_messaging::error::MessagingErrorKind,
) -> rss_reconcile::ErrorKind {
    use rss_reconcile::ErrorKind as R;
    use rss_transactional_messaging::error::MessagingErrorKind as M;
    match kind {
        M::Permanent | M::Invariant => R::Permanent,
        M::OwnershipLost | M::Conflict => R::Fenced,
        _ => R::Transient,
    }
}
pub fn attempt_kind<T, E>(
    attempt: rss_transactional_messaging::transaction::LocalTxAttempt<T, &E>,
    classify: impl FnOnce(&E) -> rss_reconcile::ErrorKind,
) -> Option<rss_reconcile::ErrorKind> {
    use rss_reconcile::ErrorKind as K;
    // A single map preserves the independent cause until the diagnostic projection.
    attempt.map_err(classify).fold(
        |_| None,
        Some,
        Some,
        |_| Some(K::RollbackFailed),
        |_| Some(K::CommitUnknown),
        |_| Some(K::Fenced),
    )
}
