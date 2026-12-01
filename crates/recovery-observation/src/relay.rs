//! A second host can publish a failed message while its binding still has other work.
use crate::Observations;
use rss_reconcile::Scope;
use rss_transactional_messaging::{
    fence::ExecutionBinding,
    outbox::{OutboxFailure, OutboxMessage},
    transaction::LocalTxFailure,
};
use std::sync::{Arc, Mutex};

pub struct ProjectionAttempt<R> {
    pub business: rss_transactional_messaging::transaction::LocalTxAttempt<
        rss_transactional_messaging::transaction::TerminalDisposition,
        Option<rss_transactional_messaging::transaction::FailureClass>,
    >,
    pub recovery: R,
    pub cleanup: Option<LocalTxFailure<OutboxFailure>>,
}

impl<R> ProjectionAttempt<R> {
    pub fn committed(&self) -> bool {
        self.business.as_ref().into_result().is_ok()
    }
    pub(crate) fn deferred(&self) -> bool {
        use rss_transactional_messaging::transaction::FailureClass;
        self.cleanup.is_none()
            && self.business.as_ref().fold(
                |_| false,
                |_| false,
                |cause| *cause == Some(FailureClass::Transient),
                |_| false,
                |_| false,
                |_| false,
            )
    }
    pub(crate) fn rejected(&self) -> bool {
        matches!(
            self.business.as_ref().into_result(),
            Ok(
                rss_transactional_messaging::transaction::TerminalDisposition::Rejected(
                    rss_transactional_messaging::transaction::RejectKind::Invariant
                )
            )
        )
    }
    pub(crate) fn observe(&self, message: &OutboxMessage) -> Result<(), rss_reconcile::ErrorKind> {
        use rss_reconcile::ErrorKind as K;
        use rss_transactional_messaging::transaction::FailureClass as F;
        let business = attempt_kind(self.business.as_ref(), |class| match class {
            Some(F::PermissionDenied) => K::StorageContract,
            Some(F::Permanent) => K::Invariant,
            _ => K::Transient,
        })
        .or_else(|| self.rejected().then_some(K::Permanent));
        if let Some(cause) = business {
            tracing::error!(target: "rss_mdm_app::storage_diagnostic", event="mdm_command_relay_failure", owner=message.domain.as_str(), phase="projection", tenant=%message.binding.tenant(),
                epoch=message.binding.epoch().get(), domain=message.domain.as_str(), message_id=message.id.as_str(),
                fingerprint=%fingerprint(message), partition=?partition(message), status=status(self.business.as_ref()),
                ?cause, "command projection requires observation");
        }
        let cleanup = self.cleanup.as_ref().and_then(|failure| {
            tracing::error!(target: "rss_mdm_app::storage_diagnostic", event="mdm_command_relay_failure", owner=message.domain.as_str(), phase="projection_cleanup", tenant=%message.binding.tenant(),
                epoch=message.binding.epoch().get(), domain=message.domain.as_str(), message_id=message.id.as_str(), fingerprint=%fingerprint(message),
                status=status(failure.as_attempt()), cause=?failure.error().kind(), "command projection cleanup failed");
            attempt_kind(failure.as_attempt(), |e| outbox_kind(e.kind()))
        });
        cleanup.or(business).map_or(Ok(()), Err)
    }
}

/// Evidence is read-only and must never be used to authorize claims or retries.
pub enum RelayEvidence<R = ()> {
    Runtime(Arc<rss_transactional_messaging_runtime::relay::RelayFailure<R>>),
    Claim(Arc<LocalTxFailure<OutboxFailure>>),
    Source {
        attempt: Arc<LocalTxFailure<OutboxFailure>>,
        recovery: R,
    },
    Delivery(RelayAttempt<rss_reconcile::ErrorKind, R>),
    Projection(ProjectionAttempt<R>),
}
impl<R> RelayEvidence<R> {
    pub fn recovery(&self) -> Option<&R> {
        match self {
            Self::Runtime(failure) => failure.recovery(),
            Self::Delivery(attempt) => attempt.recovery.as_deref(),
            Self::Projection(attempt) => Some(&attempt.recovery),
            Self::Claim(_) => None,
            Self::Source { recovery, .. } => Some(recovery),
        }
    }
}

/// Captures the failed observation before the caller begins a durable read.
pub struct RelayCheck<'a, R = ()> {
    state: &'a Mutex<Observations<R>>,
    scope: Scope,
    epoch: i64,
    sequence: u128,
    pub message: OutboxMessage,
    pub evidence: Option<Arc<RelayEvidence<R>>>,
    pub followup: Option<Arc<RelayEvidence<R>>>,
}
impl<'a, R> RelayCheck<'a, R> {
    pub fn begin(state: &'a Mutex<Observations<R>>, domain: &str) -> Option<Self> {
        let crate::observations::RelayCandidate {
            scope,
            epoch,
            message,
            sequence,
            evidence,
            followup,
        } = state
            .lock()
            .expect("relay observations")
            .next_relay_check(domain)?;
        Some(Self {
            state,
            scope,
            epoch,
            sequence,
            message,
            evidence,
            followup,
        })
    }
    pub fn binding(&self) -> ExecutionBinding {
        self.message.binding
    }

    /// Confirm the original source DeadLetter receipt, preserving its permanent business rejection.
    pub fn dead_lettered(self) {
        self.state
            .lock()
            .expect("relay observations")
            .confirm_dead_letter(self.scope, self.epoch, self.message, self.sequence);
    }

    /// The original business request was durably refused as expected (for example after cancellation).
    pub fn business_finished(self) {
        self.confirm_healthy();
    }
    /// Call only after reading a business acceptance and publication evidence for this exact message.
    pub fn published(self) {
        self.confirm_healthy();
    }

    fn confirm_healthy(self) {
        self.state
            .lock()
            .expect("relay observations")
            .confirm_publication(self.scope, self.epoch, self.message, self.sequence);
    }
}

/// The original business attempt and its independent source settlement.
/// Keeping both facts prevents cleanup failures from replacing business certainty.
#[must_use = "inspect both the business attempt and its independent source settlement"]
pub struct RelayAttempt<E, R = ()> {
    pub business: rss_transactional_messaging::transaction::LocalTxAttempt<(), E>,
    pub settlement: Option<
        std::sync::Arc<
            rss_transactional_messaging::transaction::LocalTxAttempt<
                (),
                rss_transactional_messaging::outbox::OutboxFailure,
            >,
        >,
    >,
    pub recovery: Option<std::sync::Arc<R>>,
}
impl<E, R> RelayAttempt<E, R> {
    pub fn diagnostic(
        &self,
        classify: impl FnOnce(&E) -> rss_reconcile::ErrorKind,
    ) -> RelayAttempt<rss_reconcile::ErrorKind, R> {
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

/// Canonical status is independent of a provider or business failure cause.
pub fn status<T, E>(
    attempt: rss_transactional_messaging::transaction::LocalTxAttempt<T, E>,
) -> &'static str {
    attempt.fold(
        |_| "committed",
        |_| "not_started",
        |_| "rolled_back",
        |_| "rollback_failed",
        |_| "commit_unknown",
        |_| "fenced",
    )
}
pub(crate) fn log_claim(
    owner: &str,
    binding: ExecutionBinding,
    failure: &LocalTxFailure<OutboxFailure>,
) {
    let status = status(failure.as_attempt());
    let cause = failure.error().kind();
    if failure.error().messages().is_empty() {
        tracing::error!(target: "rss_mdm_app::storage_diagnostic", event="mdm_command_relay_failure", phase="claim", owner, tenant=%binding.tenant(), epoch=binding.epoch().get(), status, ?cause, "relay claim failed before verified message identity");
    }
    for message in failure.error().messages() {
        tracing::error!(target: "rss_mdm_app::storage_diagnostic", event="mdm_command_relay_failure", phase="claim", owner, tenant=%message.binding.tenant(), epoch=message.binding.epoch().get(), domain=message.domain.as_str(), message_id=message.id.as_str(), fingerprint=%fingerprint(message), partition=?partition(message), status, ?cause, "relay claim failed");
    }
}
pub(crate) fn log_delivery<R>(
    owner: &str,
    message: &OutboxMessage,
    attempt: &RelayAttempt<rss_reconcile::ErrorKind, R>,
) {
    if let Err(failure) = attempt.business.as_ref().into_result() {
        let cause = failure.error();
        tracing::error!(target: "rss_mdm_app::storage_diagnostic", event="mdm_command_relay_failure", phase="accept", owner, tenant=%message.binding.tenant(), epoch=message.binding.epoch().get(), domain=message.domain.as_str(), message_id=message.id.as_str(), fingerprint=%fingerprint(message), partition=?partition(message), status=status(attempt.business.as_ref()), ?cause, "relay business attempt failed");
    }
    if let Some(source) = &attempt.settlement
        && let Err(failure) = source.as_ref().as_ref().into_result()
    {
        tracing::error!(target: "rss_mdm_app::storage_diagnostic", event="mdm_command_relay_failure", phase="settle", owner, tenant=%message.binding.tenant(), epoch=message.binding.epoch().get(), domain=message.domain.as_str(), message_id=message.id.as_str(), fingerprint=%fingerprint(message), partition=?partition(message), status=status(failure.as_attempt()), cause=?failure.error().kind(), "relay source settlement failed");
    }
}

/// Stable correlation values; partition keys and payloads never enter the product sink.
pub fn fingerprint(message: &OutboxMessage) -> String {
    use std::fmt::Write;
    message
        .fingerprint
        .as_bytes()
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            write!(&mut s, "{b:02x}").expect("string write");
            s
        })
}
fn partition(message: &OutboxMessage) -> Option<String> {
    use sha2::{Digest, Sha256};
    message
        .partition
        .as_ref()
        .map(|p| format!("{:x}", Sha256::digest(p.key().as_str().as_bytes())))
}
pub(crate) fn log_runtime<R>(
    owner: &str,
    binding: ExecutionBinding,
    failure: &rss_transactional_messaging_runtime::relay::RelayFailure<R>,
) {
    use rss_transactional_messaging_runtime::relay::RelayFailureKind as F;
    let status = match failure.outcome() {
        F::Preparation(_) => "not_started",
        F::RejectedCommitted(_) => "committed_rejected",
        F::Unobserved(_) => "unobserved",
        F::Transaction(e) => status(e.as_attempt()),
    };
    if failure.evidence().messages().is_empty() {
        tracing::error!(target: "rss_mdm_app::storage_diagnostic", event="mdm_relay_failure", owner, tenant=%binding.tenant(), epoch=binding.epoch().get(), operation=?failure.operation(), status, cause=?failure.kind(), "relay operation failed before verified message identity");
    }
    for message in failure.evidence().messages() {
        tracing::error!(target: "rss_mdm_app::storage_diagnostic", event="mdm_relay_failure", owner, tenant=%message.binding.tenant(), epoch=message.binding.epoch().get(), domain=message.domain.as_str(), message_id=message.id.as_str(), fingerprint=%fingerprint(message), partition=?partition(message), operation=?failure.operation(), status, cause=?failure.kind(), "relay original message failed");
    }
}
/// Call at the provider boundary, before an owner projects the discovery error.
pub fn discovery_failed(owner: &str, permission_denied: bool) {
    let cause = if permission_denied {
        "permission_denied"
    } else {
        "storage_unavailable"
    };
    tracing::error!(target: "rss_mdm_app::storage_diagnostic", event="mdm_relay_discovery_failed", owner, cause, "relay discovery failed");
}
