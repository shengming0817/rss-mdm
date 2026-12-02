//! Exact identities survive unrelated successes. No execution or retry policy lives here.
//! ref: kube-rs kube-runtime/src/controller/mod.rs@f2774b13d66910a8a0fe456cc8e6e52414eb1d0e
use crate::{Phase, RelayEvidence};
use rss_reconcile::{Completion, ErrorKind, Observation, Scope, Stage, Target};
use rss_transactional_messaging::{
    fence::ExecutionBinding,
    outbox::{OutboxFailure, OutboxMessage},
    transaction::LocalTxFailure,
};
use std::collections::HashMap;
use std::sync::Arc;

const FAILURE_LIMIT: usize = 1000;

#[derive(Clone, PartialEq, Eq, Hash)]
enum Key {
    Discovery(String),
    Scan(Scope),
    Attempt(Target),
    RelayRound(String),
    IsolatedSource(
        Scope,
        ExecutionBinding,
        rss_transactional_messaging::message::MessagingDomain,
        rss_transactional_messaging::message::MessageId,
    ),
    Relay(Scope, i64, Option<OutboxMessage>),
    Inputs(Scope),
}
impl Key {
    fn phase(&self) -> Option<usize> {
        match self {
            Self::Discovery(_) => Some(0),
            Self::Scan(_) => Some(1),
            Self::RelayRound(_) | Self::Relay(..) | Self::IsolatedSource(..) => Some(2),
            Self::Inputs(_) => Some(3),
            Self::Attempt(_) => None,
        }
    }
}

/// A phase summary prefers an unresolved failure over unrelated later successes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scan {
    pub failure: Option<ErrorKind>,
    pub observed_at: Option<i64>,
}
#[derive(Clone, Copy, Debug)]
pub struct Attempt {
    pub stage: Stage,
    pub failure: ErrorKind,
    pub observed_at: Option<i64>,
}
struct Failure<R> {
    sequence: u128,
    check_order: u128,
    relay: Option<Arc<RelayEvidence<R>>>,
    followup: Option<Arc<RelayEvidence<R>>>,
    terminal: bool,
    kind: ErrorKind,
    stage: Option<Stage>,
    observed_at: Option<i64>,
}
#[derive(Clone, Copy, Debug)]
pub struct Snapshot {
    pub discovery: Option<Scan>,
    pub scan: Option<Scan>,
    pub relay: Option<Scan>,
    pub inputs: Option<Scan>,
    pub recovery: Phase,
    /// Runner discovery, scans and target execution, independently of relay delivery.
    pub runner: Phase,
    /// Only target execution failures; phase failures are represented by their summaries.
    pub unresolved_attempts: u64,
    pub truncated: bool,
    pub latest_failure: Option<Attempt>,
}
impl Snapshot {
    pub fn observed(&self) -> bool {
        self.discovery.is_some() || self.scan.is_some() || self.latest_failure.is_some()
    }
    pub fn failed(&self) -> bool {
        matches!(self.recovery, Phase::Failed(_))
    }
}

pub(crate) struct RelayCandidate<R> {
    pub scope: Scope,
    pub epoch: i64,
    pub message: OutboxMessage,
    pub sequence: u128,
    pub evidence: Option<Arc<RelayEvidence<R>>>,
    pub followup: Option<Arc<RelayEvidence<R>>>,
}

/// One bounded table per owner. Lost failure identities remain unresolved until restart.
pub struct Observations<R = ()> {
    failures: HashMap<Key, Failure<R>>,
    latest: [Option<Scan>; 4],
    sequence: u128,
    truncated: bool,
}
impl<R> Default for Observations<R> {
    fn default() -> Self {
        Self {
            failures: HashMap::new(),
            latest: [None; 4],
            sequence: 0,
            truncated: false,
        }
    }
}
impl<R> Observations<R> {
    // One check per admitted batch. Rotate across outstanding messages even
    // when a long-lived failure or a failed read remains unresolved.
    pub fn relay_mark(&mut self) -> u128 {
        self.sequence = self.sequence.saturating_add(1);
        self.sequence
    }
    pub(crate) fn next_relay_check(&mut self, domain: &str) -> Option<RelayCandidate<R>> {
        let (scope, epoch, message, failure) = self
            .failures
            .iter_mut()
            .filter_map(|(key, failure)| match key {
                Key::Relay(scope, epoch, Some(message))
                    if scope.reconciler() == domain && !failure.terminal =>
                {
                    Some((scope, epoch, message, failure))
                }
                _ => None,
            })
            .min_by_key(|(_, _, _, f)| f.check_order)?;
        self.sequence = self.sequence.saturating_add(1);
        failure.check_order = self.sequence;
        Some(RelayCandidate {
            scope: scope.clone(),
            epoch: *epoch,
            message: message.clone(),
            sequence: failure.sequence,
            evidence: failure.relay.clone(),
            followup: failure.followup.clone(),
        })
    }
    fn relay_record(
        &mut self,
        key: Key,
        started: u128,
        outcome: Result<(), ErrorKind>,
        evidence: Option<Arc<RelayEvidence<R>>>,
        at: Option<i64>,
    ) {
        if self
            .failures
            .get(&key)
            .is_some_and(|f| f.sequence > started)
        {
            return;
        }
        if let Some(failure) = self.failures.get_mut(&key)
            && matches!(
                failure.kind,
                ErrorKind::CommitUnknown | ErrorKind::RollbackFailed
            )
        {
            // Preserve the original result. A later terminal settlement may supply an
            // additional readback coordinate, but never rewrites the original certainty.
            if evidence.as_deref().is_some_and(|e| e.recovery().is_some()) {
                self.sequence = self.sequence.saturating_add(1);
                failure.sequence = self.sequence;
                failure.followup = evidence;
            }
            return;
        }
        self.record(key.clone(), outcome, None, at);
        if let Some(f) = self.failures.get_mut(&key) {
            f.terminal = matches!(
                evidence.as_deref(),
                Some(RelayEvidence::Projection(attempt)) if attempt.rejected()
            );
            f.relay = evidence;
        }
    }
    pub(crate) fn projection(
        &mut self,
        scope: Scope,
        message: OutboxMessage,
        started: u128,
        attempt: crate::ProjectionAttempt<R>,
    ) {
        if attempt.deferred() {
            return;
        }
        let outcome = attempt.observe(&message);
        let key = Key::Relay(scope, message.binding.epoch().get(), Some(message));
        self.relay_record(
            key,
            started,
            outcome,
            Some(Arc::new(RelayEvidence::Projection(attempt))),
            None,
        );
    }

    pub fn relay_claim(
        &mut self,
        scope: &Scope,
        binding: ExecutionBinding,
        started: u128,
        outcome: Result<(), Arc<LocalTxFailure<OutboxFailure>>>,
        at: Option<i64>,
    ) {
        self.source_attempt(scope, binding, started, outcome, None, at);
    }

    pub(crate) fn isolated_source(
        &mut self,
        scope: Scope,
        binding: ExecutionBinding,
        domain: &rss_transactional_messaging::message::MessagingDomain,
        id: rss_transactional_messaging::message::MessageId,
        started: u128,
        original: Option<&OutboxMessage>,
    ) {
        // Isolation confirms the source disposition. Keep the original attempt and its certainty.
        // Before ingress the provider can identify only the immutable source within its binding.
        let watermark = self.relay_mark();
        let mut matched = false;
        for (key, failure) in &mut self.failures {
            if let Key::Relay(owner, _, Some(message)) = key
                && owner == &scope
                && message.binding == binding
                && &message.domain == domain
                && message.id == id
                && original.is_none_or(|known| known == message)
                && failure.sequence <= started
            {
                failure.sequence = watermark;
                failure.terminal = true;
                failure.kind = ErrorKind::Permanent;
                matched = true;
            }
        }
        if !matched {
            self.record(
                Key::IsolatedSource(scope, binding, domain.clone(), id),
                Err(ErrorKind::Permanent),
                None,
                None,
            );
        }
    }
    pub(crate) fn source_attempt(
        &mut self,
        scope: &Scope,
        binding: ExecutionBinding,
        started: u128,
        outcome: Result<(), Arc<LocalTxFailure<OutboxFailure>>>,
        recovery: Option<R>,
        at: Option<i64>,
    ) {
        let key = Key::Relay(scope.clone(), binding.epoch().get(), None);
        match outcome {
            Ok(()) => {
                // An empty or unrelated claim cannot resolve an earlier unknown transaction.
                if self.failures.get(&key).is_some_and(|f| {
                    matches!(f.kind, ErrorKind::CommitUnknown | ErrorKind::RollbackFailed)
                }) {
                    return;
                }
                self.relay_record(key, started, Ok(()), None, at);
            }
            Err(failure) => {
                crate::relay::log_claim(scope.reconciler(), binding, &failure);
                let kind =
                    crate::attempt_kind(failure.as_attempt(), |e| crate::outbox_kind(e.kind()))
                        .expect("unsuccessful claim");
                let messages = failure.error().messages();
                let evidence = Arc::new(match recovery {
                    Some(recovery) => RelayEvidence::Source {
                        attempt: failure.clone(),
                        recovery,
                    },
                    None => RelayEvidence::Claim(failure.clone()),
                });
                if messages.is_empty() {
                    if self.failures.get(&key).is_some_and(|f| {
                        matches!(f.kind, ErrorKind::CommitUnknown | ErrorKind::RollbackFailed)
                    }) {
                        return;
                    }
                    self.relay_record(key, started, Err(kind), Some(evidence), at);
                } else {
                    for message in messages {
                        if message.binding != binding {
                            continue;
                        }
                        self.relay_record(
                            Key::Relay(scope.clone(), binding.epoch().get(), Some(message.clone())),
                            started,
                            Err(kind),
                            Some(evidence.clone()),
                            at,
                        );
                    }
                }
            }
        }
    }

    /// Keep every RSS runtime failure before deriving this binding's next scheduling delay.
    pub fn relay_runtime(
        &mut self,
        scope: &Scope,
        binding: ExecutionBinding,
        started: u128,
        failures: rss_transactional_messaging_runtime::relay::RelayFailures<R>,
    ) -> bool {
        use rss_transactional_messaging::error::MessagingErrorKind as K;
        use rss_transactional_messaging_runtime::relay::RelayFailureKind as F;
        let transient = |kind| matches!(kind, K::Transient | K::DeadlineElapsed);
        let mut retry = true;
        for failure in failures.into_failures() {
            let safe_retry = match failure.outcome() {
                F::Preparation(e) => transient(e.kind()),
                F::Transaction(e) => e.as_attempt().fold(
                    |_| false,
                    |e| transient(e.kind()),
                    |e| transient(e.kind()),
                    |_| false,
                    |_| false,
                    |_| false,
                ),
                F::RejectedCommitted(_) | F::Unobserved(_) => false,
            };
            retry &= safe_retry;
            let kind = match failure.outcome() {
                F::Transaction(e) => {
                    crate::attempt_kind(e.as_attempt(), |e| crate::outbox_kind(e.kind()))
                        .expect("failed transaction")
                }
                F::Unobserved(_) => ErrorKind::CommitUnknown,
                _ => crate::outbox_kind(failure.kind()),
            };
            let failure = Arc::new(failure);
            crate::relay::log_runtime(scope.reconciler(), binding, &failure);
            // Confirmed no-effect transient failures need backoff and diagnostics, not
            // a durable recovery slot. Never let their history crowd out unknown results.
            if safe_retry {
                continue;
            }
            let messages = failure.evidence().messages();
            let evidence = Some(Arc::new(RelayEvidence::Runtime(failure.clone())));
            if messages.is_empty() {
                let key = Key::Relay(scope.clone(), binding.epoch().get(), None);
                if !self.failures.get(&key).is_some_and(|f| {
                    matches!(f.kind, ErrorKind::CommitUnknown | ErrorKind::RollbackFailed)
                }) {
                    self.relay_record(key, started, Err(kind), evidence, None);
                }
            } else {
                for message in messages {
                    if message.binding == binding {
                        self.relay_record(
                            Key::Relay(scope.clone(), binding.epoch().get(), Some(message.clone())),
                            started,
                            Err(kind),
                            evidence.clone(),
                            None,
                        );
                    }
                }
            }
        }
        retry
    }

    pub(crate) fn confirm_dead_letter(
        &mut self,
        scope: Scope,
        epoch: i64,
        message: OutboxMessage,
        sequence: u128,
    ) {
        if let Some(failure) = self
            .failures
            .get_mut(&Key::Relay(scope, epoch, Some(message)))
            && failure.sequence == sequence
        {
            // The immutable original attempt remains available; this is a separate durable fact.
            failure.kind = ErrorKind::Permanent;
            failure.terminal = true;
        }
    }

    pub(crate) fn confirm_publication(
        &mut self,
        scope: Scope,
        epoch: i64,
        message: OutboxMessage,
        sequence: u128,
    ) {
        let key = Key::Relay(scope, epoch, Some(message));
        if self
            .failures
            .get(&key)
            .is_some_and(|f| f.sequence == sequence)
        {
            self.record(key, Ok(()), None, None);
        }
    }

    fn record(
        &mut self,
        key: Key,
        outcome: Result<(), ErrorKind>,
        stage: Option<Stage>,
        at: Option<i64>,
    ) {
        self.sequence = self.sequence.saturating_add(1);
        if let Some(index) = key.phase() {
            self.latest[index] = Some(Scan {
                failure: outcome.err(),
                observed_at: at,
            });
        }
        match outcome {
            Ok(()) => {
                self.failures.remove(&key);
            }
            Err(kind) => {
                // Re-reporting changes the evidence watermark, not the place
                // in the readback queue. New identities join at the tail.
                let check_order = match self.failures.get(&key) {
                    Some(existing) => existing.check_order,
                    None if self.failures.len() < FAILURE_LIMIT => self.sequence,
                    None => {
                        self.truncated = true;
                        return;
                    }
                };
                self.failures.insert(
                    key,
                    Failure {
                        sequence: self.sequence,
                        relay: None,
                        followup: None,
                        terminal: false,
                        check_order,
                        kind,
                        stage,
                        observed_at: at,
                    },
                );
            }
        }
    }
    pub fn discovery(&mut self, domain: &str, outcome: Result<(), ErrorKind>, at: Option<i64>) {
        self.record(Key::Discovery(domain.into()), outcome, None, at);
    }
    pub fn scan(&mut self, scope: &Scope, outcome: Result<(), ErrorKind>, at: Option<i64>) {
        self.record(Key::Scan(scope.clone()), outcome, None, at);
    }
    pub fn observe(&mut self, event: &Observation, at: Option<i64>) {
        match event {
            Observation::ScanFailed { scope, error } => self.scan(scope, Err(error.kind()), at),
            Observation::AttemptFailed {
                target,
                stage,
                error,
            } => {
                if self
                    .failures
                    .get(&Key::Attempt(target.clone()))
                    .is_some_and(|prior| {
                        matches!(
                            prior.kind,
                            ErrorKind::CommitUnknown | ErrorKind::RollbackFailed
                        )
                    })
                {
                    // A later failed probe cannot settle an earlier unobserved transaction.
                    return;
                }
                self.record(
                    Key::Attempt(target.clone()),
                    Err(error.kind()),
                    Some(*stage),
                    at,
                );
            }
            Observation::Deferred { .. } => {}
        }
    }
    /// A confirmed retired ticket makes only its obsolete read probe irrelevant.
    /// Business settlement uncertainty and current input health keep their own evidence.
    pub fn retired(&mut self, target: &Target) {
        let key = Key::Attempt(target.clone());
        if self.failures.get(&key).is_some_and(|failure| {
            matches!(failure.stage, Some(Stage::Observe))
                && matches!(
                    failure.kind,
                    ErrorKind::Transient
                        | ErrorKind::Fenced
                        | ErrorKind::Deadline
                        | ErrorKind::Cancelled
                )
        }) {
            self.failures.remove(&key);
        }
    }
    /// Call only after the provider acknowledged this target's completion.
    pub fn settled(&mut self, target: &Target, completion: Completion) {
        if matches!(completion, Completion::Converged | Completion::Reobserve(_)) {
            self.failures.remove(&Key::Attempt(target.clone()));
        }
    }
    /// A whole relay invocation is distinct from every tenant/epoch it attempted.
    pub fn relay_round(&mut self, domain: &str, outcome: Result<(), ErrorKind>, at: Option<i64>) {
        self.record(Key::RelayRound(domain.into()), outcome, None, at);
    }

    /// The owner supplies the actual durable input target, never a tenant-only alias.
    pub fn inputs(&mut self, target: &Target, outcome: Result<(), ErrorKind>, at: Option<i64>) {
        self.record(Key::Inputs(target.scope().clone()), outcome, None, at);
        if outcome.is_ok() {
            self.settled(target, Completion::Converged);
        }
    }
    fn phase(&self, index: usize) -> Option<Scan> {
        self.failures
            .iter()
            .filter(|(key, _)| key.phase() == Some(index))
            .max_by_key(|(_, failure)| {
                (
                    index == 2
                        && matches!(
                            failure.kind,
                            ErrorKind::CommitUnknown | ErrorKind::RollbackFailed
                        ),
                    failure.sequence,
                )
            })
            .map(|(_, failure)| Scan {
                failure: Some(failure.kind),
                observed_at: failure.observed_at,
            })
            .or(self.latest[index])
    }
    pub fn snapshot(&self) -> Snapshot {
        let attempts = self
            .failures
            .iter()
            .filter(|(key, _)| matches!(key, Key::Attempt(_)));
        let latest_failure = attempts
            .clone()
            .max_by_key(|(_, failure)| failure.sequence)
            .and_then(|(_, failure)| {
                failure.stage.map(|stage| Attempt {
                    stage,
                    failure: failure.kind,
                    observed_at: failure.observed_at,
                })
            });
        let recovery = if self.truncated {
            Phase::Failed(ErrorKind::Invariant)
        } else if let Some(failure) = self
            .failures
            .values()
            .max_by_key(|failure| failure.sequence)
        {
            Phase::Failed(failure.kind)
        } else if self.latest.iter().any(Option::is_some) {
            Phase::Healthy
        } else {
            Phase::Unobserved
        };
        let runner = if self.truncated {
            Phase::Failed(ErrorKind::Invariant)
        } else if let Some((_, failure)) = self
            .failures
            .iter()
            .filter(|(key, _)| !matches!(key.phase(), Some(2 | 3)))
            .max_by_key(|(_, failure)| failure.sequence)
        {
            Phase::Failed(failure.kind)
        } else if self.latest[..2].iter().any(Option::is_some) {
            Phase::Healthy
        } else {
            Phase::Unobserved
        };
        Snapshot {
            discovery: self.phase(0),
            scan: self.phase(1),
            relay: self.phase(2),
            inputs: self.phase(3),
            recovery,
            runner,
            unresolved_attempts: attempts.count() as u64,
            truncated: self.truncated,
            latest_failure,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rss_transactional_messaging::message::{MessageFingerprint, MessageId, MessagingDomain};

    #[test]
    fn retired_ticket_clears_only_its_obsolete_read_probe() {
        let tenant =
            rss_request_context::TenantId::parse("00000000-0000-0000-0000-000000000001").unwrap();
        let old = Target::new(Scope::new(tenant, "jobs").unwrap(), "inputs:1").unwrap();
        let current = Target::new(old.scope().clone(), "inputs:2").unwrap();
        for (stage, kind, unresolved) in [
            (Stage::Observe, ErrorKind::Transient, 0),
            (Stage::Observe, ErrorKind::Fenced, 0),
            (Stage::Observe, ErrorKind::Deadline, 0),
            (Stage::Observe, ErrorKind::Cancelled, 0),
            (Stage::Observe, ErrorKind::CommitUnknown, 1),
            (Stage::Observe, ErrorKind::RollbackFailed, 1),
            (Stage::Apply, ErrorKind::Transient, 1),
        ] {
            let mut state: Observations = Observations::default();
            state.inputs(&current, Err(ErrorKind::Transient), None);
            state.observe(
                &Observation::AttemptFailed {
                    target: old.clone(),
                    stage,
                    error: rss_reconcile::Error::new(kind),
                },
                None,
            );
            state.retired(&old);
            let snapshot = state.snapshot();
            assert_eq!(snapshot.unresolved_attempts, unresolved);
            assert_eq!(snapshot.inputs.unwrap().failure, Some(ErrorKind::Transient));
        }
    }

    #[test]
    fn a_failed_probe_cannot_replace_unknown_business_settlement() {
        let tenant =
            rss_request_context::TenantId::parse("00000000-0000-0000-0000-000000000001").unwrap();
        let target = Target::new(Scope::new(tenant, "jobs").unwrap(), "original").unwrap();
        for unknown in [ErrorKind::CommitUnknown, ErrorKind::RollbackFailed] {
            let mut state: Observations = Observations::default();
            for kind in [unknown, ErrorKind::Transient, ErrorKind::Fenced] {
                state.observe(
                    &Observation::AttemptFailed {
                        target: target.clone(),
                        stage: Stage::Apply,
                        error: rss_reconcile::Error::new(kind),
                    },
                    None,
                );
            }
            assert_eq!(state.snapshot().latest_failure.unwrap().failure, unknown);
            state.settled(&target, Completion::Converged);
            assert_eq!(state.snapshot().unresolved_attempts, 0);
        }
    }
    #[test]
    fn projection_isolation_preserves_original_certainty_and_matches_its_source() {
        use rss_transactional_messaging::{
            fence::{Epoch, StorageIdentity},
            transaction::{LocalTxAttempt as Attempt, RejectKind, TerminalDisposition},
        };
        let tenant =
            rss_request_context::TenantId::parse("00000000-0000-0000-0000-000000000001").unwrap();
        let scope = Scope::new(tenant, "jobs").unwrap();
        let binding = ExecutionBinding::new(
            StorageIdentity::new([1; 16], [2; 16]).unwrap(),
            tenant,
            Epoch::new(1).unwrap(),
        );
        let message = OutboxMessage {
            binding,
            partition: None,
            domain: MessagingDomain::parse("dispatch").unwrap(),
            id: MessageId::parse("original").unwrap(),
            fingerprint: MessageFingerprint::from_bytes([1; 32]),
        };
        let attempt = |business| crate::ProjectionAttempt {
            business,
            recovery: (),
            cleanup: None,
        };
        let mut state = Observations::default();
        let mark = state.relay_mark();
        state.projection(
            scope.clone(),
            message.clone(),
            mark,
            attempt(Attempt::committed(TerminalDisposition::Rejected(
                RejectKind::Permanent,
            ))),
        );
        assert_eq!(state.snapshot().relay.unwrap().failure, None);

        let mark = state.relay_mark();
        state.projection(
            scope.clone(),
            message.clone(),
            mark,
            attempt(Attempt::commit_unknown(None)),
        );
        let stale = state.next_relay_check("jobs").unwrap().sequence;
        let other = OutboxMessage {
            fingerprint: MessageFingerprint::from_bytes([3; 32]),
            ..message.clone()
        };
        let mark = state.relay_mark();
        state.isolated_source(
            scope.clone(),
            binding,
            &message.domain,
            message.id.clone(),
            mark,
            Some(&other),
        );
        assert_eq!(state.next_relay_check("jobs").unwrap().sequence, stale);
        state.isolated_source(
            scope.clone(),
            binding,
            &message.domain,
            message.id.clone(),
            mark,
            None,
        );
        state.confirm_publication(scope.clone(), 1, message.clone(), stale);
        assert!(state.next_relay_check("jobs").is_none());
        let failure = &state.failures[&Key::Relay(scope, 1, Some(message))];
        assert_eq!(failure.kind, ErrorKind::Permanent);
        assert!(
            matches!(failure.relay.as_deref(), Some(RelayEvidence::Projection(p))
            if crate::attempt_kind(p.business.as_ref(), |_| ErrorKind::Transient) == Some(ErrorKind::CommitUnknown))
        );
    }

    #[test]
    fn publication_readback_rotates_and_cannot_clear_a_concurrent_failure() {
        let scope = Scope::new(
            rss_request_context::TenantId::parse("00000000-0000-0000-0000-000000000001").unwrap(),
            "jobs",
        )
        .unwrap();
        let mut state = Observations::<()>::default();
        let record = |state: &mut Observations, message: &OutboxMessage, kind| {
            use rss_transactional_messaging::transaction::LocalTxAttempt as A;
            let business = if kind == ErrorKind::CommitUnknown {
                A::commit_unknown(None)
            } else {
                A::not_started(Some(
                    rss_transactional_messaging::transaction::FailureClass::Transient,
                ))
            };
            let mark = state.relay_mark();
            state.projection(
                scope.clone(),
                message.clone(),
                mark,
                crate::ProjectionAttempt {
                    business,
                    cleanup: None,
                    recovery: (),
                },
            );
        };
        let message = |id| OutboxMessage {
            binding: ExecutionBinding::new(
                rss_transactional_messaging::fence::StorageIdentity::new([1; 16], [2; 16]).unwrap(),
                scope.tenant(),
                rss_transactional_messaging::fence::Epoch::new(1).unwrap(),
            ),
            partition: None,
            domain: MessagingDomain::parse("dispatch").unwrap(),
            id: MessageId::parse(id).unwrap(),
            fingerprint: MessageFingerprint::from_bytes([7; 32]),
        };
        for id in ["first", "second"] {
            record(&mut state, &message(id), ErrorKind::Transient);
        }
        let RelayCandidate {
            message: first,
            sequence: seq,
            ..
        } = state.next_relay_check("jobs").unwrap();
        assert_eq!(first.id.as_str(), "first");
        let RelayCandidate {
            message: second, ..
        } = state.next_relay_check("jobs").unwrap();
        assert_eq!(second.id.as_str(), "second");
        // Both original messages have had a turn. A stream of new failures
        // and repeat reports for the second must leave the first at the head.
        for new_id in ["new-a", "new-b", "new-c"] {
            let new = message(new_id);
            record(&mut state, &new, ErrorKind::Transient);
            record(&mut state, &second, ErrorKind::Transient);
        }
        let RelayCandidate {
            message: oldest, ..
        } = state.next_relay_check("jobs").unwrap();
        assert_eq!(oldest.id.as_str(), "first");
        let RelayCandidate {
            message: next_original,
            sequence: next,
            ..
        } = state.next_relay_check("jobs").unwrap();
        assert_eq!(next_original.id.as_str(), "second");
        // Later reports must also keep their place relative to new arrivals.
        for new_id in ["new-a", "new-b", "new-c"] {
            record(&mut state, &first, ErrorKind::Transient);
            let RelayCandidate {
                message: checked,
                sequence: watermark,
                ..
            } = state.next_relay_check("jobs").unwrap();
            assert_eq!(checked.id.as_str(), new_id);
            state.confirm_publication(scope.clone(), 1, checked, watermark);
        }
        record(&mut state, &first, ErrorKind::CommitUnknown);
        state.confirm_publication(scope.clone(), 1, first, seq);
        state.confirm_publication(scope.clone(), 1, second, next);
        assert_eq!(
            state.snapshot().relay.unwrap().failure,
            Some(ErrorKind::CommitUnknown)
        );
        let RelayCandidate {
            message: remaining,
            sequence: seq,
            ..
        } = state.next_relay_check("jobs").unwrap();
        state.confirm_publication(scope, 1, remaining, seq);
        assert_eq!(state.snapshot().relay.unwrap().failure, None);
    }
}
