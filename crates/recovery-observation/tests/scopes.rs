use rss_mdm_recovery_observation::{Observations, Phase};
use rss_reconcile::{Completion, Error, ErrorKind, Observation, Scope, Stage, Target};
use rss_request_context::TenantId;

fn scope(tenant: u32, domain: &str) -> Scope {
    Scope::new(
        TenantId::parse(&format!("00000000-0000-0000-0000-{tenant:012}")).unwrap(),
        domain,
    )
    .unwrap()
}
fn failed(scope: &Scope, kind: ErrorKind) -> Observation {
    Observation::ScanFailed {
        scope: scope.clone(),
        error: Error::new(kind),
    }
}

#[test]
fn only_confirmed_scan_of_the_exact_scope_clears_its_failure() {
    let a = scope(1, "jobs");
    let b = scope(2, "jobs");
    let other_domain = scope(1, "events");
    let mut state = Observations::<()>::default();
    for kind in [
        ErrorKind::Transient,
        ErrorKind::Deadline,
        ErrorKind::CommitUnknown,
    ] {
        // This also represents a timeout that dropped the store future before it returned.
        state.observe(&failed(&a, kind), Some(10));
        state.scan(&b, Ok(()), Some(20));
        state.scan(&other_domain, Ok(()), None);
        state.discovery("jobs", Ok(()), Some(30));
        state.settled(
            &Target::new(a.clone(), "scan").unwrap(),
            Completion::Converged,
        );
        assert_eq!(state.snapshot().scan.unwrap().failure, Some(kind));
        assert!(state.snapshot().failed());
        assert_eq!(state.snapshot().unresolved_attempts, 0);
        state.scan(&a, Ok(()), Some(5)); // A wall clock may move backwards.
        assert_eq!(state.snapshot().recovery, Phase::Healthy);
    }
}

#[test]
fn discovery_domains_scan_and_target_settlement_have_distinct_identities() {
    let a = scope(1, "jobs");
    let target = Target::new(a.clone(), "inputs").unwrap();
    let mut state = Observations::<()>::default();
    state.discovery("jobs", Err(ErrorKind::Deadline), Some(2));
    state.discovery("events", Ok(()), Some(9));
    state.scan(&a, Ok(()), Some(10));
    assert_eq!(
        state.snapshot().discovery.unwrap().failure,
        Some(ErrorKind::Deadline)
    );
    state.observe(
        &Observation::AttemptFailed {
            target: target.clone(),
            stage: Stage::Finish,
            error: Error::new(ErrorKind::CommitUnknown),
        },
        Some(11),
    );
    state.discovery("jobs", Ok(()), Some(12));
    assert_eq!(
        state.snapshot().recovery,
        Phase::Failed(ErrorKind::CommitUnknown)
    );
    assert_eq!(
        state.snapshot().latest_failure.unwrap().stage,
        Stage::Finish
    );
    state.settled(&target, Completion::Suspended { failures: 1 });
    assert_eq!(state.snapshot().unresolved_attempts, 1);
    state.settled(
        &target,
        Completion::Reobserve(std::time::Duration::from_secs(1)),
    );
    assert_eq!(state.snapshot().recovery, Phase::Healthy);
}

#[test]
fn relay_rounds_and_epochs_cannot_acknowledge_each_other() {
    use rss_transactional_messaging::{
        error::{MessagingError, MessagingErrorKind},
        outbox::OutboxFailure,
        transaction::LocalTxAttempt as A,
    };
    let a = scope(1, "jobs");
    let mut state = Observations::<()>::default();
    let failure = A::<(), _>::commit_unknown(OutboxFailure::new(
        MessagingError::new(
            MessagingErrorKind::Transient,
            std::io::Error::other("unavailable"),
        ),
        vec![],
    ))
    .into_result()
    .unwrap_err();
    state.relay_claim(
        &a,
        binding(&a, 1),
        0,
        Err(std::sync::Arc::new(failure)),
        None,
    );
    state.relay_round("jobs", Ok(()), None);
    let mark = state.relay_mark();
    state.relay_claim(&a, binding(&a, 2), mark, Ok(()), None);
    state.discovery("jobs", Ok(()), None);
    let mark = state.relay_mark();
    state.relay_claim(&a, binding(&a, 1), mark, Ok(()), None);
    assert_eq!(
        state.snapshot().relay.unwrap().failure,
        Some(ErrorKind::CommitUnknown)
    );
}

#[test]
fn shared_budget_updates_known_keys_but_never_invents_recovery_after_overflow() {
    let mut state = Observations::<()>::default();
    state.discovery("jobs", Err(ErrorKind::Transient), None);
    for n in 1..1000 {
        state.scan(&scope(n, "jobs"), Err(ErrorKind::Deadline), None);
    }
    state.scan(&scope(1, "jobs"), Err(ErrorKind::CommitUnknown), Some(1));
    assert!(!state.snapshot().truncated);
    assert_eq!(
        state.snapshot().scan.unwrap().failure,
        Some(ErrorKind::CommitUnknown)
    );
    state.scan(&scope(1000, "jobs"), Err(ErrorKind::Transient), None);
    state.discovery("jobs", Ok(()), None);
    for n in 1..=1000 {
        state.scan(&scope(n, "jobs"), Ok(()), None);
    }
    assert!(state.snapshot().truncated);
    assert!(state.snapshot().failed());
    assert!(!Observations::<()>::default().snapshot().truncated);
}

#[test]
fn input_recovery_clears_the_exact_target_across_all_attempt_stages() {
    let target = Target::new(scope(1, "jobs"), "inputs").unwrap();
    let peer = Target::new(scope(1, "events"), "inputs").unwrap();
    for stage in [Stage::Observe, Stage::Apply, Stage::Renew, Stage::Finish] {
        let mut state = Observations::<()>::default();
        for target in [&target, &peer] {
            state.observe(
                &Observation::AttemptFailed {
                    target: target.clone(),
                    stage,
                    error: Error::new(ErrorKind::CommitUnknown),
                },
                None,
            );
        }
        state.inputs(&target, Ok(()), None);
        assert_eq!(state.snapshot().unresolved_attempts, 1);
        assert_eq!(state.snapshot().latest_failure.unwrap().stage, stage);
        state.settled(&peer, Completion::Converged);
        assert_eq!(state.snapshot().recovery, Phase::Healthy);
    }
}

fn binding(scope: &Scope, epoch: i64) -> rss_transactional_messaging::fence::ExecutionBinding {
    use rss_transactional_messaging::fence::*;
    ExecutionBinding::new(
        StorageIdentity::new([1; 16], [2; 16]).unwrap(),
        scope.tenant(),
        Epoch::new(epoch).unwrap(),
    )
}
#[test]
fn original_failure_survives_empty_discovery_stale_success_and_changed_fingerprint() {
    use rss_mdm_recovery_observation::{ProjectionAttempt, Readiness};
    use rss_transactional_messaging::transaction::{
        FailureClass, LocalTxAttempt as A, TerminalDisposition,
    };
    let state = Readiness::new("jobs", true, false);
    let a = scope(1, "jobs");
    let attempt = |business| ProjectionAttempt {
        business,
        recovery: (),
        cleanup: None,
    };
    let message = rss_transactional_messaging::outbox::OutboxMessage {
        binding: binding(&a, 1),
        partition: None,
        id: rss_transactional_messaging::message::MessageId::parse("hot").unwrap(),
        domain: rss_transactional_messaging::message::MessagingDomain::parse("jobs").unwrap(),
        fingerprint: rss_transactional_messaging::message::MessageFingerprint::from_bytes([1; 32]),
    };
    let started = state.relay_mark();
    state.projection(
        message.clone(),
        started,
        attempt(A::not_started(Some(FailureClass::Transient))),
    );
    let stale = state.relay_check().unwrap();
    let newer = state.relay_mark();
    state.projection(message.clone(), newer, attempt(A::commit_unknown(None)));
    stale.published();
    let mut changed = message.clone();
    changed.fingerprint =
        rss_transactional_messaging::message::MessageFingerprint::from_bytes([2; 32]);
    state.projection(
        changed,
        started,
        attempt(A::committed(TerminalDisposition::Succeeded)),
    );
    state.projection(
        message.clone(),
        started,
        attempt(A::committed(TerminalDisposition::Succeeded)),
    );
    state.discovery(Ok(()));
    state.relay_round(Ok(()));
    assert_eq!(
        state.health().relay,
        Some(Phase::Failed(ErrorKind::CommitUnknown))
    );
    let exact = state.relay_check().unwrap();
    assert_eq!(exact.message, message);
    exact.published();
    assert_eq!(state.health().relay, Some(Phase::Healthy));
}

#[test]
fn stale_and_later_unrelated_claim_failures_cannot_replace_an_unconfirmed_claim() {
    use rss_transactional_messaging::{
        error::{MessagingError, MessagingErrorKind},
        outbox::OutboxFailure,
        transaction::LocalTxAttempt as A,
    };
    let failure = |unknown| {
        let error = OutboxFailure::new(
            MessagingError::new(
                MessagingErrorKind::Transient,
                std::io::Error::other("fixture"),
            ),
            vec![],
        );
        std::sync::Arc::new(
            (if unknown {
                A::<(), _>::commit_unknown(error)
            } else {
                A::not_started(error)
            })
            .into_result()
            .unwrap_err(),
        )
    };
    let mut state = Observations::<()>::default();
    let scope = scope(1, "jobs");
    let binding = binding(&scope, 1);
    let older = state.relay_mark();
    let newer = state.relay_mark();
    assert!(newer > older);
    state.relay_claim(&scope, binding, newer, Err(failure(true)), None);
    state.relay_claim(&scope, binding, older, Err(failure(false)), None);
    let later = state.relay_mark();
    state.relay_claim(&scope, binding, later, Err(failure(false)), None);
    let later = state.relay_mark();
    state.relay_claim(&scope, binding, later, Ok(()), None);
    assert_eq!(
        state.snapshot().relay.unwrap().failure,
        Some(ErrorKind::CommitUnknown)
    );
}

#[test]
fn later_known_failures_preserve_original_uncertainty_until_exact_publication() {
    use rss_mdm_recovery_observation::{ProjectionAttempt, Readiness, RelayEvidence, status};
    use rss_transactional_messaging::{
        fence::*,
        message::*,
        outbox::OutboxMessage,
        transaction::{FailureClass, LocalTxAttempt as A},
    };
    use std::sync::Arc;
    let scope = scope(1, "jobs");
    let binding = ExecutionBinding::new(
        StorageIdentity::new([1; 16], [2; 16]).unwrap(),
        scope.tenant(),
        Epoch::new(1).unwrap(),
    );
    let message = OutboxMessage {
        binding,
        domain: MessagingDomain::parse("dispatch").unwrap(),
        id: MessageId::parse("original").unwrap(),
        fingerprint: MessageFingerprint::from_bytes([7; 32]),
        partition: None,
    };
    for (business, expected) in [
        (A::commit_unknown(None), "commit_unknown"),
        (A::rollback_failed(None), "rollback_failed"),
    ] {
        let state = Readiness::new("jobs", true, false);
        let receipt = Arc::new(17u32);
        state.projection(
            message.clone(),
            state.relay_mark(),
            ProjectionAttempt {
                business,
                recovery: receipt.clone(),
                cleanup: None,
            },
        );
        for class in [FailureClass::Permanent, FailureClass::PermissionDenied] {
            state.projection(
                message.clone(),
                state.relay_mark(),
                ProjectionAttempt {
                    business: A::not_started(Some(class)),
                    recovery: Arc::new(19),
                    cleanup: None,
                },
            );
        }
        let check = state.relay_check().unwrap();
        let Some(RelayEvidence::Projection(attempt)) = check.evidence.as_deref() else {
            panic!("original projection lost")
        };
        assert_eq!(status(attempt.business.as_ref()), expected);
        assert!(Arc::ptr_eq(&receipt, &attempt.recovery));
        check.published();
        assert_eq!(state.health().relay, Some(Phase::Healthy));
    }
}

#[test]
fn relay_observation_does_not_invent_a_runner_observation() {
    let mut state = Observations::<()>::default();
    state.relay_round("jobs", Ok(()), None);
    assert_eq!(state.snapshot().runner, Phase::Unobserved);
    state.relay_round("jobs", Err(ErrorKind::CommitUnknown), None);
    assert_eq!(state.snapshot().runner, Phase::Unobserved);
    state.discovery("jobs", Ok(()), None);
    assert_eq!(state.snapshot().runner, Phase::Healthy);
    assert_eq!(
        state.snapshot().relay.unwrap().failure,
        Some(ErrorKind::CommitUnknown)
    );
}
