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
fn attempt(kind: Option<ErrorKind>) -> rss_mdm_recovery_observation::RelayAttempt<ErrorKind> {
    use rss_transactional_messaging::transaction::LocalTxAttempt as A;
    let business = match kind {
        None => A::committed(()),
        Some(ErrorKind::CommitUnknown) => A::commit_unknown(ErrorKind::Transient),
        Some(kind) => A::rolled_back(kind),
    };
    rss_mdm_recovery_observation::RelayAttempt {
        business,
        settlement: None,
        recovery: None,
    }
}
#[test]
fn original_failure_survives_empty_discovery_stale_success_and_changed_fingerprint() {
    use rss_mdm_recovery_observation::RelayCheck;
    let state = std::sync::Mutex::new(Observations::<()>::default());
    let a = scope(1, "jobs");
    let message = rss_transactional_messaging::outbox::OutboxMessage {
        binding: binding(&a, 1),
        partition: None,
        id: rss_transactional_messaging::message::MessageId::parse("hot").unwrap(),
        domain: rss_transactional_messaging::message::MessagingDomain::parse("jobs").unwrap(),
        fingerprint: rss_transactional_messaging::message::MessageFingerprint::from_bytes([1; 32]),
    };
    let started = state.lock().unwrap().relay_mark();
    state.lock().unwrap().relay_attempt(
        &a,
        &message,
        started,
        attempt(Some(ErrorKind::Transient)),
        None,
    );
    let stale = RelayCheck::begin(&state, "jobs").unwrap();
    let newer = state.lock().unwrap().relay_mark();
    state.lock().unwrap().relay_attempt(
        &a,
        &message,
        newer,
        attempt(Some(ErrorKind::CommitUnknown)),
        None,
    );
    stale.published();
    let mut changed = message.clone();
    changed.fingerprint =
        rss_transactional_messaging::message::MessageFingerprint::from_bytes([2; 32]);
    state
        .lock()
        .unwrap()
        .relay_attempt(&a, &changed, started, attempt(None), None);
    state
        .lock()
        .unwrap()
        .relay_attempt(&a, &message, started, attempt(None), None);
    state.lock().unwrap().discovery("jobs", Ok(()), None);
    state.lock().unwrap().relay_round("jobs", Ok(()), None);
    assert_eq!(
        state.lock().unwrap().snapshot().relay.unwrap().failure,
        Some(ErrorKind::CommitUnknown)
    );
    let exact = RelayCheck::begin(&state, "jobs").unwrap();
    assert_eq!(exact.message, message);
    exact.published();
    assert_eq!(
        state.lock().unwrap().snapshot().relay.unwrap().failure,
        None
    );
}

#[test]
fn uncertain_cleanup_keeps_the_original_permanent_business_rejection() {
    use rss_transactional_messaging::{
        error::{MessagingError, MessagingErrorKind},
        outbox::OutboxFailure,
        transaction::LocalTxAttempt as A,
    };
    let result: rss_mdm_recovery_observation::RelayAttempt<ErrorKind> =
        rss_mdm_recovery_observation::RelayAttempt {
            business: A::<(), _>::rolled_back(ErrorKind::Permanent),
            settlement: Some(std::sync::Arc::new(A::commit_unknown(OutboxFailure::new(
                MessagingError::new(
                    MessagingErrorKind::Transient,
                    std::io::Error::other("unknown"),
                ),
                vec![],
            )))),
            recovery: None,
        };
    let result = result.diagnostic(|kind| *kind);
    assert_eq!(result.kind(|kind| *kind), Some(ErrorKind::CommitUnknown));
    assert!(result.business.fold(
        |_| false,
        |_| false,
        |cause| cause == ErrorKind::Permanent,
        |_| false,
        |_| false,
        |_| false
    ));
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
    use rss_mdm_recovery_observation::{RelayAttempt, RelayCheck, RelayEvidence, status};
    use rss_transactional_messaging::{
        fence::*, message::*, outbox::OutboxMessage, transaction::LocalTxAttempt as A,
    };
    use std::sync::{Arc, Mutex};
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
        (A::commit_unknown(ErrorKind::Transient), "commit_unknown"),
        (A::rollback_failed(ErrorKind::Transient), "rollback_failed"),
    ] {
        let state = Mutex::new(Observations::<u32>::default());
        let receipt = Arc::new(17);
        {
            let mut state = state.lock().unwrap();
            let mark = state.relay_mark();
            state.relay_attempt(
                &scope,
                &message,
                mark,
                RelayAttempt {
                    business,
                    settlement: None,
                    recovery: Some(receipt.clone()),
                },
                None,
            );
            for known in [
                A::not_started(ErrorKind::Permanent),
                A::rolled_back(ErrorKind::Transient),
            ] {
                let mark = state.relay_mark();
                state.relay_attempt(
                    &scope,
                    &message,
                    mark,
                    RelayAttempt {
                        business: known,
                        settlement: None,
                        recovery: None,
                    },
                    None,
                );
            }
        }
        let check = RelayCheck::begin(&state, "jobs").unwrap();
        let Some(RelayEvidence::Delivery(attempt)) = check.evidence.as_deref() else {
            panic!("original delivery lost")
        };
        assert_eq!(status(attempt.business.as_ref()), expected);
        assert!(Arc::ptr_eq(attempt.recovery.as_ref().unwrap(), &receipt));
        check.published();
        assert_eq!(
            state.lock().unwrap().snapshot().relay.unwrap().failure,
            None
        );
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
