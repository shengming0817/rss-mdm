//! Mechanical source settlement after the command owner returns its original business attempt.
use rss_mdm_recovery_observation::RelayAttempt;
use rss_transactional_messaging::{
    outbox::{OutboxDisposition as D, OutboxRelayStore, OutboxSettlement},
    policy::OperationDeadline,
    transaction::LocalTxAttempt,
};
use rss_transactional_messaging_postgres::{PgOutboxClaim, PgOutboxStore};
use std::sync::Arc;

pub async fn settle<E>(
    store: &PgOutboxStore<()>,
    claim: PgOutboxClaim,
    business: LocalTxAttempt<(), E>,
    permanent: impl Fn(&E) -> bool,
    deadline: OperationDeadline,
) -> RelayAttempt<E> {
    let no_effect = |e: &E| {
        Some(if permanent(e) {
            D::DeadLetter
        } else {
            D::Retry
        })
    };
    let disposition = business.as_ref().fold(
        |_| Some(D::Published),
        no_effect,
        no_effect,
        |_| None,
        |_| None,
        |_| None,
    );
    // Unknown business commits and unconfirmed rollbacks never authorize a normal Retry.
    // A new durable claim must reconcile the original business receipt under fresh authority.
    let recovery = disposition.map(|d| Arc::new(store.settlement_recovery(&claim, d)));
    let settlement = match disposition {
        Some(d) => {
            let requested = match d {
                D::Published => OutboxSettlement::Published(()),
                D::DeadLetter => OutboxSettlement::DeadLetter,
                D::Retry => OutboxSettlement::Retry,
            };
            Some(Arc::new(store.settle(claim, requested, deadline).await))
        }
        None => None,
    };
    RelayAttempt {
        business,
        settlement,
        recovery,
    }
}

/// One bounded readback selected by the observation queue, independently of discovery pages.
/// The business owner supplies its exact id/fingerprint receipt query; no ACL inference is made.
pub async fn verify(
    probe: rss_mdm_recovery_observation::RelayCheck<'_>,
    runtime: &rss_transactional_messaging_postgres::PgRuntime,
    store: &PgOutboxStore<()>,
    receipt: &'static str,
    id: uuid::Uuid,
) {
    use rss_mdm_recovery_observation::RelayEvidence;
    use std::time::Duration;
    let deadline = || OperationDeadline::from_remaining(Duration::from_secs(1));
    let confirmed = runtime
        .local_tx_with_context(
            probe.binding(),
            deadline(),
            (store, &probe.message, receipt, id),
            |(store, message, receipt, id), tx| {
                Box::pin(async move {
                    let tenant = message.binding.tenant().to_string();
                    let id = id.to_string();
                    let fingerprint = message.fingerprint.as_bytes().to_vec();
                    let receipt = *receipt;
                    let accepted = tx
                        .with_connection(move |c| {
                            Box::pin(async move {
                                sqlx::query_scalar::<_, bool>(receipt)
                                    .bind(tenant)
                                    .bind(id)
                                    .bind(fingerprint)
                                    .fetch_optional(c)
                                    .await
                            })
                        })
                        .await?
                        == Some(true);
                    if !accepted {
                        return Ok(false);
                    }
                    store
                        .writer()
                        .is_published(tx, &message.domain, &message.id, message.fingerprint)
                        .await
                })
            },
        )
        .await
        .into_result();
    if !matches!(confirmed, Ok(true)) {
        return;
    }
    if let Some(RelayEvidence::Delivery(attempt)) = probe.evidence.as_deref()
        && let Some(settlement) = &attempt.settlement
        && settlement.as_ref().as_ref().fold(
            |_| false,
            |_| false,
            |_| false,
            |_| true,
            |_| true,
            |_| false,
        )
    {
        let Some(recovery) = &attempt.recovery else {
            return;
        };
        if !matches!(
            store
                .resolve_settlement(recovery, deadline())
                .await
                .into_result(),
            Ok(Some(D::Published))
        ) {
            return;
        }
    }
    probe.published();
}

/// Consume the RSS runtime's whole batch; only confirmed no-effect transient failures retry.
pub fn runtime_failure<R>(
    failures: rss_transactional_messaging_runtime::relay::RelayFailures<R>,
) -> crate::Failure<rss_transactional_messaging_runtime::relay::RelayFailures<R>> {
    use rss_transactional_messaging::error::MessagingErrorKind as K;
    use rss_transactional_messaging_runtime::relay::RelayFailureKind as F;
    let transient = |kind| matches!(kind, K::Transient | K::DeadlineElapsed);
    let retry = failures
        .failures()
        .iter()
        .all(|failure| match failure.outcome() {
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
        });
    for failure in failures.failures() {
        eprintln!(
            "relay operation={:?} outcome={:?}",
            failure.operation(),
            failure.outcome()
        );
        for message in failure.evidence().messages() {
            eprintln!(
                "relay tenant={} epoch={} domain={} message={} fingerprint={:?}",
                message.binding.tenant(),
                message.binding.epoch().get(),
                message.domain.as_str(),
                message.id.as_str(),
                message.fingerprint
            );
        }
    }
    if retry {
        crate::Failure::Retry
    } else {
        crate::Failure::Fatal(failures)
    }
}
