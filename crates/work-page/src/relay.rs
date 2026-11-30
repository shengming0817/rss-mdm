//! Mechanical source settlement after the command owner returns its original business attempt.
pub type Attempt<E> = rss_mdm_recovery_observation::RelayAttempt<
    E,
    rss_transactional_messaging_postgres::PgOutboxRecovery,
>;
pub type Check<'a> = rss_mdm_recovery_observation::RelayCheck<
    'a,
    rss_transactional_messaging_postgres::PgOutboxRecovery,
>;
pub type Evidence = rss_mdm_recovery_observation::RelayEvidence<
    rss_transactional_messaging_postgres::PgOutboxRecovery,
>;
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
) -> Attempt<E> {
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
    Attempt {
        business,
        settlement,
        recovery,
    }
}

/// One bounded readback selected by the observation queue, independently of discovery pages.
/// The business owner supplies its exact id/fingerprint receipt query; no ACL inference is made.
pub async fn verify(
    probe: Check<'_>,
    runtime: &rss_transactional_messaging_postgres::PgRuntime,
    store: &PgOutboxStore<()>,
    receipt: &'static str,
    id: Option<uuid::Uuid>,
) {
    use rss_mdm_recovery_observation::RelayEvidence;
    use std::time::Duration;
    let deadline = || OperationDeadline::from_remaining(Duration::from_secs(1));
    if let Some(RelayEvidence::Delivery(attempt)) = probe.evidence.as_deref()
        && let Some(recovery) = &attempt.recovery
        && recovery.disposition() == D::DeadLetter
    {
        if matches!(
            store
                .resolve_settlement(recovery, deadline())
                .await
                .into_result(),
            Ok(Some(D::DeadLetter))
        ) {
            probe.dead_lettered();
        }
        return;
    }
    let Some(id) = id else {
        return;
    };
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
    // This proves the original message's goal, including completion by another durable claim.
    // It does not assert that an earlier unknown settlement itself committed.
    probe.published();
}

/// One original runtime settlement readback. The observation never grants claim authority.
pub async fn verify_runtime<T>(
    state: &std::sync::Mutex<
        rss_mdm_recovery_observation::Observations<
            rss_transactional_messaging_postgres::PgOutboxRecovery,
        >,
    >,
    domain: &str,
    store: &PgOutboxStore<T>,
) {
    let Some(probe) = Check::begin(state, domain) else {
        return;
    };
    let Some(Evidence::Runtime(failure)) = probe.evidence.as_deref() else {
        return;
    };
    let Some(recovery) = failure.recovery() else {
        return;
    };
    match store
        .resolve_settlement(
            recovery,
            OperationDeadline::from_remaining(std::time::Duration::from_secs(1)),
        )
        .await
        .into_result()
    {
        Ok(Some(D::Published)) => probe.published(),
        Ok(Some(D::DeadLetter)) => probe.dead_lettered(),
        _ => {}
    }
}
