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
