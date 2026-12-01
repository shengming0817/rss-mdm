//! Read back the original source settlement for runtime deliveries.
type Check<'a> = rss_mdm_recovery_observation::RelayCheck<
    'a,
    rss_transactional_messaging_postgres::PgOutboxRecovery,
>;
type Evidence = rss_mdm_recovery_observation::RelayEvidence<
    rss_transactional_messaging_postgres::PgOutboxRecovery,
>;
use rss_transactional_messaging::{outbox::OutboxDisposition as D, policy::OperationDeadline};
use rss_transactional_messaging_postgres::PgOutboxStore;

/// Read the original publication goal under its original storage/tenant/epoch and fingerprint.
/// This does not assert that any earlier unknown transaction committed.
async fn published(
    runtime: &rss_transactional_messaging_postgres::PgRuntime,
    writer: &rss_transactional_messaging_postgres::PgOutboxWriter,
    message: &rss_transactional_messaging::outbox::OutboxMessage,
) -> bool {
    matches!(
        runtime
            .local_tx_with_context(
                message.binding,
                OperationDeadline::from_remaining(std::time::Duration::from_secs(1)),
                (writer, message),
                |(writer, message), tx| Box::pin(async move {
                    writer.is_delivery_published(tx, message).await
                }),
            )
            .await
            .into_result(),
        Ok(true)
    )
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
    runtime: &rss_transactional_messaging_postgres::PgRuntime,
) {
    let Some(probe) = Check::begin(state, domain) else {
        return;
    };
    if let Some(recovery) = probe
        .followup
        .as_deref()
        .and_then(Evidence::recovery)
        .or_else(|| probe.evidence.as_deref().and_then(Evidence::recovery))
    {
        match store
            .resolve_settlement(
                recovery,
                OperationDeadline::from_remaining(std::time::Duration::from_secs(1)),
            )
            .await
            .into_result()
        {
            Ok(Some(D::Published)) => {
                probe.published();
                return;
            }
            Ok(Some(D::DeadLetter)) => {
                probe.dead_lettered();
                return;
            }
            _ => {}
        }
    }
    // Claim/lease uncertainty and Retry have no terminal settlement receipt.
    // A later durable claim can still complete this exact original message.
    if published(runtime, store.writer(), &probe.message).await {
        probe.published();
    }
}
