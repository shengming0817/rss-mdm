//! Run a bounded batch on the command owner's existing PostgreSQL runtime.
pub mod dispatch;
pub mod gate;
use futures::{Stream, StreamExt};
use rss_mdm_native_protection::Protector;
use rss_mdm_recovery_observation::{Readiness, RelayCheck, RelayEvidence};
use rss_transactional_messaging::{
    error::MessagingError,
    fence::ExecutionBinding,
    inbox::ConsumerGroup,
    message::{MessageFingerprint, MessageId, MessagingDomain},
    outbox::{OutboxFailure, OutboxMessage, OutboxScanProgress},
    policy::{DeliveryBudget, LeaseRenewalPolicy, OperationDeadline},
    transaction::{
        EnvelopeValidationFailure, IngressChallenge, IngressValidator, LocalTxAttempt,
        LocalTxFailure, TerminalDisposition, VerifiedIngress,
    },
};
use rss_transactional_messaging_postgres::{
    PgError, PgLocalProjection, PgProjectionOutcome, PgProjectionRecovery, PgRecoveryCapture,
    PgRuntime,
};
use std::{
    collections::HashMap,
    num::NonZeroUsize,
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Default)]
pub struct BatchProgress {
    pub completed: usize,
    pub scan: OutboxScanProgress,
}

pub enum Recovery {
    Consumer(PgProjectionRecovery),
    Source(rss_transactional_messaging_postgres::PgOutboxRecovery),
}
pub type Health = Readiness<Recovery>;
pub type BatchFailure = Arc<LocalTxFailure<OutboxFailure>>;
const TTL: Duration = Duration::from_secs(60);
fn deadline() -> OperationDeadline {
    OperationDeadline::from_remaining(Duration::from_secs(6))
}

struct Ingress {
    binding: ExecutionBinding,
    originals: Mutex<HashMap<MessageId, OutboxMessage>>,
}
impl IngressValidator<Vec<u8>> for Ingress {
    fn validate(
        &self,
        challenge: IngressChallenge<'_, Vec<u8>>,
    ) -> Result<VerifiedIngress, EnvelopeValidationFailure> {
        let envelope = challenge.message();
        let meta = envelope.metadata();
        if meta.tenant_id() != self.binding.tenant() {
            return Err(EnvelopeValidationFailure::ExecutionMismatch);
        }
        self.originals.lock().expect("batch originals").insert(
            envelope.id().clone(),
            OutboxMessage {
                binding: self.binding,
                domain: meta.domain().clone(),
                id: envelope.id().clone(),
                fingerprint: MessageFingerprint::of(envelope),
                partition: meta.partition().cloned(),
            },
        );
        Ok(challenge.verified(self.binding))
    }
}

pub struct Projection<T> {
    engine: PgLocalProjection<dispatch::Effect<T>, Protector>,
    owner: Arc<T>,
    domain: MessagingDomain,
    runtime: Arc<PgRuntime>,
}
impl<T: dispatch::Owner> Projection<T> {
    pub async fn new(
        runtime: Arc<PgRuntime>,
        key: Arc<Protector>,
        domain: MessagingDomain,
        group: &'static str,
        owner: Arc<T>,
        storage: rss_transactional_messaging::fence::StorageIdentity,
    ) -> Result<Self, PgError> {
        let capture = PgRecoveryCapture::new(runtime.clone(), key, deadline()).await?;
        let budget = DeliveryBudget::new(
            TTL,
            Duration::from_secs(6),
            Duration::from_secs(6),
            Duration::from_secs(6),
        )
        .expect("fixed command delivery budget");
        let engine = PgLocalProjection::new(
            capture,
            ConsumerGroup::parse(group).expect("fixed consumer group"),
            domain.clone(),
            dispatch::Effect::new(owner.clone(), storage),
            budget,
            LeaseRenewalPolicy::from_ttl(TTL).expect("fixed lease"),
        )?;
        Ok(Self {
            engine,
            domain,
            runtime,
            owner,
        })
    }

    pub fn with_original_binding(mut self) -> Self {
        self.engine = self.engine.with_original_binding();
        self
    }

    #[cfg(feature = "integration")]
    pub fn inject(
        &self,
        fault: rss_transactional_messaging_postgres::PgTransactionFault,
    ) -> Result<(), PgError> {
        self.engine
            .inject_next_projection_fault(fault, std::future::ready(()))
    }

    pub async fn batch<S: Send>(
        &self,
        health: &Health,
        binding: ExecutionBinding,
        mut slots: Vec<S>,
    ) -> Result<BatchProgress, BatchFailure> {
        let Some(limit) = NonZeroUsize::new(slots.len()) else {
            return Ok(BatchProgress::default());
        };
        let ingress = Ingress {
            binding,
            originals: Mutex::default(),
        };
        let started = health.relay_mark();
        let mut batch = self
            .engine
            .project_batch(
                binding,
                &ingress,
                limit,
                deadline(),
                Duration::from_secs(12),
            )
            .await
            .map_err(|error| {
                let (failure, recovery) = batch_failure(error, None);
                health.source_failure(binding, started, failure.clone(), recovery);
                failure
            })?;
        health.relay_claim(binding, started, Ok(()));
        if let Some(upper) = batch.size_hint().1 {
            slots.truncate(upper);
        }
        let scan = batch.scan_progress();
        let mut progressed = 0;
        while let Some(item) = batch.next().await {
            drop(slots.pop().expect("claimed head has an execution slot"));
            let id = item.message_id().clone();
            let original = ingress
                .originals
                .lock()
                .expect("batch originals")
                .remove(&id);
            let cause = match item.into_outcome() {
                Ok(PgProjectionOutcome::Attempt(attempt)) => {
                    let original = original.expect("a consumer attempt follows verified ingress");
                    let (outcome, recovery, cleanup) = attempt.into_parts();
                    let attempt = outcome.fold(
                        |proof| LocalTxAttempt::committed(proof.into_parts().1.disposition()),
                        |cause| LocalTxAttempt::not_started(Some(cause)),
                        |cause| LocalTxAttempt::rolled_back(Some(cause)),
                        || LocalTxAttempt::rollback_failed(None),
                        || LocalTxAttempt::commit_unknown(None),
                        || LocalTxAttempt::fenced(None),
                    );
                    let attempt = rss_mdm_recovery_observation::ProjectionAttempt {
                        business: attempt,
                        recovery: Recovery::Consumer(recovery),
                        cleanup,
                    };
                    progressed += usize::from(attempt.committed());
                    health.projection(original, started, attempt);
                    continue;
                }
                Ok(PgProjectionOutcome::InProgress) => continue,
                Ok(PgProjectionOutcome::Rejected(_)) => "ingress_rejected",
                Ok(PgProjectionOutcome::DeliveryExpired) => "delivery_expired",
                Ok(PgProjectionOutcome::SourceCorrupt) => "source_corrupt",
                Err(error) => {
                    tracing::error!(target: "rss_mdm_app::storage_diagnostic", event="mdm_command_relay_failure", owner=self.domain.as_str(), phase="projection_source", tenant=%binding.tenant(), epoch=binding.epoch().get(), message_id=id.as_str(), cause=?error.kind(), "command projection item failed");
                    let (failure, recovery) = batch_failure(error, original);
                    health.source_failure(binding, started, failure, recovery);
                    continue;
                }
            };
            tracing::error!(target: "rss_mdm_app::storage_diagnostic", event="mdm_command_relay_failure", owner=self.domain.as_str(), phase="projection_source", tenant=%binding.tenant(), epoch=binding.epoch().get(), message_id=id.as_str(), cause,
                "command source isolated before applying a business effect");
            health.isolated_source(binding, &self.domain, id, started, original.as_ref());
            progressed += 1;
        }
        Ok(BatchProgress {
            completed: progressed,
            scan,
        })
    }

    pub async fn verify(&self, probe: RelayCheck<'_, Recovery>) {
        // Advisory reads run before discovery. Bound the whole readback, including fallback.
        let _elapsed =
            tokio::time::timeout(Duration::from_secs(1), self.verify_original(probe)).await;
    }

    async fn verify_original(&self, probe: RelayCheck<'_, Recovery>) {
        let exact = probe
            .followup
            .as_deref()
            .and_then(RelayEvidence::recovery)
            .or_else(|| probe.evidence.as_deref().and_then(RelayEvidence::recovery));
        let matching = match exact {
            Some(Recovery::Consumer(original)) => self.engine.resolve(original, deadline()).await,
            Some(Recovery::Source(original)) => {
                if matches!(
                    self.engine
                        .resolve_outbox_settlement(original, deadline())
                        .await
                        .into_result(),
                    Ok(Some(
                        rss_transactional_messaging::outbox::OutboxDisposition::DeadLetter
                    ))
                ) {
                    probe.dead_lettered();
                    return;
                }
                Ok(None)
            }
            None => Ok(None),
        };
        let disposition = match matching {
            Ok(Some(found)) => Some(found.disposition()),
            Ok(None) => self
                .engine
                .resolve_message(&probe.message, deadline())
                .await
                .ok()
                .flatten()
                .map(|r| r.disposition()),
            Err(_) => None,
        };
        match disposition {
            Some(TerminalDisposition::Rejected(
                rss_transactional_messaging::transaction::RejectKind::Permanent,
            )) => probe.business_finished(),
            Some(TerminalDisposition::Rejected(_)) => probe.dead_lettered(),
            Some(TerminalDisposition::Succeeded) => {
                let Some(dispatch) = T::ROUTES.parse(&probe.message.id) else {
                    return;
                };
                let accepted = self
                    .runtime
                    .local_tx_with_context(
                        probe.binding(),
                        deadline(),
                        (self.owner.as_ref(), &probe.message),
                        |(owner, message), tx| {
                            Box::pin(publication_receipt(*owner, tx, dispatch, message))
                        },
                    )
                    .await
                    .into_result();
                if matches!(accepted, Ok(true)) {
                    probe.published();
                }
            }
            None => {
                if matches!(
                    self.engine
                        .source_isolated(&probe.message, deadline())
                        .await,
                    Ok(true)
                ) {
                    probe.dead_lettered();
                }
            }
        }
    }
}

async fn publication_receipt<T: dispatch::Owner>(
    owner: &T,
    tx: &mut rss_transactional_messaging_postgres::PgTransaction<'_>,
    dispatch: gate::Dispatch,
    message: &OutboxMessage,
) -> Result<bool, PgError> {
    use rss_device_command::Store;

    let receipt = owner.table(dispatch).0.receipt;
    let binding = message.binding;
    let fingerprint = message.fingerprint;
    let id = dispatch.id();
    let gate = tx
        .with_connection(move |c| {
            Box::pin(async move {
                sqlx::query_scalar::<_, bool>(receipt)
                    .bind(binding.tenant().to_string())
                    .bind(id)
                    .bind(fingerprint.as_bytes().as_slice())
                    .bind(binding.epoch().get())
                    .fetch_optional(c)
                    .await
            })
        })
        .await?;
    if gate != Some(true) {
        return Ok(false);
    }
    let dispatch::Publication::Command(store, scope) = owner.publication(tx, dispatch).await?
    else {
        return Ok(true);
    };
    let id = rss_device_command::CommandId::parse(&id.to_string())
        .map_err(|_| PgError::EffectInvariant)?;
    Ok(store.load(tx, scope, &id).await?.is_some_and(|cmd| {
        cmd.record().dispatched_at.is_some() &&
        matches!(&cmd.record().delivery, rss_device_command::Delivery::Outbox(d)
            if d.domain == message.domain && d.message_id == message.id && d.fingerprint == fingerprint)
    }))
}

fn batch_failure(
    error: PgError,
    message: Option<OutboxMessage>,
) -> (BatchFailure, Option<Recovery>) {
    if let PgError::Outbox(source) = error {
        let (failure, recovery) = source.into_parts();
        return (Arc::new(failure), recovery.map(Recovery::Source));
    }
    let cause = OutboxFailure::new(
        MessagingError::new(error.kind(), error),
        message.into_iter().collect(),
    );
    (
        Arc::new(
            LocalTxAttempt::<(), _>::not_started(cause)
                .into_result()
                .expect_err("preparation failure"),
        ),
        None,
    )
}
