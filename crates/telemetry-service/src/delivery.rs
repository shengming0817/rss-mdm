//! The sole pending-content carrier is the existing RSS Outbox.
use crate::{Error, admission::Accepted};
use rss_contract::{ContractId, ContractVersion, SchemaDigest, Timepoint};
use rss_request_context::TenantId;
use rss_transactional_messaging::{message::*, outbox::PendingMessage};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
pub(crate) const DOMAIN: &str = "mdm-telemetry";
const ROUTE: &str = "mdm.telemetry.accepted.v1";
static SCHEMA: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
    serde_json::to_vec(&schemars::schema_for!(Accepted)).expect("typed accepted-message schema")
});
pub(crate) async fn append_on(c: &mut PgConnection, accepted: &Accepted) -> Result<(), Error> {
    let tenant = TenantId::parse(&accepted.tenant).map_err(|_| Error::Invalid)?;
    let metadata = MessageMetadata::new(
        AuthoredMessageMetadata::new(
            tenant,
            Timepoint::try_from(accepted.received_at / 1_000_000).map_err(|_| Error::Invalid)?,
            MessagingDomain::parse(DOMAIN).map_err(|_| Error::Invalid)?,
            MessageRoute::parse(ROUTE).map_err(|_| Error::Invalid)?,
            ContractIdentity::new(
                ContractId::parse("mdm.telemetry.accepted").map_err(|_| Error::Invalid)?,
                ContractVersion::from_static_major(1),
                SchemaDigest::parse(&format!("sha256:{:x}", Sha256::digest(SCHEMA.as_slice())))
                    .map_err(|_| Error::Invalid)?,
            ),
        ),
        MessageMetadataExtensions::new(None, None, None, Default::default()),
    );
    let pending = PendingMessage::new(MessageEnvelope::new(
        MessageId::parse(&accepted.input.batch_id.to_string()).map_err(|_| Error::Invalid)?,
        metadata,
        serde_json::to_vec(accepted)?,
    ));
    let envelope = pending.envelope();
    let result: String = sqlx::query_scalar("SELECT rss_transactional_messaging.append_outbox($1,$2)")
        .bind(envelope.canonical_bytes()).bind(serde_json::json!({"trace":envelope.transport_context().trace(),"tenant_authority":envelope.transport_context().tenant_authority()})).fetch_one(c).await?;
    match result.as_str() {
        "inserted" | "already_present" => Ok(()),
        "conflict" => Err(Error::Conflict),
        _ => Err(Error::Storage),
    }
}

use crate::{Service, backend::SystemClock};
use rss_request_context::{Deadline, ExecutionTimer};
use rss_timeseries::{Access, Authority, Authorized, Batch, Outcome};
use rss_transactional_messaging::{
    policy::{DeliveryBudget, OperationDeadline},
    transport::*,
};
use rss_transactional_messaging_postgres::PgOutboxStore;
use rss_transactional_messaging_runtime::relay::relay_once;
use std::{num::NonZeroUsize, sync::Arc, time::Duration};
struct BatchAuthority<'a>(&'a Batch);
// Probe eligibility is page payload; retries and exclusivity belong to tenant/epoch.
#[derive(Clone, Copy)]
struct RelayScope {
    id: (uuid::Uuid, i64),
    probe: bool,
}
impl PartialEq for RelayScope {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}
impl Eq for RelayScope {}
impl Ord for RelayScope {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.id.cmp(&other.id)
    }
}
impl PartialOrd for RelayScope {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Authority for BatchAuthority<'_> {
    fn authorize(&self, access: Access<'_>) -> Result<(), rss_timeseries::Error> {
        match access {
            Access::Write(batch) if batch.digest()? == self.0.digest()? => Ok(()),
            _ => Err(rss_timeseries::Error::InvalidInput),
        }
    }
}
/// Private confirmation can be issued only after all required destination admissions.
pub struct Published(());
struct PublisherService(Arc<Service>);
fn failure(
    kind: PublishFailureKind,
    stage: PublishFailureStage,
    reason: PublishFailureReason,
) -> PublishFailure {
    PublishFailure::new(kind, stage, reason)
}
impl Publisher<Vec<u8>> for PublisherService {
    type Receipt = Published;
    async fn publish(
        &self,
        message: &MessageEnvelope<Vec<u8>>,
        budget: OperationDeadline,
    ) -> PublishOutcome<Published> {
        let uncertain = || {
            PublishOutcome::Ambiguous(failure(
                PublishFailureKind::Transient,
                PublishFailureStage::Confirm,
                PublishFailureReason::TransportUnavailable,
            ))
        };
        let Ok(input) = serde_json::from_slice::<Accepted>(message.payload()) else {
            return PublishOutcome::DefinitelyNotPublished(failure(
                PublishFailureKind::Permanent,
                PublishFailureStage::Encode,
                PublishFailureReason::InvalidMessage,
            ));
        };
        let Ok(execution) = input.execution(self.0.storage) else {
            return uncertain();
        };
        if message.metadata().tenant_id() != execution.tenant()
            || input.input.batch_id.to_string() != message.id().as_str()
        {
            return uncertain();
        }
        match self.0.accepted_context(execution, &input).await {
            Ok(true) => return PublishOutcome::Confirmed(Published(())),
            Ok(false) => {}
            Err(_) => return uncertain(),
        }
        let Ok(cutoff) = Deadline::from_timeout(&SystemClock, budget.timeout()) else {
            return uncertain();
        };
        let Ok(history) = input.history() else {
            return uncertain();
        };
        if history.is_some() {
            for field in &input.fields {
                match self.0.synchronize(execution, field.clone(), cutoff).await {
                    Ok(true) => {}
                    result => {
                        self.0
                            .observe_delivery_failure(execution, input.input.batch_id, result.err())
                            .await;
                        return uncertain();
                    }
                }
            }
        }
        let service = self.0.clone();
        let batch_id = input.input.batch_id;
        let mut rejection = None;
        let outcome = self
            .0
            .runtime
            .local_tx_with_context(
                execution,
                budget,
                (&mut rejection, &service, &input, history),
                |ctx, tx| {
                    Box::pin(async move {
                        tx.with_connection_context(ctx, |(failure, service, input, history), c| {
                            Box::pin(async move {
                                deliver_on(execution, service, c, input, history.take(), cutoff)
                                    .await
                                    .map_err(|cause| {
                                        **failure = Some(cause);
                                        sqlx::Error::Protocol(
                                            "telemetry destination not confirmed".into(),
                                        )
                                    })
                            })
                        })
                        .await
                    })
                },
            )
            .await;
        let result = outcome.fold(
            |_| Some(PublishOutcome::Confirmed(Published(()))),
            |_| None,
            |_| {
                matches!(rejection, Some(DeliveryFailure::PrepareOverloaded)).then(|| {
                    PublishOutcome::DefinitelyNotPublished(failure(
                        PublishFailureKind::Transient,
                        PublishFailureStage::Admission,
                        PublishFailureReason::ProviderRejected,
                    ))
                })
            },
            |_| None,
            |_| None,
            |_| None,
        );
        if let Some(result) = result {
            return result;
        }
        let cause = match rejection {
            Some(DeliveryFailure::Other(error)) => Some(error),
            _ => None,
        };
        self.0
            .observe_delivery_failure(execution, batch_id, cause)
            .await;
        uncertain()
    }
}
enum DeliveryFailure {
    PrepareOverloaded,
    Other(Error),
}
impl<E: Into<Error>> From<E> for DeliveryFailure {
    fn from(error: E) -> Self {
        Self::Other(error.into())
    }
}

async fn deliver_on(
    execution: rss_transactional_messaging::fence::ExecutionBinding,
    service: &Service,
    c: &mut PgConnection,
    input: &Accepted,
    history: Option<Batch>,
    cutoff: Deadline,
) -> Result<(), DeliveryFailure> {
    let backend = service.work_backend_on(c, execution.tenant()).await?;
    use sqlx::Row;
    let row = sqlx::query("SELECT input_digest, context_digest, delivery, device, credential, epoch FROM mdm_telemetry.batches WHERE tenant_id = CAST($1 AS uuid) AND id = $2 FOR UPDATE")
        .bind(execution.tenant().to_string()).bind(input.input.batch_id).fetch_one(&mut *c).await?;
    if row.try_get::<Vec<u8>, _>("context_digest")?
        != Sha256::digest(serde_json::to_vec(input)?).to_vec()
        || row.try_get::<Vec<u8>, _>("input_digest")?
            != Sha256::digest(serde_json::to_vec(&input.input)?).to_vec()
        || row.try_get::<uuid::Uuid, _>("device").and_then(|id| {
            rss_mdm_agent_wire::DeviceId::try_from(id).map_err(|e| sqlx::Error::Decode(Box::new(e)))
        })? != input.device
        || row.try_get::<uuid::Uuid, _>("credential")? != input.credential
        || row.try_get::<uuid::Uuid, _>("epoch")? != input.epoch
    {
        return Err(Error::Conflict.into());
    }
    if row.try_get::<String, _>("delivery")? == "published" {
        return Ok(());
    }
    if let Some(batch) = history {
        let authorized = Authorized::<Batch>::verify(&BatchAuthority(&batch), batch.clone())?;
        match backend.write(&authorized, cutoff).await {
            Ok(Outcome::Accepted(_) | Outcome::Replay(_)) => {}
            Ok(Outcome::Unknown) => return Err(Error::Unknown.into()),
            Err(rss_timeseries::Error::Overloaded)
                if matches!(backend.backend, crate::backend::Access::Postgres(_)) =>
            {
                return Err(DeliveryFailure::PrepareOverloaded);
            }
            Err(error) => return Err(error.into()),
        }
    }
    let current_assets =
        if input.profile.spec().projection != rss_mdm_resource::TelemetryProjection::History {
            crate::current::deliver_on(execution, c, service, input).await?
        } else {
            false
        };
    sqlx::query(
        "UPDATE mdm_telemetry.batches SET delivery='published',current_assets=$3 WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(execution.tenant().to_string())
    .bind(input.input.batch_id).bind(current_assets)
    .execute(c)
    .await?;
    Ok(())
}
impl ExecutionTimer for SystemClock {
    async fn sleep_until(&self, deadline: Deadline) {
        tokio::time::sleep_until(deadline.instant().into()).await;
    }
}
struct Diagnostics;
impl rss_transactional_messaging::observability::TransactionalMessagingEmitter for Diagnostics {
    fn emit(
        &self,
        event: rss_transactional_messaging::observability::TransactionalMessagingObservation,
    ) {
        use rss_transactional_messaging::observability::TransactionalMessagingObservation as Event;
        match event {
            Event::RuntimeFailure { phase, kind } => eprintln!(
                "{}",
                serde_json::json!({"event":"telemetry_delivery_failure","phase":phase.as_label(),"kind":kind.as_label()})
            ),
            Event::OutboxPublishFailure {
                stage,
                reason,
                ambiguous,
            } => eprintln!(
                "{}",
                serde_json::json!({"event":"telemetry_publish_failure","stage":stage.as_label(),"reason":reason.as_label(),"ambiguous":ambiguous})
            ),
            _ => {}
        }
    }
}
impl Service {
    async fn observe_delivery_failure(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        batch_id: uuid::Uuid,
        error: Option<Error>,
    ) {
        let state = match error {
            Some(Error::Denied | Error::Conflict | Error::Invalid | Error::Unsupported) => {
                "blocked"
            }
            _ => "unknown",
        };
        // Derived observation only: RSS owns retry and settlement.
        let tenant = binding.tenant();
        let _ = self.runtime.local_tx(binding,crate::deadline(),move|tx|Box::pin(async move {
            tx.with_connection(move|c|Box::pin(async move {
                sqlx::query("UPDATE mdm_telemetry.batches SET delivery=$3 WHERE tenant_id=$1::uuid AND id=$2 AND delivery<>'published'")
                    .bind(tenant.to_string()).bind(batch_id).bind(state).execute(c).await?;
                Ok(())
            })).await
        })).await;
    }
    /// Use the existing RSS relay, its ownership fences, retry deadlines and dead-letter state.
    pub async fn run(
        self: Arc<Self>,
        relay_runtime: Arc<rss_transactional_messaging_postgres::PgRuntime>,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<(), rss_runtime::ShutdownError> {
        struct Running(Arc<Service>);
        impl Drop for Running {
            fn drop(&mut self) {
                self.0
                    .running
                    .store(false, std::sync::atomic::Ordering::Release);
            }
        }
        self.running
            .store(true, std::sync::atomic::Ordering::Release);
        let _running = Running(self.clone());
        let budget = DeliveryBudget::new(
            Duration::from_secs(60),
            crate::RELAY_STAGE,
            crate::RELAY_STAGE,
            crate::RELAY_STAGE,
        )
        .map_err(rss_runtime::ShutdownError::new)?;
        let store = Arc::new(
            PgOutboxStore::<Published>::new(
                relay_runtime.clone(),
                MessagingDomain::parse(DOMAIN).map_err(rss_runtime::ShutdownError::new)?,
                budget,
            )
            .map_err(rss_runtime::ShutdownError::new)?,
        );
        let (result, ()) = tokio::join!(
            self.relay_scopes(store, &relay_runtime, &cancel),
            self.maintain_scopes(&cancel)
        );
        match result {
            Ok(()) => Ok(()),
            Err(never) => match never {},
        }
    }

    async fn relay_scopes(
        self: &Arc<Self>,
        store: Arc<PgOutboxStore<Published>>,
        runtime: &rss_transactional_messaging_postgres::PgRuntime,
        stop: &tokio_util::sync::CancellationToken,
    ) -> Result<(), std::convert::Infallible> {
        let idle = Duration::from_millis(500);
        let observations = Arc::new(std::sync::Mutex::new(
            rss_mdm_recovery_observation::Observations::default(),
        ));
        rss_mdm_work_page::run_fallible(
            NonZeroUsize::new(crate::RELAY_CONCURRENCY as usize).unwrap(),
            idle,
            stop,
            &tokio::sync::Notify::new(),
            (
                |candidate: RelayScope| candidate.id.0,
                |after: Option<RelayScope>| {
                    let observations = observations.clone();
                    let store = store.clone();
                    async move {
                        rss_mdm_work_page::relay::verify_runtime(
                            &observations,
                            DOMAIN,
                            store.as_ref(),
                            runtime,
                        )
                        .await;
                        self.work_scopes(after.map(|row| row.id))
                            .await
                            .map(|rows| {
                                rows.into_iter()
                                    .map(|(tenant, epoch, probe)| RelayScope {
                                        id: (tenant, epoch),
                                        probe,
                                    })
                                    .collect::<Vec<_>>()
                            })
                            .map_err(|_| rss_mdm_work_page::Failure::Retry)
                    }
                },
            ),
            |RelayScope {
                 id: (tenant, epoch),
                 probe,
             },
             _admission| {
                let observations = observations.clone();
                let owner = self.clone();
                let store = store.clone();
                let stop = stop.clone();
                async move {
                    if stop.is_cancelled() {
                        return Ok(idle);
                    }
                    let binding = owner
                        .work_binding(tenant, epoch)
                        .map_err(|_| rss_mdm_work_page::Failure::Retry)?;
                    if probe && owner.qualify_reader(binding).await.is_err() {
                        eprintln!("telemetry selection qualification unconfirmed");
                    }
                    if stop.is_cancelled() {
                        return Ok(idle);
                    }
                    let started = observations
                        .lock()
                        .expect("relay observations")
                        .relay_mark();
                    let result = relay_once(
                        binding,
                        store.as_ref(),
                        &PublisherService(owner),
                        &SystemClock,
                        &Diagnostics,
                        NonZeroUsize::MIN,
                    )
                    .await;
                    let report = match result {
                        Ok(report) => report,
                        Err(failures) => {
                            let scope = rss_reconcile::Scope::new(binding.tenant(), DOMAIN)
                                .expect("relay domain");
                            let retry = observations
                                .lock()
                                .expect("relay observations")
                                .relay_runtime(&scope, binding, started, failures);
                            return if retry {
                                Err(rss_mdm_work_page::Failure::Retry)
                            } else {
                                Ok(idle)
                            };
                        }
                    };
                    Ok(if report.claimed() > 0 {
                        Duration::ZERO
                    } else {
                        idle
                    })
                }
            },
            |_| {},
        )
        .await
    }

    async fn maintain_scopes(self: &Arc<Self>, stop: &tokio_util::sync::CancellationToken) {
        let idle = Duration::from_secs(30);
        rss_mdm_work_page::run_grouped(
            NonZeroUsize::new(crate::MAINTENANCE_CONCURRENCY as usize).unwrap(),
            idle,
            stop,
            &tokio::sync::Notify::new(),
            (
                |(tenant, _)| tenant,
                |after| async move {
                    self.work_scopes(after)
                        .await
                        .map(|rows| {
                            rows.into_iter()
                                .map(|(tenant, epoch, _)| (tenant, epoch))
                                .collect::<Vec<_>>()
                        })
                        .map_err(|_| eprintln!("telemetry maintenance discovery unconfirmed"))
                },
            ),
            |(tenant, epoch)| {
                let owner = self.clone();
                let stop = stop.clone();
                async move {
                    let binding = owner.work_binding(tenant, epoch).map_err(|_| ())?;
                    if stop.is_cancelled() {
                        return Ok(idle);
                    }
                    let gaps = owner
                        .prune_expired(binding)
                        .await
                        .map_err(|_| eprintln!("telemetry expiry maintenance unconfirmed"));
                    if stop.is_cancelled() {
                        return gaps.map(|()| idle);
                    }
                    let retained = owner
                        .retain(binding)
                        .await
                        .map_err(|_| eprintln!("telemetry retention unconfirmed"));
                    if stop.is_cancelled() {
                        return gaps.and(retained).map(|()| idle);
                    }
                    let retired = owner
                        .retire_definitions(binding)
                        .await
                        .map_err(|_| eprintln!("telemetry definition maintenance unconfirmed"));
                    gaps.and(retained).and(retired).map(|()| idle)
                }
            },
            |_| {},
        )
        .await;
    }
}

impl Service {
    /// The sealed registration admission is a durable fact. Policy changes and credential
    /// rotation stop new input; they do not rewrite or strand previously accepted samples.
    async fn accepted_context(
        self: &Arc<Self>,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        input: &Accepted,
    ) -> Result<bool, Error> {
        let tenant = binding.tenant();
        let id = input.input.batch_id;
        let context = Sha256::digest(serde_json::to_vec(input)?).to_vec();
        self.runtime.local_tx(binding,crate::deadline(),move|tx|Box::pin(async move {
            tx.with_connection(move|c|Box::pin(async move {
                use sqlx::Row;
                let row=sqlx::query("SELECT context_digest,delivery FROM mdm_telemetry.batches WHERE tenant_id=$1::uuid AND id=$2")
                    .bind(tenant.to_string()).bind(id).fetch_one(c).await?;
                if row.try_get::<Vec<u8>,_>("context_digest")?!=context {return Err(sqlx::Error::Protocol("sealed telemetry context mismatch".into()));}
                Ok(row.try_get::<String,_>("delivery")?=="published")
            })).await
        })).await.fold(Ok,|_|Err(Error::Storage),|_|Err(Error::Storage),|_|Err(Error::Unknown),|_|Err(Error::Unknown),|_|Err(Error::Storage))
    }
}

impl Service {
    async fn work_scopes(
        &self,
        after: Option<(uuid::Uuid, i64)>,
    ) -> Result<Vec<(uuid::Uuid, i64, bool)>, Error> {
        sqlx::query_as(
            "SELECT tenant_id,expected_epoch,probe FROM mdm_telemetry.work_scopes($1,$2)",
        )
        .bind(after.map(|x| x.0))
        .bind(after.map(|x| x.1))
        .fetch_all(&self.read_pool)
        .await
        .map_err(|error| {
            rss_mdm_recovery_observation::discovery_failed(
                DOMAIN,
                error
                    .as_database_error()
                    .and_then(|e| e.code())
                    .is_some_and(|c| c == "42501"),
            );
            error.into()
        })
    }
    fn work_binding(
        &self,
        tenant: uuid::Uuid,
        epoch: i64,
    ) -> Result<rss_transactional_messaging::fence::ExecutionBinding, Error> {
        Ok(rss_transactional_messaging::fence::ExecutionBinding::new(
            self.storage,
            TenantId::parse(&tenant.to_string()).map_err(|_| Error::Storage)?,
            rss_transactional_messaging::fence::Epoch::new(epoch).map_err(|_| Error::Storage)?,
        ))
    }
}
