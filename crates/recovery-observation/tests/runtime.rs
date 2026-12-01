//! Actual RSS relay reports must not turn recoverable transient history into a full queue.
use rss_mdm_recovery_observation::{Observations, RelayCheck};
use rss_request_context::{Clock, Deadline, ExecutionTimer, TenantId};
use rss_transactional_messaging::{
    error::{MessagingError, MessagingErrorKind},
    fence::*,
    message::*,
    observability::*,
    outbox::*,
    policy::*,
    transaction::LocalTxAttempt as A,
    transport::*,
};
use std::{num::NonZeroUsize, sync::Mutex, time::Duration};
struct Timer(std::time::Instant);
impl Clock for Timer {
    fn now(&self) -> std::time::Instant {
        self.0
    }
}
impl ExecutionTimer for Timer {
    async fn sleep_until(&self, _: Deadline) {
        std::future::pending::<()>().await;
    }
}
struct Sink;
impl TransactionalMessagingEmitter for Sink {
    fn emit(&self, _: TransactionalMessagingObservation) {}
}
struct Publisher;
impl rss_transactional_messaging::transport::Publisher<Vec<u8>> for Publisher {
    type Receipt = ();
    async fn publish(
        &self,
        _: &MessageEnvelope<Vec<u8>>,
        _: OperationDeadline,
    ) -> PublishOutcome<()> {
        unreachable!("failed claim cannot publish")
    }
}
struct Store {
    message: OutboxMessage,
    unknown: bool,
}
impl OutboxRelayStore<Vec<u8>> for Store {
    type Claim = ();
    type Recovery = ();
    type PublishReceipt = ();
    fn delivery_budget(&self) -> DeliveryBudget {
        DeliveryBudget::new(
            Duration::from_secs(60),
            Duration::from_secs(6),
            Duration::from_secs(6),
            Duration::from_secs(6),
        )
        .unwrap()
    }
    fn settlement_recovery(&self, _: &(), _: OutboxDisposition) {}
    async fn claim_partition_heads(
        &self,
        _: ExecutionBinding,
        _: NonZeroUsize,
        _: OperationDeadline,
    ) -> A<OutboxClaimBatch<()>, OutboxFailure> {
        let cause = OutboxFailure::new(
            MessagingError::new(
                MessagingErrorKind::Transient,
                std::io::Error::other("provider unavailable"),
            ),
            vec![self.message.clone()],
        );
        if self.unknown {
            A::commit_unknown(cause)
        } else {
            A::rolled_back(cause)
        }
    }
    async fn extend(
        &self,
        _: &(),
        _: OperationDeadline,
    ) -> Result<OutboxLeaseStatus, MessagingError> {
        unreachable!()
    }
    fn message(_: &()) -> &PendingMessage<Vec<u8>> {
        unreachable!()
    }
    async fn settle(
        &self,
        _: (),
        _: OutboxSettlement<()>,
        _: OperationDeadline,
    ) -> A<(), OutboxFailure> {
        unreachable!()
    }
}
#[tokio::test]
#[expect(
    clippy::disallowed_methods,
    reason = "test supplies the monotonic clock explicitly"
)]
async fn confirmed_transient_history_cannot_crowd_out_a_new_unknown_message() {
    let tenant = TenantId::parse("00000000-0000-0000-0000-000000000001").unwrap();
    let scope = rss_reconcile::Scope::new(tenant, "runtime").unwrap();
    let binding = ExecutionBinding::new(
        StorageIdentity::new([1; 16], [2; 16]).unwrap(),
        tenant,
        Epoch::new(1).unwrap(),
    );
    let state = Mutex::new(Observations::<()>::default());
    let timer = Timer(std::time::Instant::now());
    for i in 0..1002 {
        let unknown = i == 1001;
        let store = Store {
            unknown,
            message: OutboxMessage {
                binding,
                domain: MessagingDomain::parse("runtime").unwrap(),
                id: MessageId::parse(&format!("message-{i}")).unwrap(),
                fingerprint: MessageFingerprint::from_bytes([7; 32]),
                partition: None,
            },
        };
        let failures = rss_transactional_messaging_runtime::relay::relay_once(
            binding,
            &store,
            &Publisher,
            &timer,
            &Sink,
            NonZeroUsize::MIN,
        )
        .await
        .unwrap_err();
        let mut state = state.lock().unwrap();
        let mark = state.relay_mark();
        assert_eq!(
            state.relay_runtime(&scope, binding, mark, failures),
            !unknown
        );
    }
    assert!(!state.lock().unwrap().snapshot().truncated);
    let check =
        RelayCheck::begin(&state, "runtime").expect("the real unknown retains its exact evidence");
    assert_eq!(check.message.id.as_str(), "message-1001");
}
