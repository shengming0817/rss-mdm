//! Original results for the two product projection lanes; readback grants no execution authority.
use rss_transactional_messaging::{
    fence::ExecutionBinding,
    message::MessageId,
    outbox::OutboxFailure,
    transaction::{FailureClass, LocalTxAttempt, LocalTxFailure},
};
use rss_transactional_messaging_postgres::{PgOutboxFailure, PgProjectionRecovery};
use std::{collections::VecDeque, sync::Arc};

pub(super) enum Evidence {
    Consumer {
        binding: ExecutionBinding,
        message: MessageId,
        business: LocalTxAttempt<(), Option<FailureClass>>,
        recovery: Box<PgProjectionRecovery>,
        cleanup: Option<LocalTxFailure<OutboxFailure>>,
    },
    Source {
        binding: ExecutionBinding,
        stage: &'static str,
        failure: Box<PgOutboxFailure>,
    },
}
impl Evidence {
    pub(super) fn log(&self, worker: &str) {
        match self {
            Self::Consumer {
                binding,
                message,
                business,
                cleanup,
                ..
            } => {
                tracing::error!(event="mdm_projection_failure", worker, tenant=%binding.tenant(), epoch=binding.epoch().get(), message_id=message.as_str(), ?business, ?cleanup, "original projection results");
            }
            Self::Source {
                binding,
                stage,
                failure,
            } => log_source(worker, *binding, stage, failure),
        }
    }
}
fn log_source(worker: &str, binding: ExecutionBinding, stage: &str, failure: &PgOutboxFailure) {
    tracing::error!(event="mdm_projection_failure", worker, tenant=%binding.tenant(), epoch=binding.epoch().get(), stage, outcome=?failure.attempt(), "original projection source transaction");
    for message in failure.attempt().error().messages() {
        log_source_message(worker, message, failure.attempt());
    }
}
fn log_source_message(
    worker: &str,
    message: &rss_transactional_messaging::outbox::OutboxMessage,
    outcome: &LocalTxFailure<OutboxFailure>,
) {
    tracing::error!(event="mdm_projection_failure", worker, tenant=%message.binding.tenant(), epoch=message.binding.epoch().get(), domain=message.domain.as_str(), message_id=message.id.as_str(), fingerprint=?message.fingerprint, ?outcome, "original projection source message");
}
#[derive(Default)]
pub(super) struct Observations {
    pending: VecDeque<Arc<Evidence>>,
    truncated: bool,
}
impl Observations {
    pub(super) fn record(&mut self, evidence: Evidence, worker: &str) {
        evidence.log(worker);
        if let Evidence::Source { failure, .. } = &evidence
            && failure.recovery().is_none()
            && !failure.attempt().as_attempt().fold(
                |_| false,
                |_| false,
                |_| false,
                |_| true,
                |_| true,
                |_| false,
            )
        {
            return;
        }
        if self.pending.len() == 1000 {
            self.truncated = true;
        } else {
            self.pending.push_back(Arc::new(evidence));
        }
    }
    pub(super) fn next(&mut self) -> Option<Arc<Evidence>> {
        let next = self.pending.pop_front()?;
        self.pending.push_back(next.clone());
        Some(next)
    }
    pub(super) fn confirmed(&mut self, original: &Arc<Evidence>) {
        self.pending.retain(|item| !Arc::ptr_eq(item, original));
    }
    #[cfg(test)]
    pub(super) fn statuses(&self) -> Vec<&'static str> {
        self.pending
            .iter()
            .map(|item| match item.as_ref() {
                Evidence::Consumer { business, .. } => {
                    rss_mdm_recovery_observation::status(business.as_ref())
                }
                Evidence::Source { failure, .. } => {
                    rss_mdm_recovery_observation::status(failure.attempt().as_attempt())
                }
            })
            .collect()
    }
    pub(super) fn failed(&self) -> bool {
        self.truncated || !self.pending.is_empty()
    }
}
