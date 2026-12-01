//! Original results for the two product projection lanes; readback grants no execution authority.
use rss_transactional_messaging::{
    fence::ExecutionBinding,
    message::MessageId,
    outbox::{OutboxFailure, OutboxMessage},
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
                tracing::error!(target: "rss_mdm_app::storage_diagnostic", event="mdm_projection_failure", worker, tenant=%binding.tenant(), epoch=binding.epoch().get(), message_id=message.as_str(), ?business, ?cleanup, "original projection results");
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
    tracing::error!(target: "rss_mdm_app::storage_diagnostic", event="mdm_projection_failure", worker, tenant=%binding.tenant(), epoch=binding.epoch().get(), stage, outcome=?failure.attempt(), "original projection source transaction");
    for message in failure.attempt().error().messages() {
        log_source_message(worker, message, failure.attempt());
    }
}
fn log_source_message(
    worker: &str,
    message: &rss_transactional_messaging::outbox::OutboxMessage,
    outcome: &LocalTxFailure<OutboxFailure>,
) {
    tracing::error!(target: "rss_mdm_app::storage_diagnostic", event="mdm_projection_failure", worker, tenant=%message.binding.tenant(), epoch=message.binding.epoch().get(), domain=message.domain.as_str(), message_id=message.id.as_str(), fingerprint=%rss_mdm_recovery_observation::fingerprint(message), ?outcome, "original projection source message");
}
pub(super) struct Pending {
    pub evidence: Arc<Evidence>,
    pub source: Option<OutboxMessage>,
}
impl Pending {
    fn same_identity(&self, other: &Self) -> bool {
        match (self.evidence.as_ref(), other.evidence.as_ref()) {
            (Evidence::Source { binding: a, .. }, Evidence::Source { binding: b, .. }) => {
                a == b && self.source == other.source
            }
            (
                Evidence::Consumer {
                    binding: a,
                    message: m,
                    ..
                },
                Evidence::Consumer {
                    binding: b,
                    message: n,
                    ..
                },
            ) => a == b && m == n,
            _ => false,
        }
    }
}
#[derive(Default)]
pub(super) struct Observations {
    pending: VecDeque<Arc<Pending>>,
    truncated: bool,
}
impl Observations {
    pub(super) fn record(&mut self, evidence: Evidence, worker: &str) {
        evidence.log(worker);
        let sources = match &evidence {
            Evidence::Source { failure, .. } => {
                // Known no-effect source failures need ordinary backoff, not recovery receipts.
                let uncertain = failure.attempt().as_attempt().fold(
                    |_| false,
                    |_| false,
                    |_| false,
                    |_| true,
                    |_| true,
                    |_| false,
                );
                if !uncertain {
                    return;
                }
                failure
                    .attempt()
                    .error()
                    .messages()
                    .iter()
                    .cloned()
                    .map(Some)
                    .collect::<Vec<_>>()
            }
            Evidence::Consumer {
                business, cleanup, ..
            } => {
                let uncertain = business.as_ref().fold(
                    |_| true,
                    |_| false,
                    |_| false,
                    |_| true,
                    |_| true,
                    |_| false,
                );
                if !uncertain && cleanup.is_none() {
                    return;
                }
                Vec::new()
            }
        };
        let evidence = Arc::new(evidence);
        // A source failure without verified message identity remains one explicit binding marker.
        for source in if sources.is_empty() {
            vec![None]
        } else {
            sources
        } {
            let pending = Pending {
                evidence: evidence.clone(),
                source,
            };
            if self.pending.iter().any(|old| old.same_identity(&pending)) {
                continue;
            }
            if self.pending.len() == 1000 {
                self.truncated = true;
            } else {
                self.pending.push_back(Arc::new(pending));
            }
        }
    }
    pub(super) fn next(&mut self) -> Option<Arc<Pending>> {
        let next = self.pending.pop_front()?;
        self.pending.push_back(next.clone());
        Some(next)
    }
    pub(super) fn confirmed(&mut self, original: &Arc<Pending>) {
        self.pending.retain(|item| !Arc::ptr_eq(item, original));
    }
    #[cfg(test)]
    pub(super) fn statuses(&self) -> Vec<&'static str> {
        self.pending
            .iter()
            .map(|item| match item.evidence.as_ref() {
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
