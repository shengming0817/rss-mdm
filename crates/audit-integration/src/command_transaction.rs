//! Settle a product command on the original fenced RSS transaction.
//! ref: rss transactional-messaging-postgres/src/transaction.rs@9843ec49
use crate::RequestAudit;
use futures::future::BoxFuture;
use rss_transactional_messaging::fence::ExecutionBinding;
use rss_transactional_messaging_postgres::{PgError, PgRuntime, PgTransaction};
use std::{marker::PhantomData, sync::Mutex, time::Duration};

pub enum Failure {
    Storage,
    Invariant,
    Conflict,
    CommitUnknown,
    RollbackFailed,
}
pub enum Rejection<E> {
    Request(E),
    Storage(PgError),
    Sql(sqlx::Error),
}
pub trait CommandFault: From<crate::Error> + Send {
    type Error: From<Failure> + Send;
    fn into_rejection(self) -> Rejection<Self::Error>;
}
pub const TRANSACTION_BUDGET: Duration = Duration::from_secs(6);
pub fn deadline() -> rss_transactional_messaging::policy::OperationDeadline {
    rss_transactional_messaging::policy::OperationDeadline::from_remaining(TRANSACTION_BUDGET)
}
#[derive(Clone, Copy)]
enum ProviderFailure {
    Request,
    Relay,
}
impl ProviderFailure {
    fn classify(self, kind: rss_transactional_messaging::error::MessagingErrorKind) -> Failure {
        use rss_transactional_messaging::error::MessagingErrorKind as K;
        match kind {
            K::OwnershipLost | K::Conflict => Failure::Conflict,
            K::Permanent | K::Invariant if matches!(self, Self::Request) => Failure::Invariant,
            _ => Failure::Storage,
        }
    }
}
pub struct Transaction<F>(PhantomData<F>);
impl<F: CommandFault> Transaction<F> {
    pub fn rejection(error: F, failure: &Mutex<Option<F::Error>>) -> PgError {
        Self::reject(error, failure, ProviderFailure::Request)
    }
    fn reject(error: F, failure: &Mutex<Option<F::Error>>, mode: ProviderFailure) -> PgError {
        let (reason, db) = match error.into_rejection() {
            Rejection::Request(e) => (e, sqlx::Error::Protocol("request rejected".into()).into()),
            Rejection::Storage(e) => (mode.classify(e.kind()).into(), e),
            Rejection::Sql(e) => {
                let reason = if e
                    .as_database_error()
                    .and_then(|e| e.code())
                    .is_some_and(|c| c == "40001" || c == "40P01")
                {
                    Failure::Conflict.into()
                } else {
                    Failure::Storage.into()
                };
                (reason, e.into())
            }
        };
        *failure.lock().expect("request result") = Some(reason);
        db
    }
    pub fn settle<T>(
        attempt: rss_transactional_messaging::transaction::LocalTxAttempt<T, PgError>,
        audit: &RequestAudit,
        failure: Mutex<Option<F::Error>>,
    ) -> Result<T, F::Error> {
        audit.observe_attempt(attempt).fold(
            Ok,
            |_| Err(Failure::Storage.into()),
            |_| {
                Err(failure
                    .into_inner()
                    .expect("request result")
                    .unwrap_or(Failure::Storage.into()))
            },
            |_| Err(Failure::RollbackFailed.into()),
            |_| Err(Failure::CommitUnknown.into()),
            |_| Err(Failure::Conflict.into()),
        )
    }
    /// The owner locks its actual business objects before declaring partitions.
    pub async fn run<C: Send, R: Send, Op>(
        audit_store: &crate::AuditStore,
        runtime: &PgRuntime,
        binding: ExecutionBinding,
        audit: &RequestAudit,
        context: C,
        operation: Op,
    ) -> Result<R, F::Error>
    where
        Op: for<'c> FnOnce(&'c mut C, &'c mut PgTransaction<'_>) -> BoxFuture<'c, Result<R, F>>
            + Send,
    {
        Self::execute(
            audit_store,
            runtime,
            binding,
            audit,
            (deadline(), ProviderFailure::Request),
            context,
            operation,
        )
        .await
        .fold(
            Ok,
            Err,
            Err,
            |_| Err(Failure::RollbackFailed.into()),
            |_| Err(Failure::CommitUnknown.into()),
            |_| Err(Failure::Conflict.into()),
        )
    }
    /// The owner locks its actual business objects before declaring partitions.
    pub async fn run_attempt<C: Send, R: Send, Op>(
        audit_store: &crate::AuditStore,
        runtime: &PgRuntime,
        binding: ExecutionBinding,
        audit: &RequestAudit,
        budget: rss_transactional_messaging::policy::OperationDeadline,
        context: C,
        operation: Op,
    ) -> rss_transactional_messaging::transaction::LocalTxAttempt<R, F::Error>
    where
        Op: for<'c> FnOnce(&'c mut C, &'c mut PgTransaction<'_>) -> BoxFuture<'c, Result<R, F>>
            + Send,
    {
        Self::execute(
            audit_store,
            runtime,
            binding,
            audit,
            (budget, ProviderFailure::Relay),
            context,
            operation,
        )
        .await
    }
    async fn execute<C: Send, R: Send, Op>(
        audit_store: &crate::AuditStore,
        runtime: &PgRuntime,
        binding: ExecutionBinding,
        audit: &RequestAudit,
        options: (
            rss_transactional_messaging::policy::OperationDeadline,
            ProviderFailure,
        ),
        context: C,
        operation: Op,
    ) -> rss_transactional_messaging::transaction::LocalTxAttempt<R, F::Error>
    where
        Op: for<'c> FnOnce(&'c mut C, &'c mut PgTransaction<'_>) -> BoxFuture<'c, Result<R, F>>
            + Send,
    {
        let (budget, mode) = options;
        let failure = Mutex::new(None);
        let attempt = runtime
            .local_tx_with_context(
                binding,
                budget,
                (audit_store, context, Some(operation), audit, &failure),
                |state, tx| {
                    Box::pin(async move {
                        let (audit_store, context, operation, audit, failure) = state;
                        if let Err(error) = audit_store.bind_in(tx).await {
                            return Err(Self::reject(F::from(error), failure, mode));
                        }
                        let f = operation.take().expect("one callback");
                        match f(context, tx).await {
                            Ok(v) => {
                                audit.mark_commit_started();
                                Ok(v)
                            }
                            Err(e) => Err(Self::reject(e, failure, mode)),
                        }
                    })
                },
            )
            .await;
        audit.observe_attempt(attempt).map_err(|_| {
            failure
                .into_inner()
                .expect("request result")
                .unwrap_or_else(|| Failure::Storage.into())
        })
    }
    /// Short preflight read/row-lock transaction. It must not persist business changes or audit facts.
    /// It deliberately does not advance the outer request's single mutation settlement state.
    pub async fn inspect<C: Send, R: Send, Op>(
        runtime: &PgRuntime,
        binding: ExecutionBinding,
        context: C,
        operation: Op,
    ) -> Result<R, F::Error>
    where
        Op: for<'c> FnOnce(&'c mut C, &'c mut PgTransaction<'_>) -> BoxFuture<'c, Result<R, F>>
            + Send,
    {
        Self::inspect_budget(runtime, binding, deadline(), context, operation).await
    }

    pub async fn inspect_budget<C: Send, R: Send, Op>(
        runtime: &PgRuntime,
        binding: ExecutionBinding,
        budget: rss_transactional_messaging::policy::OperationDeadline,
        context: C,
        operation: Op,
    ) -> Result<R, F::Error>
    where
        Op: for<'c> FnOnce(&'c mut C, &'c mut PgTransaction<'_>) -> BoxFuture<'c, Result<R, F>>
            + Send,
    {
        let failure = Mutex::new(None);
        let attempt = runtime
            .local_tx_with_context(
                binding,
                budget,
                (context, Some(operation), &failure),
                |state, tx| {
                    Box::pin(async move {
                        let (context, operation, failure) = state;
                        operation.take().expect("one preflight")(context, tx)
                            .await
                            .map_err(|e| Self::rejection(e, failure))
                    })
                },
            )
            .await;
        attempt.fold(
            Ok,
            |_| Err(Failure::Storage.into()),
            |_| {
                Err(failure
                    .into_inner()
                    .expect("preflight result")
                    .unwrap_or(Failure::Storage.into()))
            },
            |_| Err(Failure::RollbackFailed.into()),
            |_| Err(Failure::Storage.into()),
            |_| Err(Failure::Conflict.into()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    enum Fault {
        Provider(PgError),
        Business,
    }
    impl From<crate::Error> for Fault {
        fn from(_: crate::Error) -> Self {
            Self::Business
        }
    }
    impl CommandFault for Fault {
        type Error = Failure;
        fn into_rejection(self) -> Rejection<Failure> {
            match self {
                Self::Provider(e) => Rejection::Storage(e),
                Self::Business => Rejection::Request(Failure::Invariant),
            }
        }
    }
    #[test]
    fn request_invariant_is_preserved_without_authorizing_relay_dead_letter() {
        use rss_transactional_messaging::error::MessagingErrorKind as K;
        for kind in [K::Permanent, K::Invariant] {
            let error = || {
                Fault::Provider(match kind {
                    K::Permanent => PgError::InvalidScanBudget,
                    K::Invariant => PgError::OutboxIntegrity,
                    _ => unreachable!(),
                })
            };
            let request = Mutex::new(None);
            let original = Transaction::<Fault>::rejection(error(), &request);
            assert_eq!(original.kind(), kind);
            assert!(matches!(
                request.into_inner().unwrap(),
                Some(Failure::Invariant)
            ));
            let relay = Mutex::new(None);
            let original = Transaction::<Fault>::reject(error(), &relay, ProviderFailure::Relay);
            assert_eq!(original.kind(), kind);
            assert!(matches!(
                relay.into_inner().unwrap(),
                Some(Failure::Storage)
            ));
        }
        let business = Mutex::new(None);
        let _ = Transaction::<Fault>::reject(Fault::Business, &business, ProviderFailure::Relay);
        assert!(matches!(
            business.into_inner().unwrap(),
            Some(Failure::Invariant)
        ));
    }
}
