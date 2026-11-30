//! Host transaction settlement for execution and action-plan requests.
use crate::{Error, Failure};
use rss_transactional_messaging::fence::ExecutionBinding;
use rss_transactional_messaging_postgres::{PgError, PgRuntime, PgTransaction};
use std::{sync::Mutex, time::Duration};
#[derive(Debug, thiserror::Error)]
pub enum Fault {
    #[error(transparent)]
    Request(#[from] Error),
    #[error(transparent)]
    Storage(#[from] PgError),
    #[error(transparent)]
    Sql(#[from] sqlx::Error),
}
pub type Result<T> = std::result::Result<T, Fault>;
pub fn checked_input<T>(value: std::result::Result<T, impl std::fmt::Debug>) -> Result<T> {
    value.map_err(|_| Error::Malformed.into())
}
pub fn stored<T>(r: std::result::Result<T, impl std::fmt::Debug>) -> Result<T> {
    r.map_err(|_| Error::Unavailable(Failure::PlanningStorage).into())
}
pub fn checked<T>(r: std::result::Result<T, impl std::fmt::Debug>) -> Result<T> {
    r.map_err(|_| Error::Conflict.into())
}
pub fn json(v: &impl serde::Serialize) -> Result<Value> {
    checked_input(serde_json::to_value(v))
}
pub fn deadline() -> rss_transactional_messaging::policy::OperationDeadline {
    rss_transactional_messaging::policy::OperationDeadline::from_remaining(Duration::from_secs(6))
}
pub fn rejection(error: Fault, failure: &Mutex<Option<Error>>, owner: TransactionOwner) -> PgError {
    let (reason, db) = match error {
        Fault::Request(e) => {
            let e = match e {
                Error::Unavailable(Failure::PlanningStorage) => Error::Unavailable(owner.failure()),
                other => other,
            };
            (e, sqlx::Error::Protocol("request rejected".into()).into())
        }
        Fault::Storage(e) => {
            use rss_transactional_messaging::error::MessagingErrorKind;
            let reason = match e.kind() {
                MessagingErrorKind::OwnershipLost | MessagingErrorKind::Conflict => Error::Conflict,
                MessagingErrorKind::Permanent | MessagingErrorKind::Invariant => {
                    Error::Unavailable(owner.invariant())
                }
                _ => Error::Unavailable(owner.failure()),
            };
            (reason, e)
        }
        Fault::Sql(e) => {
            let reason = if e
                .as_database_error()
                .and_then(|e| e.code())
                .is_some_and(|c| c == "40001" || c == "40P01")
            {
                Error::Conflict
            } else {
                Error::Unavailable(owner.failure())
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
    failure: Mutex<Option<Error>>,
    owner: TransactionOwner,
) -> std::result::Result<T, Error> {
    audit.observe_attempt(attempt).fold(
        Ok,
        |_| Err(Error::Unavailable(owner.failure())),
        |_| {
            Err(failure
                .into_inner()
                .expect("request result")
                .unwrap_or(Error::Unavailable(owner.failure())))
        },
        |_| Err(Error::RollbackFailed),
        |_| Err(Error::CommitUnknown),
        |_| Err(Error::Unavailable(owner.failure())),
    )
}
#[allow(
    clippy::too_many_arguments,
    reason = "transaction context retains owner, deadline and complete message partition declaration"
)]
pub async fn run<C: Send, R: Send, F>(
    audit_store: &rss_mdm_audit_integration::AuditStore,
    runtime: &PgRuntime,
    binding: ExecutionBinding,
    audit: &RequestAudit,
    context: C,
    operation: F,
    owner: TransactionOwner,
) -> std::result::Result<R, Error>
where
    F: for<'c> FnOnce(
            &'c mut C,
            &'c mut PgTransaction<'_>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<R>> + Send + 'c>,
        > + Send,
{
    run_budget(
        audit_store,
        runtime,
        binding,
        audit,
        context,
        operation,
        owner,
        deadline(),
    )
    .await
}

/// Reuse the request cutoff after a committed-input read, without extending its lifetime.
#[allow(
    clippy::too_many_arguments,
    reason = "same transaction owner with an explicit preflight cutoff"
)]
pub async fn run_budget<C: Send, R: Send, F>(
    audit_store: &rss_mdm_audit_integration::AuditStore,
    runtime: &PgRuntime,
    binding: ExecutionBinding,
    audit: &RequestAudit,
    context: C,
    operation: F,
    owner: TransactionOwner,
    cutoff: rss_transactional_messaging::policy::OperationDeadline,
) -> std::result::Result<R, Error>
where
    F: for<'c> FnOnce(
            &'c mut C,
            &'c mut PgTransaction<'_>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<R>> + Send + 'c>,
        > + Send,
{
    let failure = Mutex::new(None);
    let attempt = runtime
        .local_tx_with_context(
            binding,
            cutoff,
            (audit_store, context, Some(operation), audit, &failure),
            |state, tx| {
                Box::pin(async move {
                    let (audit_store, context, operation, audit, failure) = state;
                    if let Err(error) = audit_store.bind_in(tx).await {
                        return Err(rejection(Error::from(error).into(), failure, owner));
                    }
                    let f = operation.take().expect("one callback");
                    match f(context, tx).await {
                        Ok(v) => {
                            audit.mark_commit_started();
                            Ok(v)
                        }
                        Err(e) => Err(rejection(e, failure, owner)),
                    }
                })
            },
        )
        .await;
    settle(attempt, audit, failure, owner)
}
impl From<crate::authorization::error::AuthorizationError> for Fault {
    fn from(error: crate::authorization::error::AuthorizationError) -> Self {
        Error::from(error).into()
    }
}

use rss_mdm_audit_integration::RequestAudit;

impl From<rss_mdm_audit_integration::Error> for Fault {
    fn from(error: rss_mdm_audit_integration::Error) -> Self {
        Self::Request(error.into())
    }
}
impl From<rss_mdm_audit_integration::InvalidFact> for Fault {
    fn from(error: rss_mdm_audit_integration::InvalidFact) -> Self {
        Self::Request(rss_mdm_audit_integration::Error::Fact(error).into())
    }
}

use sha2::{Digest, Sha256};
pub fn fingerprint(value: &impl serde::Serialize) -> Result<Vec<u8>> {
    Ok(Sha256::digest(checked_input(serde_json::to_vec(value))?).to_vec())
}

use serde_json::Value;
#[derive(Clone, Copy)]
pub enum TransactionOwner {
    Assets,
    Collections,
}
impl TransactionOwner {
    fn failure(self) -> Failure {
        match self {
            Self::Assets => Failure::AssetsStorage,
            Self::Collections => Failure::CollectionQuery,
        }
    }
    fn invariant(self) -> Failure {
        self.failure()
    }
}
impl From<crate::device::DeviceError> for Fault {
    fn from(error: crate::device::DeviceError) -> Self {
        Error::from(error).into()
    }
}
/// Short preflight read/row-lock transaction. It must not persist business changes or audit facts.
/// It deliberately does not advance the outer request's single mutation settlement state.
pub fn inspect<'a, C: Send + 'a, R: Send + 'a, F>(
    runtime: &'a PgRuntime,
    binding: ExecutionBinding,
    context: C,
    operation: F,
    owner: TransactionOwner,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::result::Result<R, Error>> + Send + 'a>>
where
    F: for<'c> FnOnce(
            &'c mut C,
            &'c mut PgTransaction<'_>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<R>> + Send + 'c>,
        > + Send
        + 'a,
{
    Box::pin(inspect_budget(
        runtime,
        binding,
        deadline(),
        context,
        operation,
        owner,
    ))
}

pub(crate) async fn inspect_budget<C: Send, R: Send, F>(
    runtime: &PgRuntime,
    binding: ExecutionBinding,
    budget: rss_transactional_messaging::policy::OperationDeadline,
    context: C,
    operation: F,
    owner: TransactionOwner,
) -> std::result::Result<R, Error>
where
    F: for<'c> FnOnce(
            &'c mut C,
            &'c mut PgTransaction<'_>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<R>> + Send + 'c>,
        > + Send,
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
                        .map_err(|e| rejection(e, failure, owner))
                })
            },
        )
        .await;
    attempt.fold(
        Ok,
        |_| Err(Error::Unavailable(owner.failure())),
        |_| {
            Err(failure
                .into_inner()
                .expect("preflight result")
                .unwrap_or(Error::Unavailable(owner.failure())))
        },
        |_| Err(Error::RollbackFailed),
        |_| Err(Error::Unavailable(owner.failure())),
        |_| Err(Error::Unavailable(owner.failure())),
    )
}

impl From<rss_mdm_authorization_service::Error> for Fault {
    fn from(e: rss_mdm_authorization_service::Error) -> Self {
        Self::Request(e.into())
    }
}
impl From<rss_mdm_registration_service::Error> for Fault {
    fn from(e: rss_mdm_registration_service::Error) -> Self {
        Self::Request(e.into())
    }
}

/// Re-read authorization inside the transaction before binding a directory continuation.
pub async fn query_authority(
    tx: &mut PgTransaction<'_>,
    p: &crate::authorization::context::AuthorizedPrincipal,
) -> Result<crate::authorization::Snapshot> {
    query_authority_with_lock(tx, p, AuthorityLock::Exclusive).await
}

pub(crate) enum AuthorityLock {
    Shared,
    Exclusive,
}

pub(crate) async fn query_authority_with_lock(
    tx: &mut PgTransaction<'_>,
    p: &crate::authorization::context::AuthorizedPrincipal,
    lock: AuthorityLock,
) -> Result<crate::authorization::Snapshot> {
    let binding = p.tenant_id().to_owned();
    let instance = p.instance_id().to_owned();
    if binding != tx.tenant_id().to_string() {
        return Err(Error::Forbidden.into());
    }
    let snapshot = tx
        .with_connection(move |c| {
            Box::pin(async move {
                let profile = rss_mdm_install_support::StorageProfile::Mdm;
                match lock {
                    AuthorityLock::Shared => {
                        crate::authorization::lock_shared_on(profile, c, &binding, &instance).await
                    }
                    AuthorityLock::Exclusive => {
                        crate::authorization::lock_on(profile, c, &binding, &instance).await
                    }
                }
                .map_err(|_| sqlx::Error::Protocol("authorization lock".into()))?;
                Ok(crate::authorization::snapshot_on(profile, c, &binding, &instance).await)
            })
        })
        .await??;
    Ok(snapshot)
}

impl From<rss_mdm_task_state::Error> for Fault {
    fn from(e: rss_mdm_task_state::Error) -> Self {
        match e {
            rss_mdm_task_state::Error::Malformed => Error::Malformed.into(),
            rss_mdm_task_state::Error::Conflict => Error::Conflict.into(),
        }
    }
}
impl From<rss_mdm_policy::Error> for Fault {
    fn from(e: rss_mdm_policy::Error) -> Self {
        match e {
            rss_mdm_policy::Error::Malformed => Error::Malformed.into(),
            rss_mdm_policy::Error::Conflict => Error::Conflict.into(),
            rss_mdm_policy::Error::NotFound => Error::NotFound.into(),
        }
    }
}

// Relay consumes the canonical transaction attempt; request entry points keep their wire mapping.
use rss_mdm_audit_integration::command_transaction as shared;
impl shared::CommandFault for Fault {
    type Error = Error;
    fn into_rejection(self) -> shared::Rejection<Error> {
        match self {
            Self::Request(error) => shared::Rejection::Request(error),
            Self::Storage(error) => shared::Rejection::Storage(error),
            Self::Sql(error) => shared::Rejection::Sql(error),
        }
    }
}
impl From<shared::Failure> for Error {
    fn from(error: shared::Failure) -> Self {
        match error {
            shared::Failure::Storage => Self::Unavailable(Failure::CollectionQuery),
            shared::Failure::Invariant => Self::Unavailable(Failure::CollectionQuery),
            shared::Failure::Conflict => Self::Conflict,
            shared::Failure::CommitUnknown => Self::CommitUnknown,
            shared::Failure::RollbackFailed => Self::RollbackFailed,
        }
    }
}
