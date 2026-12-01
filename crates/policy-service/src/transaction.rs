//! Policy transaction settlement and locking.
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
    r.map_err(|_| Error::Unavailable(Failure::PolicyStorage).into())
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
pub fn rejection(error: Fault, failure: &Mutex<Option<Error>>) -> PgError {
    let (reason, db) = match error {
        Fault::Request(e) => (e, sqlx::Error::Protocol("request rejected".into()).into()),
        Fault::Storage(e) => {
            use rss_transactional_messaging::error::MessagingErrorKind;
            let reason = match e.kind() {
                MessagingErrorKind::Transient => Error::Unavailable(Failure::PolicyTransient),
                MessagingErrorKind::OwnershipLost | MessagingErrorKind::Conflict => Error::Conflict,
                MessagingErrorKind::Permanent | MessagingErrorKind::Invariant => {
                    Error::Unavailable(Failure::PolicyStorage)
                }
                _ => Error::Unavailable(Failure::PolicyStorage),
            };
            (reason, e)
        }
        Fault::Sql(e) => {
            let reason = if e
                .as_database_error()
                .and_then(|e| e.code())
                .is_some_and(|c| matches!(c.as_ref(), "40001" | "40P01" | "55P03"))
            {
                Error::Unavailable(Failure::PolicyTransient)
            } else {
                Error::Unavailable(Failure::PolicyStorage)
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
) -> std::result::Result<T, Error> {
    audit.observe_attempt(attempt).fold(
        Ok,
        |_| Err(Error::Unavailable(Failure::PolicyStorage)),
        |_| {
            Err(failure
                .into_inner()
                .expect("request result")
                .unwrap_or(Error::Unavailable(Failure::PolicyStorage)))
        },
        |_| Err(Error::RollbackFailed),
        |_| Err(Error::CommitUnknown),
        |_| Err(Error::Unavailable(Failure::PolicyStorage)),
    )
}
pub async fn run<C: Send, R: Send, F>(
    audit_store: &rss_mdm_audit_integration::AuditStore,
    runtime: &PgRuntime,
    binding: ExecutionBinding,
    audit: &RequestAudit,
    context: C,
    operation: F,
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
        deadline(),
        context,
        operation,
    )
    .await
}
pub async fn run_budget<C: Send, R: Send, F>(
    audit_store: &rss_mdm_audit_integration::AuditStore,
    runtime: &PgRuntime,
    binding: ExecutionBinding,
    audit: &RequestAudit,
    budget: rss_transactional_messaging::policy::OperationDeadline,
    context: C,
    operation: F,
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
            (audit_store, context, Some(operation), audit, &failure),
            |state, tx| {
                Box::pin(async move {
                    let (audit_store, context, operation, audit, failure) = state;
                    if let Err(error) = audit_store.bind_in(tx).await {
                        return Err(rejection(Error::from(error).into(), failure));
                    }
                    let f = operation.take().expect("one callback");
                    match f(context, tx).await {
                        Ok(v) => {
                            audit.mark_commit_started();
                            Ok(v)
                        }
                        Err(e) => Err(rejection(e, failure)),
                    }
                })
            },
        )
        .await;
    settle(attempt, audit, failure)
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

/// Short preflight read/row-lock transaction. It must not persist business changes or audit facts.
/// It deliberately does not advance the outer request's single mutation settlement state.
pub async fn inspect<C: Send, R: Send, F>(
    runtime: &PgRuntime,
    binding: ExecutionBinding,
    context: C,
    operation: F,
) -> std::result::Result<R, Error>
where
    F: for<'c> FnOnce(
            &'c mut C,
            &'c mut PgTransaction<'_>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<R>> + Send + 'c>,
        > + Send,
{
    inspect_budget(runtime, binding, deadline(), context, operation).await
}
pub async fn inspect_budget<C: Send, R: Send, F>(
    runtime: &PgRuntime,
    binding: ExecutionBinding,
    budget: rss_transactional_messaging::policy::OperationDeadline,
    context: C,
    operation: F,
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
                        .map_err(|e| rejection(e, failure))
                })
            },
        )
        .await;
    attempt.fold(
        Ok,
        |_| Err(Error::Unavailable(Failure::PolicyStorage)),
        |_| {
            Err(failure
                .into_inner()
                .expect("preflight result")
                .unwrap_or(Error::Unavailable(Failure::PolicyStorage)))
        },
        |_| Err(Error::RollbackFailed),
        |_| Err(Error::Unavailable(Failure::PolicyStorage)),
        |_| Err(Error::Unavailable(Failure::PolicyStorage)),
    )
}

impl From<rss_mdm_policy::Error> for Error {
    fn from(value: rss_mdm_policy::Error) -> Self {
        match value {
            rss_mdm_policy::Error::Malformed => Self::Malformed,
            rss_mdm_policy::Error::Conflict => Self::Conflict,
            rss_mdm_policy::Error::NotFound => Self::PolicyMissing,
        }
    }
}
impl From<rss_mdm_policy::Error> for Fault {
    fn from(value: rss_mdm_policy::Error) -> Self {
        Self::Request(value.into())
    }
}

impl From<rss_mdm_authorization_service::Error> for Fault {
    fn from(error: rss_mdm_authorization_service::Error) -> Self {
        Self::Request(error.into())
    }
}

impl From<rss_mdm_inventory_service::Error> for Fault {
    fn from(e: rss_mdm_inventory_service::Error) -> Self {
        Self::from(Error::from(e))
    }
}

impl From<rss_mdm_inventory_service::transaction::Fault> for Fault {
    fn from(e: rss_mdm_inventory_service::transaction::Fault) -> Self {
        use rss_mdm_inventory_service::transaction::Fault as I;
        match e {
            I::Request(e) => Self::Request(e.into()),
            I::Storage(e) => Self::Storage(e),
            I::Sql(e) => Self::Sql(e),
        }
    }
}

use rss_mdm_software_service::catalog;
impl From<catalog::Error> for Fault {
    fn from(e: catalog::Error) -> Self {
        match e {
            catalog::Error::Storage(e) => Self::Storage(e),
            catalog::Error::Sql(e) => Self::Sql(e),
            catalog::Error::Audit(e) => Self::from(e),
            catalog::Error::Fact(e) => Self::from(e),
            catalog::Error::Input => Error::Malformed.into(),
            catalog::Error::Capacity => Error::Unavailable(crate::Failure::Capacity).into(),
            catalog::Error::Unsupported => Error::Unsupported.into(),
            catalog::Error::Dependency => Error::Forbidden.into(),
            catalog::Error::Conflict => Error::Conflict.into(),
            catalog::Error::NotAdmitted => Error::Forbidden.into(),
            catalog::Error::Missing => Error::ResourceMissing.into(),
            catalog::Error::Integrity => {
                Error::Unavailable(crate::Failure::SoftwareIntegrity).into()
            }
            catalog::Error::Content => Error::Unavailable(crate::Failure::SoftwareIntegrity).into(),
        }
    }
}

impl From<rss_mdm_scope_postgres::BindingError> for Fault {
    fn from(e: rss_mdm_scope_postgres::BindingError) -> Self {
        use rss_mdm_scope_postgres::BindingError as E;
        match e {
            E::Storage(e) => Self::Storage(e),
            E::TenantMismatch => Error::Forbidden.into(),
            E::Missing => Error::NotFound.into(),
            E::Invalid => Error::Malformed.into(),
            E::Conflict => Error::Conflict.into(),
        }
    }
}
impl From<rss_mdm_policy_postgres::directory::Error> for Fault {
    fn from(e: rss_mdm_policy_postgres::directory::Error) -> Self {
        match e {
            rss_mdm_policy_postgres::directory::Error::Storage(e) => Self::Storage(e),
            rss_mdm_policy_postgres::directory::Error::Query(e) => crate::query_error(e).into(),
        }
    }
}

impl From<rss_mdm_scope_service::channels::SourceError> for Fault {
    fn from(e: rss_mdm_scope_service::channels::SourceError) -> Self {
        use rss_mdm_scope_service::channels::SourceError as S;
        match e {
            S::Unsupported => Error::Unsupported.into(),
            S::Missing => Error::NotFound.into(),
            S::Capacity => Error::Unavailable(Failure::Capacity).into(),
            S::Conflict => Error::Conflict.into(),
            S::Invariant => Error::Unavailable(Failure::PolicyStorage).into(),
            S::Storage(e) => Self::Sql(e),
        }
    }
}
impl From<rss_mdm_scope_service::channels::SourceError> for Error {
    fn from(e: rss_mdm_scope_service::channels::SourceError) -> Self {
        match Fault::from(e) {
            Fault::Request(e) => e,
            Fault::Sql(_) | Fault::Storage(_) => Self::Unavailable(Failure::PolicyStorage),
        }
    }
}

impl From<rss_mdm_registration_service::command_authority::CommandAuthorityError> for Fault {
    fn from(e: rss_mdm_registration_service::command_authority::CommandAuthorityError) -> Self {
        use rss_mdm_registration_service::command_authority::CommandAuthorityError as E;
        match e {
            E::Storage(e) => Self::Storage(e),
            E::Sql(e) => Self::Sql(e),
            E::Registration(e) => Error::from(e).into(),
            E::Conflict => Error::Conflict.into(),
        }
    }
}

impl From<rss_mdm_registration_service::Error> for Fault {
    fn from(e: rss_mdm_registration_service::Error) -> Self {
        Self::Request(e.into())
    }
}
impl From<rss_mdm_device_service::Error> for Fault {
    fn from(e: rss_mdm_device_service::Error) -> Self {
        Self::Request(e.into())
    }
}

impl From<rss_mdm_content_service::Error> for Fault {
    fn from(e: rss_mdm_content_service::Error) -> Self {
        Self::Request(e.into())
    }
}

impl From<rss_mdm_scope_service::window::Error> for Fault {
    fn from(e: rss_mdm_scope_service::window::Error) -> Self {
        Self::Request(e.into())
    }
}

impl From<rss_mdm_script_service::Error> for Fault {
    fn from(e: rss_mdm_script_service::Error) -> Self {
        Self::Request(e.into())
    }
}
impl From<rss_mdm_script_service::transaction::Fault> for Fault {
    fn from(e: rss_mdm_script_service::transaction::Fault) -> Self {
        use rss_mdm_script_service::transaction::Fault as S;
        match e {
            S::Request(e) => Self::Request(e.into()),
            S::Storage(e) => Self::Storage(e),
            S::Sql(e) => Self::Sql(e),
        }
    }
}

impl From<rss_mdm_recovery_credentials::tasks::transaction::Fault> for Fault {
    fn from(e: rss_mdm_recovery_credentials::tasks::transaction::Fault) -> Self {
        use rss_mdm_recovery_credentials::tasks::{Error as E, transaction::Fault as F};
        match e {
            F::Sql(e) => Self::Sql(e),
            F::Storage(e) => Self::Storage(e),
            F::Request(e) => Self::Request(match e {
                E::Malformed => Error::Malformed,
                E::Unauthorized => Error::Unauthorized,
                E::Forbidden => Error::Forbidden,
                E::Conflict => Error::Conflict,
                E::NotFound => Error::NotFound,
                E::Unsupported => Error::Unsupported,
                E::CommitUnknown => Error::CommitUnknown,
                E::RollbackFailed => Error::RollbackFailed,
                E::Audit(e) => Error::from(e.as_ref()),
                E::Invariant => Error::Unavailable(crate::Failure::PreparationContract),
                E::Unavailable => Error::Unavailable(crate::Failure::Database),
            }),
        }
    }
}

impl From<rss_mdm_scope_service::transaction::Fault> for Fault {
    fn from(e: rss_mdm_scope_service::transaction::Fault) -> Self {
        use rss_mdm_scope_service::transaction::Fault as S;
        match e {
            S::Request(e) => Self::Request(e.into()),
            S::Storage(e) => Self::Storage(e),
            S::Sql(e) => Self::Sql(e),
        }
    }
}

impl From<rss_mdm_software_service::deployment::transaction::Fault> for Fault {
    fn from(e: rss_mdm_software_service::deployment::transaction::Fault) -> Self {
        match e {
            rss_mdm_software_service::deployment::transaction::Fault::Request(e) => {
                Fault::Request(e.into())
            }
            rss_mdm_software_service::deployment::transaction::Fault::Storage(e) => {
                Fault::Storage(e)
            }
            rss_mdm_software_service::deployment::transaction::Fault::Sql(e) => Fault::Sql(e),
        }
    }
}

impl From<rss_mdm_registration_service::enrollment::tasks::transaction::Fault> for Fault {
    fn from(e: rss_mdm_registration_service::enrollment::tasks::transaction::Fault) -> Self {
        use rss_mdm_registration_service::enrollment::tasks::transaction::Fault as F;
        match e {
            F::Storage(e) => Fault::Storage(e),
            F::Sql(e) => Fault::Sql(e),
            F::Request(e) => Fault::Request(e.into()),
        }
    }
}

impl From<rss_mdm_device_service::control::transaction::Fault> for Fault {
    fn from(e: rss_mdm_device_service::control::transaction::Fault) -> Self {
        match e {
            rss_mdm_device_service::control::transaction::Fault::Request(e) => {
                Fault::Request(e.into())
            }
            rss_mdm_device_service::control::transaction::Fault::Storage(e) => Fault::Storage(e),
            rss_mdm_device_service::control::transaction::Fault::Sql(e) => Fault::Sql(e),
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
            shared::Failure::Storage => Self::Unavailable(Failure::PolicyStorage),
            shared::Failure::Invariant => Self::Unavailable(Failure::PolicyStorage),
            shared::Failure::Conflict => Self::Conflict,
            shared::Failure::CommitUnknown => Self::CommitUnknown,
            shared::Failure::RollbackFailed => Self::RollbackFailed,
        }
    }
}
