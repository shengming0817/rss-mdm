#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
//! Immutable Resource versions and lifecycle over the host-owned RSS transaction.
mod artifacts;
mod codec;
pub mod directory;
mod directory_projection;
pub use artifacts::{PROFILE_REFERENCE_FACTS_SQL, artifact_referenced_in, profile_references_in};

mod error;
mod event;
mod store;
pub use error::*;
pub use event::EVENT_SCHEMA;
pub use rss_mdm_resource as core;
pub use store::*;
/// Exact final schema migration. Execute only through the privileged host migrator after RSS messaging prerequisites.
pub const MIGRATION_SQL: &str = include_str!("../migrations/install.sql");

use rss_mdm_backend_postgres_support::{BackendKind, BackendStorage};
pub(crate) const STORAGE: BackendStorage = BackendStorage::new(BackendKind::Resource);

/// Public Outbox function permissions, installed after the immutable initial product schema.
pub const OUTBOX_MIGRATION_SQL: &str = include_str!("../migrations/outbox.sql");

pub use artifacts::{FieldMappingReference, FieldReferences};

mod operations;
pub use operations::{read_operation_in, record_operation_in, replay_operation_in};

/// Resource application schema; no Flow installation is required.
pub const APPLICATION_MIGRATION_SQL: &str = include_str!("../migrations/application.sql");
/// Closed effective role and receipt contract.
pub const APPLICATION_ADMISSION_SQL: &str = include_str!("application-admission.sql");
/// Check the application contract on the initiating tenant transaction.
pub async fn admit_application_in(
    tx: &mut rss_transactional_messaging_postgres::PgTransaction<'_>,
) -> Result<(), rss_transactional_messaging_postgres::PgError> {
    let valid = tx
        .with_connection(|c| {
            Box::pin(async move {
                sqlx::query_scalar::<_, bool>(APPLICATION_ADMISSION_SQL)
                    .fetch_one(c)
                    .await
            })
        })
        .await?;
    if !valid {
        return Err(STORAGE.fault("application::admission"));
    }
    Ok(())
}

/// Current installation permissions and objects of this owner.
pub const RELATIONS_SQL: &str = include_str!("../migrations/relations.sql");
