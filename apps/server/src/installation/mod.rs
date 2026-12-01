//! Product deployment and complete tenant provisioning. No generic workflow or configuration store.
//! ref: sqlx v0.9.0 sqlx-core/src/transaction.rs; Rust std/fs File::try_lock.
#[cfg(unix)]
mod application;
#[cfg(unix)]
pub mod backup;
#[cfg(unix)]
pub mod configure;
#[cfg(unix)]
pub mod content_storage;
#[cfg(unix)]
pub mod default_telemetry;
pub mod host;
#[cfg(unix)]
pub mod install;
#[cfg(unix)]
use rss_mdm_install_support::maintenance::journal as local;
#[cfg(unix)]
mod postgres;
#[cfg(all(test, unix))]
pub(crate) use postgres::connection_budget;
#[cfg(unix)]
pub mod protection;
#[cfg(unix)]
pub mod providers;
pub mod public_configuration;
#[cfg(unix)]
pub mod runtime_files;
#[cfg(unix)]
use rss_mdm_install_support::maintenance::snapshot_tree;
pub use rss_mdm_install_support::maintenance::{Error, Result};

#[cfg(unix)]
fn capacity_error(issue: crate::ConfigIssue) -> Error {
    match issue {
        crate::ConfigIssue::MinimumCapacity { field, minimum } => {
            Error::MinimumCapacity { field, minimum }
        }
        crate::ConfigIssue::ExternalCapacity(field) => Error::Capacity(field),
        _ => Error::Input,
    }
}
