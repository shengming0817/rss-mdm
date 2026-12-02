//! Scope definitions, immutable sources/results, tasks and consumer checkpoints.
//! No connection, migration, commit or worker is created here.
use rss_mdm_scope::ScopeDefinition;
use rss_transactional_messaging_postgres::{PgError, PgRuntime, PgTransaction};
use std::sync::Arc;
use uuid::Uuid;

/// Expected coordinates for one atomic Scope object and channel publication.
/// This is an input, not proof that either owner has completed its work.
pub struct Publication {
    pub scope: Uuid,
    pub run: Uuid,
    pub definition_revision: u64,
    pub previous_resolution: Option<Uuid>,
}

/// Binding for a host-admitted Scope participant, not an authorization grant.
/// App supplies the initiating runtime; all provider methods must validate it
/// before SQL. Deployment verifies the configured login's storage access.
pub struct ScopeBinding {
    profile: rss_mdm_install_support::StorageProfile,
    runtime: Arc<PgRuntime>,
}
#[derive(Debug, thiserror::Error)]
pub enum BindingError {
    #[error("scope tenant mismatch")]
    TenantMismatch,
    #[error("scope not found")]
    Missing,
    #[error("scope changed")]
    Conflict,
    #[error("invalid scope input")]
    Invalid,
    #[error(transparent)]
    Storage(#[from] PgError),
}
impl ScopeBinding {
    pub fn profile(&self) -> rss_mdm_install_support::StorageProfile {
        self.profile
    }
    pub fn new(profile: rss_mdm_install_support::StorageProfile, runtime: Arc<PgRuntime>) -> Self {
        Self { profile, runtime }
    }
    /// Validate the actual runtime instance and tenant without acquiring a connection.
    pub fn validate_in(&self, tx: &PgTransaction<'_>) -> Result<(), BindingError> {
        self.runtime.validate_transaction(tx)?;
        Ok(())
    }
}

/// Scope-owned durable Group change acceptance and bounded fan-out.
pub const fn group_changes_sql(profile: rss_mdm_install_support::StorageProfile) -> &'static str {
    storage_profile::sql(profile).group_changes
}
/// One page locked until the original initiating transaction settles.
pub struct GroupChangePage {
    /// Original message identity, retained independently of other changes.
    pub event: String,
    /// Current active Scope references, in stable UUID order.
    pub scopes: Vec<Uuid>,
    /// Whether another bounded page remains.
    pub more: bool,
}
impl ScopeBinding {
    /// Accept a verified Group event in the RSS consumer's actual transaction.
    pub async fn accept_group_change_in(
        &self,
        tx: &mut PgTransaction<'_>,
        event: &str,
        group: Uuid,
    ) -> Result<(), BindingError> {
        let profile = self.profile();

        self.validate_in(tx)?;
        let tenant = tx.tenant_id().to_string();
        let event = event.to_owned();
        tx.with_connection(move |c| {
            Box::pin(async move {
                sqlx::query(crate::storage_profile::sql(profile).lib_accept_group_change_in_1)
                    .bind(tenant)
                    .bind(event)
                    .bind(group)
                    .execute(&mut *c)
                    .await?;
                sqlx::query("SELECT pg_notify('mdm_work','scopes')")
                    .execute(c)
                    .await?;
                Ok(())
            })
        })
        .await?;
        Ok(())
    }
    /// Lock one pending event and read at most 64 dependent Scopes.
    pub async fn group_change_page_in(
        &self,
        tx: &mut PgTransaction<'_>,
    ) -> Result<Option<GroupChangePage>, BindingError> {
        let profile = self.profile();

        self.validate_in(tx)?;
        let tenant = tx.tenant_id().to_string();
        let row = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    sqlx::query_as::<_, (String, Uuid, Option<Uuid>)>(
                        crate::storage_profile::sql(profile).lib_group_change_page_in_1,
                    )
                    .bind(tenant)
                    .fetch_optional(c)
                    .await
                })
            })
            .await?;
        let Some((event, group, cursor)) = row else {
            return Ok(None);
        };
        let tenant = tx.tenant_id().to_string();
        let mut scopes = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    sqlx::query_scalar::<_, Uuid>(
                        crate::storage_profile::sql(profile).lib_group_change_page_in_2,
                    )
                    .bind(tenant)
                    .bind(group)
                    .bind(cursor)
                    .fetch_all(c)
                    .await
                })
            })
            .await?;
        let more = scopes.len() > 64;
        scopes.truncate(64);
        Ok(Some(GroupChangePage {
            event,
            scopes,
            more,
        }))
    }
    /// Advance only after every Scope request in this page was persisted in this transaction.
    pub async fn complete_group_change_page_in(
        &self,
        tx: &mut PgTransaction<'_>,
        page: &GroupChangePage,
    ) -> Result<(), BindingError> {
        let profile = self.profile();

        self.validate_in(tx)?;
        let tenant = tx.tenant_id().to_string();
        let event = page.event.clone();
        let cursor = page.scopes.last().copied();
        let done = !page.more;
        tx.with_connection(move |c| {
            Box::pin(async move {
                sqlx::query(
                    crate::storage_profile::sql(profile).lib_complete_group_change_page_in_1,
                )
                .bind(tenant)
                .bind(event)
                .bind(cursor)
                .bind(done)
                .execute(c)
                .await?;
                Ok(())
            })
        })
        .await?;
        Ok(())
    }
}

/// Current Scope reference facts for a tenant-bound composable read ($1 is the tenant).
/// Coordinates are derived from the definition and published head without a mirror table.
pub const fn group_reference_facts_sql(
    profile: rss_mdm_install_support::StorageProfile,
) -> &'static str {
    storage_profile::sql(profile).group_reference_facts
}

/// Current Scope schema.
pub const fn install_sql(profile: rss_mdm_install_support::StorageProfile) -> &'static str {
    storage_profile::sql(profile).install
}
/// Scope references and privileges, installed after all owner schemas.
pub const fn relations_sql(profile: rss_mdm_install_support::StorageProfile) -> &'static str {
    storage_profile::sql(profile).relations
}

mod store;
pub use store::{Head, OwnedScope, Run, SourceMember, Task};

mod authority;
pub use authority::verify_authority;

/// Minimal frozen Scope facts consumed by the access role.
pub const ACCESS_CONTRACT: &str =
    crate::storage_profile::sql(rss_mdm_install_support::StorageProfile::Mdm).access_contract;
/// Scope tables and permissions consumed by each configured deployment connection.
pub enum DeploymentAccess {
    Reader { shared_writer: bool },
    Calculation,
    Configuration,
}

/// Verify facts, trusted functions and tenant isolation with the actual deployment login.
pub async fn verify_deployment(
    profile: rss_mdm_install_support::StorageProfile,
    connection: &mut sqlx::PgConnection,
    access: DeploymentAccess,
) -> Result<(), sqlx::Error> {
    verify_authority(profile, connection).await?;
    let sql = storage_profile::sql(profile);
    let (facts, writer, allow_projection_writes) = match access {
        DeploymentAccess::Reader { shared_writer } => (
            sqlx::query_scalar(sql.access_admission).bind(shared_writer),
            false,
            shared_writer,
        ),
        DeploymentAccess::Calculation => (sqlx::query_scalar(sql.admission), true, true),
        DeploymentAccess::Configuration => (
            sqlx::query_scalar(sql.configuration_admission),
            false,
            false,
        ),
    };
    let valid: bool = facts.fetch_one(&mut *connection).await?;
    if !valid {
        eprintln!("Scope facts grants or tenant policy rejected");
        return Err(sqlx::Error::Protocol(
            "Scope facts grants or tenant policy".into(),
        ));
    }
    let valid: bool = sqlx::query_scalar(sql.projection_admission)
        .bind(writer)
        .bind(allow_projection_writes)
        .fetch_one(connection)
        .await?;
    if !valid {
        eprintln!("Scope projection grants or tenant policy rejected");
        return Err(sqlx::Error::Protocol(
            "Scope projection grants or tenant policy".into(),
        ));
    }
    Ok(())
}

impl ScopeBinding {
    /// Existing target-reference members, before limitations/exclusions or channel eligibility.
    /// Used to distinguish a removed source object from an unavailable assignment.
    pub async fn target_members_in(
        &self,
        tx: &mut PgTransaction<'_>,
        scope: Uuid,
        objects: Vec<rss_mdm_agent_wire::ObjectRef>,
    ) -> Result<Vec<rss_mdm_agent_wire::ObjectRef>, BindingError> {
        let profile = self.profile();

        self.validate_in(tx)?;
        let tenant = tx.tenant_id().to_string();
        Ok(tx
            .with_connection(move |c| {
                Box::pin(async move {
                    sqlx::query_as::<_, (i16, Uuid)>(
                        crate::storage_profile::sql(profile).lib_target_members_in_1,
                    )
                    .bind(tenant)
                    .bind(scope)
                    .bind(objects.iter().map(|o| o.kind()).collect::<Vec<_>>())
                    .bind(objects.iter().map(|o| o.uuid()).collect::<Vec<_>>())
                    .fetch_all(c)
                    .await
                    .and_then(|rows| {
                        rows.into_iter()
                            .map(|(kind, id)| {
                                rss_mdm_agent_wire::ObjectRef::from_parts(kind, id)
                                    .map_err(|e| sqlx::Error::Decode(Box::new(e)))
                            })
                            .collect()
                    })
                })
            })
            .await?)
    }
}

pub use store::RelationWindow;

mod state;
pub use state::{admission_on, state_on};

/// Scope-owned channel projection schema and exact capability admission.
pub const fn projections_sql(profile: rss_mdm_install_support::StorageProfile) -> &'static str {
    storage_profile::sql(profile).projections
}
pub const fn projection_relations_sql(
    profile: rss_mdm_install_support::StorageProfile,
) -> &'static str {
    storage_profile::sql(profile).projection_relations
}
mod storage_profile;

/// Shared owner objects, combined by the host for complete schema admission.
pub const fn object_manifest(profile: rss_mdm_install_support::StorageProfile) -> &'static str {
    storage_profile::sql(profile).object_manifest
}
/// Exact access-role contract for this installation.
pub const fn access_contract(profile: rss_mdm_install_support::StorageProfile) -> &'static str {
    storage_profile::sql(profile).access_contract
}

mod operations;

/// Direct Group blockers, selected by the reverse source index before projecting roles.
pub const fn group_blocker_facts_sql(
    profile: rss_mdm_install_support::StorageProfile,
) -> &'static str {
    storage_profile::sql(profile).group_blocker_facts
}

pub use rss_mdm_scope::ScopeOwner;
