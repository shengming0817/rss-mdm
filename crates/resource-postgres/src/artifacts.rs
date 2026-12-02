//! Content cleanup queries a Resource-owned index, never an upload-history approximation.
use crate::{STORAGE, core::*};
use rss_transactional_messaging_postgres::{PgError, PgTransaction};
use std::collections::BTreeSet;
pub(crate) async fn insert(tx: &mut PgTransaction<'_>, version: &Version) -> Result<(), PgError> {
    let mut artifacts = BTreeSet::new();
    let mut fields = BTreeSet::new();
    let mut templates = BTreeSet::new();
    for variant in version.variants() {
        if let Declaration::Script { definition, .. } = variant.declaration()
            && let ScriptPurpose::Collection { mappings, .. } = &definition.spec().purpose
        {
            fields.extend(mappings.keys().cloned());
        }
        if let Declaration::NativeCollection { definition, .. } = variant.declaration() {
            fields.extend(definition.spec().mappings.keys().cloned());
        }
        if let Declaration::AgentCollection { definition, .. } = variant.declaration() {
            fields.extend(definition.spec().mappings.keys().cloned());
        }
        if let Declaration::TelemetryProfile { definition, .. } = variant.declaration() {
            fields.extend(
                definition
                    .spec()
                    .fields
                    .iter()
                    .map(|f| f.key.as_str().to_owned()),
            );
            templates.insert((
                definition.spec().template.resource.clone(),
                definition.spec().template.version.clone(),
            ));
        }
        match variant.declaration() {
            Declaration::Software { definition } => {
                for artifact in definition.materials() {
                    artifacts.insert((artifact.sha256, artifact.length));
                }
            }
            other => {
                let a = other.artifact();
                artifacts.insert((a.digest().bytes(), a.length()));
            }
        }
    }
    let telemetry = !templates.is_empty();
    for (target, target_version) in templates {
        let tenant = tx.tenant_id().to_string();
        let owner = version.resource().as_str().to_owned();
        let version = version.label().as_str().to_owned();
        tx.with_connection(move |c| {
            Box::pin(async move {
                sqlx::query(
                    "INSERT INTO mdm_resource.profile_refs VALUES($1::uuid,$2,$3,$4,$5,false)",
                )
                .bind(tenant)
                .bind(owner)
                .bind(version)
                .bind(target)
                .bind(target_version)
                .execute(c)
                .await?;
                Ok(())
            })
        })
        .await?;
    }
    for (sha256, length) in artifacts {
        lock(tx, Digest::from_bytes(sha256)).await?;
        let tenant = tx.tenant_id().to_string();
        let owner = version.resource().as_str().to_owned();
        let label = version.label().as_str().to_owned();
        let length = i64::try_from(length).map_err(|_| STORAGE.fault("artifacts::length"))?;
        tx.with_connection(move |c| {
            Box::pin(async move {
                sqlx::query(
                    "INSERT INTO mdm_resource.artifact_refs VALUES($1::uuid,$2,$3,$4,$5,false)",
                )
                .bind(tenant)
                .bind(owner)
                .bind(label)
                .bind(sha256.to_vec())
                .bind(length)
                .execute(c)
                .await?;
                Ok(())
            })
        })
        .await?;
    }
    let tenant = tx.tenant_id().to_string();
    let owner = version.resource().as_str().to_owned();
    let version = version.label().as_str().to_owned();
    tx.with_connection(move|c|Box::pin(async move {
        sqlx::query("INSERT INTO mdm_resource.field_refs SELECT $1::uuid,$2,$3,f,false,$5 FROM unnest($4::text[]) f").bind(tenant).bind(owner).bind(version).bind(fields.into_iter().collect::<Vec<_>>()).bind(telemetry).execute(c).await?;Ok(())
    })).await?;
    Ok(())
}
pub(crate) async fn archive(
    tx: &mut PgTransaction<'_>,
    owner: &Id,
    version: &Id,
) -> Result<(), PgError> {
    let tenant = tx.tenant_id().to_string();
    let profile_owner = owner.as_str().to_owned();
    let profile_version = version.as_str().to_owned();
    tx.with_connection(move |c| Box::pin(async move {
        sqlx::query("UPDATE mdm_resource.profile_refs SET archived=true WHERE tenant_id=$1::uuid AND owner=$2 AND version=$3")
            .bind(tenant).bind(profile_owner).bind(profile_version).execute(c).await?;
        Ok(())
    })).await?;
    let tenant = tx.tenant_id().to_string();
    let owner = owner.as_str().to_owned();
    let version = version.as_str().to_owned();
    tx.with_connection(move|c|Box::pin(async move{sqlx::query("UPDATE mdm_resource.field_refs SET archived=true WHERE tenant_id=$1::uuid AND owner=$2 AND version=$3").bind(&tenant).bind(&owner).bind(&version).execute(&mut *c).await?;sqlx::query("UPDATE mdm_resource.artifact_refs SET archived=true WHERE tenant_id=$1::uuid AND owner=$2 AND version=$3").bind(tenant).bind(owner).bind(version).execute(c).await?;Ok(())})).await?;
    Ok(())
}
async fn lock(tx: &mut PgTransaction<'_>, digest: Digest) -> Result<(), PgError> {
    let key: String = digest
        .bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    STORAGE.lock(tx, "artifact", &key).await
}
/// True while any non-archived resource version in the borrowed tenant references these bytes.
/// Acquires the same tenant/digest transaction lock as reference insertion. The host must
/// retain this transaction through final file removal and exclude live file readers/writers. Resource archival
/// continues to require the complete external approval/publication/execution reference check.
pub async fn artifact_referenced_in(
    tx: &mut PgTransaction<'_>,
    digest: Digest,
) -> Result<bool, PgError> {
    lock(tx, digest).await?;
    let tenant = tx.tenant_id().to_string();
    tx.with_connection(move|c|Box::pin(async move{sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mdm_resource.artifact_refs WHERE tenant_id=$1::uuid AND sha256=$2 AND NOT archived)").bind(tenant).bind(digest.bytes().to_vec()).fetch_one(c).await})).await
}

/// Active profiles that prevent archival of an exact collection template.
pub async fn profile_references_in(
    tx: &mut PgTransaction<'_>,
    resource: &str,
    version: &str,
) -> Result<u64, PgError> {
    let tenant = tx.tenant_id().to_string();
    let resource = resource.to_owned();
    let version = version.to_owned();
    let count: i64 = tx
        .with_connection(move |c| {
            Box::pin(async move {
                sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "SELECT count(*) FROM ({PROFILE_REFERENCE_FACTS_SQL}) facts"
                )))
                .bind(tenant)
                .bind(resource)
                .bind(version)
                .fetch_one(c)
                .await
            })
        })
        .await?;
    u64::try_from(count).map_err(|_| STORAGE.fault("profile_refs::count"))
}

/// One exact mapping and the authoritative lifecycle of its immutable version.
pub struct FieldMappingReference {
    /// Resource identity.
    pub resource: String,
    /// Immutable version label.
    pub version: String,
    /// Whether this mapping belongs to telemetry.
    pub telemetry: bool,
    /// Current version lifecycle.
    pub state: State,
}
/// Narrow Resource reference reader. It cannot cross runtime or tenant boundaries.
pub struct FieldReferences {
    runtime: std::sync::Arc<rss_transactional_messaging_postgres::PgRuntime>,
    tenant: rss_request_context::TenantId,
}
impl FieldReferences {
    /// Bind the reader once to the consumer's original transaction authority.
    pub fn bind(
        runtime: std::sync::Arc<rss_transactional_messaging_postgres::PgRuntime>,
        tenant: rss_request_context::TenantId,
    ) -> Self {
        Self { runtime, tenant }
    }
    fn check(&self, tx: &PgTransaction<'_>) -> Result<(), PgError> {
        self.runtime.validate_transaction(tx)?;
        if tx.tenant_id() != self.tenant {
            return Err(STORAGE.fault("field_refs::tenant"));
        }
        Ok(())
    }
    /// Whether a live mapping blocks field retirement in this original transaction.
    pub async fn used_in(&self, tx: &mut PgTransaction<'_>, field: &str) -> Result<bool, PgError> {
        self.check(tx)?;
        let tenant = self.tenant.to_string();
        let field = field.to_owned();
        tx.with_connection(move |c| {
            Box::pin(async move {
                sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "SELECT EXISTS(SELECT FROM ({FIELD_REFERENCE_FACTS_SQL}) facts)"
                )))
                .bind(tenant)
                .bind(field)
                .fetch_one(c)
                .await
            })
        })
        .await
    }

    /// Bounded keyset page of exact field references; lifecycle is read from the resource owner.
    pub async fn blockers_in(
        &self,
        tx: &mut PgTransaction<'_>,
        field: &str,
        after: Option<(String, String)>,
        limit: u16,
    ) -> Result<Vec<FieldMappingReference>, PgError> {
        use sqlx::Row;
        self.check(tx)?;
        if !(1..=rss_mdm_query::MAX_PAGE_LIMIT + 1).contains(&limit) {
            return Err(STORAGE.fault("field_refs::limit"));
        }
        let tenant = self.tenant;
        let field = field.to_owned();
        let (owner, version) = after.unwrap_or_default();
        let rows: Vec<(String,String,bool)> = tx.with_connection(move |c| Box::pin(async move {
        sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT owner,version,telemetry FROM ({FIELD_REFERENCE_FACTS_SQL}) facts WHERE (owner COLLATE \"C\",version COLLATE \"C\")>($3,$4) ORDER BY owner COLLATE \"C\",version COLLATE \"C\" LIMIT $5")))
            .bind(tenant.to_string()).bind(field).bind(owner).bind(version).bind(i64::from(limit)).fetch_all(c).await
    })).await?;
        let owners: Vec<_> = rows
            .iter()
            .map(|r| r.0.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        // Read each canonical header once, without lifecycle/advisory locks or immutable materials.
        // SQL bounds the total transferred documents; over-budget pages fail instead of truncating.
        let headers = tx.with_connection(move |c| Box::pin(async move {
        sqlx::query("SELECT id,revision,digest,CASE WHEN sum(octet_length(document)) OVER () <= $3 THEN document ELSE NULL END AS document FROM mdm_resource.aggregates WHERE tenant_id=$1::uuid AND id=ANY($2)")
            .bind(tenant.to_string()).bind(owners).bind(rss_mdm_backend_postgres_support::MAX_DOCUMENT as i64).fetch_all(c).await
    })).await?;
        let mut states = std::collections::BTreeMap::new();
        for row in headers {
            let owner: String = row.try_get("id")?;
            let bytes = STORAGE.checked(row.try_get("document")?, row.try_get("digest")?)?;
            states.insert(
                owner.clone(),
                crate::codec::header_states(&bytes, tenant, &owner, row.try_get("revision")?)?,
            );
        }
        rows.into_iter()
            .map(|(owner, version, telemetry)| {
                let key = crate::error::decode_domain("field_refs::version", Id::new(&version))?;
                let state = *states
                    .get(&owner)
                    .and_then(|s| s.get(&key))
                    .ok_or_else(|| STORAGE.fault("field_refs::header"))?;
                Ok(FieldMappingReference {
                    resource: owner,
                    version,
                    telemetry,
                    state,
                })
            })
            .collect()
    }
}

/// Exact live template references; archived profile versions no longer block.
pub const PROFILE_REFERENCE_FACTS_SQL: &str = "SELECT owner AS id,version FROM mdm_resource.profile_refs WHERE tenant_id=$1::uuid AND target=$2 AND target_version=$3 AND NOT archived";

/// One canonical exact-field predicate for retirement and bounded blocker reads.
const FIELD_REFERENCE_FACTS_SQL: &str = "SELECT owner,version,telemetry FROM mdm_resource.field_refs WHERE tenant_id=$1::uuid AND field=$2 AND NOT archived";

/// Check the bounded field-reference reader's effective permissions at deployment.
/// A combined writer may update the archive flag on a reference; its identity is immutable.
pub async fn verify_field_reference_access(
    c: &mut sqlx::PgConnection,
    shared_or_writer: bool,
) -> Result<(), sqlx::Error> {
    let valid = sqlx::query_scalar::<_, bool>(r"
WITH execution_roles AS (
 SELECT oid FROM pg_roles WHERE rolname=current_user OR pg_has_role(session_user,oid,'SET')
), reachable AS (
 SELECT r.* FROM pg_roles r WHERE EXISTS(SELECT FROM execution_roles e WHERE pg_has_role(e.oid,r.oid,'USAGE'))
)
SELECT has_schema_privilege(current_user,'mdm_resource','USAGE')
 AND has_table_privilege(current_user,'mdm_resource.aggregates','SELECT')
 AND has_table_privilege(current_user,'mdm_resource.field_refs','SELECT')
 -- Additional restrictive reads can hide live blockers even under a valid tenant policy.
 AND NOT EXISTS(SELECT FROM pg_policy p WHERE p.polrelid IN('mdm_resource.field_refs'::regclass,'mdm_resource.aggregates'::regclass)
    AND NOT p.polpermissive AND p.polcmd IN('*','r')
    AND (0=ANY(p.polroles) OR EXISTS(SELECT FROM pg_roles r WHERE r.oid=ANY(p.polroles) AND pg_has_role(current_user,r.oid,'USAGE'))))
 AND NOT EXISTS(SELECT FROM pg_class c CROSS JOIN reachable r WHERE c.oid='mdm_resource.field_refs'::regclass
   AND (r.oid=c.relowner OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication
     OR has_table_privilege(r.oid,c.oid,'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
     OR (NOT $1 AND has_any_column_privilege(r.oid,c.oid,'INSERT,UPDATE'))
     OR has_any_column_privilege(r.oid,c.oid,'REFERENCES')
     OR EXISTS(SELECT FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
        AND a.attname<>'archived' AND has_column_privilege(r.oid,c.oid,a.attnum,'UPDATE'))))
").bind(shared_or_writer).fetch_one(c).await?;
    if valid {
        Ok(())
    } else {
        Err(sqlx::Error::Protocol(
            "Resource field-reference access".into(),
        ))
    }
}
