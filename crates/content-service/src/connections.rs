//! Typed S3 connection lifecycle. Deployment qualifies providers; the domain owns encrypted material.
use crate::{Error, storage};
use rss_mdm_native_protection::{DerivedAad, ProtectionContext, Protector};
use rss_request_context::TenantId;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Row};
use uuid::Uuid;
use zeroize::Zeroizing;
pub mod authority;
pub const INSTALL_SQL: &str = include_str!("../schema/connections.sql");
#[derive(schemars::JsonSchema, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Target {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
}
impl Target {
    fn validate(&self, tenant: TenantId) -> Result<(), Error> {
        if self.endpoint.len() > 2048
            || self.prefix.split('/').any(|part| {
                part.is_empty()
                    || part == "."
                    || part == ".."
                    || part.starts_with(".rss-")
                    || Uuid::parse_str(part).is_ok()
            })
            || !self
                .prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._/".contains(&b))
        {
            return Err(Error::Configuration);
        }
        rss_mdm_content_s3::Config {
            endpoint: self.endpoint.clone(),
            region: self.region.clone(),
            bucket: self.bucket.clone(),
            namespace: format!("{}/{tenant}", self.prefix),
            credentials_reference: "content-connection".into(),
            private_ca_pem: None,
            max_concurrent: 1,
            connect_timeout: std::time::Duration::from_secs(5),
        }
        .validate()
        .map_err(|_| Error::Configuration)
    }
}
#[derive(schemars::JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    pub expected_revision: i64,
    pub target: Target,
    pub credentials: Credentials,
}
#[derive(schemars::JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Credentials {
    #[schemars(with = "String")]
    pub access_key: Zeroizing<String>,
    #[schemars(with = "String")]
    pub secret_key: Zeroizing<String>,
    #[schemars(with = "Option<String>")]
    pub session_token: Option<Zeroizing<String>>,
    pub expires_at: Option<i64>,
}
#[derive(schemars::JsonSchema, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub operation_id: Uuid,
    pub revision: i64,
    pub target: Target,
    pub state: String,
    pub failure_reason: Option<String>,
    pub revoked: bool,
    pub qualified_at: Option<i64>,
    pub expires_at: Option<i64>,
}
fn db(_: sqlx::Error) -> Error {
    storage()
}
fn aad(tenant: TenantId, revision: i64) -> Result<DerivedAad, Error> {
    ProtectionContext::new(tenant, &revision.to_string(), "content.s3.credentials", 1)
        .map(|c| c.derive())
        .map_err(|_| Error::Metadata)
}
fn operation_aad(tenant: TenantId, operation: Uuid) -> Result<DerivedAad, Error> {
    ProtectionContext::new(tenant, &operation.to_string(), "content.s3.operation", 1)
        .map(|c| c.derive())
        .map_err(|_| Error::Metadata)
}
fn receipt(row: &sqlx::postgres::PgRow) -> Result<Receipt, Error> {
    Ok(Receipt {
        operation_id: row.try_get("operation_id").map_err(db)?,
        revision: row.try_get("revision").map_err(db)?,
        target: serde_json::from_value(row.try_get("target").map_err(db)?)
            .map_err(|_| Error::Metadata)?,
        state: row.try_get("state").map_err(db)?,
        failure_reason: row.try_get("failure_reason").map_err(db)?,
        revoked: row.try_get("revoked").map_err(db)?,
        qualified_at: row.try_get("qualified_at").map_err(db)?,
        expires_at: row.try_get("expires_at").map_err(db)?,
    })
}
/// Call inside an authorized, audited transaction; credentials are persisted before provider calls.
pub async fn prepare(
    c: &mut PgConnection,
    tenant: TenantId,
    operation: Uuid,
    input: &Request,
    actor: &str,
    protection: &Protector,
) -> Result<Receipt, Error> {
    if operation.is_nil() || input.expected_revision < 0 || input.expected_revision == i64::MAX {
        return Err(Error::Configuration);
    }
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,2824))")
        .bind(tenant.to_string())
        .execute(&mut *c)
        .await
        .map_err(db)?;
    let request = Zeroizing::new(serde_json::to_vec(&(input, actor)).map_err(|_| Error::Metadata)?);
    if let Some(row)=sqlx::query("SELECT * FROM mdm_content_connections.versions WHERE tenant_id=$1::uuid AND operation_id=$2").bind(tenant.to_string()).bind(operation).fetch_optional(&mut *c).await.map_err(db)? {
        protection.verify_mac_with_key(&row.try_get::<String,_>("fingerprint_key").map_err(db)?,&request,&operation_aad(tenant,operation)?,&row.try_get::<Vec<u8>,_>("fingerprint").map_err(db)?).map_err(|_|Error::Conflict)?;
        return receipt(&row);
    }
    input.target.validate(tenant)?;
    let credentials = &input.credentials;
    if credentials.access_key.is_empty()
        || credentials.access_key.len() > 128
        || credentials.secret_key.is_empty()
        || credentials.secret_key.len() > 16384
        || credentials.access_key.chars().any(char::is_control)
        || credentials.secret_key.chars().any(char::is_control)
        || credentials.session_token.as_ref().is_some_and(|t| {
            t.is_empty()
                || t.len() > 16384
                || t.chars().any(char::is_control)
                || credentials.expires_at.is_none()
        })
    {
        return Err(Error::Configuration);
    }
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut *c)
            .await
            .map_err(db)?;
    if credentials.expires_at.is_some_and(|t| t <= now) {
        return Err(Error::Configuration);
    }
    let revision = input.expected_revision + 1;
    let bytes = Zeroizing::new(serde_json::to_vec(&credentials).map_err(|_| Error::Metadata)?);
    let sealed = protection
        .seal_bytes(&bytes, &aad(tenant, revision)?)
        .map_err(|_| Error::Metadata)?;
    let fingerprint = protection
        .mac(&request, &operation_aad(tenant, operation)?)
        .map_err(|_| Error::Metadata)?;
    sqlx::query("SELECT mdm_content_connections.reserve($1,$2,$3,$4,$5,$6,$7)")
        .bind(input.expected_revision)
        .bind(operation)
        .bind(serde_json::to_value(&input.target).map_err(|_| Error::Metadata)?)
        .bind(sealed)
        .bind(protection.fingerprint_id())
        .bind(fingerprint.as_slice())
        .bind(credentials.expires_at)
        .execute(&mut *c)
        .await
        .map_err(|_| Error::Conflict)?;
    operation_receipt(c, tenant, operation).await
}
pub async fn operation_receipt(
    c: &mut PgConnection,
    tenant: TenantId,
    operation: Uuid,
) -> Result<Receipt, Error> {
    let row=sqlx::query("SELECT * FROM mdm_content_connections.versions WHERE tenant_id=$1::uuid AND operation_id=$2").bind(tenant.to_string()).bind(operation).fetch_optional(c).await.map_err(db)?.ok_or(Error::Conflict)?;
    receipt(&row)
}
pub struct Pending {
    pub receipt: Receipt,
    pub credentials: Credentials,
}
pub async fn pending(
    c: &mut PgConnection,
    tenant: TenantId,
    operation: Uuid,
    protection: &Protector,
) -> Result<Pending, Error> {
    let row=sqlx::query("SELECT * FROM mdm_content_connections.versions WHERE tenant_id=$1::uuid AND operation_id=$2").bind(tenant.to_string()).bind(operation).fetch_optional(c).await.map_err(db)?.ok_or(Error::Conflict)?;
    let revision: i64 = row.try_get("revision").map_err(db)?;
    let sealed: Vec<u8> = row.try_get("credentials").map_err(db)?;
    let bytes = protection
        .open_bytes(&sealed, &aad(tenant, revision)?)
        .map_err(|_| Error::Metadata)?;
    Ok(Pending {
        receipt: receipt(&row)?,
        credentials: serde_json::from_slice(bytes.expose()).map_err(|_| Error::Metadata)?,
    })
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Metadata {
    pub target: Target,
    pub private_ca: Vec<u8>,
}
/// Freeze the host trust used for the first external effect.
pub async fn bind_metadata(
    c: &mut PgConnection,
    tenant: TenantId,
    operation: Uuid,
    metadata: &Metadata,
) -> Result<(), Error> {
    let bound = sqlx::query("UPDATE mdm_content_connections.versions SET private_ca=$3 WHERE tenant_id=$1::uuid AND operation_id=$2 AND target=$4 AND (private_ca IS NULL OR private_ca=$3)")
        .bind(tenant.to_string()).bind(operation).bind(&metadata.private_ca)
        .bind(serde_json::to_value(&metadata.target).map_err(|_| Error::Metadata)?)
        .execute(c).await.map_err(db)?;
    if bound.rows_affected() != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}
/// Deployment-only completion; API roles cannot write qualification, selection or revocation columns.
pub async fn qualify(
    c: &mut PgConnection,
    tenant: TenantId,
    operation: Uuid,
    metadata: &Metadata,
    observed_at: i64,
) -> Result<Receipt, Error> {
    let operator: bool =
        sqlx::query_scalar("SELECT current_user='mdm_owner' AND session_user='mdm_owner'")
            .fetch_one(&mut *c)
            .await
            .map_err(db)?;
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut *c)
            .await
            .map_err(db)?;
    if !operator || observed_at <= 0 || observed_at > now {
        return Err(Error::Configuration);
    }
    bind_metadata(c, tenant, operation, metadata).await?;
    let current = operation_receipt(c, tenant, operation).await?;
    if current.state == "qualified" {
        return Ok(current);
    }
    if current.state != "pending" || current.revoked || current.expires_at.is_some_and(|t| t <= now)
    {
        return Err(Error::Conflict);
    }
    sqlx::query("UPDATE mdm_content_connections.versions SET qualified_at=$3,state='qualified',failure_reason='activation_pending' WHERE tenant_id=$1::uuid AND operation_id=$2 AND state='pending'")
        .bind(tenant.to_string()).bind(operation).bind(observed_at).execute(&mut *c).await.map_err(db)?;
    operation_receipt(c, tenant, operation).await
}
pub async fn require_live(
    c: &mut PgConnection,
    tenant: TenantId,
    revision: u64,
) -> Result<(), Error> {
    let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mdm_content_connections.versions WHERE tenant_id=$1::uuid AND revision=$2 AND state='qualified' AND NOT revoked AND (expires_at IS NULL OR expires_at>extract(epoch FROM clock_timestamp())))").bind(tenant.to_string()).bind(i64::try_from(revision).map_err(|_|Error::Configuration)?).fetch_one(c).await.map_err(db)?;
    if valid {
        Ok(())
    } else {
        Err(Error::Configuration)
    }
}
pub struct Loaded {
    pub metadata: Metadata,
    pub credentials: Credentials,
}
impl rss_mdm_content_s3::Secrets for Loaded {
    fn resolve(
        &self,
        reference: &str,
    ) -> rss_mdm_content_s3::Result<rss_mdm_content_s3::Credentials> {
        if reference != "content-connection" {
            return Err(rss_mdm_content_s3::Error::Configuration);
        }
        let c = &self.credentials;
        let expires = c
            .expires_at
            .map(|t| {
                std::time::UNIX_EPOCH
                    .checked_add(std::time::Duration::from_secs(t.max(0) as u64))
                    .ok_or(rss_mdm_content_s3::Error::Configuration)
            })
            .transpose()?;
        rss_mdm_content_s3::Credentials::new(
            c.access_key.to_string(),
            c.secret_key.to_string(),
            c.session_token.as_ref().map(|s| s.to_string()),
            expires,
        )
    }
}
pub async fn load(
    c: &mut PgConnection,
    tenant: TenantId,
    revision: u64,
    protection: &Protector,
) -> Result<Loaded, Error> {
    require_live(c, tenant, revision).await?;
    let row=sqlx::query("SELECT target,private_ca,credentials FROM mdm_content_connections.versions WHERE tenant_id=$1::uuid AND revision=$2").bind(tenant.to_string()).bind(revision as i64).fetch_one(c).await.map_err(db)?;
    let sealed: Vec<u8> = row.try_get("credentials").map_err(db)?;
    let bytes = protection
        .open_bytes(&sealed, &aad(tenant, revision as i64)?)
        .map_err(|_| Error::Metadata)?;
    Ok(Loaded {
        metadata: Metadata {
            target: serde_json::from_value(row.try_get("target").map_err(db)?)
                .map_err(|_| Error::Metadata)?,
            private_ca: row.try_get("private_ca").map_err(db)?,
        },
        credentials: serde_json::from_slice(bytes.expose()).map_err(|_| Error::Metadata)?,
    })
}

pub const ACCESS_CONTRACT: &str = include_str!("connections-contract.json");
pub async fn verify_reservation(c: &mut PgConnection) -> Result<bool, Error> {
    let body = INSTALL_SQL
        .split("$reserve$")
        .nth(1)
        .expect("fixed reserve body");
    sqlx::query_scalar("SELECT count(*)=1 AND coalesce(bool_and(p.prosrc=$1 AND p.proowner='mdm_owner'::regrole AND p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0 OR a.is_grantable OR pg_get_userbyid(a.grantee) NOT IN('mdm_owner','mdm_access'))),false) FROM pg_proc p WHERE p.oid='mdm_content_connections.reserve(bigint,uuid,jsonb,bytea,text,bytea,bigint)'::regprocedure")
        .bind(body).fetch_one(c).await.map_err(db)
}

/// 部署维护事务中的有界重加密；材料版本和请求指纹保持不变。
pub async fn rewrap(
    c: &mut PgConnection,
    tenant: TenantId,
    protection: &Protector,
) -> Result<u64, Error> {
    let prefix = protection.ciphertext_prefix();
    let rows=sqlx::query("SELECT revision,credentials FROM mdm_content_connections.versions WHERE tenant_id=$1::uuid AND substring(credentials FROM 1 FOR $2)<>$3 ORDER BY revision LIMIT 64 FOR UPDATE").bind(tenant.to_string()).bind(prefix.len() as i32).bind(prefix).fetch_all(&mut *c).await.map_err(db)?;
    for row in &rows {
        let revision: i64 = row.try_get("revision").map_err(db)?;
        let sealed: Vec<u8> = row.try_get("credentials").map_err(db)?;
        let next = protection
            .rewrap_bytes(&sealed, &aad(tenant, revision)?)
            .map_err(|_| Error::Metadata)?;
        sqlx::query("UPDATE mdm_content_connections.versions SET credentials=$3 WHERE tenant_id=$1::uuid AND revision=$2").bind(tenant.to_string()).bind(revision).bind(next).execute(&mut *c).await.map_err(db)?;
    }
    Ok(rows.len() as u64)
}

/// The head and execution binding must still belong to the original authorized operation.
pub async fn lock_candidate(
    c: &mut PgConnection,
    tenant: TenantId,
    revision: i64,
    state: &str,
) -> Result<Uuid, Error> {
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true),pg_advisory_xact_lock(hashtextextended($1,3004))")
        .bind(tenant.to_string()).execute(&mut *c).await.map_err(db)?;
    let operation: Option<Uuid> = sqlx::query_scalar("SELECT v.operation_id FROM mdm_content_connections.heads h JOIN mdm_content_connections.versions v USING(tenant_id,revision) WHERE h.tenant_id=$1::uuid AND h.revision=$2 AND v.state=$3 AND NOT v.revoked AND (v.expires_at IS NULL OR v.expires_at>extract(epoch FROM clock_timestamp())) AND current_user='mdm_owner' AND session_user='mdm_owner' FOR UPDATE OF h,v")
        .bind(tenant.to_string()).bind(revision).bind(state).fetch_optional(&mut *c).await.map_err(db)?;
    let operation = operation.ok_or(Error::Conflict)?;
    sqlx::query("SELECT set_config('rss.storage_target',storage_target,true),set_config('rss.storage_lineage',storage_lineage,true),set_config('rss.execution_epoch',execution_epoch::text,true) FROM mdm_content_connections.versions WHERE tenant_id=$1::uuid AND operation_id=$2")
        .bind(tenant.to_string()).bind(operation).execute(&mut *c).await.map_err(db)?;
    sqlx::query("SELECT rss_transactional_messaging.check_execution()")
        .execute(c)
        .await
        .map_err(|_| Error::Conflict)?;
    Ok(operation)
}

pub struct PreparedActivation {
    pub operation: Uuid,
    tenant: TenantId,
    revision: i64,
    generation: Uuid,
    descriptor: serde_json::Value,
    marker: Option<serde_json::Value>,
    protection: String,
    previous: Option<(i64, serde_json::Value)>,
}
pub enum Activation {
    Current,
    MigrationRequired,
    Prepared(Box<PreparedActivation>),
}
pub async fn prepare_activation(
    c: &mut PgConnection,
    tenant: TenantId,
    revision: i64,
    protection: &Protector,
    timer: std::sync::Arc<dyn rss_request_context::Clock>,
    allow_first: bool,
) -> Result<Activation, Error> {
    use sqlx::Connection;
    let mut tx = c.begin().await.map_err(db)?;
    let operation = lock_candidate(&mut tx, tenant, revision, "qualified").await?;
    let existing: Option<(Uuid,i64,String,serde_json::Value,serde_json::Value)> = sqlx::query_as(
        "SELECT s.active_generation,s.revision,s.maintenance,g.descriptor,g.marker FROM mdm_content.settings s JOIN mdm_content.generations g ON g.tenant_id=s.tenant_id AND g.id=s.active_generation WHERE s.tenant_id=$1::uuid")
        .bind(tenant.to_string()).fetch_optional(&mut *tx).await.map_err(db)?;
    let candidate_revision = u64::try_from(revision).map_err(|_| Error::Configuration)?;
    let (storage, previous) = match existing {
        Some((generation, expected, mode, original, marker)) => {
            if mode != "normal" {
                return Ok(Activation::MigrationRequired);
            }
            let active = crate::generation::Generation::open(
                protection,
                tenant,
                generation,
                original.clone(),
            )?;
            let crate::Storage::S3(mut material) = active.storage else {
                return Ok(Activation::MigrationRequired);
            };
            if material.revision == candidate_revision {
                return Ok(Activation::Current);
            }
            material.revision = candidate_revision;
            (
                crate::Storage::S3(material),
                Some((
                    generation,
                    expected,
                    original,
                    marker,
                    active.backend_identity,
                )),
            )
        }
        None if allow_first => (
            crate::Storage::S3(Box::new(crate::S3Storage {
                revision: candidate_revision,
                max_concurrent: 1,
                connect_seconds: 5,
            })),
            None,
        ),
        None => return Ok(Activation::MigrationRequired),
    };
    let loaded = load(&mut tx, tenant, candidate_revision, protection).await?;
    tx.rollback().await.map_err(db)?;
    let backend = crate::backend::Backend::open(
        &storage,
        tenant,
        timer.clone(),
        30,
        Some(std::sync::Arc::new(loaded)),
        false,
    )
    .await?;
    let deadline = rss_request_context::Deadline::from_timeout(
        timer.as_ref(),
        std::time::Duration::from_secs(30),
    )
    .map_err(|_| Error::Configuration)?;
    let identity = backend.identity()?;
    let generation = previous.as_ref().map_or(operation, |(id, ..)| *id);
    let descriptor = crate::generation::Generation {
        id: generation,
        storage,
        backend_identity: identity.clone(),
    }
    .seal(protection, tenant)?;
    let marker = if let Some((_, _, _, marker, original_identity)) = &previous {
        if *original_identity != identity {
            return Ok(Activation::MigrationRequired);
        }
        crate::generation::read_marker(
            &backend,
            protection,
            tenant,
            generation,
            marker.clone(),
            deadline,
        )
        .await?;
        None
    } else {
        Some(
            crate::generation::prepare_marker(&backend, protection, tenant, generation, deadline)
                .await?,
        )
    };
    Ok(Activation::Prepared(Box::new(PreparedActivation {
        operation,
        tenant,
        revision,
        generation,
        descriptor,
        marker,
        protection: protection.fingerprint_id().to_owned(),
        previous: previous.map(|(_, expected, original, _, _)| (expected, original)),
    })))
}

impl PreparedActivation {
    /// Called on the deployment owner's fenced Audit source transaction.
    pub async fn publish_on(&self, c: &mut PgConnection) -> Result<(), Error> {
        let tenant = self.tenant;
        let revision = self.revision;
        let generation = self.generation;
        let descriptor = &self.descriptor;
        let original_scope: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mdm_content_connections.versions WHERE tenant_id=current_setting('rss.tenant_id')::uuid AND operation_id=$1 AND storage_target=current_setting('rss.storage_target') AND storage_lineage=current_setting('rss.storage_lineage') AND execution_epoch=current_setting('rss.execution_epoch')::bigint)")
            .bind(self.operation).fetch_one(&mut *c).await.map_err(db)?;
        if !original_scope
            || lock_candidate(c, tenant, revision, "qualified").await? != self.operation
        {
            return Err(Error::Conflict);
        }
        if let Some((expected, original)) = &self.previous {
            let changed = sqlx::query("UPDATE mdm_content.settings SET revision=revision+1 WHERE tenant_id=$1::uuid AND active_generation=$2 AND revision=$3 AND maintenance='normal' AND NOT EXISTS(SELECT 1 FROM mdm_content.migrations WHERE tenant_id=$1::uuid AND phase NOT IN ('committed','cancelled'))")
            .bind(tenant.to_string()).bind(generation).bind(expected).execute(&mut *c).await.map_err(db)?;
            if changed.rows_affected() != 1 {
                return Err(Error::Conflict);
            }
            let changed = sqlx::query("UPDATE mdm_content.generations SET descriptor=$3 WHERE tenant_id=$1::uuid AND id=$2 AND descriptor=$4")
            .bind(tenant.to_string()).bind(generation).bind(descriptor).bind(original).execute(&mut *c).await.map_err(db)?;
            if changed.rows_affected() != 1 {
                return Err(Error::Conflict);
            }
        } else {
            sqlx::query("INSERT INTO mdm_content.generations(tenant_id,id,descriptor,marker) VALUES($1::uuid,$2,$3,$4)")
            .bind(tenant.to_string()).bind(generation).bind(descriptor).bind(self.marker.as_ref().ok_or(Error::Invariant)?).execute(&mut *c).await.map_err(db)?;
            sqlx::query("INSERT INTO mdm_content.settings(tenant_id,protection,active_generation) VALUES($1::uuid,$2,$3)")
            .bind(tenant.to_string()).bind(&self.protection).bind(generation).execute(&mut *c).await.map_err(db)?;
            sqlx::query("SELECT pg_notify('mdm_work','baseline')")
                .execute(&mut *c)
                .await
                .map_err(db)?;
        }
        sqlx::query("UPDATE mdm_content_connections.versions SET failure_reason=NULL WHERE tenant_id=$1::uuid AND revision=$2").bind(tenant.to_string()).bind(revision).execute(c).await.map_err(db)?;
        Ok(())
    }
}
