//! Current deployment approvals. Each material owner freezes the target when reserving a candidate.
use super::{
    mail,
    reconcile::{Installation, scope},
    storage,
};
use crate::installation::{Error, Result, local::Journal};
use rss_mdm_mail_service::transport::Endpoint;
use serde::Deserialize;
use sqlx::{Connection, types::Json};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    installation: Installation,
    tenant: Uuid,
    change: Change,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Change {
    ApproveS3 { profile: storage::Profile },
    ApproveSmtp { profile: mail::Profile },
    WithdrawS3 { id: String },
    WithdrawSmtp { id: String },
}

fn ca(path: &std::path::Path) -> Result<Vec<u8>> {
    let bytes = crate::config::read(path, 1024 * 1024, false).map_err(|_| Error::Input)?;
    let roots = reqwest::Certificate::from_pem_bundle(&bytes).map_err(|_| Error::Input)?;
    if roots.is_empty() || roots.len() > 16 {
        return Err(Error::Input);
    }
    Ok(bytes.to_vec())
}

fn validate_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(Error::Input);
    }
    Ok(())
}

async fn lock_migration(c: &mut sqlx::PgConnection, tenant: Uuid) -> Result<()> {
    let acquired: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1,30042))")
            .bind(tenant.to_string())
            .fetch_one(c)
            .await
            .map_err(|_| Error::Storage)?;
    if !acquired {
        return Err(Error::Busy);
    }
    Ok(())
}

pub async fn configure(request: Request) -> Result<()> {
    let root = Journal::open(&request.installation.directory)?;
    let (_, mut c) = request
        .installation
        .connect(
            &root,
            request.tenant,
            crate::installation::runtime_files::requested,
        )
        .await?;
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    scope(&mut tx, request.tenant).await?;
    // A target cannot lose approval midway through physical migration or its final cutover.
    if matches!(
        request.change,
        Change::ApproveS3 { .. } | Change::WithdrawS3 { .. }
    ) {
        lock_migration(&mut tx, request.tenant).await?;
    }
    match &request.change {
        Change::ApproveS3 { profile } => approve_s3(&mut tx, request.tenant, profile).await?,
        Change::ApproveSmtp { profile } => {
            validate_id(&profile.id)?;
            let endpoint = Endpoint {
                hostname: profile.hostname.clone(),
                address: profile.address,
                tls: profile.tls.clone(),
                ca_pem: ca(&profile.ca_file)?,
            };
            endpoint.validate().map_err(|_| Error::Input)?;
            sqlx::query("INSERT INTO mdm_mail.profiles(tenant_id,id,endpoint) VALUES($1,$2,$3) ON CONFLICT(tenant_id,id) DO UPDATE SET endpoint=excluded.endpoint")
                .bind(request.tenant).bind(&profile.id).bind(Json(endpoint)).execute(&mut *tx).await.map_err(|_|Error::Storage)?;
        }
        Change::WithdrawS3 { id } => {
            sqlx::query(
                "DELETE FROM mdm_content_connections.profiles WHERE tenant_id=$1 AND id=$2",
            )
            .bind(request.tenant)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Storage)?;
        }
        Change::WithdrawSmtp { id } => {
            sqlx::query("DELETE FROM mdm_mail.profiles WHERE tenant_id=$1 AND id=$2")
                .bind(request.tenant)
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(|_| Error::Storage)?;
        }
    };
    tx.commit().await.map_err(|_| Error::Storage)
}

async fn approve_s3(
    c: &mut sqlx::PgConnection,
    tenant_id: Uuid,
    profile: &storage::Profile,
) -> Result<()> {
    validate_id(&profile.id)?;
    let tenant =
        rss_request_context::TenantId::parse(&tenant_id.to_string()).map_err(|_| Error::Input)?;
    profile.target.validate(tenant).map_err(|_| Error::Input)?;
    let roots = ca(&profile.ca_file)?;
    sqlx::query("INSERT INTO mdm_content_connections.profiles(tenant_id,id,target,verifier,private_ca) VALUES($1,$2,$3,$4,$5) ON CONFLICT(tenant_id,id) DO UPDATE SET target=excluded.target, verifier=excluded.verifier, private_ca=excluded.private_ca")
                .bind(tenant_id).bind(&profile.id).bind(Json(&profile.target)).bind(Json(&profile.boundary_verifier)).bind(roots).execute(&mut *c).await.map_err(|_|Error::Storage)?;
    // Re-admission resumes a qualified head that could not activate while approval was absent.
    sqlx::query("UPDATE mdm_content_connections.versions v SET failure_reason='activation_pending'
          FROM mdm_content_connections.approved_materials a JOIN mdm_content_connections.heads h USING(tenant_id,revision)
          WHERE v.tenant_id=$1 AND v.tenant_id=a.tenant_id AND v.revision=a.revision AND v.target=$2
          AND v.state='qualified' AND NOT v.revoked AND v.failure_reason='profile_unavailable'")
            .bind(tenant_id).bind(Json(&profile.target)).execute(&mut *c).await.map_err(|_| Error::Storage)?;
    sqlx::query("SELECT pg_notify('mdm_work','storage_connections')")
        .execute(&mut *c)
        .await
        .map_err(|_| Error::Storage)?;
    Ok(())
}
