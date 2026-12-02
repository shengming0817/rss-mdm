//! 固定 SMTP 资格执行器；地址及 TLS 名字只来自受保护部署输入。
use super::reconcile::scope;
use crate::installation::{Error, Result};
use rss_mdm_mail_service::{store, transport};
use serde::{Deserialize, Serialize};
use sqlx::{Connection, PgConnection};
use std::{net::SocketAddr, path::PathBuf};
use uuid::Uuid;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub id: String,
    pub hostname: String,
    pub address: SocketAddr,
    pub tls: transport::Tls,
    pub ca_file: PathBuf,
}
pub(super) async fn qualify(
    runtime: &crate::config::Config,
    c: &mut PgConnection,
    tenant: Uuid,
    operation: Uuid,
) -> Result<()> {
    let Some((material, now)) = candidate(runtime, c, tenant, operation).await? else {
        return Ok(());
    };
    let result = transport::test(
        &material.endpoint,
        &material.credentials,
        &material.sender,
        &material.recipient,
        operation,
        now,
        || submitting(c, tenant, operation),
    )
    .await;
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    scope(&mut tx, tenant).await?;
    store::finish(
        &mut tx,
        &tenant.to_string(),
        operation,
        match result {
            Ok(()) => store::Outcome::Accepted,
            Err(rss_mdm_mail_service::Error::Rejected) => store::Outcome::Rejected,
            Err(_) => store::Outcome::Unavailable,
        },
    )
    .await
    .map_err(|_| Error::Storage)?;
    tx.commit().await.map_err(|_| Error::Storage)?;

    Ok(())
}

async fn candidate(
    runtime: &crate::config::Config,
    c: &mut PgConnection,
    tenant: Uuid,
    operation: Uuid,
) -> Result<Option<(store::Pending, i64)>> {
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    scope(&mut tx, tenant).await?;
    // 前一执行器退出时 DATA 可能已被接受；不能自动重投原 Message-ID。
    sqlx::query("UPDATE mdm_mail.versions SET state='unknown',failure_reason='submission_unknown' WHERE tenant_id=$1 AND operation_id=$2 AND state='submitting'")
        .bind(tenant).bind(operation).execute(&mut *tx).await.map_err(|_|Error::Storage)?;
    let approved:Option<bool> = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM mdm_mail.profiles p WHERE p.tenant_id=v.tenant_id AND p.id=v.profile AND p.endpoint=v.endpoint)
         FROM mdm_mail.versions v JOIN mdm_mail.heads h USING(tenant_id,revision)
         WHERE v.tenant_id=$1 AND v.operation_id=$2 AND state IN('pending','failed') AND (attempted_at IS NULL OR attempted_at<=extract(epoch FROM clock_timestamp())-60)")
        .bind(tenant).bind(operation).fetch_optional(&mut *tx).await.map_err(|_|Error::Storage)?;
    match approved {
        None => return tx.commit().await.map(|()| None).map_err(|_| Error::Storage),
        Some(false) => {
            sqlx::query("UPDATE mdm_mail.versions SET state='failed',failure_reason='profile_unavailable',attempted_at=floor(extract(epoch FROM clock_timestamp()))::bigint WHERE tenant_id=$1 AND operation_id=$2").bind(tenant).bind(operation).execute(&mut *tx).await.map_err(|_|Error::Storage)?;
            return tx.commit().await.map(|()| None).map_err(|_| Error::Storage);
        }
        Some(true) => (),
    }
    let key = runtime.native_protector().map_err(|_| Error::Corrupt)?;
    let material = store::pending(&mut tx, &tenant.to_string(), operation, &key)
        .await
        .map_err(|_| Error::Storage)?;
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| Error::Storage)?;
    tx.commit().await.map_err(|_| Error::Storage)?;
    Ok(Some((material, now)))
}

async fn submitting(
    c: &mut PgConnection,
    tenant: Uuid,
    operation: Uuid,
) -> rss_mdm_mail_service::Result<()> {
    let mut tx = c
        .begin()
        .await
        .map_err(|_| rss_mdm_mail_service::Error::Storage)?;
    scope(&mut tx, tenant)
        .await
        .map_err(|_| rss_mdm_mail_service::Error::Storage)?;
    store::submitting(&mut tx, &tenant.to_string(), operation).await?;
    tx.commit()
        .await
        .map_err(|_| rss_mdm_mail_service::Error::Unknown)
}
