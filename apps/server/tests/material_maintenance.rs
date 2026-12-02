//! One live SMTP operation can stall after DATA while unrelated Webhook operations settle.
use super::*;
use anyhow::ensure;
use axum::serve::Listener as _;
use rss_mdm_mail_service::{store, transport};
use tokio::io::AsyncWriteExt;

pub(super) async fn run(
    c: &Context,
    resources: &Prepared,
    integration: &str,
    operation: Uuid,
) -> Result<serde_json::Value> {
    use crate::installation::providers::reconcile;
    let db = c.inputs.database("webhook_relay", "mdm_owner");
    let mut owner = sqlx::PgConnection::connect_with(&db.options()?).await?;
    let request = serde_json::from_value(serde_json::json!({
        "installation":{"directory":c.inputs.directory,"owner_database":db},
        "tenant":c.tenant.to_string(),"integration":integration,"operation_id":operation
    }))?;
    let receipt = Box::pin(reconcile::execute(&request, &resources.config, &mut owner)).await?;
    owner.close().await?;
    Ok(serde_json::to_value(receipt)?)
}

pub(super) async fn smtp_isolation(
    c: &Context,
    resources: &Prepared,
    dir: &std::path::Path,
    ca: &std::path::Path,
    confirm_webhooks: impl Future<Output = Result<()>>,
) -> Result<()> {
    let mut listener = crate::provider_http_t2_support::Listener::open(dir).await?;
    let endpoint = transport::Endpoint {
        hostname: "localhost".into(),
        address: listener.address()?,
        tls: transport::Tls::Implicit,
        ca_pem: std::fs::read(ca)?,
    };
    let id = Uuid::new_v4();
    let mut tx = seed_transaction(c).await?;
    sqlx::query("INSERT INTO mdm_mail.profiles VALUES($1,'relay',$2)")
        .bind(c.tenant.to_string().parse::<Uuid>()?)
        .bind(sqlx::types::Json(endpoint))
        .execute(&mut *tx)
        .await?;
    store::prepare(
        &mut tx,
        &c.tenant.to_string(),
        id,
        "fixture",
        &store::Request {
            expected_revision: 0,
            profile: "relay".into(),
            sender: "sender@example.org".into(),
            recipient: "receiver@example.org".into(),
            username: "user".to_owned().into(),
            password: "test".to_owned().into(),
        },
        &resources.protection,
    )
    .await?;
    tx.commit().await?;
    let refuse = async {
        let (mut stream, _) = listener.accept().await;
        stream.write_all(b"421 temporarily unavailable\r\n").await?;
        Ok::<_, anyhow::Error>(())
    };
    let (failed, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(run(c, resources, "smtp", id), refuse)
    })
    .await??;
    ensure!(failed["failureReason"] == "tls_or_authentication_failed");
    let mut tx = seed_transaction(c).await?;
    sqlx::query("UPDATE mdm_mail.versions SET attempted_at=attempted_at-60 WHERE tenant_id=$1 AND operation_id=$2")
        .bind(c.tenant.to_string().parse::<Uuid>()?).bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    let exchange = async {
        let _stream = listener.smtp_data(id).await?;
        let concurrent = run(c, resources, "smtp", id).await.unwrap_err();
        ensure!(matches!(
            concurrent.downcast_ref::<crate::installation::Error>(),
            Some(crate::installation::Error::Busy)
        ));
        confirm_webhooks.await?;
        // Closing without a final 250 leaves the durable submitting checkpoint uncertain.
        Ok::<_, anyhow::Error>(())
    };
    let (unknown, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::try_join!(run(c, resources, "smtp", id), exchange)
    })
    .await??;
    ensure!(unknown["state"] == "unknown" && unknown["failureReason"] == "submission_unknown");
    tokio::select! {
        receipt=run(c, resources, "smtp", id) => ensure!(receipt? == unknown),
        _=listener.accept() => anyhow::bail!("unknown SMTP operation opened a second connection"),
        ()=tokio::time::sleep(Duration::from_secs(10)) => anyhow::bail!("unknown SMTP replay stalled"),
    }
    Ok(())
}
