//! Exercise the deployed profile command and reserve candidates using real tenant sessions.
use super::*;
use crate::installation::providers::{profiles, reconcile};

async fn change(installation: &Value, tenant: Uuid, change: Value) -> Result<()> {
    profiles::configure(serde_json::from_value(
        json!({"installation":installation,"tenant":tenant,"change":change}),
    )?)
    .await?;
    Ok(())
}
async fn submit(
    browser: &mut Browser,
    path: &str,
    expected: u16,
    body: &Value,
    id: Uuid,
) -> Result<Value> {
    let (status, receipt) = browser
        .call(Method::POST, path, Some(body.clone()), Some(id))
        .await?;
    ensure!(
        status == expected,
        "candidate submission {path}: {status} {receipt}"
    );
    Ok(receipt)
}
async fn maintain(
    installation: &Value,
    tenant: Uuid,
    integration: &str,
    id: Uuid,
) -> Result<Value> {
    let request = serde_json::from_value(
        json!({"installation":installation,"tenant":tenant,"integration":integration,"operation_id":id}),
    )?;
    Ok(serde_json::to_value(reconcile::run(&request).await?)?)
}

pub(super) async fn exercise(
    source: &Value,
    business: &mut Browser,
    peer: &mut Browser,
    a: Uuid,
    b: Uuid,
    operator: &sqlx::PgPool,
) -> Result<()> {
    let directory = std::path::Path::new(
        source["directory"]
            .as_str()
            .context("installation directory")?,
    );
    let mut owner = source["database"]["administrator"].clone();
    owner["name"] = source["database"]["name"].clone();
    owner["user"] = json!("mdm_owner");
    owner["password_file"] = json!(directory.join("database-mdm_owner.password"));
    let installation = json!({"directory":directory,"owner_database":owner});
    let ca = &source["deployment"]["trust_file"];
    let mut profile = json!({"id":"primary","endpoint":"https://s3-one.example.test","region":"us-east-1","bucket":"content","namespace":"deploy","ca_file":ca,"rustfs_administrator":null,"boundary_verifier":{"access_key_file":directory.join("verifier-access"),"secret_key_file":directory.join("verifier-secret"),"session_token_file":null}});
    let old = Uuid::new_v4();
    let current = Uuid::new_v4();
    change(
        &installation,
        a,
        json!({"kind":"approve_s3","profile":profile}),
    )
    .await?;
    let mut body = json!({"expectedRevision":0,"profile":"primary","source":{"kind":"generate"}});
    let path = format!("/api/v1/tenants/{a}/storage/connections");
    let receipt = submit(business, &path, 202, &body, old).await?;
    ensure!(receipt["revision"] == 1);
    let (denied, _) = peer
        .call(
            Method::POST,
            &format!("/api/v1/tenants/{b}/storage/connections"),
            Some(body.clone()),
            Some(old),
        )
        .await?;
    ensure!(
        denied == 409,
        "peer used unapproved storage profile: {denied}"
    );
    profile["endpoint"] = json!("https://s3-two.example.test");
    change(
        &installation,
        a,
        json!({"kind":"approve_s3","profile":profile}),
    )
    .await?;
    ensure!(submit(business, &path, 202, &body, old).await? == receipt);
    ensure!(maintain(&installation, a, "s3", old).await?["failureReason"] == "profile_unavailable");
    body["expectedRevision"] = json!(1);
    submit(business, &path, 202, &body, current).await?;
    let bound:Vec<(String,Vec<u8>)>=sqlx::query_as("SELECT endpoint,private_ca FROM mdm_content_connections.versions WHERE tenant_id=$1 ORDER BY revision")
        .bind(a).fetch_all(operator).await?;
    let ca_bytes = std::fs::read(ca.as_str().context("CA path")?)?;
    ensure!(
        bound
            == vec![
                ("https://s3-one.example.test".into(), ca_bytes.clone()),
                ("https://s3-two.example.test".into(), ca_bytes)
            ]
    );

    let smtp = format!("/api/v1/tenants/{a}/smtp");
    let cert = Path::new(
        source["deployment"]["certificate_file"]
            .as_str()
            .context("server cert")?,
    );
    let key = Path::new(
        source["deployment"]["private_key_file"]
            .as_str()
            .context("server key")?,
    );
    let mut first = crate::provider_http_t2_support::Listener::from_files(cert, key).await?;
    let mut second = crate::provider_http_t2_support::Listener::from_files(cert, key).await?;
    let mut profile = json!({"id":"mail","hostname":"mdm.example.test","address":first.address()?,"tls":"implicit","ca_file":ca});
    change(
        &installation,
        a,
        json!({"kind":"approve_smtp","profile":profile}),
    )
    .await?;
    let mut body = json!({"expectedRevision":0,"profile":"mail","sender":"sender@example.org","recipient":"recipient@example.org","username":"local","password":"fixture"});
    submit(business, &smtp, 202, &body, old).await?;
    let (denied, _) = peer
        .call(
            Method::POST,
            &format!("/api/v1/tenants/{b}/smtp"),
            Some(body.clone()),
            Some(old),
        )
        .await?;
    ensure!(
        (400..500).contains(&denied),
        "peer used unapproved SMTP profile: {denied}"
    );
    let (accepted, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(maintain(&installation, a, "smtp", old), async {
            use tokio::io::AsyncWriteExt;
            let mut mail = first.smtp_data(old).await?;
            let other = maintain(&installation, a, "s3", old).await?;
            ensure!(
                other["failureReason"] == "profile_unavailable",
                "another material could not acquire the shared installation"
            );
            mail.write_all(b"250 accepted\r\n").await?;
            Ok(())
        })
    })
    .await??;
    ensure!(accepted["state"] == "accepted");
    profile["address"] = json!(second.address()?);
    change(
        &installation,
        a,
        json!({"kind":"approve_smtp","profile":profile}),
    )
    .await?;
    body["expectedRevision"] = json!(1);
    submit(business, &smtp, 202, &body, current).await?;
    let (status, seen) = business.call(Method::GET, &smtp, None, None).await?;
    ensure!(status == 200 && seen["selectedRevision"] == 1 && seen["latest"]["revision"] == 2);
    ensure!(maintain(&installation, a, "smtp", old).await? == accepted);
    let (accepted, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(
            maintain(&installation, a, "smtp", current),
            second.accept_message(current)
        )
    })
    .await??;
    ensure!(accepted["state"] == "accepted" && accepted["revision"] == 2);
    let pending = Uuid::new_v4();
    body["expectedRevision"] = json!(2);
    submit(business, &smtp, 202, &body, pending).await?;
    change(
        &installation,
        a,
        json!({"kind":"withdraw_smtp","id":"mail"}),
    )
    .await?;
    ensure!(
        maintain(&installation, a, "smtp", pending).await?["failureReason"]
            == "profile_unavailable"
    );
    let endpoints: Vec<String> = sqlx::query_scalar(
        "SELECT endpoint->>'address' FROM mdm_mail.versions WHERE tenant_id=$1 ORDER BY revision",
    )
    .bind(a)
    .fetch_all(operator)
    .await?;
    ensure!(
        endpoints
            == [
                first.address()?.to_string(),
                second.address()?.to_string(),
                second.address()?.to_string()
            ]
    );
    Ok(())
}
