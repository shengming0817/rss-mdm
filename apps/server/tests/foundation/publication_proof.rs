//! Shared deployment credentials exercised by the installed HTTP host and its WinGet worker.
use super::*;
use rss_mdm_resource::{Digest, SoftwareExport};
use sha2::{Digest as _, Sha256};

const TARGET: &str = "enterprise";
const RESOURCE: &str = "installed-software";
const PACKAGE: &str = "Acme.Installed";
const BYTES: &[u8] = b"msi";

pub(super) fn configure(runtime: &mut Value) {
    let base = format!(
        "https://mdm.example.test/api/v1/tenants/{{tenant}}/software/native/sources/{TARGET}/"
    );
    runtime["publication"]["sources"] = json!([{
        "name": TARGET, "credentials": {},
        "target": {"Winget": {"base":base,"artifacts_base":format!("{base}artifacts/")}}
    }]);
}

pub(super) async fn missing_upload_grant(
    db: &sqlx::PgPool,
    source: &Value,
    diagnostics: &Path,
) -> Result<()> {
    use crate::installation::install::install;
    // The installer inspects these definer contracts on its own connection.
    // Roll back the isolated fixture change before exercising the re-entry path.
    let mut tx = db.begin().await?;
    sqlx::query(
        "REVOKE EXECUTE ON FUNCTION mdm_content.lock_generation(uuid) FROM mdm_content_runtime",
    )
    .execute(&mut *tx)
    .await?;
    let functions_valid = rss_mdm_content_service::migration::verify_contract(&mut tx).await?;
    tx.rollback().await?;
    ensure!(
        !functions_valid,
        "deployment accepted missing generation-lock execution"
    );
    let input = serde_json::from_value(source.clone())?;
    sqlx::query("REVOKE INSERT ON mdm_content.uploads FROM mdm_content_runtime")
        .execute(db)
        .await?;
    let rejected = Box::pin(install(input)).await;
    sqlx::query("GRANT INSERT ON mdm_content.uploads TO mdm_content_runtime")
        .execute(db)
        .await?;
    ensure!(matches!(rejected, Err(crate::installation::Error::Storage)));
    let logged = std::fs::read_to_string(diagnostics)?
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .any(|event| {
            event["fields"]["issue"] == "mdm_content_runtime needs INSERT on mdm_content.uploads"
        });
    ensure!(
        logged,
        "missing upload grant must be diagnosed by the installer"
    );
    Box::pin(install(serde_json::from_value(source.clone())?)).await?;
    Ok(())
}

async fn change(browser: &mut Browser, path: &str, revision: u64, input: Value) -> Result<Value> {
    let operation = Uuid::new_v4();
    let body = json!({"operationId":operation,"expectedRevision":revision,"input":input});
    let (status, value) = browser
        .call(Method::POST, path, Some(body), Some(operation))
        .await?;
    ensure!((200..300).contains(&status), "{path}: {status} {value}");
    Ok(value)
}

async fn read(browser: &mut Browser, path: &str) -> Result<Value> {
    let (status, value) = browser.call(Method::GET, path, None, None).await?;
    ensure!(status == 200, "{path}: {status} {value}");
    Ok(value)
}

pub(super) async fn upload_and_publish(
    browser: &mut Browser,
    tenant: Uuid,
    db: &sqlx::PgPool,
) -> Result<()> {
    let root = format!("/api/v1/tenants/{tenant}");
    let resource = format!("{root}/resources/{RESOURCE}");
    let source = change(browser, &format!("{root}/software/sources/private/revisions/1"), 0,
        json!({"action":"register","definition":{"id":"private","revision":"1","protocol":{"kind":"private"}}})).await?;
    let export = SoftwareExport::Winget {
        locale: "en-US".into(),
        name: "Installed application".into(),
        publisher: "Acme".into(),
        description: "Installed application".into(),
        license: "MIT".into(),
    };
    let definition = crate::assembly::msi_spec(
        serde_json::from_value(source["snapshot"].clone())?,
        PACKAGE,
        &export,
    );
    change(
        browser,
        &resource,
        0,
        json!({"action":"create","kind":"software"}),
    )
    .await?;
    change(browser, &resource, 1, json!({"action":"version","kind":"software","version":"1","variants":[{
        "platform":"windows","architecture":"x86_64","key":"msi","declaration":{"kind":"software","definition":definition}
    }]})).await?;

    let digest = Digest::of(BYTES).bytes();
    upload_content(browser, &resource, &digest).await?;

    let version = read(browser, &resource).await?;
    let targets = read(browser, &format!("{root}/software/publication-targets")).await?;
    let target = targets["items"]
        .as_array()
        .context("targets")?
        .iter()
        .find(|item| item["id"] == TARGET)
        .context("installed target")?;
    let publications = format!("{root}/software/publications");
    let record = change(browser, &publications, 0, json!({"action":"publish","resource":RESOURCE,"version":"1",
        "expectedResourceRevision":version["revision"],"resourceDigest":version["versions"][0]["digest"],
        "target":TARGET,"targetDigest":target["digest"]})).await?;
    let record_path = format!(
        "{publications}/{}",
        record["id"].as_str().context("publication id")?
    );
    wait_for_publication(browser, &record_path).await?;
    // Read the URL that the external package manager receives.
    let native = format!("{root}/software/native/sources/{TARGET}");
    let mut client = Browser::new(browser.address)?;
    let manifest = read(
        &mut client,
        &format!("{native}/packageManifests/{PACKAGE}?Version=1.2"),
    )
    .await?;
    let installer = &manifest["Data"]["Versions"][0]["Installers"][0];
    let sha = installer["InstallerSha256"]
        .as_str()
        .context("WinGet installer digest")?;
    ensure!(
        sha.eq_ignore_ascii_case(&format!("{:x}", Sha256::digest(BYTES))),
        "{installer}"
    );
    let path = installer["InstallerUrl"]
        .as_str()
        .and_then(|url| url.strip_prefix("https://mdm.example.test"))
        .context("hosted installer URL")?;
    ensure!(path.starts_with(&format!("{native}/artifacts/")), "{path}");

    expire_candidate(db, tenant, &digest).await?;
    let (status, cleanup) = browser
        .call(
            Method::POST,
            &format!("{root}/software/content/cleanup"),
            None,
            Some(Uuid::new_v4()),
        )
        .await?;
    ensure!(
        status == 200 && cleanup["removed"] == 0,
        "cleanup: {status} {cleanup}"
    );
    let bytes = client
        .request(Method::GET, path)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    ensure!(
        &bytes[..] == BYTES,
        "published content changed after cleanup"
    );
    Ok(())
}

async fn upload_content(browser: &mut Browser, resource: &str, digest: &[u8; 32]) -> Result<()> {
    let upload = Uuid::new_v4();
    let path = format!(
        "{resource}/content?version=1&variant=msi&platform=windows&architecture=x86_64&artifact=app-msi&operation={upload}"
    );
    let response = browser
        .request(Method::POST, &path)
        .header("content-type", "application/octet-stream")
        .header("idempotency-key", upload.to_string())
        .body(BYTES)
        .send()
        .await?;
    ensure!(
        response.status().as_u16() == 201,
        "upload: {} {}",
        response.status(),
        response.text().await?
    );
    let receipt = read(browser, &format!("{resource}/content/operations/{upload}")).await?;
    ensure!(
        receipt["committed"] == true
            && receipt["sha256"] == json!(digest)
            && receipt["reference"] == "app-msi",
        "{receipt}"
    );

    Ok(())
}

async fn wait_for_publication(browser: &mut Browser, record_path: &str) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let current = read(browser, record_path).await?;
            if current["outcome"] == "published" {
                return Ok::<_, anyhow::Error>(());
            }
            ensure!(current["outcome"] == "pending", "{current}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .context("publication did not complete")??;
    Ok(())
}

async fn expire_candidate(db: &sqlx::PgPool, tenant: Uuid, digest: &[u8; 32]) -> Result<()> {
    let mut tx = db.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true),set_config('rss.content_generation',active_generation::text,true) FROM mdm_content.settings WHERE tenant_id=$1::uuid")
        .bind(tenant.to_string()).execute(&mut *tx).await?;
    let rows = sqlx::query("UPDATE mdm_content.manifests SET expires=0 WHERE tenant_id=$1 AND sha256=$2 AND state='ready'")
        .bind(tenant).bind(digest.as_slice()).execute(&mut *tx).await?.rows_affected();
    ensure!(rows == 1, "uploaded manifest must be eligible for cleanup");
    sqlx::query("UPDATE mdm_content.uploads SET expires=0 WHERE tenant_id=$1 AND document->'value'->'upload'->'binding'->'sha256'=$2")
        .bind(tenant).bind(json!(digest)).execute(&mut *tx).await?;
    tx.commit().await?;
    // Dropping a publication pin schedules its removal on the Content pool.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let pinned: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM mdm_content.pins WHERE tenant_id=$1 AND sha256=$2 AND expires>extract(epoch FROM clock_timestamp()))")
                .bind(tenant).bind(digest.as_slice()).fetch_one(db).await?;
            if !pinned { return Ok::<_, sqlx::Error>(()); }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.context("an active pin would mask the reference check")??;
    Ok(())
}
