//! Exercise the deployed profile command and reserve candidates using real tenant sessions.
use super::*;
use std::io::Write as _;
use std::process::Stdio;
use tempfile::NamedTempFile;
use tokio::process::{Child, Command};

fn launch(command: &str, input: Value) -> Result<(NamedTempFile, Child)> {
    let mut file = NamedTempFile::new()?;
    file.write_all(&serde_json::to_vec(&input)?)?;
    let child = Command::new(std::env::var_os("RSS_MDM_T2_INSTALLER").context("T2 installer")?)
        .arg(command)
        .arg("--config")
        .arg(file.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    Ok((file, child))
}

async fn change(installation: &Value, tenant: Uuid, change: Value) -> Result<()> {
    let (_input, child) = launch(
        "configure-material-profile",
        json!({"installation":installation,"tenant":tenant,"change":change}),
    )?;
    let output = child.wait_with_output().await?;
    ensure!(
        output.status.success(),
        "profile command: {}",
        String::from_utf8_lossy(&output.stderr)
    );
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
    let (_input, child) = launch(
        "maintain-materials",
        json!({"installation":installation,"tenant":tenant,"integration":integration,"operation_id":id}),
    )?;
    let output = child.wait_with_output().await?;
    ensure!(
        output.status.success(),
        "maintenance command: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

// Kill the real installer while its peer has the entire DATA body but has not acknowledged it.
async fn restart_smtp(
    installation: &Value,
    tenant: Uuid,
    id: Uuid,
    listener: &mut crate::provider_http_t2_support::Listener,
) -> Result<()> {
    use axum::serve::Listener as _;
    let request =
        json!({"installation":installation,"tenant":tenant,"integration":"smtp","operation_id":id});
    let (_input, mut first) = launch("maintain-materials", request.clone())?;
    let mail = listener.smtp_data(id).await?;
    let (_input, concurrent) = launch("maintain-materials", request)?;
    let busy = concurrent.wait_with_output().await?;
    let receipt: Value = serde_json::from_slice(&busy.stdout)?;
    ensure!(
        !busy.status.success() && receipt["failureReason"] == "busy",
        "concurrent SMTP: {receipt}"
    );
    first.kill().await?;
    drop(mail);
    tokio::select! {
        receipt = maintain(installation,tenant,"smtp",id) => {
            let receipt = receipt?;
            ensure!(receipt["state"] == "unknown" && receipt["failureReason"] == "submission_unknown", "restarted SMTP: {receipt}");
        }
        _ = listener.accept() => anyhow::bail!("restarted installer opened a second SMTP connection"),
    }
    Ok(())
}

async fn active_storage(business: &mut Browser, path: &str, revision: i64) -> Result<()> {
    // #3448 makes the directory observational. Let the running content consumer load the binding.
    use sha2::{Digest, Sha256};
    let base = path
        .strip_suffix("/storage/connections")
        .context("tenant storage path")?;
    let payload = b"qualification binding";
    let (status,upload)=business.call(Method::POST,&format!("{base}/agent-packages/uploads"),
        Some(json!({"operationId":Uuid::new_v4(),"filename":"qualification-agent.exe","length":payload.len(),"sha256":Sha256::digest(payload).as_slice()})),None).await?;
    ensure!(status == 200, "prepare content upload: {status} {upload}");
    let href = upload["href"].as_str().context("upload href")?;
    let wrote = business
        .request(Method::PATCH, &format!("{href}?offset=0"))
        .header("content-type", "application/octet-stream")
        .body(payload.to_vec())
        .send()
        .await?;
    ensure!(
        wrote.status().is_success(),
        "upload to active S3: {}",
        wrote.status()
    );
    let (status, active) = business.call(Method::GET, path, None, None).await?;
    ensure!(
        status == 200
            && active["activeRevision"] == revision
            && active["applied"]["revision"] == revision,
        "active S3: {active}"
    );
    Ok(())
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
    let coordinates = Coordinates {
        installation,
        source,
        directory,
        a,
        b,
        old: Uuid::new_v4(),
        current: Uuid::new_v4(),
    };
    let profile = Box::pin(coordinates.storage_candidates(business, peer, operator)).await?;
    Box::pin(coordinates.peer_storage(peer, &profile)).await?;
    Box::pin(coordinates.storage_migration(business, profile, operator)).await?;
    Box::pin(coordinates.smtp(business, peer, operator)).await
}

struct Coordinates<'a> {
    installation: Value,
    source: &'a Value,
    directory: &'a Path,
    a: Uuid,
    b: Uuid,
    old: Uuid,
    current: Uuid,
}

impl Coordinates<'_> {
    async fn storage_request(&self, tenant: Uuid, profile: &Value, expected: i64) -> Result<Value> {
        let locator = Path::new(
            self.source["deployment"]["trust_file"]
                .as_str()
                .context("CA path")?,
        )
        .with_file_name("material-profile.json");
        let prefix = profile["target"]["prefix"].as_str().context("S3 prefix")?;
        let output = tokio::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../hack/t2_material_storage.py"
            ))
            .arg(locator)
            .arg(tenant.to_string())
            .arg(prefix)
            .output()
            .await?;
        ensure!(
            output.status.success(),
            "could not provision scoped test workload"
        );
        let credentials: Value = serde_json::from_slice(&output.stdout)?;
        Ok(
            json!({"expectedRevision":expected,"target":profile["target"],"credentials":credentials}),
        )
    }
    async fn storage_candidates(
        &self,
        business: &mut Browser,
        peer: &mut Browser,
        operator: &sqlx::PgPool,
    ) -> Result<Value> {
        let (a, b, old, current) = (self.a, self.b, self.old, self.current);
        let ca = &self.source["deployment"]["trust_file"];
        let provider_dir = Path::new(ca.as_str().context("CA path")?)
            .parent()
            .context("provider directory")?;
        let mut profile: Value =
            serde_json::from_slice(&std::fs::read(provider_dir.join("material-profile.json"))?)?;
        let original_ca = profile["ca_file"].clone();
        let mut mixed = NamedTempFile::new()?;
        mixed.write_all(&std::fs::read(original_ca.as_str().context("CA file")?)?)?;
        mixed.write_all(b"-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n-----END PRIVATE KEY-----\n")?;
        profile["ca_file"] = json!(mixed.path());
        change(
            &self.installation,
            a,
            json!({"kind":"approve_s3","profile":profile}),
        )
        .await?;
        let mut duplicate = profile.clone();
        duplicate["id"] = json!("other");
        let conflict = change(
            &self.installation,
            a,
            json!({"kind":"approve_s3","profile":duplicate}),
        )
        .await
        .unwrap_err();
        ensure!(
            conflict.to_string().contains("target_already_approved"),
            "{conflict}"
        );
        profile["ca_file"] = original_ca;
        let original = self.storage_request(a, &profile, 0).await?;
        let path = format!("/api/v1/tenants/{a}/storage/connections");
        let receipt = submit(business, &path, 202, &original, old).await?;
        ensure!(receipt["revision"] == 1);
        let (denied, _) = peer
            .call(
                Method::POST,
                &format!("/api/v1/tenants/{b}/storage/connections"),
                Some(original.clone()),
                Some(old),
            )
            .await?;
        ensure!(
            denied == 409,
            "peer used unapproved storage profile: {denied}"
        );
        profile["target"]["prefix"] = json!("second");
        change(
            &self.installation,
            a,
            json!({"kind":"approve_s3","profile":profile}),
        )
        .await?;
        ensure!(submit(business, &path, 202, &original, old).await? == receipt);
        ensure!(
            maintain(&self.installation, a, "s3", old).await?["failureReason"]
                == "profile_unavailable"
        );
        sqlx::query("UPDATE mdm_content_connections.versions SET expires_at=extract(epoch FROM statement_timestamp())::bigint-1 WHERE tenant_id=$1 AND operation_id=$2")
            .bind(a).bind(old).execute(operator).await?;
        let expired = maintain(&self.installation, a, "s3", old).await?;
        ensure!(
            expired["state"] == "rejected" && expired["failureReason"] == "credentials_expired",
            "{expired}"
        );
        let body = self.storage_request(a, &profile, 1).await?;
        submit(business, &path, 202, &body, current).await?;
        let bound:Vec<(String,Vec<u8>)>=sqlx::query_as("SELECT target->>'prefix',private_ca FROM mdm_content_connections.versions WHERE tenant_id=$1 ORDER BY revision")
        .bind(a).fetch_all(operator).await?;
        let ca_bytes = std::fs::read(ca.as_str().context("CA path")?)?;
        ensure!(
            bound
                == [
                    ("first".into(), ca_bytes.clone()),
                    ("second".into(), ca_bytes)
                ]
        );
        let qualified = maintain(&self.installation, a, "s3", current).await?;
        ensure!(
            qualified["state"] == "qualified",
            "RustFS qualification: {qualified}"
        );
        Ok(profile)
    }
    async fn peer_storage(&self, peer: &mut Browser, profile: &Value) -> Result<()> {
        let (b, current) = (self.b, self.current);
        let mut peer_profile = profile.clone();
        peer_profile["target"]["prefix"] = json!("second/nested");
        change(
            &self.installation,
            b,
            json!({"kind":"approve_s3","profile":peer_profile}),
        )
        .await?;
        submit(
            peer,
            &format!("/api/v1/tenants/{b}/storage/connections"),
            202,
            &self.storage_request(b, &peer_profile, 0).await?,
            current,
        )
        .await?;
        let peer_result = maintain(&self.installation, b, "s3", current).await?;
        ensure!(
            peer_result["state"] == "qualified",
            "peer qualification with same operation ID: {peer_result}"
        );
        Ok(())
    }
    async fn storage_migration(
        &self,
        business: &mut Browser,
        profile: Value,
        operator: &sqlx::PgPool,
    ) -> Result<()> {
        let a = self.a;
        let path = format!("/api/v1/tenants/{a}/storage/connections");
        let migrations = format!("/api/v1/tenants/{a}/storage/migrations");
        business.call(Method::GET, &path, None, None).await?;
        let (status, history) = business.call(Method::GET, &migrations, None, None).await?;
        ensure!(status == 200, "migration directory: {history}");
        let migration = Uuid::new_v4();
        let migration_body =
            json!({"expectedStorageRevision":history["storageRevision"],"targetRevision":2});
        submit(business, &migrations, 202, &migration_body, migration).await?;
        let storage_input = |op| {
            serde_json::from_value(
                json!({"runtime_file":self.directory.join("runtime.json"),"tenant":a,"owner_database":self.installation["owner_database"],"operation_id":op}),
            )
        };
        let withdraw = json!({"kind":"withdraw_s3","id":"primary"});
        change(&self.installation, a, withdraw.clone()).await?;
        let blocked = Box::pin(crate::installation::content_storage::maintain(
            storage_input(migration)?,
        ))
        .await?;
        ensure!(blocked.blocked_reason.as_deref() == Some("profile_unavailable"));
        change(
            &self.installation,
            a,
            json!({"kind":"approve_s3","profile":profile}),
        )
        .await?;
        let mut writer = operator.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock_shared(hashtextextended($1,30041))")
            .bind(a.to_string())
            .execute(&mut *writer)
            .await?;
        let frozen = Box::pin(crate::installation::content_storage::maintain(
            storage_input(migration)?,
        ))
        .await?;
        ensure!(frozen.phase == rss_mdm_content_service::migration::Phase::Preparing);
        let rejected = change(&self.installation, a, withdraw).await.unwrap_err();
        ensure!(
            rejected.to_string().contains("profile_in_use_by_migration"),
            "{rejected}"
        );
        writer.rollback().await?;
        let committed = Box::pin(crate::installation::content_storage::maintain(
            storage_input(migration)?,
        ))
        .await?;
        ensure!(
            committed.phase == rss_mdm_content_service::migration::Phase::Committed,
            "{phase:?}: {reason:?}",
            phase = committed.phase,
            reason = committed.blocked_reason
        );
        self.check_profile_withdrawal(business, profile).await
    }

    async fn check_profile_withdrawal(
        &self,
        business: &mut Browser,
        mut profile: Value,
    ) -> Result<()> {
        let a = self.a;
        let path = format!("/api/v1/tenants/{a}/storage/connections");
        let migrations = format!("/api/v1/tenants/{a}/storage/migrations");
        profile["target"]["prefix"] = json!("third");
        change(
            &self.installation,
            a,
            json!({"kind":"approve_s3","profile":profile}),
        )
        .await?;
        active_storage(business, &path, 2).await?;
        let third = Uuid::new_v4();
        let body = self.storage_request(a, &profile, 2).await?;
        submit(business, &path, 202, &body, third).await?;
        let qualified = maintain(&self.installation, a, "s3", third).await?;
        ensure!(
            qualified["state"] == "qualified",
            "updated RustFS target: {qualified}"
        );
        let (_, history) = business.call(Method::GET, &migrations, None, None).await?;
        let migration_body =
            json!({"expectedStorageRevision":history["storageRevision"],"targetRevision":3});
        change(
            &self.installation,
            a,
            json!({"kind":"withdraw_s3","id":"primary"}),
        )
        .await?;
        let denied = maintain(&self.installation, a, "s3", third).await?;
        ensure!(denied["state"] == "qualified" && denied["failureReason"] == "profile_unavailable");
        change(
            &self.installation,
            a,
            json!({"kind":"approve_s3","profile":profile}),
        )
        .await?;
        let (_, resumed) = business
            .call(
                Method::GET,
                &format!("{path}/operations/{third}"),
                None,
                None,
            )
            .await?;
        ensure!(resumed["failureReason"] == "activation_pending");
        change(
            &self.installation,
            a,
            json!({"kind":"withdraw_s3","id":"primary"}),
        )
        .await?;
        submit(business, &migrations, 409, &migration_body, Uuid::new_v4()).await?;
        active_storage(business, &path, 2).await?;
        Ok(())
    }
    async fn smtp(
        &self,
        business: &mut Browser,
        peer: &mut Browser,
        operator: &sqlx::PgPool,
    ) -> Result<()> {
        let (a, b, old) = (self.a, self.b, self.old);
        let ca = &self.source["deployment"]["trust_file"];
        let smtp = format!("/api/v1/tenants/{a}/smtp");
        let cert = Path::new(
            self.source["deployment"]["certificate_file"]
                .as_str()
                .context("server cert")?,
        );
        let key = Path::new(
            self.source["deployment"]["private_key_file"]
                .as_str()
                .context("server key")?,
        );
        let mut first = crate::provider_http_t2_support::Listener::from_files(cert, key).await?;
        let mut second = crate::provider_http_t2_support::Listener::from_files(cert, key).await?;
        let profile = json!({"id":"mail","hostname":"mdm.example.test","address":first.address()?,"tls":"implicit","ca_file":ca});
        change(
            &self.installation,
            a,
            json!({"kind":"approve_smtp","profile":profile}),
        )
        .await?;
        let body = json!({"expectedRevision":0,"profile":"mail","sender":"sender@example.org","recipient":"recipient@example.org","username":"local","password":"fixture"});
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
            tokio::try_join!(maintain(&self.installation, a, "smtp", old), async {
                use tokio::io::AsyncWriteExt;
                let mut mail = first.smtp_data(old).await?;
                change(
                    &self.installation,
                    b,
                    json!({"kind":"approve_smtp","profile":profile}),
                )
                .await?;
                let other = maintain(&self.installation, a, "s3", old).await?;
                ensure!(
                    other["failureReason"] == "credentials_expired",
                    "another material could not acquire the shared installation"
                );
                mail.write_all(b"250 accepted\r\n").await?;
                Ok(())
            })
        })
        .await??;
        ensure!(accepted["state"] == "accepted");
        Box::pin(self.rotate_smtp(
            business,
            operator,
            profile,
            body,
            &mut second,
            (first.address()?, accepted),
        ))
        .await
    }
    async fn rotate_smtp(
        &self,
        business: &mut Browser,
        operator: &sqlx::PgPool,
        mut profile: Value,
        mut body: Value,
        second: &mut crate::provider_http_t2_support::Listener,
        previous: (SocketAddr, Value),
    ) -> Result<()> {
        let (a, old, current) = (self.a, self.old, self.current);
        let smtp = format!("/api/v1/tenants/{a}/smtp");
        profile["address"] = json!(second.address()?);
        change(
            &self.installation,
            a,
            json!({"kind":"approve_smtp","profile":profile}),
        )
        .await?;
        body["expectedRevision"] = json!(1);
        submit(business, &smtp, 202, &body, current).await?;
        let (status, seen) = business.call(Method::GET, &smtp, None, None).await?;
        ensure!(status == 200 && seen["selectedRevision"] == 1 && seen["latest"]["revision"] == 2);
        ensure!(maintain(&self.installation, a, "smtp", old).await? == previous.1);
        let (accepted, ()) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::try_join!(
                maintain(&self.installation, a, "smtp", current),
                second.accept_message(current)
            )
        })
        .await??;
        ensure!(accepted["state"] == "accepted" && accepted["revision"] == 2);
        let interrupted = Uuid::new_v4();
        body["expectedRevision"] = json!(2);
        submit(business, &smtp, 202, &body, interrupted).await?;
        tokio::time::timeout(
            Duration::from_secs(30),
            restart_smtp(&self.installation, a, interrupted, second),
        )
        .await??;
        let pending = Uuid::new_v4();
        body["expectedRevision"] = json!(3);
        submit(business, &smtp, 202, &body, pending).await?;
        change(
            &self.installation,
            a,
            json!({"kind":"withdraw_smtp","id":"mail"}),
        )
        .await?;
        ensure!(
            maintain(&self.installation, a, "smtp", pending).await?["failureReason"]
                == "profile_unavailable"
        );
        change(
            &self.installation,
            a,
            json!({"kind":"approve_smtp","profile":profile}),
        )
        .await?;
        body["expectedRevision"] = json!(4);
        submit(business, &smtp, 202, &body, Uuid::new_v4()).await?;
        self.check_superseded_smtp(business, pending).await?;
        let endpoints: Vec<String> = sqlx::query_scalar(
        "SELECT endpoint->>'address' FROM mdm_mail.versions WHERE tenant_id=$1 ORDER BY revision",
    )
    .bind(a)
    .fetch_all(operator)
    .await?;
        ensure!(
            endpoints
                == [
                    previous.0.to_string(),
                    second.address()?.to_string(),
                    second.address()?.to_string(),
                    second.address()?.to_string(),
                    second.address()?.to_string()
                ]
        );
        Ok(())
    }
    async fn check_superseded_smtp(&self, business: &mut Browser, pending: Uuid) -> Result<()> {
        let a = self.a;
        let smtp = format!("/api/v1/tenants/{a}/smtp");
        let (status, original) = business
            .call(
                Method::GET,
                &format!("{smtp}/operations/{pending}"),
                None,
                None,
            )
            .await?;
        ensure!(
            status == 200
                && original["state"] == "superseded"
                && maintain(&self.installation, a, "smtp", pending).await?["state"]
                    == original["state"],
            "superseded SMTP: {original}"
        );
        Ok(())
    }
}
