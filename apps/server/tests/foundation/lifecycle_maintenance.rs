//! The real installation owner observes a running App, rotates, and restores quiesced state.
use super::*;
use crate::installation::{backup, configure, install, protection, runtime_files};
use std::path::PathBuf;
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

#[path = "lifecycle_maintenance_oidc.rs"]
mod oidc;

pub(super) struct Gateway {
    pub address: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Gateway {
    fn drop(&mut self) {
        self.task.abort();
    }
}
struct Listener {
    tcp: tokio::net::TcpListener,
    tls: TlsAcceptor,
}
impl axum::serve::Listener for Listener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = SocketAddr;
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, peer) = self.tcp.accept().await.unwrap();
            if let Ok(Ok(stream)) =
                tokio::time::timeout(Duration::from_secs(5), self.tls.accept(stream)).await
            {
                return (stream, peer);
            }
        }
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}
impl Gateway {
    pub async fn probe(&self, trust: &Path) -> Result<()> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .add_root_certificate(reqwest::Certificate::from_pem(&std::fs::read(trust)?)?)
            .resolve("mdm.example.test", self.address)
            .build()?;
        let response = client
            .get(format!(
                "https://mdm.example.test:{}/readyz",
                self.address.port()
            ))
            .header("host", "mdm.example.test")
            .send()
            .await
            .context("real gateway readiness transport")?;
        let status = response.status();
        let body = response.text().await?;
        ensure!(
            status.is_success(),
            "real gateway readiness: {status}: {body}"
        );
        let value: Value = serde_json::from_str(&body)?;
        ensure!(
            value["ready"] == true,
            "real gateway reports unready: {value}"
        );
        Ok(())
    }
    pub async fn open(backend: SocketAddr, certificate: &Path, key: &Path) -> Result<Self> {
        let tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_file(certificate)?],
                PrivateKeyDer::from_pem_file(key)?,
            )?;
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = tcp.local_addr()?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(8))
            .build()?;
        let router = axum::Router::new().route(
            "/readyz",
            axum::routing::get(move |headers: axum::http::HeaderMap| {
                let client = client.clone();
                async move {
                    use axum::response::IntoResponse;
                    let host = headers
                        .get("host")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("mdm.example.test");
                    let response = client
                        .get(format!("http://{backend}/readyz"))
                        .header("host", host)
                        .header("x-rss-public-origin", format!("https://{host}"))
                        .header("x-forwarded-for", "127.0.0.1")
                        .send()
                        .await;
                    match response {
                        Ok(response) => (
                            response.status(),
                            response.bytes().await.unwrap_or_default(),
                        )
                            .into_response(),
                        Err(_) => axum::http::StatusCode::BAD_GATEWAY.into_response(),
                    }
                }
            }),
        );
        let task = tokio::spawn(async move {
            axum::serve(
                Listener {
                    tcp,
                    tls: TlsAcceptor::from(Arc::new(tls)),
                },
                router,
            )
            .await
            .unwrap();
        });
        Ok(Self { address, task })
    }
}
pub(super) struct Running {
    pub(super) stores: crate::telemetry::InstalledStores,
    pub(super) admission: Arc<std::sync::OnceLock<rss_runtime::AdmissionGate>>,
    pub(super) telemetry: Arc<std::sync::OnceLock<Arc<rss_mdm_telemetry_service::Service>>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<std::result::Result<(), crate::ProcessError>>,
}
impl Drop for Running {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}
impl Running {
    #[allow(
        clippy::disallowed_methods,
        reason = "integration supplies the production monotonic clock"
    )]
    pub(super) async fn open(runtime: &Value) -> Result<Self> {
        let config: crate::config::Config = serde_json::from_value(runtime.clone())?;
        let address = config.listen;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let stores = crate::telemetry::InstalledStores::default();
        let telemetry = Arc::new(std::sync::OnceLock::new());
        let admission = Arc::new(std::sync::OnceLock::new());
        let task = tokio::spawn(crate::lifecycle::INSTALLED_ADMISSION.scope(
            admission.clone(),
            crate::telemetry::INSTALLED_SERVICE.scope(
                telemetry.clone(),
                crate::telemetry::INSTALLED_STORES.scope(
                    stores.clone(),
                    Box::pin(crate::serve(
                        config,
                        async move {
                            stopped
                                .await
                                .map_err(|_| std::io::Error::other("test shutdown"))
                        },
                        Arc::new(crate::Monotonic(std::time::Instant::now)),
                    )),
                ),
            ),
        ));
        let mut running = Self {
            stores,
            admission,
            telemetry,
            stop: Some(stop),
            task,
        };
        let client = reqwest::Client::builder().no_proxy().build()?;
        let ready_url = format!("http://{address}/readyz");
        tokio::select! {
            result = &mut running.task => anyhow::bail!("maintenance App exited: {result:?}"),
            ready = tokio::time::timeout(Duration::from_secs(90), super::super::ready(&client, &ready_url)) => { ready??; }
        }
        Ok(running)
    }
    pub(super) async fn close(mut self) -> Result<()> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        tokio::time::timeout(Duration::from_secs(70), &mut self.task).await???;
        Ok(())
    }
}
pub(super) fn desired_path(root: &Path, host: Uuid) -> std::path::PathBuf {
    root.join("installation")
        .join(format!("rss-mdm-{}", host.simple()))
        .join("requested-runtime.json")
}
pub(super) fn desired(root: &Path, host: Uuid) -> Result<Value> {
    Ok(serde_json::from_slice(&std::fs::read(desired_path(
        root, host,
    ))?)?)
}
fn input(value: &Value) -> Result<install::Input> {
    Ok(serde_json::from_value(value.clone())?)
}
async fn capture(root: &Path, source: &Value, name: &str) -> Result<backup::Receipt> {
    let telemetry = serde_json::from_slice(&std::fs::read(
        root.join("installation/telemetry-request.json"),
    )?)?;
    Ok(backup::capture(backup::Request {
        installation: input(source)?,
        operation_id: Uuid::new_v4(),
        directory: root.join(name),
        authorities: vec![],
        telemetry: vec![telemetry],
    })
    .await?)
}

async fn verify_cold_connection_fence(
    root: &Path,
    source: install::Input,
    host: Uuid,
) -> Result<()> {
    use rss_mdm_install_support::maintenance::{fence::connection_fence, journal::Journal};
    use sqlx::Connection;
    let runtime = desired(root, host)?;
    let config: crate::config::Config = serde_json::from_value(runtime.clone())?;
    let login = &config.business_databases.inventory;
    ensure!(login.user == "PUBLIC");
    let mut database = source.database.administrator;
    database.name = login.name.clone();
    let mut admin = sqlx::PgConnection::connect_with(&database.options()?).await?;
    let journal = Journal::open(&root.join("fence-proof"))?;
    connection_fence(&mut admin, &journal, true).await?;
    let denied = sqlx::PgConnection::connect_with(&login.options()?).await;
    connection_fence(&mut admin, &journal, false).await?;
    ensure!(
        denied
            .err()
            .and_then(|e| e.as_database_error()?.code().map(|code| code.into_owned()))
            .as_deref()
            == Some("42501"),
        "fenced database must deny a fresh connection for the quoted login"
    );
    super::deployment_logins::verify_credentials(&runtime, super::SPLIT).await?;
    admin.close().await?;
    Ok(())
}

#[allow(
    clippy::cognitive_complexity,
    reason = "one installation carries original operations through configuration, four rotations and interrupted-provisioning cold recovery"
)]
pub(super) async fn exercise(
    root: &Path,
    source: &Value,
    first: &install::Receipt,
    management: &str,
) -> Result<()> {
    verify_cold_connection_fence(root, input(source)?, first.host_id).await?;
    // The ordinary initial installation must already be cold-backup eligible.
    let initial = capture(root, source, "initial-backup")
        .await
        .context("capture initial installation")?;
    ensure!(
        initial.stage == backup::Stage::Complete,
        "initial cold backup"
    );
    let original = desired(root, first.host_id)?;
    let mut running = Running::open(&original).await?;
    // A real configuration operation changes the full input/binding before key rotation.
    let operation = Uuid::new_v4();
    let change = json!({"installation":source,"operation_id":operation,"tenant":null,
        "expected_revision":original["runtime_binding"]["revision"],"change":{"kind":"enrollment_entries","settings":{"windows":null,"macos":"https://mdm.example.test/enroll"}}});
    let pending = configure::run(serde_json::from_value(change.clone())?).await?;
    ensure!(
        pending.deployment_required && pending.applied.is_none(),
        "desired is not applied"
    );
    ensure!(
        capture(root, source, "unapplied-backup").await.is_err(),
        "pending desired cannot enter cold backup"
    );
    running.close().await?;
    running = Running::open(&desired(root, first.host_id)?).await?;
    let applied = configure::run(serde_json::from_value(change)?).await?;
    ensure!(
        applied.applied.is_some(),
        "configuration observed through actual App"
    );
    let configured = desired(root, first.host_id)?;
    ensure!(
        configured["enrollment_entries"]["macos"] == "https://mdm.example.test/enroll",
        "configuration is retained in the current input"
    );
    // Install each optional key owner through the ordinary configuration command.
    for change in [
        json!({"kind":"oidc_host","settings":{"return_targets":{}}}),
        json!({"kind":"recovery","profile":"mdm","recipient":{"kind":"generate"}}),
        json!({"kind":"channels","settings":{"windows":{"entra":null,"enrollment":{"origin":"https://mdm.example.test"},"management":{"origin":"https://mdm.example.test:8443"},"protocol_protection":null,"provider_id":"RSS-MDM","poll":{"interval_for_first_set_of_retries":15,"number_of_first_retries":0,"interval_for_second_set_of_retries":0,"number_of_second_retries":0,"interval_for_remaining_scheduled_retries":0,"number_of_remaining_scheduled_retries":0,"poll_on_login":true,"all_users_poll_on_first_login":false},"additional_management":[]},"apple":null,"agent":{"mode":"disabled"},"providers":[],"apple_material_roots":[]}}),
    ] {
        let runtime = desired(root, first.host_id)?;
        let request = json!({"installation":source,"operation_id":Uuid::new_v4(),"tenant":if change["kind"] == "oidc_host" {None} else {Some(first.tenant_id)},"expected_revision":runtime["runtime_binding"]["revision"],"change":change});
        let pending = configure::run(serde_json::from_value(request.clone())?)
            .await
            .with_context(|| format!("configure {}", request["change"]["kind"]))?;
        ensure!(
            pending.deployment_required && pending.applied.is_none(),
            "material change awaits deployment"
        );
        running.close().await?;
        running = Running::open(&desired(root, first.host_id)?).await?;
        ensure!(
            configure::run(serde_json::from_value(request)?)
                .await?
                .applied
                .is_some(),
            "material configuration observed"
        );
    }
    running = Box::pin(oidc::exercise(root, source, first, running)).await?;
    for (purpose, path) in [
        (
            protection::Purpose::Native,
            "/native_protection/active_file",
        ),
        (
            protection::Purpose::Windows,
            "/native_protocols/windows/protocol_protection/active_file",
        ),
        (
            protection::Purpose::OidcCredentials,
            "/identity/oidc/active_credential_key",
        ),
        (
            protection::Purpose::Recovery,
            "/recovery_credentials/active_key",
        ),
    ] {
        let before = desired(root, first.host_id)?;
        let rotation = Uuid::new_v4();
        let request = || protection::Request {
            installation: input(source).unwrap(),
            purpose,
            operation_id: rotation,
        };
        let distributed = protection::rotate(request())
            .await
            .with_context(|| format!("distribute {path}"))?;
        ensure!(
            distributed.phase == protection::Phase::Distributing,
            "old process does not acknowledge read phase"
        );
        let read = desired(root, first.host_id)?;
        ensure!(
            read.pointer(path) == before.pointer(path),
            "read phase keeps original writer"
        );
        running.close().await?;
        running = Running::open(&read).await?;
        ensure!(
            protection::rotate(request())
                .await
                .with_context(|| format!("activate {path}"))?
                .phase
                == protection::Phase::Activating,
            "write phase awaits a new process"
        );
        let write = desired(root, first.host_id)?;
        ensure!(
            write.pointer(path) != before.pointer(path),
            "write phase selects the new key"
        );
        running.close().await?;
        running = Running::open(&write).await?;
        let mut finished = protection::rotate(request())
            .await
            .with_context(|| format!("rewrap {path}"))?;
        for _ in 0..8 {
            if finished.phase == protection::Phase::Complete {
                break;
            }
            finished = protection::rotate(request()).await?;
        }
        ensure!(
            finished.phase == protection::Phase::Complete,
            "rotation settles original work"
        );
        ensure!(
            protection::rotate(request()).await?.key_id == finished.key_id,
            "rotation replay preserves key"
        );
        let marker: Option<Uuid> = serde_json::from_slice(&std::fs::read(
            root.join("installation/protection-operation.json"),
        )?)?;
        ensure!(marker.is_none(), "rotation releases maintenance marker");
    }
    let write = desired(root, first.host_id)?;
    ensure!(
        write["enrollment_entries"] == configured["enrollment_entries"],
        "all rotations preserve prior configuration"
    );
    let mut browser = Browser::new(source["listen"].as_str().context("listen")?.parse()?)?;
    browser
        .login(management, "platform", "Installation-platform-admin!42")
        .await?;
    let administrator = input(source)?.database.administrator;
    let mut database = administrator.clone();
    database.name = source["database"]["name"].as_str().unwrap().into();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect_with(database.options()?)
        .await?;
    let mut pending = Vec::new();
    let mut running = Some(running);
    // Inject at real transaction boundaries; never fabricate the pending tenant or account.
    for (stage, table, condition) in [
        (
            "reserved",
            "public.mdm_tenants",
            "NEW.used AND NOT OLD.used",
        ),
        (
            "used",
            "public.mdm_tenant_operations",
            "NEW.action='administrator_create'",
        ),
        ("account", "mdm_initialization.baselines", "true"),
    ] {
        let operation = Uuid::new_v4();
        let event = if stage == "used" { "INSERT" } else { "UPDATE" };
        let sql = format!(
            "CREATE FUNCTION public.maintenance_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF {condition} THEN RAISE EXCEPTION 'maintenance boundary'; END IF; RETURN NEW; END $$; CREATE TRIGGER maintenance_fault BEFORE {event} ON {table} FOR EACH ROW EXECUTE FUNCTION public.maintenance_fault()"
        );
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&pool)
            .await?;
        let body = json!({"name":format!("Pending {stage}"),"administratorLogin":"administrator","administratorPassword":"Pending-installation-admin!42"});
        let _ = browser
            .call(
                Method::POST,
                "/api/v1/tenant-administration/provisionings",
                Some(body.clone()),
                Some(operation),
            )
            .await;
        let row: (Uuid, Value, Value) = sqlx::query_as("SELECT tenant_id,request,receipt FROM public.mdm_tenant_operations WHERE operation_id=$1 AND action='provision'").bind(operation).fetch_one(&pool).await?;
        let used: bool =
            sqlx::query_scalar("SELECT used FROM public.mdm_tenants WHERE tenant_id=$1")
                .bind(row.0)
                .fetch_one(&pool)
                .await?;
        let account: Option<Value> = sqlx::query_scalar("SELECT receipt FROM public.mdm_tenant_operations WHERE operation_id=$1 AND action='administrator_create'").bind(Uuid::parse_str(row.1["administratorOperationId"].as_str().unwrap())?).fetch_optional(&pool).await?;
        ensure!(
            used == (stage != "reserved") && account.is_some() == (stage == "account"),
            "actual provisioning boundary {stage}"
        );
        pending.push((operation, row.0, row.1, body, account));
        if stage == "account" {
            running.take().context("running App")?.close().await?;
        }
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DROP TRIGGER maintenance_fault ON {table}; DROP FUNCTION public.maintenance_fault()"
        )))
        .execute(&pool)
        .await?;
        if stage == "account" {
            break;
        }
    }
    let mut accounts = vec![
        json!({"tenant_id":management,"account":{"principal_id":first.platform_principal_id,"login":"platform","password_file":root.join("platform-password")}}),
        json!({"tenant_id":first.tenant_id,"account":{"principal_id":first.administrator_id,"login":"administrator","password_file":root.join("administrator-password")}}),
    ];
    private(
        &root.join("second-password"),
        "Installation-second-admin!42",
    )?;
    private(
        &root.join("pending-password"),
        "Pending-installation-admin!42",
    )?;
    let existing: Vec<(Uuid,String)> = sqlx::query_as("SELECT tenant_id,receipt->'result'->>'principalId' FROM public.mdm_tenant_operations WHERE action='administrator_create'").fetch_all(&pool).await?;
    for (tenant, principal) in existing {
        let password = if pending.iter().any(|row| row.1 == tenant) {
            "pending-password"
        } else {
            "second-password"
        };
        accounts.push(json!({"tenant_id":tenant,"account":{"principal_id":principal,"login":"administrator","password_file":root.join(password)}}));
    }
    pool.close().await;
    let archived = capture(root, source, "current-backup")
        .await
        .context("capture current installation")?;
    ensure!(
        archived.stage == backup::Stage::Complete,
        "current cold backup"
    );
    let telemetry: Value = serde_json::from_slice(&std::fs::read(
        root.join("installation/telemetry-request.json"),
    )?)?;
    let mut admin = sqlx::PgConnection::connect_with(&administrator.options()?).await?;
    use sqlx::Connection;
    for name in [
        database.name.as_str(),
        telemetry["administrator"]["name"].as_str().unwrap(),
    ] {
        reset_fixture_database(&mut admin, name).await?;
    }
    admin.close().await?;
    for directory in ["installation", "runtime", "gateway", "content"] {
        std::fs::remove_dir_all(root.join(directory))?;
    }
    let restore: backup::Restore = serde_json::from_value(
        json!({"directory":root.join("current-backup"),"operation_id":Uuid::new_v4(),"backup_manifest_sha256":archived.manifest_sha256,"administrator":database,"accounts":accounts}),
    )?;
    // Poll the complete restore owner independently of this long journey
    // and the outer installation test; debug builds otherwise nest their poll stacks.
    let restored = tokio::spawn(backup::restore(restore))
        .await
        .context("restore task")?
        .with_context(|| {
            let progress = std::fs::read(root.join("current-backup/restore-progress.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
            format!(
                "restore current installation at {:?}",
                progress.and_then(|value| value.get("stage").cloned())
            )
        })?;
    ensure!(
        restored.stage == backup::Stage::Complete,
        "restore accepts pending tenants without phantom accounts"
    );
    ensure!(
        desired(root, first.host_id)? == write,
        "restore retains the latest complete input and key"
    );
    super::deployment_logins::verify_credentials(&write, super::SPLIT).await?;
    let running = Running::open(&desired(root, first.host_id)?).await?;
    runtime_files::observe_installation(input(source)?).await?;
    let mut browser = Browser::new(source["listen"].as_str().unwrap().parse()?)?;
    browser
        .login(management, "platform", "Installation-platform-admin!42")
        .await?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(database.options()?)
        .await?;
    for (operation, _, request, body, _) in &pending {
        let unchanged: Value = sqlx::query_scalar(
            "SELECT request FROM public.mdm_tenant_operations WHERE operation_id=$1",
        )
        .bind(operation)
        .fetch_one(&pool)
        .await?;
        assert_eq!(&unchanged, request);
        let (status, value) = browser
            .call(
                Method::POST,
                "/api/v1/tenant-administration/provisionings",
                Some(body.clone()),
                Some(*operation),
            )
            .await?;
        ensure!(
            matches!(status, 200 | 202 | 503),
            "resume pending: {status}: {value}"
        );
    }
    for (operation, tenant, _, _, _) in pending {
        browser.configured(operation).await?;
        let mut business = Browser::new(browser.address)?;
        business
            .login(
                &tenant.to_string(),
                "administrator",
                "Pending-installation-admin!42",
            )
            .await?;
        business.defaults(&tenant.to_string(), &pool).await?;
    }
    pool.close().await;
    let running = Box::pin(ca_replay(root, source, first, running)).await?;
    running.close().await?;
    Ok(())
}

async fn initialize_ca(path: &Path) -> Result<configure::Receipt> {
    let output = tokio::time::timeout(
        Duration::from_secs(120),
        tokio::process::Command::new(std::env::var("RSS_MDM_T2_BIN")?)
            .arg("initialize-ca")
            .arg("--config")
            .arg(path)
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    ensure!(
        output.status.success(),
        "initialize-ca failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

async fn ca_replay(
    root: &Path,
    source: &Value,
    first: &install::Receipt,
    mut running: Running,
) -> Result<Running> {
    let settings: Value = serde_json::from_slice(&std::fs::read(
        crate::authority_t2_support::Inputs::load()?
            .directory
            .join("initialize-ca.json"),
    )?)?;
    let cli = root.join("initialize-ca-input.json");
    private(
        &cli,
        serde_json::to_vec(
            &json!({"installation":source,"tenant":first.tenant_id,"settings":settings}),
        )?,
    )?;
    let original = desired(root, first.host_id)?;
    initialize_ca(&cli).await?;
    let prepared = desired(root, first.host_id)?;
    let purpose = prepared["device_pki"][0]["purpose"]
        .as_str()
        .context("prepared CA purpose")?
        .replace('_', "-");
    let bindings_path = root
        .join("installation")
        .join(format!("ca-bindings-{}.json", first.tenant_id));
    let bindings: Value = serde_json::from_slice(&std::fs::read(&bindings_path)?)?;
    let trust_file = PathBuf::from(
        bindings[&purpose]["trust_file"]
            .as_str()
            .context("original CA admission snapshot")?,
    );
    let trust_bytes = std::fs::read(&trust_file)?;
    let trust: rss_mdm_agent_wire::pki::Trust = serde_json::from_slice(&trust_bytes)?;
    use base64::Engine as _;
    let crl = openssl::x509::X509Crl::from_der(
        &base64::engine::general_purpose::STANDARD.decode(&trust.issuers[0].crl)?,
    )?;
    let before = &prepared["device_pki"][0];
    let key = std::fs::read(
        before["provisioner_key_file"]
            .as_str()
            .context("CA provisioner key")?,
    )?;
    let kid = before["kid"].clone();
    let operation = prepared["runtime_binding"]["operation_id"]
        .as_str()
        .context("CA operation")?;
    // Keep the prepared material and candidate, but reproduce interruption before publication.
    std::fs::remove_file(
        root.join("installation")
            .join(format!("configuration-{operation}/receipt.json")),
    )?;
    std::fs::write(
        desired_path(root, first.host_id),
        serde_json::to_vec(&original)?,
    )?;
    let other = json!({"installation":source,"operation_id":Uuid::new_v4(),"tenant":null,
        "expected_revision":original["runtime_binding"]["revision"],"change":{"kind":"enrollment_entries","settings":{"windows":null,"macos":"https://mdm.example.test/after-ca"}}});
    Box::pin(configure::run(serde_json::from_value(other)?)).await?;
    let advanced = desired(root, first.host_id)?;
    let remaining = openssl::asn1::Asn1Time::days_from_now(0)?
        .diff(crl.next_update().context("fixture CRL nextUpdate")?)?;
    let remaining = i64::from(remaining.days) * 86400 + i64::from(remaining.secs);
    ensure!(
        remaining <= 20,
        "recovery fixture requires a short-lived CRL"
    );
    tokio::time::sleep(Duration::from_secs(remaining.max(0) as u64 + 1)).await;
    ensure!(
        rss_mdm_device_trust::DeviceTrust::new(
            trust.clone(),
            trust.purpose,
            time::OffsetDateTime::now_utc().unix_timestamp()
        )
        .is_err(),
        "the original CA admission snapshot must have expired"
    );
    // The caller repeats the exact initialize-ca input: operation and revision are selected by its owner.
    initialize_ca(&cli).await?;
    let resumed = desired(root, first.host_id)?;
    let bindings: Value = serde_json::from_slice(&std::fs::read(&bindings_path)?)?;
    let resumed_trust_file = PathBuf::from(
        bindings[&purpose]["trust_file"]
            .as_str()
            .context("successor CA admission snapshot")?,
    );
    ensure!(resumed_trust_file != trust_file);
    ensure!(
        std::fs::read(&trust_file)? == trust_bytes,
        "original snapshot changed"
    );
    let current: rss_mdm_agent_wire::pki::Trust =
        serde_json::from_slice(&std::fs::read(resumed_trust_file)?)?;
    rss_mdm_device_trust::DeviceTrust::new(
        current.clone(),
        current.purpose,
        time::OffsetDateTime::now_utc().unix_timestamp(),
    )?;
    ensure!(
        resumed["runtime_binding"]["operation_id"] != prepared["runtime_binding"]["operation_id"]
    );
    ensure!(
        resumed["runtime_binding"]["revision"].as_u64()
            == advanced["runtime_binding"]["revision"]
                .as_u64()
                .map(|v| v + 1)
    );
    ensure!(
        resumed["enrollment_entries"] == advanced["enrollment_entries"],
        "CA recovery overwrote a newer host setting"
    );
    let after = &resumed["device_pki"][0];
    ensure!(
        after["kid"] == kid
            && std::fs::read(
                after["provisioner_key_file"]
                    .as_str()
                    .context("resumed CA key")?
            )? == key
    );
    running.close().await?;
    running = Running::open(&resumed).await?;
    initialize_ca(&cli).await?;
    let id = resumed["runtime_binding"]["operation_id"]
        .as_str()
        .context("resumed CA operation")?;
    let receipt: configure::Receipt = serde_json::from_slice(&std::fs::read(
        root.join("installation")
            .join(format!("configuration-{id}/receipt.json")),
    )?)?;
    ensure!(
        receipt.applied.is_some(),
        "resumed CA configuration was not applied"
    );
    Ok(running)
}

/// Called only on the isolated databases created by this installation proof.
pub(super) async fn reset_fixture_database(
    admin: &mut sqlx::PgConnection,
    name: &str,
) -> Result<()> {
    ensure!(
        name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "fixture database identifier"
    );
    let owner: String = sqlx::query_scalar(
        "SELECT pg_get_userbyid(datdba)::text FROM pg_database WHERE datname=$1",
    )
    .bind(name)
    .fetch_one(&mut *admin)
    .await?;
    ensure!(
        owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "fixture database owner"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE {name} WITH (FORCE)"
    )))
    .execute(&mut *admin)
    .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE {name} OWNER {owner} TEMPLATE template0"
    )))
    .execute(&mut *admin)
    .await?;
    Ok(())
}
