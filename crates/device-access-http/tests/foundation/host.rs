//! Concrete standalone application: initialize its management account, serve TLS and drain.
use super::*;
use anyhow::Context as _;
use std::{os::unix::fs::PermissionsExt, path::Path};

pub(super) fn private(path: &Path, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

pub struct InstalledHost {
    pub runtime_file: std::path::PathBuf,
    pub accounts: Vec<rss_da_app::maintenance::OriginalAccount>,
}
pub async fn initialize(
    c: &Context,
    m: &material::Material,
    registration: &registration::agent::da::RegistrationService,
    browser_address: std::net::SocketAddr,
    protocol_address: std::net::SocketAddr,
) -> Result<(serde_json::Value, InstalledHost)> {
    let management: Uuid =
        sqlx::query_scalar("SELECT management_tenant_id FROM rss_da.authorization_installation")
            .fetch_one(&c.operator)
            .await?;
    let origin = format!("https://localhost:{}", browser_address.port());
    assert_eq!(origin, c.browser_origin);
    let trust = registration.trust(c.execution()).await?.trust.public()?;
    let trust_file = m.directory.join("host-trust.json");
    private(&trust_file, &serde_json::to_vec(&trust)?)?;
    let cursor = m.directory.join("host-cursor.key");
    private(&cursor, &[7; 32])?;
    std::fs::set_permissions(
        m.directory.join("provider.pk8"),
        std::fs::Permissions::from_mode(0o600),
    )?;
    let runtime_file = m.directory.join("host-runtime.json");
    let listener = |address: std::net::SocketAddr, origin: &str| {
        serde_json::json!({
            "listen":address,"origin":origin,"certificate_file":m.directory.join("server.pem"),
            "private_key_file":m.directory.join("server.key")
        })
    };
    let example: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../deployment/da-config.example.json"
    ))?;
    let mut http = example["http"].clone();
    http["max_connections"] = 4.into();
    let authorities = [business::authority_id(), business::second_authority()].map(|id| {
        rss_mdm_device_access_runtime::platform::DeploymentAuthority {
            id,
            public_key: ring::signature::KeyPair::public_key(&business::signing_key(id))
                .as_ref()
                .try_into()
                .unwrap(),
        }
    });
    // The registration, browser and cold-restore clients all originate at the same loopback peer.
    let mut identity_policy = example["identity_policy"].clone();
    identity_policy["source_attempts"] = 64.into();
    let value = serde_json::json!({
        "identity_policy":identity_policy,
        "http":http,
        "installation":{"instance":c.inputs.installation.instance_id,"tenant":c.tenant.to_string(),
          "management_tenant":management,"target":c.inputs.installation.target,"lineage":c.inputs.installation.lineage,"epoch":1},
        "database":c.inputs.database("da_access"),"identity_database":c.inputs.database("da_identity_runtime"),"inventory_database":c.inputs.database("da_report_projection"),"projection_batch":2,"projection_page_bytes":rss_mdm_device_access_postgres::reports::inventory::MIN_PAGE_BYTES,
        "browser_ingress":example["browser_ingress"],
        "audit":c.audit,"browser":listener(browser_address,&origin),
        "registration":{"listener":listener(protocol_address,&trust.origin),"trust_file":trust_file,
          "providers":[{"purpose":"da_device","issuer":trust.issuers[0].digest,
            "origin":format!("https://localhost:{}",m.port),"tls_root_file":m.directory.join("task-trust-ca/ca.pem"),
            "provisioner":"rss-da-device","kid":"da-test","provisioner_key_file":m.directory.join("provider.pk8")}],
          "certificate_days":365,"configuration_revision":null,"configuration_lifetime":3600},
        "protection":{"active_file":c.inputs.directory.join("native.key"),"historical_files":[],
          "fingerprint_file":c.inputs.directory.join("fingerprint.key")},"cursor_key_file":cursor,
        "reports":{"historySeconds":2592000,"historyCount":2,"staleSeconds":900,"bodyBytes":65536,"reportsPerMinute":10,"bytesPerMinute":67108864},"deployment_authorities":authorities,"platform_sso":platform::configuration(&m.directory)?,"enterprise":enterprise::deployment(c, m)?,"oidc":null,"recovery":{"active_key":"fixture","key_files":{"fixture":c.inputs.directory.join("native.key")},"recipients":[{"certificate_file":m.directory.join("recovery.pem"),"private_key_file":m.directory.join("recovery.key")}] }
    });
    private(&runtime_file, &serde_json::to_vec(&value)?)?;
    let password_file = m.directory.join("host-password");
    let password = "host-account-test-only-88!";
    private(&password_file, password.as_bytes())?;
    let principal = Uuid::new_v4();
    let login = format!("host-{}", principal.simple());
    let tenants = [management, Uuid::parse_str(&c.tenant.to_string())?];
    for tenant in tenants {
        rss_da_app::maintenance::account(
            rss_da_app::maintenance::Account {
                runtime_file: runtime_file.clone(),
                maintenance_database: serde_json::from_value(serde_json::to_value(
                    c.inputs.database("da_identity_maintenance"),
                )?)?,
                tenant,
                principal,
                login: login.clone(),
                password_file: password_file.clone(),
                operation_id: Uuid::new_v4(),
            },
            rss_da_app::maintenance::AccountOperation::Initialize,
        )
        .await
        .context("initialize standalone account and authorization")?;
    }
    Ok((
        value,
        InstalledHost {
            runtime_file,
            accounts: tenants
                .into_iter()
                .map(|tenant| rss_da_app::maintenance::OriginalAccount {
                    tenant,
                    principal,
                    login: login.clone(),
                    password_file: password_file.clone(),
                })
                .collect(),
        },
    ))
}
pub async fn verify(
    c: &Context,
    m: &material::Material,
    registration: &registration::agent::da::RegistrationService,
    browser: tokio::net::TcpListener,
    protocol: tokio::net::TcpListener,
) -> Result<(
    InstalledHost,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<rss_da_app::Result<()>>,
)> {
    // Verify worker and ingress credentials through
    // pg_catalog OIDs so resolving a qualified function name needs no schema grant.
    for role in [
        "da_access",
        "da_identity_runtime",
        "da_report_projection",
        "da_observation_maintenance",
    ] {
        let login = c.inputs.database(role).pool().await?;
        let permitted: bool = sqlx::query_scalar(
            "SELECT has_function_privilege(current_user,p.oid,'EXECUTE') FROM pg_proc p
             JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='rss_observation' AND p.proname='reclaim'")
            .fetch_one(&login).await?;
        assert!(!permitted);
        login.close().await;
    }
    let browser_address = browser.local_addr()?;
    let origin = c.browser_origin.clone();
    let (value, installed) =
        initialize(c, m, registration, browser_address, protocol.local_addr()?).await?;
    let runtime_file = &installed.runtime_file;
    let administrator = &installed.accounts[0];
    let (management, principal, login) = (
        administrator.tenant,
        administrator.principal,
        administrator.login.as_str(),
    );
    let secret = std::fs::read_to_string(&administrator.password_file)?;
    let password = secret.as_str();
    let mut damaged = value.clone();
    damaged["browser"]["private_key_file"] = serde_json::json!(m.directory.join("device1.key"));
    assert!(
        rss_da_app::maintenance::diagnose(serde_json::from_value(damaged)?)
            .await
            .is_err()
    );
    rss_da_app::maintenance::diagnose(rss_da_app::config::load(runtime_file)?)
        .await
        .context("diagnose initialized standalone host")?;
    sqlx::query(
        "REVOKE UPDATE(delivery_pending) ON rss_da.report_history FROM da_report_projection",
    )
    .execute(&c.operator)
    .await?;
    let denied = rss_da_app::maintenance::diagnose(rss_da_app::config::load(runtime_file)?).await;
    sqlx::query("GRANT UPDATE(delivery_pending) ON rss_da.report_history TO da_report_projection")
        .execute(&c.operator)
        .await?;
    anyhow::ensure!(
        denied.is_err(),
        "Inventory admission accepted a worker unable to acknowledge reports"
    );
    for (grant, revoke, expected) in [
        (
            "REVOKE INSERT ON rss_da.access_runs FROM da_identity_runtime",
            "GRANT INSERT ON rss_da.access_runs TO da_identity_runtime",
            "DA management task grants",
        ),
        (
            "ALTER POLICY access_management_insert ON rss_da.access_runs WITH CHECK (tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid)",
            "ALTER POLICY access_management_insert ON rss_da.access_runs WITH CHECK (tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid AND da_target IS NOT NULL)",
            "DA management task grants",
        ),
        (
            "GRANT UPDATE(gateway_accepted) ON rss_da.credential_runs TO da_identity_runtime",
            "REVOKE UPDATE(gateway_accepted) ON rss_da.credential_runs FROM da_identity_runtime",
            "DA management task grants",
        ),
        (
            "GRANT INSERT ON rss_da.report_history TO da_report_projection",
            "REVOKE INSERT ON rss_da.report_history FROM da_report_projection",
            "DA Inventory role or row-policy contract",
        ),
        (
            "GRANT UPDATE(facts) ON rss_da.inventory_assets TO da_identity_runtime",
            "REVOKE UPDATE(facts) ON rss_da.inventory_assets FROM da_identity_runtime",
            "Identity runtime permissions",
        ),
    ] {
        sqlx::query(grant).execute(&c.operator).await?;
        let denied =
            rss_da_app::maintenance::diagnose(rss_da_app::config::load(runtime_file)?).await;
        sqlx::query(revoke).execute(&c.operator).await?;
        anyhow::ensure!(
            matches!(denied,Err(rss_da_app::Error::AdmissionAt(reason)) if reason==expected),
            "expected {expected}, got {denied:?}"
        );
    }
    drop((browser, protocol));
    let oidc = super::device_oidc::Keycloak::start(&c.inputs.directory, &origin).await?;
    super::gateway::verify(
        c,
        m,
        value.clone(),
        browser_address.port(),
        login,
        management,
    )
    .await?;
    let mut value = value;
    value["oidc"] = identity_http::federation_config(&m.directory, &origin, false)?;
    oidc.configure(&mut value["oidc"], &c.tenant.to_string());
    private(runtime_file, &serde_json::to_vec(&value)?)?;
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let config = rss_da_app::config::load(runtime_file)?;
    let running = tokio::spawn(rss_da_app::host::serve(config, async move {
        stopped.await.map_err(std::io::Error::other)
    }));
    let result = async {
        let client = m.client(None)?;
        let base = format!("{origin}/api/v1/identity/tenants/{management}");
        let response = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if let Ok(response) = client.get(format!("{base}/session")).send().await {
                    break response;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await?;
        assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
        let spoofed = client
            .post(format!("{base}/login"))
            .header("origin", &origin)
            .header("x-identity-request", "1")
            .header("x-forwarded-for", "192.0.2.1")
            .json(&serde_json::json!({"login":login,"password":password}))
            .send()
            .await?;
        assert_eq!(spoofed.status(), 403);
        let too_large = client
            .post(format!("{base}/login"))
            .body(vec![0_u8; 131_073])
            .send()
            .await?;
        assert_eq!(too_large.status(), 413);
        for (name, value) in [
            ("connection", "close"),
            ("cache-control", "no-store"),
            ("x-content-type-options", "nosniff"),
        ] {
            assert_eq!(too_large.headers()[name], value);
        }
        uuid::Uuid::parse_str(too_large.headers()["x-request-id"].to_str()?)?;
        identity_http::surface(&rss_da_app::http_contract()?, true);
        identity_http::federation_surface(&client, &origin, &c.tenant.to_string(), true).await?;
        identity_http::anonymous_session(&client, &base).await?;
        identity_http::session_lifecycle(&client, &base, &origin, login, password).await?;
        assert_eq!(
            client.get(format!("{base}/profile")).send().await?.status(),
            401
        );
        let response = client
            .post(format!("{base}/login"))
            .header("origin", &origin)
            .header("x-identity-request", "1")
            .json(&serde_json::json!({"login":login,"password":password}))
            .send()
            .await?;
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let cookie = response
            .headers()
            .get("set-cookie")
            .ok_or_else(|| anyhow::anyhow!("session cookie absent"))?
            .to_str()?
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let signed_in: serde_json::Value = response.json().await?;
        assert_eq!(signed_in["identity"]["principalId"], principal.to_string());
        assert!(!signed_in["csrfToken"].as_str().unwrap().is_empty());
        let response = client
            .get(format!("{base}/session"))
            .header("cookie", &cookie)
            .send()
            .await?;
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let session: serde_json::Value = response.json().await?;
        assert_eq!(session["identity"], signed_in["identity"]);
        transport::slow_body(m, &origin, c.tenant).await?;
        let response = client
            .post(format!(
                "{origin}/api/v1/identity/tenants/{}/login",
                c.tenant
            ))
            .header("origin", &origin)
            .header("x-identity-request", "1")
            .json(&serde_json::json!({"login":login,"password":password}))
            .send()
            .await?;
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let business_cookie = response
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()?
            .split(';')
            .next()
            .unwrap();
        let response = client
            .get(format!(
                "{origin}/api/v1/tenants/{}/da/pki/da_device/trust",
                c.tenant
            ))
            .header("cookie", business_cookie)
            .send()
            .await?;
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let observed: rss_mdm_agent_wire::pki::Trust = response.json().await?;
        assert_eq!(observed.purpose, rss_mdm_agent_wire::pki::Purpose::DaDevice);
        let csrf = rss_identity_core::session::SessionSecret::parse(
            business_cookie
                .split_once('=')
                .context("session")?
                .1
                .to_owned(),
        )?
        .csrf();
        oidc.install(
            &client,
            &origin,
            &c.tenant.to_string(),
            business_cookie,
            &csrf,
        )
        .await?;
        c.oidc
            .set(oidc)
            .map_err(|_| anyhow::anyhow!("Keycloak already running"))?;
        Box::pin(enterprise::verify(
            c,
            &client,
            business_cookie,
            management,
            &cookie,
        ))
        .await?;
        vault_user_http(c, &client, &origin).await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    result?;
    Ok((installed, stop, running))
}

async fn vault_user_http(c: &Context, client: &reqwest::Client, origin: &str) -> Result<()> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use rss_mdm_agent_wire::vault::*;
    let id = Uuid::new_v4();
    let login = format!("vault-http-{id}");
    let password = "vault-http-test-only-password";
    let kdf = rss_identity_core::account::PasswordKdf::new(
        std::num::NonZeroUsize::new(4).unwrap(),
        std::num::NonZeroU64::new(128 * 1024 * 1024).unwrap(),
    )?;
    let hash = kdf
        .hash(rss_identity_core::account::Password::new(password.into())?)
        .await?;
    kdf.close();
    kdf.wait_closed().await;
    let mut tx = c.seed().await?;
    sqlx::query(
        "INSERT INTO identity_authority.accounts(tenant_id,principal_id) VALUES($1::uuid,$2)",
    )
    .bind(c.tenant.to_string())
    .bind(id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO identity_authority.local_credentials(tenant_id,principal_id,login_key,password_hash) VALUES($1::uuid,$2,$3,$4)").bind(c.tenant.to_string()).bind(id).bind(&login).bind(hash.as_str()).execute(&mut *tx).await?;
    sqlx::query(
        "INSERT INTO identity_authority.memberships(tenant_id,principal_id) VALUES($1::uuid,$2)",
    )
    .bind(c.tenant.to_string())
    .bind(id)
    .execute(&mut *tx)
    .await?;
    let grants:i64=sqlx::query_scalar("SELECT count(*) FROM rss_da.authorization_rules WHERE tenant_id=$1::uuid AND document::text LIKE $2").bind(c.tenant.to_string()).bind(format!("%{id}%")).fetch_one(&mut *tx).await?;
    assert_eq!(grants, 0);
    tx.commit().await?;
    let login_response = client
        .post(format!(
            "{origin}/api/v1/identity/tenants/{}/login",
            c.tenant
        ))
        .header("origin", origin)
        .header("x-identity-request", "1")
        .json(&serde_json::json!({"login":login,"password":password}))
        .send()
        .await?;
    assert_eq!(login_response.status(), reqwest::StatusCode::OK);
    let cookie = login_response.headers()["set-cookie"]
        .to_str()?
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let login_value: serde_json::Value = login_response.json().await?;
    let csrf = login_value["csrfToken"].as_str().unwrap();
    let recovery = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
    let key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
    let d = Device {
        id: Uuid::new_v4(),
        public_key: B64.encode(key.public_key().as_ref()),
    };
    let request = Prepare {
        operation: Uuid::new_v4(),
        device: d.id,
        action: Action::Initialize {
            vault: Uuid::new_v4(),
            recovery_key: B64.encode(recovery.public_key().as_ref()),
            root_envelope: B64.encode([3; 60]),
            device: d,
        },
    };
    let post = |path: &str| {
        client
            .post(format!(
                "{origin}/api/v1/tenants/{}/da/vault/{path}",
                c.tenant
            ))
            .header("origin", origin)
            .header("cookie", &cookie)
            .header("x-identity-request", "1")
            .header("x-csrf-token", csrf)
    };
    let response = post("challenges").json(&request).send().await?;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let h: Challenge = response.json().await?;
    let payload = h.signing_bytes()?;
    let mut execute = Execute {
        challenge: h,
        signature: B64.encode(key.sign(&payload).as_ref()),
        recovery_signature: None,
    };
    assert_eq!(
        post("execute").json(&execute).send().await?.status(),
        reqwest::StatusCode::FORBIDDEN
    );
    execute.recovery_signature = Some(B64.encode(recovery.sign(&payload).as_ref()));
    let response = post("execute").json(&execute).send().await?;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert!(matches!(
        response.json::<Response>().await?,
        Response::Receipt { .. }
    ));
    Ok(())
}

#[path = "../../../../hack/test-support/identity_http.rs"]
pub(super) mod identity_http;
