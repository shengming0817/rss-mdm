//! Login over the installed MDM host with an enrolled DA peer and signed deployment observations.
use super::{Context, Result, Uuid, now, read_response, seed};
use anyhow::Context as _;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::signature::{Ed25519KeyPair, KeyPair};
use rss_mdm_agent_wire::{da, platform_sso as wire, runtime as access};
use rss_mdm_device_access::deployment::Observation;
use rss_mdm_device_access_postgres::{evidence, platform_sso::Runtime};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc};

#[path = "../../../../hack/test-support/da_platform_browser.rs"]
mod browser;
pub(super) use browser::Browser;

pub(super) const ORIGIN: &str = "https://mdm.example.test";
pub(super) struct Fixture {
    authority: Uuid,
    signer: Ed25519KeyPair,
    platform: Arc<Runtime>,
    public: crate::installation::public_configuration::Inputs,
}
impl Fixture {
    pub(super) async fn configure(config: &mut Value, directory: &Path) -> Result<Self> {
        let keys = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let signer = Ed25519KeyPair::from_pkcs8(keys.as_ref()).unwrap();
        let authority = Uuid::new_v4();
        let public_key = signer.public_key().as_ref().try_into()?;
        let authorities = evidence::Authorities::new(vec![evidence::Authority {
            id: authority,
            public_key,
        }])?;
        let configuration = browser::configuration(directory)?;
        let platform = configuration.load(ORIGIN, &authorities)?;
        config["device_access"]["platform_sso"] = serde_json::to_value(configuration)?;
        config["device_access"]["deployment_authorities"] =
            json!([{"id":authority,"public_key":public_key}]);
        let public = crate::installation::public_configuration::read(&serde_json::from_value(
            config.clone(),
        )?)
        .await?;
        Ok(Self {
            public,
            authority,
            signer,
            platform,
        })
    }
    async fn observe(
        &self,
        peer: &reqwest::Client,
        base: &str,
        observation: &Observation,
    ) -> Result<()> {
        let payload = serde_json::to_vec(observation)?;
        let mut frame = b"rss.da.deployment.v1\0".to_vec();
        frame.extend_from_slice(&payload);
        let response = peer
            .post(format!("{base}/deployment-evidence"))
            .json(&evidence::SignedObservation {
                payload: URL_SAFE_NO_PAD.encode(payload),
                signature: URL_SAFE_NO_PAD.encode(self.signer.sign(&frame).as_ref()),
            })
            .send()
            .await?;
        let status = response.status();
        anyhow::ensure!(
            status.is_success(),
            "deployment observation {status}: {}",
            response.text().await?
        );
        Ok(())
    }
    async fn public_ingress(&self, browser: &Browser<'_>) -> Result<()> {
        let Browser {
            base,
            client,
            tenant,
            ..
        } = browser;
        let association: Value = read_response(
            client
                .get(format!("{base}/.well-known/apple-app-site-association"))
                .send()
                .await?,
        )
        .await?;
        assert_eq!(
            association,
            serde_json::to_value(self.platform.association())?
        );
        let missing = format!(
            "{base}/api/v1/apple/platform-sso/{}/browser",
            Uuid::new_v4()
        );
        assert_eq!(
            client
                .post(format!("{missing}/missing"))
                .send()
                .await?
                .status(),
            404
        );
        assert_eq!(
            client
                .get(format!("{missing}/begin"))
                .send()
                .await?
                .status(),
            405
        );
        let unknown = client
            .post(format!(
                "{base}/api/v1/apple/platform-sso/{tenant}/browser/begin"
            ))
            .header("origin", ORIGIN)
            .json(&wire::BrowserBegin {
                binding_id: Uuid::new_v4(),
            })
            .send()
            .await?;
        crate::host_t2_support::reject(unknown, 401, "invalid_identity").await?;
        Ok(())
    }

    pub(super) async fn verify(
        &self,
        c: &Context,
        browser: browser::Browser<'_>,
        protocol: &str,
        peer: &reqwest::Client,
        registration: &da::Registration,
        principal: Uuid,
    ) -> Result<()> {
        let tenant = registration.tenant;
        let base = browser.base;
        let client = browser.client;
        self.public_ingress(&browser).await?;
        stateless_nonce(c, &browser).await?;
        let login = wire::LoginConfiguration {
            authentication: wire::AuthenticationMode::SecureEnclave,
            password_provider: None,
            login: wire::LoginPolicy::Local,
            unlock: wire::LoginPolicy::Local,
            filevault: wire::LoginPolicy::Local,
            offline_grace_seconds: None,
            registration_grace_seconds: None,
            maintenance_accounts: Vec::new(),
        };
        let configuration = access::AccessConfiguration {
            mac: Some(login.clone()),
            windows: access::AccessWindowsConfiguration::Disabled,
            self_enrollment: true,
            enabled: true,
            role: Some(access::AccessRole::Standard),
        };
        let account = access::AccessAccount::Macos {
            generated_uid: Uuid::new_v4(),
        };
        let mut tx = seed(c).await?;
        let binding = super::super::da_materials::seed_binding(
            &mut tx,
            tenant,
            registration.device,
            rss_mdm_device_access::Person {
                instance: registration.service_id,
                principal,
            },
            account.clone(),
            configuration,
            None,
        )
        .await?;
        tx.commit().await?;
        let other = Uuid::new_v4();
        let foreign = client
            .post(format!(
                "{base}/api/v1/apple/platform-sso/{other}/browser/begin"
            ))
            .header("origin", ORIGIN)
            .json(&wire::BrowserBegin {
                binding_id: binding.id,
            })
            .send()
            .await?;
        crate::host_t2_support::reject(foreign, 403, "permission_denied").await?;
        let mut observation = browser::observation(
            &self.platform,
            registration,
            binding.policy,
            binding.policy_version,
            &login,
            account.clone(),
            self.authority,
        )?;
        self.observe(peer, protocol, &observation).await?;
        let device = browser::Key::new()?;
        let user = browser::Key::new()?;
        browser::register(
            peer,
            protocol,
            &registration.device,
            wire::Kind::Device,
            None,
            &device,
        )
        .await?;
        let source = browser::register(
            peer,
            protocol,
            &registration.device,
            wire::Kind::User,
            Some(&binding),
            &user,
        )
        .await?;
        observation.sequence += 1;
        observation.applications.push(browser::applied(
            binding.id,
            binding.generation,
            binding.revision,
            binding.definition_digest()?,
            account,
            &source,
        ));
        self.observe(peer, protocol, &observation).await?;
        let token =
            browser::native_login(&browser, &self.platform, &source, &device, &user).await?;
        browser::browser_session(&browser, binding.id, principal, &source, &user, token)
            .await
            .context("exchange native proof for the employee Identity session")?;
        paired_browser(&browser, binding.id, &self.public).await
    }
}

async fn stateless_nonce(c: &Context, browser: &Browser<'_>) -> Result<()> {
    let Browser {
        base,
        client,
        tenant,
        ..
    } = browser;
    let ticket: Value = read_response(
        client
            .post(format!("{base}/api/v1/apple/platform-sso/{tenant}/nonce"))
            .send()
            .await?,
    )
    .await?;
    let mut tx = seed(c).await?;
    let stored: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM rss_da.psso_challenges WHERE tenant_id=$1 AND id=$2)",
    )
    .bind(tenant)
    .bind(serde_json::from_value::<Uuid>(ticket["id"].clone())?)
    .fetch_one(&mut *tx)
    .await?;
    // A ticket whose deadline has just arrived cannot authorize the rest of the transaction.
    let expired: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut *tx)
            .await?;
    let admitted: Option<bool> = sqlx::query_scalar(include_str!(
        "../../../../crates/device-access-postgres/src/platform_sso/consume-login-nonce.sql"
    ))
    .bind(tenant)
    .bind(Uuid::new_v4())
    .bind([0_u8; 32].as_slice())
    .bind(expired)
    .fetch_optional(&mut *tx)
    .await?;
    assert_eq!(admitted, Some(false));
    tx.rollback().await?;
    assert!(!stored, "public nonce issuance allocated a challenge row");
    Ok(())
}

// A paired consumer can exercise the same installed host while its enrolled device is live.
// Only public request coordinates cross this local test socket.
async fn paired_browser(
    browser: &browser::Browser<'_>,
    binding: Uuid,
    public: &crate::installation::public_configuration::Inputs,
) -> Result<()> {
    let Some(path) = std::env::var_os("MDM_T2_PLATFORM_BROWSER_SOCKET") else {
        return Ok(());
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let coordinates = json!({"upstream": browser.base, "origin": browser.origin,
                             "tenant": browser.tenant, "bindingId": binding, "hostConfig": public});
    tokio::time::timeout(std::time::Duration::from_secs(90), async {
        let mut socket = tokio::net::UnixStream::connect(path).await?;
        socket.write_all(coordinates.to_string().as_bytes()).await?;
        socket.shutdown().await?;
        anyhow::ensure!(
            socket.read_u8().await? == 1,
            "paired Platform SSO browser did not pass"
        );
        Ok(())
    })
    .await?
}
