//! Native test client for the two installed DA hosts.
use super::{now, read_response};
use anyhow::{Context as _, Result};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use openssl::{
    ec::{EcGroup, EcKey},
    nid::Nid,
    pkey::{PKey, Private},
};
use rss_identity_core::session::SessionSecret;
use rss_mdm_agent_wire::platform_sso as wire;
use rss_mdm_device_access_postgres::{
    self as pg,
    platform_sso::{self as psso, crypto},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
pub(super) struct Key {
    private: PKey<Private>,
    public: wire::PublicKey,
    signer: crypto::Signer,
}
impl Key {
    pub(super) fn new() -> Result<Self> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
        let private = PKey::from_ec_key(EcKey::generate(&group)?)?;
        let public = crypto::coordinates(&private)?;
        let signer = crypto::Signer::from_pem(&private.private_key_to_pem_pkcs8()?)?;
        Ok(Self {
            private,
            public,
            signer,
        })
    }
}
pub(crate) fn configuration(
    dir: &std::path::Path,
) -> Result<rss_mdm_device_access_runtime::platform::PlatformSso> {
    let key = dir.join("platform-signer.pem");
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key)?
        .write_all(&Key::new()?.private.private_key_to_pem_pkcs8()?)?;
    Ok(rss_mdm_device_access_runtime::platform::PlatformSso {
        configuration: wire::Configuration {
            team_id: "ABCDEFGHIJ".into(),
            extension_id: "com.example.da.extension".into(),
            application_id: "com.example.da".into(),
            application_version: "1.0".into(),
            client_id: Uuid::new_v4(),
        },
        active_key: "active".into(),
        signing_keys: [("active".into(), key)].into(),
        password_providers: vec![],
    })
}
pub(crate) struct Browser<'a> {
    pub client: &'a reqwest::Client,
    pub base: &'a str,
    pub origin: &'a str,
    pub tenant: Uuid,
}
async fn post(
    c: &Browser<'_>,
    path: &str,
    content_type: &str,
    body: String,
) -> Result<(axum::http::StatusCode, String)> {
    let response = c
        .client
        .post(format!("{}{path}", c.base))
        .header("content-type", content_type)
        .body(body)
        .send()
        .await?;
    Ok((response.status(), response.text().await?))
}
pub(super) async fn register(
    peer: &reqwest::Client,
    base: &str,
    device: &rss_mdm_agent_wire::DeviceId,
    kind: wire::Kind,
    binding: Option<&pg::device_access::Binding>,
    key: &Key,
) -> Result<wire::RegistrationReceipt> {
    let challenge: wire::BootstrapResponse = read_response(
        peer.post(format!("{base}/platform-sso/bootstrap"))
            .json(&wire::Bootstrap {
                operation_id: Uuid::new_v4(),
                kind,
                binding_id: binding.map(|b| b.id),
                binding_generation: binding.map(|b| b.generation),
            })
            .send()
            .await?,
    )
    .await?;
    let proof = key.signer.sign(
        wire::REGISTRATION_TYPE,
        &serde_json::to_value(wire::RegistrationClaims {
            iss: device.to_owned(),
            aud: format!("{}/register", challenge.endpoints.base),
            challenge_id: challenge.id,
            source_id: challenge.source_id,
            source_version: challenge.source_version,
            nonce: challenge.nonce,
            encryption_key_id: key.public.key_id()?,
            iat: now(),
            exp: now() + 120,
        })?,
    )?;
    let receipt: wire::RegistrationReceipt = read_response(
        peer.post(format!("{base}/platform-sso/register"))
            .json(&wire::Registration {
                operation_id: Uuid::new_v4(),
                challenge_id: challenge.id,
                signing_key: Some(key.public.clone()),
                encryption_key: key.public.clone(),
                proof,
            })
            .send()
            .await?,
    )
    .await?;
    assert!(receipt.registered);
    assert_eq!(
        receipt.registration_trust,
        wire::RegistrationTrust::DaDevicePop
    );
    assert!(!receipt.hardware_attested);
    Ok(receipt)
}
fn part(output: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    output.extend(u32::try_from(value.len())?.to_be_bytes());
    output.extend(value);
    Ok(())
}
fn apv(key: &Key, nonce: &str) -> Result<String> {
    let mut point = vec![4];
    point.extend(URL_SAFE_NO_PAD.decode(&key.public.x)?);
    point.extend(URL_SAFE_NO_PAD.decode(&key.public.y)?);
    let mut value = Vec::new();
    part(&mut value, b"Apple")?;
    part(&mut value, &point)?;
    part(&mut value, nonce.as_bytes())?;
    Ok(URL_SAFE_NO_PAD.encode(value))
}
fn decrypt(key: &Key, token: &str) -> Result<Value> {
    let parts: Vec<_> = token.split('.').collect();
    anyhow::ensure!(
        parts.len() == 5 && parts[1].is_empty(),
        "native compact JWE"
    );
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0])?)?;
    assert_eq!(header["alg"], "ECDH-ES");
    assert_eq!(header["enc"], "A256GCM");
    let public = crypto::public(&serde_json::from_value(header["epk"].clone())?)?;
    let mut deriver = openssl::derive::Deriver::new(&key.private)?;
    deriver.set_peer(&public)?;
    let mut kdf = 1u32.to_be_bytes().to_vec();
    kdf.extend(deriver.derive_to_vec()?);
    part(&mut kdf, b"A256GCM")?;
    part(
        &mut kdf,
        &URL_SAFE_NO_PAD.decode(header["apu"].as_str().unwrap())?,
    )?;
    part(
        &mut kdf,
        &URL_SAFE_NO_PAD.decode(header["apv"].as_str().unwrap())?,
    )?;
    kdf.extend(256u32.to_be_bytes());
    let plaintext = openssl::symm::decrypt_aead(
        openssl::symm::Cipher::aes_256_gcm(),
        &Sha256::digest(kdf),
        Some(&URL_SAFE_NO_PAD.decode(parts[2])?),
        parts[0].as_bytes(),
        &URL_SAFE_NO_PAD.decode(parts[3])?,
        &URL_SAFE_NO_PAD.decode(parts[4])?,
    )?;
    Ok(serde_json::from_slice(&plaintext)?)
}
pub(super) async fn native_login(
    c: &Browser<'_>,
    rt: &psso::Runtime,
    source: &wire::RegistrationReceipt,
    device: &Key,
    user: &Key,
) -> Result<String> {
    let path = format!("/api/v1/apple/platform-sso/{}", c.tenant);
    let (status, response) = post(
        c,
        &format!("{path}/nonce"),
        "application/json",
        String::new(),
    )
    .await?;
    anyhow::ensure!(status.is_success(), "native nonce: {status} {response}");
    let nonce: Value = serde_json::from_str(&response)?;
    let client_nonce = "foundation-native-client-nonce";
    let inner = user.signer.sign(
        wire::ASSERTION_TYPE,
        &json!({
            "iss":source.source_id,"sub":source.source_id,"aud":rt.endpoints(c.tenant)?.issuer,
            "iat":now(),"exp":now()+120,"scope":wire::SCOPE,
            "nonce":client_nonce,"request_nonce":nonce["nonce"],
        }),
    )?;
    let assertion = device.signer.sign(
        wire::LOGIN_TYPE,
        &json!({
            "iss":rt.configuration.client_id,"client_id":rt.configuration.client_id,
            "aud":rt.endpoints(c.tenant)?.token,"sub":source.source_id,"username":source.source_id,
            "grant_type":wire::GRANT,"iat":now(),"exp":now()+120,"scope":wire::SCOPE,
            "nonce":client_nonce,"request_nonce":nonce["nonce"],"assertion":inner,
            "jwe_crypto":{"alg":"ECDH-ES","enc":"A256GCM","apv":apv(user,client_nonce)?},
        }),
    )?;
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("platform_sso_version", "1.0")
        .append_pair("grant_type", wire::GRANT)
        .append_pair("assertion", &assertion)
        .finish();
    let url = format!("{path}/token");
    let redeem = |body| post(c, &url, "application/x-www-form-urlencoded", body);
    let (status, response) = redeem(body.clone()).await?;
    anyhow::ensure!(status.is_success(), "native login: {status}");
    let (repeated, error) = redeem(body).await?;
    assert_eq!(repeated, 400);
    assert_eq!(
        serde_json::from_str::<Value>(&error)?["error"],
        "invalid_grant"
    );
    let tokens = decrypt(user, &response)?;
    Ok(tokens["access_token"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("native access token"))?
        .into())
}
pub(super) async fn browser_session(
    c: &Browser<'_>,
    binding: Uuid,
    expected_principal: Uuid,
    source: &wire::RegistrationReceipt,
    user: &Key,
    token: String,
) -> Result<SessionSecret> {
    let client = c.client;
    let url = format!("{}/api/v1/apple/platform-sso/{}/browser", c.base, c.tenant);
    let response = client
        .post(format!("{url}/begin"))
        .header("origin", c.origin)
        .json(&wire::BrowserBegin {
            binding_id: binding,
        })
        .send()
        .await?
        .error_for_status()?;
    let cookie = response
        .headers()
        .get("set-cookie")
        .context("browser challenge cookie")?
        .to_str()?
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let challenge: wire::BrowserChallenge = response.json().await?;
    assert_eq!(challenge.audience, psso::browser_audience(c.origin));
    let absent = client
        .post(format!("{url}/complete"))
        .header("origin", c.origin)
        .header("cookie", &cookie)
        .json(&wire::BrowserComplete {
            challenge_id: challenge.id,
            nonce: challenge.nonce.clone(),
            proof: String::new(),
        })
        .send()
        .await?;
    assert_eq!(absent.status(), 401);
    assert_eq!(absent.json::<Value>().await?["code"], "invalid_identity");
    let proof = user.signer.sign(
        wire::BRIDGE_TYPE,
        &serde_json::to_value(wire::BrowserClaims {
            iss: source.source_id,
            aud: psso::browser_audience(c.origin),
            nonce: challenge.nonce.clone(),
            source_version: source.source_version,
            access_token: token,
            iat: now(),
            exp: now() + 120,
        })?,
    )?;
    let input = wire::BrowserComplete {
        challenge_id: challenge.id,
        nonce: challenge.nonce,
        proof,
    };
    let response = complete_challenge(c, &url, &cookie, &input).await?;
    confirm_proposal(c, &url, response, expected_principal).await
}

async fn confirm_proposal(
    c: &Browser<'_>,
    url: &str,
    response: reqwest::Response,
    expected_principal: Uuid,
) -> Result<SessionSecret> {
    let pending: Vec<_> = response.headers().get_all("set-cookie").iter().collect();
    anyhow::ensure!(
        pending.len() == 1,
        "native proof must return only the pending cookie"
    );
    let value = pending[0].to_str()?;
    anyhow::ensure!(
        value.starts_with("__Host-rss-psso=")
            && value.contains("HttpOnly")
            && value.contains("SameSite=Strict")
    );
    let pending = value.split(';').next().unwrap().to_owned();
    let proposal: Value = response.json().await?;
    assert_eq!(proposal["principalId"], expected_principal.to_string());
    let current = format!("{}/api/v1/identity/tenants/{}/session", c.base, c.tenant);
    assert_eq!(
        c.client
            .get(current)
            .header("cookie", &pending)
            .send()
            .await?
            .status(),
        401
    );
    let confirm = |coordinates: &Value| {
        c.client
            .post(format!("{url}/confirm"))
            .header("origin", c.origin)
            .header("cookie", &pending)
            .json(coordinates)
    };
    for key in ["sessionId", "principalId"] {
        let mut different = proposal.clone();
        different[key] = json!(Uuid::new_v4());
        let denied = confirm(&different).send().await?;
        assert_eq!(denied.status(), 401);
        assert!(!denied.headers().contains_key("set-cookie"));
    }
    let activated = confirm(&proposal).send().await?.error_for_status()?;
    assert_eq!(confirm(&proposal).send().await?.status(), 401);
    check_issued_session(c, activated, &proposal).await
}

async fn complete_challenge(
    c: &Browser<'_>,
    url: &str,
    cookie: &str,
    input: &wire::BrowserComplete,
) -> Result<reqwest::Response> {
    let client = c.client;
    let submit = |origin: &str| {
        client
            .post(format!("{url}/complete"))
            .header("origin", origin)
            .json(input)
    };
    let rejected = submit("https://other.example.test")
        .header("cookie", cookie)
        .send()
        .await?;
    assert_eq!(rejected.status(), 401);
    assert!(rejected.headers().get("set-cookie").is_none());
    assert_eq!(rejected.json::<Value>().await?["code"], "invalid_identity");
    let complete = || submit(c.origin);
    assert_eq!(complete().send().await?.status(), 401);
    let response = complete()
        .header("cookie", cookie)
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(
        complete().header("cookie", cookie).send().await?.status(),
        401
    );
    Ok(response)
}

async fn check_issued_session(
    c: &Browser<'_>,
    response: reqwest::Response,
    proposal: &Value,
) -> Result<SessionSecret> {
    let client = c.client;
    let cookies = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str())
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(cookies.len(), 2);
    assert!(
        cookies.contains(&"__Host-rss-psso=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0")
    );
    let session = cookies
        .iter()
        .find_map(|v| v.strip_prefix("__Host-identity-session="))
        .context("Identity session cookie")?;
    let (issued, flags) = session.split_once(';').context("session flags")?;
    for flag in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax"] {
        assert!(flags.split(';').any(|part| part.trim() == flag));
    }
    let secret = SessionSecret::parse(issued.to_owned())?;
    let body: Value = response.json().await?;
    assert!(body["csrfToken"].as_str() == Some(secret.csrf().as_str()));
    assert_eq!(body["session"]["id"], proposal["sessionId"]);
    let checked: Value = read_response(
        client
            .get(format!(
                "{}/api/v1/identity/tenants/{}/session",
                c.base, c.tenant
            ))
            .header(
                "cookie",
                format!("__Host-identity-session={}", secret.expose()),
            )
            .send()
            .await?,
    )
    .await?;
    assert_eq!(
        body["session"]["id"]
            .as_str()
            .context("completed session")?,
        checked["session"]["id"]
    );
    assert_eq!(body["identity"]["principalId"], proposal["principalId"]);
    assert_eq!(
        body["identity"]["principalId"]
            .as_str()
            .context("completed principal")?,
        checked["identity"]["principalId"]
    );
    Ok(secret)
}

use rss_mdm_agent_wire::{da, runtime as access};
use rss_mdm_device_access::deployment::{Deployment, Observation};
pub(super) fn observation(
    rt: &psso::Runtime,
    registration: &da::Registration,
    policy: Uuid,
    policy_version: Uuid,
    login: &wire::LoginConfiguration,
    account: access::AccessAccount,
    authority: Uuid,
) -> Result<Observation> {
    let configuration = rt.qualification_configuration()?;
    Ok(Observation {
        tenant: registration.tenant,
        installation: registration.service_id,
        device: registration.device,

        authority,
        sequence: 10,
        issued_at: now() - 1,
        expires_at: now() + 600,
        revoked: false,
        policy,
        policy_version,
        configuration: None,
        deployment: Deployment::Macos {
            configuration: configuration.configuration,
            application_id: configuration.application_id,
            application_version: configuration.application_version,
            application_installed: true,
            profile_identifier: configuration.profile_identifier,
            profile_uuid: rt.profile(registration.tenant, login)?.uuid,
            profile_matched: true,
            architecture: "aarch64".into(),
            os_version: [26, 4, 0, 0],
            user_helper: true,
            system_broker: true,
        },
        local_session: Some(access::AccessLocalSession {
            account,
            session_id: Uuid::new_v4(),
        }),
        applications: Vec::new(),
    })
}
pub(super) fn applied(
    binding_id: Uuid,
    binding_generation: i64,
    revision: i64,
    definition_digest: [u8; 32],
    account: access::AccessAccount,
    source: &wire::RegistrationReceipt,
) -> access::AccessResult {
    access::AccessResult {
        binding_id,
        binding_generation,
        revision,
        definition_digest,
        effect: access::AccessEffect::Applied {
            account,
            role: access::AccessRole::Standard,
            windows: None,
            mac: Some(access::AccessMacFacts {
                secure_token: access::AccessObservation::Present,
                volume_owner: access::AccessObservation::Present,
                filevault_unlock: access::AccessObservation::Present,
                platform_sso: Some(access::AccessMacPlatformSsoFacts {
                    configuration: access::AccessObservation::Present,
                    device_registered: access::AccessObservation::Present,
                    user_registered: access::AccessObservation::Present,
                    user_source_id: source.source_id,
                    user_source_version: source.source_version,
                }),
            }),
        },
    }
}
