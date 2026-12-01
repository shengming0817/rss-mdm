//! The independent DA certificate and signed native facts reach the real PSSO/Identity owners.
use super::*;
use material::success as read_response;
#[path = "../../../../hack/test-support/da_platform_browser.rs"]
mod browser;
pub(super) use browser::configuration;
use browser::{Browser, Key, browser_session, native_login, register};
use rss_identity_core::session::{BearerSecret, SessionSecret};
use rss_mdm_agent_wire::{da, platform_sso as wire, runtime as access};
use rss_mdm_device_access_postgres::{
    self as pg,
    platform_sso::{self as psso, crypto},
};
use serde_json::{Value, json};

pub fn deadline() -> rss_request_context::Deadline {
    rss_request_context::Deadline::from_timeout(
        &rss_mdm_audit_integration::budget::RuntimeTimer,
        Duration::from_secs(10),
    )
    .expect("bounded fixture deadline")
}
pub fn runtime(dir: &std::path::Path, origin: &str) -> Result<Arc<psso::Runtime>> {
    let config: rss_da_app::config::Config =
        rss_da_app::config::load(&dir.join("host-runtime.json"))?;
    Ok(config
        .platform_sso
        .unwrap()
        .load(origin, business::authorities()?.as_ref())?)
}
pub async fn verify(
    c: &Context,
    m: &material::Material,
    registration: &da::Registration,
    peer: &reqwest::Client,
    client: &reqwest::Client,
    base: &str,
) -> Result<(SessionSecret, pg::device_access::Binding)> {
    let management = c.management_base();
    let b = business::assemble(c, m)?;
    let rt = b.platform.context.runtime()?;
    let token = material::administrator(c).await?;
    let principal = c
        .authority
        .inspect_bearer(
            c.execution(),
            BearerSecret::parse(token.clone())?,
            deadline(),
        )
        .await?
        .account()
        .principal
        .as_uuid();
    let old: Value = sqlx::query_scalar("SELECT definition FROM rss_da.policies WHERE tenant_id=$1::uuid AND (definition#>>'{target,device}')::uuid=$2")
        .bind(c.tenant.to_string()).bind(registration.device.into_uuid()).fetch_one(&c.operator).await?;
    let mut publication: rss_mdm_agent_wire::da::Publication = serde_json::from_value(old)?;
    let expected_revision = publication.revision;
    publication.revision += 1;
    publication.version = Uuid::new_v4();
    publication.enabled = true;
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
    publication.configuration = access::AccessConfiguration {
        mac: Some(login.clone()),
        windows: access::AccessWindowsConfiguration::Disabled,
        self_enrollment: false,
        enabled: true,
        role: Some(access::AccessRole::Standard),
    };
    publication.managed_fields = vec![da::ConfigurationField::Mac];
    super::configuration::publish_protected(
        c,
        m,
        &pg::configuration::Change {
            operation_id: Uuid::new_v4(),
            expected_revision,
            publication: publication.clone(),
        },
    )
    .await?;
    super::configuration::reject_account_change(c, m, &registration.device, &publication).await?;
    // The real DA export freezes every public native generator input and bound identity.

    let exported: da::SignedConfiguration = material::success(
        client
            .post(format!("{management}/configurations"))
            .bearer_auth(&token)
            .json(&da::Export {
                operation_id: Uuid::new_v4(),
                policy: publication.id,
                version: publication.version,
                delivery: da::DeliveryPermission::Da,
                lifetime_seconds: 600,
            })
            .send()
            .await?,
    )
    .await?;

    let managed: da::SignedConfiguration = material::success(
        client
            .post(format!("{management}/configurations"))
            .bearer_auth(&token)
            .json(&da::Export {
                operation_id: Uuid::new_v4(),
                policy: publication.id,
                version: publication.version,
                delivery: da::DeliveryPermission::ManagedMandatory,
                lifetime_seconds: 600,
            })
            .send()
            .await?,
    )
    .await?;
    let installed: da::ConfigurationTrust = material::success(
        peer.get(format!("{base}/configuration-trust"))
            .send()
            .await?,
    )
    .await?;
    material::verify(&exported, &installed)?;

    let rendered = rss_mdm_apple_mdm::platform_sso::from_da_configuration(&exported.decode()?)?;
    let mut expected = rt.profile(Uuid::parse_str(&c.tenant.to_string())?, &login)?;
    rss_mdm_apple_mdm::da::bind(&mut expected)?;
    assert_eq!(
        serde_json::to_value(rendered)?,
        serde_json::to_value(expected)?
    );

    Box::pin(super::exports::verify(
        client,
        &management,
        &token,
        &exported,
        &installed,
    ))
    .await?;

    let mut wrong_tenant = installed.clone();
    wrong_tenant.tenant = Uuid::new_v4();
    assert!(rss_mdm_task_trust::configuration::verify(&exported, &wrong_tenant, now()).is_err());
    assert!(
        rss_mdm_task_trust::configuration::verify(
            &exported,
            &installed,
            exported.decode()?.expires_at
        )
        .is_err()
    );
    let account = access::AccessAccount::Macos {
        generated_uid: Uuid::new_v4(),
    };
    let mut observation = browser::observation(
        rt,
        registration,
        publication.id,
        publication.version,
        &login,
        account.clone(),
        business::authority_id(),
    )?;
    observation.configuration = Some(rss_mdm_device_access::deployment::ConfigurationDeployment {
        applied: None,
        artifact: managed.decode()?.operation_id,
        digest: managed.digest.clone(),
        native_digest: managed.decode()?.native.digest,
        delivery: da::DeliveryPermission::ManagedMandatory,
        state: da::SourceState::Present,
    });
    let evidence = format!("{base}/deployment-evidence");
    material::empty(
        client
            .post(&evidence)
            .json(&business::signed(&observation)?)
            .send()
            .await?,
    )
    .await?;

    Box::pin(super::configuration::verify_sources(
        c,
        m,
        client,
        base,
        &token,
        principal,
        &mut publication,
        &mut observation,
        &exported,
    ))
    .await?;

    let employee = material::seed_administrator(c, Some(&registration.device)).await?;
    let id = Uuid::new_v4();
    let change = pg::device_access::Change {
        operation_id: Uuid::new_v4(),
        expected_revision: 0,
        action: pg::device_access::Action::Put {
            person: rss_mdm_device_access::Person {
                instance: Uuid::parse_str(&c.inputs.installation.instance_id)?,
                principal: employee,
            },
            intent: rss_mdm_device_access::AccountIntent::Existing {
                account: account.clone(),
            },
            policy: publication.id,
        },
    };
    let fingerprints = std::collections::BTreeMap::new();
    let (actor, secret) = Box::pin(business::login(c, principal))
        .await
        .context("platform proof cookie login")?;
    let proof = Box::pin(business::operation_proof(
        c,
        &secret,
        change.step_up_context(&actor, &registration.device, id, &fingerprints)?,
    ))
    .await?;
    let binding = Box::pin(b.service.change_device_access(
        &actor,
        &registration.device,
        id,
        &change,
        Some(&proof),
        &fingerprints,
        b.admission.as_ref(),
        &business::audit(c),
    ))
    .await?;
    let device = Key::new()?;
    let user = Key::new()?;
    register(
        peer,
        base,
        &registration.device,
        wire::Kind::Device,
        None,
        &device,
    )
    .await?;
    let source = register(
        peer,
        base,
        &registration.device,
        wire::Kind::User,
        Some(&binding),
        &user,
    )
    .await?;
    let status_url = format!("{base}/platform-sso/status?bindingId={id}");
    let before: wire::Status = material::success(peer.get(&status_url).send().await?).await?;
    assert!(
        before.user_registered && !before.login_ready,
        "registration is not application evidence"
    );
    observation.sequence += 1;
    let (operation, employee_cookie) =
        Box::pin(repair_binding(c, client, &binding, employee)).await?;
    let directory: access::AccessDirectory = material::success(
        peer.get(format!("{base}/device-access"))
            .header(
                "x-rss-user-session",
                employee_cookie
                    .split_once('=')
                    .context("employee session")?
                    .1,
            )
            .send()
            .await?,
    )
    .await?;
    assert_eq!(directory.device_id, registration.device);
    let desired = directory
        .bindings
        .iter()
        .find(|item| item.id == id)
        .context("device-visible Mac target")?;
    assert_eq!(desired.operation_id, operation);
    assert_eq!(desired.revision, binding.revision + 1);
    observation.applications.push(browser::applied(
        desired.id,
        desired.binding_generation,
        desired.revision,
        desired.definition_digest,
        account,
        &source,
    ));
    let mut incomplete = observation.clone();
    if let access::AccessEffect::Applied { mac: Some(mac), .. } =
        &mut incomplete.applications[0].effect
    {
        mac.secure_token = access::AccessObservation::Unknown;
    }
    assert!(
        client
            .post(&evidence)
            .json(&business::signed(&incomplete)?)
            .send()
            .await?
            .status()
            .is_client_error(),
        "native source cannot bypass Secure Token readiness"
    );
    let mut stale = observation.clone();
    stale.applications[0].revision += 1;
    assert!(
        client
            .post(&evidence)
            .json(&business::signed(&stale)?)
            .send()
            .await?
            .status()
            .is_client_error(),
        "application evidence is bound to the exact desired revision"
    );
    material::empty(
        client
            .post(&evidence)
            .json(&business::signed(&observation)?)
            .send()
            .await?,
    )
    .await?;
    let ready: wire::Status = material::success(peer.get(&status_url).send().await?).await?;
    assert!(ready.device_registered && ready.user_registered && ready.login_ready);
    let no_tasks: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM rss_da.agent_delivery WHERE tenant_id=$1 AND da_device=$2),
                (SELECT count(*) FROM rss_da.access_runs WHERE tenant_id=$1 AND binding_id=$3),
                (SELECT count(*) FROM rss_da.results WHERE tenant_id=$1 AND binding=$3)",
    )
    .bind(binding.tenant)
    .bind(binding.device.into_uuid())
    .bind(binding.id)
    .fetch_one(&c.operator)
    .await?;
    assert_eq!(
        no_tasks,
        (0, 0, 1),
        "the signed application has one native result and no delivery or run"
    );
    let progress: Value = material::success(
        client
            .get(format!(
                "{}/api/v1/tenants/{}/devices/{}/device-access/operations/{}/execution",
                c.browser_origin, c.tenant, registration.device, operation
            ))
            .header("cookie", &employee_cookie)
            .send()
            .await?,
    )
    .await?;
    assert!(progress["taskId"].is_null());
    assert_eq!(progress["received"], false);
    assert_eq!(progress["execution"], "succeeded");
    assert_eq!(
        progress["effect"],
        serde_json::to_value(&observation.applications[0].effect)?
    );
    let mut tx = c.seed().await?;
    let expired: bool = sqlx::query_scalar(
        "SELECT rss_da.binding_application_current(document,$2) FROM rss_da.bindings WHERE id=$1",
    )
    .bind(binding.id)
    .bind(observation.expires_at)
    .fetch_one(&mut *tx)
    .await?;
    assert!(!expired, "expiry removes native application qualification");
    let stored =
        pg::device_access::storage::get_in(&mut tx, observation.tenant, binding.id).await?;
    assert!(stored.deployment_application.is_some());
    assert!(
        serde_json::to_value(stored.status()?)?
            .get("deploymentApplication")
            .is_none()
    );
    assert!(
        serde_json::to_value(pg::device_access::directory::view(stored))?
            .get("deploymentApplication")
            .is_none()
    );
    let mut removed = rt.qualification_configuration()?;
    removed.authorities.clear();
    let qualified: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM rss_da.platform_session_qualifications($1,$2,$3))",
    )
    .bind(source.source_id)
    .bind(serde_json::to_value(removed)?)
    .bind(now())
    .fetch_one(&mut *tx)
    .await?;
    assert!(
        !qualified,
        "removing the configured authority rejects persisted application evidence"
    );
    tx.rollback().await?;
    let projection = || {
        client
            .get(format!(
                "{}/api/v1/tenants/{}/apple/platform-sso/status",
                c.browser_origin, c.tenant
            ))
            .query(&[
                ("deviceId", registration.device.to_string()),
                ("bindingId", id.to_string()),
            ])
            .bearer_auth(&token)
            .send()
    };
    let view: Value = material::success(projection().await?).await?;
    assert_eq!(view["login"], "ready");
    assert_eq!(view["deployment"], "trusted");
    assert_eq!(view["userRegistration"], "current");
    assert_eq!(
        view["evidence"][0]["authority"],
        json!(business::authority_id())
    );
    assert!(view.get("userSource").is_none());
    let browser = Browser {
        client,
        base: &c.browser_origin,
        origin: &c.browser_origin,
        tenant: binding.tenant,
    };
    let native_token = Box::pin(native_login(&browser, rt, &source, &device, &user)).await?;
    let session = Box::pin(browser_session(
        &browser,
        id,
        employee,
        &source,
        &user,
        native_token,
    ))
    .await?;
    let mut revoked = observation.clone();
    revoked.sequence += 1;
    revoked.revoked = true;
    revoked.applications.clear();
    material::empty(
        client
            .post(&evidence)
            .json(&business::signed(&revoked)?)
            .send()
            .await?,
    )
    .await?;
    let view: Value = material::success(projection().await?).await?;
    assert_eq!(view["deployment"], "revoked");
    assert_ne!(view["login"], "ready");
    let diagnostic =
        super::configuration::diagnostic(client, &management, &token, &registration.device).await?;
    assert_eq!(diagnostic["resolution"]["blocked"], "withdrawn");
    assert!(
        Box::pin(native_login(&browser, rt, &source, &device, &user))
            .await
            .is_err(),
        "revoked evidence rejects a fresh native login"
    );
    assert!(
        c.authority
            .inspect_session(c.execution(), session, deadline())
            .await
            .is_err(),
        "evidence revocation invalidates the current Identity session"
    );
    assert!(
        c.authority
            .begin_platform_login(
                c.execution(),
                id,
                rss_identity_postgres::platform::PlatformPurpose::BrowserLogin,
                crypto::random()?,
                rss_identity_postgres::AttemptSource::parse("revoked-da-evidence")?,
                deadline()
            )
            .await
            .is_err()
    );
    observation.sequence = revoked.sequence + 1;
    material::empty(
        client
            .post(&evidence)
            .json(&business::signed(&observation)?)
            .send()
            .await?,
    )
    .await?;
    let native_token = Box::pin(native_login(&browser, rt, &source, &device, &user)).await?;
    let session = Box::pin(browser_session(
        &browser,
        id,
        employee,
        &source,
        &user,
        native_token,
    ))
    .await?;
    Box::pin(super::configuration::verify_override(
        c,
        m,
        client,
        &token,
        &observation,
        &publication,
        base,
    ))
    .await?;
    Ok((session, binding))
}

async fn repair_binding(
    c: &Context,
    client: &reqwest::Client,
    b: &pg::device_access::Binding,
    principal: Uuid,
) -> Result<(Uuid, String)> {
    let operation = Uuid::new_v4();
    let (cookie, csrf) = credentials::login(c, client, principal).await?;
    let resource = format!(
        "{}/api/v1/tenants/{}/devices/{}/device-access/bindings/{}",
        c.browser_origin, c.tenant, b.device, b.id
    );
    let mut browser =
        enterprise::Browser::new(c, client, resource.clone(), cookie.clone(), csrf.clone());
    browser.register().await?;
    let input = json!({"operationId":operation,"expectedRevision":b.revision,"action":{"kind":"repair_binding"}});
    let grant = browser.grant(&input).await?;
    material::empty(
        client
            .put(resource)
            .header("cookie", format!("{cookie}; {grant}"))
            .header("origin", &c.browser_origin)
            .header("x-csrf-token", &csrf)
            .header("x-identity-request", "1")
            .json(&input)
            .send()
            .await?,
    )
    .await?;
    Ok((operation, cookie))
}
