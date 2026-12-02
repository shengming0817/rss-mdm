//! Real installer revisions isolate tenant policy and reject superseded cached candidates.
use super::*;
use crate::device_oidc_test_support as keycloak;
use sqlx::Connection;

fn request(source: &Value, runtime: &Value, tenant: Option<Uuid>, change: Value) -> Value {
    json!({"installation":source,"operation_id":Uuid::new_v4(),"tenant":tenant,
        "expected_revision":runtime["runtime_binding"]["revision"],"change":change})
}
fn material(runtime: &Value) -> Result<Value> {
    let oidc = &runtime["identity"]["oidc"];
    let keys = oidc["credential_keys"]
        .as_object()
        .context("credential keys")?
        .iter()
        .map(|(id, path)| {
            Ok((
                id.clone(),
                json!(std::fs::read(path.as_str().context("key path")?)?),
            ))
        })
        .collect::<Result<serde_json::Map<String, Value>>>()?;
    Ok(
        json!({"state":std::fs::read(oidc["state_key_file"].as_str().context("state path")?)?,
        "active":oidc["active_credential_key"],"keys":keys}),
    )
}
pub(super) async fn exercise(
    root: &Path,
    source: &Value,
    first: &install::Receipt,
    running: Running,
) -> Result<Running> {
    let idp = keycloak::Keycloak::start(root, "https://mdm.example.test").await?;
    let result = Box::pin(configured(root, source, first, running, &idp)).await;
    idp.finish(result).await
}
#[allow(
    clippy::cognitive_complexity,
    reason = "one installed host carries both tenant logins through configuration recovery"
)]
async fn configured(
    root: &Path,
    source: &Value,
    first: &install::Receipt,
    running: Running,
    idp: &keycloak::Keycloak,
) -> Result<Running> {
    let original = desired(root, first.host_id)?;
    let keys = material(&original)?;
    let input = input(source)?;
    let mut administrator_login = input.database.administrator;
    administrator_login.name = input.database.name;
    let mut database = sqlx::PgConnection::connect_with(&administrator_login.options()?).await?;
    let other: Uuid = sqlx::query_scalar("SELECT tenant_id FROM public.mdm_tenants WHERE NOT deleted AND tenant_id<>$1 AND tenant_id<>(SELECT management_tenant_id FROM public.mdm_installation) ORDER BY tenant_id LIMIT 1")
        .bind(first.tenant_id).fetch_one(&mut database).await?;
    database.close().await?;
    let policy = |tenant: Uuid| {
        let mut settings = json!({});
        idp.configure(&mut settings, &tenant.to_string());
        json!({"kind":"oidc_tenant","settings":settings})
    };
    let a = request(
        source,
        &original,
        Some(first.tenant_id),
        policy(first.tenant_id),
    );
    let pending = Box::pin(configure::run(serde_json::from_value(a.clone())?)).await?;
    ensure!(pending.deployment_required && pending.applied.is_none());
    let candidate = desired(root, first.host_id)?;
    let operation = input
        .directory
        .join(format!("configuration-{}", pending.operation_id));
    // Reproduce interruption after candidate.json but before publication/fencing.
    std::fs::remove_file(operation.join("receipt.json"))?;
    std::fs::write(
        desired_path(root, first.host_id),
        serde_json::to_vec(&original)?,
    )?;
    Box::pin(configure::run(serde_json::from_value(a.clone())?)).await?;
    ensure!(
        desired(root, first.host_id)? == candidate,
        "original baseline replay diverged"
    );
    std::fs::remove_file(operation.join("receipt.json"))?;
    Box::pin(configure::run(serde_json::from_value(a.clone())?)).await?;
    ensure!(
        desired(root, first.host_id)? == candidate,
        "same candidate replay diverged"
    );
    std::fs::remove_file(operation.join("receipt.json"))?;
    std::fs::write(
        desired_path(root, first.host_id),
        serde_json::to_vec(&original)?,
    )?;
    let b = request(source, &original, Some(other), policy(other));
    Box::pin(configure::run(serde_json::from_value(b)?)).await?;
    let advanced = desired(root, first.host_id)?;
    ensure!(
        matches!(
            Box::pin(configure::run(serde_json::from_value(a)?)).await,
            Err(crate::installation::Error::Conflict)
        ),
        "stale cached candidate accepted"
    );
    ensure!(
        desired(root, first.host_id)? == advanced,
        "stale candidate changed desired state"
    );
    let a = request(
        source,
        &advanced,
        Some(first.tenant_id),
        policy(first.tenant_id),
    );
    Box::pin(configure::run(serde_json::from_value(a.clone())?)).await?;
    let both = desired(root, first.host_id)?;
    for field in ["assurance_profiles", "private_providers"] {
        ensure!(
            both["identity"]["oidc"][field]
                .as_array()
                .context("tenant policies")?
                .len()
                == 2
        );
    }
    let noop = request(source, &both, Some(other), policy(other));
    ensure!(
        !Box::pin(configure::run(serde_json::from_value(noop)?))
            .await?
            .deployment_required,
        "same tenant policy changed revision"
    );
    let clear = request(
        source,
        &both,
        Some(other),
        json!({"kind":"oidc_tenant","settings":{"assurance_profiles":[],"private_providers":[]}}),
    );
    Box::pin(configure::run(serde_json::from_value(clear)?)).await?;
    let cleared = desired(root, first.host_id)?;
    for field in ["assurance_profiles", "private_providers"] {
        ensure!(
            cleared["identity"]["oidc"][field]
                == json!([policy(first.tenant_id)["settings"][field][0]])
        );
    }
    let host = request(
        source,
        &cleared,
        None,
        json!({"kind":"oidc_host","settings":{"return_targets":{"portal-a":"https://mdm.example.test/portal-a","portal-b":"https://mdm.example.test/portal-b"}}}),
    );
    Box::pin(configure::run(serde_json::from_value(host.clone())?)).await?;
    let final_runtime = desired(root, first.host_id)?;
    ensure!(
        final_runtime["identity"]["oidc"]["private_providers"]
            == cleared["identity"]["oidc"]["private_providers"]
    );
    ensure!(
        material(&final_runtime)? == keys,
        "configuration regenerated keys"
    );
    running.close().await?;
    let mut running = Running::open(&final_runtime).await?;
    ensure!(
        Box::pin(configure::run(serde_json::from_value(host)?))
            .await?
            .applied
            .is_some(),
        "current candidate did not apply"
    );
    Box::pin(configure::run(serde_json::from_value(a)?)).await?;
    ensure!(
        desired(root, first.host_id)? == final_runtime,
        "superseded receipt overwrote current input"
    );
    let config: crate::config::Config = serde_json::from_value(final_runtime.clone())?;
    let base = format!("http://{}", config.listen);
    let mut headers = reqwest::header::HeaderMap::new();
    for (name, value) in [
        ("host", "mdm.example.test"),
        ("x-rss-public-origin", "https://mdm.example.test"),
        ("x-forwarded-for", "127.0.0.1"),
    ] {
        headers.insert(
            reqwest::header::HeaderName::from_static(name),
            value.parse()?,
        );
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .default_headers(headers)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?;
    let mut administrator = Browser::new(config.listen)?;
    administrator
        .login(
            &first.tenant_id.to_string(),
            "administrator",
            FIRST_PASSWORD,
        )
        .await?;
    let provider_a = idp
        .create_provider(
            &client,
            &base,
            &first.tenant_id.to_string(),
            &administrator.cookie,
            &administrator.csrf,
            true,
        )
        .await?;
    login(idp, &client, &base, first.tenant_id, provider_a, "portal-a").await?;
    let b = request(source, &final_runtime, Some(other), policy(other));
    Box::pin(configure::run(serde_json::from_value(b.clone())?)).await?;
    let both = desired(root, first.host_id)?;
    ensure!(material(&both)? == keys);
    running.close().await?;
    running = Running::open(&both).await?;
    ensure!(
        Box::pin(configure::run(serde_json::from_value(b)?))
            .await?
            .applied
            .is_some()
    );
    let mut administrator = Browser::new(config.listen)?;
    administrator
        .login(
            &other.to_string(),
            "administrator",
            "Installation-second-admin!42",
        )
        .await?;
    let provider_b = idp
        .create_provider(
            &client,
            &base,
            &other.to_string(),
            &administrator.cookie,
            &administrator.csrf,
            true,
        )
        .await?;
    login(idp, &client, &base, first.tenant_id, provider_a, "portal-a").await?;
    login(idp, &client, &base, other, provider_b, "portal-b").await?;
    Ok(running)
}
async fn login(
    idp: &keycloak::Keycloak,
    client: &reqwest::Client,
    base: &str,
    tenant: Uuid,
    provider: Uuid,
    target: &str,
) -> Result<()> {
    let response = client
        .post(format!(
            "{base}/api/v1/identity/tenants/{tenant}/oidc/{provider}/login"
        ))
        .header("origin", "https://mdm.example.test")
        .header("x-identity-request", "1")
        .json(&json!({"returnTarget":target}))
        .send()
        .await?
        .error_for_status()?;
    let browser = keycloak::cookie(&response, "__Host-identity-oidc-browser=")?;
    let response: Value = response.json().await?;
    let callback = idp
        .authorize(
            response["authorizationUrl"]
                .as_str()
                .context("authorization URL")?,
        )
        .await?;
    let reply = client
        .get(format!(
            "{base}{}?{}",
            callback.path(),
            callback.query().context("callback query")?
        ))
        .header("cookie", browser)
        .send()
        .await
        .map_err(|e| e.without_url())?;
    ensure!(
        reply.status() == 303
            && reply
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                == Some(format!("https://mdm.example.test/{target}").as_str()),
        "OIDC callback did not resume the configured target"
    );
    let cookie = keycloak::cookie(&reply, "__Host-identity-session=")?;
    client
        .get(format!("{base}/api/v1/identity/tenants/{tenant}/session"))
        .header("cookie", &cookie)
        .header("x-identity-request", "1")
        .send()
        .await?
        .error_for_status()?;
    let foreign = client
        .get(format!(
            "{base}/api/v1/identity/tenants/{}/session",
            Uuid::new_v4()
        ))
        .header("cookie", cookie)
        .header("x-identity-request", "1")
        .send()
        .await?;
    ensure!(
        matches!(foreign.status().as_u16(), 401 | 403 | 404),
        "OIDC session escaped its selected tenant"
    );
    Ok(())
}
