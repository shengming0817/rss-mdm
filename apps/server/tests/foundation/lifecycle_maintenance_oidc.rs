//! Real installer revisions isolate tenant policy and reject superseded cached candidates.
use super::*;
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
#[allow(
    clippy::cognitive_complexity,
    reason = "one real installer journey covers cached-candidate recovery and tenant isolation"
)]
pub(super) async fn exercise(
    root: &Path,
    source: &Value,
    first: &install::Receipt,
    running: Running,
) -> Result<Running> {
    let original = desired(root, first.host_id)?;
    let keys = material(&original)?;
    let input = input(source)?;
    let mut login = input.database.administrator;
    login.name = input.database.name;
    let mut database = sqlx::PgConnection::connect_with(&login.options()?).await?;
    let other: Uuid = sqlx::query_scalar("SELECT tenant_id FROM public.mdm_tenants WHERE NOT deleted AND tenant_id<>$1 AND tenant_id<>(SELECT management_tenant_id FROM public.mdm_installation) ORDER BY tenant_id LIMIT 1")
        .bind(first.tenant_id).fetch_one(&mut database).await?;
    database.close().await?;
    let policy = |tenant: Uuid| {
        json!({"kind":"oidc_tenant","settings":{
        "assurance_profiles":[{"tenant_id":tenant,"issuer":"https://idp.example.test","client_id":"mdm","keycloak_totp":true}],
        "private_providers":[{"tenant_id":tenant,"issuer":"https://idp.example.test","client_id":"mdm","cidrs":["10.20.0.0/24"]}]}})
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
        Some(first.tenant_id),
        json!({"kind":"oidc_tenant","settings":{"assurance_profiles":[],"private_providers":[]}}),
    );
    Box::pin(configure::run(serde_json::from_value(clear)?)).await?;
    let cleared = desired(root, first.host_id)?;
    for field in ["assurance_profiles", "private_providers"] {
        ensure!(cleared["identity"]["oidc"][field] == json!([policy(other)["settings"][field][0]]));
    }
    let host = request(
        source,
        &cleared,
        None,
        json!({"kind":"oidc_host","settings":{"return_targets":{"portal":"https://mdm.example.test/portal"}}}),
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
    let running = Running::open(&final_runtime).await?;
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
    Ok(running)
}
