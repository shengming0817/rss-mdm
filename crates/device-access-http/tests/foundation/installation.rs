use super::*;
use rss_mdm_device_access_runtime::installation::{Composition, Standalone};
pub fn host(
    inputs: &Inputs,
    tenant: rss_request_context::TenantId,
    management: Uuid,
    ledger: bool,
) -> Result<Standalone> {
    Ok(Standalone {
        product: Composition {
            instance: Uuid::parse_str(&inputs.installation.instance_id)?,
            management_tenant: management,
        },
        target: inputs.installation.target,
        lineage: inputs.installation.lineage,
        tenants: vec![
            (tenant, 1),
            (
                rss_request_context::TenantId::parse(&management.to_string())?,
                rss_mdm_authorization_service::tenancy::MANAGEMENT_EPOCH,
            ),
        ],
        ledger,
    })
}

pub async fn prepare(
    inputs: &Inputs,
    operator: &sqlx::PgPool,
    installation: &serde_json::Value,
) -> Result<()> {
    use rss_da_app::installation::prepare_database;
    use serde_json::{Value, json};
    use std::os::unix::fs::PermissionsExt;
    let mut runtime: Value = serde_json::from_str(include_str!(
        "../../../../deployment/da-config.example.json"
    ))?;
    runtime["installation"] = installation.clone();
    for (field, role) in [
        ("database", "da_access"),
        ("identity_database", "da_identity_runtime"),
        ("inventory_database", "da_report_projection"),
    ] {
        runtime[field] = json!(inputs.database(role));
    }
    let file = inputs
        .directory
        .join(format!("da-bootstrap-{}.json", Uuid::new_v4()));
    std::fs::write(&file, serde_json::to_vec(&runtime)?)?;
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
    let passwords: serde_json::Map<_, _> = [
        "da_owner",
        "da_identity_maintenance",
        "da_identity_provisioning",
    ]
    .into_iter()
    .map(|role| (role.to_owned(), json!(inputs.database(role).password_file)))
    .collect();
    let request = json!({"administrator":inputs.database("postgres"),"runtime_file":file,"passwords":passwords});
    prepare_database(serde_json::from_value(request.clone())?).await?;
    prepare_database(serde_json::from_value(request)?).await?;
    // Independent retention approval is provisioned by the operator for its dedicated proof.
    sqlx::raw_sql("ALTER ROLE da_observation_maintenance LOGIN PASSWORD 'da_observation_maintenance-fixture'; GRANT CONNECT ON DATABASE da_install TO da_observation_maintenance")
        .execute(operator).await?;
    Ok(())
}
