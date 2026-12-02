//! Immutable protocol correlation to the existing RSS command and wire device.
use rss_mdm_registration_service::command_authority::CommandBinding;
use rss_request_context::TenantId;
use sqlx::PgConnection;
pub async fn bind_on(
    c: &mut PgConnection,
    tenant: TenantId,
    binding: CommandBinding,
) -> Result<(), crate::Error> {
    let valid: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM rss_device_command.commands c JOIN mdm_access.command_authorities a ON(a.tenant_id,a.command_device,a.generation,a.epoch)=(c.tenant_id,c.device_id,c.generation,c.authority_epoch) JOIN mdm_access.devices d ON(d.tenant_id,d.id)=(a.tenant_id,a.device) WHERE c.tenant_id=$1::uuid AND c.command_id=$2 AND d.id=$3 AND d.state='active')")
        .bind(tenant.to_string()).bind(binding.operation.to_string()).bind(binding.device.into_uuid())
        .fetch_one(&mut *c).await.map_err(|_|crate::Error::Unavailable(crate::Failure::Database))?;
    if !valid {
        return Err(crate::Error::Conflict);
    }
    sqlx::query("INSERT INTO mdm_apple.native_commands (tenant_id, id, device) VALUES (CAST($1 AS uuid), $2, $3) ON CONFLICT DO NOTHING")
        .bind(tenant.to_string()).bind(binding.operation).bind(binding.device.into_uuid())
        .execute(&mut *c).await.map_err(|_|crate::Error::Unavailable(crate::Failure::Database))?;
    let same: bool = sqlx::query_scalar("SELECT device = $3 FROM mdm_apple.native_commands WHERE tenant_id = CAST($1 AS uuid) AND id = $2")
        .bind(tenant.to_string()).bind(binding.operation).bind(binding.device.into_uuid())
        .fetch_one(c).await.map_err(|_|crate::Error::Unavailable(crate::Failure::Database))?;
    if !same {
        return Err(crate::Error::Conflict);
    }
    Ok(())
}

/// Whether any original execute attempt could have changed the device. Only an
/// authenticated, accepted NotNow excludes a transmitted attempt.
pub async fn execute_may_have_run_on(
    c: &mut PgConnection,
    tenant: &str,
    id: uuid::Uuid,
) -> Result<Option<bool>, crate::Error> {
    sqlx::query_scalar("SELECT bool_or(NOT (state='not_now' AND accepted)) FROM mdm_apple.attempts WHERE tenant_id=$1::uuid AND operation=$2 AND phase='execute' AND state<>'pending'")
        .bind(tenant).bind(id).fetch_one(c).await.map_err(crate::database::db)
}

/// Release only the reservation for this cancelled, unexecuted command.
pub async fn release_unexecuted_profile_on(
    c: &mut PgConnection,
    tenant: TenantId,
    device: rss_mdm_agent_wire::DeviceId,
    operation: uuid::Uuid,
) -> Result<(), crate::Error> {
    let tenant = tenant.to_string();
    let evidence = execute_may_have_run_on(c, &tenant, operation).await?;
    if evidence != Some(true) {
        sqlx::query("UPDATE mdm_apple.profiles p SET retired_at=floor(extract(epoch FROM clock_timestamp()))::bigint
            FROM rss_device_command.commands d WHERE (d.tenant_id,d.command_id)=(p.tenant_id,p.operation::text)
              AND d.terminal_at IS NOT NULL AND d.status<>'applied' AND p.tenant_id=$1::uuid AND p.device=$2 AND p.operation=$3
              AND p.retired_at IS NULL AND p.observed_at IS NULL AND (p.dispatched_at IS NULL OR $4)")
            .bind(tenant).bind(device.into_uuid()).bind(operation).bind(evidence==Some(false))
            .execute(c).await.map_err(crate::database::db)?;
    }
    Ok(())
}

/// Resolve the managed installation by the published operation's native identifier and channel.
pub async fn profile_installation_on(
    c: &mut PgConnection,
    tenant: TenantId,
    device: rss_mdm_agent_wire::DeviceId,
    publication: uuid::Uuid,
) -> Result<Option<uuid::Uuid>, crate::Error> {
    sqlx::query_scalar(
        "SELECT installed.operation FROM mdm_apple.profiles published
        LEFT JOIN mdm_apple.profiles installed ON
            (installed.tenant_id,installed.device,installed.user_key,installed.identifier) =
            (published.tenant_id,published.device,published.user_key,published.identifier)
            AND installed.present AND installed.retired_at IS NULL
        WHERE published.tenant_id=$1::uuid AND published.device=$2 AND published.operation=$3
        ORDER BY installed.observed_at DESC NULLS LAST LIMIT 1",
    )
    .bind(tenant.to_string())
    .bind(device.into_uuid())
    .bind(publication)
    .fetch_one(c)
    .await
    .map_err(crate::database::db)
}
