//! Verify the installed retirement functions and their tenant-safe definer.
pub async fn verify_storage(c: &mut sqlx::PgConnection) -> Result<(), sqlx::Error> {
    let native = include_str!("../schema/native.sql");
    let body_1 = native
        .split_once("CREATE FUNCTION mdm_recovery_tasks.native_status(")
        .expect("owner function")
        .1
        .split("$$")
        .nth(1)
        .expect("owner body");
    let body_2 = native
        .split_once("CREATE FUNCTION mdm_recovery_tasks.retirement_commands(")
        .expect("owner function")
        .1
        .split("$$")
        .nth(1)
        .expect("owner body");
    let body_3 = native
        .split_once("CREATE FUNCTION mdm_recovery_tasks.save_retired_command(")
        .expect("owner function")
        .1
        .split("$$")
        .nth(1)
        .expect("owner body");
    let rejected: Option<String> = sqlx::query_scalar(include_str!("retirement-admission.sql"))
        .bind(body_1)
        .bind(body_2)
        .bind(body_3)
        .fetch_optional(c)
        .await?;
    if let Some(name) = rejected {
        return Err(sqlx::Error::Protocol(format!(
            "owner retirement authority rejected: {name}"
        )));
    }
    Ok(())
}

/// Verify credential task retirement for the selected product.
/// DA authority requires explicit product delivery; this is not an Agent-only installation.
pub async fn verify_agent_authority(
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut sqlx::PgConnection,
) -> Result<(), sqlx::Error> {
    let sql = crate::storage_profile::sql(profile);
    // DA run rows use the role-specific task policies verified by the deploying host.
    let tenant_tables = match profile {
        rss_mdm_install_support::StorageProfile::Mdm => &sql.task_tables[..],
        rss_mdm_install_support::StorageProfile::Da => &sql.task_tables[1..],
    };
    rss_mdm_install_support::access_admission::verify_task_tables(c, tenant_tables).await?;
    let body = crate::task_relations_sql(profile)
        .split_once(sql.agent_authority_header)
        .expect("owner function")
        .1
        .split("$$")
        .nth(1)
        .expect("owner body");
    let rejected: Option<String> = sqlx::query_scalar(sql.agent_authority_admission)
        .bind(body)
        .fetch_optional(c)
        .await?;
    if let Some(name) = rejected {
        return Err(sqlx::Error::Protocol(format!(
            "recovery authority rejected: {name}"
        )));
    }
    Ok(())
}
