//! Read-only inspection of the tables, policies, views and functions used by the host.
use serde_json::{Value, json};

/// The policy target identifies a role named in the installed RLS definition.
pub async fn verify(
    connection: &mut sqlx::PgConnection,
    policy_target: &str,
    contracts: &[&str],
) -> Result<bool, sqlx::Error> {
    let mut merged = json!({"tables":[],"functions":[],"external_relations":[]});
    for contract in contracts {
        let value: Value = serde_json::from_str(contract)
            .map_err(|_| sqlx::Error::Protocol("invalid static access contract".into()))?;
        for key in ["tables", "functions", "external_relations"] {
            let entries = value[key]
                .as_array()
                .ok_or_else(|| sqlx::Error::Protocol("invalid static access contract".into()))?;
            let target = merged[key].as_array_mut().expect("static arrays");
            for entry in entries {
                if !target.contains(entry) {
                    target.push(entry.clone());
                }
            }
        }
    }
    // Render policy expressions independent of the connection's default search path.
    sqlx::query("SELECT set_config('search_path','pg_catalog',true)")
        .execute(&mut *connection)
        .await?;
    let rejected: Option<String> = sqlx::query_scalar(include_str!("access-admission.sql"))
        .bind(policy_target)
        .bind(merged)
        .fetch_optional(connection)
        .await?;
    if let Some(object) = rejected {
        eprintln!("installed access contract rejected: {object}");
        return Ok(false);
    }
    Ok(true)
}

/// Check the effective tenant policy on the transaction connection used by a task owner.
/// Restrictive product policies can further narrow its rows.
pub async fn verify_task_tables(
    c: &mut sqlx::PgConnection,
    tables: &[&str],
) -> Result<(), sqlx::Error> {
    let valid: bool = sqlx::query_scalar(include_str!("task-tenant-policy.sql"))
        .bind(tables)
        .fetch_one(c)
        .await?;
    if !valid {
        return Err(sqlx::Error::Protocol(
            "task owner tenant isolation rejected".into(),
        ));
    }
    Ok(())
}
