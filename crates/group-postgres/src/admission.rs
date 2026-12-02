//! Deployment verification of Group facts and their trusted functions.
use sqlx::PgConnection;

/// Check the installed Group facts using the configured consumer connection.
pub async fn verify_deployment(c: &mut PgConnection, writer: bool) -> Result<(), sqlx::Error> {
    let accepted = sqlx::query_scalar::<_, bool>(include_str!("admission.sql"))
        .bind(writer)
        .fetch_one(&mut *c)
        .await?;
    let rejected = sqlx::query_scalar::<_, String>(include_str!("authority-admission.sql"))
        .bind(owner_body(
            crate::MIGRATION_SQL,
            "CREATE FUNCTION mdm_group.group_current(",
        ))
        .bind(owner_body(
            crate::MIGRATION_SQL,
            "CREATE FUNCTION mdm_group.lock_reference_target(",
        ))
        .bind(owner_body(
            crate::SCOPE_FACTS_SQL,
            "CREATE FUNCTION mdm_group.scope_dependencies(",
        ))
        .bind(owner_body(
            crate::SCOPE_FACTS_SQL,
            "CREATE FUNCTION mdm_group.lock_scope_dependencies(",
        ))
        .bind(owner_body(
            crate::SCOPE_FACTS_SQL,
            "CREATE FUNCTION mdm_group.scope_source(",
        ))
        .bind(owner_body(
            crate::MIGRATION_SQL,
            "CREATE FUNCTION mdm_group.input_candidate_groups(",
        ))
        .bind(owner_body(
            crate::MIGRATION_SQL,
            "CREATE FUNCTION mdm_group.decision_history(",
        ))
        .fetch_optional(c)
        .await?;
    if accepted && rejected.is_none() {
        Ok(())
    } else {
        Err(sqlx::Error::Protocol(
            rejected.unwrap_or_else(|| "Group facts or source grants".into()),
        ))
    }
}

fn owner_body(sql: &'static str, declaration: &str) -> &'static str {
    sql.split_once(declaration)
        .expect("owner function")
        .1
        .split("$$")
        .nth(1)
        .expect("owner body")
}
