//! This owner verifies the Group schema and its trusted functions.
use crate::storage::StorageFault;
use rss_transactional_messaging_postgres::{PgError, PgTransaction};
pub(crate) async fn verify(tx: &mut PgTransaction<'_>) -> Result<(), PgError> {
    let accepted = tx
        .with_connection(|c| {
            Box::pin(async move {
                sqlx::query_scalar::<_, bool>(include_str!("admission.sql"))
                    .fetch_one(c)
                    .await
            })
        })
        .await?;
    let rejected = verify_functions(tx).await?;
    if accepted && rejected.is_none() {
        Ok(())
    } else {
        Err(StorageFault::Contract.error())
    }
}

async fn verify_functions(tx: &mut PgTransaction<'_>) -> Result<Option<String>, PgError> {
    let rejected = tx
        .with_connection(move |c| {
            Box::pin(async move {
                sqlx::query_scalar::<_, String>(include_str!("authority-admission.sql"))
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
                    .await
            })
        })
        .await?;
    Ok(rejected)
}

fn owner_body(sql: &'static str, declaration: &str) -> &'static str {
    sql.split_once(declaration)
        .expect("owner function")
        .1
        .split("$$")
        .nth(1)
        .expect("owner body")
}
