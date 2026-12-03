//! Session termination for policy-owned template and channel maintenance runs.
use crate::{Error, Failure, database::db};
use rss_mdm_inventory_service::collection::store;
use uuid::Uuid;
fn corrupt() -> Error {
    Error::Unavailable(Failure::Database)
}
#[allow(
    clippy::too_many_arguments,
    reason = "keep execution scope and existing operation inputs explicit"
)]
pub async fn terminate_session(
    execution: rss_transactional_messaging::fence::ExecutionBinding,
    tx: &mut sqlx::PgConnection,
    facts: &mut Vec<rss_mdm_audit_integration::Fact>,
    tenant: &str,
    registration: &rss_mdm_agent_wire::DeviceId,
    protocol_epoch: Uuid,
    session: &str,
    reason: &str,
) -> Result<(), Error> {
    let ids: Vec<String> = sqlx::query_scalar("SELECT CAST(w.id AS text) FROM mdm_windows.collections w JOIN mdm_access.collection_runs r USING(tenant_id,id) WHERE w.tenant_id = CAST($1 AS uuid) AND w.device = $2 AND w.session_id = $3 AND w.protocol_epoch = $4 AND r.expected_epoch=current_setting('rss.execution_epoch')::bigint ORDER BY w.first_command,w.id")
        .bind(tenant).bind(registration.into_uuid()).bind(session).bind(protocol_epoch).fetch_all(&mut *tx).await.map_err(db)?;
    for id in ids {
        // An expired historical binding cannot terminate a run now owned by a newer session.
        let newer: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM mdm_windows.collections AS old INNER JOIN mdm_windows.collections AS next ON (next.tenant_id, next.id) = (old.tenant_id, old.id) WHERE (old.tenant_id = CAST($1 AS uuid) AND old.id = CAST($2 AS uuid) AND old.session_id = $3 AND next.first_command > old.first_command) AND old.protocol_epoch = $4)")
            .bind(tenant).bind(&id).bind(session).bind(protocol_epoch).fetch_one(&mut *tx).await.map_err(db)?;
        if newer {
            continue;
        }

        let native:bool=sqlx::query_scalar("SELECT kind = 'agent' FROM mdm_windows.collections WHERE (tenant_id = CAST($1 AS uuid) AND id = CAST($2 AS uuid) AND session_id = $3) AND collections.protocol_epoch = $4").bind(tenant).bind(&id).bind(session).bind(protocol_epoch).fetch_one(&mut *tx).await.map_err(db)?;
        if native || reason == "aborted" {
            facts.extend(
                rss_mdm_inventory_service::collection::channel::abandon_in(
                    execution,
                    rss_mdm_install_support::StorageProfile::Mdm,
                    tx,
                    tenant,
                    Uuid::parse_str(&id).map_err(|_| corrupt())?,
                    reason,
                )
                .await?,
            );
            continue;
        }
        let mut run = store::load_on(
            rss_mdm_install_support::StorageProfile::Mdm,
            tx,
            tenant,
            Uuid::parse_str(&id).map_err(|_| corrupt())?,
        )
        .await?;
        if run.sealed_at.is_none() {
            facts.extend(
                store::seal(
                    execution,
                    rss_mdm_install_support::StorageProfile::Mdm,
                    tx,
                    &mut run,
                    reason,
                )
                .await?,
            );
        }
    }
    Ok(())
}
