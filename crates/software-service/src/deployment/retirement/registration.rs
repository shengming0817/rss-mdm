//! Retire exact registration work using the existing command and action reducers.
//! ref: rss device-command-postgres persistence.rs@c83978d9b43d40f6663dc923c3e2afb3e9f51895
use crate::deployment::{Error, database::db, dc};
use rss_mdm_audit_integration::{Fact, RequestAudit};
use sqlx::Row;
use uuid::Uuid;

pub async fn retire_in(
    execution: rss_transactional_messaging::fence::ExecutionBinding,
    c: &mut sqlx::PgConnection,
    facts: &mut Vec<Fact>,
    tenant: &str,
    registration: rss_mdm_agent_wire::DeviceId,
) -> Result<(), Error> {
    let tenant_id = rss_request_context::TenantId::parse(tenant).map_err(|_| Error::Malformed)?;
    let audit = RequestAudit::new(
        rss_mdm_audit_integration::Origin::Background,
        rss_mdm_audit_integration::StorageProfile::Mdm,
        execution,
        "credential_revoke",
        rss_mdm_audit_integration::AuditIntent::Management,
    );
    audit.identify_service("registration-retirement");
    audit.target_device(&registration);
    let mut after = String::new();
    loop {
        let rows = sqlx::query("SELECT * FROM mdm_software_deployment.retirement_commands($1,$2)")
            .bind(registration.into_uuid())
            .bind(&after)
            .fetch_all(&mut *c)
            .await
            .map_err(db)?;
        let count = rows.len();
        let now: i64 = sqlx::query_scalar(
            "SELECT floor(extract(epoch FROM clock_timestamp())*1000000)::bigint",
        )
        .fetch_one(&mut *c)
        .await
        .map_err(db)?;
        for row in rows {
            let mut command =
                rss_mdm_registration_service::command_authority::retiring_command(&row, tenant_id)
                    .map_err(|_| Error::Conflict)?;
            let id = command.spec().id().as_str().to_owned();
            after.clone_from(&id);
            let coordinate = command.spec().coordinate();
            let previous = command.version();
            if command
                .transition(dc::Event::Cancel, coordinate, now)
                .map_err(|_| Error::Conflict)?
                != dc::Outcome::Advanced
            {
                return Err(Error::Conflict);
            }
            let record = command.record();
            let changed: bool = sqlx::query_scalar(
                "SELECT mdm_software_deployment.save_retired_command($1,$2::uuid,$3,$4)",
            )
            .bind(registration.into_uuid())
            .bind(&id)
            .bind(previous)
            .bind(record.terminal_at)
            .fetch_one(&mut *c)
            .await
            .map_err(db)?;
            if !changed {
                return Err(Error::Conflict);
            }
            facts.push(
                Fact::business(
                    &audit,
                    rss_mdm_audit_integration::operation::OperationOwner::SoftwareDeployment,
                    &format!("registration-retirement:{registration}:command:{id}"),
                    200,
                    "success",
                    None,
                )
                .map_err(Error::from)?,
            );
        }
        if count < 64 {
            break;
        }
    }
    let mut after = Uuid::nil();
    loop {
        let rows = sqlx::query("SELECT id, state FROM mdm_software_deployment.action_runs WHERE tenant_id = CAST($1 AS uuid) AND device = $2 AND id > $3 AND (result->'evidenceRun') IS NULL AND state ->> 'execution' IN ('not_started', 'running', 'waiting_reboot', 'unknown') AND state ->> 'cancellation' = 'none' AND (NOT EXISTS (SELECT 1 FROM mdm_access.devices AS r WHERE r.tenant_id = CAST($1 AS uuid) AND r.id = $2 AND r.state = 'active') OR NOT EXISTS (SELECT 1 FROM mdm_devices.retirement_work AS w WHERE w.tenant_id = CAST($1 AS uuid) AND w.execution = mdm_software_deployment.action_runs.id)) ORDER BY id LIMIT 64").bind(tenant).bind(registration.into_uuid()).bind(after).fetch_all(&mut *c).await.map_err(db)?;
        let count = rows.len();
        for row in rows {
            let id: Uuid = row.try_get("id").map_err(db)?;
            after = id;
            let mut state: rss_mdm_task_state::RunState =
                serde_json::from_value(row.try_get("state").map_err(db)?)
                    .map_err(|_| Error::Conflict)?;
            let previous = state.clone();
            state.cancel();
            if state == previous {
                continue;
            }
            let changed: bool = sqlx::query_scalar(
                "SELECT mdm_software_deployment.save_retired_action($1,$2,$3,$4)",
            )
            .bind(registration.into_uuid())
            .bind(id)
            .bind(serde_json::to_value(previous).map_err(|_| Error::Malformed)?)
            .bind(serde_json::to_value(state).map_err(|_| Error::Malformed)?)
            .fetch_one(&mut *c)
            .await
            .map_err(db)?;
            if !changed {
                return Err(Error::Conflict);
            }
            facts.push(
                Fact::business(
                    &audit,
                    rss_mdm_audit_integration::operation::OperationOwner::SoftwareAction,
                    &format!("registration-retirement:{registration}:action:{id}"),
                    200,
                    "success",
                    None,
                )
                .map_err(Error::from)?,
            );
        }
        if count < 64 {
            break;
        }
    }
    audit.finalize(None);
    Ok(())
}
