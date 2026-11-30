//! Retire exact registration work using the existing command and action reducers.
//! ref: rss device-command-postgres persistence.rs@c83978d9b43d40f6663dc923c3e2afb3e9f51895
use crate::native::{Error, database::db, dc};
use rss_mdm_audit_integration::{Fact, RequestAudit};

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
        let rows = sqlx::query("SELECT * FROM mdm_recovery_tasks.retirement_commands($1,$2)")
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
                "SELECT mdm_recovery_tasks.save_retired_command($1,$2::uuid,$3,$4)",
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
                    rss_mdm_audit_integration::operation::OperationOwner::RecoveryCommand,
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
    audit.finalize(None);
    Ok(())
}

pub async fn progress_on(
    c: &mut sqlx::PgConnection,
    tenant: &str,
    registrations: &[rss_mdm_agent_wire::DeviceId],
) -> crate::native::Result<(bool, Option<uuid::Uuid>)> {
    Ok(sqlx::query_as("SELECT count(*) > 0, ((array_agg(id ORDER BY id) FILTER (WHERE priority = 0)))[1] FROM (SELECT o.id, CASE WHEN d.terminal_at IS NOT NULL THEN 0 ELSE 1 END AS priority FROM mdm_recovery_tasks.operations AS o INNER JOIN rss_device_command.commands AS d ON (d.tenant_id, d.command_id) = (o.tenant_id, CAST(o.id AS text)) WHERE o.tenant_id = CAST($1 AS uuid) AND o.device = ANY($2) AND (d.terminal_at IS NULL OR (d.status <> 'applied' AND (EXISTS (SELECT 1 FROM mdm_windows.attempts AS a WHERE (a.tenant_id, a.operation) = (o.tenant_id, o.id) AND a.phase = 'execute') OR EXISTS (SELECT 1 FROM mdm_apple.attempts AS a WHERE (a.tenant_id, a.operation) = (o.tenant_id, o.id) AND a.phase = 'execute' AND a.state <> 'pending'))))) AS pending").bind(tenant).bind(registrations.iter().map(|id| id.into_uuid()).collect::<Vec<_>>()).fetch_one(c).await?)
}
