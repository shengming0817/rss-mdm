//! Exercise the production Software projection and read the exact durable receipts.
use super::*;
use rss_mdm_recovery_observation::Phase;
use rss_transactional_messaging_postgres::PgTransactionFault;

async fn accepted_gate(c: &Context, id: Uuid) -> Result<bool> {
    Ok(sqlx::query_scalar("SELECT gateway_accepted FROM mdm_software_deployment.action_runs WHERE tenant_id=$1::uuid AND id=$2")
        .bind(c.tenant.to_string()).bind(id).fetch_one(&c.operator).await?)
}

pub(super) async fn check_dispatch(c: &Context, a: &Fixture, id: Uuid) -> Result<()> {
    let service = &a.software.service;
    let source = format!("action.{id}");
    let group = "mdm.software-deployment.dispatch";
    let before = c.audit_count("mdm.business", &id.to_string()).await?;
    let standby = reopen(c).await?;
    command::check_uncommitted_with(
        c,
        &format!("action:{id}:dispatch"),
        |fault| {
            let executor = if matches!(fault, PgTransactionFault::CommitPending) {
                &standby.software.service
            } else {
                service
            };
            Ok(executor.inject_projection_fault(fault)?)
        },
        async |expected| {
            let (executor, kind) =
                if expected == rss_mdm_audit_integration::WriteOutcome::RollbackFailed {
                    (service, rss_reconcile::ErrorKind::RollbackFailed)
                } else {
                    (
                        &standby.software.service,
                        rss_reconcile::ErrorKind::CommitUnknown,
                    )
                };
            assert_eq!(
                executor
                    .project_batch(c.execution(), vec![()])
                    .await?
                    .completed,
                0
            );
            assert_eq!(
                executor.health().relay,
                Some(rss_mdm_recovery_observation::Phase::Failed(kind))
            );
            assert!(!accepted_gate(c, id).await?);
            assert_eq!(
                c.audit_count("mdm.business", &id.to_string()).await?,
                before
            );
            command::check_projection_receipt(c, &source, group, false).await?;
            assert_eq!(
                executor
                    .project_batch(c.execution(), vec![()])
                    .await?
                    .completed,
                0
            );
            command::expire_projection_leases(c, &source, group).await
        },
    )
    .await?;
    standby.close().await?;

    check_committed_on_restart(c, a, id, &source, group, before).await
}

async fn check_committed_on_restart(
    c: &Context,
    a: &Fixture,
    id: Uuid,
    source: &str,
    group: &str,
    before: i64,
) -> Result<()> {
    let service = &a.software.service;
    let restarted = reopen(c).await?;
    let owner = &restarted.software.service;
    owner.inject_projection_fault(PgTransactionFault::CommitUnknownAfterAck)?;
    assert_eq!(
        owner
            .project_batch(c.execution(), vec![()])
            .await?
            .completed,
        0
    );
    assert_eq!(
        owner.health().relay,
        Some(Phase::Failed(rss_reconcile::ErrorKind::CommitUnknown))
    );
    command::check_projection_receipt(c, source, group, true).await?;
    assert!(accepted_gate(c, id).await?);
    owner.verify_relay().await;
    service.verify_relay().await;
    command::check_recovered_projection(
        c,
        id,
        before,
        [owner.health().relay, service.health().relay],
        service
            .project_batch(c.execution(), vec![()])
            .await?
            .completed,
    )
    .await?;
    restarted.close().await
}
