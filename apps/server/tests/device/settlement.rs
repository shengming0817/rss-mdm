//! A lost acknowledgement is resolved against the original command and request receipt.
use super::*;
use rss_mdm_agent_wire::DeviceId;
use rss_mdm_audit_integration::{
    AuditIntent, FailureReason, WriteOutcome, operation::OperationOwner,
};
use rss_mdm_authorization_service::context::AuthorizedPrincipal;
use rss_mdm_device_service::control::{AcceptedReceipt, Error, device_control::Input};
use rss_transactional_messaging_postgres::PgTransactionFault;

async fn evidence(c: &Context, id: Uuid, expected: i64) -> Result<()> {
    let rows: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM mdm_devices.control_operations WHERE tenant_id=$1::uuid AND id=$2),
                (SELECT count(*) FROM mdm_devices.control_requests WHERE tenant_id=$1::uuid AND id=$2),
                (SELECT count(*) FROM rss_device_command.commands WHERE tenant_id=$1::uuid AND command_id=$2::uuid::text),
                (SELECT count(*) FROM rss_transactional_messaging.outbox WHERE tenant_id=$1::uuid AND message_id='dispatch.'||$2::uuid::text)",
    ).bind(c.tenant.to_string()).bind(id).fetch_one(&c.operator).await?;
    anyhow::ensure!(
        rows == (expected, expected, expected, expected),
        "persisted command counts {rows:?}, expected {expected} each"
    );
    anyhow::ensure!(
        c.audit_count("mdm.business", &id.to_string()).await? == expected,
        "unexpected durable audit count"
    );
    Ok(())
}
async fn check_create(
    c: &Context,
    fixture: &Fixture,
    proof: &AuthorizedPrincipal,
    device: &DeviceId,
    input: &Input,
) -> Result<()> {
    let id = input.operation_id;
    let key = format!("command:{}:{id}:accept", proof.principal_id());
    let runtime = &fixture.resources.storage.runtime;
    let submit = async || -> Result<(std::result::Result<AcceptedReceipt, Error>, WriteOutcome)> {
        let audit = c.request(proof)?;
        audit.owned_operation(
            OperationOwner::DeviceControl,
            id,
            "command_accept",
            AuditIntent::Management,
        );
        audit.target_device(device);
        let result = fixture
            .service
            .create_control(proof, device, input, &audit)
            .await;
        audit.finalize(result.as_ref().err().map(|_| FailureReason::Transaction));
        Ok((result, audit.snapshot().write_outcome))
    };
    command::check_uncommitted_command(c, runtime, &key, async |expected| {
        let (result, outcome) = submit().await?;
        anyhow::ensure!(
            outcome == expected,
            "expected {expected:?}, found {outcome:?}"
        );
        anyhow::ensure!(matches!(
            (result, expected),
            (Err(Error::RollbackFailed), WriteOutcome::RollbackFailed)
                | (Err(Error::CommitUnknown), WriteOutcome::Unknown)
        ));
        evidence(c, id, 0).await
    })
    .await?;

    runtime.inject_next_transaction_fault(PgTransactionFault::CommitUnknownAfterAck);
    let (lost, outcome) = submit().await?;
    assert!(matches!(lost, Err(Error::CommitUnknown)));
    assert_eq!(outcome, WriteOutcome::Unknown);
    evidence(c, id, 1).await?;
    let (replay, outcome) = submit().await?;
    let receipt = replay?;
    assert_eq!(
        (
            receipt.operation_id,
            receipt.command_id,
            receipt.revision,
            receipt.accepted
        ),
        (id, id, 1, true)
    );
    assert_eq!(outcome, WriteOutcome::Committed);
    evidence(c, id, 1).await
}

async fn native_state(c: &Context, id: Uuid) -> Result<(String, bool)> {
    Ok(sqlx::query_as("SELECT c.status,o.gateway_accepted FROM mdm_devices.control_operations o
            JOIN rss_device_command.commands c ON c.tenant_id=o.tenant_id AND c.command_id=o.id::text
            WHERE o.tenant_id=$1::uuid AND o.id=$2").bind(c.tenant.to_string()).bind(id).fetch_one(&c.operator).await?)
}

async fn check_projection(c: &Context, fixture: &Fixture, id: Uuid) -> Result<()> {
    let service = &fixture.service;
    let source = format!("dispatch.{id}");
    let group = "mdm.device-control.dispatch";
    let before = c.audit_count("mdm.business", &id.to_string()).await?;
    let standby = Fixture::open(c).await?;
    command::check_uncommitted_with(
        c,
        &format!("command:{id}:dispatch"),
        |fault| {
            let executor = if matches!(fault, PgTransactionFault::CommitPending) {
                &standby.service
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
                    (&standby.service, rss_reconcile::ErrorKind::CommitUnknown)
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
            assert_eq!(native_state(c, id).await?, ("queued".into(), false));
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
    check_committed_on_restart(c, fixture, id, &source, group, before).await
}

async fn check_committed_on_restart(
    c: &Context,
    fixture: &Fixture,
    id: Uuid,
    source: &str,
    group: &str,
    before: i64,
) -> Result<()> {
    let service = &fixture.service;
    let fresh = Fixture::open(c).await?;
    fresh
        .service
        .inject_projection_fault(PgTransactionFault::CommitUnknownAfterAck)?;
    assert_eq!(
        fresh
            .service
            .project_batch(c.execution(), vec![()])
            .await?
            .completed,
        0
    );
    assert_eq!(
        fresh.service.health().relay,
        Some(rss_mdm_recovery_observation::Phase::Failed(
            rss_reconcile::ErrorKind::CommitUnknown
        ))
    );
    assert_eq!(native_state(c, id).await?, ("published".into(), true));
    command::check_projection_receipt(c, source, group, true).await?;
    fresh.service.verify_relay().await;
    service.verify_relay().await;
    command::check_recovered_projection(
        c,
        id,
        before,
        [fresh.service.health().relay, service.health().relay],
        service
            .project_batch(c.execution(), vec![()])
            .await?
            .completed,
    )
    .await?;
    fresh.close().await
}

async fn independent_dispatches(c: &Context, fixture: &Fixture) -> Result<()> {
    use rss_mdm_authorization_service::Permission;
    use rss_mdm_device_service::control::device_control::Action;
    let account = c.account(&[Permission::DeviceControl]).await?;
    let proof = c.authenticate(&account).await?;
    let ids = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
    for id in ids {
        let device = windows_control_device(c).await?;
        let input = Input {
            operation_id: id,
            deadline: time::OffsetDateTime::now_utc().unix_timestamp() + 300,
            action: Action::Restart {},
        };
        fixture
            .service
            .create_control(&proof, &device, &input, &c.request(&proof)?)
            .await?;
    }
    let [blocked, mismatch, healthy] = ids;
    let name = format!("projection_permission_{}", blocked.simple());
    let install = format!("CREATE FUNCTION public.{name}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture projection permission' USING ERRCODE='42501'; END $$;
        CREATE TRIGGER {name} BEFORE UPDATE OF gateway_accepted ON mdm_devices.control_operations FOR EACH ROW WHEN (NEW.id='{blocked}') EXECUTE FUNCTION public.{name}()");
    sqlx::raw_sql(sqlx::AssertSqlSafe(install))
        .execute(&c.operator)
        .await?;
    let checked = async {
        sqlx::query("UPDATE mdm_devices.control_operations SET dispatch_fingerprint=$3 WHERE tenant_id=$1::uuid AND id=$2")
            .bind(c.tenant.to_string()).bind(mismatch).bind([0u8;32].as_slice()).execute(&c.operator).await?;
        for _ in 0..3 {
            fixture.service.project_batch(c.execution(),vec![();3]).await?;
        }
        command::check_projection_receipt(c, &format!("dispatch.{healthy}"), "mdm.device-control.dispatch", true).await?;
        command::check_projection_receipt(c, &format!("dispatch.{blocked}"), "mdm.device-control.dispatch", false).await?;
        let (outbox,inbox,captured): (String,String,bool) = sqlx::query_as(
            "SELECT o.status,i.disposition,EXISTS(SELECT FROM rss_transactional_messaging.consumer_dead_letter d
                WHERE d.tenant_id=i.tenant_id AND d.message_id=i.message_id AND d.consumer_group=i.consumer_group)
             FROM rss_transactional_messaging.inbox i JOIN rss_transactional_messaging.outbox o USING(tenant_id,message_id)
             WHERE i.tenant_id=$1::uuid AND i.message_id=$2 AND i.consumer_group='mdm.device-control.dispatch'")
            .bind(c.tenant.to_string()).bind(format!("dispatch.{mismatch}")).fetch_one(&c.operator).await?;
        assert_eq!((outbox.as_str(),inbox.as_str(),captured), ("dead_letter","rejected_invariant",true));
        for id in [blocked,mismatch] {
            let status: (String,bool) = sqlx::query_as("SELECT c.status,o.gateway_accepted FROM mdm_devices.control_operations o JOIN rss_device_command.commands c ON c.tenant_id=o.tenant_id AND c.command_id=o.id::text WHERE o.tenant_id=$1::uuid AND o.id=$2")
                .bind(c.tenant.to_string()).bind(id).fetch_one(&c.operator).await?;
            assert_eq!(status,("queued".into(),false));
        }
        Ok::<_,anyhow::Error>(())
    }.await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP TRIGGER {name} ON mdm_devices.control_operations; DROP FUNCTION public.{name}()"
    )))
    .execute(&c.operator)
    .await?;
    checked?;
    command::expire_projection_leases(
        c,
        &format!("dispatch.{blocked}"),
        "mdm.device-control.dispatch",
    )
    .await?;
    assert_eq!(
        fixture
            .service
            .project_batch(c.execution(), vec![()])
            .await?
            .completed,
        1
    );
    command::check_projection_receipt(
        c,
        &format!("dispatch.{blocked}"),
        "mdm.device-control.dispatch",
        true,
    )
    .await
}

async fn busy_then_isolated_by_another_host(c: &Context) -> Result<()> {
    use rss_mdm_authorization_service::Permission;
    use rss_mdm_device_service::control::device_control::Action;
    let first = Fixture::open(c).await?;
    let second = Fixture::open(c).await?;
    let device = windows_control_device(c).await?;
    let account = c.account(&[Permission::DeviceControl]).await?;
    let proof = c.authenticate(&account).await?;
    let id = Uuid::new_v4();
    let source = format!("dispatch.{id}");
    let group = "mdm.device-control.dispatch";
    first
        .service
        .create_control(
            &proof,
            &device,
            &Input {
                operation_id: id,
                deadline: time::OffsetDateTime::now_utc().unix_timestamp() + 300,
                action: Action::Restart {},
            },
            &c.request(&proof)?,
        )
        .await?;
    confirmed_busy_yields(c, &first, &device, id).await?;
    verify_inconsistent_gate(c, &first, id, &source).await?;
    verify_source_takeover(c, &first, &second, id, &source, group).await?;
    first.close().await?;
    second.close().await
}

async fn confirmed_busy_yields(
    c: &Context,
    fixture: &Fixture,
    device: &DeviceId,
    id: Uuid,
) -> Result<()> {
    use rss_mdm_recovery_observation::Phase;
    let mut occupied = command::seed_transaction(c).await?;
    rss_mdm_registration_service::lifecycle::lock_device_in(
        rss_mdm_install_support::StorageProfile::Mdm,
        &mut occupied,
        &c.tenant.to_string(),
        device,
    )
    .await?;
    let deferred = fixture
        .service
        .project_batch(c.execution(), vec![()])
        .await?;
    assert_eq!(
        (deferred.completed, fixture.service.health().relay),
        (0, Some(Phase::Healthy))
    );
    assert_eq!(native_state(c, id).await?, ("queued".into(), false));
    occupied.rollback().await?;
    Ok(())
}

async fn retry_ready(c: &Context, source: &str) -> Result<()> {
    let mut tx = command::seed_transaction(c).await?;
    let retried = sqlx::query("UPDATE rss_transactional_messaging.outbox SET retry_after=clock_timestamp() WHERE tenant_id=$1::uuid AND message_id=$2 AND status='pending' AND retry_count>0")
        .bind(c.tenant.to_string()).bind(source).execute(&mut *tx).await?;
    assert_eq!(retried.rows_affected(), 1);
    tx.commit().await?;
    Ok(())
}

async fn verify_inconsistent_gate(
    c: &Context,
    fixture: &Fixture,
    id: Uuid,
    source: &str,
) -> Result<()> {
    let gate = async |accepted: bool| -> Result<()> {
        let mut tx = command::seed_transaction(c).await?;
        sqlx::query("UPDATE mdm_devices.control_operations SET gateway_accepted=$3 WHERE tenant_id=$1::uuid AND id=$2")
            .bind(c.tenant.to_string()).bind(id).bind(accepted).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    };
    retry_ready(c, source).await?;
    gate(true).await?;
    assert_eq!(
        fixture
            .service
            .project_batch(c.execution(), vec![()])
            .await?
            .completed,
        0
    );
    assert_eq!(
        fixture.service.health().relay,
        Some(rss_mdm_recovery_observation::Phase::Failed(
            rss_reconcile::ErrorKind::Invariant
        ))
    );
    gate(false).await?;
    retry_ready(c, source).await
}

async fn verify_source_takeover(
    c: &Context,
    first: &Fixture,
    second: &Fixture,
    id: Uuid,
    source: &str,
    group: &str,
) -> Result<()> {
    use rss_mdm_recovery_observation::Phase;
    first
        .service
        .inject_projection_fault(PgTransactionFault::CommitPending)?;
    assert_eq!(
        first
            .service
            .project_batch(c.execution(), vec![()])
            .await?
            .completed,
        0
    );
    first.service.verify_relay().await;
    assert_eq!(
        first.service.health().relay,
        Some(Phase::Failed(rss_reconcile::ErrorKind::CommitUnknown))
    );
    command::expire_projection_leases(c, source, group).await?;
    let mut tx = command::seed_transaction(c).await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET automatic_retry_deadline=clock_timestamp() WHERE tenant_id=$1::uuid AND message_id=$2")
      .bind(c.tenant.to_string()).bind(source).execute(&mut *tx).await?;
    tx.commit().await?;
    assert_eq!(
        second
            .service
            .project_batch(c.execution(), vec![()])
            .await?
            .completed,
        1
    );
    first.service.verify_relay().await;
    assert_eq!(
        first.service.health().relay,
        Some(Phase::Failed(rss_reconcile::ErrorKind::Permanent))
    );
    assert_eq!(native_state(c, id).await?, ("queued".into(), false));
    Ok(())
}

#[tokio::test]
#[ignore = "T2: device command, receipt, outbox and audit settle on the original transaction"]
async fn device_creation_settles_with_its_audit_and_receipt() -> Result<()> {
    use rss_mdm_authorization_service::Permission;
    use rss_mdm_device_service::control::device_control::Action;
    let c = Context::open("device_command_settlement", &[]).await?;
    let device = windows_control_device(&c).await?;
    let account = c.account(&[Permission::DeviceWipe]).await?;
    let proof = c.authenticate(&account).await?;
    let fixture = Fixture::open(&c).await?;
    let input = Input {
        operation_id: Uuid::new_v4(),
        deadline: time::OffsetDateTime::now_utc().unix_timestamp() + 300,
        action: Action::Wipe { confirmed: true },
    };
    let checked = async {
        check_create(&c, &fixture, &proof, &device, &input).await?;
        check_projection(&c, &fixture, input.operation_id).await?;
        independent_dispatches(&c, &fixture).await?;
        busy_then_isolated_by_another_host(&c).await
    }
    .await;
    fixture.close().await?;
    c.close().await;
    checked
}
