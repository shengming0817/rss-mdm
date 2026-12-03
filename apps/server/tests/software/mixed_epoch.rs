use super::*;
use anyhow::Context as _;
use rss_mdm_registration_service::device::endpoints::PrimaryRegistration;
use rss_transactional_messaging::fence::ExecutionBinding;
use std::time::Duration;

async fn check_stale_binding(fixture: &Fixture, stale: ExecutionBinding) -> Result<()> {
    use rss_mdm_device_service::control as device;
    let storage = &fixture.resources.storage;
    let audit = background(stale);
    let write = device::Transaction::run::<_, (), _>(
        &storage.audit,
        &storage.runtime,
        stale,
        &audit,
        (),
        |_, _| panic!("stale command entered its write callback"),
    )
    .await;
    audit.finalize(
        write
            .as_ref()
            .err()
            .map(|_| rss_mdm_audit_integration::FailureReason::Transaction),
    );
    anyhow::ensure!(
        matches!(write, Err(device::Error::Conflict)),
        "stale write: {write:?}"
    );
    assert_eq!(
        audit.snapshot().write_outcome,
        rss_mdm_audit_integration::WriteOutcome::CommitNotStarted
    );
    let read = owner::Transaction::inspect::<_, (), _>(&storage.runtime, stale, (), |_, _| {
        panic!("stale command entered its preflight callback")
    })
    .await;
    anyhow::ensure!(
        matches!(read, Err(owner::Error::Conflict)),
        "stale preflight: {read:?}"
    );
    Ok(())
}
async fn fail_run(f: &Fixture, binding: ExecutionBinding, id: Uuid) -> Result<()> {
    let runtime = &f.resources.storage.runtime;
    let profile = rss_mdm_install_support::StorageProfile::Mdm;
    let reader = rss_mdm_policy_postgres::PolicyReader::bind(profile, runtime.clone());
    let messaging =
        rss_reconcile_postgres::PgMessagingStore::new(runtime.clone(), binding, owner::deadline())
            .await?;
    let request = background(binding);
    let result = owner::Transaction::run(
        &f.resources.storage.audit,
        runtime,
        binding,
        &request,
        (reader, messaging),
        move |(reader, messaging), tx| {
            Box::pin(async move {
                let mut run = owner::actions::storage::load_run(tx, id).await?;
                run.state.execution = rss_mdm_task_state::Execution::Failed;
                owner::actions::storage::save_run(reader, messaging, tx, &run).await
            })
        },
    )
    .await;
    finish(&request, result)?;
    Ok(())
}
async fn assign(
    policy_owner: crate::owner_storage::OwnerRuntime,
    scope_result: Uuid,
    binding: ExecutionBinding,
    policy: Uuid,
    version: Uuid,
    target: PrimaryRegistration,
) -> Result<()> {
    let runtime = policy_owner.runtime;
    let profile = rss_mdm_install_support::StorageProfile::Mdm;
    let reader = rss_mdm_policy_postgres::PolicyReader::bind(profile, runtime.clone());
    let messaging =
        rss_reconcile_postgres::PgMessagingStore::new(runtime.clone(), binding, owner::deadline())
            .await?;
    let assignment = rss_mdm_policy_postgres::assignments::Assignment {
        policy,
        version,
        object: rss_mdm_agent_wire::ObjectRef::Endpoint(target.device),
        channel: target.channel.as_str().into(),
        input: serde_json::to_value(&target)?,
        available: true,
        reason: None,
        target: Some(serde_json::to_value(&target)?),
        scope_result,
        entry_revision: 1,
    };
    let request = background(binding);
    let result = owner::Transaction::run(
        &policy_owner.audit,
        &runtime,
        binding,
        &request,
        (reader, messaging),
        move |(reader, messaging), tx| {
            Box::pin(async move {
                rss_mdm_policy_postgres::assignments::upsert_in(profile, tx, assignment).await?;
                owner::actions::scheduled::VerifiedSoftwareVersion::verify_in(reader, tx, version)
                    .await?
                    .ok_or(owner::Error::NotFound)?
                    .wake_assignment_in(messaging, tx, &target)
                    .await
            })
        },
    )
    .await;
    let result = finish(&request, result);
    runtime.close().await;
    Ok(result?)
}
#[tokio::test]
#[ignore = "T2: a failed run keeps its original generation while a new assignment schedules the same device and policy version"]
async fn scheduled_assignment_survives_a_prior_epoch_run() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let (target, _, scope, _, _) = endpoints(&c).await?;
    let resource = software(&c, "mixed-generation").await?;
    let mut trigger = schedule();
    trigger.trigger = rss_mdm_policy::schedule::Trigger::Registration;
    let (policy, version) = policy_with_schedule(
        &c,
        &resource,
        scope,
        rss_mdm_policy::SoftwareChannel::Agent,
        vec![],
        trigger,
    )
    .await?;
    let fixture = open(&c).await?;
    let old = Uuid::new_v4();
    assert!(accepted(&accept(&c, &fixture, policy, &target, old).await?));
    fail_run(&fixture, c.execution(), old)
        .await
        .context("settle original run and wake its device")?;
    let key = |epoch| format!("scheduled:{epoch}:{version}:{}", target.device);
    let frozen: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM rss_reconcile.targets WHERE tenant_id=$1::uuid AND entity=$2)",
    )
    .bind(c.tenant.to_string())
    .bind(key(1))
    .fetch_one(&c.operator)
    .await?;
    assert!(frozen, "a run-only wake is durable");
    let policy_owner = planning::owner(&c, "mdm_policy_runtime").await?;
    let scope_result = sqlx::query_scalar(
        "SELECT resolution FROM mdm_scope.scopes WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(c.tenant.to_string())
    .bind(scope)
    .fetch_one(&c.operator)
    .await?;
    assert_eq!(sqlx::query("UPDATE rss_transactional_messaging.tenant_epoch SET epoch=2 WHERE tenant_id=$1::uuid AND epoch=1").bind(c.tenant.to_string()).execute(&c.operator).await?.rows_affected(),1);
    check_stale_binding(&fixture, c.execution()).await?;
    let current = ExecutionBinding::new(
        c.execution().storage(),
        c.tenant,
        c.execution().epoch().next()?,
    );
    assert!(
        fail_run(&fixture, current, old).await.is_err(),
        "a current writer cannot wake a historical run"
    );
    assign(
        policy_owner,
        scope_result,
        current,
        policy,
        version,
        PrimaryRegistration {
            device: target.device,
            channel: rss_mdm_inventory::Channel::Agent,
        },
    )
    .await
    .context("publish the new assignment and its wake in the Policy transaction")?;
    let signals = owner::worker_wake::Signals::default();
    let stop = tokio_util::sync::CancellationToken::new();
    let (worker, observed) = tokio::join!(
        fixture
            .software
            .service
            .run_worker(fixture.resources.background.commands, &stop, &signals),
        async {
            let observed = tokio::time::timeout(Duration::from_secs(45),async{
                loop {
                    let complete:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM mdm_software_deployment.action_runs WHERE tenant_id=$1::uuid AND policy_version=$2 AND device=$3 AND expected_epoch=2) AND EXISTS(SELECT FROM mdm_software_deployment.action_runs WHERE tenant_id=$1::uuid AND id=$4 AND expected_epoch=1 AND state->>'execution'='failed')").bind(c.tenant.to_string()).bind(version).bind(target.device.into_uuid()).bind(old).fetch_one(&c.operator).await?;
                    if complete {return Ok::<_,anyhow::Error>(());}
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }).await;
            stop.cancel();
            observed
        }
    );
    let old_target = format!("run:{old}");
    let failures = sqlx::query_scalar::<_, i64>(
        "SELECT failures FROM rss_reconcile.targets WHERE tenant_id=$1::uuid AND reconciler=$2 AND entity=$3",
    ).bind(c.tenant.to_string()).bind(owner::recovery_scope(c.tenant).reconciler()).bind(old_target)
        .fetch_one(&c.operator).await;
    fixture.close().await?;
    c.close().await;
    worker?;
    observed??;
    assert_eq!(
        failures?, 0,
        "a stale command binding must not consume the recovery retry budget"
    );
    Ok(())
}

async fn wake_policy_inputs(
    c: &Context,
    fixture: &Fixture,
    policy: Uuid,
    device: rss_mdm_agent_wire::DeviceId,
) -> Result<()> {
    let runtime = &fixture.resources.storage.runtime;
    let messaging = rss_reconcile_postgres::PgMessagingStore::new(
        runtime.clone(),
        c.execution(),
        owner::deadline(),
    )
    .await?;
    let source: Arc<dyn owner::scope::Sources> = Arc::new(
        crate::assembly::software_sources::Source(fixture.resources.source.clone()),
    );
    let audit = background(c.execution());
    let result = owner::Transaction::run(
        &fixture.resources.storage.audit,
        runtime,
        c.execution(),
        &audit,
        (messaging, source),
        move |(messaging, source), tx| {
            Box::pin(async move {
                owner::source_changes::wake_in(messaging, tx).await?;
                owner::sources::storage::wake_execution_in(messaging, tx, policy).await?;
                owner::wake::wake_native_in(messaging, source.clone(), tx, &device).await
            })
        },
    )
    .await;
    Ok(finish(&audit, result)?)
}

#[tokio::test]
#[ignore = "T2: same-device native Software commands preserve prior-generation effects, policy statistics and exact original receipts"]
async fn same_device_native_software_survives_tenant_promotion() -> Result<()> {
    use command::NativeCut;
    for cut in [NativeCut::Queued, NativeCut::Sent, NativeCut::Applied] {
        let mut c = Context::open("shared", &[]).await?;
        let (_, target, _, scope, _) = endpoints(&c).await?;
        let resource = software(&c, "native-old-generation").await?;
        let next_resource = software_definition(
            &c,
            "native-current-generation",
            rss_mdm_resource::SoftwareExport::Disabled,
            "Acme.Next",
            |spec| {
                spec["behavior"]["detect"]["productCode"] =
                    json!("{BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF}");
            },
        )
        .await?;
        let (policy, _) = policy(
            &c,
            &resource,
            scope,
            rss_mdm_policy::SoftwareChannel::Mdm,
            vec![stage(scope)],
        )
        .await?;
        let (next_policy, _) = support::policy(
            &c,
            &next_resource,
            scope,
            rss_mdm_policy::SoftwareChannel::Mdm,
            vec![stage(scope)],
        )
        .await?;
        let fixture = open(&c).await?;
        let old = Uuid::new_v4();
        assert!(accepted(&accept(&c, &fixture, policy, &target, old).await?));
        assert_eq!(
            fixture
                .software
                .service
                .project_batch(c.execution(), vec![()])
                .await?
                .completed,
            1
        );
        recover_run(&c, &fixture, old, target.device).await?;
        let old_target = owner::target(c.tenant, &target.device, c.execution().epoch());
        if cut != NativeCut::Queued {
            assert_eq!(
                fixture
                    .software
                    .service
                    .project_batch(c.execution(), vec![()])
                    .await?
                    .completed,
                1
            );
            if cut == NativeCut::Sent {
                command::native_sent(&c, target.device, old).await?;
            } else {
                super::effects::verify_native(
                    &c,
                    &fixture,
                    old,
                    target.device,
                    "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
                )
                .await?;
            }
        }
        wake_policy_inputs(&c, &fixture, policy, target.device).await?;
        let before = command::native_facts(&c, true, old).await?;
        assert!(!before["receipt"].is_null());
        let run_before:Value=sqlx::query_scalar("SELECT to_jsonb(r) FROM mdm_software_deployment.action_runs r WHERE tenant_id=$1::uuid AND id=$2").bind(c.tenant.to_string()).bind(old).fetch_one(&c.operator).await?;
        let stats:i64=sqlx::query_scalar("SELECT stats_revision FROM mdm_software_deployment.policy_recovery WHERE tenant_id=$1::uuid AND policy=$2").bind(c.tenant.to_string()).bind(policy).fetch_one(&c.operator).await?;
        fixture.close().await?;
        c.promote_tenant().await?;
        let fixture = reopen(&c).await?;
        command::retire_native_owner(
            &c,
            &fixture.software.service.recovery_store(),
            fixture.software.service.as_ref(),
            old_target.scope(),
        )
        .await?;
        command::native_ticket_released(&c, &old_target).await?;
        wake_policy_inputs(&c, &fixture, policy, target.device).await?;
        let checkpoint:(i64,i64)=sqlx::query_as("SELECT expected_epoch,stats_revision FROM mdm_software_deployment.policy_recovery WHERE tenant_id=$1::uuid AND policy=$2").bind(c.tenant.to_string()).bind(policy).fetch_one(&c.operator).await?;
        assert_eq!(checkpoint, (2, stats));
        // A retired operation with no Execute cannot block a fresh authorized run.
        // Sent uncertainty and verified effects retain their original meaning.
        let retry = Uuid::new_v4();
        let repeat = accept(&c, &fixture, policy, &target, retry).await?;
        match cut {
            NativeCut::Applied => assert!(
                matches!(&repeat, w::PolicyEventDecision::NoChange { reason } if reason == "software_verified"),
                "verified effect lost: {repeat:?}"
            ),
            NativeCut::Queued => assert!(accepted(&repeat), "unsent effect blocked: {repeat:?}"),
            NativeCut::Sent => assert!(
                matches!(&repeat, w::PolicyEventDecision::Rejected { reason } if reason == "software_not_eligible"),
                "unconfirmed effect was replaced: {repeat:?}"
            ),
        }
        let id = if cut == NativeCut::Queued {
            retry
        } else {
            Uuid::new_v4()
        };
        if cut != NativeCut::Queued {
            assert!(accepted(
                &accept(&c, &fixture, next_policy, &target, id).await?
            ));
        }
        assert_eq!(
            fixture
                .software
                .service
                .project_batch(c.execution(), vec![()])
                .await?
                .completed,
            1
        );
        recover_run(&c, &fixture, id, target.device).await?;
        assert_eq!(
            fixture
                .software
                .service
                .project_batch(c.execution(), vec![()])
                .await?
                .completed,
            1
        );
        command::check_projection_receipt(
            &c,
            &format!("dispatch.{id}"),
            "mdm.software-deployment.dispatch",
            true,
        )
        .await?;
        if cut == NativeCut::Queued {
            let pending = accept(&c, &fixture, policy, &target, Uuid::new_v4()).await?;
            assert!(
                matches!(pending, w::PolicyEventDecision::Rejected { reason } if reason == "software_not_eligible")
            );
        }
        super::effects::verify_native(
            &c,
            &fixture,
            id,
            target.device,
            if cut == NativeCut::Queued {
                "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"
            } else {
                "{BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF}"
            },
        )
        .await?;
        let signals = owner::worker_wake::Signals::default();
        let stop = tokio_util::sync::CancellationToken::new();
        let (worker, observed) = tokio::join!(
            fixture.software.service.run_worker(
                fixture.resources.background.commands,
                &stop,
                &signals
            ),
            async {
                let result=tokio::time::timeout(Duration::from_secs(30),async {
                loop {
                    let complete:bool=sqlx::query_scalar("SELECT o.observed_command_version=d.version FROM mdm_software_deployment.operations o JOIN rss_device_command.commands d ON(d.tenant_id,d.command_id)=(o.tenant_id,o.id::text) WHERE o.tenant_id=$1::uuid AND o.id=$2").bind(c.tenant.to_string()).bind(id).fetch_one(&c.operator).await?;
                    if complete { return Ok::<_,anyhow::Error>(()); }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }).await;
                stop.cancel();
                result
            }
        );
        worker?;
        observed??;
        let current = command::native_facts(&c, true, id).await?;
        assert_eq!(current["operation"]["expected_epoch"], 2);
        assert_eq!(current["source"]["source_epoch"], 2);
        assert_eq!(current["command"]["status"], "applied");
        assert_eq!(
            current["operation"]["dispatch_fingerprint"],
            current["source"]["fingerprint"]
        );
        assert_eq!(
            current["command"]["outbox_fingerprint"],
            current["source"]["fingerprint"]
        );
        assert_eq!(
            command::native_facts(&c, true, old).await?,
            before,
            "old native facts changed at {cut:?}"
        );
        let run_after:Value=sqlx::query_scalar("SELECT to_jsonb(r) FROM mdm_software_deployment.action_runs r WHERE tenant_id=$1::uuid AND id=$2").bind(c.tenant.to_string()).bind(old).fetch_one(&c.operator).await?;
        assert_eq!(run_after, run_before);
        let cursor_epochs:Vec<i64>=sqlx::query_scalar("SELECT expected_epoch FROM mdm_software_deployment.device_recovery WHERE tenant_id=$1::uuid AND device=$2 ORDER BY expected_epoch").bind(c.tenant.to_string()).bind(target.device.into_uuid()).fetch_all(&c.operator).await?;
        assert_eq!(cursor_epochs, vec![1, 2]);
        fixture.close().await?;
        c.close().await;
    }
    Ok(())
}
