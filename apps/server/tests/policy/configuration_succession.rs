//! Promote only the business tenant while retaining the registration and its command authority.
use super::*;
use crate::assembly::execution_owners_t2::{RelayOwner, with_registered};
use rss_device_command::{
    BatchLimit, CommandId, DeviceEvent, DeviceReport, ReportSource, Scope, Store,
};
use rss_transactional_messaging::policy::OperationDeadline;
use serde_json::Value;

const GROUP: &str = "mdm.policy.configuration.dispatch";

async fn facts(c: &Context, id: Uuid) -> Result<Value> {
    Ok(sqlx::query_scalar("SELECT jsonb_build_object('operation',to_jsonb(p),'source',to_jsonb(o),
        'receipt',to_jsonb(r),'command',to_jsonb(d),'inbox',to_jsonb(i))
        FROM mdm_planning.configuration_operations p
        JOIN mdm_planning.configuration_receipts r USING(tenant_id,id)
        JOIN rss_transactional_messaging.outbox o ON o.tenant_id=p.tenant_id AND o.message_id='dispatch.'||p.id::text
        JOIN rss_device_command.commands d ON (d.tenant_id,d.command_id)=(p.tenant_id,p.id::text)
        LEFT JOIN rss_transactional_messaging.inbox i ON (i.tenant_id,i.message_id,i.consumer_group)=(o.tenant_id,o.message_id,$3)
        WHERE p.tenant_id=$1::uuid AND p.id=$2").bind(c.tenant.to_string()).bind(id).bind(GROUP)
        .fetch_one(&c.operator).await?)
}

async fn report(c: &Context, app: &Application, id: Uuid) -> Result<()> {
    let record = facts(c, id).await?;
    let scope = Scope::new(
        c.tenant,
        rss_device_command::DeviceId::parse(record["command"]["device_id"].as_str().unwrap())?,
    );
    let command_id = CommandId::parse(&id.to_string())?;
    let runtime = app.runtime.clone();
    app.runtime
        .local_tx(
            c.execution(),
            OperationDeadline::from_remaining(Duration::from_secs(6)),
            move |tx| {
                Box::pin(async move {
                    let store = crate::assembly::host_storage::bind_command_in(
                        runtime,
                        tx,
                        rss_device_command_postgres::CommandClock::Postgres,
                        BatchLimit::new(1).unwrap(),
                        rss_transactional_messaging::message::MessagingDomain::parse(
                            "mdm.policy.configuration.v1",
                        )
                        .unwrap(),
                    )
                    .await?;
                    let command = store
                        .load(tx, scope, &command_id)
                        .await?
                        .expect("original device command");
                    for event in [
                        DeviceEvent::Received,
                        DeviceEvent::Reported(command.spec().expected()),
                    ] {
                        let transition = store
                            .report(
                                tx,
                                &DeviceReport {
                                    source: ReportSource::Outbox,
                                    scope,
                                    command_id: command_id.clone(),
                                    coordinate: command.spec().coordinate(),
                                    event,
                                },
                            )
                            .await?;
                        assert_eq!(transition.outcome, rss_device_command::Outcome::Advanced);
                    }
                    Ok(())
                })
            },
        )
        .await
        .fold(Ok, Err, Err, Err, Err, Err)?;
    assert_eq!(facts(c, id).await?["command"]["status"], "applied");
    Ok(())
}

// Seed the same durable execute evidence the Windows protocol commits before sending its reply.
async fn sent(c: &Context, device: DeviceId, id: Uuid) -> Result<()> {
    let mut tx = receipts::seed_transaction(c).await?;
    let written=sqlx::query("INSERT INTO mdm_windows.attempts(tenant_id,id,operation,device,ordinal,credential,session,message,phase,request,protocol_epoch)
        SELECT d.tenant_id,$3,$4,d.id,1,k.id,17,1,'execute',$5,d.epoch FROM mdm_access.devices d
        JOIN mdm_access.credentials k ON(k.tenant_id,k.device)=(d.tenant_id,d.id)
        WHERE d.tenant_id=$1::uuid AND d.id=$2 AND k.state='active' AND k.purpose='primary'")
        .bind(c.tenant.to_string()).bind(device.into_uuid()).bind(Uuid::new_v4()).bind(id).bind(vec![0u8;68]).execute(&mut *tx).await?;
    assert_eq!(written.rows_affected(), 1);
    tx.commit().await?;
    Ok(())
}

async fn removal(c: &Context, device: DeviceId) -> Result<(Uuid, String)> {
    Ok(sqlx::query_as(
        "SELECT operation,diagnosis FROM mdm_planning.configuration_objects
         WHERE tenant_id=$1::uuid AND device=$2",
    )
    .bind(c.tenant.to_string())
    .bind(device.into_uuid())
    .fetch_one(&c.operator)
    .await?)
}

async fn check_released(c: &Context, device: DeviceId, epoch: i64) -> Result<()> {
    let target = format!(
        "configuration:{:x}:{epoch}",
        Sha256::digest(device.to_string().as_bytes())
    );
    let released:bool=sqlx::query_scalar("SELECT result='converged' AND next_run IS NULL AND token IS NULL AND queue_ticket IS NULL
        AND EXISTS(SELECT FROM rss_reconcile.target_resources r WHERE (r.tenant_id,r.reconciler,r.entity)=(t.tenant_id,t.reconciler,t.entity))
        AND NOT EXISTS(SELECT FROM rss_reconcile.target_resources r WHERE (r.tenant_id,r.reconciler,r.entity)=(t.tenant_id,t.reconciler,t.entity) AND r.waiting_ticket IS NOT NULL)
        FROM rss_reconcile.targets t WHERE tenant_id=$1::uuid AND reconciler='mdm.policy' AND entity=$2").bind(c.tenant.to_string()).bind(target).fetch_one(&c.operator).await?;
    assert!(released);
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Cut {
    Queued,
    Sent,
    Applied,
}

#[tokio::test]
#[ignore = "T2: tenant promotion before native removal, after sending, and after the receipt"]
async fn configuration_removal_survives_tenant_promotion() -> Result<()> {
    for cut in [Cut::Queued, Cut::Sent, Cut::Applied] {
        let mut c = Context::open("policy_projection", &[]).await?;
        let f = Projection::with_exit(&c, rss_mdm_policy::Exit::Remove).await?;
        let (app, worker) = f.runtime(&c).await?;
        let apply = f.queued(&c, &app, &worker).await?;
        assert_eq!(
            worker
                .project_batch(c.execution(), vec![()])
                .await?
                .completed,
            1
        );
        report(&c, &app, apply).await?;
        let updated=sqlx::query("UPDATE mdm_policy.policies SET state='disabled',revision=revision+1 WHERE tenant_id=$1::uuid AND id=$2")
            .bind(c.tenant.to_string()).bind(f.policy).execute(&c.operator).await?;
        assert_eq!(updated.rows_affected(), 1);
        f.reconcile(&c, &app, &worker).await?;
        let (old, state) = removal(&c, f.device).await?;
        assert_eq!(state, "removing");
        assert_ne!(old, apply);
        if cut != Cut::Queued {
            assert_eq!(
                worker
                    .project_batch(c.execution(), vec![()])
                    .await?
                    .completed,
                1
            );
            sent(&c, f.device, old).await?;
            if cut == Cut::Applied {
                report(&c, &app, old).await?;
            }
        }
        let original = facts(&c, old).await?;
        assert_eq!(original["operation"]["authority"]["remove"], true);
        assert_eq!(original["inbox"].is_null(), cut == Cut::Queued);
        let applied = facts(&c, apply).await?;
        assert_eq!(applied["inbox"]["disposition"], "succeeded");
        let previous = c.execution();
        if cut == Cut::Queued {
            sqlx::query("INSERT INTO mdm_planning.configuration_source_dispatch(tenant_id,expected_epoch,failure) VALUES($1::uuid,$2,'automation_suspended') ON CONFLICT(tenant_id) DO UPDATE SET failure=excluded.failure")
                .bind(c.tenant.to_string()).bind(previous.epoch().get()).execute(&c.operator).await?;
        }
        drop((app, worker));
        c.promote_tenant().await?;
        let (app, worker) = f.runtime(&c).await?;
        if cut == Cut::Queued {
            let cutoff = crate::authority_t2_support::identity_cutoff().instant();
            assert!(
                app.configuration_input_suspended(c.execution(), cutoff)
                    .await?
            );
            transaction::inspect(
                &app.runtime,
                c.execution(),
                &app.reconcile_messaging,
                |store, tx| {
                    Box::pin(async move {
                        rss_mdm_policy_service::configuration::wake::inputs_in(
                            rss_mdm_install_support::StorageProfile::Mdm,
                            store,
                            tx,
                        )
                        .await?;
                        Ok(())
                    })
                },
            )
            .await?;
            assert!(
                !app.configuration_input_suspended(c.execution(), cutoff)
                    .await?
            );
        }
        step(&worker, previous, &f.device).await?;
        check_released(&c, f.device, previous.epoch().get()).await?;
        step(&worker, c.execution(), &f.device).await?;
        let (current, _) = removal(&c, f.device).await?;
        if cut == Cut::Queued {
            assert_ne!(current, old);
            with_registered(&c, RelayOwner::Policy(worker.clone()), async {
                receipts::await_projection(&c, current, GROUP).await?;
                await_policy_relay(&app, rss_mdm_recovery_observation::Phase::Healthy).await
            })
            .await?;
            let fresh = facts(&c, current).await?;
            assert_eq!(fresh["source"]["source_epoch"], c.execution().epoch().get());
            assert_eq!(
                fresh["source"]["fingerprint"],
                fresh["inbox"]["fingerprint"]
            );
            assert_eq!(
                fresh["operation"]["dispatch_fingerprint"],
                fresh["inbox"]["fingerprint"]
            );
            assert_eq!(fresh["inbox"]["disposition"], "succeeded");
            assert_eq!(
                fresh["operation"]["authority"],
                original["operation"]["authority"]
            );
            for key in [
                "device_id",
                "generation",
                "authority_epoch",
                "expected_digest",
            ] {
                assert!(!original["command"][key].is_null(), "{key}");
                assert_eq!(fresh["command"][key], original["command"][key]);
            }
            report(&c, &app, current).await?;
        } else {
            assert_eq!(current, old);
        }
        f.reconcile(&c, &app, &worker).await?;
        let (result, diagnosis) = removal(&c, f.device).await?;
        assert_eq!(result, current);
        assert_eq!(facts(&c, apply).await?, applied);
        assert_eq!(facts(&c, old).await?, original);
        let operations:i64=sqlx::query_scalar("SELECT count(*) FROM mdm_planning.configuration_operations WHERE tenant_id=$1::uuid AND device=$2 AND authority->>'remove'='true'")
            .bind(c.tenant.to_string()).bind(f.device.into_uuid()).fetch_one(&c.operator).await?;
        assert_eq!(operations, if cut == Cut::Queued { 2 } else { 1 });
        if cut == Cut::Sent {
            assert_ne!(diagnosis, "unassigned");
            report(&c, &app, old).await?;
            f.reconcile(&c, &app, &worker).await?;
        }
        assert_eq!(removal(&c, f.device).await?, (current, "unassigned".into()));
        drop((app, worker));
        f.close().await?;
        c.close().await;
    }
    Ok(())
}
