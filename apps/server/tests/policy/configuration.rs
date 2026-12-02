#[path = "fixture.rs"]
pub(crate) mod fixture;
use crate::command_runtime_t2_support as receipts;
use crate::{authority_t2_support::Context, planning_t2_support as planning};
use anyhow::Result;
use fixture::Fixture;
use rss_mdm_agent_wire::DeviceId;
use rss_mdm_audit_integration::{AuditIntent, RequestAudit};
use rss_mdm_policy_service::{application::Application, worker::PolicyWork};
use rss_mdm_policy_service::{
    configuration::{Configuration, Owner, Protected, frozen::Frozen},
    transaction,
};
use rss_mdm_work_page::scheduler::Scheduler;
use rss_reconcile::{DurableStore, ReconcileStep};
use rss_runtime::ManagedResource;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use uuid::Uuid;
#[path = "query.rs"]
mod query;
#[path = "recovery_generation.rs"]
mod recovery_generation;
pub(crate) async fn seed(
    c: &Context,
    scope: Uuid,
    object: &rss_mdm_inventory_service::objects::DeviceObject,
    key: &rss_mdm_native_protection::Protector,
) -> Result<Uuid> {
    seed_exit(c, scope, object, key, rss_mdm_policy::Exit::Retain).await
}

async fn seed_exit(
    c: &Context,
    scope: Uuid,
    object: &rss_mdm_inventory_service::objects::DeviceObject,
    key: &rss_mdm_native_protection::Protector,
    exit: rss_mdm_policy::Exit,
) -> Result<Uuid> {
    let policy = Uuid::new_v4();
    let version = Uuid::new_v4();
    let mut definition = json!({"target":{"kind":"device"},"apply":{"platform":"windows","request":{"kind":"sync_ml","request":{"kind":"node","node":"./Device/Vendor/MSFT/Policy/Config/Experience/AllowCortana","instance":[],"operation":"delete","value":null}}},"remove":null});
    if matches!(exit, rss_mdm_policy::Exit::Remove) {
        definition["remove"] = definition["apply"].clone();
        let apply = &mut definition["apply"]["request"]["request"];
        apply["operation"] = json!("replace");
        apply["value"] = json!({"type":"integer","value":"1"});
    }
    let native: Configuration = serde_json::from_value(definition)?;
    native.validate()?;
    let frozen = serde_json::to_value(Frozen::Configuration {
        native: Protected::seal(key, c.tenant, Owner::Policy { policy, version }, &native)?,
        platform: rss_mdm_policy::Platform::Windows,
        exit,
        resource_digest: [3; 32],
    })?;
    let definition: rss_mdm_policy::Definition = serde_json::from_value(
        json!({"scope":scope,"action":{"kind":"configuration","resource":{"id":"configuration-fixture","version":"v1","variant":"default","platform":"windows","architecture":"x86_64"}}}),
    )?;
    definition.validate()?;
    let actor = rss_mdm_authorization_service::Actor::Account {
        user: c.user(Uuid::new_v4()),
    };
    let mut tx = crate::command_runtime_t2_support::seed_transaction(c).await?;
    sqlx::query("INSERT INTO mdm_policy.policies(tenant_id,id,revision,current_version,version_number,state,definition,author,updated_at) VALUES($1::uuid,$2,1,$3,1,'enabled',$4,$5,$6)").bind(c.tenant.to_string()).bind(policy).bind(version).bind(serde_json::to_value(definition)?).bind(serde_json::to_value(actor)?).bind(time::OffsetDateTime::now_utc().unix_timestamp()).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_policy.versions(tenant_id,id,policy,number,action_kind,resource,resource_version,frozen,fingerprint) VALUES($1::uuid,$2,$3,1,'configuration','configuration-fixture','v1',$4,$5)").bind(c.tenant.to_string()).bind(version).bind(policy).bind(&frozen).bind(Sha256::digest(serde_json::to_vec(&frozen)?).to_vec()).execute(&mut *tx).await?;
    sqlx::query(
        "INSERT INTO mdm_planning.configuration_devices(expected_epoch,tenant_id,device) VALUES(current_setting('rss.execution_epoch')::bigint,$1::uuid,$2)",
    )
    .bind(c.tenant.to_string())
    .bind(object.members[0].device.into_uuid())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(policy)
}
async fn counts(
    c: &Context,
    device: &rss_mdm_agent_wire::DeviceId,
) -> Result<(i64, i64, i64, i64, i64, i64, i64, i64)> {
    Ok(sqlx::query_as("SELECT input_revision, observed_revision, (SELECT count(*) FROM mdm_planning.configuration_claims AS x WHERE x.tenant_id = d.tenant_id AND x.device = d.device), (SELECT count(*) FROM mdm_planning.configuration_objects AS x WHERE x.tenant_id = d.tenant_id AND x.device = d.device), (SELECT count(*) FROM mdm_planning.configuration_operations AS x WHERE x.tenant_id = d.tenant_id AND x.device = d.device), (SELECT count(*) FROM rss_device_command.commands AS x INNER JOIN mdm_access.command_authorities AS a ON (a.tenant_id, a.command_device) = (x.tenant_id, x.device_id) WHERE a.tenant_id = d.tenant_id AND a.device = d.device), (SELECT count(*) FROM mdm_windows.native_commands AS x INNER JOIN mdm_access.devices AS r ON (r.tenant_id, r.id) = (x.tenant_id, x.device) WHERE r.tenant_id = d.tenant_id AND r.id = d.device), (SELECT count(*) FROM mdm_planning.configuration_receipts AS r INNER JOIN mdm_planning.configuration_operations AS o ON (o.tenant_id, o.id) = (r.tenant_id, r.id) WHERE o.tenant_id = d.tenant_id AND o.device = d.device) FROM mdm_planning.configuration_devices AS d WHERE tenant_id = CAST($1 AS uuid) AND device = $2").bind(c.tenant.to_string()).bind(device.into_uuid()).fetch_one(&c.operator).await?)
}
async fn wake(
    execution: rss_transactional_messaging::fence::ExecutionBinding,
    app: &rss_mdm_policy_service::application::Application,
    device: &rss_mdm_agent_wire::DeviceId,
) -> Result<()> {
    transaction::inspect(
        &app.runtime,
        execution,
        (app, vec![device.to_owned()]),
        |ctx, tx| {
            Box::pin(async move {
                ctx.0
                    .configuration
                    .as_ref()
                    .expect("MDM configuration")
                    .wake_devices_in(tx, &ctx.1)
                    .await
            })
        },
    )
    .await?;
    Ok(())
}
pub(crate) async fn step(
    worker: &rss_mdm_policy_service::worker::PolicyWork,
    binding: rss_transactional_messaging::fence::ExecutionBinding,
    device: &rss_mdm_agent_wire::DeviceId,
) -> Result<()> {
    let timer = rss_mdm_policy_service::clock::Timer::new();
    let cancel = tokio_util::sync::CancellationToken::new();
    let control = rss_reconcile::Control::new(&timer, Duration::from_secs(10), &cancel);
    let scope = rss_reconcile::Scope::new(binding.tenant(), "mdm.policy")?;
    let expected = format!(
        "configuration:{:x}:{}",
        Sha256::digest(device.to_string().as_bytes()),
        binding.epoch().get()
    );
    let batch = worker
        .claim_due(&scope, 16, 64, Duration::from_secs(30), &control)
        .await?;
    let mut applied = false;
    for claim in batch.claims {
        if claim.target().entity() == expected {
            let ReconcileStep::Ready(diff) = worker.observe(&claim, &control).await? else {
                anyhow::bail!("configuration observation deferred")
            };
            if diff.drift() == rss_reconcile::DriftKind::Converged {
                worker
                    .finish(&claim, rss_reconcile::Completion::Converged, &control)
                    .await?;
            } else {
                let result = worker.apply(&claim, diff, &control).await;
                worker.release(&claim, &control).await?;
                anyhow::ensure!(matches!(result?, ReconcileStep::Ready(())));
            }
            applied = true;
        } else {
            worker.release(&claim, &control).await?;
        }
    }
    anyhow::ensure!(applied, "configuration target was not claimed");
    Ok(())
}

struct Projection {
    policy: Uuid,
    device: DeviceId,
    command: Fixture,
    key: Arc<rss_mdm_native_protection::Protector>,
    scheduler: Scheduler,
    resource: crate::scheduler::SchedulerStorage,
}

impl Projection {
    async fn open(c: &Context) -> Result<Self> {
        Self::with_exit(c, rss_mdm_policy::Exit::Retain).await
    }
    async fn with_exit(c: &Context, exit: rss_mdm_policy::Exit) -> Result<Self> {
        let object = planning::endpoint(c).await?;
        let published = planning::published(c, &object).await?;
        let key = crate::device_material_support::protection(c)?;
        let policy = seed_exit(c, published.scope, &object, &key, exit).await?;
        let command = Fixture::open(c).await?;
        let mut scheduler_resource = None;
        let scheduler = crate::scheduler::SchedulerStorage::open(
            "mdm-scheduler-postgres",
            c.inputs
                .database(&c.profile, "mdm_scheduler_runtime")
                .options()?,
            |resource| scheduler_resource = Some(resource),
        )
        .await?;
        Ok(Self {
            policy,
            device: object.members[0].device,
            command,
            key,
            scheduler,
            resource: scheduler_resource.expect("registered scheduler"),
        })
    }

    async fn runtime(&self, c: &Context) -> Result<(Arc<Application>, Arc<PolicyWork>)> {
        let owner = planning::owner(c, "mdm_policy_runtime").await?;
        let app = crate::assembly::policy::application(
            &self.command.resources.background,
            &owner,
            c.execution(),
            &[7; 32],
            Arc::new(crate::clock::SystemClock),
            self.key.clone(),
            None,
        )
        .await?;
        let events = crate::assembly::policy::events(
            c.execution(),
            app.clone(),
            self.command.materials.clone(),
            self.command.software.materials.clone(),
            self.command.registration.materials.clone(),
            Vec::new(),
        )
        .await?;
        let worker = rss_mdm_policy_service::worker::PolicyWork::new(
            c.database.archive_pool(),
            c.execution().storage(),
            app.clone(),
            events,
            self.scheduler.clone(),
        );
        Ok((app, worker))
    }

    async fn reconcile(&self, c: &Context, app: &Application, worker: &PolicyWork) -> Result<()> {
        wake(c.execution(), app, &self.device).await?;
        step(worker, c.execution(), &self.device).await
    }

    async fn queued(&self, c: &Context, app: &Application, worker: &PolicyWork) -> Result<Uuid> {
        self.reconcile(c, app, worker).await?;
        let id: Uuid = sqlx::query_scalar("SELECT id FROM mdm_planning.configuration_operations WHERE tenant_id=$1::uuid AND device=$2")
        .bind(c.tenant.to_string()).bind(self.device.into_uuid()).fetch_one(&c.operator).await?;
        Ok(id)
    }

    async fn close(self) -> Result<()> {
        self.resource.shutdown().await?;
        self.command.close().await
    }
}

async fn assert_reconcile_rollback(
    c: &Context,
    app: &Application,
    device: &DeviceId,
) -> Result<()> {
    let audit = RequestAudit::new(
        rss_mdm_audit_integration::Origin::Request,
        rss_mdm_audit_integration::StorageProfile::Mdm,
        c.execution(),
        "configuration_reconcile",
        AuditIntent::Management,
    );
    audit.identify_service("configuration-test");
    let before = counts(c, device).await?;
    let rollback = transaction::run(
        &app.audit_store,
        &app.runtime,
        c.execution(),
        &audit,
        (app, device, &audit),
        |ctx, tx| {
            Box::pin(async move {
                ctx.0.audit_store.prepare_in(tx, ctx.2, &[]).await?;
                ctx.0
                    .configuration
                    .as_ref()
                    .expect("MDM configuration")
                    .wake_devices_in(tx, &[ctx.1.to_owned()])
                    .await?;
                ctx.0
                    .configuration
                    .as_ref()
                    .expect("MDM configuration")
                    .reconcile_in(tx, ctx.1, ctx.2)
                    .await?;
                tx.with_connection(|c| {
                    Box::pin(async move {
                        sqlx::query("SELECT 1/0").execute(c).await?;
                        Ok(())
                    })
                })
                .await?;
                Ok(())
            })
        },
    )
    .await;
    assert!(rollback.is_err());
    assert_eq!(counts(c, device).await?, before);
    let outbox:i64=sqlx::query_scalar("SELECT count(*) FROM rss_transactional_messaging.outbox WHERE tenant_id=$1::uuid AND domain='mdm.policy.configuration.v1'").bind(c.tenant.to_string()).fetch_one(&c.operator).await?;
    assert_eq!(outbox, 0);
    Ok(())
}

async fn receipt_identity(
    c: &Context,
    device: &DeviceId,
) -> Result<(Uuid, serde_json::Value, String)> {
    Ok(sqlx::query_as("SELECT o.id, o.authority, r.actor FROM mdm_planning.configuration_operations AS o INNER JOIN mdm_planning.configuration_receipts AS r USING (tenant_id, id) WHERE o.tenant_id = CAST($1 AS uuid) AND o.device = $2").bind(c.tenant.to_string()).bind(device.into_uuid()).fetch_one(&c.operator).await?)
}

#[tokio::test]
#[ignore = "T2: Policy configuration atomic command participation, rollback and restart"]
async fn configuration_claims_and_commands_share_commit_and_replay_identity() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let fixture = Projection::open(&c).await?;
    let sentinel = planning::endpoint(&c).await?;
    let device = &fixture.device;
    let (app, worker) = fixture.runtime(&c).await?;
    assert_reconcile_rollback(&c, &app, device).await?;
    let id = fixture.queued(&c, &app, &worker).await?;
    let before = c.audit_count("mdm.business", &id.to_string()).await?;
    worker.inject_projection_fault(
        rss_transactional_messaging_postgres::PgTransactionFault::CommitUnknownAfterAck,
    )?;
    assert_eq!(
        worker
            .project_batch(c.execution(), vec![(), ()])
            .await?
            .completed,
        0
    );
    receipts::check_owner_projection(
        &c,
        "mdm_planning.configuration_operations",
        id,
        "mdm.policy.configuration.dispatch",
        true,
        before,
    )
    .await?;
    assert_eq!(
        app.automation_health().relay,
        Some(rss_mdm_recovery_observation::Phase::Failed(
            rss_reconcile::ErrorKind::CommitUnknown
        ))
    );
    worker.verify_relay().await;
    assert_eq!(
        app.automation_health().relay,
        Some(rss_mdm_recovery_observation::Phase::Healthy)
    );
    assert_eq!(
        worker
            .project_batch(c.execution(), vec![()])
            .await?
            .completed,
        0
    );
    let committed = counts(&c, device).await?;
    assert_eq!(committed, (2, 2, 1, 1, 1, 1, 1, 1));
    let identity = receipt_identity(&c, device).await?;
    assert_eq!(identity.1["policy"], json!(fixture.policy));
    drop(worker);
    drop(app);
    let (app, worker) = fixture.runtime(&c).await?;
    fixture.reconcile(&c, &app, &worker).await?;
    let replay = counts(&c, device).await?;
    assert_eq!(replay, (3, 3, 1, 1, 1, 1, 1, 1));
    assert_eq!(receipt_identity(&c, device).await?, identity);
    let foreign:i64=sqlx::query_scalar("SELECT count(*) FROM mdm_planning.configuration_operations WHERE tenant_id=$1::uuid AND device=$2").bind(c.tenant.to_string()).bind(sentinel.members[0].device.into_uuid()).fetch_one(&c.operator).await?;
    assert_eq!(foreign, 0);
    let outbox:i64=sqlx::query_scalar("SELECT count(*) FROM rss_transactional_messaging.outbox WHERE tenant_id=$1::uuid AND domain='mdm.policy.configuration.v1'").bind(c.tenant.to_string()).fetch_one(&c.operator).await?;
    assert_eq!(outbox, 1);
    // The fifth real owner shares the RSS command scope, but never repairs a foreign orphan.
    let original:serde_json::Value=sqlx::query_scalar("SELECT to_jsonb(c) FROM rss_device_command.commands c WHERE tenant_id=$1::uuid AND command_id=$2")
        .bind(c.tenant.to_string()).bind(identity.0.to_string()).fetch_one(&c.operator).await?;
    let mut foreign = original.clone();
    let foreign_id = format!("foreign:{}", Uuid::new_v4());
    foreign["command_id"] = json!(foreign_id);
    foreign["outbox_message_id"] = json!(foreign_id);
    foreign["outbox_domain"] = json!("another.owner.v1");
    foreign["status"] = json!("published");
    foreign["queued_at"] = json!(1000000);
    foreign["dispatched_at"] = json!(1000000);
    foreign["deadline"] = json!(2000000);
    foreign["received_at"] = serde_json::Value::Null;
    foreign["terminal_at"] = serde_json::Value::Null;
    foreign["version"] = json!(2);
    let mut tx = crate::command_runtime_t2_support::seed_transaction(&c).await?;
    sqlx::query("INSERT INTO rss_device_command.commands SELECT * FROM jsonb_populate_record(NULL::rss_device_command.commands,$1)").bind(&foreign).execute(&mut *tx).await?;
    tx.commit().await?;
    fixture.reconcile(&c, &app, &worker).await?;
    let unchanged:i64=sqlx::query_scalar("SELECT version FROM rss_device_command.commands WHERE tenant_id=$1::uuid AND command_id=$2").bind(c.tenant.to_string()).bind(&foreign_id).fetch_one(&c.operator).await?;
    assert_eq!(unchanged, 2);
    // Bypass the FK in this injection transaction only, simulating a corrupt historical row.
    let mut tx = crate::command_runtime_t2_support::seed_transaction(&c).await?;
    sqlx::query("SET LOCAL session_replication_role=replica")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "DELETE FROM rss_device_command.commands WHERE tenant_id=$1::uuid AND command_id=$2",
    )
    .bind(c.tenant.to_string())
    .bind(identity.0.to_string())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    wake(c.execution(), &app, device).await?;
    assert!(step(&worker, c.execution(), device).await.is_err());
    let mut tx = crate::command_runtime_t2_support::seed_transaction(&c).await?;
    sqlx::query("INSERT INTO rss_device_command.commands SELECT * FROM jsonb_populate_record(NULL::rss_device_command.commands,$1)").bind(&original).execute(&mut *tx).await?;
    tx.commit().await?;
    query::prove_batch(
        &c,
        &app,
        &fixture.command.resources.storage.read_pool,
        &fixture.key,
        identity.0,
    )
    .await?;
    // One historical operation refers to a withdrawn configuration unit; the other grants remain current.
    let mut tx = crate::command_runtime_t2_support::seed_transaction(&c).await?;
    let historical: Uuid = sqlx::query_scalar("UPDATE mdm_planning.configuration_operations SET authority=jsonb_set(authority,'{unit}',to_jsonb('withdrawn-unit'::text)) WHERE tenant_id=$1::uuid AND id=(SELECT o.id FROM mdm_planning.configuration_operations o JOIN rss_device_command.commands c ON (c.tenant_id,c.command_id)=(o.tenant_id,o.id::text) WHERE o.tenant_id=$1::uuid AND o.device=$2 AND o.id<>$3 AND c.status='published' AND c.version=2 ORDER BY o.id LIMIT 1) RETURNING id")
        .bind(c.tenant.to_string()).bind(device.into_uuid()).bind(identity.0).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    fixture.reconcile(&c, &app, &worker).await?;
    let cancelled:(String,i64,i64) = sqlx::query_as("SELECT c.status,c.version,o.observed_command_version FROM mdm_planning.configuration_operations o JOIN rss_device_command.commands c ON(c.tenant_id,c.command_id)=(o.tenant_id,o.id::text) WHERE o.tenant_id=$1::uuid AND o.id=$2")
        .bind(c.tenant.to_string()).bind(historical).fetch_one(&c.operator).await?;
    assert_eq!(cancelled, ("cancelled".into(), 3, 3));
    let audit = crate::command_runtime_t2_support::recovery_fact(&c, historical, 3)
        .await?
        .expect("policy cancellation audit");
    assert_eq!(audit["details"]["version"], 3);
    assert_eq!(audit["details"]["activity"]["execution"], "cancelled");
    recovery_generation::verify(&c, app.runtime.clone(), *device).await?;
    drop(worker);
    drop(app);
    fixture.close().await?;
    c.close().await;
    Ok(())
}

async fn await_policy_relay(
    app: &Application,
    phase: rss_mdm_recovery_observation::Phase,
) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(30), async {
        while app.automation_health().relay.as_ref() != Some(&phase) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .map_err(|_| {
        anyhow::anyhow!(
            "policy relay did not reach {phase:?}, observed {:?}",
            app.automation_health().relay
        )
    })
}

#[tokio::test]
#[ignore = "T2: registered Policy relay recovers its original unknown commit and isolates cancelled and missing commands"]
async fn registered_configuration_projects_and_recovers_originals() -> Result<()> {
    use crate::assembly::execution_owners_t2::{RelayOwner, with_registered};
    use rss_mdm_recovery_observation::Phase;
    const GROUP: &str = "mdm.policy.configuration.dispatch";
    const OPERATIONS: &str = "mdm_planning.configuration_operations";
    let c = Context::open("policy_projection", &[]).await?;
    let peer = Context::open("policy_projection", &[]).await?;
    let absent = Context::open("policy_projection", &[]).await?;
    let live = Projection::open(&c).await?;
    let cancelled = Projection::open(&peer).await?;
    let missing = Projection::open(&absent).await?;
    let (app, worker) = live.runtime(&c).await?;
    assert_reconcile_rollback(&c, &app, &live.device).await?;
    let healthy = live.queued(&c, &app, &worker).await?;
    let (other_app, other_worker) = cancelled.runtime(&peer).await?;
    let rejected = cancelled.queued(&peer, &other_app, &other_worker).await?;
    let (absent_app, absent_worker) = missing.runtime(&absent).await?;
    let absent_id = missing.queued(&absent, &absent_app, &absent_worker).await?;
    receipts::cancel_queued(&peer, rejected).await?;
    receipts::remove_queued_command(&absent, absent_id).await?;
    let before = c.audit_count("mdm.business", &healthy.to_string()).await?;
    let peer_before = peer
        .audit_count("mdm.business", &rejected.to_string())
        .await?;
    let missing_before = absent
        .audit_count("mdm.business", &absent_id.to_string())
        .await?;
    // SKIP LOCKED leaves only the healthy original eligible for the one-shot commit fault.
    let mut held = c.operator.begin().await?;
    let locked: Vec<String> = sqlx::query_scalar("SELECT message_id FROM rss_transactional_messaging.outbox
        WHERE (tenant_id=$1::uuid AND message_id=$2) OR (tenant_id=$3::uuid AND message_id=$4) FOR UPDATE")
        .bind(peer.tenant.to_string()).bind(format!("dispatch.{rejected}"))
        .bind(absent.tenant.to_string()).bind(format!("dispatch.{absent_id}")).fetch_all(&mut *held).await?;
    assert_eq!(locked.len(), 2);
    worker.inject_projection_fault(
        rss_transactional_messaging_postgres::PgTransactionFault::CommitUnknownAfterAck,
    )?;
    with_registered(&c, RelayOwner::Policy(worker.clone()), async {
        await_policy_relay(&app, Phase::Failed(rss_reconcile::ErrorKind::CommitUnknown)).await?;
        receipts::await_projection(&c, healthy, GROUP).await?;
        await_policy_relay(&app, Phase::Healthy).await?;
        held.commit().await?;
        receipts::await_projection(&peer, rejected, GROUP).await?;
        receipts::await_projection(&absent, absent_id, GROUP).await?;
        Ok(())
    })
    .await?;
    receipts::check_owner_projection(&c, OPERATIONS, healthy, GROUP, true, before).await?;
    receipts::check_owner_projection(&peer, OPERATIONS, rejected, GROUP, false, peer_before)
        .await?;
    receipts::check_invariant_projection(&absent, OPERATIONS, absent_id, GROUP, missing_before)
        .await?;
    for context in [&c, &peer, &absent] {
        assert_eq!(
            worker
                .project_batch(context.execution(), vec![()])
                .await?
                .completed,
            0
        );
    }
    drop((
        worker,
        app,
        other_worker,
        other_app,
        absent_worker,
        absent_app,
    ));
    live.close().await?;
    cancelled.close().await?;
    missing.close().await?;
    c.close().await;
    peer.close().await;
    absent.close().await;
    Ok(())
}

#[path = "configuration_succession.rs"]
mod succession;

mod owned_scopes;
