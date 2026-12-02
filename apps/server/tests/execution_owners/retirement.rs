use super::*;
use rss_mdm_inventory_service::collection::execution as collection;
use rss_reconcile::{DurableStore, ReconcileStep, Reconciler};
use std::time::Duration;
async fn accept(
    h: &Harness,
    object: &rss_mdm_inventory_service::objects::DeviceObject,
) -> Result<Uuid> {
    let definition: rss_mdm_policy::Definition = serde_json::from_value(
        json!({"scope":h.scope,"action":{"kind":"unmanage_device","schedule":super::mixed::manual(),"runLifetimeSeconds":300}}),
    )?;
    definition.validate()?;
    let actor = rss_mdm_authorization_service::Actor::Account {
        user: h.c.user(Uuid::new_v4()),
    };
    let frozen = rss_mdm_device_service::control::frozen::Frozen::UnmanageDevice {
        schedule: super::mixed::manual(),
        run_lifetime_seconds: 300,
        actor: actor.clone(),
    };
    let policy = Uuid::new_v4();
    let version =
        super::mixed::publish(h, policy, 1, definition, serde_json::to_value(frozen)?).await?;
    let mut tx = command::seed_transaction(&h.c).await?;
    let (id, replay) = rss_mdm_device_service::lifecycle::accept_in(
        &mut tx,
        h.c.tenant,
        &rss_mdm_device_service::planning::PlanningObjects,
        &rss_mdm_device_service::lifecycle::Acceptance {
            execution: h.c.execution(),
            origin: rss_mdm_audit_integration::activity::ActivityOrigin::Policy,
            policy,
            version,
            occurrence: "manual",
            target: object,
            actor: &actor,
            delivery_seconds: 300,
            now: now(),
        },
    )
    .await?;
    assert!(!replay);
    tx.commit().await?;
    Ok(id)
}
async fn resources(c: &Context, id: Uuid) -> Result<rss_reconcile::ResourceSet> {
    let devices: Vec<Uuid> = sqlx::query_scalar("SELECT device FROM mdm_devices.retirement_channels WHERE tenant_id=$1::uuid AND operation=$2 ORDER BY device")
        .bind(c.tenant.to_string()).bind(id).fetch_all(&c.operator).await?;
    Ok(rss_mdm_registration_service::lifecycle::resources::devices(
        c.tenant,
        &devices
            .into_iter()
            .map(rss_mdm_agent_wire::DeviceId::try_from)
            .collect::<std::result::Result<Vec<_>, _>>()?,
    )?)
}
fn step(h: &Harness, id: Uuid) -> futures::future::LocalBoxFuture<'_, Result<()>> {
    device_step(&h.c, &h.a.service, id)
}

pub(in crate::assembly) fn device_step<'a>(
    c: &'a Context,
    service: &'a rss_mdm_device_service::control::Service,
    id: Uuid,
) -> futures::future::LocalBoxFuture<'a, Result<()>> {
    Box::pin(async move {
        let timer = rss_mdm_device_service::control::recovery::Timer::new();
        let cancel = tokio_util::sync::CancellationToken::new();
        let control = rss_reconcile::Control::new(&timer, Duration::from_secs(10), &cancel);
        let scope = rss_mdm_device_service::control::recovery_scope(c.tenant);
        let target = rss_reconcile::Target::new(scope.clone(), format!("retirement:{id}"))?;
        let store = service.recovery_store();
        store
            .wake(&target, &resources(c, id).await?, &control)
            .await?;
        loop {
            control.check()?;
            let batch = store
                .claim_due(&scope, 64, 64, Duration::from_secs(30), &control)
                .await?;
            let mut seen = false;
            for claim in batch.claims {
                if claim.target() != &target {
                    // This fixture drives retirement only. Yield the other owner's
                    // claim normally, keeping its work and retry history intact.
                    store
                        .finish(
                            &claim,
                            rss_reconcile::Completion::Deferred(Duration::from_secs(1)),
                            &control,
                        )
                        .await?;
                    continue;
                }
                let ReconcileStep::Ready(diff) = service.observe(&claim, &control).await? else {
                    store.release(&claim, &control).await?;
                    continue;
                };
                let completion = if diff.drift() == rss_reconcile::DriftKind::Converged {
                    rss_reconcile::Completion::Converged
                } else {
                    match service.apply(&claim, diff, &control).await? {
                        ReconcileStep::Ready(()) => {
                            rss_reconcile::Completion::Reobserve(Duration::from_millis(50))
                        }
                        ReconcileStep::Deferred(delay) => {
                            rss_reconcile::Completion::Deferred(delay)
                        }
                    }
                };
                seen |= claim.target() == &target;
                store.finish(&claim, completion, &control).await?;
            }
            if seen {
                break;
            }
            // The next bounded claim scan can now admit the retirement target.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok(())
    })
}
async fn state(h: &Harness, id: Uuid) -> Result<(String, String, Option<Uuid>)> {
    Ok(sqlx::query_as("SELECT stage,effect,blocking_execution FROM mdm_devices.retirement_channels WHERE tenant_id=$1::uuid AND operation=$2").bind(h.c.tenant.to_string()).bind(id).fetch_one(&h.c.operator).await?)
}
// The issuance fixture already contains a verified real certificate. Seed its
// retained PKI mapping so retirement must enqueue physical revocation, not an empty set.
async fn certificate(h: &Harness) -> Result<()> {
    let (leaf, metadata): (Vec<u8>, Value) = sqlx::query_as("SELECT decode(i.certificate_chain ->> 0, 'base64'), i.metadata FROM mdm_access.certificate_issuances AS i INNER JOIN mdm_access.credentials AS k ON (k.tenant_id, k.id) = (i.tenant_id, i.credential) WHERE k.tenant_id = CAST($1 AS uuid) AND k.device = $2")
        .bind(h.c.tenant.to_string()).bind(h.p.device().into_uuid()).fetch_one(&h.c.operator).await?;
    let issuer: Vec<u8> = serde_json::from_value(metadata["issuer"].clone())?;
    let serial: Vec<u8> = serde_json::from_value(metadata["serial"].clone())?;
    let root = crate::native_identity_t2_support::der(
        "x509",
        &h.c.inputs.directory.join("task-trust-ca/ca.pem"),
    )
    .await?;
    let issuer = issuer
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let mut tx = command::seed_transaction(&h.c).await?;
    sqlx::query("INSERT INTO mdm_pki.issuers(tenant_id,purpose,digest,revision,state,chain,provider,not_after) VALUES($1::uuid,'agent',$2,1,'active',$3,'step_ca',$4)")
        .bind(h.c.tenant.to_string()).bind(&issuer).bind(root)
        .bind(metadata["not_after"].as_i64().unwrap()).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_pki.certificates (tenant_id, purpose, fingerprint, issuer, serial, device, not_after, certificate, verification_version, verification_trust) VALUES (CAST($1 AS uuid), 'agent', sha256($2), $3, $4, $5, $6, $2, 1, sha256($2))")
        .bind(h.c.tenant.to_string()).bind(leaf)
        .bind(issuer)
        .bind(rss_mdm_device_trust::serial(&serial)).bind(h.p.device().into_uuid())
        .bind(metadata["not_after"].as_i64().unwrap()).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
#[tokio::test]
#[ignore = "T2: accepted retirement queues and offers its own authorized Software cleanup"]
async fn retiring_endpoint_can_claim_its_exact_software_removal() -> Result<()> {
    let h = Harness::with_capabilities("shared", &[w::Capability::SoftwareMsiSystemV1]).await?;
    let device = *h.p.device();
    super::super::software_t2::seed_retirement_installation(&h.c, device, h.scope).await?;
    let retirement = accept(&h, &h.object).await?;
    let mut run = None;
    for _ in 0..4 {
        Box::pin(step(&h, retirement)).await?;
        run = sqlx::query_scalar::<_,Uuid>("SELECT id FROM mdm_software_deployment.action_runs WHERE tenant_id=$1::uuid AND device=$2 AND retirement=$3")
            .bind(h.c.tenant.to_string()).bind(device.into_uuid()).bind(retirement).fetch_optional(&h.c.operator).await?;
        if run.is_some() {
            break;
        }
    }
    let run = run.ok_or_else(|| anyhow::anyhow!("retirement did not enqueue its cleanup"))?;
    assert_eq!(
        h.a.software
            .service
            .project_batch(h.c.execution(), vec![()])
            .await?
            .completed,
        1
    );
    command::check_projection_receipt(
        &h.c,
        &format!("action.{run}"),
        "mdm.software-deployment.dispatch",
        true,
    )
    .await?;
    let offer = h.claim().await?;
    assert_eq!(offer.payload.task_id(), run);
    assert!(matches!(offer.payload, w::TaskPayload::Software(_)));
    h.close().await
}

#[tokio::test]
#[ignore = "T2: cleanup cancels both owners and waits for Running and Unknown evidence before unenrollment"]
async fn cleanup_waits_for_script_and_agent_collection() -> Result<()> {
    let mut h = Box::pin(Harness::open()).await?;
    certificate(&h).await?;
    Box::pin(super::super::directory_queries_t2::history::seal(
        &h.c,
        h.p.device(),
        rss_mdm_inventory::Source::AgentBuiltin,
        "retirement-serial",
        "0a1b2c3d-0000-4000-8000-000000000003",
        true,
    ))
    .await?;
    let (_, v) = h.policy("retiring").await?;
    let script = h.run(v, "retiring", now() + 300).await?;
    let (d, f, _) = super::mixed::agent(&h)?;
    let v = super::mixed::publish(&h, Uuid::new_v4(), 1, d, f).await?;
    let collection = super::mixed::run(&h, v, now()).await?;
    let at = now();
    let attempt = Uuid::new_v4();
    let mut running = rss_mdm_task_state::RunState::new(at + 300, at)?;
    running.claim(attempt, at)?;
    running.received(attempt, at)?;
    running.start(attempt, at)?;
    let mut tx = command::seed_transaction(&h.c).await?;
    sqlx::query("UPDATE mdm_script.runs SET state=$3 WHERE tenant_id=$1::uuid AND id=$2")
        .bind(h.c.tenant.to_string())
        .bind(script)
        .bind(serde_json::to_value(&running)?)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let credential = credential_run(&h, &running).await?;
    Box::pin(super::super::directory_queries_t2::history::seal(
        &h.c,
        h.p.device(),
        rss_mdm_inventory::Source::AgentBuiltin,
        "retirement-second",
        "0a1b2c3d-0000-4000-8000-000000000004",
        true,
    ))
    .await?;
    let late = Box::pin(super::super::directory_queries_t2::history::prepare(
        &h.c,
        h.p.device(),
        rss_mdm_inventory::Source::AgentBuiltin,
        "retirement-late",
        "0a1b2c3d-0000-4000-8000-000000000005",
    ))
    .await?;
    let retirement = accept(&h, &h.object).await?;
    Box::pin(step(&h, retirement)).await?;
    assert_eq!(state(&h, retirement).await?.0, "cleanup");
    assert_eq!(h.state(script).await?["cancellation"], "requested");
    let cancelled:String=sqlx::query_scalar("SELECT agent_state->>'cancellation' FROM mdm_inventory.collection_tasks WHERE tenant_id=$1::uuid AND id=$2").bind(h.c.tenant.to_string()).bind(collection).fetch_one(&h.c.operator).await?;
    assert_eq!(cancelled, "confirmed");
    cancellation_audit(&h, script, collection, credential).await?;
    running.expire(at + 301);
    running.cancel();
    let mut tx = command::seed_transaction(&h.c).await?;
    sqlx::query("UPDATE mdm_script.runs SET state=$3 WHERE tenant_id=$1::uuid AND id=$2")
        .bind(h.c.tenant.to_string())
        .bind(script)
        .bind(serde_json::to_value(&running)?)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Box::pin(step(&h, retirement)).await?;
    assert_eq!(
        state(&h, retirement).await?,
        ("cleanup".into(), "unknown".into(), Some(script))
    );
    running.result(attempt, true)?;
    let mut tx = command::seed_transaction(&h.c).await?;
    sqlx::query("UPDATE mdm_script.runs SET state=$3 WHERE tenant_id=$1::uuid AND id=$2")
        .bind(h.c.tenant.to_string())
        .bind(script)
        .bind(serde_json::to_value(&running)?)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Box::pin(step(&h, retirement)).await?;
    // Other owners are settled: this credential is the sole remaining cleanup barrier.
    assert_eq!(state(&h, retirement).await?.0, "cleanup");
    let mut tx = command::seed_transaction(&h.c).await?;
    sqlx::query("UPDATE mdm_recovery_tasks.runs SET state=$3 WHERE tenant_id=$1::uuid AND id=$2")
        .bind(h.c.tenant.to_string())
        .bind(credential)
        .bind(serde_json::to_value(&running)?)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Box::pin(step(&h, retirement)).await?;
    assert_eq!(state(&h, retirement).await?.0, "unenroll");
    let timer = rss_mdm_device_service::control::recovery::Timer::new();
    let cancel = tokio_util::sync::CancellationToken::new();
    let control = rss_reconcile::Control::new(&timer, Duration::from_secs(30), &cancel);
    let scope = rss_mdm_device_service::control::recovery_scope(h.c.tenant);
    let target = rss_reconcile::Target::new(scope.clone(), format!("retirement:{retirement}"))?;
    let (old_claim, old_diff) = {
        let store = h.a.service.recovery_store();
        store
            .wake(&target, &resources(&h.c, retirement).await?, &control)
            .await?;
        let mut batch = store
            .claim_due(&scope, 64, 64, Duration::from_secs(30), &control)
            .await?;
        let index = batch
            .claims
            .iter()
            .position(|c| c.target() == &target)
            .unwrap();
        let claim = batch.claims.remove(index);
        let ReconcileStep::Ready(diff) = h.a.service.observe(&claim, &control).await? else {
            anyhow::bail!("retirement not observed")
        };
        store.release(&claim, &control).await?;
        for other in batch.claims {
            store.release(&other, &control).await?;
        }
        (claim, diff)
    };
    drop(h.delivery);
    drop(h.audit);
    Fixture::close(h.a).await?;
    h.a = Box::pin(Fixture::open(&h.c)).await?;
    (h.audit, h.delivery) = delivery(&h.c, &h.a).await?;
    assert!(
        h.a.service
            .apply(&old_claim, old_diff, &control)
            .await
            .is_err()
    );
    Box::pin(step(&h, retirement)).await?;
    assert_eq!(state(&h, retirement).await?.0, "unenroll");
    assert!(
        h.a.service
            .project_batch(h.c.execution(), vec![(); 2])
            .await?
            .completed
            > 0
    );
    let offer = h.claim().await?;
    assert!(matches!(offer.payload, w::TaskPayload::Unmanage(_)));
    h.event(&offer, w::TaskEvent::Received).await?;
    h.event(&offer, w::TaskEvent::Start).await?;
    h.event(
        &offer,
        w::TaskEvent::UnmanageResult {
            outcome: w::UnmanageOutcome::Completed,
        },
    )
    .await?;
    Box::pin(step(&h, retirement)).await?;
    assert_eq!(state(&h, retirement).await?.0, "complete");
    let revoked: (String, bool, bool, i64) = sqlx::query_as("SELECT r.state, NOT EXISTS (SELECT FROM mdm_access.credentials AS k WHERE k.tenant_id = r.tenant_id AND k.device = r.id AND k.state = 'active'), NOT EXISTS (SELECT FROM mdm_access.report_sources AS s WHERE s.tenant_id = r.tenant_id AND s.device = r.id AND s.enabled), (SELECT count(*) FROM mdm_pki.revocations AS v INNER JOIN mdm_pki.certificates AS k USING (tenant_id, purpose, issuer, serial) WHERE k.tenant_id = r.tenant_id AND k.device = r.id AND v.state = 'pending') FROM mdm_access.devices AS r WHERE r.tenant_id = CAST($1 AS uuid) AND r.id = $2")
        .bind(h.c.tenant.to_string()).bind(h.p.device().into_uuid()).fetch_one(&h.c.operator).await?;
    assert_eq!(revoked, ("revoked".into(), true, true, 1));
    late.accept(&h.c, true).await?;
    let retained:i64=sqlx::query_scalar("SELECT count(*) FROM mdm.device_hardware_evidence WHERE tenant_id=$1::uuid AND device=$2 AND serial_number IN('RETIREMENT-SERIAL','RETIREMENT-SECOND','RETIREMENT-LATE')").bind(h.c.tenant.to_string()).bind(h.p.device().into_uuid()).fetch_one(&h.c.operator).await?;
    assert_eq!(retained, 3);
    let before: serde_json::Value = sqlx::query_scalar(
        "SELECT state FROM mdm_devices.unmanage_runs WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(h.c.tenant.to_string())
    .bind(offer.payload.task_id())
    .fetch_one(&h.c.operator)
    .await?;
    assert!(h.event(&offer, w::TaskEvent::Start).await.is_err());
    let _ = h
        .event(
            &offer,
            w::TaskEvent::UnmanageResult {
                outcome: w::UnmanageOutcome::Completed,
            },
        )
        .await;
    let after: serde_json::Value = sqlx::query_scalar(
        "SELECT state FROM mdm_devices.unmanage_runs WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(h.c.tenant.to_string())
    .bind(offer.payload.task_id())
    .fetch_one(&h.c.operator)
    .await?;
    assert_eq!(before, after);
    assert_eq!(state(&h, retirement).await?.0, "complete");
    // Completed retirement and late receipts must never restore ordinary work eligibility.
    let mut tx = command::seed_transaction(&h.c).await?;
    assert!(
        !rss_mdm_registration_service::lifecycle::work_allowed_in(
            rss_mdm_install_support::StorageProfile::Mdm,
            &mut tx,
            &h.c.tenant.to_string(),
            h.p.device()
        )
        .await?
    );
    tx.rollback().await?;
    h.close().await
}
// Exercise the durable facts and real timeline projection, including task and device lookup.
async fn cancellation_audit(
    h: &Harness,
    script: Uuid,
    collection: Uuid,
    credential: Uuid,
) -> Result<()> {
    use rss_mdm_audit_integration::operation::OperationOwner;
    use rss_mdm_authorization_service::Permission;
    use rss_mdm_timeline_service::Query;
    let account = h.c.account(&[Permission::AuditRead]).await?;
    let proof = h.c.authenticate(&account).await?;
    let timeline = h.c.database.timeline(
        h.c.audit.clone(),
        &[7; 32],
        rss_mdm_timeline_service::QueryBudget::new(1024, 8 * 1024 * 1024)?,
    )?;
    let query = Query {
        device: Some(*h.p.device()),
        action: Some("credential_revoke".into()),
        limit: Some(200),
        ..Default::default()
    };
    let mut page = timeline
        .diagnostics(&proof, "device_timeline", &query)
        .await?;
    for _ in 0..4 {
        if page.coverage.complete {
            break;
        }
        page = timeline
            .diagnostics(&proof, "device_timeline", &query)
            .await?;
    }
    assert!(page.coverage.complete);
    for (owner, id) in [
        (OperationOwner::Script, script),
        (OperationOwner::CollectionExecution, collection),
        (OperationOwner::CredentialTask, credential),
    ] {
        let facts: Vec<_> = page
            .items
            .iter()
            .filter(|item| item.fact.operation_id == Some(id))
            .collect();
        assert_eq!(
            facts.len(),
            1,
            "each cancelled task appears once in its device timeline"
        );
        let item = facts[0];
        assert_eq!(
            (
                item.fact.device_id.as_ref(),
                item.fact.target.kind.as_str(),
                item.fact.target.id.as_str(),
                item.fact.audit_outcome.as_str(),
                item.operation_confirmed,
            ),
            (
                Some(h.p.device()),
                "device",
                h.p.device().to_string().as_str(),
                "succeeded",
                true
            )
        );
        let locator = item.operation.as_ref().expect("cancelled task locator");
        assert_eq!(
            (locator.owner, locator.operation_id, locator.device.as_ref()),
            (owner, id, Some(h.p.device()))
        );
    }
    let other = Query {
        device: Some(rss_mdm_agent_wire::DeviceId::new_v4()),
        ..query
    };
    assert!(
        timeline
            .diagnostics(&proof, "device_timeline", &other)
            .await?
            .items
            .is_empty()
    );
    Ok(())
}

pub(super) async fn native(
    h: &Harness,
    reason: Option<&str>,
) -> Result<(Uuid, Uuid, rss_mdm_inventory_service::objects::DeviceObject)> {
    use rss_mdm_inventory::*;
    let object = planning::endpoint(&h.c).await?;
    let target = &object.members[0];
    let blueprint = rss_mdm_resource::blueprints::get("windows.identity", "1").unwrap();
    let rss_mdm_resource::blueprints::Definition::NativeCollection { template } =
        blueprint.definition
    else {
        unreachable!()
    };
    let fields = builtin::fields()
        .into_iter()
        .filter(|f| template.spec().mappings.contains_key(f.key.as_str()))
        .map(|definition| CollectionField {
            definition,
            scope: CollectionScope::Device,
        })
        .collect();
    let definition = CollectionDefinition::new("cleanup-native", 1, Source::MdmWindows, fields)?;
    let progress = if reason.is_none() {
        CollectionProgress::new(definition.clone())
    } else {
        CollectionProgress::native(
            definition.clone(),
            definition
                .fields()
                .map(|f| (f.key, NativeValue::Failed))
                .collect(),
            now(),
        )?
    };
    let frozen = collection::frozen::Published::NativeCollection {
        action: Box::new(collection::frozen::FrozenNative {
            input: collection::frozen::CollectionInput {
                platform: rss_mdm_policy::Platform::Windows,
                architecture: rss_mdm_policy::Architecture::X86_64,
                schedule: super::mixed::interval(),
                run_lifetime_seconds: 300,
            },
            definition: template.clone(),
            collection: definition,
            resource_digest: [7; 32],
            permissions: rss_mdm_windows_channel::collection_plan::permissions(&template)?,
        }),
        frequency: rss_mdm_policy::Frequency::EveryTrigger,
    };
    let definition: rss_mdm_policy::Definition = serde_json::from_value(
        json!({"scope":h.scope,"action":{"kind":"native_collection","resource":{"id":"windows.identity","version":"1","variant":"default","platform":"windows","architecture":"x86_64"},"schedule":super::mixed::interval(),"frequency":"every_trigger","runLifetimeSeconds":300}}),
    )?;
    definition.validate()?;
    let policy = Uuid::new_v4();
    let version =
        super::mixed::publish(h, policy, 1, definition, serde_json::to_value(frozen)?).await?;
    let task = Uuid::new_v4();
    let report = Uuid::new_v4();
    let at = now();
    let mut tx = command::seed_transaction(&h.c).await?;
    let allocated = rss_mdm_registration_service::device::store::allocate_collection_in(
        rss_mdm_install_support::StorageProfile::Mdm,
        &mut tx,
        &h.c.tenant.to_string(),
        &target.device,
        rss_mdm_inventory::ReportSource::MdmWindows,
    )
    .await?;
    let epoch = allocated.epoch;
    let scope = rss_mdm_registration_service::device::scope_dataset(
        rss_mdm_install_support::StorageProfile::Mdm,
        h.c.tenant,
        &target.device,
        "mdm.windows",
        epoch,
        "cleanup-native",
    )?;
    rss_mdm_inventory_postgres::register_collection_in(&mut tx, h.c.tenant, progress.definition())
        .await?;
    sqlx::query("INSERT INTO mdm_access.collection_runs (tenant_id, id, device, source, epoch, scope, sequence, started_at, attempts, evidence, result, reason, sealed_at, deadline) VALUES (CAST($1 AS uuid), $2, $3, 'mdm.windows', $4, $5, $12, $6, $7, $8, $9, $10, $11, to_timestamp($6 + 300))").bind(h.c.tenant.to_string()).bind(report).bind(target.device.into_uuid()).bind(epoch).bind(scope.encode()?).bind(at).bind(serde_json::to_string(&progress)?).bind(json!({"nativeTemplate":template})).bind(if reason.is_some() {"failed"} else {"pending"}).bind(reason).bind(reason.map(|_|at)).bind(allocated.sequence).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_inventory.collection_tasks (expected_epoch,tenant_id, id, policy_version, channel, origin, source_objects, device, occurrence, created_at, available_at, deadline, native_delivery, collection_run, started_at, dispatch_fingerprint, gateway_accepted) VALUES (current_setting('rss.execution_epoch')::bigint,CAST($1 AS uuid), $2, $3, 'mdm', '\"policy\"', $4, $5, $6, $7, $7, $7 + 300, 'sent', $8, $7, $9, TRUE)").bind(h.c.tenant.to_string()).bind(task).bind(version).bind(json!([object])).bind(target.device.into_uuid()).bind(task.to_string()).bind(at).bind(report).bind(vec![0u8;32]).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok((policy, task, object))
}

pub(super) async fn credential_policy(h: &Harness) -> Result<Uuid> {
    use rss_mdm_recovery_credentials::tasks::{
        credential_tasks::FrozenCredential,
        policy::{ExecutionInput, Frozen},
    };
    let operation = rss_mdm_policy::CredentialOperation::CollectBitlocker;
    let schedule = super::mixed::manual();
    let definition = rss_mdm_policy::Definition {
        alias: None,
        custom_event: None,
        self_service: None,
        scope: h.scope,
        action: rss_mdm_policy::Action::Credential {
            operation: operation.clone(),
            architecture: rss_mdm_policy::Architecture::X86_64,
            schedule: schedule.clone(),
            frequency: rss_mdm_policy::Frequency::EveryTrigger,
            run_lifetime_seconds: 300,
        },
    };
    definition.validate()?;
    let frozen = Frozen::Credential {
        action: Box::new(FrozenCredential {
            operation,
            input: ExecutionInput {
                platform: rss_mdm_policy::Platform::Windows,
                architecture: rss_mdm_policy::Architecture::X86_64,
                schedule,
                run_lifetime_seconds: 300,
            },
        }),
        frequency: rss_mdm_policy::Frequency::EveryTrigger,
    };
    super::mixed::publish(
        h,
        Uuid::new_v4(),
        1,
        definition,
        serde_json::to_value(frozen)?,
    )
    .await
}

pub(super) async fn credential_run(
    h: &Harness,
    state: &rss_mdm_task_state::RunState,
) -> Result<Uuid> {
    let version = credential_policy(h).await?;
    let id = Uuid::new_v4();
    let mut tx = command::seed_transaction(&h.c).await?;
    sqlx::query("INSERT INTO mdm_recovery_tasks.runs(expected_epoch,tenant_id,id,policy_version,origin,source_objects,device,occurrence,created_at,available_at,deadline,state,dispatch_fingerprint,gateway_accepted) VALUES(current_setting('rss.execution_epoch')::bigint,$1::uuid,$2,$3,'\"policy\"',$4,$5,$6,$7,$7,$8,$9,$10,true)")
        .bind(h.c.tenant.to_string()).bind(id).bind(version).bind(json!([h.object])).bind(h.p.device().into_uuid()).bind(id.to_string()).bind(now()).bind(now()+300).bind(serde_json::to_value(state)?).bind(vec![0u8;32]).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(id)
}

#[tokio::test]
#[ignore = "T2: retirement checkpoints one bounded history page per claim and preserves sent blockers after restart"]
async fn cleanup_history_is_bounded_and_resumes() -> Result<()> {
    let mut h = Harness::open().await?;
    let native = native_controls(&mut h, 65).await?;
    // Legal terminal history: cancellation alone does not confirm remote stop.
    let blocked = Uuid::from_u128(65);
    let mut tx = command::seed_transaction(&h.c).await?;
    sqlx::query("UPDATE rss_device_command.commands AS d SET status = 'cancelled', version = d.version + 1, terminal_at = d.queued_at + 1 FROM mdm_devices.control_operations AS o WHERE (o.tenant_id, CAST(o.id AS text)) = (d.tenant_id, d.command_id) AND o.tenant_id = CAST($1 AS uuid) AND o.device = $2")
        .bind(h.c.tenant.to_string()).bind(native.device.into_uuid()).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_windows.attempts (tenant_id, id, operation, device, ordinal, credential, session, message, phase, request, protocol_epoch) VALUES (CAST($1 AS uuid), $2, $3, $4, 1, $5, 1, 1, 'execute', $6, $7)")
        .bind(h.c.tenant.to_string()).bind(Uuid::new_v4()).bind(blocked).bind(native.device.into_uuid()).bind(native.credential).bind(vec![0u8;68]).bind(native.epoch).execute(&mut *tx).await?;
    tx.commit().await?;
    let retirement = accept(&h, &h.object).await?;
    step(&h, retirement).await?;
    assert_eq!(state(&h, retirement).await?.0, "cleanup");
    let checkpoint: Option<Uuid> = sqlx::query_scalar(
        "SELECT cleanup_after FROM mdm_devices.retirements WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(h.c.tenant.to_string())
    .bind(retirement)
    .fetch_one(&h.c.operator)
    .await?;
    assert_eq!(checkpoint, Some(Uuid::from_u128(64)));
    let replacement = Fixture::open(&h.c).await?;
    Fixture::close(std::mem::replace(&mut h.a, replacement)).await?;
    step(&h, retirement).await?;
    assert_eq!(
        state(&h, retirement).await?,
        ("cleanup".into(), "unknown".into(), Some(blocked))
    );
    let resumed: Option<Uuid> = sqlx::query_scalar(
        "SELECT cleanup_after FROM mdm_devices.retirements WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(h.c.tenant.to_string())
    .bind(retirement)
    .fetch_one(&h.c.operator)
    .await?;
    assert_eq!(resumed, checkpoint);
    h.close().await
}

/// Legal native controls shared by the two independently bounded owner consumers.
pub(super) async fn native_controls(
    h: &mut Harness,
    count: u128,
) -> Result<crate::native_identity_t2_support::Native> {
    native_controls_in(h, 1..=count).await
}
pub(super) async fn native_controls_in(
    h: &mut Harness,
    ids: std::ops::RangeInclusive<u128>,
) -> Result<crate::native_identity_t2_support::Native> {
    use rss_mdm_authorization_service::Permission;
    use rss_mdm_device_service::control::device_control::{Action, Input};
    let native = crate::native_identity_t2_support::seed(&h.c, "windows").await?;
    h.object = serde_json::from_value(
        json!({"object":{"kind":"endpoint","id":native.device},"associationVersion":null,"verified":true,"members":[{"device":native.device,"channel":"mdm"}]}),
    )?;
    h.scope = planning::published(&h.c, &h.object).await?.scope;
    let account = h.c.account(&[Permission::DeviceWipe]).await?;
    let mut proof = h.c.authenticate(&account).await?;
    let mut tx = command::seed_transaction(&h.c).await?;
    sqlx::query("INSERT INTO mdm_windows.capabilities (tenant_id, device, protocol_epoch, os_version, edition, session, observed_at) VALUES (CAST($1 AS uuid), $2, $3, '10.0.22631.0', 4, 1, CAST(EXTRACT(EPOCH FROM clock_timestamp()) AS bigint))")
        .bind(h.c.tenant.to_string()).bind(native.device.into_uuid()).bind(native.epoch).execute(&mut *tx).await?;
    tx.commit().await?;
    for (index, n) in ids.enumerate() {
        if index > 0 && index % 32 == 0 {
            proof = h.c.authenticate(&account).await?;
        }
        h.a.service
            .create_control(
                &proof,
                &native.device,
                &Input {
                    operation_id: Uuid::from_u128(n),
                    deadline: now() + 300,
                    action: Action::Wipe { confirmed: true },
                },
                &h.c.request(&proof)?,
            )
            .await?;
    }
    Ok(native)
}

#[tokio::test]
#[ignore = "T2: current authorized Force revokes a prior-generation retirement locally without reissuing its device action"]
async fn current_force_completes_a_prior_epoch_retirement() -> Result<()> {
    let mut h = Harness::open().await?;
    let id = accept(&h, &h.object).await?;
    Box::pin(step(&h, id)).await?;
    Box::pin(step(&h, id)).await?;
    let original: Value = sqlx::query_scalar("SELECT jsonb_build_object('expected_epoch',expected_epoch,'version',version,'origin',origin) FROM mdm_devices.retirements WHERE tenant_id=$1::uuid AND id=$2").bind(h.c.tenant.to_string()).bind(id).fetch_one(&h.c.operator).await?;
    let before: Vec<(Uuid,Vec<u8>)> = sqlx::query_as("SELECT id,dispatch_fingerprint FROM mdm_devices.unmanage_runs WHERE tenant_id=$1::uuid AND device=$2 ORDER BY id").bind(h.c.tenant.to_string()).bind(h.p.device().into_uuid()).fetch_all(&h.c.operator).await?;
    assert!(!before.is_empty());
    h.c.promote_tenant().await?;
    let replacement = Fixture::open(&h.c).await?;
    Fixture::close(std::mem::replace(&mut h.a, replacement)).await?;
    let account =
        h.c.account(&[
            rss_mdm_authorization_service::Permission::InventoryRead,
            rss_mdm_authorization_service::Permission::DeviceUnmanage,
        ])
        .await?;
    let proof = h.c.authenticate(&account).await?;
    let associations = rss_mdm_device_service::Associations::new(h.c.audit.clone(), &[7; 32])?;
    let input = rss_mdm_device_service::lifecycle_management::ForceRevoke {
        operation_id: Uuid::new_v4(),
        reason: "current authority closes original retirement".into(),
    };
    let receipt = associations
        .force_retirement(&proof, id, &input, &h.c.request(&proof)?, &h.a.service)
        .await?;
    assert_eq!(receipt.retirement_id, id);
    let result: (String,String,String,bool) = sqlx::query_as("SELECT r.state,c.stage,c.effect,NOT EXISTS(SELECT FROM mdm_access.credentials k WHERE k.tenant_id=r.tenant_id AND k.device=r.id AND k.state='active') FROM mdm_access.devices r JOIN mdm_devices.retirement_channels c ON(c.tenant_id,c.device)=(r.tenant_id,r.id) WHERE r.tenant_id=$1::uuid AND c.operation=$2").bind(h.c.tenant.to_string()).bind(id).fetch_one(&h.c.operator).await?;
    assert_eq!(
        result,
        ("revoked".into(), "complete".into(), "unknown".into(), true)
    );
    let after: Vec<(Uuid,Vec<u8>)> = sqlx::query_as("SELECT id,dispatch_fingerprint FROM mdm_devices.unmanage_runs WHERE tenant_id=$1::uuid AND device=$2 ORDER BY id").bind(h.c.tenant.to_string()).bind(h.p.device().into_uuid()).fetch_all(&h.c.operator).await?;
    assert_eq!(after, before);
    let retained: Value = sqlx::query_scalar("SELECT jsonb_build_object('expected_epoch',expected_epoch,'version',version,'origin',origin) FROM mdm_devices.retirements WHERE tenant_id=$1::uuid AND id=$2").bind(h.c.tenant.to_string()).bind(id).fetch_one(&h.c.operator).await?;
    assert_eq!(retained, original);
    let replay = associations
        .force_retirement(&proof, id, &input, &h.c.request(&proof)?, &h.a.service)
        .await?;
    assert_eq!(
        serde_json::to_value(replay)?,
        serde_json::to_value(receipt)?
    );
    h.close().await
}

#[tokio::test]
#[ignore = "T2: current Force seals current collections while preserving prior-generation reports and committing revocation with audit"]
async fn force_retirement_preserves_prior_epoch_collection() -> Result<()> {
    let mut h = Harness::open().await?;
    let (_, task, object) = native(&h, None).await?;
    let device = object.members[0].device;
    let old: Uuid = sqlx::query_scalar("SELECT collection_run FROM mdm_inventory.collection_tasks WHERE tenant_id=$1::uuid AND id=$2")
        .bind(h.c.tenant.to_string()).bind(task).fetch_one(&h.c.operator).await?;
    let before: Value = sqlx::query_scalar(
        "SELECT to_jsonb(r) FROM mdm_access.collection_runs r WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(h.c.tenant.to_string())
    .bind(old)
    .fetch_one(&h.c.operator)
    .await?;
    assert!(before["sealed_at"].is_null());
    let retirement = accept(&h, &object).await?;
    h.c.promote_tenant().await?;
    let replacement = Fixture::open(&h.c).await?;
    Fixture::close(std::mem::replace(&mut h.a, replacement)).await?;
    let current = Uuid::new_v4();
    let mut tx = command::seed_transaction(&h.c).await?;
    let original = rss_mdm_inventory_service::collection::store::load_on(
        rss_mdm_install_support::StorageProfile::Mdm,
        &mut tx,
        &h.c.tenant.to_string(),
        old,
    )
    .await?;
    let template = rss_mdm_inventory_service::collection::native::template(
        &mut tx,
        &h.c.tenant.to_string(),
        old,
    )
    .await?
    .unwrap();
    rss_mdm_inventory_service::collection::native::start(
        &mut tx,
        &rss_mdm_inventory_service::collection::native::Target {
            tenant: h.c.tenant,
            device,
        },
        current,
        original.attempts.definition().clone(),
        template,
        now() + 300,
    )
    .await?;
    tx.commit().await?;
    let account =
        h.c.account(&[
            rss_mdm_authorization_service::Permission::InventoryRead,
            rss_mdm_authorization_service::Permission::DeviceUnmanage,
        ])
        .await?;
    let proof = h.c.authenticate(&account).await?;
    let service = rss_mdm_device_service::Associations::new(h.c.audit.clone(), &[7; 32])?;
    let input = rss_mdm_device_service::lifecycle_management::ForceRevoke {
        operation_id: Uuid::new_v4(),
        reason: "revoke with original collection evidence".into(),
    };
    let receipt = service
        .force_retirement(
            &proof,
            retirement,
            &input,
            &h.c.request(&proof)?,
            &h.a.service,
        )
        .await?;
    assert_eq!(receipt.retirement_id, retirement);
    let result: (String,String,bool) = sqlx::query_as("SELECT d.state,r.stage,NOT EXISTS(SELECT FROM mdm_access.credentials c WHERE c.tenant_id=d.tenant_id AND c.device=d.id AND c.state='active') FROM mdm_access.devices d JOIN mdm_devices.retirement_channels r ON(r.tenant_id,r.device)=(d.tenant_id,d.id) WHERE d.tenant_id=$1::uuid AND r.operation=$2")
        .bind(h.c.tenant.to_string()).bind(retirement).fetch_one(&h.c.operator).await?;
    assert_eq!(result, ("revoked".into(), "complete".into(), true));
    let retained: Value = sqlx::query_scalar(
        "SELECT to_jsonb(r) FROM mdm_access.collection_runs r WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(h.c.tenant.to_string())
    .bind(old)
    .fetch_one(&h.c.operator)
    .await?;
    assert_eq!(retained, before);
    let sealed: (i64,String,bool) = sqlx::query_as("SELECT expected_epoch,reason,sealed_at IS NOT NULL FROM mdm_access.collection_runs WHERE tenant_id=$1::uuid AND id=$2")
        .bind(h.c.tenant.to_string()).bind(current).fetch_one(&h.c.operator).await?;
    assert_eq!(sealed, (2, "revoked".into(), true));
    assert_eq!(
        h.c.audit_count("mdm.business", &input.operation_id.to_string())
            .await?,
        1
    );
    let replay = service
        .force_retirement(
            &proof,
            retirement,
            &input,
            &h.c.request(&proof)?,
            &h.a.service,
        )
        .await?;
    assert_eq!(
        serde_json::to_value(replay)?,
        serde_json::to_value(receipt)?
    );
    assert_eq!(
        h.c.audit_count("mdm.business", &input.operation_id.to_string())
            .await?,
        1
    );
    h.close().await
}
