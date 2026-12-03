//! Software admission consumes authenticated endpoint and Device-owned association evidence.
use super::*;
use anyhow::Context as _;

pub(super) async fn project_pair(
    c: &Context,
    agent: &owner::Target,
    native: &owner::Target,
    version: i64,
) -> Result<()> {
    use rss_mdm_inventory::Channel;
    use rss_mdm_registration_service::device::endpoints::PrimaryRegistration;
    let budget =
        rss_mdm_audit_integration::budget::AuditBudget::new(std::time::Duration::from_secs(6));
    let cut = rss_mdm_inventory_service::assets::cut::capture(&c.audit, c.tenant, &budget).await?;
    let mut tx = command::seed_transaction(c).await?;
    let id:Uuid=sqlx::query_scalar("SELECT association_id FROM mdm_devices.members WHERE tenant_id=$1::uuid AND device=$2 AND NOT released")
        .bind(c.tenant.to_string()).bind(agent.device.into_uuid()).fetch_one(&mut *tx).await?;
    let object = rss_mdm_inventory_service::objects::DeviceObject {
        object: rss_mdm_agent_wire::ObjectRef::Association(id),
        association_version: Some(version),
        verified: true,
        members: vec![
            PrimaryRegistration {
                device: agent.device,
                channel: Channel::Agent,
            },
            PrimaryRegistration {
                device: native.device,
                channel: Channel::Mdm,
            },
        ],
    };
    let snapshot = Uuid::new_v4();
    sqlx::query(
        "UPDATE mdm_devices.associations SET version=$3 WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(c.tenant.to_string())
    .bind(id)
    .bind(version)
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO mdm_devices.object_cuts(expected_epoch,tenant_id,id,asset_cut,through) VALUES(current_setting('rss.execution_epoch')::bigint,$1::uuid,$2,$3,$4)")
        .bind(c.tenant.to_string()).bind(snapshot).bind(cut.to_json()).bind(version).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_devices.object_versions(tenant_id,object_kind,object_id,revision,input,devices) VALUES($1::uuid,1,$2,$3,$4,$5)")
        .bind(c.tenant.to_string()).bind(id).bind(version).bind(serde_json::to_value(object)?).bind([agent.device.into_uuid(),native.device.into_uuid()].as_slice()).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_devices.object_changes(tenant_id,revision,object_kind,object_id,old_devices,new_devices,kind) VALUES($1::uuid,$2,1,$3,$4,$4,'identity_changed')")
        .bind(c.tenant.to_string()).bind(version).bind(id).bind([agent.device.into_uuid(),native.device.into_uuid()].as_slice()).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_devices.object_heads(tenant_id,object_kind,object_id,revision) VALUES($1::uuid,1,$2,$3) ON CONFLICT(tenant_id,object_kind,object_id) DO UPDATE SET revision=excluded.revision")
        .bind(c.tenant.to_string()).bind(id).bind(version).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_devices.checkpoints(expected_epoch,tenant_id,from_cut,rebuilding,object_revision,current_cut) VALUES(current_setting('rss.execution_epoch')::bigint,$1::uuid,$2,false,$3,$4) ON CONFLICT(tenant_id) DO UPDATE SET from_cut=excluded.from_cut,rebuilding=false,object_revision=excluded.object_revision,current_cut=excluded.current_cut")
        .bind(c.tenant.to_string()).bind(cut.to_json()).bind(version).bind(snapshot).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn assert_verified(
    c: &Context,
    a: &Fixture,
    policy: Uuid,
    target: &owner::Target,
) -> Result<()> {
    let result = accept(c, a, policy, target, Uuid::new_v4())
        .await
        .context("evaluate recorded software effect")?;
    anyhow::ensure!(
        matches!(&result,w::PolicyEventDecision::NoChange{reason} if reason=="software_verified"),
        "expected verified effect, got {result:?}"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "T2: verified Windows MSI readback satisfies the paired Agent and stale bindings never gain authority"]
async fn windows_readback_satisfies_only_the_original_verified_pair() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let (agent, native, asc, msc, principal) = endpoints(&c).await?;
    let resource = software(&c, "mdm-effect").await?;
    let alias = software(&c, "agent-effect").await?;
    let (ap, version) = policy(
        &c,
        &alias,
        asc,
        rss_mdm_policy::SoftwareChannel::Agent,
        vec![
            stage(asc),
            rss_mdm_policy::SoftwareRolloutStage {
                id: Uuid::new_v4(),
                scope: msc,
                opens_at: 1,
                minimum_verified_percent: Some(100),
            },
        ],
    )
    .await?;
    let (mp, mv) = policy(
        &c,
        &resource,
        msc,
        rss_mdm_policy::SoftwareChannel::Mdm,
        vec![
            stage(msc),
            rss_mdm_policy::SoftwareRolloutStage {
                id: Uuid::new_v4(),
                scope: asc,
                opens_at: 1,
                minimum_verified_percent: Some(100),
            },
        ],
    )
    .await?;
    use rss_mdm_resource::SoftwareExport;
    let dependency=software_definition(&c,"dependency",SoftwareExport::Disabled,"Acme.Dependency",|spec|{
        spec["behavior"]["detect"]=json!({"kind":"registry","scope":"system","key":"Software\\Acme","value":"Version","version":"1.2"});
    }).await?;
    let bundle=software_definition(&c,"bundle",SoftwareExport::Disabled,"Acme.Bundle",|spec|{
        spec["dependencies"]=json!([{"resource":dependency.resource().as_str(),"version":dependency.label().as_str(),"sha256":dependency.digest().bytes()}]);
    }).await?;
    let (bundled, _) = policy(
        &c,
        &bundle,
        asc,
        rss_mdm_policy::SoftwareChannel::Agent,
        vec![stage(asc)],
    )
    .await?;
    project_pair(&c, &agent, &native, 1).await?;
    let a = open(&c).await?;
    let id = Uuid::new_v4();
    assert!(accepted(&accept(&c, &a, mp, &native, id).await?));
    assert!(
        a.software
            .service
            .project_batch(c.execution(), vec![(); 4])
            .await?
            .completed
            > 0
    );
    recover_run(&c, &a, id, native.device)
        .await
        .context("create Windows software operation")?;
    assert!(
        a.software
            .service
            .project_batch(c.execution(), vec![(); 4])
            .await?
            .completed
            > 0
    );
    verify_native(
        &c,
        &a,
        id,
        native.device,
        "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
    )
    .await?;
    assert_verified(&c, &a, ap, &agent).await?;
    assert_verified(&c, &a, mp, &native).await?;
    reduce(&c, &a, ap, version).await?;
    let account = c
        .account(&[
            rss_mdm_authorization_service::Permission::PolicyRead,
            rss_mdm_authorization_service::Permission::OperationRead,
        ])
        .await?;
    let proof = c.authenticate(&account).await?;
    let progress = serde_json::to_value(
        a.software
            .queries
            .software_rollout(&proof, ap, &c.request(&proof)?)
            .await?,
    )?;
    assert_eq!(progress["stages"][0]["verifiedSuccess"], 1);
    assert_eq!(progress["stages"][1]["open"], true);
    assert_eq!(count(&c).await?, 1);
    assert!(accepted(
        &decision(&c, &a, bundled, &agent, Uuid::new_v4(), true, None).await?
    ));
    // A published asset change outside this rollout leaves the original generation ready.
    let other = Uuid::new_v4();
    let mut tx = command::seed_transaction(&c).await?;
    let tenant = c.tenant.to_string();
    sqlx::query("INSERT INTO mdm_devices.object_versions(tenant_id,object_kind,object_id,revision,input,devices) VALUES($1::uuid,0,$2,2,NULL,$3)")
        .bind(&tenant).bind(other).bind([other].as_slice()).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_devices.object_changes(tenant_id,revision,object_kind,object_id,old_devices,new_devices,kind) VALUES($1::uuid,2,0,$2,$3,$3,'asset_invalidated')")
        .bind(&tenant).bind(other).bind([other].as_slice()).execute(&mut *tx).await?;
    let cut = Uuid::new_v4();
    sqlx::query("INSERT INTO mdm_devices.object_cuts(tenant_id,id,asset_cut,through,expected_epoch) SELECT tenant_id,$2,from_cut,2,expected_epoch FROM mdm_devices.checkpoints WHERE tenant_id=$1::uuid")
        .bind(&tenant).bind(cut).execute(&mut *tx).await?;
    sqlx::query("UPDATE mdm_devices.checkpoints SET object_revision=2,current_cut=$2 WHERE tenant_id=$1::uuid").bind(&tenant).bind(cut).execute(&mut *tx).await?;
    tx.commit().await?;
    let proof = c.authenticate(&account).await?;
    let unchanged = serde_json::to_value(
        a.software
            .queries
            .software_rollout(&proof, ap, &c.request(&proof)?)
            .await?,
    )?;
    assert_eq!(unchanged["stages"][0]["verifiedSuccess"], 1);
    assert_eq!(unchanged["stages"][1]["open"], true);
    let mut change = command::seed_transaction(&c).await?;
    sqlx::query("UPDATE mdm_devices.associations a SET version=3 FROM mdm_devices.members m WHERE a.tenant_id=$1::uuid AND (a.tenant_id,a.id)=(m.tenant_id,m.association_id) AND m.device=$2")
        .bind(c.tenant.to_string()).bind(agent.device.into_uuid()).execute(&mut *change).await?;
    change.commit().await?;
    let revoked = serde_json::to_value(
        a.software
            .queries
            .software_rollout(&proof, ap, &c.request(&proof)?)
            .await?,
    )?;
    assert_eq!(revoked["stages"][1]["open"], false);
    project_pair(&c, &agent, &native, 3).await?;
    let proof = c.authenticate(&account).await?;
    let progress = serde_json::to_value(
        a.software
            .queries
            .software_rollout(&proof, ap, &c.request(&proof)?)
            .await?,
    )?;
    assert_eq!(progress["stages"][1]["open"], false);
    reduce(&c, &a, ap, version).await?;
    let proof = c.authenticate(&account).await?;
    let progress = serde_json::to_value(
        a.software
            .queries
            .software_rollout(&proof, ap, &c.request(&proof)?)
            .await?,
    )?;
    assert_eq!(progress["stages"][0]["verifiedSuccess"], 0);
    assert_verified(&c, &a, mp, &native).await?;
    let replacement = Uuid::new_v4();
    assert!(accepted(&accept(&c, &a, ap, &agent, replacement).await?));
    settled_agent_effect(&c, &a, &alias, replacement, false).await?;
    assert!(accepted(
        &decision(&c, &a, mp, &native, Uuid::new_v4(), true, None).await?
    ));
    project_pair(&c, &agent, &native, 4).await?;
    assert_verified(&c, &a, mp, &native).await?;
    // A user installation can carry a device-level dependency already managed by MDM.
    let mixed=software_definition(&c,"mixed",SoftwareExport::Disabled,"Acme.User",|spec|{
        spec["behavior"]["scope"]=json!("user");
        for field in ["install","upgradeInvocation"] {spec["behavior"][field]["runAs"]=json!("logged_in_user");}
        spec["behavior"]["detect"]["productCode"]=json!("{BBBBBBBB-BBBB-CCCC-DDDD-EEEEEEEEEEEE}");
        spec["dependencies"]=json!([{"resource":resource.resource().as_str(),"version":resource.label().as_str(),"sha256":resource.digest().bytes()}]);
    }).await?;
    let (mixed_policy, _) = policy(
        &c,
        &mixed,
        asc,
        rss_mdm_policy::SoftwareChannel::Agent,
        vec![stage(asc)],
    )
    .await?;
    let mut context = context();
    context.user_helper = true;
    context.interactive_user = Some(w::SoftwareInteractiveUser {
        administrator: false,
        windows_authority: None,
        generated_uid: None,
        identity: "S-1-5-21-100-200-300-1001".into(),
        session_id: Uuid::new_v4(),
    });
    let mut tx = command::seed_transaction(&c).await?;
    let caps = [
        w::Capability::InventoryCollectionV1,
        w::Capability::TaskExecuteV1,
        w::Capability::SoftwareMsiSystemV1,
        w::Capability::SoftwareMsiUserV1,
    ];
    sqlx::query("UPDATE mdm_agent.bindings SET capabilities=$3,execution_context=$4 WHERE tenant_id=$1::uuid AND device=$2")
        .bind(c.tenant.to_string()).bind(agent.device.into_uuid()).bind(serde_json::to_string(&caps)?).bind(serde_json::to_value(&context)?).execute(&mut *tx).await?;
    tx.commit().await?;
    let stale = Uuid::new_v4();
    assert!(accepted(
        &accept(&c, &a, mixed_policy, &agent, stale).await?
    ));
    context.interactive_user.as_mut().unwrap().identity = "S-1-5-21-100-200-300-1002".into();
    let mut tx = command::seed_transaction(&c).await?;
    sqlx::query(
        "UPDATE mdm_agent.bindings SET execution_context=$3 WHERE tenant_id=$1::uuid AND device=$2",
    )
    .bind(c.tenant.to_string())
    .bind(agent.device.into_uuid())
    .bind(serde_json::to_value(&context)?)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    assert!(!offer(&c, &a, &principal, stale).await?);
    let cancelled:String=sqlx::query_scalar("SELECT state->>'cancellation' FROM mdm_software_deployment.action_runs WHERE tenant_id=$1::uuid AND id=$2").bind(c.tenant.to_string()).bind(stale).fetch_one(&c.operator).await?;
    assert_eq!(cancelled, "confirmed");
    let mixed_run = Uuid::new_v4();
    assert!(accepted(
        &accept(&c, &a, mixed_policy, &agent, mixed_run).await?
    ));
    let blocked = accept(&c, &a, mp, &native, Uuid::new_v4()).await?;
    assert!(
        matches!(blocked,w::PolicyEventDecision::Rejected{reason} if reason=="software_not_eligible")
    );
    assert!(offer(&c, &a, &principal, mixed_run).await?);
    let attempt:Uuid=sqlx::query_scalar("SELECT (state#>>'{delivery,attempt}')::uuid FROM mdm_software_deployment.action_runs WHERE tenant_id=$1::uuid AND id=$2").bind(c.tenant.to_string()).bind(mixed_run).fetch_one(&c.operator).await?;
    let send = async |input: &w::TaskEventRequest,
                      replay: Option<w::TaskEventAck>|
           -> Result<w::TaskEventAck> {
        let log = audit(&c);
        log.owned_operation(
            rss_mdm_audit_integration::operation::OperationOwner::SoftwareAction,
            mixed_run,
            "agent_event",
            AuditIntent::Management,
        );
        let ack = owner::Transaction::run(
            &a.resources.storage.audit,
            &a.resources.storage.runtime,
            c.execution(),
            &log,
            (
                &a.software.service,
                &a.resources.storage.audit,
                &principal,
                input,
                &log,
                replay,
            ),
            |(service, store, p, input, log, replay), tx| {
                Box::pin(async move {
                    service.agent_prepare_in(tx, p).await?;
                    if let Some(receipt) = replay {
                        service
                            .agent_replay_event_in(tx, p, mixed_run, input, receipt, log)
                            .await?;
                        return Ok(receipt.clone());
                    }
                    let event = service.agent_event_in(tx, p, mixed_run, input, log).await?;
                    store.append_in(tx, &event.fact).await?;
                    assert!(event.start.is_none());
                    Ok(w::TaskEventAck::new(None, event.cancelled))
                })
            },
        )
        .await?;
        log.finalize(None);
        Ok(ack)
    };
    let received = w::TaskEventRequest::new(
        Uuid::new_v4(),
        attempt,
        w::TaskEvent::Received,
        context.clone(),
    )?;
    send(&received, None).await?;
    context.interactive_user.as_mut().unwrap().identity = "S-1-5-21-100-200-300-1003".into();
    let mut tx = command::seed_transaction(&c).await?;
    sqlx::query(
        "UPDATE mdm_agent.bindings SET execution_context=$3 WHERE tenant_id=$1::uuid AND device=$2",
    )
    .bind(c.tenant.to_string())
    .bind(agent.device.into_uuid())
    .bind(serde_json::to_value(&context)?)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let start = w::TaskEventRequest::new(
        Uuid::new_v4(),
        attempt,
        w::TaskEvent::Start,
        context.clone(),
    )?;
    let original = send(&start, None).await?;
    assert!(original.cancel_requested() && original.permit().is_none());
    let returned = send(&start, Some(original.clone())).await?;
    assert_eq!(
        serde_json::to_value(returned)?,
        serde_json::to_value(original)?
    );
    let mixed_run = Uuid::new_v4();
    assert!(accepted(
        &accept(&c, &a, mixed_policy, &agent, mixed_run).await?
    ));
    verified(&c, &a, &mixed, mixed_run).await?;
    assert_verified(&c, &a, mixed_policy, &agent).await?;
    assert_verified(&c, &a, mp, &native).await?;
    let original:Uuid=sqlx::query_scalar("SELECT evidence_run FROM mdm_software_deployment.software_stage_evidence WHERE tenant_id=$1::uuid AND device=$2 AND stage=$3").bind(c.tenant.to_string()).bind(native.device.into_uuid()).bind(msc).fetch_one(&c.operator).await?;
    assert_eq!(original, mixed_run);
    // A later compatible observation of just the device dependency preserves the complete plan.
    settled_agent_effect(&c, &a, &alias, replacement, true).await?;
    assert_verified(&c, &a, mixed_policy, &agent).await?;
    reduce(&c, &a, mp, mv).await?;
    let rollout = async || -> Result<Value> {
        let proof = c.authenticate(&account).await?;
        Ok(serde_json::to_value(
            a.software
                .queries
                .software_rollout(&proof, mp, &c.request(&proof)?)
                .await?,
        )?)
    };
    assert_eq!(rollout().await?["stages"][1]["open"], true);
    let (uninstall, _) = policy_with_intent(
        &c,
        &alias,
        asc,
        rss_mdm_policy::SoftwareChannel::Agent,
        vec![],
        schedule(),
        rss_mdm_policy::SoftwareIntent::ExplicitUninstall,
    )
    .await?;
    let remove = Uuid::new_v4();
    assert!(accepted(&accept(&c, &a, uninstall, &agent, remove).await?));
    verified(&c, &a, &alias, remove).await?;
    // The original policy has had no further admission. Its cached gate must close immediately.
    assert_eq!(rollout().await?["stages"][1]["open"], false);
    reduce(&c, &a, mp, mv).await?;
    let changed = rollout().await?;
    assert_eq!(changed["stages"][0]["verifiedSuccess"], 0);
    assert_eq!(changed["stages"][1]["open"], false);
    a.close().await?;
    c.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "T2: confirming a pair after admission never retroactively authenticates another registration's success"]
async fn later_confirmation_does_not_rebind_a_verified_run() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let (agent, native, asc, msc, _) = endpoints(&c).await?;
    let original = software(&c, "original").await?;
    let (ap, _) = policy(
        &c,
        &original,
        asc,
        rss_mdm_policy::SoftwareChannel::Agent,
        vec![stage(asc)],
    )
    .await?;
    let (mp, _) = policy(
        &c,
        &original,
        msc,
        rss_mdm_policy::SoftwareChannel::Mdm,
        vec![stage(msc)],
    )
    .await?;
    let a = open(&c).await?;
    let first = Uuid::new_v4();
    assert!(accepted(&accept(&c, &a, ap, &agent, first).await?));
    project_pair(&c, &agent, &native, 1).await?;
    verified(&c, &a, &original, first).await?;
    assert_verified(&c, &a, ap, &agent).await?;
    let second = Uuid::new_v4();
    assert!(accepted(&accept(&c, &a, mp, &native, second).await?));
    // The original success cannot override the competing unresolved delivery.
    let competing = accept(&c, &a, ap, &agent, Uuid::new_v4()).await?;
    assert!(
        matches!(competing,w::PolicyEventDecision::Rejected{reason} if reason=="software_not_eligible")
    );
    assert_eq!(count(&c).await?, 2);
    a.close().await?;
    c.close().await;
    Ok(())
}

/// Durable native receipt input shared with the generation succession cases.
pub(super) async fn verify_native(
    c: &Context,
    a: &Fixture,
    id: Uuid,
    device: rss_mdm_agent_wire::DeviceId,
    product: &str,
) -> Result<()> {
    let mut tx = command::seed_transaction(c).await?;
    // Start at the Windows channel's authenticated receipt boundary and exercise the real effect reader.
    let received = sqlx::query(
        "UPDATE rss_device_command.commands
         SET status='received',received_at=dispatched_at,version=version+1
         WHERE tenant_id=$1::uuid AND command_id=$2 AND status='published' AND version=2",
    )
    .bind(c.tenant.to_string())
    .bind(id.to_string())
    .execute(&mut *tx)
    .await?;
    assert_eq!(received.rows_affected(), 1);
    let credential: Uuid = sqlx::query_scalar(
        "SELECT id FROM mdm_access.credentials WHERE tenant_id=$1::uuid AND device=$2",
    )
    .bind(c.tenant.to_string())
    .bind(device.into_uuid())
    .fetch_one(&mut *tx)
    .await?;
    let epoch:Uuid=sqlx::query_scalar("SELECT epoch FROM mdm_access.report_sources WHERE tenant_id=$1::uuid AND device=$2 AND source='mdm.windows'")
        .bind(c.tenant.to_string()).bind(device.into_uuid()).fetch_one(&mut *tx).await?;
    let attempt = Uuid::new_v4();
    sqlx::query("INSERT INTO mdm_windows.attempts(tenant_id,id,operation,device,ordinal,credential,session,message,phase,request,protocol_epoch) VALUES($1::uuid,$2,$3,$4,1,$5,1,1,'observe',$6,$7)")
        .bind(c.tenant.to_string()).bind(attempt).bind(id).bind(device.into_uuid()).bind(credential).bind(vec![0u8;68]).bind(epoch).execute(&mut *tx).await?;
    for (cmd, field, value) in [(2048i64, "Status", "70"), (2049, "Version", "1.2")] {
        let key = rss_mdm_native_protection::ProtectionContext::new(
            c.tenant,
            &serde_json::to_string(&(device, epoch, attempt, cmd, 0))?,
            "windows.attempt.result",
            1,
        )?
        .derive();
        let uri =
            format!("./Device/Vendor/MSFT/EnterpriseDesktopAppManagement/MSI/{product}/{field}");
        sqlx::query("INSERT INTO mdm_windows.attempt_items(tenant_id,attempt,command,item_ordinal,kind,uri,status,value,receipt_accepted,result_accepted) VALUES($1::uuid,$2,$3,0,'get',$4,200,$5,true,true)")
            .bind(c.tenant.to_string()).bind(attempt).bind(cmd).bind(uri).bind(a.resources.protection.seal_bytes(value.as_bytes(),&key)?).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    recover_run(c, a, id, device)
        .await
        .context("read back authenticated Windows MSI status and version")?;
    Ok(())
}
