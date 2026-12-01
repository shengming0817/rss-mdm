//! Exercise the host registration with simultaneous Enrollment and native credential sources.
use super::*;
use rss_mdm_install_support::StorageProfile;
use rss_mdm_recovery_credentials::native::{
    Service as Credentials,
    operations::{Action, Input},
};
use rss_mdm_registration_service::enrollment::{
    task::{Entries, FrozenEnrollment},
    tasks::policy::Published,
};

async fn credentials(h: &Harness) -> Result<Arc<Credentials>> {
    let s = &h.a.resources;
    Ok(crate::assembly::credential_execution::assemble(
        s.storage.discovery_pool.clone(),
        &s.config,
        &s.background,
        s.storage.runtime.clone(),
        h.c.execution(),
        s.storage.audit.clone(),
        s.protection.clone(),
        crate::assembly::credential_owners_t2::protection(&h.c, "old")?,
        s.source.clone(),
        s.storage.reconcile.clone(),
        s.storage.worker_budget.clone(),
    )
    .await?
    .native)
}
async fn queue_credential(c: &Context, owner: &Credentials) -> Result<Uuid> {
    use rss_mdm_authorization_service::Permission;
    let native = crate::native_identity_t2_support::seed(c, "apple").await?;
    crate::assembly::credential_owners_t2::seed(c)
        .await?
        .commit()
        .await?;
    let account = c
        .account(&[Permission::SecurityOperate, Permission::ConfigurationWrite])
        .await?;
    let proof = c.authenticate(&account).await?;
    let id = Uuid::new_v4();
    owner
        .create_recovery_credential(
            &proof,
            &native.device,
            &Input {
                operation_id: id,
                deadline: now() + 300,
                action: Action::SetRecoveryLock {
                    expected_revision: 0,
                    current: None,
                    clear: false,
                },
            },
            &request(c),
        )
        .await?;
    Ok(id)
}

async fn observed_unenrolled(h: &Harness) -> Result<()> {
    use rss_mdm_inventory::*;
    let c = &h.c;
    let device = *h.p.device();
    let epoch = h.p.epoch();
    let field = builtin::fields()
        .into_iter()
        .find(|f| f.key == builtin::MDM_ENROLLMENT)
        .unwrap();
    let key = field.key;
    let mut tx = command::seed_transaction(c).await?;
    rss_mdm_inventory_postgres::publish_field_in(&mut tx, c.tenant, 0, &field).await?;
    let definition = CollectionDefinition::new(
        key.as_str(),
        1,
        Source::AgentBuiltin,
        vec![CollectionField {
            definition: field,
            scope: CollectionScope::Device,
        }],
    )?;
    rss_mdm_inventory_postgres::register_collection_in(&mut tx, c.tenant, &definition).await?;
    let coverage = definition.coverage()?;
    let scope = rss_mdm_registration_service::device::scope_dataset(
        StorageProfile::Mdm,
        c.tenant,
        &device,
        "agent.builtin",
        epoch,
        key.as_str(),
    )?;
    let projection = rss_mdm_inventory_postgres::projection_scope(c.tenant);
    sqlx::query("INSERT INTO mdm.inventory(tenant_id,journal,generation,scope,coverage,field,value,batch_id,observed_at,received_at,state,registration,source,epoch,collection_sequence,field_scope)
        VALUES($1::uuid,$2,$3,$4,$5,$6,$7,$8,$9,$9,'known',$10,'agent.builtin',$11,1,$12)")
        .bind(c.tenant.to_string()).bind(projection.source().source()).bind(projection.generation())
        .bind(scope.encode()?).bind(serde_json::to_string(&coverage)?).bind(key.as_str())
        .bind(serde_json::to_string(&Scalar::String("unenrolled".into()))?).bind(Uuid::new_v4().to_string())
        .bind(now()).bind(device.into_uuid()).bind(epoch.to_string()).bind(CollectionScope::Device.canonical()?)
        .execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
async fn queue_enrollment(h: &Harness, scope: Uuid) -> Result<Uuid> {
    let organization = Uuid::from_bytes(h.c.tenant.octets());
    let schedule = crate::assembly::software_t2::support::schedule();
    let definition = serde_json::from_value(json!({"scope":scope,"action":{
        "kind":"request_mdm_enrollment","organization":organization,"schedule":schedule,"runLifetimeSeconds":300}}))?;
    let frozen = Published::Enrollment {
        action: Box::new(FrozenEnrollment {
            organization,
            schedule,
            run_lifetime_seconds: 300,
            entries: Entries {
                windows: Some("https://mdm.example.test/enrollment".into()),
                macos: None,
            },
            actor: rss_mdm_authorization_service::Actor::Account {
                user: h.c.user(Uuid::new_v4()),
            },
        }),
    };
    let version = super::super::mixed::publish(
        h,
        Uuid::new_v4(),
        1,
        definition,
        serde_json::to_value(frozen)?,
    )
    .await?;
    // A device receives its first automatic Enrollment run once. Explicit policy
    // triggers authorize the independent runs used for the ordered partition.
    let mut tx = command::seed_transaction(&h.c).await?;
    let at = now();
    sqlx::query("INSERT INTO mdm_policy.triggers(tenant_id,id,version,created_at,deadline,admitted) VALUES($1::uuid,$2,$3,$4,$5,1)")
        .bind(h.c.tenant.to_string()).bind(Uuid::new_v4()).bind(version).bind(at).bind(at + 300).execute(&mut *tx).await?;
    tx.commit().await?;
    let input = w::TaskClaimRequest::new(
        Uuid::new_v4(),
        vec![w::ExecutorProfile::PowerShell7],
        context(),
    )?;
    h.delivery.claim(&h.p, &input, &request(&h.c)).await?;
    sqlx::query_scalar(
        "SELECT id FROM mdm_registration_tasks.runs WHERE tenant_id=$1::uuid AND policy_version=$2",
    )
    .bind(h.c.tenant.to_string())
    .bind(version)
    .fetch_optional(&h.c.operator)
    .await?
    .ok_or_else(|| anyhow::anyhow!("Enrollment did not admit policy version {version}"))
}

// The product normally appends independent runs. Supply ordered versions of those same
// envelopes through the RSS writer to exercise the registered owner under head blocking.
async fn order_runs(h: &Harness, ids: [Uuid; 2]) -> Result<()> {
    use rss_contract::{ContractId, ContractVersion, SchemaDigest, Timepoint};
    use rss_transactional_messaging::{
        message::*,
        outbox::{OutboxWriter, PendingMessage},
    };
    use rss_transactional_messaging_postgres::PgOutboxWriter;
    use sha2::{Digest, Sha256};
    let domain = rss_mdm_registration_service::enrollment::tasks::admission::messaging_domain(
        StorageProfile::Mdm,
    );
    let mut messages = Vec::new();
    let mut tx = command::seed_transaction(&h.c).await?;
    for id in ids {
        let name = format!("enrollment.{id}");
        let payload:Vec<u8> = sqlx::query_scalar("DELETE FROM rss_transactional_messaging.outbox WHERE tenant_id=$1::uuid AND message_id=$2 AND status='pending' RETURNING payload")
            .bind(h.c.tenant.to_string()).bind(&name).fetch_optional(&mut *tx).await?.ok_or_else(|| anyhow::anyhow!("missing pending Enrollment source {name}"))?;
        let message = PendingMessage::new(MessageEnvelope::new(
            MessageId::parse(&name)?,
            MessageMetadata::new(
                AuthoredMessageMetadata::new(
                    h.c.tenant,
                    Timepoint::try_from(now())?,
                    domain.clone(),
                    MessageRoute::parse("agent.enrollment")?,
                    ContractIdentity::new(
                        ContractId::parse("mdm.registration.enrollment-dispatch")?,
                        ContractVersion::from_static_major(1),
                        SchemaDigest::parse(&format!(
                            "sha256:{:x}",
                            Sha256::digest(include_bytes!(
                                "../../../../crates/registration-service/src/enrollment/tasks/dispatch-v1.json"
                            ))
                        ))?,
                    ),
                ),
                MessageMetadataExtensions::new(
                    None,
                    Some(PartitionKey::parse("registration")?),
                    None,
                    Default::default(),
                ),
            ),
            payload,
        ));
        sqlx::query("UPDATE mdm_registration_tasks.runs SET dispatch_fingerprint=$3 WHERE tenant_id=$1::uuid AND id=$2")
            .bind(h.c.tenant.to_string()).bind(id).bind(message.fingerprint().as_bytes().as_slice()).execute(&mut *tx).await?;
        messages.push(message);
    }
    tx.commit().await?;
    let runtime = &h.a.resources.storage.runtime;
    let writer = PgOutboxWriter::new(runtime.clone(), domain);
    runtime
        .local_tx(
            h.c.execution(),
            script::transaction::deadline(),
            move |tx| {
                Box::pin(async move {
                    let partition = messages[0].partition().unwrap().clone();
                    tx.prepare_outbox_partitions(&[partition]).await?;
                    for msg in messages {
                        writer
                            .append(tx, msg)
                            .await
                            .map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
                    }
                    Ok(())
                })
            },
        )
        .await
        .into_result()?;
    Ok(())
}
#[tokio::test]
#[ignore = "T2: registered native credentials and enrollment isolate permanent rejection while accepting another tenant through shutdown and restart"]
async fn registered_native_and_enrollment_project_originals() -> Result<()> {
    let h = Harness::open_in("native_projection").await?;
    let peer = Harness::open_in("native_projection").await?;
    let owner = credentials(&h).await?;
    let peer_owner = credentials(&peer).await?;
    let mut cases = Vec::new();
    let mut successor = None;
    for (host, credentials, enrollment_accepted) in
        [(&h, &owner, false), (&peer, &peer_owner, true)]
    {
        let native = queue_credential(&host.c, credentials).await?;
        observed_unenrolled(host).await?;
        let scope = planning::published(&host.c, &host.object).await?.scope;
        let enrollment = queue_enrollment(host, scope).await?;
        if !enrollment_accepted {
            let second = queue_enrollment(host, scope).await?;
            order_runs(host, [enrollment, second]).await?;
            successor = Some(second);
            let mut tx = command::seed_transaction(&host.c).await?;
            sqlx::query("UPDATE mdm_registration_tasks.runs SET state=jsonb_set(state,'{cancellation}',to_jsonb('confirmed'::text)) WHERE tenant_id=$1::uuid AND id=$2")
                .bind(host.c.tenant.to_string()).bind(enrollment).execute(&mut *tx).await?;
            tx.commit().await?;
        } else {
            command::cancel_queued(&host.c, native).await?;
        }
        if !enrollment_accepted {
            use rss_mdm_audit_integration::WriteOutcome;
            use rss_transactional_messaging_postgres::PgTransactionFault;
            let source = format!("dispatch.{native}");
            let before = host
                .c
                .audit_count("mdm.business", &native.to_string())
                .await?;
            command::check_uncommitted_with(
                &host.c,
                &format!("command:{native}:dispatch"),
                |fault| {
                    let executor = if matches!(fault, PgTransactionFault::CommitPending) {
                        &owner
                    } else {
                        &peer_owner
                    };
                    Ok(executor.inject_projection_fault(fault)?)
                },
                async |expected| {
                    let executor = if expected == WriteOutcome::RollbackFailed {
                        &peer_owner
                    } else {
                        &owner
                    };
                    assert_eq!(
                        executor
                            .project_batch(host.c.execution(), vec![()])
                            .await?
                            .completed,
                        0
                    );
                    command::check_projection_receipt(
                        &host.c,
                        &source,
                        "mdm.recovery.native.dispatch",
                        false,
                    )
                    .await?;
                    assert_eq!(
                        host.c
                            .audit_count("mdm.business", &native.to_string())
                            .await?,
                        before
                    );
                    command::expire_projection_leases(
                        &host.c,
                        &source,
                        "mdm.recovery.native.dispatch",
                    )
                    .await
                },
            )
            .await?;
        }
        for (id, table, group, accepted) in [
            (
                enrollment,
                "mdm_registration_tasks.runs",
                "mdm.registration.enrollment.dispatch",
                enrollment_accepted,
            ),
            (
                native,
                "mdm_recovery_tasks.operations",
                "mdm.recovery.native.dispatch",
                !enrollment_accepted,
            ),
        ] {
            cases.push((
                &host.c,
                id,
                table,
                group,
                accepted,
                host.c.audit_count("mdm.business", &id.to_string()).await?,
            ));
        }
    }
    drop(owner);
    drop(peer_owner);
    let cold = Harness::open_in("native_projection").await?;
    let receiver = credentials(&cold).await?;
    let hint = Arc::new(tokio::sync::Notify::new());
    let stack = relay_with_credentials(&cold, hint.clone(), 4, Some(receiver.clone())).await?;
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let settled: i64 = sqlx::query_scalar("SELECT count(*) FROM rss_transactional_messaging.inbox WHERE tenant_id=ANY($1) AND consumer_group=ANY($2) AND disposition IS NOT NULL")
                .bind([Uuid::from_bytes(h.c.tenant.octets()),Uuid::from_bytes(peer.c.tenant.octets())].as_slice())
                .bind(["mdm.registration.enrollment.dispatch","mdm.recovery.native.dispatch"].as_slice())
                .fetch_one(&h.c.operator).await?;
            if settled == 4 { return Ok::<_,sqlx::Error>(()); }
            hint.notify_one();
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }).await??;
    assert!(stack.shutdown().join().await?.is_clean());
    for (c, id, table, group, accepted, before) in cases {
        command::check_owner_projection(c, table, id, group, accepted, before).await?;
        assert_eq!(
            receiver
                .project_batch(c.execution(), vec![()])
                .await?
                .completed,
            0
        );
        assert_eq!(
            peer.a
                .registration
                .worker
                .project_batch(c.execution(), vec![()])
                .await?
                .completed,
            0
        );
    }
    let successor = successor.unwrap();
    let blocked: (bool,String,bool) = sqlx::query_as("SELECT r.gateway_accepted,o.status,o.partition_head FROM mdm_registration_tasks.runs r JOIN rss_transactional_messaging.outbox o ON o.tenant_id=r.tenant_id AND o.message_id='enrollment.'||r.id::text WHERE r.tenant_id=$1::uuid AND r.id=$2")
        .bind(h.c.tenant.to_string()).bind(successor).fetch_one(&h.c.operator).await?;
    assert_eq!(blocked, (false, "pending".into(), false));
    // Restart the host, begin a new operation, then stop while its business row is locked.
    let native = queue_credential(&peer.c, &receiver).await?;
    let before = peer
        .c
        .audit_count("mdm.business", &native.to_string())
        .await?;
    let mut held = command::seed_transaction(&peer.c).await?;
    let pid = sqlx::query_scalar("SELECT pg_backend_pid() FROM mdm_recovery_tasks.operations WHERE tenant_id=$1::uuid AND id=$2 FOR UPDATE")
        .bind(peer.c.tenant.to_string()).bind(native).fetch_one(&mut *held).await?;
    let restart = relay_with_credentials(&peer, Arc::default(), 4, Some(receiver.clone())).await?;
    crate::authority_t2_support::wait_for_blocked_attempt(
        &peer.c.operator,
        pid,
        "mdm_recovery_tasks.operations",
    )
    .await?;
    let draining = restart.shutdown();
    held.commit().await?;
    assert!(draining.join().await?.is_clean());
    command::check_owner_projection(
        &peer.c,
        "mdm_recovery_tasks.operations",
        native,
        "mdm.recovery.native.dispatch",
        true,
        before,
    )
    .await?;
    let fenced = queue_credential(&peer.c, &receiver).await?;
    let original = peer.c.execution();
    assert_eq!(sqlx::query("UPDATE rss_transactional_messaging.tenant_epoch SET epoch=epoch+1 WHERE tenant_id=$1::uuid AND epoch=$2")
        .bind(peer.c.tenant.to_string()).bind(original.epoch().get()).execute(&peer.c.operator).await?.rows_affected(),1);
    let stale_binding = (
        Uuid::from_bytes(peer.c.tenant.octets()),
        original.epoch().get(),
    );
    assert!(receiver.relay_page(None).await?.contains(&stale_binding));
    let corrupt = queue_credential(&h.c, &receiver).await?;
    let corrupt_before =
        h.c.audit_count("mdm.business", &corrupt.to_string())
            .await?;
    let mut tx = command::seed_transaction(&h.c).await?;
    sqlx::query("UPDATE mdm_recovery_tasks.operations SET input_context='{}' WHERE tenant_id=$1::uuid AND id=$2").bind(h.c.tenant.to_string()).bind(corrupt).execute(&mut *tx).await?;
    tx.commit().await?;
    let healthy = queue_credential(&h.c, &receiver).await?;
    let before =
        h.c.audit_count("mdm.business", &healthy.to_string())
            .await?;
    let fenced_audit = peer
        .c
        .audit_count("mdm.business", &fenced.to_string())
        .await?;
    let stack = relay_with_credentials(&cold, Arc::default(), 4, Some(receiver.clone())).await?;
    command::await_projection(&h.c, corrupt, "mdm.recovery.native.dispatch").await?;
    command::await_projection(&h.c, healthy, "mdm.recovery.native.dispatch").await?;
    assert!(stack.shutdown().join().await?.is_clean());
    command::check_owner_projection(
        &h.c,
        "mdm_recovery_tasks.operations",
        healthy,
        "mdm.recovery.native.dispatch",
        true,
        before,
    )
    .await?;
    let rejected:bool = sqlx::query_scalar("SELECT NOT r.gateway_accepted AND r.dispatch_fingerprint=i.fingerprint AND i.fingerprint=o.fingerprint
        AND o.status='dead_letter' AND i.disposition='rejected_invariant' AND d.reason=i.disposition AND d.fingerprint=i.fingerprint AND d.capsule IS NOT NULL
        FROM mdm_recovery_tasks.operations r JOIN rss_transactional_messaging.outbox o ON o.tenant_id=r.tenant_id AND o.message_id='dispatch.'||r.id::text
        JOIN rss_transactional_messaging.inbox i ON (i.tenant_id,i.message_id)=(o.tenant_id,o.message_id) JOIN rss_transactional_messaging.consumer_dead_letter d ON (d.tenant_id,d.message_id,d.consumer_group)=(i.tenant_id,i.message_id,i.consumer_group)
        WHERE r.tenant_id=$1::uuid AND r.id=$2 AND i.consumer_group='mdm.recovery.native.dispatch'")
        .bind(h.c.tenant.to_string()).bind(corrupt).fetch_one(&h.c.operator).await?;
    assert!(rejected);
    assert_eq!(
        h.c.audit_count("mdm.business", &corrupt.to_string())
            .await?,
        corrupt_before
    );
    let stale:(bool,String,bool,bool) = sqlx::query_as("SELECT r.gateway_accepted,o.status,r.expected_epoch=$3 AND o.fingerprint=r.dispatch_fingerprint,
        NOT EXISTS(SELECT FROM rss_transactional_messaging.inbox i WHERE i.tenant_id=o.tenant_id AND i.message_id=o.message_id)
        FROM mdm_recovery_tasks.operations r JOIN rss_transactional_messaging.outbox o ON o.tenant_id=r.tenant_id AND o.message_id='dispatch.'||r.id::text WHERE r.tenant_id=$1::uuid AND r.id=$2")
        .bind(peer.c.tenant.to_string()).bind(fenced).bind(original.epoch().get()).fetch_one(&peer.c.operator).await?;
    assert_eq!(stale, (false, "pending".into(), true, true));
    assert_eq!(
        peer.c
            .audit_count("mdm.business", &fenced.to_string())
            .await?,
        fenced_audit
    );
    assert!(receiver.project_batch(original, vec![()]).await.is_err());
    drop(receiver);
    cold.close().await?;
    peer.close().await?;
    h.close().await
}
