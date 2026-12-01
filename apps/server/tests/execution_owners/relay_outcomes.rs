//! Registered Task Relay: original identities, precise transaction seams and cold reconstruction.
use super::*;
use rss_transactional_messaging::{
    message::*,
    outbox::{OutboxWriter, PendingMessage},
};
use rss_transactional_messaging_postgres::{PgOutboxStore, PgTransactionFault as Fault};

pub(super) fn healthy_partition(h: &Harness) -> Result<PartitionIdentity> {
    Ok(PartitionIdentity::new(
        h.c.tenant,
        script::admission::messaging_domain(),
        PartitionKey::parse(&format!("healthy-{}", h.c.tenant))?,
    ))
}
fn source(h: &Harness, id: &str, key: &str, payload: Vec<u8>) -> Result<PendingMessage<Vec<u8>>> {
    use rss_contract::{ContractId, ContractVersion, SchemaDigest, Timepoint};
    use sha2::{Digest, Sha256};
    Ok(PendingMessage::new(MessageEnvelope::new(
        MessageId::parse(id)?,
        MessageMetadata::new(
            AuthoredMessageMetadata::new(
                h.c.tenant,
                Timepoint::try_from(now())?,
                script::admission::messaging_domain(),
                MessageRoute::parse("agent.script")?,
                ContractIdentity::new(
                    ContractId::parse("mdm.script-dispatch")?,
                    ContractVersion::from_static_major(1),
                    SchemaDigest::parse(&format!(
                        "sha256:{:x}",
                        Sha256::digest(include_bytes!(
                            "../../../../crates/script-service/src/dispatch-v1.json"
                        ))
                    ))?,
                ),
            ),
            MessageMetadataExtensions::new(
                None,
                Some(PartitionKey::parse(key)?),
                None,
                Default::default(),
            ),
        ),
        payload,
    )))
}
/// Reuse a valid admitted run as business baseline; declare its ordered source through the public writer.
pub(super) async fn ordered_sources(h: &Harness, healthy: Uuid) -> Result<(String, String)> {
    let poison = format!("script.poison-{}", Uuid::new_v4());
    let successor = format!("script.blocked-{}", Uuid::new_v4());
    let bad_key = format!("poison-{}", h.c.tenant);
    let good_key = healthy_partition(h)?.key().as_str().to_owned();
    let mut baseline = command::seed_transaction(&h.c).await?;
    let payload: Vec<u8> = sqlx::query_scalar("DELETE FROM rss_transactional_messaging.outbox WHERE tenant_id=$1::uuid AND message_id=$2 AND status='pending' RETURNING payload")
        .bind(h.c.tenant.to_string()).bind(format!("script.{healthy}")).fetch_one(&mut *baseline).await?;
    let messages = vec![
        source(h, &poison, &bad_key, vec![])?,
        source(h, &successor, &bad_key, vec![])?,
        source(h, &format!("script.{healthy}"), &good_key, payload)?,
    ];
    let fingerprint = messages[2].fingerprint().as_bytes().to_vec();
    sqlx::query(
        "UPDATE mdm_script.runs SET dispatch_fingerprint=$3 WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(h.c.tenant.to_string())
    .bind(healthy)
    .bind(fingerprint)
    .execute(&mut *baseline)
    .await?;
    baseline.commit().await?;
    append(h, messages).await?;
    Ok((poison, successor))
}
async fn append(h: &Harness, messages: Vec<PendingMessage<Vec<u8>>>) -> Result<()> {
    let runtime = &h.a.resources.storage.runtime;
    let store = PgOutboxStore::<()>::new(
        runtime.clone(),
        script::admission::messaging_domain(),
        rss_transactional_messaging::policy::DeliveryBudget::new(
            Duration::from_secs(60),
            Duration::from_secs(6),
            Duration::from_secs(6),
            Duration::from_secs(6),
        )?,
    )?;
    runtime
        .local_tx_with_context(
            h.c.execution(),
            script::transaction::deadline(),
            (&store, Some(messages)),
            |(store, messages), tx| {
                Box::pin(async move {
                    let messages = messages.take().expect("one source preparation");
                    let partitions: Vec<_> = messages
                        .iter()
                        .filter_map(|m| m.partition().cloned())
                        .collect();
                    tx.prepare_outbox_partitions(&partitions).await?;
                    for message in messages {
                        store
                            .writer()
                            .append(tx, message)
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
async fn admitted(profile: &str) -> Result<(Harness, Uuid)> {
    let h = Harness::open_in(profile).await?;
    let announcement = w::TaskClaimRequest::new(
        Uuid::new_v4(),
        vec![w::ExecutorProfile::PowerShell7],
        context(),
    )?;
    h.delivery
        .claim(&h.p, &announcement, &request(&h.c))
        .await?;
    let (_, version) = h.policy("projection-outcome").await?;
    let id = Uuid::new_v4();
    assert!(matches!(
        h.admit(version, id).await?,
        w::PolicyEventDecision::Accepted { .. }
    ));
    Ok((h, id))
}

#[tokio::test]
#[ignore = "T2: Script projection recovers the original uncertain transaction across host restart"]
async fn script_projection_recovers_original_outcome() -> Result<()> {
    let (h, id) = admitted("relay_outcomes").await?;
    let source = format!("script.{id}");
    let group = "mdm.script.dispatch";
    let before = h.c.audit_count("mdm.business", &id.to_string()).await?;
    let standby = Fixture::open(&h.c)
        .await
        .map_err(|e| anyhow::anyhow!("open fresh fault fixture: {e:#}"))?;
    // Install both host resource graphs before the fault fixture places a trigger on Audit.
    // The readiness probe on fresh Audit stores must see the real installation.
    let launches = std::cell::RefCell::new(std::collections::VecDeque::from([
        prepare_relay(&h.c, &h.a, Arc::default(), 1, None).await?,
        prepare_relay(&h.c, &standby, Arc::default(), 1, None).await?,
    ]));
    command::check_uncommitted_with(
        &h.c,
        &format!("script:{id}:dispatch"),
        |fault| {
            let owner = if matches!(fault, Fault::CommitPending) {
                &standby.script_work
            } else {
                &h.a.script_work
            };
            Ok(owner.inject_projection_fault(fault)?)
        },
        async |expected| {
            let (fixture, kind) =
                if expected == rss_mdm_audit_integration::WriteOutcome::RollbackFailed {
                    (&h.a, rss_reconcile::ErrorKind::RollbackFailed)
                } else {
                    (&standby, rss_reconcile::ErrorKind::CommitUnknown)
                };
            let stack = launches
                .borrow_mut()
                .pop_front()
                .expect("one fresh registered host per injected outcome")(
            )?;
            let seen = tokio::time::timeout(Duration::from_secs(15), async {
                while fixture.script_work.health().relay
                    != Some(rss_mdm_recovery_observation::Phase::Failed(kind))
                {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await;
            assert!(stack.shutdown().join().await?.is_clean());
            seen?;
            command::check_projection_receipt(&h.c, &source, group, false).await?;
            assert!(!accepted(&h, id).await?);
            assert_eq!(
                h.c.audit_count("mdm.business", &id.to_string()).await?,
                before
            );
            command::expire_projection_leases(&h.c, &source, group).await
        },
    )
    .await?;
    standby.close().await?;
    let fresh = Fixture::open(&h.c)
        .await
        .map_err(|e| anyhow::anyhow!("open fresh fault fixture: {e:#}"))?;
    fresh
        .script_work
        .inject_projection_fault(Fault::CommitUnknownAfterAck)?;
    // Step the original registered owner once. The next discovery page performs readback,
    // so run that page only after observing the persisted-but-unacknowledged transaction.
    assert_eq!(
        fresh
            .script_work
            .project_batch(h.c.execution(), vec![()])
            .await?
            .completed,
        0
    );
    assert_eq!(
        fresh.script_work.health().relay,
        Some(rss_mdm_recovery_observation::Phase::Failed(
            rss_reconcile::ErrorKind::CommitUnknown
        ))
    );
    command::check_owner_projection(&h.c, "mdm_script.runs", id, group, true, before).await?;
    let stack = start_relay(&h.c, &fresh, Arc::default(), 1, None).await?;
    tokio::time::timeout(Duration::from_secs(15), async {
        while fresh.script_work.health().relay != Some(rss_mdm_recovery_observation::Phase::Healthy)
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await?;
    assert!(stack.shutdown().join().await?.is_clean());
    command::check_owner_projection(&h.c, "mdm_script.runs", id, group, true, before).await?;
    fresh.close().await?;
    h.close().await
}

async fn accepted(h: &Harness, id: Uuid) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT gateway_accepted FROM mdm_script.runs WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(h.c.tenant.to_string())
    .bind(id)
    .fetch_one(&h.c.operator)
    .await?)
}

#[tokio::test]
#[ignore = "T2: registered Script projection pairs a confirmed cancellation with the original dead letter"]
async fn registered_script_projection_isolates_cancelled_run() -> Result<()> {
    let (h, id) = admitted("relay_dead_letter").await?;
    let mut tx = command::seed_transaction(&h.c).await?;
    sqlx::query("UPDATE mdm_script.runs SET state=jsonb_set(state,'{cancellation}',to_jsonb('confirmed'::text)) WHERE tenant_id=$1::uuid AND id=$2")
        .bind(h.c.tenant.to_string()).bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    let collection = accept_collection(&h).await?;
    let mut tx = command::seed_transaction(&h.c).await?;
    sqlx::query("UPDATE mdm_inventory.collection_tasks SET agent_state=jsonb_set(agent_state,'{cancellation}',to_jsonb('confirmed'::text)) WHERE tenant_id=$1::uuid AND id=$2 AND channel='agent'")
        .bind(h.c.tenant.to_string()).bind(collection).execute(&mut *tx).await?;
    tx.commit().await?;
    let mut cases = Vec::new();
    for (table, id, prefix, group) in [
        ("mdm_script.runs", id, "script", "mdm.script.dispatch"),
        (
            "mdm_inventory.collection_tasks",
            collection,
            "collection",
            "mdm.collection.dispatch",
        ),
    ] {
        cases.push((
            table,
            id,
            prefix,
            group,
            h.c.audit_count("mdm.business", &id.to_string()).await?,
        ));
    }
    let stack = registered_relay(&h, Arc::default(), 2).await?;
    for (table, id, prefix, group, audit) in cases {
        command::wait_for_run_projection(&h.c, table, id, prefix, group, false).await?;
        command::check_owner_projection(&h.c, table, id, group, false, audit).await?;
    }
    assert!(stack.shutdown().join().await?.is_clean());
    h.close().await
}

#[tokio::test]
#[ignore = "T2: registered MDM credential projection accepts original Agent work and isolates cancellation"]
async fn mdm_credential_originals() -> Result<()> {
    let h = Harness::with_capabilities("shared", &[w::Capability::CredentialsWindowsV1]).await?;
    let assembly = agent_credentials(&h.c, &h.a).await?;
    let r = &h.a.resources;
    let owner = rss_mdm_recovery_credentials::tasks::Transactions::bind(
        rss_mdm_install_support::StorageProfile::Mdm,
        r.storage.runtime.clone(),
        h.c.execution(),
        h.audit.clone(),
        assembly.materials[0].clone(),
    )
    .await?;
    let mut cases = Vec::new();
    for accepted in [true, false] {
        let id = Uuid::new_v4();
        let version = super::super::retirement::credential_policy(&h).await?;
        command::admit_credential(
            &h.c,
            &r.storage.runtime,
            &h.audit,
            &owner,
            version,
            *h.p.device(),
            id,
        )
        .await?;
        if !accepted {
            let mut tx = command::seed_transaction(&h.c).await?;
            sqlx::query("UPDATE mdm_recovery_tasks.runs SET state=jsonb_set(state,'{cancellation}',to_jsonb('confirmed'::text)) WHERE tenant_id=$1::uuid AND id=$2").bind(h.c.tenant.to_string()).bind(id).execute(&mut *tx).await?;
            tx.commit().await?;
        }
        cases.push((
            id,
            accepted,
            h.c.audit_count("mdm.business", &id.to_string()).await?,
        ));
    }
    let stack = registered_relay(&h, Arc::default(), 2).await?;
    for (id, accepted, audit) in cases {
        command::wait_for_run_projection(
            &h.c,
            "mdm_recovery_tasks.runs",
            id,
            "credential",
            "mdm.recovery.credentials.dispatch",
            accepted,
        )
        .await?;
        command::check_owner_projection(
            &h.c,
            "mdm_recovery_tasks.runs",
            id,
            "mdm.recovery.credentials.dispatch",
            accepted,
            audit,
        )
        .await?;
    }
    assert!(stack.shutdown().join().await?.is_clean());
    h.close().await
}

#[tokio::test]
#[ignore = "T2: the frozen task binds device and policy version independently of a valid message fingerprint"]
async fn registered_agent_projection_checks_frozen_coordinates() -> Result<()> {
    let (h, id) = admitted("agent_coordinates").await?;
    let peer = Harness::open_in("agent_coordinates").await?;
    let announcement = w::TaskClaimRequest::new(
        Uuid::new_v4(),
        vec![w::ExecutorProfile::PowerShell7],
        context(),
    )?;
    peer.delivery
        .claim(&peer.p, &announcement, &request(&peer.c))
        .await?;
    let (_, version) = peer.policy("same-id-in-peer").await?;
    assert!(matches!(
        peer.admit(version, id).await?,
        w::PolicyEventDecision::Accepted { .. }
    ));
    let (_, other_version) = h.policy("different-policy").await?;
    let second = Uuid::new_v4();
    assert!(matches!(
        h.admit(other_version, second).await?,
        w::PolicyEventDecision::Accepted { .. }
    ));
    for (run, field) in [(id, "device"), (second, "policyVersion")] {
        let mut setup = command::seed_transaction(&h.c).await?;
        let name = format!("script.{run}");
        let payload:Vec<u8>=sqlx::query_scalar("DELETE FROM rss_transactional_messaging.outbox WHERE tenant_id=$1::uuid AND message_id=$2 AND status='pending' RETURNING payload").bind(h.c.tenant.to_string()).bind(&name).fetch_one(&mut *setup).await?;
        let mut body: Value = serde_json::from_slice(&payload)?;
        body[field] = json!(Uuid::new_v4());
        let message = source(
            &h,
            &name,
            &format!("invalid-{run}"),
            serde_json::to_vec(&body)?,
        )?;
        sqlx::query(
            "UPDATE mdm_script.runs SET dispatch_fingerprint=$3 WHERE tenant_id=$1::uuid AND id=$2",
        )
        .bind(h.c.tenant.to_string())
        .bind(run)
        .bind(message.fingerprint().as_bytes().as_slice())
        .execute(&mut *setup)
        .await?;
        setup.commit().await?;
        append(&h, vec![message]).await?;
    }
    let stack = registered_relay(&h, Arc::default(), 4).await?;
    command::wait_for_run_projection(
        &peer.c,
        "mdm_script.runs",
        id,
        "script",
        "mdm.script.dispatch",
        true,
    )
    .await?;
    for run in [id, second] {
        let source = format!("script.{run}");
        command::await_source(&h.c, &source, "mdm.script.dispatch").await?;
        let unchanged:bool=sqlx::query_scalar("SELECT NOT r.gateway_accepted AND i.disposition='rejected_invariant' AND o.status='dead_letter' AND i.fingerprint=o.fingerprint AND o.fingerprint=r.dispatch_fingerprint AND r.state->>'execution'='not_started' FROM mdm_script.runs r JOIN rss_transactional_messaging.outbox o ON o.tenant_id=r.tenant_id AND o.message_id=$3 JOIN rss_transactional_messaging.inbox i ON (i.tenant_id,i.consumer_group,i.message_id)=(o.tenant_id,o.projected_group,o.message_id) WHERE r.tenant_id=$1::uuid AND r.id=$2")
            .bind(h.c.tenant.to_string()).bind(run).bind(source).fetch_one(&h.c.operator).await?;
        assert!(unchanged);
    }
    assert!(stack.shutdown().join().await?.is_clean());
    verify_command_tenant_policy(&h).await?;
    peer.close().await?;
    h.close().await
}

async fn verify_command_tenant_policy(h: &Harness) -> Result<()> {
    let r = &h.a.resources;
    for table in [
        "rss_da.access_runs",
        "rss_da.credential_runs",
        "mdm_recovery_tasks.runs",
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE POLICY t2_extra_select ON {table} FOR SELECT TO mdm_command_runtime USING(false)"))).execute(&h.c.operator).await?;
        let rejected = if table == "rss_da.access_runs" {
            Box::pin(crate::assembly::access_execution::assemble(
                r.storage.discovery_pool.clone(),
                r.storage.runtime.clone(),
                h.c.execution(),
                r.storage.audit.clone(),
                r.protection.clone(),
                None,
                r.storage.reconcile.clone(),
                r.storage.worker_budget.clone(),
                true,
            ))
            .await
            .is_err()
        } else {
            Box::pin(agent_credentials(&h.c, &h.a)).await.is_err()
        };
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DROP POLICY t2_extra_select ON {table}"
        )))
        .execute(&h.c.operator)
        .await?;
        anyhow::ensure!(
            rejected,
            "{table} admitted an unexpected effective permissive policy"
        );
    }
    Box::pin(agent_credentials(&h.c, &h.a)).await?;
    Ok(())
}
