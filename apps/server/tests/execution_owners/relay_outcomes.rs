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
    let standby = Fixture::open(&h.c).await?;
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
            let (owner, kind) =
                if expected == rss_mdm_audit_integration::WriteOutcome::RollbackFailed {
                    (&h.a.script_work, rss_reconcile::ErrorKind::RollbackFailed)
                } else {
                    (
                        &standby.script_work,
                        rss_reconcile::ErrorKind::CommitUnknown,
                    )
                };
            assert_eq!(
                owner
                    .project_batch(h.c.execution(), vec![()])
                    .await?
                    .completed,
                0
            );
            assert_eq!(
                owner.health().relay,
                Some(rss_mdm_recovery_observation::Phase::Failed(kind))
            );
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
    let fresh = Fixture::open(&h.c).await?;
    fresh
        .script_work
        .inject_projection_fault(Fault::CommitUnknownAfterAck)?;
    assert_eq!(
        fresh
            .script_work
            .project_batch(h.c.execution(), vec![()])
            .await?
            .completed,
        0
    );
    command::check_projection_receipt(&h.c, &source, group, true).await?;
    assert!(accepted(&h, id).await?);
    fresh.script_work.verify_relay().await;
    h.a.script_work.verify_relay().await;
    command::check_recovered_projection(
        &h.c,
        id,
        before,
        [
            fresh.script_work.health().relay,
            h.a.script_work.health().relay,
        ],
        fresh
            .script_work
            .project_batch(h.c.execution(), vec![()])
            .await?
            .completed,
    )
    .await?;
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
    let mut state = rss_mdm_task_state::RunState::new(now() + 300, now())?;
    let mut cases = Vec::new();
    for accepted in [true, false] {
        if !accepted {
            state.cancel();
        }
        let id = super::super::retirement::credential_run(&h, &state, false).await?;
        command::queue_run_source(&h.c, "mdm_recovery_tasks.runs", id).await?;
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
