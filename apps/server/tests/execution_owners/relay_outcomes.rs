//! Registered Task Relay: original identities, precise transaction seams and cold reconstruction.
use super::*;
use rss_mdm_recovery_observation::RelayEvidence;
use rss_mdm_script_service::worker::RelayFaultPhase as Phase;
use rss_transactional_messaging::{
    message::*,
    outbox::{OutboxMessage, OutboxWriter, PendingMessage},
    transaction::LocalTxAttempt,
};
use rss_transactional_messaging_postgres::{PgOutboxStore, PgTransactionFault as Fault};

pub(super) fn healthy_partition(h: &Harness) -> Result<PartitionIdentity> {
    Ok(PartitionIdentity::new(
        h.c.tenant,
        script::admission::messaging_domain(),
        PartitionKey::parse(&format!("healthy-{}", h.c.tenant))?,
    ))
}
fn source(h: &Harness, id: &str, key: &str) -> Result<PendingMessage<Vec<u8>>> {
    use rss_contract::{ContractId, ContractVersion, SchemaDigest, Timepoint};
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
                    SchemaDigest::parse(&format!("sha256:{}", "00".repeat(32)))?,
                ),
            ),
            MessageMetadataExtensions::new(
                None,
                Some(PartitionKey::parse(key)?),
                None,
                Default::default(),
            ),
        ),
        b"{}".to_vec(),
    )))
}
/// Reuse a valid admitted run as business baseline; declare its ordered source through the public writer.
pub(super) async fn ordered_sources(h: &Harness, healthy: Uuid) -> Result<(String, String)> {
    let poison = format!("script.poison-{}", Uuid::new_v4());
    let successor = format!("script.blocked-{}", Uuid::new_v4());
    let bad_key = format!("poison-{}", h.c.tenant);
    let good_key = healthy_partition(h)?.key().as_str().to_owned();
    let messages = vec![
        source(h, &poison, &bad_key)?,
        source(h, &successor, &bad_key)?,
        source(h, &format!("script.{healthy}"), &good_key)?,
    ];
    let fingerprint = messages[2].fingerprint().as_bytes().to_vec();
    let mut baseline = command::seed_transaction(&h.c).await?;
    sqlx::query(
        "DELETE FROM rss_transactional_messaging.outbox WHERE tenant_id=$1::uuid AND message_id=$2",
    )
    .bind(h.c.tenant.to_string())
    .bind(format!("script.{healthy}"))
    .execute(&mut *baseline)
    .await?;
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
fn certainty<T, E>(attempt: LocalTxAttempt<T, E>) -> &'static str {
    attempt.fold(
        |_| "committed",
        |_| "not_started",
        |_| "rolled_back",
        |_| "rollback_failed",
        |_| "commit_unknown",
        |_| "fenced",
    )
}
async fn trigger(h: &Harness, id: Uuid, phase: Phase) -> Result<String> {
    let name = format!("relay_fault_{}", id.simple());
    let (table, column, predicate) = match phase {
        Phase::Claim => (
            "rss_transactional_messaging.outbox",
            "status",
            format!("NEW.message_id='script.{id}' AND NEW.status='publishing'"),
        ),
        Phase::Business => (
            "mdm_script.runs",
            "gateway_accepted",
            format!("NEW.id='{id}'::uuid AND NEW.gateway_accepted"),
        ),
        Phase::Settlement => (
            "rss_transactional_messaging.outbox",
            "status",
            format!("NEW.message_id='script.{id}' AND NEW.status='published'"),
        ),
    };
    let sql = format!(
        "CREATE FUNCTION public.{name}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF {predicate} THEN RAISE EXCEPTION 'fixture transaction rejection' USING ERRCODE='23514'; END IF; RETURN NEW; END $$; CREATE TRIGGER {name} BEFORE UPDATE OF {column} ON {table} FOR EACH ROW EXECUTE FUNCTION public.{name}()"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(&h.c.operator)
        .await?;
    Ok(format!(
        "DROP TRIGGER {name} ON {table}; DROP FUNCTION public.{name}()"
    ))
}
async fn observed(
    h: &Harness,
) -> Result<(
    Option<OutboxMessage>,
    Arc<rss_mdm_work_page::relay::Evidence>,
)> {
    Ok(tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Some(observation) = h.a.script_work.take_relay_observation() {
                return observation;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?)
}
async fn dispatched(h: &Harness, id: Uuid) -> Result<(bool, String)> {
    Ok(sqlx::query_as("SELECT r.gateway_accepted,o.status FROM mdm_script.runs r JOIN rss_transactional_messaging.outbox o ON o.tenant_id=r.tenant_id AND o.message_id='script.'||r.id::text WHERE r.tenant_id=$1::uuid AND r.id=$2")
        .bind(h.c.tenant.to_string()).bind(id).fetch_one(&h.c.operator).await?)
}
#[tokio::test]
#[ignore = "T2: registered Task Relay carries claim/business/settlement uncertainty and recovers with new runtimes from original durable receipts"]
async fn registered_relay_preserves_each_transaction_seam() -> Result<()> {
    for (phase, rollback, uncertain) in [
        (Phase::Claim, false, true),
        (Phase::Claim, true, true),
        (Phase::Business, false, true),
        (Phase::Business, true, true),
        (Phase::Settlement, false, true),
        (Phase::Settlement, true, true),
        (Phase::Business, true, false),
    ] {
        let mut h = Harness::open_in("relay_outcomes").await?;
        let announcement = w::TaskClaimRequest::new(
            Uuid::new_v4(),
            vec![w::ExecutorProfile::PowerShell7],
            context(),
        )?;
        h.delivery
            .claim(&h.p, &announcement, &request(&h.c))
            .await?;
        let (_, version) = h.policy("relay-outcome").await?;
        let id = Uuid::new_v4();
        assert!(matches!(
            h.admit(version, id).await?,
            w::PolicyEventDecision::Accepted { .. }
        ));
        let original: Vec<u8> = sqlx::query_scalar(
            "SELECT dispatch_fingerprint FROM mdm_script.runs WHERE tenant_id=$1::uuid AND id=$2",
        )
        .bind(h.c.tenant.to_string())
        .bind(id)
        .fetch_one(&h.c.operator)
        .await?;
        let facts_before = h.c.audit_count("mdm.business", &id.to_string()).await?;
        let cleanup = if rollback {
            Some(trigger(&h, id, phase).await?)
        } else {
            None
        };
        h.a.script_work.probe_relay_attempt(
            phase,
            h.c.execution(),
            MessageId::parse(&format!("script.{id}"))?,
            uncertain.then_some(if rollback {
                Fault::RollbackFailedAfterAck
            } else {
                Fault::CommitUnknownAfterAck
            }),
        );
        let hint = Arc::new(tokio::sync::Notify::new());
        // Only one admitted slot and one source exist until its exact fault is observed.
        // Discovery uses the raw pool; no competing provider transaction can steal this injection.
        let stack = registered_relay(&h, hint.clone(), 1).await?;
        let (message, evidence) = observed(&h).await?;
        if phase == Phase::Claim && rollback {
            assert!(message.is_none());
        } else {
            let message = message.as_ref().expect("original source evidence");
            assert_eq!(message.binding, h.c.execution());
            assert_eq!(message.id.as_str(), format!("script.{id}"));
            assert_eq!(
                message.fingerprint.as_bytes().as_slice(),
                original.as_slice()
            );
        }
        let expected = if !uncertain {
            "rolled_back"
        } else if rollback {
            "rollback_failed"
        } else {
            "commit_unknown"
        };
        match (phase, evidence.as_ref()) {
            (Phase::Claim, RelayEvidence::Claim(failure)) => {
                assert_eq!(certainty(failure.as_attempt()), expected)
            }
            (Phase::Business, RelayEvidence::Delivery(attempt)) => {
                assert_eq!(certainty(attempt.business.as_ref()), expected);
                if uncertain {
                    assert!(attempt.settlement.is_none());
                } else {
                    assert_eq!(
                        certainty(
                            attempt
                                .settlement
                                .as_ref()
                                .expect("transient retry settlement")
                                .as_ref()
                                .as_ref()
                        ),
                        "committed"
                    );
                    assert_eq!(
                        attempt.kind(|e| *e),
                        Some(rss_reconcile::ErrorKind::Transient)
                    );
                }
            }
            (Phase::Settlement, RelayEvidence::Delivery(attempt)) => {
                assert_eq!(certainty(attempt.business.as_ref()), "committed");
                assert_eq!(
                    certainty(
                        attempt
                            .settlement
                            .as_ref()
                            .expect("settlement")
                            .as_ref()
                            .as_ref()
                    ),
                    expected
                );
                assert!(attempt.recovery.is_some());
            }
            _ => anyhow::bail!("fault reached a different relay phase"),
        }
        assert!(stack.shutdown().join().await?.is_clean());
        let (accepted, status) = dispatched(&h, id).await?;
        assert_eq!(
            accepted,
            phase == Phase::Settlement || (phase == Phase::Business && !rollback)
        );
        assert_eq!(
            h.c.audit_count("mdm.business", &id.to_string()).await?,
            facts_before + i64::from(accepted)
        );
        assert_eq!(
            status,
            if (phase == Phase::Claim && rollback) || !uncertain {
                "pending"
            } else if phase == Phase::Settlement && !rollback {
                "published"
            } else {
                "publishing"
            }
        );
        if let Some(cleanup) = cleanup {
            sqlx::raw_sql(sqlx::AssertSqlSafe(cleanup))
                .execute(&h.c.operator)
                .await?;
        }
        // Explicitly expire the old durable lease; reconstruction has no observation authority.
        let mut tx = command::seed_transaction(&h.c).await?;
        sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE tenant_id=$1::uuid AND message_id=$2 AND status='publishing'").bind(h.c.tenant.to_string()).bind(format!("script.{id}")).execute(&mut *tx).await?;
        tx.commit().await?;
        let fresh = Fixture::open(&h.c).await?;
        assert!(!Arc::ptr_eq(
            &h.a.resources.storage.runtime,
            &fresh.resources.storage.runtime
        ));
        let old = std::mem::replace(&mut h.a, fresh);
        let (audit, transport) = delivery(&h.c, &h.a).await?;
        h.audit = audit;
        h.delivery = transport;
        let stack = registered_relay(&h, hint, 1).await?;
        tokio::time::timeout(Duration::from_secs(15), async {
            while dispatched(&h, id).await? != (true, "published".into()) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        assert!(stack.shutdown().join().await?.is_clean());
        let after: Vec<u8> = sqlx::query_scalar(
            "SELECT dispatch_fingerprint FROM mdm_script.runs WHERE tenant_id=$1::uuid AND id=$2",
        )
        .bind(h.c.tenant.to_string())
        .bind(id)
        .fetch_one(&h.c.operator)
        .await?;
        assert_eq!(after, original);
        if phase == Phase::Settlement && rollback {
            let fresh = std::mem::replace(&mut h.a, old);
            let (audit, transport) = delivery(&h.c, &h.a).await?;
            h.audit = audit;
            h.delivery = transport;
            assert!(matches!(
                h.a.script_work.health().relay,
                Some(rss_mdm_recovery_observation::Phase::Failed(_))
            ));
            let observer = registered_relay(&h, Arc::new(tokio::sync::Notify::new()), 1).await?;
            tokio::time::timeout(Duration::from_secs(15), async {
                while h.a.script_work.health().relay
                    != Some(rss_mdm_recovery_observation::Phase::Healthy)
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await?;
            assert!(observer.shutdown().join().await?.is_clean());
            fresh.close().await?;
        } else {
            old.close().await?;
        }

        assert_eq!(
            h.c.audit_count("mdm.business", &id.to_string()).await?,
            facts_before + 1,
            "reconstruction must reuse the original business receipt without another audit effect"
        );
        h.close().await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "T2: the registered owner resolves the original unknown DeadLetter settlement even when the business id is invalid"]
async fn registered_relay_resolves_unknown_dead_letter_without_business_receipt() -> Result<()> {
    let h = Harness::open_in("relay_dead_letter").await?;
    let id = format!("script.invalid-{}", Uuid::new_v4());
    // Discovery is owned by real business runs. Its source stays behind the invalid
    // ordered head so this binding remains discoverable after the head dead-letters.
    let (_, version) = h.policy("dead-letter-anchor").await?;
    let anchor = h.run(version, "dead-letter-anchor", now() + 300).await?;
    append(
        &h,
        vec![
            source(&h, &id, "isolated")?,
            source(&h, &format!("script.{anchor}"), "isolated")?,
        ],
    )
    .await?;
    h.a.script_work.probe_relay_attempt(
        Phase::Settlement,
        h.c.execution(),
        MessageId::parse(&id)?,
        Some(Fault::CommitUnknownAfterAck),
    );
    let stack = registered_relay(&h, Arc::new(tokio::sync::Notify::new()), 1).await?;
    let (message, evidence) = observed(&h).await?;
    assert_eq!(message.unwrap().id.as_str(), id);
    let RelayEvidence::Delivery(attempt) = evidence.as_ref() else {
        anyhow::bail!("expected source settlement");
    };
    assert_eq!(certainty(attempt.business.as_ref()), "not_started");
    assert_eq!(
        certainty(attempt.settlement.as_ref().unwrap().as_ref().as_ref()),
        "commit_unknown"
    );
    tokio::time::timeout(Duration::from_secs(15), async {
        while h.a.script_work.health().relay
            != Some(rss_mdm_recovery_observation::Phase::Failed(
                rss_reconcile::ErrorKind::Permanent,
            ))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    assert!(h.a.script_work.relay_readbacks() > 0);
    assert!(
        h.a.script_work.relay_check().is_none(),
        "confirmed dead letter no longer occupies the readback queue"
    );
    let state: String = sqlx::query_scalar("SELECT status FROM rss_transactional_messaging.outbox WHERE tenant_id=$1::uuid AND message_id=$2").bind(h.c.tenant.to_string()).bind(id).fetch_one(&h.c.operator).await?;
    assert_eq!(state, "dead_letter");
    let business: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mdm_script.runs WHERE tenant_id=$1::uuid")
            .bind(h.c.tenant.to_string())
            .fetch_one(&h.c.operator)
            .await?;
    assert_eq!(business, 1, "only the preexisting discovery anchor remains");
    assert_eq!(dispatched(&h, anchor).await?.1, "pending");
    assert!(stack.shutdown().join().await?.is_clean());
    h.close().await
}
