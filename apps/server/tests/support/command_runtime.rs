//! Shared host resources and signing materials; tests compose their concrete owners locally.
use super::authority_t2_support::Context;
use crate::assembly::host_storage::Storage;
use anyhow::Result;
use serde_json::json;
use std::{sync::Arc, time::Duration};
pub struct Prepared {
    pub(crate) background: crate::background::Compiled,
    pub config: crate::config::Config,
    pub storage: Storage,
    pub protection: Arc<rss_mdm_native_protection::Protector>,
    pub signing: Arc<rss_mdm_task_trust::Signing>,
    pub channels: Arc<crate::channel_status::Channels>,
    pub source: Arc<rss_mdm_scope_service::channels::ChannelTargets>,
    pub sessions: Arc<rss_mdm_authorization_service::session::SessionAuthority>,
    lifecycle: rss_runtime::ShutdownStack,
}
impl Prepared {
    pub async fn open(c: &Context, configure: fn(&mut serde_json::Value)) -> Result<Self> {
        let mut config: serde_json::Value =
            serde_json::from_str(include_str!("../../../../fixtures/mdm-config.example.json"))?;
        let management: uuid::Uuid =
            sqlx::query_scalar("SELECT management_tenant_id FROM public.mdm_installation")
                .fetch_one(&c.operator)
                .await?;
        config["identity"]["management_tenant"] = json!(management);
        config["identity"]["instance_id"] = json!(c.inputs.installation.instance_id);
        config["identity"]["database"] =
            serde_json::to_value(c.inputs.database(&c.profile, "mdm_identity_runtime"))?;
        config["access_database"] =
            serde_json::to_value(c.inputs.database(&c.profile, "mdm_access"))?;
        config["device_access"]["database"] =
            serde_json::to_value(c.inputs.database(&c.profile, "da_access"))?;
        config["command_database"] =
            serde_json::to_value(c.inputs.database(&c.profile, "mdm_command_runtime"))?;
        config["storage_binding"] = json!({"target":c.inputs.installation.target,"lineage":c.inputs.installation.lineage,"epoch":1});
        config["native_protocols"] = json!({});
        config["device_pki"] = json!([]);
        config["agent_pki"] = json!({"mode":"disabled"});
        config["content"] = serde_json::Value::Null;
        config["recovery_credentials"] = serde_json::Value::Null;
        configure(&mut config);

        let config: crate::config::Config = serde_json::from_value(config)?;
        let background = config.background.compile(&config)?;
        let protection = super::device_material_support::protection(c)?;
        let channels = Arc::new(crate::channel_status::Channels::new(
            &config,
            protection.clone(),
        ));
        let (signing, _) =
            crate::assembly::task_trust::signing(protection.clone(), c.audit.clone())?;
        let mut lifecycle = rss_runtime::ShutdownStack::try_new(
            rss_runtime::TotalDrainBudget::new(Duration::from_secs(20))?,
            Arc::new(crate::lifecycle::RuntimeTimer),
        )?;
        let mut startup = lifecycle.startup()?;
        let storage = Storage::open(
            &config,
            c.database.archive_pool(),
            &background,
            c.audit.clone(),
            &protection,
            |resource| startup.stage_resource(resource),
        )
        .await;
        startup.commit().finish();
        let storage = match storage {
            Ok(storage) => storage,
            Err(error) => {
                let receipt = lifecycle.shutdown().join().await?;
                anyhow::ensure!(
                    receipt.is_clean(),
                    "command resource cleanup failed after {error}"
                );
                return Err(error.into());
            }
        };
        Ok(Self {
            background,
            config,
            storage,
            protection,
            signing,
            channels,
            source: Arc::new(rss_mdm_scope_service::channels::ChannelTargets::new(
                rss_mdm_install_support::StorageProfile::Mdm,
                Some(Arc::new(rss_mdm_device_service::planning::PlanningObjects)),
            )),
            sessions: Arc::new(
                rss_mdm_authorization_service::session::SessionAuthority::new(c.authority.clone()),
            ),
            lifecycle,
        })
    }
    /// Failed domain composition still drains every acquired host resource.
    pub async fn finish<T>(self, result: Result<T>) -> Result<(Self, T)> {
        match result {
            Ok(value) => Ok((self, value)),
            Err(error) => {
                self.close().await?;
                Err(error)
            }
        }
    }
    pub async fn close(self) -> Result<()> {
        let receipt = self.lifecycle.shutdown().join().await?;
        anyhow::ensure!(receipt.is_clean(), "command resource cleanup failed");
        Ok(())
    }
}

/// Triggers and security-definer functions require the same tenant coordinate as production.
pub async fn seed_transaction(c: &Context) -> Result<sqlx::Transaction<'static, sqlx::Postgres>> {
    let mut tx = c.operator.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true),set_config('rss.execution_epoch',$2,true),set_config('rss.storage_target',$3,true),set_config('rss.storage_lineage',$4,true)")
        .bind(c.tenant.to_string()).bind(c.execution().epoch().get().to_string()).bind(c.execution().storage().target().iter().map(|b|format!("{b:02x}")).collect::<String>()).bind(c.execution().storage().lineage().iter().map(|b|format!("{b:02x}")).collect::<String>())
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

pub(crate) async fn recovery_fact(
    c: &Context,
    id: uuid::Uuid,
    version: i64,
) -> Result<Option<serde_json::Value>> {
    use sha2::{Digest, Sha256};
    let event_id = format!(
        "e-{:x}",
        Sha256::digest(format!("command:{id}:recover:{version}"))
    );
    let bytes: Option<Vec<u8>> = sqlx::query_scalar("SELECT canonical FROM rss_audit.records WHERE tenant_id=$1::uuid AND source_id='mdm.business' AND event_id=$2")
        .bind(c.tenant.to_string()).bind(event_id).fetch_optional(&c.operator).await?;
    bytes
        .map(|bytes| {
            let event = rss_audit_core::decode_untrusted(&bytes)?;
            Ok(serde_json::from_slice(
                event.event().context().payload().as_bytes(),
            )?)
        })
        .transpose()
}

/// The first append fails after inserting the fact. The second reaches the commit boundary.
/// PostgreSQL sequence values survive both rollbacks and identify the exact attempted fact.
pub(crate) async fn check_uncommitted_command(
    c: &Context,
    runtime: &rss_transactional_messaging_postgres::PgRuntime,
    event_key: &str,
    exercise: impl AsyncFn(rss_mdm_audit_integration::WriteOutcome) -> Result<()>,
) -> Result<()> {
    check_uncommitted_with(
        c,
        event_key,
        |fault| {
            runtime.inject_next_transaction_fault(fault);
            Ok(())
        },
        exercise,
    )
    .await
}

pub(crate) async fn check_uncommitted_with(
    c: &Context,
    event_key: &str,
    inject: impl Fn(rss_transactional_messaging_postgres::PgTransactionFault) -> Result<()>,
    exercise: impl AsyncFn(rss_mdm_audit_integration::WriteOutcome) -> Result<()>,
) -> Result<()> {
    use rss_mdm_audit_integration::WriteOutcome;
    use rss_transactional_messaging_postgres::PgTransactionFault;
    use sha2::{Digest, Sha256};
    let event = format!("e-{:x}", Sha256::digest(event_key.as_bytes()));
    let probe = format!("t2_command_{}", uuid::Uuid::new_v4().simple());
    let install = format!(
        "CREATE SEQUENCE public.{probe};
         GRANT USAGE ON SEQUENCE public.{probe} TO mdm_audit_owner;
         CREATE FUNCTION public.{probe}() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             IF nextval('public.{probe}') = 1 THEN RAISE EXCEPTION 'test audit failure'; END IF;
             RETURN NEW;
         END; $$;
         CREATE TRIGGER {probe} AFTER INSERT ON rss_audit.records FOR EACH ROW
         WHEN (NEW.tenant_id='{}'::uuid AND NEW.source_id='mdm.business' AND NEW.event_id='{event}')
         EXECUTE FUNCTION public.{probe}()",
        c.tenant
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(install))
        .execute(&c.operator)
        .await?;
    let checked = async {
        for (attempt, fault, outcome) in [
            (
                1,
                PgTransactionFault::RollbackFailedAfterAck,
                WriteOutcome::RollbackFailed,
            ),
            (2, PgTransactionFault::CommitPending, WriteOutcome::Unknown),
        ] {
            inject(fault)?;
            exercise(outcome).await?;
            let witnessed: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM public.{probe}"
            )))
            .fetch_one(&c.operator)
            .await?;
            anyhow::ensure!(
                witnessed == attempt,
                "expected {attempt} audit appends, found {witnessed}"
            );
        }
        Ok(())
    }
    .await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP TRIGGER {probe} ON rss_audit.records; DROP FUNCTION public.{probe}(); DROP SEQUENCE public.{probe}"
    ))).execute(&c.operator).await?;
    checked
}

pub(crate) async fn check_projection_receipt(
    c: &Context,
    id: &str,
    group: &str,
    committed: bool,
) -> Result<()> {
    let (source, inbox, paired): (String, Option<String>, bool) = sqlx::query_as(
        "SELECT o.status,i.disposition,coalesce(i.fingerprint=o.fingerprint AND o.projected_group=i.consumer_group,false)
         FROM rss_transactional_messaging.outbox o LEFT JOIN rss_transactional_messaging.inbox i
         ON (o.tenant_id,o.message_id)=(i.tenant_id,i.message_id) AND i.consumer_group=$3
         WHERE o.tenant_id=$1::uuid AND o.message_id=$2")
        .bind(c.tenant.to_string()).bind(id).bind(group).fetch_one(&c.operator).await?;
    if committed {
        anyhow::ensure!(
            source == "published" && inbox.as_deref() == Some("succeeded") && paired,
            "{id}: {source} {inbox:?} {paired}"
        );
    } else {
        anyhow::ensure!(
            source == "publishing" && inbox.is_none() && !paired,
            "{id}: {source} {inbox:?} {paired}"
        );
    }
    Ok(())
}
/// A confirmed cancellation before projection must leave the command undispatched.
pub(crate) async fn cancel_queued(c: &Context, id: uuid::Uuid) -> Result<()> {
    let mut tx = seed_transaction(c).await?;
    let changed = sqlx::query("UPDATE rss_device_command.commands SET status='cancelled', terminal_at=queued_at+1, version=version+1 WHERE tenant_id=$1::uuid AND command_id=$2 AND status='queued' AND dispatched_at IS NULL")
        .bind(c.tenant.to_string()).bind(id.to_string()).execute(&mut *tx).await?;
    anyhow::ensure!(changed.rows_affected() == 1, "missing queued command {id}");
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn remove_queued_command(c: &Context, id: uuid::Uuid) -> Result<()> {
    let mut tx = seed_transaction(c).await?;
    // Preserve the owner row and original dispatch while injecting a missing command.
    sqlx::query("SET LOCAL session_replication_role=replica")
        .execute(&mut *tx)
        .await?;
    let removed = sqlx::query("DELETE FROM rss_device_command.commands WHERE tenant_id=$1::uuid AND command_id=$2 AND status='queued'")
        .bind(c.tenant.to_string()).bind(id.to_string()).execute(&mut *tx).await?;
    anyhow::ensure!(removed.rows_affected() == 1, "missing queued fixture {id}");
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn check_invariant_projection(
    c: &Context,
    table: &'static str,
    id: uuid::Uuid,
    group: &str,
    audit_before: i64,
) -> Result<()> {
    let paired:bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT NOT r.gateway_accepted AND r.dispatch_fingerprint=i.fingerprint AND i.fingerprint=o.fingerprint
        AND o.status='dead_letter' AND o.projected_group=i.consumer_group AND o.claim_epoch=r.expected_epoch AND i.claim_epoch=r.expected_epoch
        AND i.disposition='rejected_invariant' AND d.reason=i.disposition AND d.fingerprint=i.fingerprint AND d.capsule IS NOT NULL
        FROM {table} r JOIN rss_transactional_messaging.outbox o ON o.tenant_id=r.tenant_id AND o.message_id='dispatch.'||r.id::text
        JOIN rss_transactional_messaging.inbox i ON (i.tenant_id,i.message_id)=(o.tenant_id,o.message_id)
        JOIN rss_transactional_messaging.consumer_dead_letter d ON (d.tenant_id,d.message_id,d.consumer_group)=(i.tenant_id,i.message_id,i.consumer_group)
        WHERE r.tenant_id=$1::uuid AND r.id=$2 AND i.consumer_group=$3")))
        .bind(c.tenant.to_string()).bind(id).bind(group).fetch_one(&c.operator).await?;
    anyhow::ensure!(paired, "invariant rejection for original {id}");
    assert_eq!(
        c.audit_count("mdm.business", &id.to_string()).await?,
        audit_before
    );
    Ok(())
}

pub(crate) async fn await_projection(c: &Context, id: uuid::Uuid, group: &str) -> Result<()> {
    let source = format!("dispatch.{id}");
    await_source(c, &source, group).await
}

pub(crate) async fn await_source(c: &Context, source: &str, group: &str) -> Result<()> {
    let wait = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            let settled: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM rss_transactional_messaging.inbox WHERE tenant_id=$1::uuid AND message_id=$2 AND consumer_group=$3 AND disposition IS NOT NULL)")
                .bind(c.tenant.to_string()).bind(source).bind(group).fetch_one(&c.operator).await?;
            if settled { return Ok::<_, sqlx::Error>(()); }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }).await;
    if wait.is_err() {
        let state: (String, i32) = sqlx::query_as("SELECT status,retry_count FROM rss_transactional_messaging.outbox WHERE tenant_id=$1::uuid AND message_id=$2")
            .bind(c.tenant.to_string()).bind(source).fetch_one(&c.operator).await?;
        anyhow::bail!("timed out waiting for {group} on {source}, source state {state:?}");
    }
    wait??;
    Ok(())
}

pub(crate) async fn check_owner_projection(
    c: &Context,
    table: &'static str,
    id: uuid::Uuid,
    group: &str,
    accepted: bool,
    audit_before: i64,
) -> Result<()> {
    let prefix = match table {
        "mdm_registration_tasks.runs" => "enrollment",
        "mdm_script.runs" => "script",
        "mdm_inventory.collection_tasks" => "collection",
        "rss_da.access_runs" => "access",
        "mdm_recovery_tasks.runs" | "rss_da.credential_runs" => "credential",
        _ => "dispatch",
    };
    let run = prefix != "dispatch";
    let source = format!("{prefix}.{id}");
    let (gate, paired): (bool,bool) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT r.gateway_accepted, r.dispatch_fingerprint=i.fingerprint AND i.fingerprint=o.fingerprint
         AND o.projected_group=i.consumer_group AND o.claim_epoch=r.expected_epoch AND i.claim_epoch=r.expected_epoch
         FROM {table} r JOIN rss_transactional_messaging.outbox o ON o.tenant_id=r.tenant_id AND o.message_id=$3
         JOIN rss_transactional_messaging.inbox i ON (i.tenant_id,i.message_id)=(o.tenant_id,o.message_id)
         WHERE r.tenant_id=$1::uuid AND r.id=$2 AND i.consumer_group=$4")))
        .bind(c.tenant.to_string()).bind(id).bind(&source).bind(group).fetch_one(&c.operator).await?;
    assert_eq!((gate, paired), (accepted, true));
    if accepted {
        check_projection_receipt(c, &source, group, true).await?;
    } else {
        let captured: bool = sqlx::query_scalar("SELECT o.status='dead_letter' AND i.disposition='rejected_permanent'
            AND d.reason=i.disposition AND d.fingerprint=i.fingerprint AND d.capsule IS NOT NULL
            FROM rss_transactional_messaging.outbox o JOIN rss_transactional_messaging.inbox i USING(tenant_id,message_id)
            JOIN rss_transactional_messaging.consumer_dead_letter d USING(tenant_id,message_id,consumer_group)
            WHERE o.tenant_id=$1::uuid AND o.message_id=$2 AND i.consumer_group=$3")
            .bind(c.tenant.to_string()).bind(&source).bind(group).fetch_one(&c.operator).await?;
        assert!(captured, "permanent rejection {source}");
    }
    let dispatch: Option<bool> = sqlx::query_scalar("SELECT dispatched_at IS NOT NULL FROM rss_device_command.commands WHERE tenant_id=$1::uuid AND command_id=$2")
        .bind(c.tenant.to_string()).bind(id.to_string()).fetch_optional(&c.operator).await?;
    assert_eq!(dispatch, (!run).then_some(accepted));
    assert_eq!(
        c.audit_count(
            if table.starts_with("rss_da.") {
                "da.business"
            } else {
                "mdm.business"
            },
            &id.to_string()
        )
        .await?,
        audit_before + i64::from(accepted)
    );
    Ok(())
}

/// Both hosts must resolve their original attempts and a new batch must leave the audit unchanged.
pub(crate) async fn check_recovered_projection(
    c: &Context,
    id: uuid::Uuid,
    before: i64,
    hosts: [Option<rss_mdm_recovery_observation::Phase>; 2],
    replayed: usize,
) -> Result<()> {
    assert_eq!(
        hosts,
        [Some(rss_mdm_recovery_observation::Phase::Healthy); 2]
    );
    assert_eq!(replayed, 0);
    assert_eq!(
        c.audit_count("mdm.business", &id.to_string()).await?,
        before + 1
    );
    Ok(())
}

pub(crate) async fn expire_projection_leases(c: &Context, id: &str, group: &str) -> Result<()> {
    let mut tx = seed_transaction(c).await?;
    let source = sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE tenant_id=$1::uuid AND message_id=$2 AND status='publishing'")
        .bind(c.tenant.to_string()).bind(id).execute(&mut *tx).await?;
    let inbox = sqlx::query("UPDATE rss_transactional_messaging.inbox SET lease_until=clock_timestamp()-interval '1 second' WHERE tenant_id=$1::uuid AND message_id=$2 AND consumer_group=$3 AND disposition IS NULL")
        .bind(c.tenant.to_string()).bind(id).bind(group).execute(&mut *tx).await?;
    anyhow::ensure!(
        source.rows_affected() == 1 && inbox.rows_affected() == 1,
        "missing original claims for {id}"
    );
    tx.commit().await?;
    Ok(())
}

/// Observe completion through persistent records, including the owner's original receipt.
pub(crate) async fn wait_for_run_projection(
    c: &Context,
    table: &'static str,
    id: uuid::Uuid,
    prefix: &str,
    group: &str,
    accepted: bool,
) -> Result<()> {
    let source = format!("{prefix}.{id}");
    await_source(c, &source, group).await?;
    let (gate,paired,disposition):(bool,bool,String)=sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT r.gateway_accepted,r.dispatch_fingerprint=i.fingerprint AND i.fingerprint=o.fingerprint AND i.claim_epoch=r.expected_epoch AND o.claim_epoch=r.expected_epoch,i.disposition
         FROM {table} r JOIN rss_transactional_messaging.outbox o ON o.tenant_id=r.tenant_id AND o.message_id=$3
         JOIN rss_transactional_messaging.inbox i ON (i.tenant_id,i.message_id,i.consumer_group)=(o.tenant_id,o.message_id,o.projected_group)
         WHERE r.tenant_id=$1::uuid AND r.id=$2 AND i.consumer_group=$4")))
        .bind(c.tenant.to_string()).bind(id).bind(source).bind(group).fetch_one(&c.operator).await?;
    anyhow::ensure!(
        paired
            && gate == accepted
            && disposition
                == if accepted {
                    "succeeded"
                } else {
                    "rejected_permanent"
                },
        "{group}/{id}: {gate}, {paired}, {disposition}"
    );
    Ok(())
}

/// Attach the producer's V1 message to a prepared run before starting its registered consumer.
pub(crate) async fn queue_run_source(
    c: &Context,
    table: &'static str,
    id: uuid::Uuid,
) -> Result<()> {
    use rss_contract::{ContractId, ContractVersion, SchemaDigest, Timepoint};
    use rss_transactional_messaging::message::*;
    use sha2::{Digest, Sha256};
    let (domain, prefix, contract) = match table {
        "rss_da.credential_runs" => (
            "da.recovery.credentials.v1",
            "credential",
            "mdm.credential-dispatch",
        ),
        "rss_da.access_runs" => (
            "mdm.registration.access.v1",
            "access",
            "mdm.access-dispatch",
        ),
        _ => anyhow::bail!("unexpected run table {table}"),
    };
    let mut tx = seed_transaction(c).await?;
    let (version, device): (uuid::Uuid, uuid::Uuid) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT policy_version,device FROM {table} WHERE tenant_id=$1::uuid AND id=$2"
    )))
    .bind(c.tenant.to_string())
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    let envelope = MessageEnvelope::new(
        MessageId::parse(&format!("{prefix}.{id}"))?,
        MessageMetadata::new(
            AuthoredMessageMetadata::new(
                c.tenant,
                Timepoint::try_from(time::OffsetDateTime::now_utc().unix_timestamp())?,
                MessagingDomain::parse(domain)?,
                MessageRoute::parse("agent.task")?,
                ContractIdentity::new(
                    ContractId::parse(contract)?,
                    ContractVersion::from_static_major(1),
                    SchemaDigest::parse(&format!(
                        "sha256:{:x}",
                        Sha256::digest(format!("{contract}/v1:policyVersion,taskId,device"))
                    ))?,
                ),
            ),
            MessageMetadataExtensions::default(),
        ),
        serde_json::to_vec(
            &json!({"version":1,"policyVersion":version,"taskId":id,"device":device}),
        )?,
    );
    let result: String =
        sqlx::query_scalar("SELECT rss_transactional_messaging.append_outbox($1,$2)")
            .bind(envelope.canonical_bytes())
            .bind(json!({"trace":null,"tenant_authority":null}))
            .fetch_one(&mut *tx)
            .await?;
    anyhow::ensure!(result == "inserted", "source {prefix}.{id}: {result}");
    sqlx::query(sqlx::AssertSqlSafe(format!("UPDATE {table} SET dispatch_fingerprint=$3 WHERE tenant_id=$1::uuid AND id=$2 AND NOT gateway_accepted"))).bind(c.tenant.to_string()).bind(id).bind(MessageFingerprint::of(&envelope).as_bytes().as_slice()).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

/// Exercise the policy-event producer, including its business row, immutable evidence and source.
pub(crate) async fn admit_credential(
    c: &Context,
    runtime: &Arc<rss_transactional_messaging_postgres::PgRuntime>,
    audit: &rss_mdm_audit_integration::AuditStore,
    owner: &rss_mdm_recovery_credentials::tasks::Transactions,
    version: uuid::Uuid,
    device: rss_mdm_agent_wire::DeviceId,
    id: uuid::Uuid,
) -> Result<()> {
    use rss_mdm_audit_integration::{AuditIntent, Origin, RequestAudit, activity::ActivityOrigin};
    use rss_mdm_recovery_credentials::tasks;
    let binding = c.execution();
    let request = RequestAudit::new(
        Origin::Background,
        owner.profile(),
        binding,
        "command_dispatch",
        AuditIntent::Management,
    );
    let decision = tasks::transaction::run(
        audit,
        runtime,
        binding,
        &request,
        (owner, audit, &request),
        move |(owner, audit, request), tx| {
            Box::pin(async move {
                audit.prepare_in(tx, request, &[]).await?;
                owner
                    .accept_event_in(
                        binding,
                        tx,
                        version,
                        &tasks::Target { device },
                        (id, ActivityOrigin::Policy),
                        time::OffsetDateTime::now_utc().unix_timestamp() + 300,
                    )
                    .await
            })
        },
    )
    .await?;
    anyhow::ensure!(
        matches!(
            decision,
            rss_mdm_agent_wire::runtime::PolicyEventDecision::Accepted { .. }
        ),
        "credential admission: {decision:?}"
    );
    Ok(())
}

/// The three durable native-command cut points, reused by both product owners.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativeCut {
    Queued,
    Sent,
    Applied,
}

pub(crate) async fn native_facts(
    c: &Context,
    software: bool,
    id: uuid::Uuid,
) -> Result<serde_json::Value> {
    let (operations, receipts) = if software {
        (
            "mdm_software_deployment.operations",
            "mdm_software_deployment.requests",
        )
    } else {
        (
            "mdm_devices.control_operations",
            "mdm_devices.control_requests",
        )
    };
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT jsonb_build_object('operation',to_jsonb(p),'command',to_jsonb(d),'source',to_jsonb(o),
        'receipt',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.actor) FROM {receipts} r WHERE r.tenant_id=p.tenant_id AND r.operation=p.id),
        'inbox',(SELECT jsonb_agg(to_jsonb(i) ORDER BY i.consumer_group) FROM rss_transactional_messaging.inbox i WHERE (i.tenant_id,i.message_id)=(o.tenant_id,o.message_id)),
        'attempts',(SELECT coalesce(jsonb_agg(to_jsonb(a) ORDER BY a.ordinal,a.phase),'[]'::jsonb) FROM mdm_windows.attempts a WHERE a.tenant_id=p.tenant_id AND a.operation=p.id))
        FROM {operations} p JOIN rss_device_command.commands d ON(d.tenant_id,d.command_id)=(p.tenant_id,p.id::text)
        JOIN rss_transactional_messaging.outbox o ON(o.tenant_id,o.message_id)=(p.tenant_id,'dispatch.'||p.id::text)
        WHERE p.tenant_id=$1::uuid AND p.id=$2")))
        .bind(c.tenant.to_string()).bind(id).fetch_one(&c.operator).await?)
}

/// Minimal already-authenticated Execute evidence, as in the existing native download fixture.
pub(crate) async fn native_sent(
    c: &Context,
    device: rss_mdm_agent_wire::DeviceId,
    id: uuid::Uuid,
) -> Result<()> {
    let mut tx = seed_transaction(c).await?;
    let written = sqlx::query("INSERT INTO mdm_windows.attempts(tenant_id,id,operation,device,ordinal,credential,session,message,phase,request,protocol_epoch)
        SELECT d.tenant_id,$3,$4,d.id,1,k.id,17,1,'execute',$5,s.epoch FROM mdm_access.devices d
        JOIN mdm_access.credentials k ON(k.tenant_id,k.device)=(d.tenant_id,d.id)
        JOIN mdm_access.report_sources s ON(s.tenant_id,s.device)=(d.tenant_id,d.id) AND s.source='mdm.windows'
        WHERE d.tenant_id=$1::uuid AND d.id=$2 AND k.state='active' AND k.purpose='primary'")
        .bind(c.tenant.to_string()).bind(device.into_uuid()).bind(uuid::Uuid::new_v4()).bind(id).bind(vec![0u8;68]).execute(&mut *tx).await?;
    assert_eq!(written.rows_affected(), 1);
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn native_applied(
    c: &Context,
    runtime: &Arc<rss_transactional_messaging_postgres::PgRuntime>,
    id: uuid::Uuid,
) -> Result<()> {
    use rss_device_command::{
        BatchLimit, CommandId, DeviceEvent, DeviceId, DeviceReport, ReportSource, Scope, Store,
    };
    let facts = native_facts(c, false, id).await?;
    let scope = Scope::new(
        c.tenant,
        DeviceId::parse(facts["command"]["device_id"].as_str().unwrap())?,
    );
    let id = CommandId::parse(&id.to_string())?;
    let owner = runtime.clone();
    runtime
        .local_tx(
            c.execution(),
            rss_transactional_messaging::policy::OperationDeadline::from_remaining(
                Duration::from_secs(6),
            ),
            move |tx| {
                Box::pin(async move {
                    let store = crate::assembly::host_storage::bind_command_in(
                        owner,
                        tx,
                        rss_device_command_postgres::CommandClock::Postgres,
                        BatchLimit::new(1).unwrap(),
                        rss_mdm_device_service::control::messaging_domain(),
                    )
                    .await?;
                    let command = store
                        .load(tx, scope, &id)
                        .await?
                        .expect("original native command");
                    for event in [
                        DeviceEvent::Received,
                        DeviceEvent::Reported(command.spec().expected()),
                    ] {
                        let outcome = store
                            .report(
                                tx,
                                &DeviceReport {
                                    source: ReportSource::Outbox,
                                    scope,
                                    command_id: id.clone(),
                                    coordinate: command.spec().coordinate(),
                                    event,
                                },
                            )
                            .await?;
                        assert_eq!(outcome.outcome, rss_device_command::Outcome::Advanced);
                    }
                    Ok(())
                })
            },
        )
        .await
        .fold(Ok, Err, Err, Err, Err, Err)?;
    Ok(())
}

pub(crate) async fn retire_native_owner<S, R>(
    c: &Context,
    store: &S,
    owner: &R,
    scope: &rss_reconcile::Scope,
) -> Result<()>
where
    S: rss_reconcile::DurableStore<Claim = rss_reconcile_postgres::PgClaim>,
    R: rss_reconcile::Reconciler<rss_reconcile_postgres::PgClaim, State = bool>,
{
    let timer = rss_mdm_device_service::control::recovery::Timer::new();
    let cancel = tokio_util::sync::CancellationToken::new();
    let control = rss_reconcile::Control::new(&timer, Duration::from_secs(30), &cancel);
    let mut retired = 0;
    for _ in 0..8 {
        let claims = store
            .claim_due(scope, 64, 64, Duration::from_secs(30), &control)
            .await?
            .claims;
        if claims.is_empty() {
            break;
        }
        for claim in claims {
            let rss_reconcile::ReconcileStep::Ready(diff) = owner.observe(&claim, &control).await?
            else {
                anyhow::bail!("retired observation deferred");
            };
            assert_eq!(diff.drift(), rss_reconcile::DriftKind::Converged);
            store
                .finish(&claim, rss_reconcile::Completion::Converged, &control)
                .await?;
            retired += 1;
        }
    }
    anyhow::ensure!(
        retired > 0,
        "no original scheduler work observed for {}",
        c.tenant
    );
    Ok(())
}

pub(crate) async fn native_ticket_released(
    c: &Context,
    target: &rss_reconcile::Target,
) -> Result<()> {
    let released: bool = sqlx::query_scalar("SELECT result='converged' AND next_run IS NULL AND token IS NULL AND queue_ticket IS NULL
        AND EXISTS(SELECT FROM rss_reconcile.target_resources r WHERE(r.tenant_id,r.reconciler,r.entity)=(t.tenant_id,t.reconciler,t.entity))
        AND NOT EXISTS(SELECT FROM rss_reconcile.target_resources r WHERE(r.tenant_id,r.reconciler,r.entity)=(t.tenant_id,t.reconciler,t.entity) AND r.waiting_ticket IS NOT NULL)
        AND NOT EXISTS(SELECT FROM rss_reconcile.resources r WHERE r.tenant_id=t.tenant_id AND r.owner_reconciler=t.reconciler AND r.owner_entity=t.entity)
        FROM rss_reconcile.targets t WHERE tenant_id=$1::uuid AND reconciler=$2 AND entity=$3")
        .bind(c.tenant.to_string()).bind(target.scope().reconciler()).bind(target.entity()).fetch_one(&c.operator).await?;
    assert!(released, "original device resource is still owned");
    Ok(())
}
