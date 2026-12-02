//! Real owner composition seams; state reduction and protocol matrices remain in their owners.
mod directory;
mod fixture;
use fixture::Fixture;
mod composition;
mod inventory;
mod locking;
mod mixed;
pub(super) mod retirement;
mod workers;
use crate::{
    authority_t2_support::Context, command_runtime_t2_support as command,
    device_material_support as material, planning_t2_support as planning,
};
use anyhow::Result;
use rss_mdm_agent_wire::runtime as w;
use rss_mdm_audit_integration::{AuditIntent, AuditStore, RequestAudit};
use rss_mdm_script_service as script;
use serde_json::{Value, json};
use std::sync::Arc;
use uuid::Uuid;
pub(crate) use workers::{RelayOwner, with_registered};
fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
fn context() -> w::SoftwareExecutionContext {
    serde_json::from_value(json!({"revision":1,"osVersion":[10,0,26100,0],"systemBroker":true,"userHelper":false,"interactiveUser":null,"msixSideload":false,"msixUnsigned":false,"sourceCredentials":[]})).unwrap()
}
fn request(c: &Context) -> RequestAudit {
    RequestAudit::new(
        rss_mdm_audit_integration::Origin::Request,
        rss_mdm_audit_integration::StorageProfile::Mdm,
        c.execution(),
        "agent_task_event",
        AuditIntent::Management,
    )
}
struct Harness {
    c: Context,
    a: Fixture,
    audit: Arc<AuditStore>,
    delivery: rss_mdm_agent_channel::delivery::Delivery,
    p: rss_mdm_registration_service::DevicePrincipal,
    peer: rss_mdm_device_trust::device_identity::VerifiedDevicePeer,
    object: rss_mdm_inventory_service::objects::DeviceObject,
    scope: Uuid,
}
async fn delivery(
    c: &Context,
    a: &Fixture,
) -> Result<(Arc<AuditStore>, rss_mdm_agent_channel::delivery::Delivery)> {
    let audit = Arc::new(
        c.audit
            .on_runtime(
                a.resources.storage.runtime.clone(),
                c.execution(),
                &rss_mdm_audit_integration::budget::AuditBudget::new(
                    std::time::Duration::from_secs(5),
                )
                .control(),
            )
            .await?,
    );
    Ok((
        audit.clone(),
        rss_mdm_agent_channel::delivery::Delivery {
            runtime: a.resources.storage.runtime.clone(),

            audit,
            signing: a.resources.signing.clone(),
            tasks: Arc::new(super::agent_tasks::AgentTasks {
                access: a.access_execution.service.clone(),
                credentials: Vec::new(),
                software: a.software.service.clone(),
                registration: a.registration.enrollment.clone(),
                content: None,
                requests: a.self_service.clone(),
                device_control: a.service.clone(),
                scripts: a.scripts.clone(),
                collections: a.collections.clone(),
            }),
            content: None,
        },
    ))
}
impl Harness {
    async fn open() -> Result<Self> {
        Self::open_in("shared").await
    }
    async fn open_in(profile: &str) -> Result<Self> {
        Self::with_capabilities(profile, &[]).await
    }
    async fn with_capabilities(profile: &str, extra: &[w::Capability]) -> Result<Self> {
        let c = Context::open(profile, &[]).await?;
        let protection = material::protection(&c)?;
        let trust = material::seed_trust(
            &c,
            &protection,
            &[rss_mdm_agent_wire::task_trust::KeyState::Active],
        )
        .await?;
        let (p, object, scope, peer) = Self::endpoint(&c, &trust, extra).await?;
        let a = Fixture::open(&c).await?;
        let (audit, delivery) = delivery(&c, &a).await?;
        Ok(Self {
            c,
            a,
            audit,
            delivery,
            p,
            peer,
            object,
            scope,
        })
    }
    async fn endpoint(
        c: &Context,
        trust: &rss_mdm_agent_wire::task_trust::Trust,
        extra: &[w::Capability],
    ) -> Result<(
        rss_mdm_registration_service::DevicePrincipal,
        rss_mdm_inventory_service::objects::DeviceObject,
        Uuid,
        rss_mdm_device_trust::device_identity::VerifiedDevicePeer,
    )> {
        let (device, grant) = material::seed_registration(c).await?;
        let mut caps = vec![
            w::Capability::InventoryCollectionV1,
            w::Capability::TaskExecuteV1,
            w::Capability::MdmEnrollmentV1,
            w::Capability::DeviceUnmanageV1,
            w::Capability::InventoryNativeV1,
        ];
        caps.extend_from_slice(extra);
        caps.sort_unstable();
        let (p, peer, _, _) = material::qualified_agent(c, grant, &device, caps.clone()).await?;
        material::seed_ack(c, trust, &device).await?;
        let mut tx = command::seed_transaction(c).await?;
        sqlx::query("INSERT INTO mdm_agent.bindings (tenant_id, device, wire_version, capabilities, platform, architecture, execution_context) VALUES (CAST($1 AS uuid), $2, 1, $3, 'windows', 'x86_64', $4)").bind(c.tenant.to_string()).bind(device.into_uuid()).bind(serde_json::to_string(&caps)?).bind(serde_json::to_value(context())?).execute(&mut *tx).await?;
        tx.commit().await?;
        let object = serde_json::from_value(
            json!({"object":{"kind":"endpoint","id":device},"associationVersion":null,"verified":true,"members":[{"device":device,"channel":"agent"}]}),
        )?;
        let scope = planning::published(c, &object).await?.scope;
        Ok((p, object, scope, peer))
    }
    async fn close(self) -> Result<()> {
        drop(self.delivery);
        drop(self.audit);
        Fixture::close(self.a).await?;
        self.c.close().await;
        Ok(())
    }
    async fn policy(&self, resource: &str) -> Result<(Uuid, Uuid)> {
        self.policy_as(resource, "system").await
    }
    async fn policy_as(&self, resource: &str, run_as: &str) -> Result<(Uuid, Uuid)> {
        self.policy_in_scope(resource, run_as, self.scope).await
    }
    async fn policy_in_scope(
        &self,
        resource: &str,
        run_as: &str,
        scope: Uuid,
    ) -> Result<(Uuid, Uuid)> {
        Self::script_policy(&self.c, scope, resource, run_as).await
    }
    async fn script_policy(
        c: &Context,
        scope: Uuid,
        resource: &str,
        run_as: &str,
    ) -> Result<(Uuid, Uuid)> {
        use sha2::{Digest, Sha256};
        let policy = Uuid::new_v4();
        let version = Uuid::new_v4();
        let definition: rss_mdm_policy::Definition = serde_json::from_value(
            json!({"scope":scope,"action":{"kind":"execution","resource":{"id":resource,"version":"1","variant":"default","platform":"windows","architecture":"x86_64"},"parameters":{},"schedule":{"trigger":{"kind":"manual"},"notBefore":0,"until":null,"jitterSeconds":0,"window":null},"frequency":"every_trigger","runLifetimeSeconds":300}}),
        )?;
        definition.validate()?;
        let rss_mdm_policy::Action::Execution {
            schedule,
            parameters,
            ..
        } = &definition.action
        else {
            unreachable!()
        };
        let action = script::FrozenScript {
            input: script::frozen::ScriptInput {
                platform: rss_mdm_policy::Platform::Windows,
                architecture: rss_mdm_policy::Architecture::X86_64,
                schedule: schedule.clone(),
                run_lifetime_seconds: 300,
            },
            parameters: parameters.clone(),
            resource: w::TaskResource {
                id: resource.into(),
                version: "1".into(),
                variant: "default".into(),
            },
            definition: serde_json::from_value(
                json!({"profile":"power_shell7","runAs":run_as,"encoding":"utf8","parameters":{"type":"object","properties":{},"required":[],"additionalProperties":false},"bindings":{},"output":{"type":"object","properties":{"ok":{"type":"boolean"}},"required":["ok"],"additionalProperties":false},"purpose":{"kind":"action"},"timeoutSeconds":1,"outputBytes":4096,"maxRows":1}),
            )?,
            collection: None,
            resource_digest: [1; 32],
            artifact_reference: "artifact".into(),
            content: w::TaskContent {
                length: 3,
                sha256: [2; 32],
            },
        };
        let frozen = serde_json::to_value(script::policy::Published::Execution {
            action: Box::new(action),
            frequency: rss_mdm_policy::Frequency::EveryTrigger,
        })?;
        let _: script::policy::Published = serde_json::from_value(frozen.clone())?;
        let author = rss_mdm_authorization_service::Actor::Account {
            user: c.user(Uuid::new_v4()),
        };
        let mut tx = command::seed_transaction(c).await?;
        sqlx::query("INSERT INTO mdm_policy.policies(tenant_id,id,revision,current_version,version_number,state,definition,author,updated_at) VALUES($1::uuid,$2,1,$3,1,'enabled',$4,$5,$6)").bind(c.tenant.to_string()).bind(policy).bind(version).bind(serde_json::to_value(definition)?).bind(serde_json::to_value(author)?).bind(now()).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO mdm_policy.versions(tenant_id,id,policy,number,action_kind,frozen,fingerprint,resource,resource_version) VALUES($1::uuid,$2,$3,1,'execution',$4,$5,$6,'1')").bind(c.tenant.to_string()).bind(version).bind(policy).bind(&frozen).bind(Sha256::digest(serde_json::to_vec(&frozen)?).to_vec()).bind(resource).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok((policy, version))
    }
    async fn run(&self, version: Uuid, resource: &str, deadline: i64) -> Result<Uuid> {
        let id = Uuid::new_v4();
        let mut tx = command::seed_transaction(&self.c).await?;
        sqlx::query("INSERT INTO mdm_script.runs (expected_epoch,tenant_id, id, policy_version, resource_id, device, occurrence, created_at, available_at, deadline, state, dispatch_fingerprint, source_objects, origin, gateway_accepted) VALUES (current_setting('rss.execution_epoch')::bigint,CAST($1 AS uuid), $2, $3, $4, $5, $6, $7, $7, $8, $9, $10, $11, '\"policy\"', TRUE)").bind(self.c.tenant.to_string()).bind(id).bind(version).bind(resource).bind(self.p.device().into_uuid()).bind(id.to_string()).bind(now()).bind(deadline).bind(serde_json::to_value(rss_mdm_task_state::RunState::new(deadline,now())?)?).bind(vec![0u8;32]).bind(json!([self.object])).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(id)
    }
    async fn claim(&self) -> Result<w::SignedTask> {
        let input = w::TaskClaimRequest::new(
            Uuid::new_v4(),
            vec![w::ExecutorProfile::PowerShell7],
            context(),
        )?;
        Ok(self
            .delivery
            .claim(&self.p, &input, &request(&self.c))
            .await
            .map_err(|e| anyhow::anyhow!("claim: {e:?}"))?
            .task()
            .expect("eligible task offer")
            .clone())
    }
    async fn event(&self, offer: &w::SignedTask, event: w::TaskEvent) -> Result<w::TaskEventAck> {
        let input =
            w::TaskEventRequest::new(Uuid::new_v4(), offer.payload.attempt_id(), event, context())?;
        Ok(self
            .delivery
            .event(&self.p, offer.payload.task_id(), &input, &request(&self.c))
            .await?)
    }
    async fn admit(&self, version: Uuid, id: Uuid) -> Result<w::PolicyEventDecision> {
        self.admit_on(version, id, *self.p.device()).await
    }
    async fn admit_on(
        &self,
        version: Uuid,
        id: Uuid,
        device: rss_mdm_agent_wire::DeviceId,
    ) -> Result<w::PolicyEventDecision> {
        admit_script(
            &self.c,
            &self.a.resources.storage.runtime,
            &self.audit,
            version,
            id,
            device,
        )
        .await
    }
    async fn state(&self, id: Uuid) -> Result<Value> {
        Ok(sqlx::query_scalar(
            "SELECT state FROM mdm_script.runs WHERE tenant_id=$1::uuid AND id=$2",
        )
        .bind(self.c.tenant.to_string())
        .bind(id)
        .fetch_one(&self.c.operator)
        .await?)
    }
}

mod script_cases;

mod scheduled;

mod command_recovery;

mod read_cost;

async fn admit_script(
    c: &Context,
    runtime: &Arc<rss_transactional_messaging_postgres::PgRuntime>,
    audit: &Arc<AuditStore>,
    version: Uuid,
    id: Uuid,
    device: rss_mdm_agent_wire::DeviceId,
) -> Result<w::PolicyEventDecision> {
    let transactions = script::Transactions::bind(
        runtime.clone(),
        c.execution(),
        audit.clone(),
        Arc::new(script::Materials {
            agent_store: Arc::new(super::agent_facts::AgentFacts),
            source: Arc::new(rss_mdm_scope_service::channels::ChannelTargets::new(
                rss_mdm_install_support::StorageProfile::Mdm,
                Some(Arc::new(rss_mdm_device_service::planning::PlanningObjects)),
            )),
            capacity: Arc::new(super::capacity::Capacity),
            instance: c.inputs.installation.instance_id.clone(),
        }),
    )
    .await?;
    let target = script::Target { device };
    Ok(script::transaction::run(
        audit,
        runtime,
        c.execution(),
        &request(c),
        (transactions, target, c.execution()),
        move |ctx, tx| {
            Box::pin(async move {
                ctx.0
                    .accept_event_in(
                        ctx.2,
                        tx,
                        version,
                        &ctx.1,
                        (
                            id,
                            rss_mdm_audit_integration::activity::ActivityOrigin::Policy,
                        ),
                        now() + 300,
                    )
                    .await
            })
        },
    )
    .await?)
}

/// The installer owns the pool credentials. The running host discovers and consumes this source.
pub(crate) async fn installed_script_projection(
    c: &Context,
    config: &crate::config::Config,
) -> Result<()> {
    let (device, grant) = material::seed_registration(c).await?;
    let caps = vec![
        w::Capability::InventoryCollectionV1,
        w::Capability::TaskExecuteV1,
    ];
    let _principal = material::authenticated_agent(c, grant, &device, caps.clone()).await?;
    let input = w::TaskClaimRequest::new(
        Uuid::new_v4(),
        vec![w::ExecutorProfile::PowerShell7],
        context(),
    )?;
    let mut tx = command::seed_transaction(c).await?;
    sqlx::query("INSERT INTO mdm_agent.bindings(tenant_id,device,wire_version,capabilities,platform,architecture,execution_context,announcement) VALUES($1::uuid,$2,1,$3,'windows','x86_64',$4,$5)")
        .bind(c.tenant.to_string()).bind(device.into_uuid()).bind(serde_json::to_string(&caps)?).bind(serde_json::to_value(context())?).bind(serde_json::to_value(input)?).execute(&mut *tx).await?;
    tx.commit().await?;
    let object = serde_json::from_value(
        json!({"object":{"kind":"endpoint","id":device},"associationVersion":null,"verified":true,"members":[{"device":device,"channel":"agent"}]}),
    )?;
    let scope = planning::published(c, &object).await?.scope;
    let (_, version) = Harness::script_policy(c, scope, "installed-script", "system").await?;
    let runtime = crate::identity::open_runtime(
        &config.command_database,
        &config.storage_binding.target,
        &config.storage_binding.lineage,
        2,
    )
    .await?;
    let audit = Arc::new(
        c.audit
            .on_runtime(
                runtime.clone(),
                c.execution(),
                &rss_mdm_audit_integration::budget::AuditBudget::new(
                    std::time::Duration::from_secs(5),
                )
                .control(),
            )
            .await?,
    );
    let id = Uuid::new_v4();
    let outcome = admit_script(c, &runtime, &audit, version, id, device).await?;
    assert!(
        matches!(outcome, w::PolicyEventDecision::Accepted { .. }),
        "{outcome:?}"
    );
    let result = check_installed_script(c, id).await;
    runtime.close().await;
    result
}

async fn check_installed_script(c: &Context, id: Uuid) -> Result<()> {
    command::wait_for_run_projection(
        c,
        "mdm_script.runs",
        id,
        "script",
        "mdm.script.dispatch",
        true,
    )
    .await?;
    command::check_projection_receipt(c, &format!("script.{id}"), "mdm.script.dispatch", true)
        .await?;
    use sha2::{Digest, Sha256};
    let event_id = format!("e-{:x}", Sha256::digest(format!("script:{id}:dispatch")));
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM rss_audit.records WHERE tenant_id=$1::uuid AND source_id='mdm.business' AND event_id=$2")
        .bind(c.tenant.to_string()).bind(event_id).fetch_one(&c.operator).await?;
    assert_eq!(
        count, 1,
        "the installed command login must commit the original dispatch audit"
    );
    Ok(())
}
