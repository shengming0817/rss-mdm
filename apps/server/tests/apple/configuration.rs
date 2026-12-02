//! Real Policy role and Apple protocol consumers of configuration history.
use super::*;
use crate::planning_t2_support as planning;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
async fn plist_send(
    d: &rss_mdm_apple_channel::delivery::Delivery,
    apple: &Arc<rss_mdm_apple_channel::Apple>,
    p: &rss_mdm_registration_service::DevicePrincipal,
    c: &Context,
    dict: plist::Dictionary,
) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    plist::to_writer_xml(&mut bytes, &dict)?;
    manage(d, apple, p, c, bytes).await
}
async fn idle(
    d: &rss_mdm_apple_channel::delivery::Delivery,
    apple: &Arc<rss_mdm_apple_channel::Apple>,
    p: &rss_mdm_registration_service::DevicePrincipal,
    c: &Context,
    udid: &str,
) -> Result<plist::Dictionary> {
    let mut dict = plist::Dictionary::new();
    dict.insert("UDID".into(), udid.into());
    dict.insert("Status".into(), "Idle".into());
    let bytes = plist_send(d, apple, p, c, dict).await?;
    Ok(if bytes.is_empty() {
        plist::Dictionary::new()
    } else {
        rss_mdm_apple_mdm::protocol::decode(&bytes)?
    })
}
async fn manifest(
    d: &rss_mdm_apple_channel::delivery::Delivery,
    apple: &Arc<rss_mdm_apple_channel::Apple>,
    p: &rss_mdm_registration_service::DevicePrincipal,
    c: &Context,
) -> Result<Value> {
    let mut dict = plist::Dictionary::new();
    dict.insert("MessageType".into(), "DeclarativeManagement".into());
    dict.insert("UDID".into(), p.device().to_string().into());
    dict.insert("Endpoint".into(), "declaration-items".into());
    let exchange = rss_mdm_apple_channel::ddm::prepare(apple.clone(), &dict, None)?;
    let reply = d
        .ddm(p, exchange, &audit(c))
        .await
        .map_err(|e| anyhow::anyhow!("DDM manifest {e:?}"))?;
    assert_eq!(reply.status, 200);
    Ok(serde_json::from_slice(&reply.bytes)?)
}
fn object(
    device: &rss_mdm_agent_wire::DeviceId,
) -> Result<rss_mdm_inventory_service::objects::DeviceObject> {
    Ok(serde_json::from_value(
        json!({"object":{"kind":"endpoint","id":device},"associationVersion":null,"verified":true,"members":[{"device":device,"channel":"mdm"}]}),
    )?)
}
async fn persist_policy(
    c: &Context,
    id: Uuid,
    version: Uuid,
    definition: Value,
    frozen: Value,
) -> Result<()> {
    let actor = rss_mdm_authorization_service::Actor::Account {
        user: c.user(Uuid::new_v4()),
    };
    let kind = definition["action"]["kind"].as_str().unwrap().to_owned();
    let mut tx = command::seed_transaction(c).await?;
    let number: i64 = sqlx::query_scalar("INSERT INTO mdm_policy.policies AS p (tenant_id,id,revision,current_version,version_number,state,definition,author,updated_at) VALUES($1::uuid,$2,1,$3,1,'enabled',$4,$5,$6) ON CONFLICT(tenant_id,id) DO UPDATE SET revision=p.revision+1,version_number=p.version_number+1,current_version=excluded.current_version,definition=excluded.definition RETURNING version_number").bind(c.tenant.to_string()).bind(id).bind(version).bind(definition).bind(serde_json::to_value(actor)?).bind(now()).fetch_one(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_policy.versions(tenant_id,id,policy,number,action_kind,resource,resource_version,frozen,fingerprint) VALUES($1::uuid,$2,$3,$7,$4,'policy-apple-test','1',$5,$6)").bind(c.tenant.to_string()).bind(version).bind(id).bind(kind).bind(&frozen).bind(Sha256::digest(serde_json::to_vec(&frozen)?).to_vec()).bind(number).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
async fn disable_policy(c: &Context, policy: Uuid) -> Result<()> {
    sqlx::query("UPDATE mdm_policy.policies SET state='disabled',revision=revision+1 WHERE tenant_id=$1::uuid AND id=$2")
        .bind(c.tenant.to_string()).bind(policy).execute(&c.operator).await?;
    Ok(())
}
async fn seed_catalog(c: &Context) -> Result<()> {
    let mut tx = command::seed_transaction(c).await?;
    sqlx::query("SELECT mdm.seed_tenant_catalog($1::uuid)")
        .bind(c.tenant.to_string())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}
async fn signed_profile(packet: &plist::Dictionary) -> Result<plist::Value> {
    let payload = packet["Command"].as_dictionary().unwrap()["Payload"]
        .as_data()
        .unwrap();
    use tokio::io::AsyncWriteExt;
    let mut child = tokio::process::Command::new("openssl")
        .args(["cms", "-verify", "-noverify", "-inform", "DER"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    child.stdin.as_mut().unwrap().write_all(payload).await?;
    drop(child.stdin.take());
    let signed = child.wait_with_output().await?;
    assert!(signed.status.success());
    Ok(plist::Value::from_reader(std::io::Cursor::new(
        signed.stdout,
    ))?)
}
pub(super) async fn next_command(
    d: &rss_mdm_apple_channel::delivery::Delivery,
    apple: &Arc<rss_mdm_apple_channel::Apple>,
    p: &rss_mdm_registration_service::DevicePrincipal,
    c: &Context,
    wanted: &str,
) -> Result<plist::Dictionary> {
    let udid: String = sqlx::query_scalar(
        "SELECT udid FROM mdm_apple.devices WHERE tenant_id=$1::uuid AND device=$2",
    )
    .bind(c.tenant.to_string())
    .bind(p.device().into_uuid())
    .fetch_one(&c.operator)
    .await?;
    let mut profiles = Vec::new();
    let mut packet = idle(d, apple, p, c, &udid).await?;
    for _ in 0..12 {
        let command = packet
            .get("Command")
            .and_then(plist::Value::as_dictionary)
            .ok_or_else(|| anyhow::anyhow!("no Apple command while waiting for {wanted}"))?;
        let kind = command
            .get("RequestType")
            .and_then(plist::Value::as_string)
            .unwrap_or("");
        let template = command
            .get("Queries")
            .and_then(plist::Value::as_array)
            .is_some_and(|a| a.iter().any(|v| v.as_string() == Some("SerialNumber")));
        if kind == wanted
            && wanted != "InstallProfile"
            && (wanted != "DeviceInformation" || template)
        {
            return Ok(packet);
        }
        let id = packet
            .get("CommandUUID")
            .and_then(plist::Value::as_string)
            .unwrap()
            .to_owned();
        let mut response = plist::Dictionary::new();
        response.insert("UDID".into(), udid.as_str().into());
        response.insert("Status".into(), "Acknowledged".into());
        response.insert("CommandUUID".into(), id.into());
        match kind {
            "DeviceInformation" => {
                let mut values = plist::Dictionary::new();
                values.insert("OSVersion".into(), "26.0".into());
                values.insert("IsSupervised".into(), true.into());
                values.insert("IsAppleSilicon".into(), true.into());
                response.insert("QueryResponses".into(), values.into());
            }
            "InstallProfile" => {
                let profile = signed_profile(&packet).await?;
                if wanted == "InstallProfile"
                    && profile
                        .as_dictionary()
                        .and_then(|v| v.get("PayloadIdentifier"))
                        .and_then(plist::Value::as_string)
                        .is_some_and(|root| {
                            matches!(
                                root,
                                "org.example.policy.firewall" | "org.example.policy.replacement"
                            )
                        })
                {
                    return Ok(packet);
                }
                profiles.push(profile);
            }
            "ProfileList" => {
                assert!(!profiles.is_empty());
                response.insert("ProfileList".into(), plist::Value::Array(profiles.clone()));
            }
            "SecurityInfo" => {
                let mut management = plist::Dictionary::new();
                management.insert("IsUserEnrollment".into(), false.into());
                management.insert("EnrolledViaDEP".into(), true.into());
                management.insert("UserApprovedEnrollment".into(), true.into());
                let mut security = plist::Dictionary::new();
                security.insert("ManagementStatus".into(), management.into());
                response.insert("SecurityInfo".into(), security.into());
            }
            _ => anyhow::bail!("unexpected prerequisite {kind}, expected {wanted}"),
        }
        let bytes = plist_send(d, apple, p, c, response).await?;
        packet = if bytes.is_empty() {
            idle(d, apple, p, c, &udid).await?
        } else {
            rss_mdm_apple_mdm::protocol::decode(&bytes)?
        };
    }
    anyhow::bail!("Apple prerequisites did not complete for {wanted}")
}
async fn policy_worker(
    c: &Context,
    a: &Fixture,
    app: Arc<rss_mdm_policy_service::application::Application>,
) -> Result<Arc<rss_mdm_policy_service::worker::PolicyWork>> {
    let resources = &a.resources;
    let materials = Arc::new(crate::assembly::policy::EventInputs {
        source: resources.source.clone(),
        protection: resources.protection.clone(),
        instance: resources.config.identity.instance_id.clone(),
    });
    let events = crate::assembly::policy::events(
        c.execution(),
        app.clone(),
        materials,
        a.software.materials.clone(),
        a.registration.materials.clone(),
        Vec::new(),
    )
    .await?;
    Ok(rss_mdm_policy_service::worker::PolicyWork::new(
        c.database.archive_pool(),
        c.execution().storage(),
        app,
        events,
        resources.storage.reconcile.clone(),
    ))
}
async fn reconcile(
    c: &Context,
    owner: &crate::owner_storage::OwnerRuntime,
    cfg: &Arc<rss_mdm_policy_service::configuration::Transactions>,
    device: &rss_mdm_agent_wire::DeviceId,
    worker: &rss_mdm_policy_service::worker::PolicyWork,
) -> Result<()> {
    for pass in 0..3 {
        let audit = audit(c);
        audit.identify_service("policy-apple-test");
        rss_mdm_policy_service::transaction::run(
            &owner.audit,
            &owner.runtime,
            c.execution(),
            &audit,
            (cfg, device, &audit, &owner.audit),
            |ctx, tx| {
                Box::pin(async move {
                    ctx.3.prepare_in(tx, ctx.2, &[]).await?;
                    ctx.0.wake_devices_in(tx, &[ctx.1.to_owned()]).await
                })
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("configuration reconcile pass {pass}: {e:?}"))?;
        audit.finalize(None);
        crate::policy_configuration_t2::step(worker, c.execution(), device).await?;
        loop {
            let progress = worker.project_batch(c.execution(), vec![(), ()]).await?;
            if progress.completed == 0
                && progress.scan
                    == rss_transactional_messaging::outbox::OutboxScanProgress::Complete
            {
                break;
            }
        }
    }
    Ok(())
}
#[tokio::test]
#[ignore = "T2: two real Policy owners share Apple DDM publication, retain after first exit and publish withdrawal without claiming native removal"]
async fn ddm_policy_coowners_share_publication_and_only_last_exit_withdraws() -> Result<()> {
    use rss_mdm_apple_mdm::native::{
        ddm::DeclarationInput,
        input::{FieldValue as F, Fields},
    };
    use rss_mdm_policy_service::configuration::{
        Configuration, NativeTarget, Owner, Protected, Task, frozen::Frozen,
    };
    let c = Context::open("shared", &[]).await?;
    seed_catalog(&c).await?;
    let n = identity::seed(&c, "apple").await?;
    let key = crate::device_material_support::protection(&c)?;
    let (apple, p) = support::apple(&c, &n, key.clone(), &[]).await?;
    let published = planning::published(&c, &object(&n.device)?).await?;
    let scope = published.scope;
    let declaration = DeclarationInput {
        identifier: "policy-subscriptions".into(),
        declaration_type: "com.apple.configuration.management.status-subscriptions".into(),
        payload: Fields(BTreeMap::from([(
            "StatusItems".into(),
            F::Array(vec![F::Dictionary(Fields(BTreeMap::from([(
                "Name".into(),
                F::String("management.declarations".into()),
            )])))]),
        )])),
    };
    let native = Configuration {
        target: NativeTarget::Device,
        apply: Task::Macos {
            request: rss_mdm_apple_mdm::native::request::Request::Declarations {
                declarations: vec![declaration],
                assets: vec![],
            },
        },
        remove: Some(Task::Macos {
            request: rss_mdm_apple_mdm::native::request::Request::Declarations {
                declarations: vec![],
                assets: vec![],
            },
        }),
    };
    native.validate()?;
    let owner = planning::owner(&c, "mdm_policy_runtime").await?;
    let app = crate::assembly::policy::application(
        &crate::authority_t2_support::background()?,
        &owner,
        c.execution(),
        &[7; 32],
        Arc::new(crate::clock::SystemClock),
        key.clone(),
        None,
    )
    .await?;
    let cfg = app.configuration.as_ref().unwrap();
    // This fixture enters at the published configuration target; Scope assignment
    // publication is covered by the planning owner tests.
    let mut seed = command::seed_transaction(&c).await?;
    sqlx::query(
        "INSERT INTO mdm_planning.configuration_devices(expected_epoch,tenant_id,device) VALUES(current_setting('rss.execution_epoch')::bigint,$1::uuid,$2)",
    )
    .bind(c.tenant.to_string())
    .bind(n.device.into_uuid())
    .execute(&mut *seed)
    .await?;
    seed.commit().await?;
    let a = Fixture::open(&c).await?;
    let d = delivery(&c, &a).await?;
    let worker = policy_worker(&c, &a, app.clone()).await?;
    let first = published.policy;
    let other = planning::published(&c, &object(&n.device)?).await?;
    let second = other.policy;
    for (policy, scope, initial) in [(first, scope, true), (second, other.scope, false)] {
        let version = Uuid::new_v4();
        let frozen = Frozen::Configuration {
            native: Protected::seal(&key, c.tenant, Owner::Policy { policy, version }, &native)?,
            platform: rss_mdm_policy::Platform::Macos,
            exit: rss_mdm_policy::Exit::Remove,
            resource_digest: [1; 32],
        };
        persist_policy(&c,policy,version,json!({"scope":scope,"action":{"resource":{"id":"policy-apple-test","version":"1","platform":"macos","architecture":"aarch64","variant":"default"},"kind":"configuration","exit":"remove"}}),serde_json::to_value(frozen)?).await?;
        reconcile(&c, &owner, cfg, &n.device, &worker).await?;
        if initial {
            let packet = next_command(&d, &apple, &p, &c, "DeclarativeManagement").await?;
            assert_eq!(
                packet
                    .get("Command")
                    .and_then(plist::Value::as_dictionary)
                    .and_then(|v| v.get("RequestType"))
                    .and_then(plist::Value::as_string),
                Some("DeclarativeManagement")
            );
            let id = Uuid::parse_str(
                packet
                    .get("CommandUUID")
                    .and_then(plist::Value::as_string)
                    .unwrap(),
            )?;
            manage(
                &d,
                &apple,
                &p,
                &c,
                receipt(&n.device.to_string(), id, None)?,
            )
            .await?;
        }
    }
    let initial = manifest(&d, &apple, &p, &c).await?;
    assert!(
        !initial["Declarations"]["Configurations"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let configurations = initial["Declarations"]["Configurations"]
        .as_array()
        .unwrap();
    let status = json!({"FullReport":true,"Errors":[],"StatusItems":{"management":{"declarations":{
        "activations":[],"configurations":configurations.iter().map(|v| json!({
            "identifier":v["Identifier"],"server-token":v["ServerToken"],"active":true,"valid":"valid"
        })).collect::<Vec<_>>(),"assets":[],"management":[]
    }}}});
    let mut report = plist::Dictionary::new();
    report.insert("MessageType".into(), "DeclarativeManagement".into());
    report.insert("UDID".into(), n.device.to_string().into());
    report.insert("Endpoint".into(), "status".into());
    report.insert(
        "Data".into(),
        plist::Value::Data(serde_json::to_vec(&status)?),
    );
    let exchange = rss_mdm_apple_channel::ddm::prepare(apple.clone(), &report, None)?;
    let reply = d
        .ddm(&p, exchange, &audit(&c))
        .await
        .map_err(|e| anyhow::anyhow!("DDM synchronization {e:?}"))?;
    assert_eq!(reply.synchronized.len(), 1);
    reconcile(&c, &owner, cfg, &n.device, &worker).await?;
    let commands: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mdm_planning.configuration_operations WHERE tenant_id=$1::uuid",
    )
    .bind(c.tenant.to_string())
    .fetch_one(&c.operator)
    .await?;
    assert_eq!(commands, 1);
    let mut tx = command::seed_transaction(&c).await?;
    sqlx::query("UPDATE mdm_policy.policies SET state='disabled',revision=revision+1 WHERE tenant_id=$1::uuid AND id=$2").bind(c.tenant.to_string()).bind(first).execute(&mut *tx).await?;
    tx.commit().await?;
    reconcile(&c, &owner, cfg, &n.device, &worker).await?;
    assert_eq!(manifest(&d, &apple, &p, &c).await?, initial);
    let commands: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mdm_planning.configuration_operations WHERE tenant_id=$1::uuid",
    )
    .bind(c.tenant.to_string())
    .fetch_one(&c.operator)
    .await?;
    assert_eq!(commands, 1);
    let mut tx = command::seed_transaction(&c).await?;
    sqlx::query("UPDATE mdm_policy.policies SET state='disabled',revision=revision+1 WHERE tenant_id=$1::uuid AND id=$2").bind(c.tenant.to_string()).bind(second).execute(&mut *tx).await?;
    tx.commit().await?;
    reconcile(&c, &owner, cfg, &n.device, &worker).await?;
    let packet = next_command(&d, &apple, &p, &c, "DeclarativeManagement").await?;
    assert_eq!(
        packet
            .get("Command")
            .and_then(plist::Value::as_dictionary)
            .and_then(|v| v.get("RequestType"))
            .and_then(plist::Value::as_string),
        Some("DeclarativeManagement")
    );
    let attempt = Uuid::parse_str(
        packet
            .get("CommandUUID")
            .and_then(plist::Value::as_string)
            .unwrap(),
    )?;
    manage(
        &d,
        &apple,
        &p,
        &c,
        receipt(&n.device.to_string(), attempt, None)?,
    )
    .await?;
    assert!(
        manifest(&d, &apple, &p, &c).await?["Declarations"]["Configurations"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let status:String=sqlx::query_scalar("SELECT d.status FROM mdm_apple.attempts a JOIN rss_device_command.commands d ON(d.tenant_id,d.command_id)=(a.tenant_id,a.operation::text) WHERE a.tenant_id=$1::uuid AND a.id=$2").bind(c.tenant.to_string()).bind(attempt).fetch_one(&c.operator).await?;
    assert_eq!(status, "received");
    drop(worker);
    drop(d);
    Fixture::close(a).await?;
    drop(app);
    drop(owner);
    c.close().await;
    Ok(())
}

async fn publish_profile(
    c: &Context,
    key: &rss_mdm_native_protection::Protector,
    scope: Uuid,
    policy: Uuid,
    native: &rss_mdm_policy_service::configuration::Configuration,
    exit: rss_mdm_policy::Exit,
) -> Result<()> {
    use rss_mdm_policy_service::configuration::{Owner, Protected, frozen::Frozen};
    native.validate()?;
    let version = Uuid::new_v4();
    let frozen = Frozen::Configuration {
        native: Protected::seal(key, c.tenant, Owner::Policy { policy, version }, native)?,
        platform: rss_mdm_policy::Platform::Macos,
        exit,
        resource_digest: Sha256::digest(serde_json::to_vec(native)?).into(),
    };
    let definition = json!({"scope":scope,"action":{"resource":{"id":"policy-apple-test","version":"1","platform":"macos","architecture":"aarch64","variant":"default"},"kind":"configuration","exit":exit}});
    persist_policy(
        c,
        policy,
        version,
        definition,
        serde_json::to_value(frozen)?,
    )
    .await
}

#[derive(Clone, Copy, PartialEq)]
enum ProfileCut {
    Unsent,
    LostAck,
    ReplacementUnsent,
    RetainedByOtherPolicy,
    SharedReplacementUnsent,
    Declined,
}

#[tokio::test]
#[ignore = "T2: Policy reserves and reads profiles under its real runtime role; signed dispatch and native observation retain ownership"]
async fn policy_profile_reservation_dispatch_and_observation() -> Result<()> {
    for cut in [
        ProfileCut::Unsent,
        ProfileCut::LostAck,
        ProfileCut::ReplacementUnsent,
        ProfileCut::RetainedByOtherPolicy,
        ProfileCut::SharedReplacementUnsent,
        ProfileCut::Declined,
    ] {
        profile_succession(cut).await?;
    }
    Ok(())
}

#[expect(
    clippy::cognitive_complexity,
    reason = "one real protocol fixture checks ordered receipt, promotion, observation and reservation outcomes"
)]
async fn profile_succession(cut: ProfileCut) -> Result<()> {
    use rss_mdm_apple_mdm::native::{
        input::{FieldValue, Fields},
        profiles::{PayloadInput, ProfileInput},
    };
    use rss_mdm_policy_service::configuration::{Configuration, NativeTarget, Task};
    let mut c = Context::open("shared", &[]).await?;
    seed_catalog(&c).await?;
    let n = identity::seed(&c, "apple").await?;
    let key = crate::device_material_support::protection(&c)?;
    let (apple, p) = support::apple(&c, &n, key.clone(), &[]).await?;
    let published = planning::published(&c, &object(&n.device)?).await?;
    let scope = published.scope;
    let profile = ProfileInput {
        identifier: "org.example.policy.firewall".into(),
        uuid: Uuid::new_v4(),
        metadata: Fields::default(),
        payloads: vec![PayloadInput {
            schema: "mdm/profiles/com.apple.security.firewall.yaml".into(),
            identifier: "org.example.policy.firewall.payload".into(),
            uuid: Uuid::new_v4(),
            metadata: Fields::default(),
            fields: Fields(BTreeMap::from([(
                "EnableFirewall".into(),
                FieldValue::Boolean(true),
            )])),
        }],
    };
    let installed_uuid = profile.uuid;
    let declined = cut == ProfileCut::Declined;
    let retained = cut == ProfileCut::RetainedByOtherPolicy;
    let shared = cut == ProfileCut::SharedReplacementUnsent;
    let replacing = cut == ProfileCut::ReplacementUnsent || retained || shared;
    let exit = if declined || retained {
        rss_mdm_policy::Exit::Retain
    } else {
        rss_mdm_policy::Exit::Remove
    };
    let remove = (!declined).then(|| Task::Macos {
        request: rss_mdm_apple_mdm::native::request::Request::RemoveProfile {
            identifier: profile.identifier.clone(),
            uuid: profile.uuid,
        },
    });
    let native = Configuration {
        target: NativeTarget::Device,
        apply: Task::Macos {
            request: rss_mdm_apple_mdm::native::request::Request::InstallProfile { profile },
        },
        remove,
    };
    let policy = published.policy;
    publish_profile(&c, &key, scope, policy, &native, exit).await?;
    let owner = planning::owner(&c, "mdm_policy_runtime").await?;
    let app = crate::assembly::policy::application(
        &crate::authority_t2_support::background()?,
        &owner,
        c.execution(),
        &[7; 32],
        Arc::new(crate::clock::SystemClock),
        key.clone(),
        None,
    )
    .await?;
    let cfg = app.configuration.as_ref().unwrap();
    // This fixture enters at the published configuration target; Scope assignment
    // publication is covered by the planning owner tests.
    let mut seed = command::seed_transaction(&c).await?;
    sqlx::query(
        "INSERT INTO mdm_planning.configuration_devices(expected_epoch,tenant_id,device) VALUES(current_setting('rss.execution_epoch')::bigint,$1::uuid,$2)",
    )
    .bind(c.tenant.to_string())
    .bind(n.device.into_uuid())
    .execute(&mut *seed)
    .await?;
    seed.commit().await?;
    let a = Fixture::open(&c).await?;
    let d = delivery(&c, &a).await?;
    let worker = policy_worker(&c, &a, app.clone()).await?;
    reconcile(&c, &owner, cfg, &n.device, &worker).await?;
    if cut == ProfileCut::Unsent {
        let original:Uuid=sqlx::query_scalar("SELECT operation FROM mdm_apple.profiles WHERE tenant_id=$1::uuid AND device=$2 AND identifier='org.example.policy.firewall' AND dispatched_at IS NULL AND retired_at IS NULL")
            .bind(c.tenant.to_string()).bind(n.device.into_uuid()).fetch_one(&c.operator).await?;
        disable_policy(&c, policy).await?;
        reconcile(&c, &owner, cfg, &n.device, &worker).await?;
        let settled:bool=sqlx::query_scalar("SELECT d.status='cancelled' AND p.dispatched_at IS NULL AND p.retired_at IS NOT NULL
            AND NOT EXISTS(SELECT FROM mdm_planning.configuration_claims WHERE tenant_id=p.tenant_id AND device=p.device)
            AND EXISTS(SELECT FROM mdm_planning.configuration_objects WHERE tenant_id=p.tenant_id AND device=p.device AND operation=p.operation AND diagnosis='unassigned')
            AND NOT EXISTS(SELECT FROM mdm_planning.configuration_operations WHERE tenant_id=p.tenant_id AND device=p.device AND id<>p.operation)
            FROM mdm_apple.profiles p JOIN rss_device_command.commands d ON(d.tenant_id,d.command_id)=(p.tenant_id,p.operation::text)
            WHERE p.tenant_id=$1::uuid AND p.operation=$2").bind(c.tenant.to_string()).bind(original).fetch_one(&c.operator).await?;
        assert!(settled);
        drop((worker, d, app, owner));
        Fixture::close(a).await?;
        c.close().await;
        return Ok(());
    }
    let packet = next_command(&d, &apple, &p, &c, "InstallProfile").await?;
    let manifest = signed_profile(&packet).await?;
    if declined {
        let mut reply = plist::Dictionary::new();
        reply.insert("UDID".into(), n.device.to_string().into());
        reply.insert("Status".into(), "NotNow".into());
        reply.insert("CommandUUID".into(), packet["CommandUUID"].clone());
        plist_send(&d, &apple, &p, &c, reply).await?;
        let next_policy = Uuid::new_v4();
        let mut replacement = native.clone();
        let Task::Macos {
            request: rss_mdm_apple_mdm::native::request::Request::InstallProfile { profile },
        } = &mut replacement.apply
        else {
            unreachable!()
        };
        profile.identifier = "org.example.policy.replacement".into();
        profile.uuid = Uuid::new_v4();
        publish_profile(
            &c,
            &key,
            scope,
            next_policy,
            &replacement,
            rss_mdm_policy::Exit::Retain,
        )
        .await?;
    }
    if !replacing {
        disable_policy(&c, policy).await?;
    }
    let previous = c.execution();
    c.promote_tenant().await?;
    let credential = rss_mdm_registration_service::device::ChannelMount::new(
        rss_mdm_install_support::StorageProfile::Mdm,
        rss_mdm_inventory::ReportSource::MdmApple,
        rss_mdm_registration_service::Purpose::Primary,
    )
    .credential(c.execution(), Sha256::digest(&n.certificate).into())?;
    let p = crate::device::DeviceService::new(c.database.registration(), c.audit.clone())
        .management_principal(&credential)
        .await?;
    let d = delivery(&c, &a).await?;
    if declined {
        crate::policy_configuration_t2::step(&worker, previous, &n.device).await?;
        reconcile(&c, &owner, cfg, &n.device, &worker).await?;
        let replacement = next_command(&d, &apple, &p, &c, "InstallProfile").await?;
        assert_ne!(replacement["CommandUUID"], packet["CommandUUID"]);
        assert_eq!(
            signed_profile(&replacement).await?.as_dictionary().unwrap()["PayloadIdentifier"]
                .as_string(),
            Some("org.example.policy.replacement")
        );
        let retired:bool=sqlx::query_scalar("SELECT p.retired_at IS NOT NULL AND a.state='not_now' AND a.accepted AND d.status='cancelled'
            FROM mdm_apple.attempts a JOIN mdm_apple.profiles p USING(tenant_id,operation) JOIN rss_device_command.commands d ON(d.tenant_id,d.command_id)=(p.tenant_id,p.operation::text)
            WHERE a.tenant_id=$1::uuid AND a.id=$2").bind(c.tenant.to_string()).bind(Uuid::parse_str(packet["CommandUUID"].as_string().unwrap())?).fetch_one(&c.operator).await?;
        assert!(retired);
    } else {
        let query = next_command(&d, &apple, &p, &c, "ProfileList").await?;
        assert_eq!(
            query["Command"].as_dictionary().unwrap()["RequestType"].as_string(),
            Some("ProfileList")
        );
        let mut report = plist::Dictionary::new();
        report.insert("UDID".into(), n.device.to_string().into());
        report.insert("Status".into(), "Acknowledged".into());
        report.insert("CommandUUID".into(), query["CommandUUID"].clone());
        report.insert("ProfileList".into(), plist::Value::Array(vec![manifest]));
        plist_send(&d, &apple, &p, &c, report).await?;
        crate::policy_configuration_t2::step(&worker, previous, &n.device).await?;
        reconcile(&c, &owner, cfg, &n.device, &worker).await?;
        let observed: (i64,bool) = sqlx::query_as("SELECT count(*),bool_and(observed_at IS NOT NULL) FROM mdm_apple.profiles WHERE tenant_id=$1::uuid AND identifier='org.example.policy.firewall' AND present").bind(c.tenant.to_string()).fetch_one(&c.operator).await?;
        assert_eq!(observed, (1, true));
        if replacing {
            let policy = if retained || shared {
                let next_policy = Uuid::new_v4();
                if shared {
                    publish_profile(
                        &c,
                        &key,
                        scope,
                        next_policy,
                        &native,
                        rss_mdm_policy::Exit::Remove,
                    )
                    .await?;
                    reconcile(&c, &owner, cfg, &n.device, &worker).await?;
                    let owners:i64=sqlx::query_scalar("SELECT count(DISTINCT c.policy) FROM mdm_planning.configuration_claims c JOIN mdm_apple.profiles p USING(tenant_id,device,operation) WHERE c.tenant_id=$1::uuid AND c.device=$2 AND p.profile=$3 AND p.observed_at IS NOT NULL")
                        .bind(c.tenant.to_string()).bind(n.device.into_uuid()).bind(installed_uuid).fetch_one(&c.operator).await?;
                    assert_eq!(owners, 2);
                }
                disable_policy(&c, policy).await?;
                reconcile(&c, &owner, cfg, &n.device, &worker).await?;
                next_policy
            } else {
                policy
            };
            let next_uuid = Uuid::new_v4();
            let mut replacement = native.clone();
            let (
                Task::Macos {
                    request: rss_mdm_apple_mdm::native::request::Request::InstallProfile { profile },
                },
                Some(Task::Macos {
                    request: rss_mdm_apple_mdm::native::request::Request::RemoveProfile { uuid, .. },
                }),
            ) = (&mut replacement.apply, &mut replacement.remove)
            else {
                unreachable!()
            };
            profile.uuid = next_uuid;
            *uuid = next_uuid;
            publish_profile(
                &c,
                &key,
                scope,
                policy,
                &replacement,
                rss_mdm_policy::Exit::Remove,
            )
            .await?;
            reconcile(&c, &owner, cfg, &n.device, &worker).await?;
            let original:Uuid=sqlx::query_scalar("SELECT operation FROM mdm_apple.profiles WHERE tenant_id=$1::uuid AND device=$2 AND profile=$3 AND dispatched_at IS NULL AND retired_at IS NULL")
                .bind(c.tenant.to_string()).bind(n.device.into_uuid()).bind(next_uuid).fetch_one(&c.operator).await?;
            disable_policy(&c, policy).await?;
            reconcile(&c, &owner, cfg, &n.device, &worker).await?;
            let cancelled: bool=sqlx::query_scalar("SELECT p.retired_at IS NOT NULL AND p.dispatched_at IS NULL AND d.status='cancelled' FROM mdm_apple.profiles p JOIN rss_device_command.commands d ON(d.tenant_id,d.command_id)=(p.tenant_id,p.operation::text) WHERE p.tenant_id=$1::uuid AND p.operation=$2")
                .bind(c.tenant.to_string()).bind(original).fetch_one(&c.operator).await?;
            assert!(cancelled, "the unpublished replacement must be cancelled");
        }
        if retained {
            let untouched:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM mdm_apple.profiles WHERE tenant_id=$1::uuid AND device=$2 AND profile=$3 AND present AND observed_at IS NOT NULL AND retired_at IS NULL)
                AND NOT EXISTS(SELECT FROM mdm_apple.profiles WHERE tenant_id=$1::uuid AND device=$2 AND NOT present)
                AND NOT EXISTS(SELECT FROM mdm_planning.configuration_claims WHERE tenant_id=$1::uuid AND device=$2)")
                .bind(c.tenant.to_string()).bind(n.device.into_uuid()).bind(installed_uuid).fetch_one(&c.operator).await?;
            assert!(
                untouched,
                "withdrawing B must leave A's retained installation alone"
            );
        } else {
            let remove = next_command(&d, &apple, &p, &c, "RemoveProfile").await?;
            assert_eq!(
                remove["Command"].as_dictionary().unwrap()["Identifier"].as_string(),
                Some("org.example.policy.firewall")
            );
            let removing: Vec<Uuid> = sqlx::query_scalar("SELECT p.profile FROM mdm_apple.profiles p WHERE p.tenant_id=$1::uuid AND p.device=$2 AND NOT p.present AND EXISTS(SELECT FROM mdm_planning.configuration_objects o WHERE (o.tenant_id,o.device,o.operation)=(p.tenant_id,p.device,p.operation) AND o.diagnosis='removing')")
            .bind(c.tenant.to_string()).bind(n.device.into_uuid()).fetch_all(&c.operator).await?;
            assert_eq!(removing, vec![installed_uuid]);
            let query = next_command(&d, &apple, &p, &c, "ProfileList").await?;
            let mut report = plist::Dictionary::new();
            report.insert("UDID".into(), n.device.to_string().into());
            report.insert("Status".into(), "Acknowledged".into());
            report.insert("CommandUUID".into(), query["CommandUUID"].clone());
            report.insert("ProfileList".into(), plist::Value::Array(vec![]));
            plist_send(&d, &apple, &p, &c, report).await?;
            reconcile(&c, &owner, cfg, &n.device, &worker).await?;
            let settled:bool=sqlx::query_scalar("SELECT NOT EXISTS(SELECT FROM mdm_planning.configuration_claims WHERE tenant_id=$1::uuid AND device=$2)
            AND EXISTS(SELECT FROM mdm_planning.configuration_objects o JOIN mdm_apple.profiles p USING(tenant_id,device,operation)
                WHERE o.tenant_id=$1::uuid AND o.device=$2 AND o.diagnosis='unassigned' AND NOT p.present AND p.observed_at IS NOT NULL)
            AND NOT EXISTS(SELECT FROM mdm_apple.profiles WHERE tenant_id=$1::uuid AND device=$2 AND present AND retired_at IS NULL AND profile=$3)")
            .bind(c.tenant.to_string()).bind(n.device.into_uuid()).bind(installed_uuid).fetch_one(&c.operator).await?;
            assert!(
                settled,
                "withdrawal settles after the device reports the Profile absent"
            );
        }
    }
    let pool = c.inputs.pool("shared", "mdm_policy_runtime").await?;
    for (tenant, expected) in [
        (
            c.tenant.to_string(),
            if replacing && !retained { 3_i64 } else { 2_i64 },
        ),
        (Uuid::new_v4().to_string(), 0_i64),
    ] {
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
            .bind(tenant)
            .execute(&mut *tx)
            .await?;
        let visible:i64=sqlx::query_scalar("SELECT count(tenant_id) FROM mdm_apple.profiles WHERE tenant_id=$1::uuid AND device=$2 AND identifier IN ('org.example.policy.firewall','org.example.policy.replacement')").bind(c.tenant.to_string()).bind(n.device.into_uuid()).fetch_one(&mut *tx).await?;
        assert_eq!(visible, expected);
        tx.rollback().await?;
    }
    pool.close().await;

    drop(worker);
    drop(d);
    Fixture::close(a).await?;
    drop(app);
    drop(owner);
    c.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "T2: Policy and Command connections validate the same tenant-scoped channel relations"]
async fn configuration_channels_validate_tenant_storage_on_both_connections() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    for role in ["mdm_policy_runtime", "mdm_command_runtime"] {
        let pool = c.inputs.pool("shared", role).await?;
        let mut connection = pool.acquire().await?;
        rss_mdm_apple_channel::flow_store::verify_configuration_storage_on(&mut connection).await?;
        rss_mdm_recovery_credentials::native::storage::verify_configuration_storage_on(
            &mut connection,
        )
        .await?;
        if role == "mdm_policy_runtime" {
            // Verify the default deployment grants on the installed Policy role.
            for forbidden in [
                "SELECT response FROM mdm_apple.attempts LIMIT 0",
                "DELETE FROM mdm_apple.declarations WHERE false",
            ] {
                let error = sqlx::query(forbidden)
                    .execute(&mut *connection)
                    .await
                    .unwrap_err();
                assert_eq!(
                    error.as_database_error().and_then(|e| e.code()).as_deref(),
                    Some("42501")
                );
            }
        }
        drop(connection);
        pool.close().await;
    }
    c.close().await;
    Ok(())
}
