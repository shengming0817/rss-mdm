//! Apple owns receipt correlation and exact DDM scope/version persistence, independently of OS effect claims.
mod fixture;
mod renewal;
mod workers;
use fixture::Fixture;
pub(crate) mod support;
use crate::{
    authority_t2_support::Context, command_runtime_t2_support as command,
    native_identity_t2_support as identity,
};
use anyhow::Result;
use rss_mdm_audit_integration::{AuditIntent, RequestAudit};
use rss_mdm_device_service::control::{Create, NativeTarget, Task, authority::Authority};
use std::sync::Arc;
use uuid::Uuid;
fn audit(c: &Context) -> RequestAudit {
    RequestAudit::new(
        rss_mdm_audit_integration::Origin::Request,
        rss_mdm_audit_integration::StorageProfile::Mdm,
        c.execution(),
        "apple_management",
        AuditIntent::Management,
    )
}
async fn delivery(c: &Context, a: &Fixture) -> Result<rss_mdm_apple_channel::delivery::Delivery> {
    Ok(rss_mdm_apple_channel::delivery::Delivery {
        runtime: a.resources.storage.runtime.clone(),

        audit: Arc::new(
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
        ),
        business: Arc::new(crate::assembly::apple_business::AppleBusiness(
            a.service.clone(),
            a.configuration.clone(),
            a.collections.clone(),
            a.software.service.clone(),
            a.registration.native.clone(),
            None,
        )),
        facts: Arc::new(rss_mdm_apple_channel::flow_store::Store {
            protection: a.resources.protection.clone(),
        }),
    })
}
fn receipt(udid: &str, command: Uuid, user: Option<&str>) -> Result<Vec<u8>> {
    let mut d = plist::Dictionary::new();
    d.insert("UDID".into(), udid.into());
    d.insert("Status".into(), "Acknowledged".into());
    d.insert("CommandUUID".into(), command.to_string().into());
    if let Some(user) = user {
        d.insert("UserID".into(), user.into());
    }
    let mut bytes = Vec::new();
    plist::to_writer_xml(&mut bytes, &d)?;
    Ok(bytes)
}
async fn manage(
    d: &rss_mdm_apple_channel::delivery::Delivery,
    apple: &Arc<rss_mdm_apple_channel::Apple>,
    p: &rss_mdm_registration_service::DevicePrincipal,
    c: &Context,
    bytes: Vec<u8>,
) -> Result<Vec<u8>> {
    let dictionary = rss_mdm_apple_mdm::protocol::decode(&bytes)?;
    let exchange =
        rss_mdm_apple_channel::exchange::prepare(apple.clone(), dictionary, bytes, None)?;
    d.management(apple.clone(), p, exchange, &audit(c))
        .await
        .map_err(|e| anyhow::anyhow!("Apple management: {e:?}"))
}
#[tokio::test]
#[ignore = "T2: verified native certificate, real CommandUUID receipt and wrong-user rollback"]
async fn command_receipt_matches_device_and_user_without_inventing_os_effect() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let n = identity::seed(&c, "apple").await?;
    let key = crate::device_material_support::protection(&c)?;
    let user = Uuid::new_v4().to_string();
    let (apple, p) = support::apple(&c, &n, key.clone(), std::slice::from_ref(&user)).await?;
    let native_udid = "Apple-UDID-MixedCase-01";
    assert!(rss_mdm_agent_wire::DeviceId::parse(native_udid).is_err());
    let mut tx = command::seed_transaction(&c).await?;
    sqlx::query("UPDATE mdm_apple.devices SET udid=$3 WHERE tenant_id=$1::uuid AND device=$2")
        .bind(c.tenant.to_string())
        .bind(n.device.into_uuid())
        .bind(native_udid)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    use rss_mdm_device_service::control::device_control::{Action, Input, Kind};
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let account = c
        .account(&[rss_mdm_authorization_service::Permission::DeviceControl])
        .await?;
    let proof = c.authenticate(&account).await?;
    // The management API requires authenticated platform observations from a previous exchange.
    let prior = Create {
        operation_id: Uuid::new_v4(),
        input_version: "device-control-v1".into(),
        target: NativeTarget::Device,
        task: Kind::Restart.native_shape(rss_mdm_inventory::ReportSource::MdmApple)?,
        deadline: now + 300,
    };
    let authority = Authority::DeviceControl {
        action: Kind::Restart,
        confirmation: false,
        required: prior.task.permissions()?,
        actor: proof.actor(),
    };
    support::operation(&c, &n, &key, &prior, authority, None).await?;
    let mut tx = command::seed_transaction(&c).await?;
    support::applicability_evidence(
        &mut tx,
        &c,
        &n,
        &key,
        prior.operation_id,
        Some(true),
        Some("26.0"),
    )
    .await?;
    let cancelled = sqlx::query(
        "UPDATE rss_device_command.commands
         SET status='cancelled',terminal_at=dispatched_at,version=version+1
         WHERE tenant_id=$1::uuid AND command_id=$2 AND status='published'",
    )
    .bind(c.tenant.to_string())
    .bind(prior.operation_id.to_string())
    .execute(&mut *tx)
    .await?;
    assert_eq!(cancelled.rows_affected(), 1);
    tx.commit().await?;

    let operation = Uuid::new_v4();
    let a = Fixture::open(&c).await?;
    let d = delivery(&c, &a).await?;
    let input = Input {
        operation_id: operation,
        deadline: now + 300,
        action: Action::Restart {},
    };
    let accepted = a
        .service
        .create_control(&proof, &n.device, &input, &c.request(&proof)?)
        .await?;
    assert_eq!(accepted.operation_id, operation);
    assert!(accepted.accepted);
    let idle = rss_mdm_apple_mdm::protocol::xml(rss_mdm_apple_mdm::protocol::dictionary([
        ("UDID", native_udid.into()),
        ("Status", "Idle".into()),
    ]))?;
    // Idle may return an independent inventory query. Only this operation is fenced by its relay.
    manage(&d, &apple, &p, &c, idle).await?;
    let premature: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mdm_apple.attempts WHERE tenant_id=$1::uuid AND operation=$2",
    )
    .bind(c.tenant.to_string())
    .bind(operation)
    .fetch_one(&c.operator)
    .await?;
    assert_eq!(premature, 0);
    assert_eq!(
        a.service
            .project_batch(c.execution(), vec![()])
            .await?
            .completed,
        1
    );
    let status: String = sqlx::query_scalar(
        "SELECT status FROM rss_device_command.commands WHERE tenant_id=$1::uuid AND command_id=$2",
    )
    .bind(c.tenant.to_string())
    .bind(operation.to_string())
    .fetch_one(&c.operator)
    .await?;
    assert_eq!(status, "published");
    let packet = configuration::next_command(&d, &apple, &p, &c, "RestartDevice").await?;
    let attempt = Uuid::parse_str(
        packet["CommandUUID"]
            .as_string()
            .expect("Restart CommandUUID"),
    )?;
    let state = || {
        sqlx::query_as::<_,(String,bool,Option<Vec<u8>>)>("SELECT state,accepted,response FROM mdm_apple.attempts WHERE tenant_id=$1::uuid AND id=$2").bind(c.tenant.to_string()).bind(attempt).fetch_one(&c.operator)
    };
    let before = state().await?;
    assert_eq!(before, ("sent".into(), false, None));
    assert!(
        manage(
            &d,
            &apple,
            &p,
            &c,
            receipt(native_udid, attempt, Some(&user))?
        )
        .await
        .is_err()
    );
    assert_eq!(state().await?, before);
    assert!(
        manage(
            &d,
            &apple,
            &p,
            &c,
            receipt(native_udid, Uuid::new_v4(), None)?
        )
        .await
        .is_err()
    );
    assert_eq!(state().await?, before);
    assert!(
        manage(
            &d,
            &apple,
            &p,
            &c,
            receipt(&n.device.to_string(), attempt, None)?
        )
        .await
        .is_err(),
        "internal UUID cannot substitute for Apple UDID"
    );
    assert_eq!(state().await?, before);
    let stored_udid: String = sqlx::query_scalar(
        "SELECT udid FROM mdm_apple.devices WHERE tenant_id=$1::uuid AND device=$2",
    )
    .bind(c.tenant.to_string())
    .bind(n.device.into_uuid())
    .fetch_one(&c.operator)
    .await?;
    assert_eq!(stored_udid, native_udid);
    let ack = receipt(native_udid, attempt, None)?;
    manage(&d, &apple, &p, &c, ack.clone()).await?;
    let settled = state().await?;
    assert_eq!(settled.0, "acknowledged");
    assert!(settled.1);
    assert!(settled.2.is_some());
    let status: String = sqlx::query_scalar(
        "SELECT status FROM rss_device_command.commands WHERE tenant_id=$1::uuid AND command_id=$2",
    )
    .bind(c.tenant.to_string())
    .bind(operation.to_string())
    .fetch_one(&c.operator)
    .await?;
    assert_eq!(
        status, "received",
        "ACK records delivery, never a Restart OS effect"
    );
    manage(&d, &apple, &p, &c, ack).await?;
    assert_eq!(state().await?, settled);
    drop(d);
    Fixture::close(a).await?;
    c.close().await;
    Ok(())
}
fn ddm(udid: &str, user: &str, token: &str) -> Result<plist::Dictionary> {
    let report = serde_json::json!({"FullReport":true,"Errors":[],"StatusItems":{"management":{"declarations":{"activations":[],"configurations":[{"identifier":"subscriptions","server-token":token,"active":true,"valid":"valid"}],"assets":[],"management":[]}}}});
    let mut d = plist::Dictionary::new();
    d.insert("MessageType".into(), "DeclarativeManagement".into());
    d.insert("UDID".into(), udid.into());
    d.insert("UserID".into(), user.into());
    d.insert("Endpoint".into(), "status".into());
    d.insert(
        "Data".into(),
        plist::Value::Data(serde_json::to_vec(&report)?),
    );
    Ok(d)
}
#[tokio::test]
#[ignore = "T2: true DDM status exchange, committed synchronization and exact user/version"]
async fn ddm_sync_returns_only_committed_current_user_and_publication() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let mut seed = command::seed_transaction(&c).await?;
    sqlx::query("SELECT mdm.seed_tenant_catalog($1::uuid)")
        .bind(c.tenant.to_string())
        .execute(&mut *seed)
        .await?;
    seed.commit().await?;
    let n = identity::seed(&c, "apple").await?;
    let key = crate::device_material_support::protection(&c)?;
    let user = Uuid::new_v4().to_string();
    let other = Uuid::new_v4().to_string();
    let (apple, p) = support::apple(&c, &n, key.clone(), &[user.clone(), other.clone()]).await?;
    let (id, version, token) = support::publication(&c, &n, &key, &user).await?;
    let (sentinel, _, old_token) = support::publication(&c, &n, &key, &other).await?;
    let a = Fixture::open(&c).await?;
    let d = delivery(&c, &a).await?;
    let stale = rss_mdm_apple_channel::ddm::prepare(
        apple.clone(),
        &ddm(&n.device.to_string(), &user, &old_token)?,
        None,
    )?;
    let reply = d
        .ddm(&p, stale, &audit(&c))
        .await
        .map_err(|e| anyhow::anyhow!("Apple stale DDM: {e:?}"))?;
    assert!(reply.synchronized.is_empty());
    let exchange = rss_mdm_apple_channel::ddm::prepare(
        apple.clone(),
        &ddm(&n.device.to_string(), &user, &token)?,
        None,
    )?;
    let reply = d
        .ddm(&p, exchange, &audit(&c))
        .await
        .map_err(|e| anyhow::anyhow!("Apple DDM: {e:?}"))?;
    assert_eq!(reply.status, 200);
    assert_eq!(reply.synchronized.len(), 1);
    let fact = &reply.synchronized[0];
    assert_eq!(fact.operation, id);
    assert_eq!(fact.device.clone(), n.device.clone());
    assert_eq!(fact.user, user);
    assert_eq!(fact.input_version, version);
    assert_eq!(fact.publication_version, id.to_string());
    let rows:Vec<(String,String)>=sqlx::query_as("SELECT command_id,status FROM rss_device_command.commands WHERE tenant_id=$1::uuid AND command_id=ANY($2) ORDER BY command_id").bind(c.tenant.to_string()).bind(vec![id.to_string(),sentinel.to_string()]).fetch_all(&c.operator).await?;
    assert_eq!(rows.len(), 2);
    assert!(rows.contains(&(id.to_string(), "applied".into())));
    assert!(rows.contains(&(sentinel.to_string(), "published".into())));
    let projection:Vec<u8>=sqlx::query_scalar("SELECT projection FROM mdm_apple.declarations WHERE tenant_id = CAST($1 AS uuid) AND operation = $2 AND user_key = $3").bind(c.tenant.to_string()).bind(id).bind(&user).fetch_one(&c.operator).await?;
    assert!(!projection.is_empty());
    let untouched: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT projection FROM mdm_apple.declarations WHERE tenant_id=$1::uuid AND operation=$2",
    )
    .bind(c.tenant.to_string())
    .bind(sentinel)
    .fetch_one(&c.operator)
    .await?;
    assert!(untouched.is_none());
    let reports:i64=sqlx::query_scalar("SELECT count(*) FROM mdm_apple.status_reports WHERE tenant_id = CAST($1 AS uuid) AND device = $2 AND user_key = $3").bind(c.tenant.to_string()).bind(n.device.into_uuid()).bind(&user).fetch_one(&c.operator).await?;
    assert_eq!(reports, 2);
    let replay = rss_mdm_apple_channel::ddm::prepare(
        apple.clone(),
        &ddm(&n.device.to_string(), &user, &token)?,
        None,
    )?;
    let replay = d.ddm(&p, replay, &audit(&c)).await?;
    assert_eq!(replay.bytes, reply.bytes);
    drop(d);
    Fixture::close(a).await?;
    c.close().await;
    Ok(())
}

mod configuration;

#[tokio::test]
#[ignore = "T2: historical sent Software is discoverable, accepts its original receipt and cannot resend or invent PKG installation evidence"]
async fn historical_software_receipt_requires_original_execute() -> Result<()> {
    use crate::assembly::software_t2::{self as software, support as sw};
    use rss_mdm_agent_wire::runtime::PolicyEventDecision;
    use rss_mdm_software_service::deployment as owner;
    for sent in [false, true] {
        let mut c = Context::open("shared", &[]).await?;
        let n = identity::seed(&c, "apple").await?;
        let key = crate::device_material_support::protection(&c)?;
        let (apple, p) = support::apple(&c, &n, key.clone(), &[]).await?;
        sw::native_observation(&c, n.device, vec![]).await?;
        let object = rss_mdm_inventory_service::objects::DeviceObject {
            object: rss_mdm_agent_wire::ObjectRef::Endpoint(n.device),
            association_version: None,
            verified: true,
            members: vec![
                rss_mdm_registration_service::device::endpoints::PrimaryRegistration {
                    device: n.device,
                    channel: rss_mdm_inventory::Channel::Mdm,
                },
            ],
        };
        let scope = crate::planning_t2_support::published(&c, &object)
            .await?
            .scope;
        let resource = sw::software_definition(&c, "native-epoch-pkg", rss_mdm_resource::SoftwareExport::Disabled, "com.example.epoch", |spec| {
            spec["material"]["format"] = serde_json::json!("pkg");
            spec["behavior"]["kind"] = serde_json::json!("pkg");
            spec["behavior"]["detect"] = serde_json::json!({"kind":"pkg_receipt","receipt":"com.example.epoch","version":"1.2"});
            spec["signatures"][0]["mechanism"] = serde_json::json!("apple_developer_id");
        }).await?;
        let (policy, _) = sw::policy(
            &c,
            &resource,
            scope,
            rss_mdm_policy::SoftwareChannel::Mdm,
            vec![],
        )
        .await?;
        let id = Uuid::new_v4();
        let fixture = software::reopen(&c).await?;
        assert!(matches!(
            sw::accept(
                &c,
                &fixture,
                policy,
                &owner::Target { device: n.device },
                id
            )
            .await?,
            PolicyEventDecision::Accepted { .. }
        ));
        assert_eq!(
            fixture
                .software
                .service
                .project_batch(c.execution(), vec![()])
                .await?
                .completed,
            1
        );
        sw::recover_run(&c, &fixture, id, n.device).await?;
        assert_eq!(
            fixture
                .software
                .service
                .project_batch(c.execution(), vec![()])
                .await?
                .completed,
            1
        );
        fixture.close().await?;
        let a = Fixture::open_with(&c, |config| {
            config["software_distribution"]["mdm_enabled"] = true.into();
        })
        .await?;
        let d = delivery(&c, &a).await?;
        let mut tx = command::seed_transaction(&c).await?;
        support::applicability_evidence(&mut tx, &c, &n, &key, id, Some(false), Some("26.0"))
            .await?;
        tx.commit().await?;
        if sent {
            configuration::next_command(&d, &apple, &p, &c, "InstallEnterpriseApplication").await?;
        }
        let before: (String,i64) = sqlx::query_as("SELECT d.status,(SELECT count(*) FROM mdm_apple.attempts a WHERE a.tenant_id=d.tenant_id AND a.operation=$2 AND a.phase='execute' AND a.state='sent' AND NOT a.accepted) FROM rss_device_command.commands d WHERE d.tenant_id=$1::uuid AND d.command_id=$2::uuid::text").bind(c.tenant.to_string()).bind(id).fetch_one(&c.operator).await?;
        assert_eq!(before, ("published".into(), i64::from(sent)));
        drop(d);
        a.close().await?;
        c.promote_tenant().await?;
        let trust = rss_mdm_device_trust::apple::AppleDeviceTrust::from_trust(
            rss_mdm_device_trust::DeviceTrust::new(
                n.trust.clone(),
                rss_mdm_agent_wire::pki::Purpose::Apple,
                sw::now(),
            )?,
        )?;
        let checked = trust.verify(
            &[tokio_rustls::rustls::pki_types::CertificateDer::from(
                n.certificate.clone(),
            )],
            sw::now(),
        )?;
        let credential = rss_mdm_registration_service::device::ChannelMount::new(
            rss_mdm_install_support::StorageProfile::Mdm,
            rss_mdm_inventory::ReportSource::MdmApple,
            rss_mdm_registration_service::Purpose::Primary,
        )
        .credential(c.execution(), checked.fingerprint())?;
        let p = crate::device::DeviceService::new(c.database.registration(), c.audit.clone())
            .management_principal(&credential)
            .await?;
        let a = Fixture::open_with(&c, |config| {
            config["software_distribution"]["mdm_enabled"] = true.into();
        })
        .await?;
        let d = delivery(&c, &a).await?;
        let candidates = owner::Transaction::inspect(
            &a.resources.storage.runtime,
            c.execution(),
            (&a.software.service, &p),
            |args, tx| {
                Box::pin(async move {
                    args.0
                        .apple_candidates_in(tx, args.1, "", Uuid::nil())
                        .await
                })
            },
        )
        .await?;
        assert_eq!(candidates.contains(&id), sent);
        let udid: String = sqlx::query_scalar(
            "SELECT udid FROM mdm_apple.devices WHERE tenant_id=$1::uuid AND device=$2",
        )
        .bind(c.tenant.to_string())
        .bind(n.device.into_uuid())
        .fetch_one(&c.operator)
        .await?;
        let idle = rss_mdm_apple_mdm::protocol::xml(rss_mdm_apple_mdm::protocol::dictionary([
            ("UDID", udid.as_str().into()),
            ("Status", "Idle".into()),
        ]))?;
        manage(&d, &apple, &p, &c, idle).await?;
        if sent {
            let execute: Uuid = sqlx::query_scalar(
                "SELECT id FROM mdm_apple.attempts WHERE tenant_id=$1::uuid AND operation=$2 AND phase='execute'",
            ).bind(c.tenant.to_string()).bind(id).fetch_one(&c.operator).await?;
            manage(&d, &apple, &p, &c, receipt(&udid, execute, None)?).await?;
            let result: (i64,String,String) = sqlx::query_as(
                "SELECT expected_epoch,state->>'execution',result->>'effect' FROM mdm_software_deployment.action_runs WHERE tenant_id=$1::uuid AND id=$2",
            ).bind(c.tenant.to_string()).bind(id).fetch_one(&c.operator).await?;
            assert_eq!(result, (1, "unknown".into(), "unknown".into()));
        }
        let (execute, observe):(i64,i64)=sqlx::query_as("SELECT count(*) FILTER(WHERE phase='execute'),count(*) FILTER(WHERE phase='observe') FROM mdm_apple.attempts WHERE tenant_id=$1::uuid AND operation=$2").bind(c.tenant.to_string()).bind(id).fetch_one(&c.operator).await?;
        assert_eq!(execute, i64::from(sent));
        // A PKG receipt identifier is not an application bundle identity. The existing
        // native owner cannot invent an InstalledApplicationList query for this package.
        assert_eq!(observe, 0);
        drop(d);
        a.close().await?;
        c.close().await;
    }
    Ok(())
}
