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
async fn publish_command(c: &Context, a: &Fixture, id: Uuid) -> Result<()> {
    use rss_device_command::{BatchLimit, CommandId, DeviceId, ExactCommandIds, Scope, Store};
    let device:Uuid=sqlx::query_scalar("SELECT device_id FROM rss_device_command.commands WHERE tenant_id=$1::uuid AND command_id=$2")
        .bind(c.tenant.to_string()).bind(id.to_string()).fetch_one(&c.operator).await?;
    let scope = Scope::new(c.tenant, DeviceId::parse(&device.to_string())?);
    let id = CommandId::parse(&id.to_string())?;
    let runtime = a.resources.storage.runtime.clone();
    let state = runtime
        .clone()
        .local_tx(
            c.execution(),
            rss_mdm_device_service::control::deadline(),
            move |tx| {
                Box::pin(async move {
                    let (_, store) = crate::assembly::host_storage::bind_command_in(
                        runtime,
                        tx,
                        rss_device_command_postgres::CommandClock::Postgres,
                        BatchLimit::default(),
                        rss_mdm_device_service::control::messaging_domain(),
                    )
                    .await?;
                    let batch = [id];
                    let ids = ExactCommandIds::new(&batch).expect("one command");
                    Ok::<_, rss_transactional_messaging_postgres::PgError>(
                        store
                            .recover_exact(tx, scope, ids)
                            .await?
                            .into_iter()
                            .flatten()
                            .map(|cmd| cmd.status())
                            .collect::<Vec<_>>(),
                    )
                })
            },
        )
        .await
        .fold(
            Ok,
            |e| Err(anyhow::anyhow!("{e:?}")),
            |e| Err(anyhow::anyhow!("{e:?}")),
            |e| Err(anyhow::anyhow!("{e:?}")),
            |e| Err(anyhow::anyhow!("{e:?}")),
            |e| Err(anyhow::anyhow!("{e:?}")),
        )?;
    anyhow::ensure!(
        state == [rss_device_command::Status::Published],
        "command after relay: {state:?}"
    );
    Ok(())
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
    let claims = a
        .service
        .claim_relay(c.execution(), std::num::NonZeroUsize::MIN)
        .await
        .into_result()?;
    assert_eq!(claims.len(), 1);
    for (_, publish) in claims {
        assert!(
            publish
                .await
                .kind(|_| rss_reconcile::ErrorKind::Transient)
                .is_none()
        );
    }
    publish_command(&c, &a, operation).await?;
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
