//! The production fanout, target authorizer, TLS publisher and RSS settlements share one host.
use crate::{
    authority_t2_support::Context,
    command_runtime_t2_support::{Prepared, seed_transaction},
};
use anyhow::{Context as _, Result};
use axum::http::HeaderMap;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ring::hmac;
use rss_mdm_webhook_service::{events, management::Service, materials, model::*, storage};
use sqlx::Connection;
use std::{sync::Arc, time::Duration};
use tokio::sync::{Notify, mpsc};
use uuid::Uuid;

async fn prepare(
    c: &Context,
    resources: &Prepared,
    expected: i64,
    key_byte: u8,
) -> Result<materials::Material> {
    let tenant = c.tenant.to_string().parse()?;
    let config = &resources.config.webhooks;
    let network = config
        .networks
        .iter()
        .find(|n| n.tenant == tenant)
        .context("configured receiver")?;
    let mut tx = seed_transaction(c).await?;
    let candidate = materials::prepare(
        &mut tx,
        tenant,
        Uuid::new_v4(),
        &materials::Prepare {
            reference: "receiver-key".into(),
            expected_revision: expected,
            endpoint: format!("https://localhost:{}/confirm", network.port),
            network_reference: network.reference.clone(),
            source: materials::Source::Import {
                secret: format!("whsec_{}", STANDARD.encode([key_byte; 32])).into(),
            },
        },
        &config.compile()?,
        &resources.protection,
    )
    .await?;
    tx.commit().await?;
    Ok(candidate)
}

async fn transition(
    c: &Context,
    resources: &Prepared,
    expected: i64,
    action: materials::Action,
) -> Result<materials::Receipt> {
    let mut tx = seed_transaction(c).await?;
    let receipt = materials::transition(
        &mut tx,
        c.tenant.to_string().parse()?,
        Uuid::new_v4(),
        &materials::Transition {
            reference: "receiver-key".into(),
            expected_revision: expected,
            action,
        },
        &resources.config.webhooks.compile()?,
        &resources.protection,
    )
    .await?;
    tx.commit().await?;
    Ok(receipt)
}

fn revised_policy(
    resources: &Prepared,
    dir: &std::path::Path,
    change: &str,
) -> Result<rss_mdm_webhook_service::network::Policies> {
    let mut config = resources.config.webhooks.clone();
    let network = &mut config.networks[0];
    match change {
        "unrelated reference" => {
            let mut other = network.clone();
            other.reference = "same-tenant-other".into();
            config.networks.push(other);
        }
        "equivalent sets" => {
            network.addresses.extend_from_within(..);
            network.cidrs.extend_from_within(..);
            network.ca_files.extend_from_within(..);
            config.networks.reverse();
        }
        "hostname" => network.hostname = "other.localhost".into(),
        "port" => {
            network.port = if network.port == 443 { 8443 } else { 443 };
            for address in &mut network.addresses {
                address.set_port(network.port);
            }
        }
        "address" => network
            .addresses
            .push(format!("[::ffff:127.0.0.2]:{}", network.port).parse()?),
        "CIDR" => network.cidrs.push("192.0.2.0/24".parse()?),
        "root" => network.ca_files.push(dir.join("server.pem")),
        _ => unreachable!(),
    }
    Ok(config.compile()?)
}
// Exercise the activation decision against independent changes, using the same confirmed
// candidate each time. Rolling back leaves the real head available for the relay scenario.
async fn check_policy_scope(
    c: &Context,
    resources: &Prepared,
    dir: &std::path::Path,
    operation: Uuid,
) -> Result<()> {
    for (change, accepted) in [
        ("unrelated reference", true),
        ("equivalent sets", true),
        ("hostname", false),
        ("port", false),
        ("address", false),
        ("CIDR", false),
        ("root", false),
    ] {
        let policies = revised_policy(resources, dir, change)?;
        let mut tx = seed_transaction(c).await?;
        let tenant = c.tenant.to_string().parse()?;
        let observed = materials::by_operation(&mut tx, tenant, operation)
            .await?
            .context("original Webhook material")?
            .observe(tenant, &policies);
        assert!(observed.material.confirmed);
        assert_eq!(observed.state == "confirmed", accepted);
        assert_eq!(observed.state == "policy_changed", !accepted);
        assert_eq!(
            observed.material.failure_reason.as_deref(),
            (!accepted).then_some("network_policy_changed")
        );
        let result = materials::transition(
            &mut tx,
            c.tenant.to_string().parse()?,
            Uuid::new_v4(),
            &materials::Transition {
                reference: "receiver-key".into(),
                expected_revision: 1,
                action: materials::Action::Activate {
                    material_revision: 1,
                },
            },
            &policies,
            &resources.protection,
        )
        .await;
        tx.rollback().await?;
        if accepted {
            result?;
        } else {
            assert!(
                matches!(
                    result,
                    Err(rss_mdm_webhook_service::Error::Denied
                        | rss_mdm_webhook_service::Error::Conflict)
                ),
                "{change}"
            );
        }
    }
    Ok(())
}

#[path = "material_maintenance.rs"]
mod maintenance;

async fn qualify(c: &Context, resources: &Prepared, operation: Uuid) -> Result<()> {
    maintenance::run(c, resources, "webhook", operation).await?;
    Ok(())
}

async fn subscription(
    c: &Context,
    network: &crate::config::webhooks::Network,
    resources: &Prepared,
) -> Result<()> {
    let tenant = network.tenant;
    let id = Uuid::new_v4();
    let settings = Settings {
        presentation: serde_json::json!({"name":"receiver"})
            .as_object()
            .unwrap()
            .clone(),
        key_reference: "receiver-key".into(),
        network_reference: network.reference.clone(),
        endpoint: format!("https://localhost:{}/events", network.port),
        event_types: vec![EventType::Registered],
        selection: Selection::AllDevices,
    };
    let policies = resources.config.webhooks.compile()?;
    let mut tx = seed_transaction(c).await?;
    for (revision, change) in [
        storage::Change::Put(settings.clone()),
        storage::Change::Enabled(true),
    ]
    .into_iter()
    .enumerate()
    {
        storage::mutate(
            &mut tx,
            tenant,
            id,
            &storage::Mutation {
                operation_id: Uuid::new_v4(),
                expected_revision: revision as i64,
                change,
            },
            &policies,
            &resources.protection,
        )
        .await?;
    }
    tx.commit().await?;

    // A live subscription cannot be edited onto a different, equally reachable policy
    // using the original key. Both receiver scopes belong to this same tenant.
    let mut config = resources.config.webhooks.clone();
    let mut other = network.clone();
    other.reference = "alternative".into();
    config.networks.push(other);
    let mut tx = seed_transaction(c).await?;
    let result = storage::mutate(
        &mut tx,
        tenant,
        id,
        &storage::Mutation {
            operation_id: Uuid::new_v4(),
            expected_revision: 2,
            change: storage::Change::Put(Settings {
                network_reference: "alternative".into(),
                ..settings
            }),
        },
        &config.compile()?,
        &resources.protection,
    )
    .await;
    assert!(matches!(
        result,
        Err(rss_mdm_webhook_service::Error::Denied)
    ));
    tx.rollback().await?;
    Ok(())
}
async fn emit(c: &Context, id: Uuid) -> Result<()> {
    let device = rss_mdm_agent_wire::DeviceId::new_v4();
    let mut tx = seed_transaction(c).await?;
    let now = events::now_on(&mut tx).await?;
    events::emit_on(
        &mut tx,
        &Event {
            event_id: id,
            event_type: EventType::Registered,
            version: 1,
            occurred_at: now,
            tenant_id: c.tenant.to_string().parse()?,
            device_id: device,
            data: EventData::Registration {
                device_id: device,
                channel: "agent".into(),
                state: "active".into(),
            },
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
async fn open_service(first: &Context, resources: &Prepared) -> Result<Arc<Service>> {
    Ok(super::webhooks::open(
        resources.config.webhooks.clone(),
        resources.storage.runtime.clone(),
        first.database.archive_pool(),
        first.audit.clone(),
        Arc::new(crate::clock::SystemClock),
        resources.protection.clone(),
        first.execution(),
        rss_mdm_query::cursor::CursorCodec::from_key(ring::hmac::Key::new(
            ring::hmac::HMAC_SHA256,
            &[2; 32],
        )),
    )
    .await?)
}

fn signature(headers: &HeaderMap, body: &[u8], key_byte: u8) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, &[key_byte; 32]);
    let mut mac = hmac::Context::with_key(&key);
    for part in [
        headers["webhook-id"].as_bytes(),
        b".",
        headers["webhook-timestamp"].as_bytes(),
        b".",
        body,
    ] {
        mac.update(part);
    }
    format!("v1,{}", STANDARD.encode(mac.sign().as_ref()))
}

async fn settled(c: &Context, event: Uuid, delivered: bool) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(14), async {
        loop {
            let done: bool = sqlx::query_scalar("SELECT EXISTS(
                SELECT FROM mdm_webhook.deliveries d JOIN rss_transactional_messaging.outbox o
                ON o.tenant_id=d.tenant_id AND o.message_id=d.id::text AND o.domain='mdm-webhook-delivery'
                WHERE d.tenant_id=$1 AND d.event_id=$2 AND
                (($3 AND d.last_outcome='received' AND o.status='published')
                 OR (NOT $3 AND d.last_outcome='notSent' AND d.last_stage='admission'
                 AND d.last_reason='provider_rejected' AND o.status='dead_letter')))")
                .bind(c.tenant.to_string().parse::<Uuid>()?).bind(event).bind(delivered).fetch_one(&c.operator).await?;
            if done { return Ok(()); }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await?
}

#[tokio::test]
#[ignore = "T2: stalled HTTPS receipt permits both live fanout and another tenant's confirmed delivery"]
async fn stalled_receiver_allows_other_fanout_and_http_settlement() -> Result<()> {
    let first = Context::open("webhook_relay", &[]).await?;
    let second = Context::open("webhook_relay", &[]).await?;
    let blocked = Context::open("webhook_relay", &[]).await?;
    let mut resources = Prepared::open(&first, |_| {}).await?;
    // Generate only the test TLS material. Registration is unrelated to Webhook delivery.
    let name = Uuid::new_v4().to_string();
    let output = tokio::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../hack/native_protocol_materials.py"
        ))
        .arg(&first.inputs.directory)
        .args(["windows", &name, &name, &name])
        .output()
        .await?;
    anyhow::ensure!(output.status.success(), "receiver TLS fixture failed");
    let files: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let dir = std::path::Path::new(files["directory"].as_str().context("TLS directory")?);
    let listener = crate::provider_http_t2_support::Listener::open(dir).await?;
    let addr = listener.address()?;
    let ca = std::path::PathBuf::from(files["root"].as_str().context("TLS root")?);
    let mut config = resources.config.webhooks.clone();
    config.recovery_database = first
        .inputs
        .database("webhook_relay", "mdm_webhook_operator");
    config.networks = [&first, &second]
        .map(|c| {
            Ok::<_, anyhow::Error>(crate::config::webhooks::Network {
                tenant: c.tenant.to_string().parse()?,
                reference: "receiver".into(),
                hostname: "localhost".into(),
                port: addr.port(),
                addresses: vec![addr],
                cidrs: vec!["127.0.0.0/30".parse()?],
                ca_files: vec![ca.clone()],
            })
        })
        .into_iter()
        .collect::<Result<_>>()?;
    resources.config.webhooks = config;
    resources.config.native_protection.active_file = first.inputs.directory.join("native.key");
    resources.config.native_protection.fingerprint_file =
        first.inputs.directory.join("fingerprint.key");
    let first_id = first.tenant.to_string().parse::<Uuid>()?;
    let second_id = second.tenant.to_string().parse::<Uuid>()?;
    let (a, b, a2, recovered) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    let overlap = Uuid::new_v4();
    let stale_a = Uuid::new_v4();
    let (probed, mut probes) = mpsc::unbounded_channel();
    let confirm = move |headers: HeaderMap, body: axum::body::Bytes| {
        let probed = probed.clone();
        async move {
            let req: materials::ConfirmationRequest = serde_json::from_slice(&body).unwrap();
            let byte = match (req.tenant_id, req.revision) {
                (t, 1) if t == first_id => 1,
                (t, 1) if t == second_id => 2,
                (t, 4) if t == first_id => 3,
                (t, 6) if t == first_id => 4,
                (t, 9) if t == first_id => 5,
                _ => panic!("unexpected receiver challenge"),
            };
            assert_eq!(
                headers["webhook-signature"],
                signature(&headers, &body, byte)
            );
            let message = format!(
                "rss-mdm.webhook-key/v1\n{}\n{}\n{}\n{}\n{}",
                req.tenant_id, req.reference, req.revision, req.configuration_sha256, req.challenge
            );
            let proof = hmac::sign(
                &hmac::Key::new(hmac::HMAC_SHA256, &[byte; 32]),
                message.as_bytes(),
            );
            probed.send((req.tenant_id, req.revision)).unwrap();
            axum::Json(materials::ConfirmationResponse {
                confirmation_proof: STANDARD.encode(proof.as_ref()),
            })
        }
    };
    let release = Arc::new(Notify::new());
    let (sender, mut receipts) = mpsc::unbounded_channel();
    let handler = {
        let release = release.clone();
        move |headers: HeaderMap, body: axum::body::Bytes| {
            let release = release.clone();
            let sender = sender.clone();
            async move {
                let event: Event = serde_json::from_slice(&body)
                    .expect("the signed Webhook body contains the event");
                let expected = if event.tenant_id == first_id {
                    if event.event_id == overlap || event.event_id == stale_a {
                        format!(
                            "{} {}",
                            signature(&headers, &body, 4),
                            signature(&headers, &body, 3)
                        )
                    } else {
                        signature(
                            &headers,
                            &body,
                            if event.event_id == recovered { 3 } else { 1 },
                        )
                    }
                } else {
                    assert_eq!(event.tenant_id, second_id);
                    signature(&headers, &body, 2)
                };
                assert_eq!(headers["webhook-signature"], expected);
                let _ = sender.send(event.event_id);
                if event.event_id == a {
                    release.notified().await;
                }
                axum::http::StatusCode::NO_CONTENT
            }
        }
    };
    let server = tokio::spawn(
        axum::serve(
            listener,
            axum::Router::new()
                .route("/events", axum::routing::post(handler))
                .route("/confirm", axum::routing::post(confirm)),
        )
        .into_future(),
    );
    let first_key = prepare(&first, &resources, 0, 1).await?;
    let second_key = prepare(&second, &resources, 0, 2).await?;
    Box::pin(maintenance::smtp_isolation(
        &first,
        &resources,
        dir,
        &ca,
        async {
            for (c, key) in [(&first, &first_key), (&second, &second_key)] {
                qualify(c, &resources, key.operation_id).await?;
                assert_eq!(
                    probes.try_recv()?,
                    (c.tenant.to_string().parse::<Uuid>()?, key.revision)
                );
            }
            Ok(())
        },
    ))
    .await?;
    for (index, c) in [&first, &second].into_iter().enumerate() {
        let network = &resources.config.webhooks.networks[index];
        if index == 0 {
            check_policy_scope(c, &resources, dir, first_key.operation_id).await?;
        }
        transition(
            c,
            &resources,
            1,
            materials::Action::Activate {
                material_revision: 1,
            },
        )
        .await?;
        subscription(c, network, &resources).await?;
    }
    let service = open_service(&first, &resources).await?;
    let fenced = Uuid::new_v4();
    emit(&blocked, fenced).await?;
    sqlx::query(
        "UPDATE rss_transactional_messaging.tenant_epoch SET epoch=2 WHERE tenant_id=$1::uuid",
    )
    .bind(blocked.tenant.to_string())
    .execute(&blocked.operator)
    .await?;
    let stale: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM mdm_webhook.work_scopes('mdm-webhook-source',NULL,NULL) WHERE tenant_id=$1::uuid AND expected_epoch=1)").bind(blocked.tenant.to_string()).fetch_one(&blocked.operator).await?;
    assert!(
        stale,
        "the real source lane must encounter the stale tenant alongside healthy work"
    );
    emit(&first, a).await?;
    let token = tokio_util::sync::CancellationToken::new();
    let runner = tokio::spawn(service.clone().run(token.clone()));
    let result=tokio::time::timeout(Duration::from_secs(12),async {
        assert_eq!(receipts.recv().await,Some(a));
        emit(&second,b).await?;
        emit(&first,a2).await?;
        let mut peers = std::collections::BTreeSet::new();
        while peers.len()<2 {
            peers.insert(receipts.recv().await.context("live receiver")?);
        }
        assert_eq!(peers, [a2,b].into_iter().collect());
        loop {
            let state:(bool,bool,bool)=sqlx::query_as("SELECT
                EXISTS(SELECT FROM mdm_webhook.fanout WHERE id=$1 AND complete),
                EXISTS(SELECT FROM mdm_webhook.deliveries d JOIN rss_transactional_messaging.outbox o ON o.tenant_id=d.tenant_id AND o.message_id=d.id::text AND o.domain='mdm-webhook-delivery' WHERE d.event_id=$2 AND d.attempts=1 AND d.last_outcome='received' AND o.status='published'),
                EXISTS(SELECT FROM mdm_webhook.deliveries d JOIN rss_transactional_messaging.outbox o ON o.tenant_id=d.tenant_id AND o.message_id=d.id::text AND o.domain='mdm-webhook-delivery' WHERE d.event_id=$3 AND d.attempts=1 AND d.last_outcome='unknown' AND d.last_reason IS NULL AND o.status='publishing' AND o.retry_count=0)")
                .bind(a2).bind(b).bind(a).fetch_one(&first.operator).await?;
            if state==(true,true,true) {break;}
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok::<_,anyhow::Error>(())
    }).await;
    release.notify_one();
    result??;
    settled(&first, a, true).await?;
    settled(&first, a2, true).await?;
    token.cancel();
    runner.await??;
    service.close_recovery().await;
    let isolated: bool = sqlx::query_scalar("SELECT status='pending' FROM rss_transactional_messaging.outbox WHERE tenant_id=$1::uuid AND message_id=$2 AND domain='mdm-webhook-source'").bind(blocked.tenant.to_string()).bind(fenced.to_string()).fetch_one(&blocked.operator).await?;
    assert!(isolated);

    // Reload with only B changed; both listeners remain reachable under the new CIDR.
    resources.config.webhooks.networks[1].cidrs = vec!["127.0.0.0/24".parse()?];
    let service = open_service(&first, &resources).await?;
    let token = tokio_util::sync::CancellationToken::new();
    let runner = tokio::spawn(service.clone().run(token.clone()));
    let continued = Uuid::new_v4();
    emit(&first, continued).await?;
    settled(&first, continued, true).await?;
    assert_eq!(receipts.try_recv()?, continued);
    let version: i64 = sqlx::query_scalar("SELECT active_revision FROM mdm_webhook.key_heads WHERE tenant_id=$1 AND reference='receiver-key'")
        .bind(first_id).fetch_one(&first.operator).await?;
    assert_eq!(version, 1);
    assert!(probes.try_recv().is_err());
    let stale_b = Uuid::new_v4();
    emit(&second, stale_b).await?;
    settled(&second, stale_b, false).await?;
    token.cancel();
    runner.await??;
    service.close_recovery().await;

    let pending = prepare(&first, &resources, 2, 8).await?;
    resources.config.webhooks.networks[0].cidrs = vec!["127.0.0.0/24".parse()?];
    let service = open_service(&first, &resources).await?;
    let token = tokio_util::sync::CancellationToken::new();
    let runner = tokio::spawn(service.clone().run(token.clone()));
    emit(&first, stale_a).await?;
    settled(&first, stale_a, false).await?;
    assert!(receipts.try_recv().is_err());
    qualify(&first, &resources, pending.operation_id).await?;
    assert!(probes.try_recv().is_err());
    let (attempt,reason): (Option<i64>,String) = sqlx::query_as("SELECT attempted_at,failure_reason FROM mdm_webhook.key_materials WHERE tenant_id=$1 AND operation_id=$2").bind(first_id).bind(pending.operation_id).fetch_one(&first.operator).await?;
    assert_eq!(attempt, None);
    assert_eq!(reason, "network_policy_changed");
    let fresh = prepare(&first, &resources, pending.revision, 3).await?;
    let unconfirmed = transition(
        &first,
        &resources,
        fresh.revision,
        materials::Action::Activate {
            material_revision: fresh.revision,
        },
    )
    .await;
    assert!(matches!(
        unconfirmed.err().and_then(|e| e.downcast().ok()),
        Some(rss_mdm_webhook_service::Error::Conflict)
    ));
    qualify(&first, &resources, fresh.operation_id).await?;
    assert_eq!(probes.try_recv()?, (first_id, fresh.revision));
    let head = transition(
        &first,
        &resources,
        fresh.revision,
        materials::Action::Activate {
            material_revision: fresh.revision,
        },
    )
    .await?;
    assert_eq!(head.retiring_revision, None);
    emit(&first, recovered).await?;
    settled(&first, recovered, true).await?;
    assert_eq!(receipts.try_recv()?, recovered);
    let next = prepare(&first, &resources, head.revision, 4).await?;
    qualify(&first, &resources, next.operation_id).await?;
    assert_eq!(probes.try_recv()?, (first_id, next.revision));
    let rotation = transition(
        &first,
        &resources,
        next.revision,
        materials::Action::Activate {
            material_revision: next.revision,
        },
    )
    .await?;
    assert_eq!(rotation.retiring_revision, Some(fresh.revision));
    emit(&first, overlap).await?;
    settled(&first, overlap, true).await?;
    assert_eq!(receipts.try_recv()?, overlap);
    let blocked_exit = transition(
        &first,
        &resources,
        rotation.revision,
        materials::Action::RetirePrevious,
    )
    .await;
    assert!(matches!(
        blocked_exit.err().and_then(|err| err.downcast().ok()),
        Some(rss_mdm_webhook_service::Error::Conflict)
    ));
    let mut tx = seed_transaction(&first).await?;
    let source: Uuid = sqlx::query_scalar("SELECT id FROM mdm_webhook.deliveries WHERE tenant_id=$1 AND event_id=$2 AND source_delivery IS NULL")
        .bind(first_id).bind(stale_a).fetch_one(&mut *tx).await?;
    let replay =
        rss_mdm_webhook_service::fanout::replay(&mut tx, first_id, source, Uuid::new_v4()).await?;
    assert_eq!(replay["sourceDelivery"], serde_json::json!(source));
    tx.commit().await?;
    settled(&first, stale_a, true).await?;
    assert_eq!(receipts.try_recv()?, stale_a);
    let exited = transition(
        &first,
        &resources,
        rotation.revision,
        materials::Action::RetirePrevious,
    )
    .await?;
    assert_eq!(exited.retiring_revision, None);
    // Establish another overlap to demonstrate revocation cannot fall back to the old key.
    let final_key = prepare(&first, &resources, exited.revision, 5).await?;
    qualify(&first, &resources, final_key.operation_id).await?;
    assert_eq!(probes.try_recv()?, (first_id, final_key.revision));
    let final_head = transition(
        &first,
        &resources,
        final_key.revision,
        materials::Action::Activate {
            material_revision: final_key.revision,
        },
    )
    .await?;
    assert_eq!(final_head.retiring_revision, Some(next.revision));
    let revoked_head = transition(
        &first,
        &resources,
        final_head.revision,
        materials::Action::Revoke {
            material_revision: final_key.revision,
        },
    )
    .await?;
    let revoked = Uuid::new_v4();
    emit(&first, revoked).await?;
    settled(&first, revoked, false).await?;
    assert!(receipts.try_recv().is_err());
    let mut tx = seed_transaction(&first).await?;
    let (failed, subscription): (Uuid, Uuid) = sqlx::query_as(
        "SELECT id,subscription FROM mdm_webhook.deliveries WHERE tenant_id=$1 AND event_id=$2",
    )
    .bind(first_id)
    .bind(revoked)
    .fetch_one(&mut *tx)
    .await?;
    let current = storage::get(&mut tx, first_id, subscription).await?;
    storage::mutate(
        &mut tx,
        first_id,
        subscription,
        &storage::Mutation {
            operation_id: Uuid::new_v4(),
            expected_revision: current.revision,
            change: storage::Change::Enabled(false),
        },
        &resources.config.webhooks.compile()?,
        &resources.protection,
    )
    .await?;
    tx.commit().await?;
    let mut tx = seed_transaction(&first).await?;
    let denied =
        rss_mdm_webhook_service::fanout::replay(&mut tx, first_id, failed, Uuid::new_v4()).await;
    assert!(matches!(
        denied,
        Err(rss_mdm_webhook_service::Error::Denied)
    ));
    tx.rollback().await?;
    let exited = transition(
        &first,
        &resources,
        revoked_head.revision,
        materials::Action::RetirePrevious,
    )
    .await?;
    assert_eq!(exited.retiring_revision, None);
    token.cancel();
    runner.await??;
    service.close_recovery().await;
    server.abort();
    let _stopped = server.await;
    resources.close().await?;
    first.close().await;
    second.close().await;
    blocked.close().await;
    Ok(())
}
