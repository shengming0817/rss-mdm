//! The configured credentials exercise the actual browser, device and projection consumers.
use super::*;
use rss_mdm_agent_wire::da;
use serde_json::{Value, json};

#[tokio::test]
#[ignore = "T2: formal DA installation with a shared business LOGIN"]
async fn shared_login_serves_bindings_and_projects_reports() -> Result<()> {
    let browser = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let protocol = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("https://localhost:{}", browser.local_addr()?.port());
    let device = format!("https://localhost:{}", protocol.local_addr()?.port());
    let c = Box::pin(Context::open(origin.clone(), "da_shared")).await?;
    let material = material::Material::new(&c).await?;
    let registration = material.assemble(&c, &device).await?;
    let (config, _) = Box::pin(host::initialize(
        &c,
        &material,
        &registration,
        browser.local_addr()?,
        protocol.local_addr()?,
    ))
    .await?;
    drop((browser, protocol));
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let mut running = tokio::spawn(rss_da_app::host::serve(
        serde_json::from_value(config)?,
        async move { stopped.await.map_err(std::io::Error::other) },
    ));
    let result = tokio::select! {
        result = &mut running => anyhow::bail!("DA stopped before finishing its login journey: {result:?}"),
        result = Box::pin(report(&c,&material,&device)) => result,
    };
    let _ = stop.send(());
    running.await??;
    c.close().await;
    result
}

async fn report(c: &Context, m: &material::Material, device: &str) -> Result<()> {
    let client = m.client(None)?;
    tokio::time::timeout(Duration::from_secs(30), async {
        while client
            .get(format!(
                "{}/api/v1/identity/tenants/{}/session",
                c.browser_origin, c.tenant
            ))
            .send()
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await?;
    let admin = Box::pin(accounts::Manager::new(c, &client)).await?;
    let principal = admin.principal;
    let management = c.management_base();
    let base = format!("{device}/api/v1/da");
    let (r, peer) = activate_grant(
        m,
        &client,
        client
            .post(format!("{management}/grants"))
            .header("cookie", &admin.cookie)
            .header("origin", &c.browser_origin)
            .header("x-csrf-token", &admin.csrf)
            .header("x-identity-request", "1"),
        &base,
        1,
    )
    .await?;
    Box::pin(task_writes(c, m, &client, &admin, &r, &peer, &base)).await?;
    let report = da::StatusReport {
        identity: da::ReportIdentity {
            service_id: r.service_id,
            tenant: r.tenant,
            device_id: r.device,
        },
        sequence: 1,
        observed_at: None,
        client_version: "shared-login-proof".into(),
        modules: da::ClientModules {
            da: da::ModuleObservation {
                installed: Some(true),
                enabled: Some(true),
            },
            mdm: da::ModuleObservation {
                installed: None,
                enabled: None,
            },
            application: da::ModuleApplication::Pending,
        },
        contract_version: 1,
        binding: da::Health::Ready,
        factor: da::Health::Ready,
        health: da::Health::Ready,
        configuration_digest: None,
        errors: vec![],
    };
    let received: Value = material::success(
        peer.post(format!("{base}/status-reports"))
            .json(&report)
            .send()
            .await?,
    )
    .await?;
    anyhow::ensure!(received["evidence"] == "reported");
    let url = format!("{management}/admin/devices/{}/inventory", r.device);
    let asset = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let view: Value = material::success(
                client
                    .get(&url)
                    .header("cookie", &admin.cookie)
                    .send()
                    .await?,
            )
            .await?;
            anyhow::ensure!(view["projection"]["state"] == "running");
            if let Some(asset) = view["assets"].as_array().and_then(|items| items.first()) {
                return Ok::<_, anyhow::Error>(asset.clone());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await??;
    anyhow::ensure!(
        asset["kind"] == "status"
            && asset["sequence"] == 1
            && asset["facts"]["clientVersion"] == report.client_version
    );
    let epoch = Uuid::parse_str(asset["registrationEpoch"].as_str().context("asset epoch")?)?;
    let position:i64=sqlx::query_scalar("SELECT cp.position FROM rss_da.report_history h
        JOIN rss_observation.batches b ON b.tenant_id=h.tenant_id AND b.scope IN
         (SELECT s.scope FROM rss_observation.streams s WHERE s.tenant_id=h.tenant_id AND s.registration_id=h.registration_epoch::text
           AND s.object_id=h.device::text||':'||h.kind) AND b.batch_id=h.sequence::text
        JOIN rss_projection.receipts r ON r.tenant_id=h.tenant_id AND r.event_id=encode(b.fingerprint,'hex')
        JOIN rss_projection.checkpoints cp ON (cp.tenant_id,cp.source_id,cp.projection_id,cp.generation)=(r.tenant_id,r.source_id,r.projection_id,r.generation)
        WHERE h.tenant_id=$1 AND h.device=$2 AND h.registration_epoch=$3 AND h.kind='status' AND h.sequence=1
          AND r.projection_id='da-inventory' AND cp.position=b.log_position")
        .bind(r.tenant).bind(r.device.into_uuid()).bind(epoch).fetch_one(&c.operator).await?;
    anyhow::ensure!(position > 0 && asset["position"].as_i64() == Some(position));
    eprintln!(
        "DA login receipt principal={principal} device={} registration={epoch} sequence=1 checkpoint={position}",
        r.device
    );
    Ok(())
}

/// Two authenticated peer identities exercise the installed management and device writers.
async fn task_writes(
    c: &Context,
    material: &material::Material,
    client: &reqwest::Client,
    admin: &accounts::Manager,
    r: &da::Registration,
    peer: &reqwest::Client,
    base: &str,
) -> Result<()> {
    let post = |url: String| {
        client
            .post(url)
            .header("cookie", &admin.cookie)
            .header("origin", &c.browser_origin)
            .header("x-identity-request", "1")
            .header("x-csrf-token", &admin.csrf)
    };
    let (other, other_peer) = activate_grant(
        material,
        client,
        post(format!("{}/grants", c.management_base())),
        base,
        2,
    )
    .await?;
    let config: rss_da_app::config::Config =
        rss_da_app::config::load(&material.directory.join("host-runtime.json"))?;
    let protection = config.recovery.context("configured recovery")?.open()?;
    let recipient = rss_mdm_recovery_credentials::Recipient::from_pem(
        &std::fs::read(material.directory.join("recovery.pem"))?,
        &std::fs::read(material.directory.join("recovery.key"))?,
    )?;
    let mut tx = c.seed().await?;
    let (binding, _, _) = credentials::seed_material(
        &mut tx,
        &other,
        admin.principal,
        &protection,
        recipient.id(),
    )
    .await?;
    tx.commit().await?;
    let (_, operation) = Box::pin(accounts::bind_signed_in_principal(admin, c, client, r)).await?;
    let offer: da::AccountOffer = material::success(
        peer.post(format!("{base}/account-operations/next"))
            .send()
            .await?,
    )
    .await?;
    anyhow::ensure!(offer.operation_id == operation);
    let event = da::AccountEvent {
        event_id: Uuid::new_v4(),
        attempt_id: offer.attempt_id,
        definition_digest: offer.definition_digest,
        event: da::AccountObservation::Received,
    };
    let events = format!("{base}/account-operations/{}/events", offer.task_id);
    let snapshot = || {
        sqlx::query_scalar::<_,Value>("SELECT to_jsonb(r) FROM rss_da.access_runs r WHERE tenant_id=$1 AND id=$2 AND da_target IS NOT NULL")
        .bind(r.tenant).bind(offer.task_id).fetch_one(&c.operator)
    };
    let before = snapshot().await?;
    assert_eq!(
        other_peer.post(&events).json(&event).send().await?.status(),
        404
    );
    assert_eq!(snapshot().await?, before);
    let settled: da::AccountSettlement =
        material::success(peer.post(events).json(&event).send().await?).await?;
    anyhow::ensure!(settled.permit.is_some() && snapshot().await? != before);

    let url = format!(
        "{}/api/v1/tenants/{}/devices/{}/device-access",
        c.browser_origin, other.tenant, other.device
    );
    let version = Uuid::new_v4();
    let at = now();
    let policy = json!({"id":Uuid::new_v4(),"version":version,"revision":1,"device":other.device,"operation":{"kind":"verify_rss_login","binding":binding.id,"bindingGeneration":binding.generation,"sid":credentials::SID},"enabled":true,"notBefore":at-1,"expiresAt":at+3600,"runLifetimeSeconds":600});
    let _: Value = material::success(
        post(format!("{url}/credential-policies"))
            .json(&policy)
            .send()
            .await?,
    )
    .await?;
    let id = Uuid::new_v4();
    let request = json!({"operationId":id,"bindingId":binding.id,"bindingGeneration":binding.generation,"action":"verify","replaces":null,"policyVersion":version});
    let endpoint = format!("{url}/credential-operations");
    let restricted = material::seed_administrator(c, Some(&r.device)).await?;
    let (cookie, csrf) = credentials::login(c, client, restricted).await?;
    assert_eq!(
        client
            .post(&endpoint)
            .header("cookie", cookie)
            .header("origin", &c.browser_origin)
            .header("x-identity-request", "1")
            .header("x-csrf-token", csrf)
            .json(&request)
            .send()
            .await?
            .status(),
        403
    );
    assert!(
        !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT FROM rss_da.credential_runs WHERE tenant_id=$1 AND id=$2)"
        )
        .bind(other.tenant)
        .bind(id)
        .fetch_one(&c.operator)
        .await?
    );
    let _: Value = material::success(post(endpoint).json(&request).send().await?).await?;
    let task: rss_mdm_agent_wire::runtime::CredentialTaskSpec = material::success(
        other_peer
            .post(format!("{base}/credential-operations/next"))
            .send()
            .await?,
    )
    .await?;
    anyhow::ensure!(task.task_id == id);
    let ack = da::CredentialEvent::Received {
        attempt_id: task.attempt_id,
        definition_digest: task.definition_digest,
    };
    let settlement: da::CredentialSettlement = material::success(
        other_peer
            .post(format!("{base}/credential-operations/{id}/events"))
            .json(&ack)
            .send()
            .await?,
    )
    .await?;
    let received: i64=sqlx::query_scalar("SELECT da_received_at FROM rss_da.credential_runs WHERE tenant_id=$1 AND id=$2 AND da_execution IS NOT NULL")
        .bind(other.tenant).bind(id).fetch_one(&c.operator).await?;
    assert_eq!(settlement.received_at, Some(received));
    composed_role_inserts(c, r.tenant, offer.task_id, id).await
}

/// The standalone schema also serves the Agent task roles when embedded by a consumer.
async fn composed_role_inserts(
    c: &Context,
    tenant: Uuid,
    access: Uuid,
    credential: Uuid,
) -> Result<()> {
    let mut tx = c.operator.begin().await?;
    sqlx::raw_sql("CREATE ROLE da_task_writer LOGIN IN ROLE da_identity_runtime, da_command_runtime; SET LOCAL ROLE da_task_writer")
        .execute(&mut *tx).await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(tenant.to_string())
        .execute(&mut *tx)
        .await?;
    let id = Uuid::new_v4();
    let written=sqlx::query("INSERT INTO rss_da.access_runs(expected_epoch,tenant_id,id,policy_version,origin,access_binding,device,occurrence,created_at,available_at,deadline,state,dispatch_fingerprint) SELECT expected_epoch,tenant_id,$2,policy_version,origin,access_binding,device,$2::uuid::text,created_at,available_at,deadline,state,sha256(uuid_send($2)) FROM rss_da.access_runs WHERE tenant_id=$1 AND id=$3")
        .bind(tenant).bind(id).bind(access).execute(&mut *tx).await?.rows_affected();
    assert_eq!(written, 1);
    let written=sqlx::query("INSERT INTO rss_da.credential_runs(expected_epoch,tenant_id,id,policy_version,origin,source_objects,material_binding,device,occurrence,created_at,available_at,deadline,state,dispatch_fingerprint) SELECT expected_epoch,tenant_id,$2,policy_version,origin,source_objects,material_binding,device,$2::uuid::text,created_at,available_at,deadline,state,sha256(uuid_send($2)) FROM rss_da.credential_runs WHERE tenant_id=$1 AND id=$3")
        .bind(tenant).bind(id).bind(credential).execute(&mut *tx).await?.rows_affected();
    assert_eq!(written, 1);
    tx.rollback().await?;
    Ok(())
}
