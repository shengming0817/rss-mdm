//! The configured credentials exercise the actual browser, device and projection consumers.
use super::*;
use rss_mdm_agent_wire::da;
use serde_json::Value;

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
    Box::pin(accounts::bind_signed_in_principal(&admin, c, &client, &r)).await?;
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
