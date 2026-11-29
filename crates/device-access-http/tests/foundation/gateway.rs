//! Exercise the shipped Nginx upstream configuration against a real standalone DA.
use super::*;
use std::path::Path;
use tokio::process::Command;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../hack/test-support/da_browser_gateway.py"
);

async fn fixture(directory: &Path, args: &[&str]) -> Result<()> {
    let mut command = Command::new("python3");
    command
        .arg("-B")
        .arg(FIXTURE)
        .args(args)
        .current_dir(directory)
        .kill_on_drop(true);
    let status = tokio::time::timeout(Duration::from_secs(90), command.status()).await??;
    anyhow::ensure!(
        status.success(),
        "gateway fixture phase {} failed: {status}",
        args[0]
    );
    Ok(())
}

pub(super) async fn verify(
    c: &Context,
    material: &material::Material,
    mut runtime: serde_json::Value,
    front: u16,
    login: &str,
    management: Uuid,
) -> Result<()> {
    let directory = &material.directory;
    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let upstream = backend.local_addr()?;
    let front_port = front.to_string();
    let backend_port = upstream.port().to_string();
    fixture(directory, &["prepare", &front_port, &backend_port]).await?;
    runtime["browser_ingress"] = serde_json::json!({"mode":"gateway_mtls",
        "client_ca_file":directory.join("da-upstream/client-ca.pem")});
    runtime["browser"]["listen"] = serde_json::json!(upstream);
    runtime["identity_policy"]["source_attempts"] = 2.into();
    let second = material::seed_administrator(c, None).await?;
    let config = serde_json::from_value(runtime)?;
    let mut nginx = Command::new("nginx")
        .arg("-p")
        .arg(directory)
        .arg("-c")
        .arg(directory.join("nginx.conf"))
        .args(["-g", "daemon off; master_process off;"])
        .kill_on_drop(true)
        .spawn()?;
    let (stop, stopped) = tokio::sync::oneshot::channel();
    drop(backend);
    let running = tokio::spawn(rss_da_app::host::serve(config, async move {
        stopped.await.map_err(std::io::Error::other)
    }));
    let result = async {
        fixture(
            directory,
            &[
                "verify",
                &front_port,
                &backend_port,
                &c.tenant.to_string(),
                login,
                &format!("da-{second}"),
                &management.to_string(),
            ],
        )
        .await?;
        // An existing, valid bearer still requires the direct socket peer to match the
        // protected resource's live network policy. Use the same token for both requests.
        let bearer = material::administrator(c).await?;
        let client = material.client(None)?;
        let trust = || {
            client
                .get(format!(
                    "https://localhost:{backend_port}/api/v1/tenants/{}/da/pki/da_device/trust",
                    c.tenant
                ))
                .header("host", format!("localhost:{front}"))
                .bearer_auth(&bearer)
                .send()
        };
        assert_eq!(trust().await?.status(), 200);
        let networks: serde_json::Value =
            sqlx::query_scalar("SELECT networks FROM rss_da.api_network_policy WHERE tenant_id=$1")
                .bind(management)
                .fetch_one(&c.operator)
                .await?;
        let change = |networks: serde_json::Value| {
            sqlx::query("UPDATE rss_da.api_network_policy SET networks=$2 WHERE tenant_id=$1")
                .bind(management)
                .bind(networks)
                .execute(&c.operator)
        };
        change(serde_json::json!([])).await?;
        let denied = trust().await;
        change(networks).await?;
        assert_eq!(denied?.status(), 403);
        host::identity_http::federation_surface(
            &material.client(None)?,
            &c.browser_origin,
            &c.tenant.to_string(),
            false,
        )
        .await
    }
    .await;
    let _ = stop.send(());
    let exited = running.await?;
    nginx.kill().await?;
    exited?;
    result
}
