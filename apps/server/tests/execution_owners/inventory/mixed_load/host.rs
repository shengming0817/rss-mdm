use super::*;
use std::{
    fs::File,
    io::{BufRead, BufReader},
    path::PathBuf,
    process::Stdio,
};
use tokio::process::{Child, Command};
pub(super) struct AgentClient {
    client: reqwest::Client,
    provider: Value,
}
impl AgentClient {
    pub(super) async fn open(h: &Harness) -> Result<Self> {
        use crate::assembly::registration_installation_t2::support;
        use sha2::{Digest, Sha256};
        let native = crate::native_identity_t2_support::seed(&h.c, "windows").await?;
        let material = support::materials(&h.c, &native, Uuid::new_v4(), Uuid::new_v4()).await?;
        support::publish_agent_trust(&h.c, native.trust).await?;
        let provider = json!({"purpose":"agent","issuer":format!("{:x}",Sha256::digest(native.root)),
            "origin":"https://localhost","tls_root_file":h.c.inputs.directory.join("task-trust-ca/ca.pem"),
            "provisioner":"rss-agent","kid":"task-trust","provisioner_key_file":material.directory.join("provider.pk8")});
        let der:String=sqlx::query_scalar("SELECT certificate_chain->>0 FROM mdm_access.certificate_issuances WHERE tenant_id=$1::uuid AND credential=$2")
            .bind(h.c.tenant.to_string()).bind(h.p.credential()).fetch_one(&h.c.operator).await?;
        let pem = format!("-----BEGIN CERTIFICATE-----\n{der}\n-----END CERTIFICATE-----\n");
        let cert: String = url::form_urlencoded::byte_serialize(pem.as_bytes())
            .collect::<String>()
            .replace('+', "%20");
        let mut headers = reqwest::header::HeaderMap::new();
        for (name, value) in [
            ("host", "agent.example.test"),
            ("x-rss-public-origin", "https://agent.example.test"),
            ("x-forwarded-for", "127.0.0.1"),
            ("x-rss-client-cert", cert.as_str()),
        ] {
            headers.insert(name, value.parse()?);
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .default_headers(headers)
            .timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self { client, provider })
    }
    pub(super) async fn claim(
        &self,
        host: &Host,
        input: &w::TaskClaimRequest,
    ) -> Result<w::TaskClaimResponse> {
        loop {
            let response = self
                .client
                .post(format!(
                    "http://{}/api/v1/agent/runtime/tasks/claim",
                    host.address
                ))
                .json(input)
                .send()
                .await?;
            let status = response.status();
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                let retry = response
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .context("limited Agent claim must supply Retry-After")?
                    .to_str()?
                    .parse::<u64>()?;
                ensure!(retry > 0, "Retry-After must be positive");
                // command_latency measures this wait inside the original 40s offer deadline.
                tokio::time::sleep(Duration::from_secs(retry)).await;
                continue;
            }
            let bytes = response.bytes().await?;
            ensure!(
                status.is_success(),
                "host Agent claim {status}: {}",
                String::from_utf8_lossy(&bytes)
            );
            return Ok(serde_json::from_slice(&bytes)?);
        }
    }
}
pub(super) struct Host {
    child: Child,
    address: std::net::SocketAddr,
    pub(super) pid: u32,
    log: PathBuf,
    pub(super) budget: u32,
    pub(super) application: String,
}
impl Host {
    pub(super) async fn start(
        c: &Context,
        dir: &std::path::Path,
        agent: &AgentClient,
    ) -> Result<Self> {
        let mut host = Self::launch(c, dir, agent).await?;
        host.begin_serving().await?;
        host.ready().await?;
        Ok(host)
    }
    pub(super) async fn launch(
        c: &Context,
        dir: &std::path::Path,
        agent: &AgentClient,
    ) -> Result<Self> {
        let port = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = port.local_addr()?;
        let id = Uuid::new_v4();
        let mut cfg =
            crate::host_t2_support::configuration(&c.inputs, &c.profile, addr, id).await?;
        cfg["agent_pki"] = json!({"mode":"step_ca","endpoint":{"origin":"https://agent.example.test"},"lifetime":{"mode":"development","days":1}});
        cfg["device_pki"] = json!([agent.provider]);
        cfg["background"]["planning_concurrency"] = json!(2);
        cfg["background"]["device_concurrency"] = json!(2);
        cfg["inventory_runtime"]["pass_seconds"] = json!(110);
        cfg["inventory_runtime"]["drain_seconds"] = json!(111);
        cfg["http"]["total_drain_seconds"] = json!(120);
        let config: crate::config::Config = serde_json::from_value(cfg.clone())?;
        let budget = config.background.compile(&config)?.connection_limit;
        let path = dir.join(format!("{id}.json"));
        std::fs::write(&path, serde_json::to_vec(&cfg)?)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let log = dir.join(format!("{id}.log"));
        drop(port);
        let child = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                CASE,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(HOST_CONFIG, path)
            .env("PGAPPNAME", format!("mixed-{id}"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(File::create(&log)?)
            .kill_on_drop(true)
            .spawn()?;
        let pid = child.id().context("host PID")?;
        Ok(Self {
            child,
            address: addr,
            pid,
            log,
            budget,
            application: format!("mixed-{id}"),
        })
    }
    pub(super) async fn begin_serving(&mut self) -> Result<()> {
        use tokio::io::AsyncWriteExt;
        self.child
            .stdin
            .take()
            .context("host startup gate")?
            .write_all(&[1])
            .await?;
        Ok(())
    }
    pub(super) async fn ready(&mut self) -> Result<()> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()?;
        timeout(Duration::from_secs(60), async {
            loop {
                ensure!(
                    self.child.try_wait()?.is_none(),
                    "host exited before readiness: {}",
                    std::fs::read_to_string(&self.log)?
                );
                if let Ok(response) = client
                    .get(format!("http://{}/readyz", self.address))
                    .header("host", "mdm.example.test")
                    .header("x-rss-public-origin", "https://mdm.example.test")
                    .header("x-forwarded-for", "127.0.0.1")
                    .send()
                    .await
                    && response.status().is_success()
                {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("host readiness")??;
        Ok(())
    }
    pub(super) fn log_size(&self) -> Result<u64> {
        Ok(std::fs::metadata(&self.log)?.len())
    }
    pub(super) fn waits(&self, from: u64) -> Result<Value> {
        use std::io::{Seek, SeekFrom};
        let mut file = File::open(&self.log)?;
        file.seek(SeekFrom::Start(from))?;
        let mut checkout = Vec::new();
        let mut permit = Vec::new();
        for line in BufReader::new(file).lines() {
            if let Ok(v) = serde_json::from_str::<Value>(&line?) {
                if let Some(seconds) = v["fields"]["acquired_after_secs"].as_f64() {
                    checkout.push((seconds * 1e6).round() as u64);
                }
                if let Some(us) = v["fields"]["permit_us"].as_u64() {
                    permit.push(us);
                }
            }
        }
        let quantiles = |mut values: Vec<u64>| {
            values.sort_unstable();
            json!({"n":values.len(),"p50":values.get(values.len()/2),"p95":values.get(values.len()*95/100),"max":values.last()})
        };
        Ok(
            json!({"host":self.application,"projection_checkout_us":quantiles(checkout),"dispatch_permit_us":quantiles(permit)}),
        )
    }
    pub(super) async fn signal(&self, signal: &str) -> Result<()> {
        ensure!(
            Command::new("kill")
                .args([signal, &self.pid.to_string()])
                .status()
                .await?
                .success()
        );
        Ok(())
    }
    pub(super) async fn stop(mut self) -> Result<()> {
        self.signal("-TERM").await?;
        ensure!(
            timeout(Duration::from_secs(80), self.child.wait())
                .await??
                .success(),
            "unclean host shutdown"
        );
        Ok(())
    }
}

async fn resident(pid: u32) -> Result<u64> {
    let output = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .await?;
    ensure!(output.status.success(), "host RSS unavailable");
    Ok(std::str::from_utf8(&output.stdout)?.trim().parse::<u64>()? * 1024)
}

pub(super) async fn rss(hosts: &[&Host]) -> Result<Vec<u64>> {
    let mut current = Vec::new();
    for host in hosts {
        current.push(resident(host.pid).await?);
    }
    Ok(current)
}
pub(super) struct RssSamples {
    initial: Vec<u64>,
    stop: tokio::sync::oneshot::Sender<()>,
    sampler: tokio::task::JoinHandle<Result<(usize, Vec<u64>)>>,
}
impl RssSamples {
    pub(super) async fn start(hosts: &[&Host]) -> Result<Self> {
        let pids: Vec<_> = hosts.iter().map(|host| host.pid).collect();
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        let (baseline, first) = tokio::sync::oneshot::channel();
        let sampler = tokio::spawn(async move {
            let mut peak = Vec::with_capacity(pids.len());
            for pid in &pids {
                peak.push(resident(*pid).await?);
            }
            baseline
                .send(peak.clone())
                .map_err(|_| anyhow::anyhow!("RSS observer closed"))?;
            let mut samples = 1;
            loop {
                tokio::select! { _=&mut stopped=>break, _=sleep(Duration::from_millis(25))=>{} }
                for (i, pid) in pids.iter().enumerate() {
                    peak[i] = peak[i].max(resident(*pid).await?);
                }
                samples += 1;
            }
            Ok((samples, peak))
        });
        let initial = first.await.context("first host RSS sample")?;
        Ok(Self {
            initial,
            stop,
            sampler,
        })
    }
    pub(super) async fn finish(self) -> Result<(Vec<u64>, usize, Vec<u64>)> {
        let _ = self.stop.send(());
        let (samples, peak) = self.sampler.await??;
        Ok((self.initial, samples, peak))
    }
}
