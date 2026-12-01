//! Sample independent production serve processes while the original business UPSERT is waiting.
//! ref: SQLx v0.9.0 sqlx-core/src/pool/inner.rs (inclusive checkout time).
#![allow(
    clippy::disallowed_methods,
    reason = "T2 measures real wall-clock delays across independent processes"
)]
use super::*;
use anyhow::{Context as _, Result, ensure};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader},
    path::PathBuf,
    process::Stdio,
    time::Duration,
};
use tokio::{
    process::{Child, Command},
    time::{Instant, sleep, timeout},
};

const HOST_CONFIG: &str = "RSS_MDM_T2_MIXED_HOST";
const CASE: &str = "assembly::execution_owners_t2::inventory::mixed_load::mixed_host_capacity";
const LARGE: usize = 248; // 15.5 MiB of values under the product's 16 MiB encoded value budget.

struct Host {
    child: Child,
    pid: u32,
    log: PathBuf,
    budget: u32,
    application: String,
}
impl Host {
    async fn start(c: &Context, dir: &std::path::Path) -> Result<Self> {
        let port = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = port.local_addr()?;
        let id = Uuid::new_v4();
        let mut cfg =
            crate::host_t2_support::configuration(&c.inputs, &c.profile, addr, id).await?;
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
        let mut child = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                CASE,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(HOST_CONFIG, path)
            .env("PGAPPNAME", format!("mixed-{id}"))
            .stdout(Stdio::null())
            .stderr(File::create(&log)?)
            .kill_on_drop(true)
            .spawn()?;
        let pid = child.id().context("host PID")?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()?;
        timeout(Duration::from_secs(60), async {
            loop {
                ensure!(
                    child.try_wait()?.is_none(),
                    "host exited before readiness: {}",
                    std::fs::read_to_string(&log)?
                );
                if let Ok(response) = client
                    .get(format!("http://{addr}/readyz"))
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
        Ok(Self {
            child,
            pid,
            log,
            budget,
            application: format!("mixed-{id}"),
        })
    }
    fn log_size(&self) -> Result<u64> {
        Ok(std::fs::metadata(&self.log)?.len())
    }
    fn waits(&self, from: u64) -> Result<Value> {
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
    async fn stop(mut self) -> Result<()> {
        ensure!(
            Command::new("kill")
                .args(["-TERM", &self.pid.to_string()])
                .status()
                .await?
                .success()
        );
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

struct Report {
    id: Uuid,
    batch: String,
    canonical: usize,
    progress: usize,
    body: usize,
    value_bytes: usize,
}
fn fields() -> Result<[FieldDefinition; 2]> {
    let make = |key: &str, value_type, searchable| {
        Ok::<_, anyhow::Error>(FieldDefinition {
            key: FieldKey::parse(key)?,
            version: 1,
            value_type,
            nullable: false,
            manual: false,
            sources: [(Source::AgentScript, 0)].into(),
            platforms: [Platform::Windows].into(),
            sensitivity: Sensitivity::Standard,
            unit: None,
            searchable,
            item_key: None,
            time_series: None,
        })
    };
    Ok([
        make("custom.load.ready", ValueType::Boolean, true)?,
        make(
            "custom.load.payload",
            ValueType::Array {
                items: Box::new(ValueType::String {
                    max_length: 65536,
                    allow_empty: false,
                }),
                max_items: LARGE as u32,
            },
            false,
        )?,
    ])
}

async fn register(h: &Harness) -> Result<()> {
    let tenant = h.c.tenant;
    let device = *h.p.device();
    let mut tx = command::seed_transaction(&h.c).await?;
    let [flag, payload] = fields()?;
    for field in [&flag, &payload] {
        ensure!(rss_mdm_inventory_postgres::publish_field_in(&mut tx, tenant, 0, field).await?);
    }
    sqlx::query("INSERT INTO mdm_access.report_sources(tenant_id,device,source,epoch,enabled) VALUES($1::uuid,$2,'agent.script',$3,true)").bind(tenant.to_string()).bind(device.into_uuid()).bind(Uuid::new_v4()).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn report(h: &Harness, items: usize, ready: bool) -> Result<Report> {
    let now = now();
    let id = Uuid::new_v4();
    let mut tx = command::seed_transaction(&h.c).await?;
    let tenant = h.c.tenant;
    let device = *h.p.device();
    let [flag, payload] = fields()?;
    let width = if items == LARGE { 65536 } else { 8 };
    let value = Scalar::Array(
        (0..items)
            .map(|i| Scalar::String(format!("{id}-{i}").chars().cycle().take(width).collect()))
            .collect(),
    );
    let inputs = BTreeMap::from([
        (
            flag.key,
            NativeValue::Value(CollectedValue::Value(Scalar::Boolean(ready))),
        ),
        (
            payload.key,
            NativeValue::Value(CollectedValue::Value(value)),
        ),
    ]);
    let definition = CollectionDefinition::new(
        "mixed-load",
        1,
        Source::AgentScript,
        [flag, payload]
            .into_iter()
            .map(|definition| CollectionField {
                definition,
                scope: CollectionScope::Device,
            })
            .collect(),
    )?;
    let task = Uuid::new_v4();
    enterprise::start_in(&mut tx, tenant, device, task, id, definition.clone(), now).await?;
    let progress = CollectionProgress::native(definition, inputs, now)?;
    let body = progress
        .body()?
        .context("complete native snapshot")?
        .changes()
        .iter()
        .filter_map(|v| v.value())
        .map(<[u8]>::len)
        .sum::<usize>();
    ensure!(body >= items * width, "native value was rejected");
    enterprise::accept_in(
        &mut tx,
        tenant,
        enterprise::Report {
            device,
            task,
            attempt: id,
            progress,
            now,
            observed_at: now,
            project: true,
            trusted: true,
        },
    )
    .await?;
    let (canonical,progress):(i32,i32)=sqlx::query_as("SELECT octet_length(r.batch),octet_length(p.document) FROM mdm_access.collection_runs r JOIN mdm.collection_results p ON p.tenant_id=r.tenant_id AND p.run=r.id::text WHERE r.tenant_id=$1::uuid AND r.id=$2").bind(tenant.to_string()).bind(id).fetch_one(&mut *tx).await?;
    let run = rss_mdm_inventory_service::collection::store::read_on(
        rss_mdm_install_support::StorageProfile::Mdm,
        &mut tx,
        &tenant.to_string(),
        id,
    )
    .await?;
    let batch = run
        .batch()
        .context("sealed batch")?
        .id()
        .as_str()
        .to_owned();
    tx.commit().await?;
    Ok(Report {
        id,
        batch,
        canonical: canonical as usize,
        progress: progress as usize,
        body,
        value_bytes: items * width,
    })
}

async fn progress(h: &Harness, r: &Report) -> Result<(bool, bool)> {
    Ok(sqlx::query_as("SELECT NOT delivery_pending,EXISTS(SELECT FROM mdm.inventory_history h WHERE h.tenant_id=r.tenant_id AND h.document->>'batch_id'=$3) FROM mdm_access.collection_runs r WHERE tenant_id=$1::uuid AND id=$2").bind(h.c.tenant.to_string()).bind(r.id).bind(&r.batch).fetch_one(&h.c.operator).await?)
}
async fn settled(h: &Harness, r: &Report) -> Result<()> {
    timeout(Duration::from_secs(75), async {
        while progress(h, r).await? != (true, true) {
            sleep(Duration::from_millis(25)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("report settlement")?
}
async fn gate(h: &Harness) -> Result<(sqlx::Transaction<'static, sqlx::Postgres>, i32)> {
    let mut tx = command::seed_transaction(&h.c).await?;
    let pid=sqlx::query_scalar("SELECT pg_backend_pid() FROM mdm.inventory WHERE tenant_id=$1::uuid AND field='custom.load.payload' FOR UPDATE").bind(h.c.tenant.to_string()).fetch_one(&mut *tx).await?;
    Ok((tx, pid))
}

async fn group_scope(h: &Harness) -> Result<(Uuid, Uuid)> {
    use crate::assembly::owner_boundaries_t2 as groups;
    use rss_mdm_authorization_service::Permission as P;
    let account =
        h.c.account(&[P::InventoryRead, P::GroupRead, P::GroupWrite])
            .await?;
    let p = h.c.authenticate(&account).await?;
    let owners = groups::Owners::open(&h.c).await?;
    let id=owners.create(&h.c,&p,Some(serde_json::from_value(json!({"selector":{"kind":"device"},"quantifier":"one","criteria":{"kind":"predicate","field":"custom.load.ready","op":"eq","value":{"kind":"boolean","value":true}}}))?)).await?;
    let scope = groups::scope(&h.c, &[id]).await?;
    owners.storage.runtime.close().await;
    Ok((id, scope))
}

async fn business_latency(h: &Harness, (group, scope): (Uuid, Uuid), from: Instant) -> Result<()> {
    let mut group_us = None;
    timeout(Duration::from_secs(65),async{
        loop{
            let (member,published):(bool,bool)=sqlx::query_as("SELECT EXISTS(SELECT FROM mdm_group.groups g JOIN mdm_group.member_runs m ON(m.tenant_id,m.id)=(g.tenant_id,g.member_set) JOIN mdm_group.member_rows r ON(r.tenant_id,r.run_id)=(m.tenant_id,m.id) WHERE g.tenant_id=$1::uuid AND g.id=$2 AND m.phase='published' AND r.matched AND r.object_id=$4),EXISTS(SELECT FROM mdm_scope.scopes s JOIN mdm_scope.scope_channel_results r ON(r.tenant_id,r.run)=(s.tenant_id,s.resolution) WHERE s.tenant_id=$1::uuid AND s.id=$3 AND r.matched AND r.device=$4 AND r.channel='agent')").bind(h.c.tenant.to_string()).bind(group).bind(scope).bind(h.p.device().into_uuid()).fetch_one(&h.c.operator).await?;
            if member{group_us.get_or_insert(from.elapsed().as_micros());}
            if member && published {break;}
            sleep(Duration::from_millis(25)).await;
        }
        Ok::<_,anyhow::Error>(())
    }).await.context("matched Group/Scope publication")??;
    eprintln!(
        "inventory_business {}",
        json!({"tenant":h.c.tenant.to_string(),"group_observed_us":group_us,"scope_observed_us":from.elapsed().as_micros()})
    );
    Ok(())
}

async fn command_latency(h: &Harness, version: Uuid) -> Result<()> {
    let id = Uuid::new_v4();
    ensure!(matches!(
        h.admit(version, id).await?,
        w::PolicyEventDecision::Accepted { .. }
    ));
    let start = Instant::now();
    let (offer, elapsed) = timeout(Duration::from_secs(40), async {
        loop {
            let claim = w::TaskClaimRequest::new(
                Uuid::new_v4(),
                vec![w::ExecutorProfile::PowerShell7],
                context(),
            )?;
            if let Some(offer) = h.delivery.claim(&h.p, &claim, &request(&h.c)).await?.task() {
                ensure!(offer.payload.task_id() == id);
                return Ok::<_, anyhow::Error>((offer.clone(), start.elapsed().as_micros()));
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .context("signed command delivery")??;
    h.event(&offer, w::TaskEvent::Received).await?;
    h.event(&offer, w::TaskEvent::Start).await?;
    let at = now();
    h.event(
        &offer,
        w::TaskEvent::Result(w::TaskResult::new(
            Some(0),
            w::OutputQuality::Complete,
            json!({"ok":true}),
            w::TaskDiagnostics::new(String::new(), String::new(), 1, at, None)?,
            at,
        )?),
    )
    .await?;
    eprintln!(
        "inventory_command {}",
        json!({"tenant":h.c.tenant.to_string(),"accepted_to_offer_us":elapsed})
    );
    Ok(())
}

async fn sizes(h: &Harness, r: &Report) -> Result<Value> {
    let (items,array_bytes):(i64,i64)=sqlx::query_as("SELECT count(*),sum(item_bytes)::bigint FROM mdm.inventory i JOIN mdm.array_items a ON(a.tenant_id,a.version)=(i.tenant_id,i.value_version) WHERE i.tenant_id=$1::uuid AND i.batch_id=$2").bind(h.c.tenant.to_string()).bind(&r.batch).fetch_one(&h.c.operator).await?;
    ensure!(items > 0 && array_bytes >= r.value_bytes as i64);
    // The near-limit array occupies its own field group. Count the PG binary
    // array headers, per-value lengths and fixed bind sizes in fields.rs.
    let fields:i64=sqlx::query_scalar("SELECT (max(17*4+6*20+2*16+2*8+octet_length(journal)+octet_length(generation)+octet_length(scope)+octet_length(coverage)+octet_length(batch_id)+octet_length(source)+octet_length(epoch))*$3+sum(6*4+8+octet_length(field)+octet_length(field_scope)+octet_length(state)+coalesce(octet_length(value),0)+coalesce(octet_length(value_version),0)))::bigint FROM mdm.inventory WHERE tenant_id=$1::uuid AND batch_id=$2").bind(h.c.tenant.to_string()).bind(&r.batch).bind(if items==LARGE as i64 {2i64} else {1}).fetch_one(&h.c.operator).await?;
    Ok(
        json!({"tenant":h.c.tenant.to_string(),"batch":r.batch,"reference_bytes":r.canonical,"progress_document_bytes":r.progress,
        "decoded_change_bytes":r.body,"input_value_bytes":r.value_bytes,"normalized_items":items,"normalized_bytes":array_bytes,"field_bind_bytes":fields}),
    )
}

async fn trial(
    hosts: &[&Host],
    h: &Harness,
    peer: &Harness,
    items: usize,
    mixed: bool,
    business: Option<(Uuid, (Uuid, Uuid))>,
) -> Result<()> {
    use crate::authority_t2_support::{blocked_attempt, wait_for_blocked_attempt};
    let offsets = hosts
        .iter()
        .map(|host| host.log_size())
        .collect::<Result<Vec<_>>>()?;
    let mut base = Vec::new();
    for host in hosts {
        base.push(resident(host.pid).await?);
    }
    let pids: Vec<_> = hosts.iter().map(|host| host.pid).collect();
    let stop = tokio_util::sync::CancellationToken::new();
    let sample_stop = stop.clone();
    let sampler = tokio::spawn(async move {
        let mut peak = vec![0; pids.len()];
        let mut samples = 0;
        loop {
            for (i, pid) in pids.iter().enumerate() {
                peak[i] = peak[i].max(resident(*pid).await?);
            }
            samples += 1;
            tokio::select! {_=sample_stop.cancelled()=>break,_=sleep(Duration::from_millis(25))=>{}}
        }
        Ok::<_, anyhow::Error>((samples, peak))
    });
    let observer = h.c.inputs.pool(&h.c.profile, "postgres").await?;
    sqlx::query("CREATE EXTENSION IF NOT EXISTS pg_walinspect")
        .execute(&observer)
        .await?;
    let lsn: String = sqlx::query_scalar("SELECT pg_current_wal_insert_lsn()::text")
        .fetch_one(&observer)
        .await?;
    let (gate_a, pid) = gate(h).await?;
    let mut second = None;
    let start = Instant::now();
    let a = report(h, items, false).await?;
    let sealed = start.elapsed().as_micros();
    let wait = wait_for_blocked_attempt(&observer, pid, "INSERT INTO mdm.inventory")
        .await
        .context("slow tenant projection")?;
    let locked = Instant::now();
    let application = |pid| {
        sqlx::query_scalar::<_, String>(
            "SELECT application_name FROM pg_stat_activity WHERE pid=$1",
        )
        .bind(pid)
        .fetch_one(&observer)
    };
    let writer = application(wait.0).await?;
    ensure!(hosts.iter().any(|h| h.application == writer));
    let mut writers = vec![writer];
    let b = if mixed {
        // Reserve the second tenant for the other process during discovery only.
        // Both processes are runnable again before any business latency is timed.
        let held_host = hosts
            .iter()
            .find(|h| h.application == writers[0])
            .context("projection writer")?;
        if hosts.len() > 1 {
            ensure!(
                Command::new("kill")
                    .args(["-STOP", &held_host.pid.to_string()])
                    .status()
                    .await?
                    .success()
            );
        }
        if business.is_some() {
            // Claim a previously unseen tenant. An old process deliberately keeps
            // its fenced projection handle until restart and cannot take it back.
            let initial = report(peer, 1, false).await?;
            settled(peer, &initial)
                .await
                .context("new peer's first projection")?;
        }
        let (peer_gate, peer_pid) = gate(peer).await?;
        second = Some(peer_gate);
        let b = report(peer, 1, business.is_some()).await?;
        let (pid, _) = wait_for_blocked_attempt(&observer, peer_pid, "INSERT INTO mdm.inventory")
            .await
            .context("healthy tenant projection")?;
        writers.push(application(pid).await?);
        if hosts.len() > 1 {
            ensure!(
                Command::new("kill")
                    .args(["-CONT", &held_host.pid.to_string()])
                    .status()
                    .await?
                    .success()
            );
            ensure!(
                writers[0] != writers[1],
                "independent projection writers required"
            );
        }
        Some(b)
    } else {
        None
    };
    let pending = progress(h, &a).await?;
    ensure!(
        pending == (true, false),
        "reference should be durable before field write"
    );
    let mut held = Vec::new();
    for host in hosts {
        held.push(resident(host.pid).await?);
    }
    let client_counts:Vec<(String,i64)>=sqlx::query_as("SELECT CASE WHEN application_name LIKE 'mixed-%' THEN application_name ELSE 'other' END,count(*) FROM pg_stat_activity WHERE backend_type='client backend' GROUP BY 1").fetch_all(&observer).await?;
    let mut peer_us = None;
    if let (Some(gate_b), Some(b)) = (second, b.as_ref()) {
        gate_b.rollback().await?;
        let release = Instant::now();
        if let Some((version, group)) = business {
            let commands = async {
                for _ in 0..5 {
                    command_latency(peer, version).await?;
                }
                Ok::<_, anyhow::Error>(())
            };
            tokio::try_join!(
                settled(peer, b),
                business_latency(peer, group, release),
                commands
            )?;
        } else {
            settled(peer, b).await?;
        }
        peer_us = Some(release.elapsed().as_micros());
        ensure!(
            blocked_attempt(&observer, pid, "INSERT INTO mdm.inventory").await?
                == Some(wait.clone()),
            "slow projection completed before healthy tenant"
        );
    }
    let lock_us = locked.elapsed().as_micros();
    gate_a.rollback().await?;
    settled(h, &a).await?;
    let settled_us = start.elapsed().as_micros();
    // Match the actual projection writer's commit record to the field row.
    let tx_us:i64=sqlx::query_scalar("SELECT (extract(epoch FROM split_part(w.description,';',1)::timestamptz)*1000000-$1::text::numeric*1000000)::bigint FROM pg_get_wal_records_info($2::text::pg_lsn,pg_current_wal_flush_lsn()) w JOIN mdm.inventory i ON i.xmin=w.xid WHERE i.tenant_id=$3::uuid AND i.batch_id=$4 AND w.resource_manager='Transaction' AND w.record_type='COMMIT' LIMIT 1").bind(wait.1).bind(lsn).bind(h.c.tenant.to_string()).bind(&a.batch).fetch_one(&observer).await?;
    stop.cancel();
    let (samples, peak) = sampler.await??;
    let waits = hosts
        .iter()
        .zip(offsets)
        .map(|(host, offset)| host.waits(offset))
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        waits
            .iter()
            .any(|w| w["projection_checkout_us"]["n"].as_u64().unwrap_or(0) > 0),
        "projection checkout evidence"
    );
    let mut reports = vec![sizes(h, &a).await?];
    if let Some(b) = b {
        reports.push(sizes(peer, &b).await?);
    }
    eprintln!(
        "inventory_mixed {}",
        json!({"hosts":hosts.len(),"simultaneous_blocked_tasks":reports.len(),"writers":writers,"pool_waits":waits,"active_clients":client_counts,"rss_base":base,"rss_held":held,"rss_peak":peak,"rss_samples":samples,"seal_us":sealed,"slow_settled_us":settled_us,"joint_peer_business_us":peer_us,"lock_observed_us":lock_us,"projection_tx_us":tx_us,"reports":reports})
    );
    observer.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "T2: measure resident Inventory reports, pool contention and healthy business progress across installed hosts"]
async fn mixed_host_capacity() -> Result<()> {
    if let Some(path) = std::env::var_os(HOST_CONFIG) {
        use tracing_subscriber::prelude::*;
        tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .without_time()
                    .with_writer(std::io::stderr)
                    .with_filter(tracing_subscriber::filter::filter_fn(|meta| {
                        (meta.target() == "sqlx::pool::acquire"
                            || meta.target() == "rss_mdm.inventory_wait")
                            && *meta.level() == tracing::Level::DEBUG
                    })),
            )
            .try_init()?;
        crate::serve(
            crate::config::load(std::path::Path::new(&path))?,
            crate::signal(),
            crate::clock::monotonic(),
        )
        .await?;
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let a = Harness::open_in("inventory_mixed").await?;
    let b = Harness::open_in("inventory_mixed").await?;
    let c = Harness::open_in("inventory_mixed").await?;
    for h in [&a, &b, &c] {
        register(h).await?;
    }
    let claim = w::TaskClaimRequest::new(
        Uuid::new_v4(),
        vec![w::ExecutorProfile::PowerShell7],
        context(),
    )?;
    ensure!(
        c.delivery
            .claim(&c.p, &claim, &request(&c.c))
            .await?
            .task()
            .is_none()
    );
    let (_, version) = c.policy("mixed-delivery").await?;
    let group = group_scope(&c).await?;
    let started = Instant::now();
    let first = report(&a, 1, false).await?;
    let mut backlog = vec![first];
    for _ in 0..7 {
        backlog.push(report(&a, 1, false).await?);
    }
    let other = report(&b, 1, false).await?;
    let host = Host::start(&a.c, dir.path()).await?;
    let drain = async {
        for (n, r) in backlog.iter().enumerate() {
            settled(&a, r).await?;
            eprintln!(
                "inventory_backlog {}",
                json!({"tenant":a.c.tenant.to_string(),"completed":n+1,"queued":8-n-1,"elapsed_us":started.elapsed().as_micros()})
            );
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(drain, settled(&b, &other))?;
    trial(&[&host], &a, &b, 1, false, None).await?;
    trial(&[&host], &a, &b, LARGE, false, None).await?;
    trial(&[&host], &a, &b, LARGE, true, None).await?;
    let peer = Host::start(&a.c, dir.path()).await?;
    let available =
        crate::installation::connection_budget(&mut *a.c.operator.acquire().await?).await?;
    let other_clients:i64=sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend' AND application_name NOT LIKE 'mixed-%'").fetch_one(&a.c.operator).await?;
    ensure!(
        i64::from(host.budget + peer.budget) + other_clients <= i64::from(available),
        "aggregate installation exceeds PG budget"
    );
    eprintln!(
        "inventory_connections {}",
        json!({"per_host":[host.budget,peer.budget],"other_clients":other_clients,"available":available})
    );
    trial(&[&host, &peer], &a, &c, LARGE, true, Some((version, group))).await?;
    tokio::try_join!(host.stop(), peer.stop())?;
    c.close().await?;
    b.close().await?;
    a.close().await
}
