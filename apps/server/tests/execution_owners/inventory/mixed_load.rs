//! Sample independent production serve processes while the original business UPSERT is waiting.
//! ref: SQLx v0.9.0 sqlx-core/src/pool/inner.rs (inclusive checkout time).
#![allow(
    clippy::disallowed_methods,
    reason = "T2 measures real wall-clock delays across independent processes"
)]
use super::*;
use anyhow::{Context as _, Result, ensure};
use std::{collections::BTreeMap, time::Duration};
use tokio::time::{Instant, sleep, timeout};

const HOST_CONFIG: &str = "RSS_MDM_T2_MIXED_HOST";
const CASE: &str = "assembly::execution_owners_t2::inventory::mixed_load::mixed_host_capacity";
const LARGE: usize = 248; // 15.5 MiB of values under the product's 16 MiB encoded value budget.

mod boundaries;
mod host;
mod latency;
use host::{AgentClient, Host, RssSamples, rss};
mod report;
use report::*;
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
            let (member,published):(bool,bool)=sqlx::query_as(
                "SELECT EXISTS (
                    SELECT FROM mdm_group.groups g
                    JOIN mdm_group.member_runs m ON (m.tenant_id,m.id)=(g.tenant_id,g.member_set)
                    CROSS JOIN LATERAL (
                        SELECT d.decision FROM mdm_group.decision_history(g.tenant_id,m.id) d
                        WHERE d.object_kind=0 AND d.object_id=$4
                        ORDER BY d.base_calculation DESC LIMIT 1
                    ) latest
                    WHERE g.tenant_id=$1::uuid AND g.id=$2 AND m.phase='published' AND latest.decision='match'
                 ), EXISTS (
                    SELECT FROM mdm_scope.scopes s JOIN mdm_scope.scope_channel_results r
                      ON (r.tenant_id,r.run)=(s.tenant_id,s.resolution)
                    WHERE s.tenant_id=$1::uuid AND s.id=$3 AND r.matched AND r.device=$4 AND r.channel='agent'
                 )")
                .bind(h.c.tenant.to_string()).bind(group).bind(scope).bind(h.p.device().into_uuid()).fetch_one(&h.c.operator).await?;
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

async fn command_latency(
    h: &Harness,
    version: Uuid,
    host: &Host,
    agent: &AgentClient,
    phase: &str,
) -> Result<()> {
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
            if let Some(offer) = agent.claim(host, &claim).await?.task() {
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
        json!({"tenant":h.c.tenant.to_string(),"accepted_to_offer_us":elapsed,"host":host.application,"phase":phase})
    );
    Ok(())
}

async fn application(observer: &sqlx::PgPool, pid: i32) -> Result<String> {
    Ok(
        sqlx::query_scalar("SELECT application_name FROM pg_stat_activity WHERE pid=$1")
            .bind(pid)
            .fetch_one(observer)
            .await?,
    )
}
async fn peer_report(
    observer: &sqlx::PgPool,
    incumbent: &Host,
    peer: &Harness,
    new_tenant: bool,
    peer_items: usize,
) -> Result<(Report, sqlx::Transaction<'static, sqlx::Postgres>, String)> {
    // Direct initial discovery of the new tenant to a second process. The
    // incumbent caches claims, including fenced claims, until restart.
    if new_tenant {
        incumbent.signal("-STOP").await?;
        let initial = report(peer, 1, false).await?;
        settled(peer, &initial)
            .await
            .context("new peer's first projection")?;
    }
    let (gate, blocker) = gate(peer).await?;
    let b = report(peer, peer_items, new_tenant).await?;
    let (pid, _) = crate::authority_t2_support::wait_for_blocked_attempt(
        observer,
        blocker,
        "INSERT INTO mdm.inventory",
    )
    .await
    .context("healthy tenant projection")?;
    let writer = application(observer, pid).await?;
    if new_tenant {
        incumbent.signal("-CONT").await?;
        ensure!(
            incumbent.application != writer,
            "independent projection writers required"
        );
    }
    Ok((b, gate, writer))
}
async fn peer_effects(
    peer: &Harness,
    b: &Report,
    business: Option<(Uuid, (Uuid, Uuid), &AgentClient)>,
    release: Instant,
    host: &Host,
) -> Result<()> {
    if let Some((version, group, agent)) = business {
        let commands = async {
            for _ in 0..5 {
                command_latency(peer, version, host, agent, "blocked_peer").await?;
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
    Ok(())
}
#[expect(
    clippy::cognitive_complexity,
    reason = "keep the measured lock, release and commit boundaries in chronological order"
)]
async fn trial(
    hosts: &[&Host],
    h: &Harness,
    peer: &Harness,
    items: usize,
    peer_items: Option<usize>,
    business: Option<(Uuid, (Uuid, Uuid), &AgentClient)>,
) -> Result<()> {
    use crate::authority_t2_support::{blocked_attempt, wait_for_blocked_attempt};
    let offsets = hosts
        .iter()
        .map(|host| host.log_size())
        .collect::<Result<Vec<_>>>()?;
    let sampler = RssSamples::start(hosts).await?;
    let observer = h.c.inputs.pool(&h.c.profile, "postgres").await?;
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
    let writer = application(&observer, wait.0).await?;
    let incumbent = hosts
        .iter()
        .find(|host| host.application == writer)
        .context("unknown projection writer")?;
    let mut writers = vec![writer];
    let b = if let Some(peer_items) = peer_items {
        let (report, gate, writer) =
            peer_report(&observer, incumbent, peer, business.is_some(), peer_items).await?;
        second = Some(gate);
        writers.push(writer);
        Some(report)
    } else {
        None
    };
    let pending = progress(h, &a).await?;
    ensure!(
        pending == (true, false),
        "reference should be durable before field write"
    );
    let held = rss(hosts).await?;
    let client_counts:Vec<(String,i64)>=sqlx::query_as("SELECT CASE WHEN application_name LIKE 'mixed-%' THEN application_name ELSE 'other' END,count(*) FROM pg_stat_activity WHERE backend_type='client backend' GROUP BY 1").fetch_all(&observer).await?;
    let mut peer_us = None;
    if let (Some(gate_b), Some(b)) = (second, b.as_ref()) {
        gate_b.rollback().await?;
        let release = Instant::now();
        peer_effects(peer, b, business, release, hosts.last().unwrap()).await?;
        peer_us = Some(release.elapsed().as_micros());
        ensure!(
            blocked_attempt(&observer, pid, "INSERT INTO mdm.inventory").await?
                == Some(wait.clone()),
            "slow projection completed before healthy tenant"
        );
    }
    let gate_us = locked.elapsed().as_micros();
    gate_a.rollback().await?;
    settled(h, &a).await?;
    let settled_us = start.elapsed().as_micros();
    let timing = writer_times(&observer, &[&a.batch], &wait.1, &lsn).await?;
    let (base, samples, peak) = sampler.finish().await?;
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
        json!({"hosts":hosts.len(),"simultaneous_blocked_tasks":reports.len(),"writers":writers,"pool_waits":waits,"active_clients":client_counts,"rss_base":base,"rss_held":held,"rss_peak":peak,"rss_samples":samples,"seal_us":sealed,"slow_settled_us":settled_us,"joint_peer_business_us":peer_us,"observed_test_gate_us":gate_us,"writer":timing,"reports":reports})
    );
    observer.close().await;
    Ok(())
}

// Seal before startup so no enqueue hint can reach the next worker.
async fn queued_reports(h: &Harness) -> Result<Vec<Report>> {
    let mut reports = Vec::new();
    for items in [1, LARGE, 1] {
        reports.push(report(h, items, false).await?);
    }
    let ids: Vec<_> = reports.iter().map(|r| r.id).collect();
    let queued:i64=sqlx::query_scalar("SELECT count(*) FROM mdm_access.collection_runs WHERE tenant_id=$1::uuid AND id=ANY($2) AND delivery_pending").bind(h.c.tenant.to_string()).bind(ids.as_slice()).fetch_one(&h.c.operator).await?;
    ensure!(queued == 3);
    Ok(reports)
}

async fn batch_gate(
    observer: &sqlx::PgPool,
    batch: &str,
) -> Result<(sqlx::Transaction<'static, sqlx::Postgres>, i32)> {
    sqlx::query("INSERT INTO public.trial_hold VALUES ($1)")
        .bind(batch)
        .execute(observer)
        .await?;
    let mut large_gate = observer.begin().await?;
    let blocker = sqlx::query_scalar(
        "SELECT pg_backend_pid() FROM public.trial_hold WHERE batch=$1 FOR UPDATE",
    )
    .bind(batch)
    .fetch_one(&mut *large_gate)
    .await?;
    Ok((large_gate, blocker))
}

async fn page_writes(
    h: &Harness,
    observer: &sqlx::PgPool,
    reports: &[Report],
) -> Result<(Vec<i64>, Vec<i64>)> {
    let batches: Vec<_> = reports.iter().map(|r| r.batch.as_str()).collect();
    let middle = &reports[1].batch;
    let groups:Vec<i64>=sqlx::query_scalar("SELECT count(DISTINCT document->>'batch_id') FROM mdm.inventory_history WHERE tenant_id=$1::uuid AND document->>'batch_id'=ANY($2) GROUP BY xmin::text ORDER BY 1 DESC").bind(h.c.tenant.to_string()).bind(batches.as_slice()).fetch_all(&h.c.operator).await?;
    ensure!(groups == [3], "mixed report effects by writer: {groups:?}");
    let chunks:Vec<(i64,i64)>=sqlx::query_as("SELECT items,bind_bytes FROM public.trial_arrays WHERE xmin=(SELECT xmin FROM public.trial_fields WHERE batch=$1) ORDER BY bind_bytes DESC").bind(middle).fetch_all(observer).await?;
    ensure!(chunks.iter().map(|row| row.0).sum::<i64>() == LARGE as i64 + 2);
    Ok((groups, chunks.into_iter().map(|row| row.1).collect()))
}

async fn sample_page(
    h: &Harness,
    hot: &mut Host,
    observer: &sqlx::PgPool,
    reports: &[Report],
    gates: [(sqlx::Transaction<'static, sqlx::Postgres>, i32); 2],
) -> Result<(Value, String)> {
    let [(first_gate, first_blocker), (large_gate, blocker)] = gates;
    let sampler = RssSamples::start(&[hot]).await?;
    hot.begin_serving().await?;
    crate::authority_t2_support::wait_for_blocked_attempt(
        observer,
        first_blocker,
        "INSERT INTO mdm.inventory",
    )
    .await?;
    let first_field_blocked = rss(&[hot]).await?;
    first_gate.rollback().await?;
    let (writer, started) = crate::authority_t2_support::wait_for_blocked_attempt(
        observer,
        blocker,
        "INSERT INTO mdm.inventory",
    )
    .await?;
    ensure!(application(observer, writer).await? == hot.application);
    let held = rss(&[hot]).await?;
    large_gate.rollback().await?;
    hot.ready().await?;
    for report in reports {
        settled(h, report).await?;
    }
    let (base, samples, peak) = sampler.finish().await?;
    ensure!(samples > 0);
    Ok((
        json!({"before_serve":base,"first_field_blocked":first_field_blocked,"large_locked":held,"peak":peak,"samples":samples}),
        started,
    ))
}

async fn queued_page(h: &Harness, dir: &std::path::Path, agent: &AgentClient) -> Result<()> {
    let reports = queued_reports(h).await?;
    let observer = h.c.inputs.pool(&h.c.profile, "postgres").await?;
    let lsn: String = sqlx::query_scalar("SELECT pg_current_wal_insert_lsn()::text")
        .fetch_one(&observer)
        .await?;
    let (first_gate, first_blocker) = gate(h).await?;
    let middle = &reports[1].batch;
    let (large_gate, blocker) = batch_gate(&observer, middle).await?;
    let mut hot = Host::launch(&h.c, dir, agent).await?;
    let (residency, started) = sample_page(
        h,
        &mut hot,
        &observer,
        &reports,
        [(first_gate, first_blocker), (large_gate, blocker)],
    )
    .await?;
    let waits = hot.waits(0)?;
    ensure!(waits["projection_checkout_us"]["n"].as_u64().unwrap_or(0) > 0);
    let batches: Vec<_> = reports.iter().map(|r| r.batch.as_str()).collect();
    let timing = writer_times(&observer, &batches, &started, &lsn).await?;
    let (groups, chunks) = page_writes(h, &observer, &reports).await?;
    observer.close().await;
    eprintln!(
        "inventory_queued_page {}",
        json!({"reports":reports.len(),"reports_by_writer":groups,"rss":residency,"pool_waits":waits,"writer":timing,"array_bind_bytes_per_statement":chunks,"reference_bytes":reports.iter().map(|r|r.canonical).sum::<usize>(),"progress_document_bytes":reports.iter().map(|r|r.progress).sum::<usize>(),"decoded_change_bytes":reports.iter().map(|r|r.body).sum::<usize>()})
    );
    hot.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "T2: measure resident Inventory reports, pool contention and healthy business progress across installed hosts"]
async fn mixed_host_capacity() -> Result<()> {
    if let Some(path) = std::env::var_os(HOST_CONFIG) {
        // The parent can take the first process sample before any database pool
        // opens or the startup projection reads the enqueued reports.
        let mut start = [0];
        std::io::Read::read_exact(&mut std::io::stdin().lock(), &mut start)?;
        ensure!(start == [1]);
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
    let observer = a.c.inputs.pool(&a.c.profile, "postgres").await?;
    sqlx::raw_sql(include_str!("mixed_load/observation.sql"))
        .execute(&observer)
        .await?;
    observer.close().await;
    let agent = AgentClient::open(&c).await?;
    let started = Instant::now();
    let first = report(&a, 1, false).await?;
    let mut backlog = vec![first];
    for _ in 0..7 {
        backlog.push(report(&a, 1, false).await?);
    }
    let other = report(&b, 1, false).await?;
    let host = Host::start(&a.c, dir.path(), &agent).await?;
    let drain = async {
        for (n, r) in backlog.iter().enumerate() {
            settled(&a, r).await?;
            eprintln!(
                "inventory_backlog {}",
                json!({"tenant":a.c.tenant.to_string(),"completed":n+1,"remaining_to_check":8-n-1,"elapsed_us":started.elapsed().as_micros()})
            );
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(drain, settled(&b, &other))?;
    trial(&[&host], &a, &b, 1, None, None).await?;
    trial(&[&host], &a, &b, LARGE, None, None).await?;
    trial(&[&host], &a, &b, LARGE, Some(1), None).await?;
    trial(&[&host], &a, &b, LARGE, Some(LARGE), None).await?;
    latency::sample(&host, &a, &b).await?;
    let peer = Host::start(&a.c, dir.path(), &agent).await?;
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
    for _ in 0..5 {
        command_latency(&c, version, &peer, &agent, "baseline").await?;
    }
    trial(
        &[&host, &peer],
        &a,
        &c,
        LARGE,
        Some(LARGE),
        Some((version, group, &agent)),
    )
    .await?;
    tokio::try_join!(host.stop(), peer.stop())?;
    queued_page(&a, dir.path(), &agent).await?;
    boundaries::write_page_and_resume(&a).await?;
    c.close().await?;
    b.close().await?;
    a.close().await
}
