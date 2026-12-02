//! Installed source, Observation and Inventory under their production roles.
#![allow(
    clippy::disallowed_methods,
    reason = "sample the real PG worker and bound cross-process waits"
)]
use super::*;
use anyhow::{Context as _, Result, ensure};
use rss_mdm_inventory_service::inventory_runtime as rt;
use std::time::{Duration, Instant};
use tokio::time::{sleep, timeout};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
};
use tokio_util::sync::CancellationToken;

pub(super) async fn worker(
    h: &Harness,
    policy: &crate::config::InventoryRuntimeConfig,
    access: Arc<rss_mdm_inventory_service::Store>,
) -> Result<(
    rss_runtime::ShutdownStack,
    Arc<tokio::sync::Notify>,
    Arc<rt::Readiness>,
)> {
    let clock = rt::Clock::new(crate::clock::monotonic(), policy.compile()?);
    let stop = tokio_util::sync::CancellationToken::new();
    let control = rss_projection::Control::new(&clock, clock.startup_cutoff(), &stop);
    let observation = rt::ObservationResource::open(
        h.c.inputs.options(&h.c.profile, "mdm_runtime")?,
        clock.clone(),
    )
    .await?;
    let projection = rt::ProjectionResource::open(
        h.c.inputs.options(&h.c.profile, "mdm_runtime")?,
        clock.clone(),
        &control,
    )
    .await?;
    let inventory = Arc::new(rt::InventoryRuntime::new(
        observation.store.clone(),
        projection.store.clone(),
        access,
        h.c.database.long_operations.clone(),
        h.c.audit.clone(),
        h.c.execution().storage(),
        h.c.execution().epoch(),
        clock,
        Arc::default(),
    ));
    let mut stack = rss_runtime::ShutdownStack::try_new(
        rss_runtime::TotalDrainBudget::new(std::time::Duration::from_secs(30))?,
        Arc::new(crate::lifecycle::RuntimeTimer),
    )?;
    let mut launch = stack.startup()?.commit();
    launch.stage_resource(rss_runtime::DynManagedResource::new_box(observation));
    launch.stage_resource(rss_runtime::DynManagedResource::new_box(projection));
    let notify = Arc::new(tokio::sync::Notify::new());
    let readiness = inventory.readiness.clone();
    launch.stage_task_with_token(inventory.registration(notify.clone()));
    launch.finish();
    Ok((stack, notify, readiness))
}

fn value() -> NativeValue {
    NativeValue::Value(CollectedValue::Value(Scalar::Boolean(true)))
}

async fn counts(h: &Harness, ids: &[Uuid]) -> Result<(i64, i64, i64)> {
    Ok(sqlx::query_as("SELECT count(*) FILTER(WHERE NOT r.delivery_pending),count(b.batch_id),
        count(*) FILTER(WHERE EXISTS(SELECT FROM mdm.inventory_history i WHERE i.tenant_id=r.tenant_id AND i.document->>'batch_id'=r.id::text))
        FROM mdm_access.collection_runs r LEFT JOIN rss_observation.batches b ON
        (b.tenant_id,b.scope,b.batch_id)=(r.tenant_id,r.scope,r.id::text)
        WHERE r.tenant_id=$1::uuid AND r.id=ANY($2)")
        .bind(h.c.tenant.to_string()).bind(ids).fetch_one(&h.c.operator).await?)
}
async fn drained(h: &Harness, ids: &[Uuid]) -> Result<()> {
    let n = ids.len() as i64;
    timeout(Duration::from_secs(35), async {
        loop {
            if counts(h, ids).await? == (n, n, n) {
                return Ok::<_, anyhow::Error>(());
            }
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .context("each original report ACKed, recorded and projected")?
}
async fn charge(h: &Harness, id: Uuid) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT octet_length(attempts)::bigint+octet_length(batch)+octet_length(scope)+1024 FROM mdm_access.collection_runs WHERE id=$1 AND tenant_id=$2::uuid")
        .bind(id).bind(h.c.tenant.to_string()).fetch_one(&h.c.operator).await?)
}

fn capture() -> Result<(tempfile::NamedTempFile, tracing::subscriber::DefaultGuard)> {
    let trace = tempfile::NamedTempFile::new()?;
    use tracing_subscriber::prelude::*;
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .json()
            .without_time()
            .with_writer(std::sync::Mutex::new(trace.reopen()?))
            .with_filter(tracing_subscriber::filter::filter_fn(|meta| {
                meta.target() == "rss_mdm.inventory_wait"
            })),
    );
    let guard = tracing::subscriber::set_default(subscriber);
    Ok((trace, guard))
}
fn frames(trace: &tempfile::NamedTempFile) -> Result<Vec<Value>> {
    Ok(std::fs::read_to_string(trace.path())?
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .map(|row| row["fields"].clone())
        .collect())
}
async fn until_trace(
    trace: &tempfile::NamedTempFile,
    condition: impl Fn(&[Value]) -> bool,
) -> Result<()> {
    timeout(Duration::from_secs(20), async {
        loop {
            if condition(&frames(trace)?) {
                return Ok::<_, anyhow::Error>(());
            }
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .context("Inventory worker never reported the required outcome")?
}
// A promotion takes an incompatible lock on the product execution row.
async fn assert_epoch_held(h: &Harness) -> Result<()> {
    let mut promotion = h.c.operator.begin().await?;
    let err = sqlx::query("SELECT epoch FROM rss_transactional_messaging.tenant_epoch WHERE tenant_id=$1::uuid FOR UPDATE NOWAIT")
        .bind(h.c.tenant.to_string()).fetch_one(&mut *promotion).await.expect_err("a concurrent epoch promotion must wait");
    ensure!(
        err.as_database_error().and_then(|e| e.code()).as_deref() == Some("55P03"),
        "unexpected fence result: {err}"
    );
    promotion.rollback().await?;
    Ok(())
}
#[tokio::test]
#[ignore = "T2: without notifications healthy heads drain past oversize and locked streams under the original fence"]
async fn fair_drain_and_idle() -> Result<()> {
    let h = Harness::open_in("inventory_capacity").await?;
    let (trace, _subscriber) = capture()?;
    let wide = format!("a-{}", "wide".repeat(22));
    let (oversize, _, _) = dataset_report(&h, true, &wide, value()).await?;
    let mut slow = Vec::new();
    let mut healthy = Vec::new();
    for _ in 0..7 {
        slow.push(dataset_report(&h, false, "b-hold", value()).await?.0);
        healthy.push(dataset_report(&h, false, "z-good", value()).await?.0);
    }
    let bytes = charge(&h, healthy[0])
        .await?
        .max(charge(&h, slow[0]).await?)
        + 8;
    ensure!(charge(&h, oversize).await? > bytes);
    let tenant = h.c.tenant.to_string();
    let object:String=sqlx::query_scalar("SELECT scope::jsonb->>'object' FROM mdm_access.collection_runs WHERE tenant_id=$1::uuid AND id=$2")
        .bind(&tenant).bind(slow[0]).fetch_one(&h.c.operator).await?;
    sqlx::query(
        "INSERT INTO rss_observation.objects(tenant_id,object_id,revision) VALUES($1::uuid,$2,0)",
    )
    .bind(&tenant)
    .bind(&object)
    .execute(&h.c.operator)
    .await?;
    let mut hold = h.c.operator.begin().await?;
    let pid:i32=sqlx::query_scalar("SELECT pg_backend_pid() FROM rss_observation.objects WHERE tenant_id=$1::uuid AND object_id=$2 FOR UPDATE")
        .bind(&tenant).bind(&object).fetch_one(&mut *hold).await?;
    let mut policy = h.a.resources.config.inventory_runtime.clone();
    policy.delivery_batch = 2;
    policy.delivery_bytes = bytes as u64;
    policy.projection_batch = 1;
    policy.projection_events = 1;
    policy.pass_seconds = 2;
    policy.drain_seconds = 8;
    let started = Instant::now();
    let (stack, _disconnected, _) = worker(&h, &policy, h.c.database.inventory()).await?;
    let waiting =
        crate::authority_t2_support::wait_for_blocked_attempt(&h.c.operator, pid, "").await?;
    let (source,downstream):(i64,i64)=sqlx::query_as("SELECT count(*) FILTER(WHERE a.usename='mdm_access' AND a.xact_start IS NOT NULL AND
        EXISTS(SELECT FROM pg_locks l WHERE l.pid=a.pid AND l.locktype='advisory' AND l.granted AND l.objid=(hashtextextended(r.scope,3407) & 4294967295)::oid AND l.classid=(hashtextextended(r.scope,3407)>>32 & 4294967295)::oid)),
        count(*) FILTER(WHERE a.pid=$2 AND a.wait_event_type='Lock')
        FROM pg_stat_activity a CROSS JOIN mdm_access.collection_runs r WHERE r.id=$1 AND r.tenant_id=$3::uuid")
        .bind(slow[0]).bind(waiting.0).bind(&tenant).fetch_one(&h.c.operator).await?;
    ensure!(
        source == 1 && downstream == 1,
        "held source {source}, waiting Observation {downstream}"
    );
    assert_epoch_held(&h).await?;
    let rss = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()?;
    ensure!(rss.status.success());
    let resident_bytes = std::str::from_utf8(&rss.stdout)?.trim().parse::<u64>()? * 1024;
    let mut latencies = Vec::new();
    for id in &healthy {
        drained(&h, std::slice::from_ref(id)).await?;
        latencies.push(started.elapsed().as_micros());
    }
    ensure!(counts(&h, &slow).await? == (0, 0, 0) && counts(&h, &[oversize]).await? == (0, 0, 0));
    let initial = frames(&trace)?;
    let healthy_slices = initial
        .iter()
        .filter(|r| r["tenant"] == tenant && r["acked"].is_number())
        .count();
    ensure!(
        healthy_slices <= 4 * (healthy.len() + 1),
        "healthy heads required {healthy_slices} slices"
    );
    let healthy_attempts: Vec<_> = initial
        .iter()
        .filter(|r| {
            r["report"]
                .as_str()
                .and_then(|id| Uuid::parse_str(id).ok())
                .is_some_and(|id| healthy.contains(&id))
                && r["outcome"] == "Acknowledged"
        })
        .filter_map(|r| r["started_us"].as_u64())
        .collect();
    ensure!(healthy_attempts.len() == healthy.len());
    ensure!(
        healthy_attempts
            .windows(2)
            .all(|pair| pair[1] - pair[0] < 5_000_000),
        "observed an idle interval between eligible healthy heads: {healthy_attempts:?}"
    );
    let advancing = initial
        .iter()
        .filter(|r| r["tenant"] == tenant && r["acked"] == 1)
        .collect::<Vec<_>>();
    ensure!(advancing.len() >= healthy.len() - 1);
    ensure!(
        advancing[..healthy.len() - 1]
            .iter()
            .all(|r| r["wait_us"] == 0),
        "an eligible successor was scheduled after an idle wait"
    );
    // The first worker has drained all healthy heads by itself. Start a peer while its
    // next slow attempt is inside Observation. The peer must encounter the same source lock.
    crate::authority_t2_support::wait_for_blocked_attempt(&h.c.operator, pid, "").await?;
    let (peer, _, _) = worker(&h, &policy, h.c.database.inventory()).await?;
    until_trace(&trace, |rows| {
        rows.iter()
            .any(|r| r["outcome"] == "Busy" && r["report"] == slow[0].to_string())
    })
    .await?;
    ensure!(counts(&h, &slow).await? == (0, 0, 0));
    hold.rollback().await?;
    drained(&h, &slow).await?;
    let elapsed = started.elapsed();
    let reads = frames(&trace)?;
    let slices: Vec<_> = reads
        .iter()
        .filter(|r| r["tenant"] == tenant && r["acked"].is_number())
        .collect();
    let projections: Vec<_> = reads
        .iter()
        .filter(|r| r["tenant"] == tenant && r["applied"].is_number())
        .collect();
    let protection: Vec<_> = reads
        .iter()
        .filter(|r| {
            r["protected_us"].is_number()
                && r["report"]
                    .as_str()
                    .and_then(|s| Uuid::parse_str(s).ok())
                    .is_some_and(|id| slow.contains(&id) || healthy.contains(&id))
        })
        .collect();
    ensure!(
        slices.len() > 3
            && slices
                .iter()
                .all(|r| r["examined"].as_u64().is_some_and(|v| v <= 2)
                    && r["admitted_bytes"].as_i64().is_some_and(|v| v <= bytes))
    );
    ensure!(
        slices
            .iter()
            .filter_map(|r| r["acked"].as_u64())
            .sum::<u64>()
            == 14
            && !protection.is_empty()
    );
    ensure!(projections.iter().any(|r| r["stop"] == "EventLimit"));
    eprintln!(
        "inventory_fair_drain {}",
        json!({"slices":slices,"projections":projections,"source_guard":protection,"healthy_us":latencies,"healthy_first_attempt_us":healthy_attempts,"progress_intervals_us":latencies.windows(2).map(|w|w[1]-w[0]).collect::<Vec<_>>(),"healthy_slices":healthy_slices,"drain_us":elapsed.as_micros(),"source_connections":source,"waiting_connections":downstream,"resident_bytes":resident_bytes})
    );
    ensure!(peer.shutdown().join().await?.is_clean());
    ensure!(stack.shutdown().join().await?.is_clean());
    // Restart with a larger budget. The previously oversized batch retains its identity.
    policy.delivery_bytes = charge(&h, oversize).await? as u64;
    let (stack, notify, _) = worker(&h, &policy, h.c.database.inventory()).await?;
    drained(&h, &[oversize]).await?;
    let empty = |rows: &[Value]| {
        rows.iter()
            .filter(|r| r["tenant"] == tenant && r["examined"] == 0)
            .count()
    };
    let before = empty(&frames(&trace)?);
    until_trace(&trace, |rows| empty(rows) > before).await?;
    let idle = empty(&frames(&trace)?);
    sleep(Duration::from_millis(220)).await;
    eprintln!(
        "inventory_idle_empty_scans before={idle} after={}",
        empty(&frames(&trace)?)
    );
    ensure!(idle == empty(&frames(&trace)?), "caught-up worker spins");
    // With no more reports due, the next known native deadline must preempt the 5s idle fallback.
    let (_, task, _) = super::super::retirement::native(&h, None).await?;
    let mut tx = command::seed_transaction(&h.c).await?;
    let run:Uuid=sqlx::query_scalar("UPDATE mdm_access.collection_runs SET deadline=clock_timestamp()+interval '1 second' WHERE tenant_id=$1::uuid AND id=(SELECT collection_run FROM mdm_inventory.collection_tasks WHERE tenant_id=$1::uuid AND id=$2) RETURNING id")
        .bind(&tenant).bind(task).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    let name = format!("expiry_{}", run.simple());
    let gate = i64::from_be_bytes(run.as_bytes()[..8].try_into()?);
    let mut hold = h.c.operator.begin().await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid() FROM pg_advisory_xact_lock($1)")
        .bind(gate)
        .fetch_one(&mut *hold)
        .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE FUNCTION public.{name}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock({gate}::bigint); RETURN NEW; END $$;
        CREATE TRIGGER {name} BEFORE UPDATE ON mdm_access.collection_runs FOR EACH ROW WHEN (NEW.id='{run}' AND NEW.reason='timeout') EXECUTE FUNCTION public.{name}()")))
        .execute(&h.c.operator).await?;
    notify.notify_one();
    timeout(
        Duration::from_secs(4),
        crate::authority_t2_support::wait_for_blocked_attempt(&h.c.operator, pid, ""),
    )
    .await
    .context("known expiry before idle fallback")??;
    let new = dataset_report(&h, false, "z-good", value()).await?.0;
    notify.notify_one();
    drained(&h, &[new]).await?;
    let timed_out = || {
        sqlx::query_scalar::<_,bool>("SELECT reason IS NOT DISTINCT FROM 'timeout' FROM mdm_access.collection_runs WHERE tenant_id=$1::uuid AND id=$2")
        .bind(&tenant).bind(run).fetch_one(&h.c.operator)
    };
    ensure!(
        !timed_out().await?,
        "blocked expiry completed before independent healthy delivery"
    );
    hold.rollback().await?;
    timeout(Duration::from_secs(15), async {
        while !timed_out().await? {
            sleep(Duration::from_millis(20)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("expiry resumed after contention")??;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP TRIGGER {name} ON mdm_access.collection_runs; DROP FUNCTION public.{name}()"
    )))
    .execute(&h.c.operator)
    .await?;
    ensure!(stack.shutdown().join().await?.is_clean());
    let ordered:bool=sqlx::query_scalar("SELECT bool_and(previous IS NULL OR sequence>previous) FROM (SELECT sequence,lag(sequence) OVER(PARTITION BY scope ORDER BY log_position) previous FROM rss_observation.batches WHERE tenant_id=$1::uuid AND applicable) s")
        .bind(&tenant).fetch_one(&h.c.operator).await?;
    ensure!(ordered);
    h.close().await
}
#[tokio::test]
#[ignore = "T2: a blocked expiry hint leaves two independently eligible stream heads the shared byte allowance"]
async fn hint_timeout_keeps_the_shared_byte_budget() -> Result<()> {
    let h = Harness::open_in("inventory_capacity").await?;
    let (trace, _subscriber) = capture()?;
    let tenant = h.c.tenant.to_string();
    let first = dataset_report(&h, true, "budget-a", value()).await?.0;
    let second = dataset_report(&h, false, "budget-b", value()).await?.0;
    super::super::retirement::native(&h, None).await?;
    let name = format!("hint_{}", first.simple());
    let gate = i64::from_be_bytes(first.as_bytes()[..8].try_into()?);
    let mut hold = h.c.operator.begin().await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid() FROM pg_advisory_xact_lock($1)")
        .bind(gate)
        .fetch_one(&mut *hold)
        .await?;
    // Delay only this tenant's metadata SELECT. Source admission and exact ACK keep their normal roles.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE FUNCTION public.{name}() RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN
        IF strpos(current_query(), 'min(deadline)') > 0 THEN PERFORM pg_advisory_xact_lock({gate}::bigint); END IF; RETURN true; END $$;
        CREATE POLICY {name} ON mdm_access.collection_runs AS RESTRICTIVE FOR SELECT TO mdm_access USING (tenant_id <> '{tenant}'::uuid OR public.{name}())")))
        .execute(&h.c.operator).await?;
    let mut policy = h.a.resources.config.inventory_runtime.clone();
    let sizes = [charge(&h, first).await?, charge(&h, second).await?];
    let bytes = sizes[0].max(sizes[1]);
    ensure!(sizes[0] + sizes[1] > bytes);
    policy.delivery_bytes = bytes as u64;
    policy.delivery_batch = 2;
    policy.pass_seconds = 2;
    let (stack, _, _) = worker(&h, &policy, h.c.database.inventory()).await?;
    crate::authority_t2_support::wait_for_blocked_attempt(&h.c.operator, pid, "min(deadline)")
        .await?;
    drained(&h, &[first, second]).await?;
    let rows = frames(&trace)?;
    let events: Vec<_> = rows
        .iter()
        .filter(|r| {
            r["tenant"] == tenant
                && (r["acked"].is_number()
                    || r["deferred_report"].is_string()
                    || r["outcome"] == "Acknowledged")
        })
        .collect();
    let at = events
        .iter()
        .position(|r| r["deferred_report"].is_string())
        .context("second eligible stream must exhaust the shared byte allowance")?;
    ensure!(at > 0 && at + 3 < events.len());
    ensure!(
        events[at]["admitted_bytes"].as_i64().unwrap()
            + events[at]["next_charge"].as_i64().unwrap()
            > bytes
    );
    ensure!(events[at - 1]["outcome"] == "Acknowledged" && events[at + 1]["acked"] == 1);
    ensure!(
        events[at + 2]["report"] == events[at]["deferred_report"]
            && events[at + 2]["outcome"] == "Acknowledged"
            && events[at + 3]["acked"] == 1
    );
    ensure!(
        events[at + 2]["at_us"].as_u64().unwrap() - events[at - 1]["at_us"].as_u64().unwrap()
            < 5_000_000
    );
    hold.rollback().await?;
    ensure!(stack.shutdown().join().await?.is_clean());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP POLICY {name} ON mdm_access.collection_runs; DROP FUNCTION public.{name}()"
    )))
    .execute(&h.c.operator)
    .await?;
    h.close().await
}

#[tokio::test]
#[ignore = "T2: a stream seek crossing the pass deadline preserves prior ACKs, zero-progress retries back off"]
async fn seek_cutoff_after_an_ack() -> Result<()> {
    let h = Harness::open_in("inventory_capacity").await?;
    let (trace, _subscriber) = capture()?;
    let tenant = h.c.tenant.to_string();
    let a = dataset_report(&h, true, "cutoff-a", value()).await?.0;
    let b = dataset_report(&h, false, "cutoff-b", value()).await?.0;
    let ids:Vec<Uuid>=sqlx::query_scalar(r#"SELECT id FROM mdm_access.collection_runs WHERE tenant_id=$1::uuid AND id=ANY($2) ORDER BY scope COLLATE "C""#)
        .bind(&tenant).bind(vec![a,b]).fetch_all(&h.c.operator).await?;
    let (first, second) = (ids[0], ids[1]);
    let gate = i64::from_be_bytes(first.as_bytes()[..8].try_into()?);
    let name = format!("seek_{}", first.simple());
    let mut hold = h.c.operator.begin().await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid() FROM pg_advisory_xact_lock($1)")
        .bind(gate)
        .fetch_one(&mut *hold)
        .await?;
    // Arm the second seek only after the first Observation receipt is durable. The
    // original ACK is checked below, independently of the fixture's gate.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE FUNCTION public.{name}(candidate uuid) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ BEGIN
        IF candidate='{second}' AND strpos(current_query(),'AS charge')>0 AND EXISTS(SELECT FROM rss_observation.batches WHERE tenant_id='{tenant}' AND batch_id='{first}') THEN PERFORM pg_advisory_xact_lock({gate}::bigint); END IF; RETURN true; END $$;
        CREATE POLICY {name} ON mdm_access.collection_runs AS RESTRICTIVE FOR SELECT TO mdm_access USING (tenant_id<>'{tenant}'::uuid OR public.{name}(id))")))
        .execute(&h.c.operator).await?;
    let mut policy = h.a.resources.config.inventory_runtime.clone();
    policy.pass_seconds = 1;
    policy.delivery_batch = 4;
    let (stack, _, readiness) = worker(&h, &policy, h.c.database.inventory()).await?;
    let blocked =
        crate::authority_t2_support::wait_for_blocked_attempt(&h.c.operator, pid, "AS charge")
            .await?;
    ensure!(counts(&h, &[first]).await?.0 == 1);
    timeout(Duration::from_secs(4), async {
        loop {
            let next =
                crate::authority_t2_support::blocked_attempt(&h.c.operator, pid, "AS charge")
                    .await?;
            if next.is_some_and(|w| w != blocked) && readiness.health().is_ready() {
                return Ok::<_, anyhow::Error>(());
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("successful slice must immediately re-enter the seek with healthy readiness")??;
    ensure!(
        frames(&trace)?
            .iter()
            .any(|r| r["tenant"] == tenant && r["acked"] == 1 && r["wait_us"] == 0)
    );
    // Leave the gate in place across the next, now zero-progress, slice.
    timeout(Duration::from_secs(3), async {
        while readiness.health().is_ready() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("zero-progress seek must become a retryable delivery fault")?;
    hold.rollback().await?;
    sleep(Duration::from_millis(200)).await;
    ensure!(counts(&h, &[second]).await?.0 == 0);
    drained(&h, &[first, second]).await?;
    ensure!(stack.shutdown().join().await?.is_clean());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP POLICY {name} ON mdm_access.collection_runs; DROP FUNCTION public.{name}(uuid)"
    )))
    .execute(&h.c.operator)
    .await?;
    timeout(Duration::from_secs(15), h.close())
        .await
        .context("release all source checkouts after both seek cutoffs")?
}

pub(super) async fn drop_commit_reply(
    listener: TcpListener,
    db: crate::config::Database,
    lost: CancellationToken,
) -> Result<()> {
    let (client, _) = listener.accept().await?;
    let server = TcpStream::connect((db.host.as_str(), db.port)).await?;
    let (mut from_client, mut to_client) = client.into_split();
    let (mut from_server, mut to_server) = server.into_split();
    let forward = tokio::io::copy(&mut from_client, &mut to_server);
    let responses = async {
        let mut bytes = [0; 8192];
        loop {
            let n = from_server.read(&mut bytes).await?;
            anyhow::ensure!(n > 0, "upstream closed before settlement");
            if lost.is_cancelled() {
                return Ok::<_, anyhow::Error>(());
            }
            to_client.write_all(&bytes[..n]).await?;
        }
    };
    tokio::select! { r=forward => anyhow::bail!("client closed before settlement: {r:?}"), r=responses => r }
}

#[tokio::test]
#[ignore = "T2: lost original ACK response recovers either commit outcome by exact receipt, and a fenced epoch cannot activate, receive or ACK"]
async fn recover_original_ack() -> Result<()> {
    let h = Harness::open_in("inventory_capacity").await?;
    let tenant = h.c.tenant.to_string();
    let (trace, _subscriber) = capture()?;
    let policy = &h.a.resources.config.inventory_runtime;
    for (initial, reject) in [(true, true), (false, false)] {
        let id = dataset_report(&h, initial, "ack", value()).await?.0;
        let name = format!("ack_{}", id.simple());
        let lock = i64::from_be_bytes(id.as_bytes()[..8].try_into()?);
        let mut hold = h.c.operator.begin().await?;
        let blocker = sqlx::query_scalar("SELECT pg_backend_pid() FROM pg_advisory_xact_lock($1)")
            .bind(lock)
            .fetch_one(&mut *hold)
            .await?;
        let fail = if reject {
            "RAISE EXCEPTION 'test transaction rolled back' USING ERRCODE='40001';"
        } else {
            ""
        };
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE FUNCTION public.{name}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock({lock}::bigint); {fail} RETURN NEW; END $$;
            CREATE CONSTRAINT TRIGGER {name} AFTER UPDATE ON mdm_access.collection_runs DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.id='{id}' AND OLD.delivery_pending AND NOT NEW.delivery_pending) EXECUTE FUNCTION public.{name}()")))
            .execute(&h.c.operator).await?;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let armed = CancellationToken::new();
        let relay = tokio::spawn(drop_commit_reply(
            listener,
            h.c.inputs.database(&h.c.profile, "mdm_access"),
            armed.clone(),
        ));
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(1))
            .connect_with(h.c.inputs.options(&h.c.profile, "mdm_access")?.port(port))
            .await?;
        let access = Arc::new(rss_mdm_inventory_service::Store::from_pool(
            rss_mdm_install_support::StorageProfile::Mdm,
            pool.clone(),
        ));
        let (original, _, _) = worker(&h, policy, access).await?;
        crate::authority_t2_support::wait_for_blocked_attempt(&h.c.operator, blocker, "COMMIT")
            .await?;
        assert_epoch_held(&h).await?;
        armed.cancel();
        hold.rollback().await?;
        relay.await??;
        until_trace(&trace, |rows| {
            rows.iter()
                .any(|r| r["report"] == id.to_string() && r["outcome"] == "Unknown")
        })
        .await?;
        ensure!(original.shutdown().join().await?.is_clean());
        pool.close().await;
        let state = counts(&h, &[id]).await?;
        ensure!(
            state.0 == i64::from(!reject) && state.1 == 1,
            "original ACK and receipt after lost reply: {state:?}"
        );
        let receipt = || {
            sqlx::query_as::<_, (Vec<u8>, i64, i64, String, i64)>(
                "SELECT fingerprint, log_position, received_at, policy,
                        (decision::jsonb #>> '{after,baseline,expiresAt}')::bigint - received_at
                 FROM rss_observation.batches WHERE tenant_id=$1::uuid AND batch_id=$2",
            )
            .bind(&tenant)
            .bind(id.to_string())
            .fetch_one(&h.c.operator)
        };
        let before = receipt().await?;
        let (_, _, _, stored_policy, baseline_seconds) = &before;
        assert_eq!(
            rss_observation::Policy::decode(stored_policy)?,
            rss_observation::Policy::new(86_400, 3_600, 3_600)?
        );
        assert_eq!(*baseline_seconds, 3_600);
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DROP TRIGGER {name} ON mdm_access.collection_runs; DROP FUNCTION public.{name}()"
        )))
        .execute(&h.c.operator)
        .await?;
        let (restarted, _, _) = worker(&h, policy, h.c.database.inventory()).await?;
        drained(&h, &[id]).await?;
        ensure!(receipt().await? == before);
        ensure!(restarted.shutdown().join().await?.is_clean());
    }
    // An already sealed, never activated scope from a retired product execution.
    let stale = dataset_report(&h, false, "stale", value()).await?.0;
    let current = dataset_report(&h, false, "witness", value()).await?.0;
    let mut promote = h.c.operator.begin().await?;
    sqlx::query("UPDATE rss_transactional_messaging.tenant_epoch SET epoch=epoch+1 WHERE tenant_id=$1::uuid").bind(&tenant).execute(&mut *promote).await?;
    promote.commit().await?;
    let (fenced, _, _) = worker(&h, policy, h.c.database.inventory()).await?;
    // Wait for an actual completed scan of both old heads (permanent source admission failures).
    let start = Instant::now();
    until_trace(&trace, |rows| {
        [stale, current].iter().all(|id| {
            rows.iter()
                .any(|r| r["report"] == id.to_string() && r["outcome"] == "Failed(ReportAuthority)")
        })
    })
    .await?;
    ensure!(fenced.shutdown().join().await?.is_clean());
    ensure!(counts(&h, &[stale, current]).await? == (0, 0, 0));
    let activated:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM rss_observation.streams s JOIN mdm_access.collection_runs r ON (s.tenant_id,s.scope)=(r.tenant_id,r.scope) WHERE r.tenant_id=$1::uuid AND r.id=ANY($2))")
        .bind(&tenant).bind(vec![stale,current]).fetch_one(&h.c.operator).await?;
    ensure!(!activated);
    eprintln!(
        "fenced inventory observation elapsed_us={}",
        start.elapsed().as_micros()
    );
    // Restore this private fixture's runtime epoch before other installation-wide workers discover it.
    sqlx::query(
        "UPDATE rss_transactional_messaging.tenant_epoch SET epoch=1 WHERE tenant_id=$1::uuid",
    )
    .bind(&tenant)
    .execute(&h.c.operator)
    .await?;
    h.close().await
}
