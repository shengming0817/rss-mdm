//! Exercise the preparation gate on the provider actually held by the installed relay.
use super::*;
use rss_mdm_telemetry_service::backend::SystemClock;
use rss_request_context::{Deadline, TenantId};
use rss_timeseries::{Access, Authority, Authorized, Batch, Id, Outcome, Sample, Writer};
use sqlx::PgPool;

struct OneBatch(TenantId);
impl Authority for OneBatch {
    fn authorize(&self, access: Access<'_>) -> Result<(), rss_timeseries::Error> {
        match access {
            Access::Write(b) if b.stream().scope().tenant() == self.0 => Ok(()),
            _ => Err(rss_timeseries::Error::Unauthorized),
        }
    }
}
async fn attempt(admin: &PgPool, tenant: Uuid, id: Uuid, state: &str) -> Result<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(30),async {
        loop {
            let row:Option<(String,Vec<u8>,i32)>=sqlx::query_as(
                "SELECT b.delivery,o.fingerprint,o.retry_count FROM mdm_telemetry.batches b
                 JOIN rss_transactional_messaging.outbox o ON o.tenant_id=b.tenant_id AND o.message_id=b.id::text
                 WHERE b.tenant_id=$1 AND b.id=$2 AND o.domain='mdm-telemetry' AND ($3<>'published' OR o.status='published')")
                .bind(tenant).bind(id).bind(state).fetch_optional(admin).await?;
            if let Some((delivery,fingerprint,retries))=row && retries>0 && delivery==state {
                return Ok::<_,anyhow::Error>(fingerprint)
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }).await.with_context(||format!("relay did not record {state} retry for {id}"))?
}
async fn receipt(db: &PgPool, tenant: Uuid, id: Uuid) -> Result<Option<(Vec<u8>, i32)>> {
    Ok(sqlx::query_as(
        "SELECT digest,new_samples FROM rss_timeseries.batches WHERE tenant_id=$1 AND batch_id=$2",
    )
    .bind(tenant)
    .bind(id.to_string())
    .fetch_optional(db)
    .await?)
}
async fn samples(db: &PgPool, tenant: Uuid) -> Result<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM rss_timeseries.samples WHERE tenant_id=$1")
            .bind(tenant)
            .fetch_one(db)
            .await?,
    )
}
pub(super) async fn exercise(
    running: &maintenance::Running,
    upload: &data::Upload,
    tenant: Uuid,
    request: &Value,
    admin: &PgPool,
    one_waiter: bool,
) -> Result<()> {
    let config: crate::telemetry::Config =
        serde_json::from_value(request["configuration"].clone())?;
    let store = running
        .stores
        .lock()
        .unwrap()
        .get(&config.resource_id)
        .and_then(std::sync::Weak::upgrade)
        .context("mounted PG provider")?;
    let service = running.telemetry.get().context("mounted ingress")?;
    let administrator: crate::config::Database =
        serde_json::from_value(request["administrator"].clone())?;
    let db = sqlx::postgres::PgPoolOptions::new()
        .max_connections(3)
        .connect_with(administrator.options()?)
        .await?;
    let raw: Vec<u8> = sqlx::query_scalar(
        "SELECT raw FROM rss_timeseries.samples WHERE tenant_id=$1 ORDER BY observed_at LIMIT 1",
    )
    .bind(tenant)
    .fetch_one(&db)
    .await?;
    let sample: Sample = serde_json::from_slice(&raw)?;
    let batch = Authorized::<Batch>::verify(
        &OneBatch(TenantId::parse(&tenant.to_string())?),
        Batch::new(
            sample.input().stream.clone(),
            Id::new(Uuid::new_v4().to_string())?,
            vec![sample],
        )?,
    )?;
    let cutoff = Deadline::from_timeout(&SystemClock, Duration::from_secs(55))?;
    let initial_count = samples(&db, tenant).await?;
    let mut lock = db.begin().await?;
    let pid:i32=sqlx::query_scalar("SELECT pg_backend_pid() FROM rss_timeseries.streams WHERE tenant_id=$1 AND namespace=$2 AND source=$3 AND generation=$4 FOR UPDATE")
        .bind(tenant).bind(batch.request().stream().scope().namespace().as_str()).bind(batch.request().stream().source().as_str())
        .bind(batch.request().stream().generation().as_str()).fetch_one(&mut *lock).await?;
    let hold = store.write(&batch, cutoff);
    let pressure = async {
        crate::authority_t2_support::wait_for_blocked_attempt(&db, pid, "admit_batch").await?;
        // Poll once: the capacity gate registers its waiter before yielding. Dropping that
        // future frees its place while the active writer is still blocked on the stream.
        let mut queued = Box::pin(store.write(&batch, cutoff));
        if one_waiter {
            ensure!(
                futures::poll!(queued.as_mut()).is_pending(),
                "expected queued write"
            );
        }
        ensure!(matches!(
            store.write(&batch, cutoff).await,
            Err(rss_timeseries::Error::Overloaded)
        ));
        drop(queued);
        let mut replacement = Box::pin(store.write(&batch, cutoff));
        if one_waiter {
            ensure!(
                futures::poll!(replacement.as_mut()).is_pending(),
                "waiter was not returned"
            );
        }
        eprintln!("prepare_probe begin admission {tenant}");
        let id = upload.more(service, 30).await?;
        let fingerprint = attempt(admin, tenant, id, "pending").await?;
        eprintln!("prepare_probe end admission {tenant}");
        ensure!(receipt(&db, tenant, id).await?.is_none());
        ensure!(samples(&db, tenant).await? == initial_count);
        if one_waiter {
            expire_overloaded(upload, service, tenant, admin, &db).await?;
        }
        drop(replacement);
        lock.rollback().await?;
        Ok::<_, anyhow::Error>((id, fingerprint))
    };
    let (held, (id, fingerprint)) =
        tokio::try_join!(async { Ok::<_, anyhow::Error>(hold.await?) }, pressure)?;
    ensure!(matches!(held, Outcome::Accepted(_)));
    upload.published(service, id).await?;
    ensure!(attempt(admin, tenant, id, "published").await? == fingerprint);
    let (_, added) = receipt(&db, tenant, id).await?.context("retry receipt")?;
    ensure!(added > 0 && samples(&db, tenant).await? == initial_count + i64::from(added));
    if one_waiter {
        lost_ack(&store, upload, service, tenant, admin, &db).await?;
    }
    db.close().await;
    Ok(())
}

async fn expire_overloaded(
    upload: &data::Upload,
    service: &Arc<rss_mdm_telemetry_service::Service>,
    tenant: Uuid,
    admin: &PgPool,
    db: &PgPool,
) -> Result<()> {
    use rss_mdm_agent_wire::runtime::TelemetryDelivery::{Blocked, Pending};
    let input = upload.next_input(60);
    let id = input.batch_id;
    let received = upload.submit(service, &input).await?;
    ensure!(received.delivery == Pending && !received.replayed);
    let fingerprint = attempt(admin, tenant, id, "pending").await?;
    // Advance this row's retry clock. The installed relay still owns the dead-letter settlement.
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET automatic_retry_deadline=clock_timestamp()-interval '1 second',retry_after=clock_timestamp() WHERE tenant_id=$1 AND domain='mdm-telemetry' AND message_id=$2")
        .bind(tenant).bind(id.to_string()).execute(admin).await?;
    tokio::time::timeout(Duration::from_secs(30), async {
        while service.status(&upload.principal, id).await?.delivery != Blocked {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("expired automatic retry did not reach blocked receipt")??;
    let settled:bool=sqlx::query_scalar("SELECT status='dead_letter' AND fingerprint=$3 FROM rss_transactional_messaging.outbox WHERE tenant_id=$1 AND domain='mdm-telemetry' AND message_id=$2")
        .bind(tenant).bind(id.to_string()).bind(fingerprint).fetch_one(admin).await?;
    let replay = upload.submit(service, &input).await?;
    ensure!(
        settled
            && replay.replayed
            && replay.delivery == Blocked
            && replay.received_at == received.received_at
    );
    ensure!(receipt(db, tenant, id).await?.is_none());
    let cutoff = rss_request_context::Clock::now(&SystemClock) + Duration::from_secs(10);
    ensure!(
        service
            .diagnostics(upload.principal.binding(), cutoff)
            .await?
            .blocked
            > 0
    );
    Ok(())
}

async fn lost_ack(
    store: &rss_timeseries_postgres::PgStore<SystemClock>,
    upload: &data::Upload,
    service: &Arc<rss_mdm_telemetry_service::Service>,
    tenant: Uuid,
    admin: &PgPool,
    db: &PgPool,
) -> Result<()> {
    let before = samples(db, tenant).await?;
    eprintln!("prepare_probe begin confirm {tenant}");
    store.inject_next_fault(rss_timeseries_postgres::Fault::CommitAckLost);
    let id = upload.more(service, 40).await?;
    let fingerprint = attempt(admin, tenant, id, "unknown").await?;
    eprintln!("prepare_probe end confirm {tenant}");
    let original = receipt(db, tenant, id)
        .await?
        .context("committed history before unknown ACK")?;
    ensure!(original.1 > 0);
    upload.published(service, id).await?;
    ensure!(attempt(admin, tenant, id, "published").await? == fingerprint);
    ensure!(receipt(db, tenant, id).await? == Some(original.clone()));
    ensure!(samples(db, tenant).await? == before + i64::from(original.1));
    Ok(())
}
