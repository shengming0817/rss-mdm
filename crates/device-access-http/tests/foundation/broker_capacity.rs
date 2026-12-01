//! Capacity transitions through the real gateway, with only the quota boundary pre-seeded.
use super::*;
use reqwest::{Client, Response};
use serde_json::{Value, json};

struct Browser {
    client: Client,
    origin: String,
    url: String,
    cookie: String,
}

impl Browser {
    async fn open(c: &Context, material: &material::Material, address: &str) -> Result<Self> {
        let client = Client::builder()
            .no_proxy()
            .resolve("localhost", address.parse()?)
            .tls_built_in_root_certs(false)
            .add_root_certificate(reqwest::Certificate::from_pem(&std::fs::read(
                material.directory.join("task-trust-ca/ca.pem"),
            )?)?)
            .timeout(Duration::from_secs(10))
            .build()?;
        let origin = c.browser_origin.clone();
        let url = format!("{origin}/api/v1/tenants/{}/device-access/broker", c.tenant);
        let response = client
            .post(format!("{url}/browser"))
            .header("origin", &origin)
            .send()
            .await?
            .error_for_status()?;
        let cookie = response.headers()["set-cookie"]
            .to_str()?
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        Ok(Self {
            client,
            origin,
            url,
            cookie,
        })
    }

    async fn begin(&self, id: Uuid, binding: Uuid, app: &str) -> Result<Response> {
        Ok(self
            .client
            .post(&self.url)
            .header("origin", &self.origin)
            .header("cookie", &self.cookie)
            .json(&json!({"operationId":id, "bindingId":binding, "relyingParty":app}))
            .send()
            .await?)
    }

    async fn status(&self, id: Uuid) -> Result<Value> {
        Ok(self
            .client
            .get(format!("{}/{id}", self.url))
            .header("origin", &self.origin)
            .header("cookie", &self.cookie)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }
}

// Clone an actual qualified waiting receipt. Synthetic IDs are used only for capacity accounting.
async fn fill(
    c: &Context,
    source: Uuid,
    tenant: Uuid,
    phase: &str,
    rows: i64,
) -> Result<Vec<Uuid>> {
    let mut tx = c.seed().await?;
    let ids = sqlx::query_scalar(
        "WITH template AS (SELECT document FROM rss_da.brokers WHERE tenant_id=$1 AND id=$2),
         copies AS (SELECT gen_random_uuid() AS id FROM generate_series(1::bigint,$5)),
         timing AS (SELECT floor(extract(epoch FROM clock_timestamp()))::bigint+600 AS expiry)
         INSERT INTO rss_da.brokers(tenant_id,id,phase,expires_at,document)
         SELECT $3,id,$4,expiry,jsonb_set(document,'{binding,tenant}',to_jsonb($3::uuid))
           || jsonb_build_object('id',id,'phase',$4::text,'expiresAt',expiry,
             'retryAt',CASE WHEN $4='retryable' THEN expiry-120 END)
         FROM template,copies,timing RETURNING id",
    )
    .bind(Uuid::from_bytes(c.tenant.octets()))
    .bind(source)
    .bind(tenant)
    .bind(phase)
    .bind(rows)
    .fetch_all(&mut *tx)
    .await?;
    anyhow::ensure!(ids.len() as i64 == rows);
    tx.commit().await?;
    Ok(ids)
}

async fn clock(c: &Context, id: Uuid, expired: bool) -> Result<i64> {
    let mut tx = c.seed().await?;
    let deadline = sqlx::query_scalar("WITH t AS (SELECT floor(extract(epoch FROM clock_timestamp()))::bigint AS now)
        UPDATE rss_da.brokers SET expires_at=t.now+$3,
          document=document || jsonb_build_object('expiresAt',t.now+$3,'retryAt',CASE WHEN phase='retryable' THEN t.now+$3-120 END)
        FROM t WHERE tenant_id=$1 AND id=$2 RETURNING expires_at")
        .bind(Uuid::from_bytes(c.tenant.octets())).bind(id).bind(if expired { -1_i64 } else { 115 }).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok(deadline)
}

async fn error(response: Response, status: u16, code: &str) -> Result<()> {
    assert_eq!(response.status().as_u16(), status);
    assert_eq!(
        response.headers().contains_key("retry-after"),
        status == 429
    );
    assert_eq!(response.json::<Value>().await?["code"], code);
    Ok(())
}

async fn expire_source(c: &Context, source: &str) -> Result<()> {
    let mut tx = c.seed().await?;
    sqlx::query("UPDATE identity_authority.attempts SET expires_at=clock_timestamp() WHERE tenant_id=$1 AND key=$2")
        .bind(Uuid::from_bytes(c.tenant.octets()))
        .bind(source)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn audit(c: &Context, id: Uuid, request: &str) -> Result<Option<String>> {
    let bytes: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT canonical FROM rss_audit.records WHERE tenant_id=$1 AND source_id='da.business'
         AND event_id='e-'||encode(sha256(convert_to($2,'UTF8')),'hex')",
    )
    .bind(Uuid::from_bytes(c.tenant.octets()))
    .bind(format!("device-access:broker-rate-limited:{id}:{request}"))
    .fetch_optional(&c.operator)
    .await?;
    Ok(match bytes {
        Some(bytes) => Some(
            rss_audit_core::decode_untrusted(&bytes)?
                .event()
                .facts()
                .action()
                .as_str()
                .to_owned(),
        ),
        None => None,
    })
}

pub(super) async fn verify(
    c: &Context,
    material: &material::Material,
    binding: &rss_mdm_device_access_postgres::device_access::Binding,
    app: &str,
) -> Result<()> {
    let a = Browser::open(c, material, "127.0.0.1:0").await?;
    let b = Browser::open(c, material, "[::1]:0").await?;
    let tenant = binding.tenant;
    let binding = binding.id;
    // Hold only A's already-observed Identity budget for the duration of the boundary checks.
    let changed = sqlx::query(
        "UPDATE identity_authority.attempts SET expires_at=clock_timestamp()+interval '10 minutes'
        WHERE tenant_id=$1 AND key='s:127.0.0.1' AND count>=1",
    )
    .bind(tenant)
    .execute(&c.operator)
    .await?
    .rows_affected();
    assert_eq!(changed, 1);
    expire_source(c, "s:::1").await?;
    let original = Uuid::new_v4();
    error(a.begin(original, binding, app).await?, 429, "rate_limited").await?;
    fill(c, original, tenant, "retryable", 1022).await?;
    let foreign = Uuid::new_v4();
    fill(c, original, foreign, "retryable", 2).await?;
    fill(c, original, foreign, "preparing", 2).await?;

    let ids = [Uuid::new_v4(), Uuid::new_v4()];
    // Compare the original preparation and the committed failure at the actual row transition.
    // Both documents carry the public deadline; the column governs capacity and cleanup.
    sqlx::raw_sql("CREATE FUNCTION public.check_broker_failure_deadline() RETURNS trigger LANGUAGE plpgsql
        AS $$ BEGIN RAISE EXCEPTION 'queue overflow changed the preparation deadline'; END $$;
        CREATE TRIGGER check_broker_failure_deadline BEFORE UPDATE ON rss_da.brokers FOR EACH ROW
        WHEN (OLD.phase='preparing' AND NEW.phase='failed' AND
          (NEW.expires_at<>OLD.expires_at OR (NEW.document->>'expiresAt')::bigint IS DISTINCT FROM OLD.expires_at))
        EXECUTE FUNCTION public.check_broker_failure_deadline()").execute(&c.operator).await?;
    let responses = tokio::try_join!(a.begin(ids[0], binding, app), a.begin(ids[1], binding, app));
    sqlx::raw_sql(
        "DROP TRIGGER check_broker_failure_deadline ON rss_da.brokers;
        DROP FUNCTION public.check_broker_failure_deadline()",
    )
    .execute(&c.operator)
    .await?;
    let (left, right) = responses?;
    let mut queued = None;
    let mut rejected = None;
    for (id, response) in ids.into_iter().zip([left, right]) {
        let request = response.headers()["x-request-id"].to_str()?.to_owned();
        let state = a.status(id).await?;
        match response.status().as_u16() {
            429 => {
                error(response, 429, "rate_limited").await?;
                assert_eq!(state["phase"], "retryable");
                assert_eq!(
                    audit(c, id, &request).await?.as_deref(),
                    Some("enterprise_broker_rate_limited")
                );
                queued = Some(id);
            }
            503 => {
                error(response, 503, "broker_wait_queue_full").await?;
                assert_eq!(state["phase"], "failed");
                assert_eq!(
                    audit(c, id, &request).await?.as_deref(),
                    Some("enterprise_broker_wait_queue_full")
                );
                rejected = Some(id);
            }
            status => anyhow::bail!("unexpected wait admission {status}"),
        }
    }
    let rejected = rejected.context("missing queue-full receipt")?;
    error(
        a.begin(rejected, binding, app).await?,
        409,
        "operation_conflict",
    )
    .await?;
    // The independent source still starts a challenge while A's tenant waiting pool is full.
    b.begin(Uuid::new_v4(), binding, app)
        .await?
        .error_for_status()?;
    rollback(c, &a, binding, app).await?;

    let expired = queued.context("missing last waiting slot")?;
    clock(c, expired, true).await?;
    assert_eq!(a.status(expired).await?["phase"], "expired");
    error(
        a.begin(expired, binding, app).await?,
        409,
        "operation_conflict",
    )
    .await?;
    error(
        a.begin(Uuid::new_v4(), binding, app).await?,
        429,
        "rate_limited",
    )
    .await?;

    let deadline = clock(c, original, false).await?;
    // Existing active receipts in this journey are challenges and the rolled-back preparation.
    let active: i64 = sqlx::query_scalar("SELECT count(*) FROM rss_da.brokers WHERE tenant_id=$1
        AND phase IN ('awaiting_proof','preparing') AND expires_at>extract(epoch FROM clock_timestamp())")
        .bind(tenant).fetch_one(&c.operator).await?;
    let seeds = fill(c, original, tenant, "preparing", 1024 - active).await?;
    let fresh = Uuid::new_v4();
    for id in [fresh, original] {
        error(a.begin(id, binding, app).await?, 503, "service_unavailable").await?;
    }
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM rss_da.brokers WHERE tenant_id=$1 AND id=$2)",
    )
    .bind(tenant)
    .bind(fresh)
    .fetch_one(&c.operator)
    .await?;
    assert!(!exists);
    let waiting = a.status(original).await?;
    assert_eq!(waiting["phase"], "retryable");
    assert_eq!(waiting["expiresAt"], deadline);

    clock(c, seeds[0], true).await?;
    expire_source(c, "s:127.0.0.1").await?;
    expire_source(c, "s:::1").await?;
    assert_eq!(a.status(rejected).await?["phase"], "failed");
    let (resume, new) = tokio::try_join!(
        a.begin(original, binding, app),
        b.begin(fresh, binding, app)
    )?;
    let (winner, loser, losing_id, browser) = if resume.status().is_success() {
        (resume, new, fresh, &b)
    } else {
        (new, resume, original, &a)
    };
    assert_eq!(winner.status(), 200);
    let challenge: Value = winner.json().await?;
    assert!(challenge["challengeId"].is_string());
    error(loser, 503, "service_unavailable").await?;
    clock(c, seeds[1], true).await?;
    assert_eq!(browser.begin(losing_id, binding, app).await?.status(), 200);
    assert_eq!(a.status(rejected).await?["phase"], "failed");
    clock(c, rejected, true).await?;
    assert_eq!(a.status(rejected).await?["phase"], "expired");
    Ok(())
}

async fn rollback(c: &Context, browser: &Browser, binding: Uuid, app: &str) -> Result<()> {
    let id = Uuid::new_v4();
    // Interrupt only this receipt's audit append after its failed phase is visible in the transaction.
    let install = format!("CREATE FUNCTION public.reject_broker_overflow() RETURNS trigger LANGUAGE plpgsql
        SECURITY DEFINER SET search_path=pg_catalog AS $$ BEGIN
        IF NEW.tenant_id='{}' AND NEW.source_id='da.business' AND EXISTS
          (SELECT FROM rss_da.brokers WHERE tenant_id=NEW.tenant_id AND id='{id}' AND phase='failed')
        THEN RAISE EXCEPTION 'test audit unavailable'; END IF; RETURN NEW; END $$;
        CREATE TRIGGER reject_broker_overflow BEFORE INSERT ON rss_audit.records FOR EACH ROW
        EXECUTE FUNCTION public.reject_broker_overflow()",c.tenant);
    sqlx::raw_sql(sqlx::AssertSqlSafe(install))
        .execute(&c.operator)
        .await?;
    let response = browser.begin(id, binding, app).await;
    sqlx::raw_sql("DROP TRIGGER reject_broker_overflow ON rss_audit.records; DROP FUNCTION public.reject_broker_overflow()")
        .execute(&c.operator).await?;
    let response = response?;
    assert_eq!(response.status(), 503);
    let request = response.headers()["x-request-id"].to_str()?.to_owned();
    assert_ne!(
        response.json::<Value>().await?["code"],
        "broker_wait_queue_full"
    );
    assert_eq!(browser.status(id).await?["phase"], "preparing");
    assert!(audit(c, id, &request).await?.is_none());
    Ok(())
}
