//! One committed Resource distribution feeds the browser, the RLS plan and the index trial.
//! ref: PostgreSQL REL_17_6 contrib/pg_trgm/trgm_gin.c
use super::*;
use crate::command_runtime_t2_support::seed_transaction;
use rss_mdm_query::directory::Position;
use rss_mdm_resource_postgres::directory;
use sqlx::{PgConnection, Postgres, QueryBuilder, Row};

struct Sample {
    term: &'static str,
    after: Option<Position>,
    expected: Vec<String>,
}
const LIMIT: usize = 64;

fn filter(term: &str) -> String {
    format!(
        "presentation.name=icontains='{}'",
        term.replace('\\', "\\\\").replace('\'', "\\'")
    )
}

async fn http_samples(
    http: &Http,
    prefix: &str,
    size: usize,
    page_budget: usize,
) -> Result<Vec<Sample>> {
    let mut samples = Vec::new();
    for term in [
        "égrappe σ %_\\",
        "ATELIER",
        "never-a-match",
        "e\u{301}grappe",
    ] {
        let expected: Vec<String> = (1..=size)
            .filter(|n| {
                let rare = [1, size - 1, size].contains(n);
                match term {
                    "égrappe σ %_\\" => rare,
                    "ATELIER" => !rare && n % 16 == 0,
                    _ => false,
                }
            })
            .map(|n| format!("{prefix}{n:05}"))
            .collect();
        let expression = filter(term);
        let mut cursor = None::<String>;
        for page_number in 0..expected.len().div_ceil(LIMIT).max(1).min(page_budget) {
            let start = page_number * LIMIT;
            let end = expected.len().min(start + LIMIT);
            let mut pairs = vec![
                ("filter", expression.as_str()),
                ("sort", "id"),
                ("limit", "64"),
                ("fields", "id"),
            ];
            if let Some(key) = cursor.as_deref() {
                pairs.push(("cursor", key));
            }
            let clock = crate::clock::monotonic();
            let started = clock.now();
            let (status, body) = http.get("/resources", &pairs).await?;
            let elapsed = clock.now().saturating_duration_since(started).as_micros();
            anyhow::ensure!(status == 200, "resource HTTP {status}: {body}");
            let ids: Vec<_> = body["items"]
                .as_array()
                .context("items")?
                .iter()
                .map(|v| v["id"].as_str().context("id"))
                .collect::<Result<_>>()?;
            assert_eq!(ids, expected[start..end]);
            cursor = body["nextCursor"].as_str().map(str::to_owned);
            assert_eq!(cursor.is_some(), end < expected.len());
            if page_number <= 1 || end == expected.len() {
                eprintln!(
                    "resource_http {}",
                    json!({"tenant_rows":size,"term":term,"page":page_number,"items":ids.len(),"elapsed_us":elapsed})
                );
                samples.push(Sample {
                    term,
                    after: start
                        .checked_sub(1)
                        .map(|i| Position(vec![json!(&expected[i])])),
                    expected: expected[start..(end + 1).min(expected.len())].to_vec(),
                });
            }
        }
    }
    Ok(samples)
}

fn select(
    sql: &mut QueryBuilder<Postgres>,
    c: &Context,
    s: &Sample,
    candidate: bool,
) -> Result<()> {
    let expression = filter(s.term);
    let raw = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("filter", expression.as_str()),
            ("sort", "id"),
            ("limit", "64"),
            ("fields", "id"),
        ])
        .finish();
    let q = directory::schema().parse(&raw)?;
    if candidate {
        // Keep the complete production predicate as a recheck; only the necessary
        // index condition varies. Both arms fetch the same columns and lookahead.
        sql.push("SELECT id,revision,document,digest,directory FROM mdm_resource.aggregates WHERE tenant_id=").push_bind(c.tenant.to_string()).push("::uuid AND upper(lower((directory #>> '{presentation,name}') COLLATE pg_catalog.\"pg_c_utf8\")) LIKE upper(lower(")
            .push_bind(format!("%{}%",s.term.replace('\\',"\\\\").replace('%',"\\%").replace('_',"\\_")))
            .push(" COLLATE pg_catalog.\"pg_c_utf8\")) ESCAPE chr(92)");
        rss_mdm_query_postgres::append(sql, &q, s.after.as_ref(), &*directory::BINDINGS)?;
    } else {
        directory::select(sql, c.tenant, &q, s.after.as_ref())?;
    }
    Ok(())
}

async fn read_plans(
    c: &Context,
    db: &mut PgConnection,
    samples: &[Sample],
    candidate: bool,
) -> Result<()> {
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(c.tenant.to_string())
        .execute(&mut *db)
        .await?;
    for sample in samples {
        let mut sql = QueryBuilder::new("");
        select(&mut sql, c, sample, candidate)?;
        let ids = sql
            .build()
            .fetch_all(&mut *db)
            .await?
            .iter()
            .map(|r| r.try_get::<String, _>("id"))
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(ids, sample.expected);
        let mut sql = QueryBuilder::new("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ");
        select(&mut sql, c, sample, candidate)?;
        let plan: Value = sql.build_query_scalar().fetch_one(&mut *db).await?;
        eprintln!(
            "resource_plan {}",
            json!({"candidate":candidate,"tenant":c.tenant.to_string(),"term":sample.term,"after":sample.after.as_ref().map(|p|&p.0),"gin_used":plan.to_string().contains("resource_name_trgm_trial"),"plan":plan})
        );
    }
    Ok(())
}

pub(super) async fn exercise(hot: &Context, cold: &Context, http: &Http) -> Result<()> {
    for (c, prefix, size) in [
        (hot, "bench-directory-", 50_000),
        (cold, "cold-directory-", 128),
    ] {
        let mut tx = seed_transaction(c).await?;
        let added = sqlx::query(include_str!("resource_load.sql"))
            .bind(c.tenant.to_string())
            .bind(hot.tenant.to_string())
            .bind(prefix)
            .bind(size)
            .execute(&mut *tx)
            .await?;
        anyhow::ensure!(
            added.rows_affected() == size as u64,
            "missing Resource template or rows"
        );
        tx.commit().await?;
    }
    sqlx::query("ANALYZE mdm_resource.aggregates")
        .execute(&hot.operator)
        .await?;
    let account = cold.account(&[P::ResourceRead]).await?;
    let access::credential::RequestCredential::Cookie(secret) = account.credential()? else {
        anyhow::bail!("browser cookie required")
    };
    let peer = Http {
        tenant: cold.tenant,
        client: http.client.clone(),
        address: http.address,
        cookie: format!("__Host-identity-session={}", secret.expose()),
        csrf: secret.csrf(),
    };
    let full = std::env::var("RSS_MDM_RESOURCE_INDEX_TRIAL").as_deref() == Ok("1");
    let clock = crate::clock::monotonic();
    let started = clock.now();
    let hot_pages = http_samples(
        http,
        "bench-directory-",
        50_000,
        if full { usize::MAX } else { 2 },
    )
    .await?;
    let cold_pages = http_samples(&peer, "cold-directory-", 128, usize::MAX).await?;
    let http_us = clock.now().saturating_duration_since(started).as_micros();
    let start_plans = clock.now();
    if full {
        compare_plans(hot, cold, &hot_pages, &cold_pages).await?;
    }
    eprintln!(
        "resource_trial {}",
        json!({"full":full,"http_us":http_us,"plan_and_write_us":clock.now().saturating_duration_since(start_plans).as_micros()})
    );
    Ok(())
}

async fn compare_plans(
    hot: &Context,
    cold: &Context,
    hot_pages: &[Sample],
    cold_pages: &[Sample],
) -> Result<()> {
    let mut tx = seed_transaction(hot).await?;
    for candidate in [false, true] {
        if candidate {
            sqlx::raw_sql("CREATE EXTENSION IF NOT EXISTS pg_trgm; CREATE INDEX resource_name_trgm_trial ON mdm_resource.aggregates USING gin (upper(lower((directory #>> '{presentation,name}') COLLATE pg_catalog.\"pg_c_utf8\")) gin_trgm_ops); ANALYZE mdm_resource.aggregates").execute(&mut *tx).await?;
            let bytes: i64 = sqlx::query_scalar(
                "SELECT pg_relation_size('mdm_resource.resource_name_trgm_trial')",
            )
            .fetch_one(&mut *tx)
            .await?;
            eprintln!("resource_trgm_index_bytes={bytes}");
        }
        sqlx::query("SET LOCAL ROLE mdm_resource_runtime")
            .execute(&mut *tx)
            .await?;
        read_plans(hot, &mut tx, hot_pages, candidate).await?;
        read_plans(cold, &mut tx, cold_pages, candidate).await?;
        sqlx::raw_sql("RESET ROLE; SAVEPOINT write_sample")
            .execute(&mut *tx)
            .await?;
        let writes:Value=sqlx::query_scalar("EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON) WITH edits AS (SELECT id,convert_to(jsonb_set(convert_from(document,'UTF8')::jsonb,'{7,name}',to_jsonb('Renamed'::text))::text,'UTF8') AS document,jsonb_set(directory,'{presentation,name}',to_jsonb('Renamed'::text)) AS directory FROM mdm_resource.aggregates WHERE tenant_id=$1::uuid AND id BETWEEN 'bench-directory-00001' AND 'bench-directory-00128') UPDATE mdm_resource.aggregates r SET document=e.document,digest=sha256(e.document),directory=e.directory FROM edits e WHERE r.tenant_id=$1::uuid AND r.id=e.id").bind(hot.tenant.to_string()).fetch_one(&mut *tx).await?;
        eprintln!("resource_write candidate={candidate} rows=128 plan={writes}");
        sqlx::raw_sql("ROLLBACK TO SAVEPOINT write_sample; RELEASE SAVEPOINT write_sample")
            .execute(&mut *tx)
            .await?;
    }
    tx.rollback().await?;
    Ok(())
}
