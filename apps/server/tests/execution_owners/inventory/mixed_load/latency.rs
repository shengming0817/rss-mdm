use super::*;

// Database-clock samples without a lock gate. Match the immutable result INSERT and the
// observed field UPDATE to their actual commits, including when several reports share a page.
pub(super) async fn sample(host: &Host, large: &Harness, small: &Harness) -> Result<()> {
    let pool = large.c.inputs.pool(&large.c.profile, "postgres").await?;
    let offset = host.log_size()?;
    let mut samples = Vec::new();
    for _ in 0..4 {
        let lsn: String = sqlx::query_scalar("SELECT pg_current_wal_insert_lsn()::text")
            .fetch_one(&pool)
            .await?;
        let big = report(large, LARGE, false).await?;
        let mut reports = Vec::new();
        for _ in 0..25 {
            reports.push(report(small, 1, false).await?);
        }
        settled(large, &big).await?;
        for r in &reports {
            settled(small, r).await?;
        }
        let ids: Vec<_> = reports.iter().map(|r| r.batch.as_str()).collect();
        let rows: Vec<(i64, i64, i64)> = sqlx::query_as(
            "WITH commits AS MATERIALIZED (
               SELECT xid::text AS xid, split_part(description,';',1)::timestamptz AS at
               FROM pg_get_wal_records_info($1::text::pg_lsn,pg_current_wal_flush_lsn())
               WHERE resource_manager='Transaction' AND record_type='COMMIT'
             )
             SELECT (extract(epoch FROM f.began-sealed.at)*1000000)::bigint,
                    (extract(epoch FROM applied.at-f.began)*1000000)::bigint,
                    (extract(epoch FROM applied.at-sealed.at)*1000000)::bigint
             FROM public.trial_fields f
             JOIN mdm.collection_results r ON r.run=f.batch AND r.tenant_id=$3::uuid
             JOIN commits sealed ON sealed.xid=r.xmin::text
             JOIN commits applied ON applied.xid=f.xmin::text WHERE f.batch=ANY($2)",
        )
        .bind(lsn)
        .bind(&ids)
        .bind(small.c.tenant.to_string())
        .fetch_all(&pool)
        .await?;
        ensure!(rows.len() == reports.len());
        samples.extend(rows);
    }
    let distribution = |mut values: Vec<i64>| {
        values.sort_unstable();
        let percentile = |p: usize| values[(values.len() * p).div_ceil(100) - 1];
        json!({"p50":percentile(50), "p95":percentile(95), "p99":percentile(99)})
    };
    eprintln!(
        "inventory_ungated {}",
        json!({
            "small_reports":samples.len(), "large_reports":4, "dispatch":host.waits(offset)?,
            "seal_commit_to_writer_start_us":distribution(samples.iter().map(|s|s.0).collect()),
            "transaction_us":distribution(samples.iter().map(|s|s.1).collect()),
            "seal_to_projection_commit_us":distribution(samples.iter().map(|s|s.2).collect()),
        })
    );
    pool.close().await;
    Ok(())
}
