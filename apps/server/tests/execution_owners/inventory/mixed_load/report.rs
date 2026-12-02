use super::*;
pub(super) struct Report {
    pub(super) id: Uuid,
    pub(super) batch: String,
    pub(super) canonical: usize,
    pub(super) progress: usize,
    pub(super) encoded_value_bytes: usize,
    pub(super) value_bytes: usize,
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

pub(super) async fn register(h: &Harness) -> Result<()> {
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

pub(super) async fn report(h: &Harness, items: usize, ready: bool) -> Result<Report> {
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
    let encoded_value_bytes = progress
        .body()?
        .context("complete native snapshot")?
        .changes()
        .iter()
        .filter_map(|v| v.value())
        .map(<[u8]>::len)
        .sum::<usize>();
    ensure!(
        encoded_value_bytes >= items * width,
        "native value was rejected"
    );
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
        encoded_value_bytes,
        value_bytes: items * width,
    })
}

pub(super) async fn progress(h: &Harness, r: &Report) -> Result<(bool, bool)> {
    Ok(sqlx::query_as("SELECT NOT delivery_pending,EXISTS(SELECT FROM mdm.inventory_history h WHERE h.tenant_id=r.tenant_id AND h.document->>'batch_id'=$3) FROM mdm_access.collection_runs r WHERE tenant_id=$1::uuid AND id=$2").bind(h.c.tenant.to_string()).bind(r.id).bind(&r.batch).fetch_one(&h.c.operator).await?)
}
pub(super) async fn settled(h: &Harness, r: &Report) -> Result<()> {
    timeout(Duration::from_secs(75), async {
        while progress(h, r).await? != (true, true) {
            sleep(Duration::from_millis(25)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("report settlement")?
}
pub(super) async fn gate(h: &Harness) -> Result<(sqlx::Transaction<'static, sqlx::Postgres>, i32)> {
    let mut tx = command::seed_transaction(&h.c).await?;
    let pid=sqlx::query_scalar("SELECT pg_backend_pid() FROM mdm.inventory WHERE tenant_id=$1::uuid AND field='custom.load.payload' FOR UPDATE").bind(h.c.tenant.to_string()).fetch_one(&mut *tx).await?;
    Ok((tx, pid))
}

// Database-clock lower bound from the row trigger (tuple already locked) to the
// matching durable commit. Transaction age also includes time waiting for the test gate.
pub(super) async fn writer_times(
    observer: &sqlx::PgPool,
    batches: &[&str],
    start: &str,
    lsn: &str,
) -> Result<Value> {
    let (age, hold, first): (i64, i64, String) = sqlx::query_as(
        "WITH locks AS (
            SELECT xmin::text AS writer, min(locked_at) AS acquired,
                   (array_agg(batch ORDER BY locked_at))[1] AS first_batch
            FROM public.trial_fields WHERE batch=ANY($3::text[])
            GROUP BY xmin::text, row_key HAVING count(DISTINCT batch)=cardinality($3)
         ), commits AS (
            SELECT xid, split_part(description,';',1)::timestamptz AS at
            FROM pg_get_wal_records_info($2::text::pg_lsn,pg_current_wal_flush_lsn())
            WHERE resource_manager='Transaction' AND record_type='COMMIT'
         )
         SELECT (extract(epoch FROM at)*1000000-$1::text::numeric*1000000)::bigint,
                (extract(epoch FROM at-acquired)*1000000)::bigint, first_batch
         FROM locks JOIN commits ON xid::text=writer",
    )
    .bind(start)
    .bind(lsn)
    .bind(batches)
    .fetch_one(observer)
    .await?;
    ensure!(age >= hold && hold >= 0 && Some(&first.as_str()) == batches.first());
    Ok(
        json!({"transaction_us":age,"payload_row_lock_to_commit_us":hold,"updates_to_same_row":batches.len(),"first_locked_batch":first}),
    )
}
pub(super) async fn sizes(h: &Harness, r: &Report) -> Result<Value> {
    let (items,array_bytes):(i64,i64)=sqlx::query_as("SELECT count(*),sum(item_bytes)::bigint FROM mdm.inventory i JOIN mdm.array_items a ON(a.tenant_id,a.version)=(i.tenant_id,i.value_version) WHERE i.tenant_id=$1::uuid AND i.batch_id=$2").bind(h.c.tenant.to_string()).bind(&r.batch).fetch_one(&h.c.operator).await?;
    ensure!(items > 0 && array_bytes >= r.value_bytes as i64);
    let batches: Vec<(i64,i64,i64)> = sqlx::query_as("SELECT a.first_ordinal,a.items,a.bind_bytes FROM public.trial_arrays a JOIN mdm.inventory i ON (i.tenant_id,i.value_version)=(a.tenant,a.version) WHERE i.tenant_id=$1::uuid AND i.batch_id=$2 ORDER BY a.first_ordinal").bind(h.c.tenant.to_string()).bind(&r.batch).fetch_all(&h.c.operator).await?;
    let mut next = 0;
    let mut chunks = Vec::new();
    for (start, count, bytes) in batches {
        ensure!(start == next);
        next += count;
        chunks.push(bytes);
    }
    ensure!(next == items);
    // The near-limit array occupies its own field group. Count the PG binary
    // array headers, per-value lengths and fixed bind sizes in fields.rs.
    let fields:i64=sqlx::query_scalar("SELECT (max(17*4+6*20+2*16+2*8+octet_length(journal)+octet_length(generation)+octet_length(scope)+octet_length(coverage)+octet_length(batch_id)+octet_length(source)+octet_length(epoch))*$3+sum(6*4+8+octet_length(field)+octet_length(field_scope)+octet_length(state)+coalesce(octet_length(value),0)+coalesce(octet_length(value_version),0)))::bigint FROM mdm.inventory WHERE tenant_id=$1::uuid AND batch_id=$2").bind(h.c.tenant.to_string()).bind(&r.batch).bind(if items==LARGE as i64 {2i64} else {1}).fetch_one(&h.c.operator).await?;
    Ok(
        json!({"tenant":h.c.tenant.to_string(),"batch":r.batch,"reference_bytes":r.canonical,"progress_document_bytes":r.progress,
        "fixture_encoded_value_bytes":r.encoded_value_bytes,"input_value_bytes":r.value_bytes,"normalized_items":items,"normalized_bytes":array_bytes,"field_bind_bytes":fields,"array_bind_bytes_per_statement":chunks}),
    )
}
