use super::*;
use rss_mdm_inventory as inv;
use rss_mdm_inventory_postgres as pg;
use rss_observation::{Body, Change, Id};

#[derive(Clone, Copy)]
struct Load {
    fields: usize,
    arrays: usize,
    text: usize,
}

impl Load {
    fn large_field(self, index: usize) -> bool {
        self.text > 65536 && index == 1
    }
    fn definition(self) -> Result<inv::CollectionDefinition> {
        let fields = (0..self.fields)
            .map(|i| {
                let value_type = if i < self.arrays {
                    inv::ValueType::Array {
                        items: Box::new(if self.text == 65536 {
                            inv::ValueType::String {
                                max_length: 65536,
                                allow_empty: false,
                            }
                        } else {
                            inv::ValueType::Integer
                        }),
                        max_items: 8,
                    }
                } else {
                    let string = inv::ValueType::String {
                        max_length: 65536,
                        allow_empty: false,
                    };
                    if self.large_field(i) {
                        inv::ValueType::Object {
                            properties: (0..self.text / 65536)
                                .map(|n| (format!("p{n}"), string.clone()))
                                .collect(),
                        }
                    } else {
                        string
                    }
                };
                Ok(inv::CollectionField {
                    scope: inv::CollectionScope::Device,
                    definition: inv::FieldDefinition {
                        key: inv::FieldKey::parse(&format!("custom.group.f{i:04}"))?,
                        version: 1,
                        value_type,
                        nullable: true,
                        manual: false,
                        sources: [(inv::Source::AgentBuiltin, 0)].into(),
                        platforms: [inv::Platform::Windows].into(),
                        sensitivity: inv::Sensitivity::Standard,
                        unit: None,
                        searchable: false,
                        item_key: None,
                        time_series: None,
                    },
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(inv::CollectionDefinition::new(
            "field-group",
            1,
            inv::Source::AgentBuiltin,
            fields,
        )?)
    }
    fn body(
        self,
        definition: &inv::CollectionDefinition,
        report: usize,
        partial: bool,
    ) -> Result<Body> {
        let changes = definition
            .fields()
            .enumerate()
            .filter(|(i, _)| {
                !partial || report < 2 || (report == 2 && *i < 7) || (report == 3 && *i == 5)
            })
            .map(|(i, f)| {
                let known = if i < self.arrays {
                    let value = if i < 2 { report } else { 0 };
                    inv::Scalar::Array(vec![if self.text == 65536 {
                        inv::Scalar::String(value.to_string().repeat(65536))
                    } else {
                        inv::Scalar::Integer(value as i64)
                    }])
                } else if self.large_field(i) {
                    inv::Scalar::Object(
                        (0..self.text / 65536)
                            .map(|n| (format!("p{n}"), inv::Scalar::String("m".repeat(65536))))
                            .collect(),
                    )
                } else {
                    inv::Scalar::String("m".repeat(if self.text > 65536 { 1 } else { self.text }))
                };
                let value = match (partial, report, i) {
                    (true, 2, 4) => inv::CollectedValue::Unknown {
                        reason: inv::UnknownReason::Incomplete,
                    },
                    (true, 2, 2) => inv::CollectedValue::Null,
                    (true, 2, 3) => inv::CollectedValue::Deleted,
                    (true, 2, 5) => inv::CollectedValue::Unsupported,
                    _ => inv::CollectedValue::Value(known),
                };
                Ok(Change::upsert(Id::new(f.key.as_str())?, value.encode(f)?))
            })
            .collect::<Result<_>>()?;
        Ok(match (partial, report) {
            (true, 2) => Body::Delta {
                baseline: Id::new("baseline")?,
                previous: 2,
                changes,
            },
            (true, 3) => Body::Snapshot(changes),
            _ => Body::Snapshot(changes),
        })
    }
}
async fn prepare(h: &Harness, pool: &PgPool, load: Load, partial: bool) -> Result<Page> {
    let definition = load.definition()?;
    let scope = rss_mdm_registration_service::device::scope_dataset(
        rss_mdm_install_support::StorageProfile::Mdm,
        h.c.tenant,
        h.p.device(),
        definition.source().as_str(),
        Uuid::new_v4(),
        definition.dataset(),
    )?;
    let mut tx = command::seed_transaction(&h.c).await?;
    for f in definition.fields() {
        anyhow::ensure!(pg::publish_field_in(&mut tx, h.c.tenant, 0, f).await?);
    }
    pg::register_collection_in(&mut tx, h.c.tenant, &definition).await?;
    let mut reports = Vec::new();
    let start = now() - 8;
    for report in 0..4 {
        let time = start + report as i64;
        let progress = inv::CollectionProgress::reported(
            definition.clone(),
            &load.body(&definition, report, partial)?,
            time,
        )?;
        reports.push(
            pg::seal_collection_in(
                &mut tx,
                pg::CollectionCompletion {
                    trusted: true,
                    scope: &scope,
                    run: &Uuid::new_v4().to_string(),
                    sequence: report as u64 + 1,
                    observed_at: time,
                    progress: &progress,
                },
            )
            .await?,
        );
    }
    tx.commit().await?;
    Page::from_reports(h, pool, Stream(scope), reports).await
}
async fn open() -> Result<(Harness, PgPool)> {
    let h = Harness::open_in("inventory_capacity").await?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(h.c.inputs.options(&h.c.profile, "mdm_runtime")?)
        .await?;
    Ok((h, pool))
}
// The disposable PG fixture supplies the BEGIN time on the measured connection and the
// actual commit record timestamp from WAL. Neither measurement adds a business round trip.
async fn observe_transaction(h: &Harness) -> Result<(String, String)> {
    let tenant = h.c.tenant.to_string();
    let name = format!("t2_field_clock_{}", Uuid::new_v4().simple());
    sqlx::query("CREATE EXTENSION IF NOT EXISTS pg_walinspect")
        .execute(&h.c.operator)
        .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE FUNCTION public.{name}() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
        PERFORM set_config('t2.field_tx_start',transaction_timestamp()::text,false); RETURN NEW; END$$;
        CREATE TRIGGER {name} AFTER UPDATE OF position ON rss_projection.checkpoints FOR EACH ROW
        WHEN (NEW.tenant_id='{tenant}') EXECUTE FUNCTION public.{name}()")))
        .execute(&h.c.operator).await?;
    let lsn = sqlx::query_scalar("SELECT pg_current_wal_insert_lsn()::text")
        .fetch_one(&h.c.operator)
        .await?;
    Ok((name, lsn))
}
async fn transaction_us(h: &Harness, pool: &PgPool, (name, lsn): (String, String)) -> Result<i64> {
    let start: String = sqlx::query_scalar("SELECT current_setting('t2.field_tx_start')")
        .fetch_one(pool)
        .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP TRIGGER {name} ON rss_projection.checkpoints; DROP FUNCTION public.{name}()"
    )))
    .execute(&h.c.operator)
    .await?;
    Ok(sqlx::query_scalar("SELECT (extract(epoch FROM (split_part(w.description,';',1)::timestamptz - $1::text::timestamptz))*1000000)::bigint
        FROM pg_get_wal_records_info($2::text::pg_lsn, pg_current_wal_flush_lsn()) w
        JOIN rss_projection.checkpoints c ON c.xmin=w.xid
        WHERE c.tenant_id=$3::uuid AND c.projection_id='inventory' AND w.resource_manager='Transaction' AND w.record_type='COMMIT'")
        .bind(start).bind(lsn).bind(h.c.tenant.to_string()).fetch_one(&h.c.operator).await?)
}
#[tokio::test]
#[ignore = "T2: ordered field UPSERTs have bounded statement counts for fixed report pages"]
async fn field_group_cost() -> Result<()> {
    for (fields, arrays, text, groups) in [
        (1, 0, 1, 1),
        (16, 0, 1, 1),
        (16, 8, 1, 1),
        (129, 0, 1, 2),
        (17, 0, 65536, 2),
        (4, 0, 17 * 65536, 3),
    ] {
        measure(
            Load {
                fields,
                arrays,
                text,
            },
            groups,
        )
        .await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "T2: bound retained array inputs independently of their short SQL version bindings"]
async fn array_group_cost() -> Result<()> {
    measure(
        Load {
            fields: 17,
            arrays: 17,
            text: 65536,
        },
        2,
    )
    .await
}

async fn array_set(pool: &PgPool, tenant: &str, arrays: usize) -> Result<(i64, String)> {
    let versions:Vec<(String,String,String,i64)>=sqlx::query_as("SELECT field,version,definition_digest,item_count FROM mdm.array_versions WHERE tenant_id=$1::uuid ORDER BY field,version").bind(tenant).fetch_all(pool).await?;
    assert!(
        versions
            .iter()
            .all(|(_, version, digest, count)| version.len() == 64
                && digest.len() == 64
                && *count == 1)
    );
    assert_eq!(versions.len(), arrays + 2 * arrays.min(2));
    use sha2::{Digest, Sha256};
    let version_set = format!("{:x}", Sha256::digest(serde_json::to_vec(&versions)?));
    let items: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mdm.array_items WHERE tenant_id=$1::uuid")
            .bind(tenant)
            .fetch_one(pool)
            .await?;
    assert_eq!(items, versions.len() as i64);
    Ok((items, version_set))
}

struct PageCost {
    applied: u64,
    tx_us: i64,
    page_us: u128,
    counts: BTreeMap<&'static str, i64>,
}

async fn project_page(h: &Harness, pool: &PgPool, page: &Page) -> Result<PageCost> {
    let token = CancellationToken::new();
    let control = page.control(&token);
    let store = rss_projection_postgres::PgStore::new(pool.clone(), &control).await?;
    let worker = page
        .worker(h, &store, GenerationStart::beginning(), &control)
        .await?;
    let timing = observe_transaction(h).await?;
    let before = counters(pool).await?;
    let timer = rss_observation::Clock::now(&page.clock);
    let result = rss_projection::run_batched(&*page.source, &worker, &control, limit()?)
        .await
        .into_result()?;
    let page_us = (rss_observation::Clock::now(&page.clock) - timer).as_micros();
    let tx_us = transaction_us(h, pool, timing).await?;
    let mut counts = counters(pool).await?;
    for (group, n) in &mut counts {
        *n -= before.get(group).copied().unwrap_or(0);
    }
    Ok(PageCost {
        applied: result.applied,
        tx_us,
        page_us,
        counts,
    })
}

async fn measure(load: Load, groups: i64) -> Result<()> {
    let Load {
        fields,
        arrays,
        text,
    } = load;
    let (h, pool) = open().await?;
    let page = prepare(&h, &pool, load, false).await?;
    let PageCost {
        applied,
        tx_us,
        page_us,
        counts,
    } = project_page(&h, &pool, &page).await?;
    let tenant = h.c.tenant.to_string();
    let (touched,xids):(i64,i64)=sqlx::query_as("SELECT count(*),count(DISTINCT writer_xid) FROM mdm.asset_changes WHERE tenant_id=$1::uuid AND kind='inventory'").bind(&tenant).fetch_one(&h.c.operator).await?;
    // Reconstruct the encoded PG parameter volume from the actual rows and statement count.
    // This workload has the same coordinate lengths in every report, and every field updates.
    let (fixed,per_rows):(i64,i64)=sqlx::query_as("SELECT max(17*4+6*20+2*16+2*8+octet_length(i.journal)+octet_length(i.generation)+octet_length(i.scope)+octet_length(i.coverage)+octet_length(i.batch_id)+octet_length(i.source)+octet_length(i.epoch))::bigint,
        sum(6*4+8+octet_length(i.field)+octet_length(i.field_scope)+octet_length(i.state)+coalesce(octet_length(i.value),0)+coalesce(octet_length(i.value_version),0))::bigint
        FROM mdm.inventory_history h CROSS JOIN LATERAL jsonb_populate_record(NULL::mdm.inventory,h.document) i WHERE h.tenant_id=$1::uuid AND h.document IS NOT NULL")
        .bind(&tenant).fetch_one(&h.c.operator).await?;
    let bind_bytes = fixed * counts["field_upsert"] + per_rows;
    let (items, version_set) = array_set(&h.c.operator, &tenant, arrays).await?;
    eprintln!(
        "inventory_field_cost fields={fields} arrays={arrays} scalar_bytes={text} applicable={applied} touched={touched} xids={xids} array_items={items} version_set={version_set} bind_bytes={bind_bytes} tx_us={tx_us} page_us={page_us} statements={counts:?}"
    );
    assert_eq!((applied, touched, xids), (3, 3 * fields as i64, 1));
    assert_eq!(counts["field_upsert"], 3 * groups);
    assert_eq!(counts["resolver"], 3);
    pool.close().await;
    h.close().await
}
#[tokio::test]
#[ignore = "T2: a later reclaimed reference rolls back the first report's arrays and all field events"]
async fn grouped_page_reclaim() -> Result<()> {
    let (h, pool) = open().await?;
    let page = prepare(
        &h,
        &pool,
        Load {
            fields: 129,
            arrays: 2,
            text: 1,
        },
        true,
    )
    .await?;
    let token = CancellationToken::new();
    let control = page.control(&token);
    let store = rss_projection_postgres::PgStore::new(pool.clone(), &control).await?;
    let worker = page
        .worker(&h, &store, GenerationStart::beginning(), &control)
        .await?;
    // A sequence keeps evidence across rollback, only after the first group and its array writes.
    let name = format!("t2_group_abort_{}", Uuid::new_v4().simple());
    let tenant = h.c.tenant.to_string();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE SEQUENCE public.{name};
        CREATE FUNCTION public.{name}() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$BEGIN
        IF (SELECT count(*) FROM mdm.inventory WHERE tenant_id=NEW.tenant_id)=128
            AND (SELECT count(*) FROM mdm.array_items WHERE tenant_id=NEW.tenant_id)=2 THEN
            PERFORM nextval('public.{name}'); END IF;
        RAISE EXCEPTION 'second field group interrupted'; END$$;
        CREATE TRIGGER {name} BEFORE INSERT ON mdm.inventory FOR EACH ROW
        WHEN (NEW.tenant_id='{tenant}' AND NEW.field='custom.group.f0128') EXECUTE FUNCTION public.{name}()")))
        .execute(&h.c.operator).await?;
    assert!(
        rss_projection::run_batched(&*page.source, &worker, &control, limit()?)
            .await
            .into_result()
            .is_err()
    );
    let witnessed: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT is_called FROM public.{name}"
    )))
    .fetch_one(&h.c.operator)
    .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP TRIGGER {name} ON mdm.inventory; DROP FUNCTION public.{name}(); DROP SEQUENCE public.{name}")))
        .execute(&h.c.operator).await?;
    assert!(witnessed);
    assert_eq!(progress(&h.c).await?, (None, 0, 0));
    let before:(i64,i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM mdm.array_versions WHERE tenant_id=$1::uuid),(SELECT count(*) FROM mdm.array_items WHERE tenant_id=$1::uuid),(SELECT count(*) FROM mdm.asset_changes WHERE tenant_id=$1::uuid AND kind='inventory'),(SELECT count(*) FROM mdm.inventory_history WHERE tenant_id=$1::uuid)").bind(&tenant).fetch_one(&h.c.operator).await?;
    assert_eq!(before, (0, 0, 0, 0));
    history::released_page(&h, &page).await?;
    let residues:(i64,i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM mdm.array_versions WHERE tenant_id=$1::uuid),(SELECT count(*) FROM mdm.array_items WHERE tenant_id=$1::uuid),(SELECT count(*) FROM mdm.asset_changes WHERE tenant_id=$1::uuid AND kind='inventory'),(SELECT count(*) FROM mdm.inventory_history WHERE tenant_id=$1::uuid)").bind(h.c.tenant.to_string()).fetch_one(&h.c.operator).await?;
    assert_eq!(residues, (0, 0, 0, 0));
    pool.close().await;
    h.close().await
}
#[derive(sqlx::FromRow)]
struct FieldEvidence {
    state: String,
    current: Value,
    last_known: Value,
}

async fn field_evidence(h: &Harness) -> Result<Vec<FieldEvidence>> {
    Ok(sqlx::query_as("SELECT state,
        jsonb_build_array(value,value_version,batch_id,observed_at,received_at) AS current,
        jsonb_build_array(last_known,last_known_version,last_known_batch,last_known_observed,last_known_received) AS last_known
        FROM mdm.inventory WHERE tenant_id=$1::uuid ORDER BY field")
        .bind(h.c.tenant.to_string()).fetch_all(&h.c.operator).await?)
}

fn check_delta_evidence(rows: &[FieldEvidence], baseline: &[FieldEvidence], page: &Page) {
    assert_eq!(
        rows.iter().map(|r| r.state.as_str()).collect::<Vec<_>>(),
        [
            "known",
            "known",
            "null",
            "deleted",
            "unknown_incomplete",
            "unsupported",
            "known",
            "known"
        ]
    );
    for (i, row) in rows.iter().enumerate() {
        let report = if i == 0 || i == 7 {
            &page.reports[0]
        } else {
            &page.reports[2]
        };
        assert_eq!(row.current[2], report.id().as_str());
        assert_eq!(row.current[3], report.observed_at_seconds());
        assert_eq!(row.current[4], report.observed_at_seconds());
        let known = if i == 1 || i == 6 {
            &row.current
        } else {
            &baseline[i].current
        };
        assert_eq!(&row.last_known, known);
    }
    assert_ne!(rows[1].current[1], baseline[1].current[1]);
    assert_eq!(rows[6].current[0], baseline[6].current[0]);
}

#[tokio::test]
#[ignore = "T2: an applicable report updates only eligible fields and preserves ordered history and last-known evidence"]
async fn mixed_sequences_and_absence() -> Result<()> {
    let (h, pool) = open().await?;
    let page = prepare(
        &h,
        &pool,
        Load {
            fields: 8,
            arrays: 2,
            text: 1,
        },
        true,
    )
    .await?;
    let token = CancellationToken::new();
    let control = page.control(&token);
    let store = rss_projection_postgres::PgStore::new(pool.clone(), &control).await?;
    let worker = page
        .worker(&h, &store, GenerationStart::beginning(), &control)
        .await?;
    let next = || {
        RunLimit::new(
            PageBudget::new(1, rss_projection::Event::MAX_PAYLOAD_BYTES).unwrap(),
            1,
        )
        .unwrap()
    };
    assert_eq!(
        rss_projection::run_batched(&*page.source, &worker, &control, next())
            .await
            .into_result()?
            .applied,
        1
    );
    let baseline = field_evidence(&h).await?;
    assert!(
        baseline
            .iter()
            .all(|row| row.state == "known" && row.last_known == row.current)
    );
    let tenant = h.c.tenant.to_string();
    // Stage one newer field independently so the already applicable report reaches the SQL guard.
    let mut tx = command::seed_transaction(&h.c).await?;
    let staged=sqlx::query("UPDATE mdm.inventory SET collection_sequence=99 WHERE tenant_id=$1::uuid AND field='custom.group.f0000'").bind(&tenant).execute(&mut *tx).await?;
    assert_eq!(staged.rows_affected(), 1);
    tx.commit().await?;
    assert_eq!(
        rss_projection::run_batched(&*page.source, &worker, &control, next())
            .await
            .into_result()?
            .applied,
        1
    );
    check_delta_evidence(&field_evidence(&h).await?, &baseline, &page);
    let versions:Vec<(String,i64)>=sqlx::query_as("SELECT field,count(*) FROM mdm.array_versions WHERE tenant_id=$1::uuid GROUP BY field ORDER BY field").bind(&tenant).fetch_all(&h.c.operator).await?;
    assert_eq!(
        versions,
        vec![
            ("custom.group.f0000".into(), 1),
            ("custom.group.f0001".into(), 2)
        ]
    );
    assert_eq!(
        rss_projection::run_batched(&*page.source, &worker, &control, limit()?)
            .await
            .into_result()?
            .applied,
        1
    );
    let ordered:Vec<String>=sqlx::query_scalar("SELECT field FROM mdm.inventory_history WHERE tenant_id=$1::uuid AND document->>'batch_id'=$2 ORDER BY revision").bind(&tenant).bind(page.reports[3].id().as_str()).fetch_all(&h.c.operator).await?;
    assert_eq!(
        ordered,
        [5, 1, 2, 3, 4, 6, 7].map(|i| format!("custom.group.f{i:04}"))
    );
    let changes:Vec<String>=sqlx::query_scalar("SELECT c.fields FROM mdm.inventory_history h JOIN mdm.asset_changes c USING(tenant_id,revision) WHERE h.tenant_id=$1::uuid AND h.field='custom.group.f0006' AND h.document->>'batch_id'=$2").bind(&tenant).bind(page.reports[2].id().as_str()).fetch_one(&h.c.operator).await?;
    assert!(changes.is_empty());
    assert_eq!(progress(&h.c).await?, (Some(3), 3, 8));
    let definition = Load {
        fields: 8,
        arrays: 2,
        text: 1,
    }
    .definition()?;
    let before_empty = field_evidence(&h).await?;
    let end = now();
    let empty = inv::CollectionProgress::reported(definition, &Body::Snapshot(Vec::new()), end)?;
    let mut tx = command::seed_transaction(&h.c).await?;
    let batch = pg::seal_collection_in(
        &mut tx,
        pg::CollectionCompletion {
            trusted: true,
            scope: &page.stream.0,
            run: &Uuid::new_v4().to_string(),
            sequence: 100,
            observed_at: end,
            progress: &empty,
        },
    )
    .await?;
    tx.commit().await?;
    let empty_batch = batch.id().as_str().to_owned();
    let verified = VerifiedBatch::verify(&page.stream, page.stream.0.clone(), batch)?;
    let deadline = rss_request_context::Deadline::at(
        rss_observation::Clock::now(&page.clock) + Duration::from_secs(5),
    );
    assert!(
        page.observation
            .receive(&verified, deadline)
            .await?
            .record()
            .decision()
            .outcome()
            .is_applicable()
    );
    assert_eq!(
        rss_projection::run_batched(&*page.source, &worker, &control, next())
            .await
            .into_result()?
            .applied,
        1
    );
    let after_empty = field_evidence(&h).await?;
    assert_eq!(after_empty.len(), 8);
    for (after, before) in after_empty.iter().zip(before_empty) {
        assert_eq!(after.state, "deleted");
        assert_eq!(after.current[2], empty_batch);
        assert_eq!(after.current[3], end);
        assert_eq!(after.last_known, before.last_known);
    }
    pool.close().await;
    h.close().await
}
