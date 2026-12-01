use super::*;
use rss_mdm_inventory::{CollectionDefinition, CollectionField, CollectionScope, Source};
use rss_mdm_inventory_service::assets::{self, planning::SnapshotReader};
use tracing::instrument::WithSubscriber;
use tracing_subscriber::prelude::*;

async fn submit(http: &Http, path: &str, input: Value) -> Result<Uuid> {
    let task = Uuid::new_v4();
    let (status, body) = http
        .call(
            reqwest::Method::POST,
            path,
            Some(json!({
                "operationId": task, "expectedRevision":0, "input":input,
            })),
        )
        .await?;
    anyhow::ensure!(status == 202, "{path}: {status} {body}");
    Ok(task)
}

fn user_scope() -> CollectionScope {
    CollectionScope::AppleUser {
        identity: Uuid::from_u128(13).to_string(),
    }
}
async fn apple_endpoint(c: &Context) -> Result<rss_mdm_inventory_service::objects::DeviceObject> {
    let object = planning::endpoint(c).await?;
    let mut tx = crate::command_runtime_t2_support::seed_transaction(c).await?;
    sqlx::query("INSERT INTO mdm_access.report_sources(tenant_id, device,source,epoch,next_sequence,enabled) SELECT tenant_id,device,'mdm.apple',epoch,0,true FROM mdm_access.report_sources WHERE tenant_id=$1::uuid AND device=$2 AND source='mdm.windows' ON CONFLICT DO NOTHING")
        .bind(c.tenant.to_string()).bind(object.object.uuid()).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(object)
}

#[tokio::test]
#[ignore = "T2: software filter and coverage read one frozen non-device scope once"]
async fn exact_software_scope_is_loaded_once() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let object = apple_endpoint(&c).await?;
    let def = definitions(&c).await?;
    let scope = user_scope();
    let scoped = CollectionDefinition::new(
        "scoped-software",
        1,
        Source::MdmApple,
        def.bindings()
            .iter()
            .map(|f| CollectionField {
                definition: f.definition.clone(),
                scope: scope.clone(),
            })
            .collect(),
    )?;
    facts(&c, &object, &scoped, vec![installation("editor", "1")]).await?;
    let fixture = Fixture::open(&c).await?;
    let account = c.account(ADMIN).await?;
    let http = Http::open(&c, &fixture, Arc::new(c.authenticate(&account).await?)).await?;
    let task = submit(&http,"/software-asset-queries",json!({"context":"endpoint","devices":{
        "filter":"device.os.name==Windows", "scope":{"selector":{"kind":"exact","scope":scope},"quantifier":"one"}
    }})).await?;
    let counts = counters::Counts::default();
    fixture
        .settle(&c, task)
        .with_subscriber(tracing_subscriber::registry().with(counts.clone()))
        .await?;
    assert_eq!(
        counts.get("summary_reads"),
        2,
        "one Device summary and one Exact summary"
    );
    let rows = http
        .get(&format!("/software-asset-queries/{task}/software"))
        .await?;
    assert_eq!(response(&rows)["items"][0]["devices"], 1, "{rows}");
    http.close().await;
    c.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "T2: personnel facts apply across frozen contexts while evaluation and compliance borrow the same summaries"]
async fn multiple_scopes_share_raw_evidence_with_personnel() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let object = apple_endpoint(&c).await?;
    let device = object.members[0].device;
    let def = definitions(&c).await?;
    facts(&c, &object, &def, vec![installation("device", "1")]).await?;
    let scope = user_scope();
    let scoped = CollectionDefinition::new(
        "personnel-user",
        1,
        Source::MdmApple,
        def.bindings()
            .iter()
            .map(|f| CollectionField {
                definition: f.definition.clone(),
                scope: scope.clone(),
            })
            .collect(),
    )?;
    facts(&c, &object, &scoped, vec![installation("user", "1")]).await?;
    let subject = Uuid::new_v4();
    let key = "device.registration_user.principal_id";
    let field = rss_mdm_inventory::personnel::fixed_fields()
        .find(|f| f.key.as_str() == key)
        .unwrap();
    let mut tx = crate::command_runtime_t2_support::seed_transaction(&c).await?;
    assert!(rss_mdm_inventory_postgres::publish_field_in(&mut tx, c.tenant, 0, &field).await?);
    sqlx::query(include_str!(
        "../../src/administration/user_profiles/device_fields/write.sql"
    ))
    .bind(c.tenant.to_string())
    .bind(json!([{"device":device,"field":key,"field_version":1,
            "subject":subject,"value":Scalar::String(subject.to_string()),"fingerprint":[1]}]))
    .execute(&mut *tx)
    .await?;
    let (epoch,stream,sequence):(String,String,i64)=sqlx::query_as("SELECT epoch,scope,collection_sequence FROM mdm.inventory WHERE tenant_id=$1::uuid AND registration=$2 AND source='mdm.apple' LIMIT 1")
        .bind(c.tenant.to_string()).bind(device.into_uuid()).fetch_one(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_access.collection_runs(tenant_id,id,device,source,epoch,scope,sequence,started_at,attempts,result,evidence) VALUES($1::uuid,$2,$3,'mdm.apple',$4,$5,$6,1,$7,'pending','{}')")
        .bind(c.tenant.to_string()).bind(Uuid::new_v4()).bind(device.into_uuid()).bind(Uuid::parse_str(&epoch)?).bind(stream).bind(sequence+1)
        .bind(serde_json::to_string(&rss_mdm_inventory::CollectionProgress::new(scoped))?).execute(&mut *tx).await?;
    tx.commit().await?;
    let budget =
        rss_mdm_audit_integration::budget::AuditBudget::new(std::time::Duration::from_secs(10));
    let cut = assets::cut::capture(&c.audit, c.tenant, &budget).await?;
    let owner = planning::owner(&c, "mdm_inventory_runtime").await?;
    let reader = SnapshotReader::bind(
        rss_mdm_install_support::StorageProfile::Mdm,
        owner.runtime.clone(),
    );
    let condition: assets::InventoryCondition = serde_json::from_value(
        json!({"selector":{"kind":"all_authorized"},"quantifier":"any",
        "criteria":{"kind":"predicate","field":key,"op":"eq","value":{"kind":"string","value":subject.to_string()}}}),
    )?;
    let counts = counters::Counts::default();
    rss_mdm_group_service::transaction::inspect(
        &owner.runtime,
        c.execution(),
        (reader, cut, condition, object),
        |ctx, tx| {
            Box::pin(async move {
                let (reader, cut, condition, object) = ctx;
                let frozen = reader.at_in(tx, cut, &assets::ReadScope::all()).await?;
                let rule = assets::rule(
                    tx.tenant_id(),
                    Uuid::nil(),
                    &condition.criteria,
                    frozen.catalog(),
                )?;
                let mut page = frozen.object_in(tx, object.clone(), false).await?;
                let mut previous = std::collections::BTreeMap::new();
                for _ in 0..2 {
                    let assets::evaluation::EvaluationStep::Ready(facts) = page
                        .condition_inputs_in(tx, None, 1, condition.selection(), &rule)
                        .await?
                    else {
                        panic!("scalar personnel field should finish")
                    };
                    assert_eq!(facts.objects[0].contexts.len(), 2);
                    for (context, fields) in &facts.objects[0].contexts {
                        assert_eq!(
                            fields[key].state,
                            rss_mdm_group::FactState::Known(rss_mdm_group::Value::Scalar(
                                rss_mdm_group::Scalar::String(subject.to_string())
                            ))
                        );
                        let row = page.context_summary(context, device).unwrap();
                        if row.scalars.collection_scope == CollectionScope::Device {
                            assert!(std::ptr::eq(row, &page.devices()[0]));
                        }
                        let address = std::ptr::from_ref(row).addr();
                        if let Some(last) = previous.insert(context.clone(), address) {
                            assert_eq!(last, address);
                        }
                    }
                }
                Ok(())
            })
        },
    )
    .with_subscriber(tracing_subscriber::registry().with(counts.clone()))
    .await?;
    assert_eq!(counts.get("summary_reads"), 2);
    c.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "T2: only last-known versions from still-eligible frozen sources split pages"]
async fn old_array_reference_uses_the_frozen_field_sources() -> Result<()> {
    use rss_mdm_inventory_service::assets::planning::PageSource;
    let c = Context::open("shared", &[]).await?;
    let def = definitions(&c).await?;
    let mut objects = [
        planning::endpoint(&c).await?,
        planning::endpoint(&c).await?,
        planning::endpoint(&c).await?,
    ];
    objects.sort_by_key(|o| o.object);
    facts(&c, &objects[1], &def, vec![installation("old", "1")]).await?;
    let mut tx = crate::command_runtime_t2_support::seed_transaction(&c).await?;
    let updated = sqlx::query("UPDATE mdm.inventory SET state='unknown_incomplete',last_known_version=value_version,last_known_batch=batch_id,last_known_observed=observed_at,last_known_received=received_at,value_version=NULL WHERE tenant_id=$1::uuid AND field='device.software.installations'")
        .bind(c.tenant.to_string()).execute(&mut *tx).await?.rows_affected();
    assert_eq!(updated, 1);
    tx.commit().await?;
    let budget =
        rss_mdm_audit_integration::budget::AuditBudget::new(std::time::Duration::from_secs(20));
    let original = assets::cut::capture(&c.audit, c.tenant, &budget).await?;
    let mut field = rss_mdm_inventory::builtin::fields()
        .into_iter()
        .find(|f| f.key.as_str() == "device.software.installations")
        .unwrap();
    let old = field.version;
    field.version += 1;
    field.sources.remove(&Source::MdmWindows).unwrap();
    let mut tx = crate::command_runtime_t2_support::seed_transaction(&c).await?;
    assert!(rss_mdm_inventory_postgres::publish_field_in(&mut tx, c.tenant, old, &field).await?);
    tx.commit().await?;
    let current = assets::cut::capture(&c.audit, c.tenant, &budget).await?;
    let owner = planning::owner(&c, "mdm_inventory_runtime").await?;
    let reader = SnapshotReader::bind(
        rss_mdm_install_support::StorageProfile::Mdm,
        owner.runtime.clone(),
    );
    let condition: assets::InventoryCondition = serde_json::from_value(
        json!({"selector":{"kind":"device"},"quantifier":"one","criteria":{
        "kind":"predicate","field":"device.software.installations.id","op":"contains_any","values":[{"kind":"string","value":"old"}]}}),
    )?;
    for (cut, widths) in [(original, vec![1, 1, 1]), (current, vec![3])] {
        rss_mdm_group_service::transaction::inspect(
            &owner.runtime,
            c.execution(),
            (reader.clone(), cut, condition.clone(), widths),
            |ctx, tx| {
                Box::pin(async move {
                    let (reader, cut, condition, widths) = ctx;
                    let frozen = reader.at_in(tx, cut, &assets::ReadScope::all()).await?;
                    let rule = assets::rule(
                        tx.tenant_id(),
                        Uuid::nil(),
                        &condition.criteria,
                        frozen.catalog(),
                    )?;
                    let mut pages = frozen
                        .pages(PageSource::Endpoints, Some((&rule, condition.selection())))?;
                    let mut after = None;
                    for &width in widths.iter() {
                        let mut page = pages.page_in(tx, after, 32).await?;
                        assert_eq!(page.count(), width);
                        after = page
                            .devices()
                            .last()
                            .map(|d| rss_mdm_agent_wire::ObjectRef::Endpoint(d.scalars.device));
                        assert!(matches!(
                            page.condition_inputs_in(tx, None, 1, condition.selection(), &rule)
                                .await?,
                            assets::evaluation::EvaluationStep::Ready(_)
                        ));
                    }
                    Ok(())
                })
            },
        )
        .await?;
    }
    c.close().await;
    Ok(())
}

/// Sources are lawful dataset/source pairs. Three endpoints exceed the 2000-row
/// selection boundary together, while either pair fits. Later one endpoint exceeds it.
async fn datasets(
    c: &Context,
    scope: &CollectionScope,
    range: std::ops::Range<usize>,
) -> Result<()> {
    let field = rss_mdm_inventory::builtin::fields()
        .into_iter()
        .find(|f| f.key.as_str() == "device.os.name")
        .unwrap();
    let mut docs = Vec::new();
    for i in range {
        let def = CollectionDefinition::new(
            &format!("budget-{i}"),
            1,
            Source::MdmApple,
            vec![CollectionField {
                definition: field.clone(),
                scope: scope.clone(),
            }],
        )?;
        docs.push(
            json!({"dataset":def.dataset(),"fingerprint":def.fingerprint()?,
            "coverage":serde_json::to_string(&def.coverage()?)?,"definition":def}),
        );
    }
    let mut tx = crate::command_runtime_t2_support::seed_transaction(c).await?;
    sqlx::query("INSERT INTO mdm.collection_definitions(tenant_id,dataset,version,source,fingerprint,coverage,definition) SELECT $1::uuid,dataset,'1','mdm.apple',fingerprint,coverage,definition FROM jsonb_to_recordset($2) r(dataset text,fingerprint text,coverage text,definition jsonb)")
        .bind(c.tenant.to_string()).bind(Value::Array(docs)).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
async fn capacity_inputs(c: &Context, scope: &CollectionScope) -> Result<(Fixture, Http, Value)> {
    for _ in 0..3 {
        apple_endpoint(c).await?;
    }
    definitions(c).await?;
    datasets(c, scope, 0..800).await?;
    let account = c.account(ADMIN).await?;
    let fixture = Fixture::open(c).await?;
    let http = Http::open(c, &fixture, Arc::new(c.authenticate(&account).await?)).await?;
    let input = if *scope == CollectionScope::Device {
        json!({})
    } else {
        json!({"filter":"device.os.name==Windows","scope":{"selector":{"kind":"exact","scope":scope},"quantifier":"one"}})
    };
    Ok((fixture, http, input))
}

async fn first_capacity_page(c: &Context, fixture: &Fixture, task: Uuid) -> Result<Uuid> {
    for _ in 0..4 {
        assert!(!fixture.work(c, task, 1).await?);
        let row:(i64,Option<i16>,Option<Uuid>)=sqlx::query_as("SELECT total,evaluation_page_limit,cursor FROM mdm_assets.asset_query_runs WHERE tenant_id=$1::uuid AND id=$2")
            .bind(c.tenant.to_string()).bind(task).fetch_one(&c.operator).await?;
        if row.0 > 0 {
            assert_eq!((row.0, row.1), (2, Some(2)));
            return row.2.context("processed prefix cursor");
        }
    }
    anyhow::bail!("worker failed to publish its first prefix")
}

async fn verify_resumed_capacity(
    c: &Context,
    restarted: &Fixture,
    task: Uuid,
    cursor: Uuid,
) -> Result<()> {
    restarted.settle(c, task).await?;
    let (total,cap,final_cursor,failure):(i64,Option<i16>,Option<Uuid>,Option<String>)=sqlx::query_as(
        "SELECT total,evaluation_page_limit,cursor,failure FROM mdm_assets.asset_query_runs WHERE tenant_id=$1::uuid AND id=$2 AND completed")
        .bind(c.tenant.to_string()).bind(task).fetch_one(&c.operator).await?;
    assert_eq!((total, cap, failure), (3, Some(2), None));
    assert!(final_cursor > Some(cursor));
    Ok(())
}

async fn query_capacity(scope: CollectionScope) -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let (fixture, http, input) = capacity_inputs(&c, &scope).await?;
    let task = submit(&http, "/device-queries", input.clone()).await?;
    let cursor = first_capacity_page(&c, &fixture, task).await?;
    drop(fixture);
    let restarted = Fixture::open(&c).await?;
    verify_resumed_capacity(&c, &restarted, task, cursor).await?;
    datasets(&c, &scope, 800..2001).await?;
    let task = submit(&http, "/device-queries", input).await?;
    restarted.settle(&c, task).await?;
    let (total,failure):(i64,String)=sqlx::query_as("SELECT total,failure FROM mdm_assets.asset_query_runs WHERE tenant_id=$1::uuid AND id=$2 AND completed")
        .bind(c.tenant.to_string()).bind(task).fetch_one(&c.operator).await?;
    assert_eq!((total, failure), (0, "capacity_exceeded".into()));
    http.close().await;
    c.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "T2: query base-summary capacity shrinks and survives restart; one oversized endpoint terminates"]
async fn base_summary_capacity() -> Result<()> {
    query_capacity(CollectionScope::Device).await
}

#[tokio::test]
#[ignore = "T2: query condition-scope capacity shrinks and survives restart; one oversized endpoint terminates"]
async fn condition_scope_capacity() -> Result<()> {
    query_capacity(user_scope()).await
}

#[tokio::test]
#[ignore = "T2: Group preview stops at exactly 1000 distinct objects even when a 1001st endpoint exists"]
async fn preview_distinct_object_limit() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let account = c.account(ADMIN).await?;
    let proof = c.authenticate(&account).await?;
    let owners = super::super::owner_boundaries_t2::Owners::open(&c).await?;
    let empty = owners.create(&c, &proof, None).await?;
    for _ in 0..1001 {
        planning::endpoint(&c).await?;
    }
    let req = serde_json::from_value(
        json!({"assetContext":"endpoint","criteria":{"selector":{"kind":"device"},"quantifier":"one",
        "criteria":{"kind":"group","groupId":empty,"op":"member_of"}}}),
    )?;
    let counts = counters::Counts::default();
    let result = owners
        .groups
        .preview(&proof, &req, &c.request(&proof)?)
        .with_subscriber(tracing_subscriber::registry().with(counts.clone()))
        .await?;
    assert!(result.items.is_empty() && !result.scan_complete);
    assert_eq!(counts.get("summary_devices"), 1000);
    c.close().await;
    Ok(())
}
