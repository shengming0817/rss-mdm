//! Drive the real publication transaction from frozen target and exclusion snapshots.
use super::*;
use rss_mdm_agent_wire::DeviceId;
use rss_mdm_scope::Reference;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

type PublishedRow = (String, Uuid, bool, bool, Value, i64);

fn page_facts(existing: DeviceId, count: usize) -> Result<(Vec<Value>, Vec<PublishedRow>)> {
    let mut facts = Vec::new();
    let mut expected = Vec::new();
    for i in 0..count {
        let id = if i == 0 {
            existing
        } else {
            DeviceId::try_from(Uuid::from_u128(i as u128))?
        };
        let channel = if i % 2 == 0 { "mdm" } else { "agent" };
        let member = json!({"device":id,"channel":channel});
        let fact = json!({"object":{"kind":"endpoint","id":id},"associationVersion":null,"verified":true,"members":[member]});
        facts.push(json!({"source":0,"id":id,"input":fact,"unknown":i%4==3}));
        if matches!(i % 4, 1 | 2) {
            facts.push(json!({"source":1,"id":id,"input":fact,"unknown":i%4==1}));
        }
        expected.push((
            channel.to_owned(),
            id.into_uuid(),
            i % 4 == 0,
            matches!(i % 4, 1 | 3),
            member,
            if i == 0 {
                1
            } else if i % 4 == 0 {
                2
            } else {
                0
            },
        ));
    }
    expected.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
    Ok((facts, expected))
}

async fn stage_page(
    c: &Context,
    count: usize,
) -> Result<(fixture::Published, Uuid, Vec<PublishedRow>)> {
    let object = fixture::endpoint(c).await?;
    let old = fixture::published(c, &object).await?;
    let run = fixture::staged(c, &old, &object).await?;
    let mut tx = crate::command_runtime_t2_support::seed_transaction(c).await?;
    let tenant = c.tenant.to_string();
    let mut input = old.input.clone();
    let target = Uuid::new_v4();
    let excluded = Uuid::new_v4();
    input.definition.targets = [Reference::Group(target)].into();
    input.definition.exclusions = [Reference::Group(excluded)].into();
    input.sources.clear();
    for id in [target, excluded] {
        sqlx::query("INSERT INTO mdm_group.groups(tenant_id,id,kind,presentation,revision,member_version,member_count,asset_context) VALUES($1::uuid,$2,'static','{\"name\":\"page\",\"description\":\"\"}',1,0,0,'endpoint')")
            .bind(&tenant).bind(id).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO mdm_group.source_state(tenant_id,group_id,definition_version) VALUES($1::uuid,$2,1)")
            .bind(&tenant).bind(id).execute(&mut *tx).await?;
        let mut source = old.input.sources[0].clone();
        source.reference = Reference::Group(id);
        source.coordinates.definition_version = 1;
        source.coordinates.authority_version = 0;
        input.sources.push(source);
    }
    let (facts, expected) = page_facts(object.members[0].device, count)?;
    sqlx::query("UPDATE mdm_scope.scope_projection_runs SET phase='sources',next_entry=2,channel_hashes=jsonb_build_object('agent',repeat('0',64),'mdm',repeat('0',64)) WHERE tenant_id=$1::uuid AND id=$2").bind(&tenant).bind(run).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM mdm_scope.scope_channel_results WHERE tenant_id=$1::uuid AND run=$2")
        .bind(&tenant)
        .bind(run)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM mdm_scope.scope_source_members WHERE tenant_id=$1::uuid AND run=$2")
        .bind(&tenant)
        .bind(run)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO mdm_scope.scope_source_members(tenant_id,run,source,object_kind,object_id,input,unknown) SELECT $1::uuid,$2,source,0,id,input,unknown FROM jsonb_to_recordset($3) f(source int,id uuid,input jsonb,unknown bool)").bind(&tenant).bind(run).bind(Value::Array(facts)).execute(&mut *tx).await?;
    let digest = Sha256::digest(serde_json::to_vec(&(
        1u64,
        &input.definition,
        &input.sources,
    ))?)
    .to_vec();
    sqlx::query("UPDATE mdm_scope.scope_runs SET phase='project',input=$3,fingerprint=$4 WHERE tenant_id=$1::uuid AND id=$2").bind(&tenant).bind(run).bind(serde_json::to_value(&input)?).bind(digest).execute(&mut *tx).await?;
    sqlx::query("UPDATE mdm_scope.scope_versions SET definition=$3 WHERE tenant_id=$1::uuid AND id=$2 AND revision=1").bind(tenant).bind(old.scope).bind(serde_json::to_value(&input.definition)?).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok((old, run, expected))
}

type Progress = (String, Option<String>, Option<Uuid>, Value);

async fn progress(c: &Context, run: Uuid) -> Result<Progress> {
    Ok(sqlx::query_as("SELECT phase,projection_cursor_channel,projection_cursor,channel_hashes FROM mdm_scope.scope_projection_runs WHERE tenant_id=$1::uuid AND id=$2").bind(c.tenant.to_string()).bind(run).fetch_one(&c.operator).await?)
}

async fn verify_rollback_and_cancellation(
    c: &Context,
    s: &Scopes,
    run: Uuid,
    cut: &rss_mdm_inventory::AssetCut,
    before: &Progress,
) -> Result<()> {
    assert!(advance(c.execution(), s, run, cut, true).await.is_err());
    assert_eq!(progress(c, run).await?, *before);
    let changed:i64=sqlx::query_scalar("SELECT count(*) FROM mdm_scope.scope_channel_results WHERE tenant_id=$1::uuid AND run=$2 AND (matched OR pending OR entry_revision<>0)").bind(c.tenant.to_string()).bind(run).fetch_one(&c.operator).await?;
    assert_eq!(changed, 0);
    let mut blocker = c.operator.begin().await?;
    let pid:i32=sqlx::query_scalar("SELECT pg_backend_pid() FROM mdm_scope.scope_channel_results WHERE tenant_id=$1::uuid AND run=$2 ORDER BY channel,device LIMIT 1 FOR UPDATE").bind(c.tenant.to_string()).bind(run).fetch_one(&mut *blocker).await?;
    let cancel = async {
        tokio::time::timeout(std::time::Duration::from_secs(4),async {
            loop {
                let cancelled:Option<bool>=sqlx::query_scalar("SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) AND datname=current_database()").bind(pid).fetch_optional(&c.operator).await?;
                if cancelled==Some(true) {break;}
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            Ok::<_,sqlx::Error>(())
        }).await??;
        Ok::<_, anyhow::Error>(())
    };
    let (cancelled, delivery) = tokio::join!(advance(c.execution(), s, run, cut, false), cancel);
    blocker.rollback().await?;
    delivery?;
    assert!(cancelled.is_err());
    assert_eq!(progress(c, run).await?, *before);
    Ok(())
}

fn verify_page(
    expected: &[PublishedRow],
    seen: usize,
    hashes: &mut Value,
    after: &Progress,
) -> Result<usize> {
    let last = expected
        .iter()
        .position(|row| Some(&row.0) == after.1.as_ref() && Some(row.1) == after.2)
        .unwrap()
        + 1;
    assert_eq!(last - seen, 64.min(expected.len() - seen));
    for row in &expected[seen..last] {
        let bytes = serde_json::to_vec(&json!([row.1, row.2, row.3, row.4]))?;
        let mut digest = Sha256::new();
        digest.update(hashes[&row.0].as_str().unwrap().as_bytes());
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(bytes);
        hashes[&row.0] = json!(format!("{:x}", digest.finalize()));
    }
    assert_eq!(*hashes, after.3);
    Ok(last)
}

async fn measured_step(
    c: &Context,
    s: &Scopes,
    run: Uuid,
    cut: &rss_mdm_inventory::AssetCut,
    lose_ack: bool,
) -> Result<usize> {
    let (outcome, queries) =
        crate::planning_t2_support::measured(advance(c.execution(), s, run, cut, false)).await;
    if lose_ack {
        assert!(outcome.is_err());
    } else {
        outcome?;
    }
    Ok(queries)
}

async fn exercise(c: &Context, s: &Scopes, count: usize, faults: bool) -> Result<usize> {
    let (old, run, expected) = stage_page(c, count).await?;
    let clock = crate::clock::monotonic();
    let start = clock.now();
    let mut pages = 0;
    let mut advances = 0;
    let mut page_times = Vec::new();
    let mut page_sql = 0;
    let mut total_sql = 0;
    let mut hashes = json!({"agent":"0".repeat(64),"mdm":"0".repeat(64)});
    let mut seen = 0;
    loop {
        let before = progress(c, run).await?;
        if before.0 == "published" {
            break;
        }
        let lose_ack = before.0 == "project" && faults && pages == 0;
        if lose_ack {
            verify_rollback_and_cancellation(c, s, run, &old.cut, &before).await?;
            s.runtime.inject_next_transaction_fault(
                rss_transactional_messaging_postgres::PgTransactionFault::CommitUnknownAfterAck,
            );
        }
        let begin = clock.now();
        let queries = measured_step(c, s, run, &old.cut, lose_ack).await?;
        advances += 1;
        total_sql += queries;
        anyhow::ensure!(advances <= count + 10, "publication stalled");
        if before.0 == "project" {
            let elapsed = clock.now().saturating_duration_since(begin);
            pages += 1;
            page_times.push(elapsed.as_micros());
            page_sql += queries;
            let after = progress(c, run).await?;
            seen = verify_page(&expected, seen, &mut hashes, &after)?;
        }
    }
    let elapsed = clock.now().saturating_duration_since(start);
    let rows:Vec<PublishedRow>=sqlx::query_as("SELECT channel,device,matched,pending,target,entry_revision FROM mdm_scope.scope_channel_results WHERE tenant_id=$1::uuid AND run=$2 ORDER BY channel,device").bind(c.tenant.to_string()).bind(run).fetch_all(&c.operator).await?;
    assert_eq!(rows, expected);
    assert_eq!(seen, count);
    assert_eq!(snapshot(c, old.scope, run).await?.6, 1);
    page_times.sort_unstable();
    eprintln!(
        "scope targets={count} advances={advances} project_pages={pages} total_sql={total_sql} project_sql={page_sql} page_p50_us={} page_max_us={} publication_ms={}",
        page_times[pages / 2],
        page_times[pages - 1],
        elapsed.as_millis()
    );
    assert_eq!(pages, count.div_ceil(64));
    Ok(page_sql)
}
#[tokio::test]
#[ignore = "T2: mixed channel page boundaries, immutable hash, rollback and lost commit response"]
async fn frozen_page_boundaries_and_recovery() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let s = open(&c).await?;
    let single_page_sql = exercise(&c, &s, 16, false).await?;
    assert!(single_page_sql > 0);
    for count in [63, 64] {
        assert_eq!(exercise(&c, &s, count, false).await?, single_page_sql);
    }
    exercise(&c, &s, 65, true).await?;
    drop(s);
    c.close().await;
    Ok(())
}
#[tokio::test]
#[ignore = "T2: 10,000 frozen channel targets through publication"]
async fn ten_thousand_channel_targets() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let s = open(&c).await?;
    exercise(&c, &s, 10_000, false).await?;
    drop(s);
    c.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "T2: a high fanout source page commits only complete targets and resumes at the next key"]
async fn source_row_budget_resumes_between_targets() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let (old, run, expected) = stage_page(&c, 2).await?;
    let tenant = c.tenant.to_string();
    let mut tx = crate::command_runtime_t2_support::seed_transaction(&c).await?;
    sqlx::query("INSERT INTO mdm_scope.scope_source_members(tenant_id,run,source,object_kind,object_id,input,unknown)
        SELECT m.tenant_id,m.run,m.source,1,k.id,jsonb_set(m.input,'{object}',jsonb_build_object('kind','association','id',k.id)),m.unknown
        FROM mdm_scope.scope_source_members m CROSS JOIN generate_series(1,8000) i CROSS JOIN LATERAL (SELECT md5(m.object_id::text||':'||i::text)::uuid id) k
        WHERE m.tenant_id=$1::uuid AND m.run=$2 AND m.source=0").bind(&tenant).bind(run).execute(&mut *tx).await?;
    // Target keys have already been enumerated; enter the measured projection phase.
    sqlx::query("UPDATE mdm_scope.scope_projection_runs SET phase='project' WHERE tenant_id=$1::uuid AND id=$2").bind(&tenant).bind(run).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_scope.scope_channel_results(tenant_id,run,channel,device,matched,pending,target,entry_revision) SELECT $1::uuid,$2,m.input->'members'->0->>'channel',m.object_id,false,false,m.input->'members'->0,0 FROM mdm_scope.scope_source_members m WHERE m.tenant_id=$1::uuid AND m.run=$2 AND m.object_kind=0 AND m.source=0").bind(&tenant).bind(run).execute(&mut *tx).await?;
    tx.commit().await?;
    let s = open(&c).await?;
    advance(c.execution(), &s, run, &old.cut, false).await?;
    let (phase, channel, cursor, _) = progress(&c, run).await?;
    assert_eq!(
        (phase.as_str(), channel.as_ref(), cursor),
        ("project", Some(&expected[0].0), Some(expected[0].1))
    );
    advance(c.execution(), &s, run, &old.cut, false).await?;
    assert_eq!(progress(&c, run).await?.0, "ready");
    let rows:Vec<PublishedRow>=sqlx::query_as("SELECT channel,device,matched,pending,target,entry_revision FROM mdm_scope.scope_channel_results WHERE tenant_id=$1::uuid AND run=$2 ORDER BY channel,device").bind(tenant).bind(run).fetch_all(&c.operator).await?;
    assert_eq!(rows, expected);
    drop(s);
    c.close().await;
    Ok(())
}
