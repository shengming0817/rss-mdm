//! Keep reference capture and immutable assessment settlement in the real tenant transaction.
use super::*;
use rss_mdm_agent_wire::DeviceId;
use rss_mdm_compliance::Assessment;
use rss_mdm_compliance_postgres as pg;
use serde_json::Value;

#[tokio::test]
#[ignore = "T2: unordered 0/1/16 Group references capture exact versions and respect writer locks"]
async fn bounded_reference_capture() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let account = c
        .account(&[
            P::InventoryRead,
            P::GroupRead,
            P::GroupWrite,
            P::GroupRecompute,
            P::ComplianceRead,
            P::ComplianceWrite,
            P::ComplianceRuleRead,
        ])
        .await?;
    let proof = c.authenticate(&account).await?;
    let fields = definition(&c).await?;
    let device = planning::endpoint(&c).await?.members[0].device;
    inventory(&c, &device, &fields, true).await?;
    let owners = Owners::open(&c).await?;
    let mut groups = Vec::new();
    for _ in 0..14 {
        groups.push(owners.create(&c, &proof, None).await?);
    }
    members(&c, &owners, &account, groups[0], &device, true).await?;
    settle_members(&c, &owners, groups[0]).await?;
    let condition = |field: &str| {
        serde_json::from_value(
            json!({"selector":{"kind":"device"},"quantifier":"one","criteria":{"kind":"predicate","field":field,"op":"eq","value":{"kind":"boolean","value":true}}}),
        )
    };
    let first = owners
        .create(&c, &proof, Some(condition("custom.asset.ready")?))
        .await?;
    settle_members(&c, &owners, first).await?;
    inventory_field(&c, &device, &fields, "custom.asset.unrelated", true).await?;
    let second = owners
        .create(&c, &proof, Some(condition("custom.asset.unrelated")?))
        .await?;
    settle_members(&c, &owners, second).await?;
    groups.extend([first, second]);
    type PublishedGroup = (Uuid, i64, i64, Option<Uuid>, Option<String>);
    let published: Vec<PublishedGroup> =sqlx::query_as("SELECT g.id,s.definition_version,g.member_version,g.member_set,CASE WHEN g.kind<>'static' THEN r.input_version END FROM mdm_group.groups g JOIN mdm_group.source_state s ON(s.tenant_id,s.group_id)=(g.tenant_id,g.id) LEFT JOIN mdm_group.member_runs r ON(r.tenant_id,r.id)=(g.tenant_id,g.member_set) WHERE g.tenant_id=$1::uuid AND g.id=ANY($2)").bind(c.tenant.to_string()).bind(&groups).fetch_all(&c.operator).await?;
    assert_eq!(published.iter().filter(|row| row.3.is_some()).count(), 3);
    groups.sort_unstable_by(|a, b| b.cmp(a));
    let mut query_counts = [0; 3];
    for (queries_for_refs, references) in
        query_counts
            .iter_mut()
            .zip([&groups[..0], std::slice::from_ref(&first), &groups[..]])
    {
        let count = references.len();
        let target = if count == 0 {
            json!({"kind":"all"})
        } else {
            json!({"kind":"groups","ids":references})
        };
        let (rule, queries) =
            planning::measured(put_target_rule(&c, &owners, &account, target.clone())).await;
        let rule = rule?;
        let captured:Value=sqlx::query_scalar("SELECT input->'groups' FROM mdm_compliance.runs WHERE tenant_id=$1::uuid AND rule_id=$2").bind(c.tenant.to_string()).bind(rule).fetch_one(&c.operator).await?;
        let ids: Vec<Uuid> = captured
            .as_array()
            .unwrap()
            .iter()
            .map(|g| {
                assert_eq!(g["ready"], true);
                let id: Uuid = serde_json::from_value(g["id"].clone())?;
                let record = published.iter().find(|r| r.0 == id).unwrap();
                assert_eq!(g["revision"], record.1);
                assert_eq!(g["memberVersion"], record.2);
                assert_eq!(g["memberSet"], json!(record.3));
                let cut = record
                    .4
                    .as_deref()
                    .map(rss_mdm_inventory::AssetCut::from_input_version)
                    .transpose()?;
                assert_eq!(g["assetCut"], json!(cut));
                Ok::<_, anyhow::Error>(id)
            })
            .collect::<Result<_, _>>()?;
        assert_eq!(ids, references.iter().rev().copied().collect::<Vec<_>>());
        *queries_for_refs = queries;
        eprintln!("compliance rule put groups={count} sql={queries}");
        if count == 16 {
            let mut held = c.operator.begin().await?;
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('group:'||$1::text||':'||$2::text,2387))").bind(c.tenant.to_string()).bind(groups[8].to_string()).execute(&mut *held).await?;
            assert!(
                put_target_rule(&c, &owners, &account, target)
                    .await
                    .is_err()
            );
            held.rollback().await?;
            inventory(&c, &device, &fields, false).await?;
            let again =
                put_target_rule(&c, &owners, &account, json!({"kind":"groups","ids":groups}))
                    .await?;
            let stale:Vec<Uuid>=sqlx::query_scalar("SELECT (g->>'id')::uuid FROM mdm_compliance.runs, LATERAL jsonb_array_elements(input->'groups') g WHERE tenant_id=$1::uuid AND rule_id=$2 AND NOT (g->>'ready')::bool").bind(c.tenant.to_string()).bind(again).fetch_all(&c.operator).await?;
            assert_eq!(stale, vec![first]);
            let foreign = Context::open("shared", &[]).await?;
            let a = foreign
                .account(&[
                    P::GroupRead,
                    P::GroupWrite,
                    P::GroupRecompute,
                    P::InventoryRead,
                ])
                .await?;
            let other = Owners::open(&foreign).await?;
            let id = other
                .create(&foreign, &foreign.authenticate(&a).await?, None)
                .await?;
            assert!(
                put_target_rule(
                    &c,
                    &owners,
                    &account,
                    json!({"kind":"groups","ids":[second,id]})
                )
                .await
                .is_err()
            );
            drop(other);
            foreign.close().await;
        }
    }
    let [all_devices, one_group, sixteen_groups] = query_counts;
    assert!(all_devices > 0);
    // Both group requests include a dynamic build. Each additional reference needs one index write.
    assert!(one_group <= all_devices + 5, "{query_counts:?}");
    assert!(sixteen_groups <= one_group + 15, "{query_counts:?}");
    drop(owners);
    c.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "T2: immutable assessment pages validate every row and roll back on a late duplicate"]
async fn assessment_page_settlement() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let rule = Uuid::new_v4();
    let tenant = c.tenant;
    let mut setup = crate::command_runtime_t2_support::seed_transaction(&c).await?;
    sqlx::query("INSERT INTO mdm_compliance.rules(tenant_id,id,revision,enabled) VALUES($1::uuid,$2,1,true)").bind(tenant.to_string()).bind(rule).execute(&mut *setup).await?;
    sqlx::query("INSERT INTO mdm_compliance.versions VALUES($1::uuid,$2,1,'{}')")
        .bind(tenant.to_string())
        .bind(rule)
        .execute(&mut *setup)
        .await?;
    setup.commit().await?;
    let pool = c.inputs.pool("shared", "mdm_inventory_runtime").await?;
    let mut page = Vec::new();
    for index in 0..65 {
        let (condition, status, reason, outcome) = match index % 3 {
            0 => ("match", "compliant", "rule_satisfied", "match"),
            1 => ("unknown", "unknown", "facts_unknown", "conflict"),
            _ => ("no_match", "non_compliant", "rule_failed", "no_match"),
        };
        let document: Assessment<Value> = serde_json::from_value(
            json!({"ruleId":rule,"ruleVersion":1,"dictionaryVersion":"1","assetCut":{},"evaluatedAt":1,"groups":[],"status":status,"reason":reason,"condition":condition,"applicability":{"platform":"all","platformDecision":"match","sources":[],"groups":[]},"explanations":[{"context":"device","path":[],"outcome":outcome}],"evidence":[]}),
        )?;
        page.push((DeviceId::new_v4(), document));
    }
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(tenant.to_string())
        .execute(&mut *tx)
        .await?;
    let other = rss_request_context::TenantId::parse(&Uuid::new_v4().to_string())?;
    assert!(
        write_page(&mut tx, other, Uuid::new_v4(), &page[..0])
            .await
            .is_err()
    );
    assert!(
        write_page(&mut tx, tenant, Uuid::new_v4(), &page)
            .await
            .is_err()
    );
    for width in [32, 64] {
        let task = Uuid::new_v4();
        let part = &page[..width];
        let (result, count) = planning::measured(write_page(&mut tx, tenant, task, part)).await;
        result?;
        assert_eq!(count, 2);
        let bytes: usize = part
            .iter()
            .map(|(_, a)| serde_json::to_vec(a).unwrap().len())
            .sum();
        eprintln!("compliance devices={width} write_sql={count} document_bytes={bytes}");
        let rows:Vec<(Uuid,Value)>=sqlx::query_as("SELECT device,document FROM mdm_compliance.results WHERE tenant_id=$1::uuid AND task=$2 ORDER BY device").bind(tenant.to_string()).bind(task).fetch_all(&mut *tx).await?;
        let mut expected: Vec<_> = part
            .iter()
            .map(|(d, a)| (d.into_uuid(), serde_json::to_value(a).unwrap()))
            .collect();
        expected.sort_by_key(|r| r.0);
        assert_eq!(rows, expected);
    }
    // Compact JSON can fit before PostgreSQL adds separators when rendering jsonb.
    let mut oversize = page[0].clone();
    oversize.1.asset_cut = json!("".to_owned());
    let overhead = serde_json::to_vec(&oversize.1)?.len();
    oversize.1.asset_cut = json!("x".repeat(256 * 1024 - overhead));
    let rejected = Uuid::new_v4();
    assert!(
        write_page(
            &mut tx,
            tenant,
            rejected,
            &[page[1].clone(), oversize.clone()]
        )
        .await
        .is_err()
    );
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM mdm_compliance.results WHERE task=$1")
        .bind(rejected)
        .fetch_one(&mut *tx)
        .await?;
    assert_eq!(kept, 0);
    oversize.1.asset_cut = json!("x".repeat(256 * 1024));
    assert!(!pg::ResultPage::default().push(oversize.0, &oversize.1)?);
    let failed = Uuid::new_v4();
    let mut late = page[..32].to_vec();
    late[31].0 = late[0].0;
    assert!(write_page(&mut tx, tenant, failed, &late).await.is_err());
    tx.rollback().await?;
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mdm_compliance.results WHERE tenant_id=$1::uuid")
            .bind(tenant.to_string())
            .fetch_one(&c.operator)
            .await?;
    assert_eq!(count, 0);
    drop(pool);
    c.close().await;
    Ok(())
}

async fn run_page(c: &Context, owners: &Owners, task: Uuid, rollback: bool) -> Result<()> {
    let binding = c.execution();
    compliance::transaction::inspect(
        &owners.storage.runtime,
        binding,
        owners,
        move |owners, tx| {
            Box::pin(async move {
                let state = owners.compliance.read_task_in(tx, task).await?;
                if !state.completed {
                    owners
                        .compliance
                        .advance(
                            binding,
                            tx,
                            task,
                            &state.input,
                            state.cursor,
                            &state.input.asset_cut,
                        )
                        .await?;
                }
                if rollback {
                    tx.with_connection(|c| {
                        Box::pin(async move {
                            sqlx::query("SELECT 1/0").execute(c).await?;
                            Ok(())
                        })
                    })
                    .await?;
                }
                Ok(())
            })
        },
    )
    .await?;
    Ok(())
}

async fn settlement(
    c: &Context,
    task: Uuid,
) -> Result<(i64, Option<Uuid>, Option<Uuid>, bool, i64)> {
    Ok(sqlx::query_as("SELECT (SELECT count(*) FROM mdm_compliance.results p WHERE (p.tenant_id,p.task)=(j.tenant_id,j.id)),j.cursor,r.current_run,j.completed,(SELECT count(*) FROM mdm_webhook.compliance_sources w WHERE w.tenant_id=j.tenant_id AND w.document->>'run'=j.id::text) FROM mdm_compliance.runs j JOIN mdm_compliance.rules r ON(r.tenant_id,r.id)=(j.tenant_id,j.rule_id) WHERE j.tenant_id=$1::uuid AND j.id=$2").bind(c.tenant.to_string()).bind(task).fetch_one(&c.operator).await?)
}

#[tokio::test]
#[ignore = "T2: incomplete and final assessment pages settle with cursor, publication and webhook"]
async fn assessment_cursor_and_publication_recover_together() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let account = c
        .account(&[
            P::InventoryRead,
            P::GroupRead,
            P::GroupWrite,
            P::GroupRecompute,
            P::ComplianceRecompute,
            P::ComplianceRead,
            P::ComplianceRuleRead,
            P::ComplianceWrite,
        ])
        .await?;
    let fields = definition(&c).await?;
    let mut seed = crate::command_runtime_t2_support::seed_transaction(&c).await?;
    let mut devices = Vec::new();
    for _ in 0..65 {
        devices.push(
            planning::endpoint_in(&mut seed, c.tenant, &c.inputs.installation.instance_id)
                .await?
                .members[0]
                .device
                .into_uuid(),
        );
    }
    seed.commit().await?;
    devices.sort_unstable();
    let owners = Owners::open(&c).await?;
    let group = owners
        .create(&c, &c.authenticate(&account).await?, None)
        .await?;
    for index in [0, 40, 64] {
        let device = DeviceId::try_from(devices[index])?;
        members(&c, &owners, &account, group, &device, true).await?;
        settle_members(&c, &owners, group).await?;
    }
    inventory(&c, &DeviceId::try_from(devices[40])?, &fields, true).await?;
    inventory(&c, &DeviceId::try_from(devices[64])?, &fields, false).await?;
    let member_set: Uuid = sqlx::query_scalar(
        "SELECT member_set FROM mdm_group.groups WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(c.tenant.to_string())
    .bind(group)
    .fetch_one(&c.operator)
    .await?;
    let rule = put_target_rule(
        &c,
        &owners,
        &account,
        json!({"kind":"groups","ids":[group]}),
    )
    .await?;
    let task = desired(&c, rule).await?;
    let before = settlement(&c, task).await?;
    assert_eq!(before, (0, None, None, false, 0));
    assert!(run_page(&c, &owners, task, true).await.is_err());
    assert_eq!(settlement(&c, task).await?, before);
    run_page(&c, &owners, task, false).await?;
    let first = settlement(&c, task).await?;
    assert_eq!(first, (64, Some(devices[63]), None, false, 0));
    assert!(run_page(&c, &owners, task, true).await.is_err());
    assert_eq!(settlement(&c, task).await?, first);
    owners.storage.runtime.inject_next_transaction_fault(
        rss_transactional_messaging_postgres::PgTransactionFault::CommitUnknownAfterAck,
    );
    assert!(run_page(&c, &owners, task, false).await.is_err());
    let done = settlement(&c, task).await?;
    assert_eq!((done.0, done.2, done.3, done.4), (65, Some(task), true, 1));
    run_page(&c, &owners, task, false).await?;
    assert_eq!(settlement(&c, task).await?, done);
    verify_group_documents(&c, task, group, member_set, &devices).await?;
    let proof = c.authenticate(&account).await?;
    owners
        .compliance
        .execute(
            &compliance::Command::Recompute {
                id: rule,
                request: compliance::operation::Operation {
                    operation_id: Uuid::new_v4(),
                    expected_revision: 1,
                    input: compliance::Empty {},
                },
            },
            &c.request(&proof)?,
            &proof,
        )
        .await?;
    let stale = desired(&c, rule).await?;
    assert_ne!(stale, task);
    run_page(&c, &owners, stale, false).await?;
    assert_eq!(
        settlement(&c, stale).await?,
        (64, Some(devices[63]), Some(task), false, 0)
    );
    members(
        &c,
        &owners,
        &account,
        group,
        &DeviceId::try_from(devices[64])?,
        false,
    )
    .await?;
    settle_members(&c, &owners, group).await?;
    run_page(&c, &owners, stale, false).await?;
    assert_eq!(
        settlement(&c, stale).await?,
        (64, Some(devices[63]), Some(task), true, 0)
    );
    let failure: String = sqlx::query_scalar(
        "SELECT failure FROM mdm_compliance.runs WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(c.tenant.to_string())
    .bind(stale)
    .fetch_one(&c.operator)
    .await?;
    assert_eq!(failure, "superseded");
    assert_eq!(settlement(&c, task).await?, done);
    drop(owners);
    c.close().await;
    Ok(())
}

async fn verify_group_documents(
    c: &Context,
    task: Uuid,
    group: Uuid,
    member_set: Uuid,
    devices: &[Uuid],
) -> Result<()> {
    let rows: Vec<(Uuid, Value)> = sqlx::query_as("SELECT device, document FROM mdm_compliance.results WHERE tenant_id=$1::uuid AND task=$2 ORDER BY device")
        .bind(c.tenant.to_string()).bind(task).fetch_all(&c.operator).await?;
    assert_eq!(rows.len(), devices.len());
    for (index, (device, doc)) in rows.into_iter().enumerate() {
        assert_eq!(device, devices[index]);
        let (decision, status, reason) = match index {
            0 => ("match", "unknown", "facts_unknown"),
            40 => ("match", "compliant", "rule_satisfied"),
            64 => ("match", "non_compliant", "rule_failed"),
            _ => ("no_match", "not_applicable", "group_not_applicable"),
        };
        assert_eq!(
            doc["applicability"]["groups"],
            json!([{"id":group,"memberSet":member_set,"decision":decision}])
        );
        assert_eq!(doc["status"], status);
        assert_eq!(doc["reason"], reason);
    }
    Ok(())
}

async fn write_page(
    c: &mut sqlx::PgConnection,
    t: rss_request_context::TenantId,
    task: Uuid,
    rows: &[(DeviceId, Assessment<Value>)],
) -> Result<()> {
    let mut page = pg::ResultPage::default();
    for (device, document) in rows {
        anyhow::ensure!(page.push(*device, document)?, "document size");
    }
    anyhow::ensure!(page.insert(c, t, task).await?, "stored document size");
    Ok(())
}

// Dynamic group creation first settles its definition task, which schedules the membership build.
async fn settle_members(c: &Context, owners: &Owners, group: Uuid) -> Result<()> {
    let task:Uuid=sqlx::query_scalar("SELECT id FROM mdm_assets.group_tasks WHERE tenant_id=$1::uuid AND target=$2 AND kind='group' AND NOT completed").bind(c.tenant.to_string()).bind(group).fetch_one(&c.operator).await?;
    owners.settle(c, task).await
}
