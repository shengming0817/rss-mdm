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
    definition(&c).await?;
    let owners = Owners::open(&c).await?;
    let mut groups = Vec::new();
    for _ in 0..16 {
        groups.push(owners.create(&c, &proof, None).await?);
    }
    groups.sort_unstable_by(|a, b| b.cmp(a));
    for count in [0, 1, 16] {
        let target = if count == 0 {
            json!({"kind":"all"})
        } else {
            json!({"kind":"groups","ids":&groups[..count]})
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
                assert_eq!(g["revision"], 1);
                assert_eq!(g["memberVersion"], 0);
                assert!(g["memberSet"].is_null());
                serde_json::from_value(g["id"].clone())
            })
            .collect::<Result<_, _>>()?;
        assert_eq!(
            ids,
            groups[..count].iter().rev().copied().collect::<Vec<_>>()
        );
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
        }
    }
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
        pg::results(&mut tx, other, Uuid::new_v4(), &page[..0])
            .await
            .is_err()
    );
    assert!(
        pg::results(&mut tx, tenant, Uuid::new_v4(), &page)
            .await
            .is_err()
    );
    for width in [32, 64] {
        let task = Uuid::new_v4();
        let part = &page[..width];
        let (result, count) = planning::measured(pg::results(&mut tx, tenant, task, part)).await;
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
    let failed = Uuid::new_v4();
    let mut late = page[..32].to_vec();
    late[31].0 = late[0].0;
    assert!(pg::results(&mut tx, tenant, failed, &late).await.is_err());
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
