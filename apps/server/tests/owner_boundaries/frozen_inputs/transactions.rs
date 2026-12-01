//! Time the actual target advisory lock across a publishing apply or a Compliance put.
use super::*;
use std::future::Future;

async fn observe<T>(
    c: &Context,
    id: Uuid,
    path: &str,
    case: &str,
    action: impl Future<Output = Result<T>>,
) -> Result<T> {
    let mut monitor = c.operator.acquire().await?;
    let key: i64 = sqlx::query_scalar("SELECT hashtextextended($1,2387)")
        .bind(format!("group:{}:{id}", c.tenant))
        .fetch_one(&mut *monitor)
        .await?;
    let clock = crate::clock::monotonic();
    let begin = clock.now();
    let mut prior = begin;
    let mut acquired = None;
    let mut last = begin;
    let mut released = None;
    tokio::pin!(action);
    let result = loop {
        let before = clock.now();
        tokio::select! {
            value = &mut action => break value?,
            held = sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM pg_locks
                WHERE locktype='advisory' AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
                AND classid=(($1::bigint >> 32) & 4294967295)::oid AND objid=($1 & 4294967295)::oid AND objsubid=1 AND granted)")
                .bind(key).fetch_one(&mut *monitor) => {
                let after=clock.now();
                if held? {
                    assert!(released.is_none(), "separate target transactions in {path}");
                    acquired.get_or_insert((prior,after));
                    last=before;
                } else if acquired.is_some() {
                    released.get_or_insert(after);
                } else {
                    prior=before;
                }
            }
        }
    };
    let end = clock.now();
    let (earliest, latest) =
        acquired.context("target lock was not observed in the business transaction")?;
    eprintln!(
        "frozen_lock {}",
        json!({"trial":path,"sample":case,"observed":true,
        "held_lower_us":last.saturating_duration_since(latest).as_micros(),
        "held_upper_us":released.unwrap_or(end).saturating_duration_since(earliest).as_micros(),
        "transaction_upper_us":end.saturating_duration_since(begin).as_micros()})
    );
    Ok(result)
}

async fn publish_step(c: &Context, owners: &Owners, task: Uuid) -> Result<()> {
    for _ in 0..12 {
        let phase: String = sqlx::query_scalar(
            "SELECT phase FROM mdm_group.member_runs WHERE tenant_id=$1::uuid AND id=$2",
        )
        .bind(c.tenant.to_string())
        .bind(task)
        .fetch_one(&c.operator)
        .await?;
        if phase == "ready" {
            return Ok(());
        }
        owners.drive(c, task, true).await?;
    }
    anyhow::bail!("task did not reach its publishing apply")
}

#[tokio::test]
#[ignore = "T2: observe the target lock of actual Group publication and Compliance capture"]
async fn publication_and_capture_locks() -> Result<()> {
    let long = std::env::var("RSS_MDM_FROZEN_INPUT_TRIAL").as_deref() == Ok("1");
    let history = if long { 40_000 } else { 128 };
    for (case, changed) in [("none", false), ("relevant", true)] {
        let c = &Context::open("frozen_inputs", &[]).await?;
        asset_inputs::definition(c).await?;
        let device = Uuid::from_u128(3411);
        facts(c, history / 2, "custom.asset.unrelated", device).await?;
        facts(c, history / 2, "custom.asset.ready", device).await?;
        let owners = &Owners::open(c).await?;
        let account = c
            .account(&[
                P::InventoryRead,
                P::GroupRead,
                P::GroupWrite,
                P::GroupRecompute,
                P::ComplianceRuleRead,
                P::ComplianceWrite,
            ])
            .await?;
        let rules = create_rules(c, owners, &account, 1).await?;
        let id = rules[0].id;
        let proof = c.authenticate(&account).await?;
        let cut = asset_inputs::cut(c).await?;
        let task = group_delta::start(owners, c, &proof, id, &cut, false, 0).await?;
        publish_step(c, owners, task).await?;
        if changed {
            facts(c, 1, "custom.asset.ready", device).await?;
        }
        let put = asset_inputs::put_rule(c, owners, &account, id);
        let rule = observe(c, id, "compliance_capture", case, put).await?;
        let ready:bool=sqlx::query_scalar("SELECT (j.input->'groups'->0->>'ready')::boolean FROM mdm_compliance.rules r
            JOIN mdm_compliance.runs j ON(j.tenant_id,j.id)=(r.tenant_id,r.desired) WHERE r.tenant_id=$1::uuid AND r.id=$2")
            .bind(c.tenant.to_string()).bind(rule).fetch_one(&c.operator).await?;
        assert_eq!(ready, !changed);
        observe(c, id, "group_publish", case, owners.drive(c, task, true)).await?;
        let published: Uuid = sqlx::query_scalar(
            "SELECT member_set FROM mdm_group.groups WHERE tenant_id=$1::uuid AND id=$2",
        )
        .bind(c.tenant.to_string())
        .bind(id)
        .fetch_one(&c.operator)
        .await?;
        assert_eq!(published, task);
    }
    Ok(())
}
