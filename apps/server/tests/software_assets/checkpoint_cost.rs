//! Compare retaining one versus four independent array continuations on the same frozen input.
//! The trial interleaves real evaluator steps and rehydrates their serialized checkpoints.
use super::*;
use rss_mdm_inventory_service::assets::{
    self,
    evaluation::{EarlierRows, EvaluationProgress, EvaluationStep},
    planning::SnapshotReader,
};

type Encoded = (String, String, String);
// Each test object has precisely one version. Its final read has no earlier child rows.
fn no_earlier(
    _: &mut sqlx::PgConnection,
    _: rss_request_context::TenantId,
    _: Uuid,
    _: String,
) -> EarlierRows<'_> {
    Box::pin(async { Ok(Vec::new()) })
}

#[cfg(unix)]
fn process_cpu_seconds() -> Option<f64> {
    let output = std::process::Command::new("ps")
        .args(["-p", &std::process::id().to_string(), "-o", "time="])
        .output()
        .ok()?;
    std::str::from_utf8(&output.stdout)
        .ok()?
        .trim()
        .split(':')
        .try_fold(0.0, |n, s| Some(n * 60.0 + s.parse::<f64>().ok()?))
}
#[cfg(not(unix))]
fn process_cpu_seconds() -> Option<f64> {
    None
}

#[tokio::test]
#[ignore = "T2: measure bounded interleaved array checkpoints and compare their replay decisions"]
async fn single_and_four_object_replay_cost() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let def = definitions(&c).await?;
    let mut objects = Vec::new();
    for n in 0..4 {
        let o = planning::endpoint(&c).await?;
        let mut items = (0..1000)
            .map(|i| installation(&format!("{n}-{i:04}"), "1"))
            .collect::<Vec<_>>();
        items.push(installation("z-last", "1"));
        facts(&c, &o, &def, items).await?;
        objects.push(o);
    }
    let (versions,bytes):(i64,i64)=sqlx::query_as("SELECT count(*),sum(canonical_bytes)::bigint FROM mdm.array_versions WHERE tenant_id=$1::uuid").bind(c.tenant.to_string()).fetch_one(&c.operator).await?;
    assert_eq!(versions, 4);
    let owner = planning::owner(&c, "mdm_inventory_runtime").await?;
    let reader = SnapshotReader::bind(
        rss_mdm_install_support::StorageProfile::Mdm,
        owner.runtime.clone(),
    );
    let budget =
        rss_mdm_audit_integration::budget::AuditBudget::new(std::time::Duration::from_secs(10));
    let cut = assets::cut::capture(&c.audit, c.tenant, &budget).await?;
    let condition: assets::InventoryCondition = serde_json::from_value(
        json!({"selector":{"kind":"device"},"quantifier":"one","criteria":{"kind":"predicate","field":"device.software.installations.id","op":"contains_any","values":[{"kind":"string","value":"z-last"}]}}),
    )?;
    let mut peaks = Vec::new();
    for width in [1, 4] {
        let start = process_cpu_seconds();
        let mut peak = 0;
        let mut decisions = Vec::new();
        let mut transactions = 0;
        for batch in objects.chunks(width) {
            let mut saved = vec![None::<Encoded>; batch.len()];
            for round in 0..2 {
                for (object, checkpoint) in batch.iter().zip(saved.iter_mut()) {
                    let context = (
                        reader.clone(),
                        cut.clone(),
                        condition.clone(),
                        object.clone(),
                        checkpoint.take(),
                    );
                    let next = rss_mdm_group_service::transaction::inspect(
                        &owner.runtime,
                        c.execution(),
                        context,
                        |ctx, tx| {
                            Box::pin(async move {
                                let (reader, cut, condition, object, saved) = ctx;
                                let frozen =
                                    reader.at_in(tx, cut, &assets::ReadScope::all()).await?;
                                let rule = assets::rule(
                                    tx.tenant_id(),
                                    Uuid::nil(),
                                    &condition.criteria,
                                    frozen.catalog(),
                                )?;
                                let mut page = frozen.object_in(tx, object.clone(), false).await?;
                                let progress = if let Some((binding, version, state)) = saved.take()
                                {
                                    EvaluationProgress::restore(
                                        Uuid::nil(),
                                        Some(binding),
                                        Some(version),
                                        Some(state),
                                        no_earlier,
                                    )?
                                } else {
                                    None
                                };
                                let step = page
                                    .condition_inputs_in(
                                        tx,
                                        progress,
                                        1,
                                        condition.selection(),
                                        &rule,
                                    )
                                    .await?;
                                match step {
                                    EvaluationStep::Pending(delta) => {
                                        assert_eq!(round, 0);
                                        Ok(Some(delta.encode().expect("valid checkpoint")))
                                    }
                                    EvaluationStep::Ready(facts) => {
                                        assert_eq!(round, 1);
                                        let result = rule
                                            .evaluate_page(
                                                &rss_mdm_group::PageInput {
                                                    tenant: tx.tenant_id(),
                                                    id: "cost",
                                                    version: &cut.input_version(),
                                                    dictionary_version:
                                                        rss_mdm_inventory::DICTIONARY,
                                                    coverage: &facts.coverage,
                                                    objects: &facts.objects,
                                                    after: None,
                                                },
                                                rss_contract::Timepoint::try_from(1).unwrap(),
                                            )
                                            .expect("valid page");
                                        assert_eq!(
                                            result.objects[0].decision,
                                            rss_mdm_group::Decision::Match
                                        );
                                        Ok(None)
                                    }
                                }
                            })
                        },
                    )
                    .await?;
                    transactions += 1;
                    if next.is_none() {
                        decisions.push(object.object);
                    }
                    *checkpoint = next;
                }
                peak = peak.max(
                    saved
                        .iter()
                        .flatten()
                        .map(|(binding, version, state)| {
                            binding.len() + version.len() + state.len()
                        })
                        .sum::<usize>(),
                );
            }
        }
        assert!(
            decisions
                .iter()
                .copied()
                .eq(objects.iter().map(|o| o.object))
        );
        assert_eq!(transactions, 8);
        let cpu = start.zip(process_cpu_seconds()).map(|(a, b)| b - a);
        #[cfg(unix)]
        anyhow::ensure!(cpu.is_some(), "process CPU measurement missing");
        eprintln!(
            "array trial width={width} transactions={transactions} objects={} versions={versions} canonical_bytes={bytes} peak_checkpoint_payload_bytes={peak} client_cpu_seconds={cpu:?}",
            decisions.len()
        );
        peaks.push(peak);
    }
    assert!(peaks[0] > 0 && peaks[1] > peaks[0]);
    c.close().await;
    Ok(())
}
