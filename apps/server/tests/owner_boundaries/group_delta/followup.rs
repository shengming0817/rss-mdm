//! Resumption and source publication across independently owned input coordinates.
use super::*;

async fn pending(c: &Context, group: Uuid) -> Result<Vec<Uuid>> {
    Ok(sqlx::query_scalar("SELECT id FROM mdm_assets.group_tasks WHERE tenant_id=$1::uuid AND target=$2 AND kind='group' AND NOT completed ORDER BY id")
        .bind(c.tenant.to_string()).bind(group).fetch_all(&c.operator).await?)
}
async fn next(c: &Context, group: Uuid) -> Result<Uuid> {
    let tasks = pending(c, group).await?;
    assert_eq!(
        tasks.len(),
        1,
        "pending calculations for {group}: {tasks:?}"
    );
    Ok(tasks[0])
}
async fn command(
    c: &Context,
    owners: &Owners,
    proof: &AuthorizedPrincipal,
    id: Uuid,
    change: group::GroupChange,
) -> Result<Uuid> {
    let revision: i64 = sqlx::query_scalar(
        "SELECT revision FROM mdm_group.groups WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(c.tenant.to_string())
    .bind(id)
    .fetch_one(&c.operator)
    .await?;
    let receipt = owners
        .groups
        .execute(
            &group::Command::Group {
                id,
                change: Box::new(group::operation::Operation {
                    operation_id: Uuid::new_v4(),
                    expected_revision: revision.try_into()?,
                    input: change,
                }),
            },
            &c.request(proof)?,
            proof,
        )
        .await?;
    Ok(Uuid::parse_str(
        receipt["task"].as_str().context("group task")?,
    )?)
}
async fn counts(c: &Context, task: Uuid) -> Result<(i64, i64, i64)> {
    Ok(sqlx::query_as("SELECT member_count,added,removed FROM mdm_group.member_runs WHERE tenant_id=$1::uuid AND id=$2 AND phase='published'").bind(c.tenant.to_string()).bind(task).fetch_one(&c.operator).await?)
}
pub(super) async fn check_endpoint_source_change(
    c: &Context,
    owners: &Owners,
    proof: &AuthorizedPrincipal,
    source: Uuid,
    group: Uuid,
    device: Uuid,
) -> Result<()> {
    let add = group::GroupChange::Members {
        add: vec![rss_mdm_agent_wire::ObjectRef::Endpoint(
            rss_mdm_agent_wire::DeviceId::parse(&device.to_string())?,
        )],
        remove: vec![],
    };
    owners
        .settle(c, command(c, owners, proof, source, add).await?)
        .await?;
    let changed = next(c, group).await?;
    owners.settle(c, changed).await?;
    let reason:String=sqlx::query_scalar("SELECT convert_from(input,'UTF8')::jsonb#>>'{selection,full}' FROM mdm_group.member_runs WHERE id=$1").bind(changed).fetch_one(&c.operator).await?;
    assert_eq!(reason, "group_sources");
    assert_eq!(counts(c, changed).await?, (1, 1, 0));
    verify_endpoint_full(c, owners, proof, group, changed).await
}

async fn verify_endpoint_full(
    c: &Context,
    owners: &Owners,
    proof: &AuthorizedPrincipal,
    group: Uuid,
    changed: Uuid,
) -> Result<()> {
    let cut: String =
        sqlx::query_scalar("SELECT input_version FROM mdm_group.member_runs WHERE id=$1")
            .bind(changed)
            .fetch_one(&c.operator)
            .await?;
    let full = start(
        owners,
        c,
        proof,
        group,
        &AssetCut::from_input_version(&cut)?,
        false,
        1000,
    )
    .await?;
    owners.settle(c, full).await?;
    let store = pg::GroupStore::new(
        owners.storage.runtime.clone(),
        c.execution(),
        group::transaction::deadline(),
    )
    .await?;
    assert_eq!(
        decisions(c, owners, &store, changed).await?,
        decisions(c, owners, &store, full).await?
    );
    assert_eq!(counts(c, full).await?, (1, 0, 0));
    Ok(())
}

async fn associated_group(
    c: &Context,
    owners: &Owners,
    proof: &AuthorizedPrincipal,
    predicate: serde_json::Value,
) -> Result<Uuid> {
    let condition = serde_json::from_value(
        json!({"selector":{"kind":"device"},"quantifier":"one","criteria":predicate}),
    )?;
    let id = owners
        .create_in_context(c, proof, Some(condition), AssetContext::AssociatedDevice)
        .await?;
    owners.settle(c, next(c, id).await?).await?;
    Ok(id)
}
fn os(value: &str) -> serde_json::Value {
    json!({"kind":"predicate","field":"device.os.name","op":"eq","value":{"kind":"string","value":value}})
}
fn member(id: Uuid) -> serde_json::Value {
    json!({"kind":"group","groupId":id,"op":"member_of"})
}
#[tokio::test]
#[ignore = "T2: merged source publications settle on an unchanged Device cut and equivalent manual requests share an active full task"]
async fn same_device_cut_settles_new_source_once() -> Result<()> {
    let c = Context::open("planning_workers", &[]).await?;
    let account = c
        .account(&[
            P::GroupRead,
            P::GroupWrite,
            P::GroupRecompute,
            P::InventoryRead,
        ])
        .await?;
    let proof = c.authenticate(&account).await?;
    let owners = Owners::open(&c).await?;
    let device = planning::endpoint(&c).await?.members[0].device;
    super::super::preview::os_fact(&c, device).await?;
    let cut = super::super::asset_inputs::cut(&c).await?;
    device_cut(&c, &cut, &[device.into_uuid()], &[]).await?;
    let base = associated_group(&c, &owners, &proof, os("Windows")).await?;
    let source = associated_group(&c, &owners, &proof, member(base)).await?;
    let child = associated_group(&c, &owners, &proof, member(source)).await?;
    let manual = command(&c, &owners, &proof, child, group::GroupChange::Recompute {}).await?;
    assert_eq!(
        manual,
        command(&c, &owners, &proof, child, group::GroupChange::Recompute {}).await?
    );
    owners.drive(&c, manual, true).await?;
    let change = serde_json::from_value(
        json!({"selector":{"kind":"device"},"quantifier":"one","criteria":os("Linux")}),
    )?;
    owners
        .settle(
            &c,
            command(
                &c,
                &owners,
                &proof,
                base,
                group::GroupChange::Rule { criteria: change },
            )
            .await?,
        )
        .await?;
    owners.settle(&c, next(&c, base).await?).await?;
    owners.settle(&c, next(&c, source).await?).await?;
    owners.settle(&c, manual).await?;
    assert_eq!(counts(&c, manual).await?, (1, 0, 0));
    let successor = next(&c, child).await?;
    let link: Option<Uuid> =
        sqlx::query_scalar("SELECT replacement_task FROM mdm_assets.group_tasks WHERE id=$1")
            .bind(manual)
            .fetch_one(&c.operator)
            .await?;
    assert_eq!(link, Some(successor));
    assert_ne!(successor, manual);
    owners.settle(&c, successor).await?;
    assert_eq!(counts(&c, successor).await?, (0, 0, 1));
    assert!(pending(&c, child).await?.is_empty());
    let settled:bool=sqlx::query_scalar("SELECT (j.input->>'covered_inputs')::bigint=g.input_revision AND g.input_revision>0 AND j.replacement_task IS NULL FROM mdm_assets.group_tasks j JOIN mdm_group.groups g ON(g.tenant_id,g.id)=(j.tenant_id,j.target) WHERE j.id=$1").bind(successor).fetch_one(&c.operator).await?;
    assert!(settled);
    Ok(())
}

#[tokio::test]
#[ignore = "T2: Endpoint resumes a mixed 1001-key page before a late source commit"]
async fn endpoint_restart_keeps_the_original_window() -> Result<()> {
    changed_during_restart(AssetContext::Endpoint).await
}

#[tokio::test]
#[ignore = "T2: AssociatedDevice resumes its frozen 1001-key window after a newer Device cut"]
async fn associated_restart_keeps_the_original_window() -> Result<()> {
    changed_during_restart(AssetContext::AssociatedDevice).await
}

async fn changed_during_restart(context: AssetContext) -> Result<()> {
    let c = Context::open("planning_workers", &[]).await?;
    let account = c
        .account(&[
            P::GroupRead,
            P::GroupWrite,
            P::GroupRecompute,
            P::InventoryRead,
        ])
        .await?;
    let owners = Owners::open(&c).await?;
    let fixture = RestartInputs::seed(&c, context).await?;
    let groups = initial_groups(&c, &owners, &account, context).await?;
    let (delta, full) = fixture.interrupt(&c, &owners, &account, &groups).await?;
    let recovered = Owners::open(&c).await?;
    verify_frozen_pair(&c, &recovered, delta, full).await?;
    verify_successors(&c, &recovered, groups).await
}

async fn verify_successors(c: &Context, recovered: &Owners, groups: Vec<Uuid>) -> Result<()> {
    for id in groups {
        let successor = next(c, id).await?;
        recovered.settle(c, successor).await?;
        assert_eq!(counts(c, successor).await?, (0, 0, 1));
        assert!(pending(c, id).await?.is_empty());
    }
    Ok(())
}

async fn verify_frozen_pair(
    c: &Context,
    recovered: &Owners,
    delta: Uuid,
    full: Uuid,
) -> Result<()> {
    recovered.settle(c, delta).await?;
    recovered.settle(c, full).await?;
    let store = pg::GroupStore::new(
        recovered.storage.runtime.clone(),
        c.execution(),
        group::transaction::deadline(),
    )
    .await?;
    assert_eq!(counts(c, delta).await?, (1, 0, 0));
    assert_eq!(
        decisions(c, recovered, &store, delta).await?,
        decisions(c, recovered, &store, full).await?
    );
    Ok(())
}

struct RestartInputs {
    keys: Vec<Uuid>,
    positive: Uuid,
    associated: bool,
}
impl RestartInputs {
    async fn seed(c: &Context, context: AssetContext) -> Result<Self> {
        let positive = planning::endpoint(c).await?.members[0].device;
        super::super::preview::os_fact(c, positive).await?;
        let mut keys: Vec<_> = (1..=1000).map(Uuid::from_u128).collect();
        asset_rows(c, &keys, false).await?;
        keys.push(positive.into_uuid());
        let fixture = Self {
            keys,
            positive: positive.into_uuid(),
            associated: context == AssetContext::AssociatedDevice,
        };
        fixture.capture(c, &fixture.keys, &[]).await?;
        Ok(fixture)
    }
    async fn capture(&self, c: &Context, keys: &[Uuid], absent: &[Uuid]) -> Result<AssetCut> {
        let cut = super::super::asset_inputs::cut(c).await?;
        if self.associated {
            typed_device_cut(c, &cut, keys, absent, self.positive).await?;
        }
        Ok(cut)
    }
    async fn interrupt(
        &self,
        c: &Context,
        owners: &Owners,
        account: &crate::authority_t2_support::Account,
        groups: &[Uuid],
    ) -> Result<(Uuid, Uuid)> {
        asset_rows(c, &self.keys[0..1], true).await?;
        asset_rows(c, &self.keys[1..], false).await?;
        let mut late = seed_transaction(c).await?;
        sqlx::query("UPDATE mdm_access.report_sources SET enabled=false WHERE tenant_id=$1::uuid AND device=$2")
            .bind(c.tenant.to_string()).bind(self.positive).execute(&mut *late).await?;
        let frozen = self.capture(c, &self.keys, &self.keys[0..1]).await?;
        let proof = c.authenticate(account).await?;
        let delta = start(owners, c, &proof, groups[0], &frozen, true, 1000).await?;
        let full = start(owners, c, &proof, groups[1], &frozen, false, 1000).await?;
        first_object_page(c, owners, delta).await?;
        let cursor: Uuid = sqlx::query_scalar(
            "SELECT cursor FROM mdm_group.member_runs WHERE id=$1 AND phase='reading'",
        )
        .bind(delta)
        .fetch_one(&c.operator)
        .await?;
        assert!(cursor < self.positive);
        late.commit().await?;
        self.capture(c, &[self.positive], &[]).await?;
        Ok((delta, full))
    }
}

async fn switch_source(c: &Context, device: Uuid, enabled: bool) -> Result<AssetCut> {
    let mut tx = seed_transaction(c).await?;
    sqlx::query(
        "UPDATE mdm_access.report_sources SET enabled=$3 WHERE tenant_id=$1::uuid AND device=$2",
    )
    .bind(c.tenant.to_string())
    .bind(device)
    .bind(enabled)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let cut = super::super::asset_inputs::cut(c).await?;
    device_cut(c, &cut, &[device], &[]).await?;
    Ok(cut)
}
async fn stop_at_publication(c: &Context, owners: &Owners, id: Uuid) -> Result<()> {
    for _ in 0..16 {
        owners.drive(c, id, true).await?;
        let published: bool =
            sqlx::query_scalar("SELECT phase='published' FROM mdm_group.member_runs WHERE id=$1")
                .bind(id)
                .fetch_one(&c.operator)
                .await?;
        if published {
            return Ok(());
        }
    }
    anyhow::bail!("fixture failed to reach publication");
}
async fn replacement(c: &Context, id: Uuid) -> Result<Uuid> {
    Ok(
        sqlx::query_scalar("SELECT replacement_task FROM mdm_assets.group_tasks WHERE id=$1")
            .bind(id)
            .fetch_one(&c.operator)
            .await?,
    )
}
#[tokio::test]
#[ignore = "T2: a later publication completes before its propagating predecessor without reversing any replacement edge"]
async fn successive_publications_link_forward() -> Result<()> {
    let c = Context::open("planning_workers", &[]).await?;
    let account = c
        .account(&[
            P::GroupRead,
            P::GroupWrite,
            P::GroupRecompute,
            P::InventoryRead,
        ])
        .await?;
    let proof = c.authenticate(&account).await?;
    let owners = Owners::open(&c).await?;
    let device = planning::endpoint(&c).await?.members[0].device;
    super::super::preview::os_fact(&c, device).await?;
    switch_source(&c, device.into_uuid(), true).await?;
    let group = associated_group(&c, &owners, &proof, os("Windows")).await?;
    let cut = switch_source(&c, device.into_uuid(), false).await?;
    let a = start(&owners, &c, &proof, group, &cut, true, 1000).await?;
    switch_source(&c, device.into_uuid(), true).await?;
    stop_at_publication(&c, &owners, a).await?;
    let b = replacement(&c, a).await?;
    stop_at_publication(&c, &owners, b).await?;
    switch_source(&c, device.into_uuid(), false).await?;
    owners.settle(&c, b).await?;
    let last = replacement(&c, b).await?;
    assert_ne!(a, last);
    owners.settle(&c, last).await?;
    owners.settle(&c, a).await?;
    assert_eq!(replacement(&c, a).await?, b);
    assert_eq!(counts(&c, last).await?, (0, 0, 1));
    assert!(pending(&c, group).await?.is_empty());
    Ok(())
}
#[tokio::test]
#[ignore = "T2: a revoked submitter cannot invalidate an independently authorized manual recompute"]
async fn manual_requests_preserve_each_authority() -> Result<()> {
    let c = Context::open("planning_workers", &[]).await?;
    let permissions = [
        P::GroupRead,
        P::GroupWrite,
        P::GroupRecompute,
        P::InventoryRead,
    ];
    let a = c.account(&permissions).await?;
    let b = c.account(&permissions).await?;
    let pa = c.authenticate(&a).await?;
    let pb = c.authenticate(&b).await?;
    let owners = Owners::open(&c).await?;
    let device = planning::endpoint(&c).await?.members[0].device;
    super::super::preview::os_fact(&c, device).await?;
    switch_source(&c, device.into_uuid(), true).await?;
    let group = associated_group(&c, &owners, &pa, os("Windows")).await?;
    let first = command(&c, &owners, &pa, group, group::GroupChange::Recompute {}).await?;
    let second = command(&c, &owners, &pb, group, group::GroupChange::Recompute {}).await?;
    assert_ne!(first, second);
    sqlx::query("UPDATE mdm_access.authorization_rules SET document=NULL,revision=revision+1 WHERE tenant_id=$1::uuid AND id=$2")
        .bind(c.tenant.to_string()).bind(a.rule).execute(&c.operator).await?;
    assert!(owners.settle(&c, first).await.is_err());
    let failure: String =
        sqlx::query_scalar("SELECT failure FROM mdm_assets.group_tasks WHERE id=$1 AND completed")
            .bind(first)
            .fetch_one(&c.operator)
            .await?;
    assert_eq!(failure, "permission_denied");
    owners.settle(&c, second).await?;
    assert_eq!(counts(&c, second).await?, (1, 0, 0));
    Ok(())
}

#[tokio::test]
#[ignore = "T2: repeated asset events have bounded checkpoints and evaluate one distinct device after restart"]
async fn repeated_events_resume_without_reevaluating_the_device() -> Result<()> {
    let c = Context::open("planning_workers", &[]).await?;
    let account = c
        .account(&[P::GroupRead, P::GroupWrite, P::InventoryRead])
        .await?;
    let owners = Owners::open(&c).await?;
    let device = planning::endpoint(&c).await?.members[0].device;
    super::super::preview::os_fact(&c, device).await?;
    let groups = initial_groups(&c, &owners, &account, AssetContext::Endpoint).await?;
    asset_rows(&c, &vec![device.into_uuid(); 2001], false).await?;
    let cut = super::super::asset_inputs::cut(&c).await?;
    let proof = c.authenticate(&account).await?;
    let run = start(&owners, &c, &proof, groups[0], &cut, true, 1000).await?;
    owners.drive(&c, run, true).await?;
    let staging:(bool,i64,i64)=sqlx::query_as("SELECT j.event_cursor IS NOT NULL AND NOT events_complete,
        (SELECT count(*) FROM mdm_assets.group_changed_devices k WHERE (k.tenant_id,k.task)=(j.tenant_id,j.id)),r.processed_count
        FROM mdm_assets.group_tasks j JOIN mdm_group.member_runs r ON(r.tenant_id,r.id)=(j.tenant_id,j.id) WHERE j.id=$1")
        .bind(run).fetch_one(&c.operator).await?;
    assert_eq!(staging, (true, 1, 0));
    Owners::open(&c).await?.settle(&c, run).await?;
    let finished:(bool,i64,i64)=sqlx::query_as("SELECT j.events_complete,
        (SELECT count(*) FROM mdm_assets.group_changed_devices k WHERE (k.tenant_id,k.task)=(j.tenant_id,j.id)),r.processed_count
        FROM mdm_assets.group_tasks j JOIN mdm_group.member_runs r ON(r.tenant_id,r.id)=(j.tenant_id,j.id) WHERE j.id=$1")
        .bind(run).fetch_one(&c.operator).await?;
    assert_eq!(finished, (true, 0, 1));
    Ok(())
}

async fn staged(
    c: &Context,
    task: Uuid,
) -> Result<(i64, bool, bool, Option<String>, Option<Uuid>)> {
    Ok(sqlx::query_as("SELECT (SELECT count(*) FROM mdm_assets.group_changed_devices k WHERE(k.tenant_id,k.task)=(j.tenant_id,j.id)),
        j.cleanup_pending,j.completed,j.failure,j.replacement_task FROM mdm_assets.group_tasks j WHERE j.tenant_id=$1::uuid AND j.id=$2")
        .bind(c.tenant.to_string()).bind(task).fetch_one(&c.operator).await?)
}
async fn stage_three_pages(c: &Context, owners: &Owners, task: Uuid) -> Result<()> {
    for _ in 0..16 {
        owners.drive(c, task, true).await?;
        if staged(c, task).await?.0 == 3000 {
            return Ok(());
        }
    }
    anyhow::bail!("three pages should be staged before evaluation");
}
async fn suspend_or_clean(c: &Context, target: rss_reconcile::Target, suspend: bool) -> Result<()> {
    use rss_reconcile::{DurableStore, ReconcileStep, Reconciler};
    let owner = Owners::open(c).await?;
    let timer = rss_mdm_device_service::control::recovery::Timer::new();
    let cancel = tokio_util::sync::CancellationToken::new();
    let control = rss_reconcile::Control::new(&timer, std::time::Duration::from_secs(20), &cancel);
    let (pool, worker, claim) = owner.claim_group(c, &target, &control).await?;
    if suspend {
        worker
            .finish(
                &claim,
                rss_reconcile::Completion::Suspended { failures: 3 },
                &control,
            )
            .await?;
    } else {
        let ReconcileStep::Ready(diff) = worker.observe(&claim, &control).await? else {
            anyhow::bail!("cleanup observation deferred");
        };
        assert_ne!(diff.drift(), rss_reconcile::DriftKind::Converged);
        worker.apply(&claim, diff, &control).await?;
        worker.release(&claim, &control).await?;
    }
    pool.close().await;
    Ok(())
}
#[tokio::test]
#[ignore = "T2: terminal Group receipts survive bounded cleanup after supersession and RSS suspension"]
async fn terminal_windows_release_staging_across_restarts() -> Result<()> {
    let c = Context::open("planning_workers", &[]).await?;
    let account = c
        .account(&[
            P::GroupRead,
            P::GroupWrite,
            P::GroupRecompute,
            P::InventoryRead,
        ])
        .await?;
    let owners = Owners::open(&c).await?;
    let device = planning::endpoint(&c).await?.members[0].device;
    super::super::preview::os_fact(&c, device).await?;
    let groups = initial_groups(&c, &owners, &account, AssetContext::Endpoint).await?;
    let devices: Vec<_> = (1..=3500).map(Uuid::from_u128).collect();
    asset_rows(&c, &devices, false).await?;
    let cut = super::super::asset_inputs::cut(&c).await?;
    for (group, reason) in groups
        .into_iter()
        .zip(["superseded", "automation_suspended"])
    {
        let proof = c.authenticate(&account).await?;
        let task = start(&owners, &c, &proof, group, &cut, true, 1000).await?;
        stage_three_pages(&c, &owners, task).await?;
        if reason == "superseded" {
            let proof = c.authenticate(&account).await?;
            let replacement = start(&owners, &c, &proof, group, &cut, false, 1000).await?;
            owners.settle(&c, replacement).await?;
            owners.drive(&c, task, true).await?;
        } else {
            suspend_or_clean(&c, group::tasks::target(c.tenant, task), true).await?;
        }
        let input = rss_reconcile::Target::new(
            rss_reconcile::Scope::new(c.tenant, "mdm.groups")?,
            "inputs",
        )?;
        let (_, _, _, _, link) = staged(&c, task).await?;
        for remaining in [2000, 1000, 0] {
            assert_eq!(
                staged(&c, task).await?,
                (
                    remaining,
                    remaining > 0,
                    true,
                    Some(reason.to_owned()),
                    link
                )
            );
            if remaining > 0 {
                suspend_or_clean(&c, input.clone(), false).await?;
            }
        }
    }
    Ok(())
}
