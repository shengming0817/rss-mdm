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
        owners.drive(c, delta, true).await?;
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
