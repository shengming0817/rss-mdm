//! Large fixed universes exercise the Group worker, sparse history and publication together.
mod followup;
use super::*;
use crate::command_runtime_t2_support::seed_transaction;
use rss_mdm_group::AssetContext;
use rss_mdm_group_postgres as pg;
use rss_mdm_inventory::AssetCut;
use sha2::{Digest, Sha256};

const UNIVERSE: usize = 20_000;

async fn asset_rows(c: &Context, ids: &[Uuid], absent: bool) -> Result<()> {
    // Seed the immutable owner facts in bulk. Normal registration, evidence and source
    // changes for the one matching object go through the real production writers.
    let mut tx = seed_transaction(c).await?;
    sqlx::query("WITH changes AS (
        INSERT INTO mdm.asset_changes(tenant_id,revision,source_epoch,writer_xid,kind,identity,fields,expected_epoch)
        SELECT $1::uuid,nextval('mdm.asset_event_ids'),e.id,pg_current_xact_id(),'device',
        jsonb_build_object('fact',d,'device',d,'registrationEpoch',d,'operation',CASE WHEN $3 THEN 'deleted' ELSE 'updated' END),
        '{}'::text[],current_setting('rss.execution_epoch')::bigint FROM unnest($2::uuid[]) d, mdm.asset_epochs e WHERE e.active
        RETURNING tenant_id,revision,(identity->>'device')::uuid AS device)
        INSERT INTO mdm_access.asset_authority_history(tenant_id,kind,identity,device,revision,document)
        SELECT x.tenant_id,'device',x.device::text,x.device,x.revision,CASE WHEN NOT $3 THEN
        jsonb_build_object('id',x.device,'channel','mdm','purpose','primary','state','active','epoch',coalesce(d.epoch,x.device)) END
        FROM changes x LEFT JOIN mdm_access.devices d ON (d.tenant_id,d.id)=(x.tenant_id,x.device)")
        .bind(c.tenant.to_string()).bind(ids).bind(absent).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn device_cut(c: &Context, cut: &AssetCut, ids: &[Uuid], absent: &[Uuid]) -> Result<Uuid> {
    typed_device_cut(c, cut, ids, absent, Uuid::from_u128(2)).await
}

async fn typed_device_cut(
    c: &Context,
    cut: &AssetCut,
    ids: &[Uuid],
    absent: &[Uuid],
    association: Uuid,
) -> Result<Uuid> {
    let mut tx = seed_transaction(c).await?;
    let tenant = c.tenant.to_string();
    let base:i64=sqlx::query_scalar("SELECT coalesce((SELECT object_revision FROM mdm_devices.checkpoints WHERE tenant_id=$1::uuid),0)")
        .bind(&tenant).fetch_one(&mut *tx).await?;
    // One association shares a UUID with an independent endpoint. Its member keeps its
    // own device identity, as it does in the Device owner's normalized projection.
    sqlx::query("WITH keys AS (SELECT d,ord,
        CASE WHEN d=$4::uuid THEN 1 ELSE 0 END::smallint kind,
        CASE WHEN d=$4::uuid THEN $5::uuid ELSE d END id FROM unnest($2::uuid[]) WITH ORDINALITY src(d,ord)),
        versions AS (INSERT INTO mdm_devices.object_versions(tenant_id,object_kind,object_id,revision,input,devices)
        SELECT $1::uuid,kind,id,$3+ord,CASE WHEN NOT (d=ANY($6::uuid[])) THEN jsonb_build_object(
        'object',jsonb_build_object('kind',CASE WHEN kind=1 THEN 'association' ELSE 'endpoint' END,'id',id),
        'associationVersion',CASE WHEN kind=1 THEN 1 END,'verified',true,
        'members',jsonb_build_array(jsonb_build_object('device',d,'channel','mdm'))) END,ARRAY[d] FROM keys
        RETURNING tenant_id,object_kind,object_id,revision,devices,input),
        heads AS (INSERT INTO mdm_devices.object_heads SELECT tenant_id,object_kind,object_id,revision FROM versions
        ON CONFLICT(tenant_id,object_kind,object_id) DO UPDATE SET revision=excluded.revision)
        INSERT INTO mdm_devices.object_changes(tenant_id,revision,object_kind,object_id,old_devices,new_devices,kind)
        SELECT tenant_id,revision,object_kind,object_id,CASE WHEN $3=0 THEN '{}'::uuid[] ELSE devices END,
        CASE WHEN input IS NULL THEN '{}'::uuid[] ELSE devices END,'identity_changed' FROM versions")
        .bind(&tenant).bind(ids).bind(base).bind(association).bind(Uuid::from_u128(1)).bind(absent)
        .execute(&mut *tx).await?;
    let snapshot = Uuid::new_v4();
    let through = base + ids.len() as i64 + 1;
    sqlx::query(
        "INSERT INTO mdm_devices.object_cuts(expected_epoch,tenant_id,id,asset_cut,through)
        VALUES(current_setting('rss.execution_epoch')::bigint,$1::uuid,$2,$3,$4)",
    )
    .bind(&tenant)
    .bind(snapshot)
    .bind(cut.to_json())
    .bind(through)
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO mdm_devices.checkpoints(expected_epoch,tenant_id,from_cut,rebuilding,object_revision,current_cut)
        VALUES(current_setting('rss.execution_epoch')::bigint,$1::uuid,$2,false,$3,$4)
        ON CONFLICT(tenant_id) DO UPDATE SET from_cut=excluded.from_cut,object_revision=excluded.object_revision,current_cut=excluded.current_cut")
        .bind(tenant).bind(cut.to_json()).bind(through).bind(snapshot).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(snapshot)
}

pub(super) async fn start(
    owners: &Owners,
    c: &Context,
    proof: &AuthorizedPrincipal,
    id: Uuid,
    cut: &AssetCut,
    automatic: bool,
    at: i64,
) -> Result<Uuid> {
    let task = Uuid::new_v4();
    let expected: i64 = sqlx::query_scalar(
        "SELECT revision FROM mdm_group.groups WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(c.tenant.to_string())
    .bind(id)
    .fetch_one(&c.operator)
    .await?;
    let start = group::GroupStart {
        id,
        task,
        asset_cut: cut.clone(),
        expected: expected.try_into()?,
        at: rss_contract::Timepoint::try_from(at)?,
        authority: vec![],
        automatic,
        patch: None,
    };
    Ok(group::transaction::run(
        &owners.storage.audit,
        &owners.storage.runtime,
        c.execution(),
        &c.request(proof)?,
        (&owners.groups, Some(start)),
        |(groups, start), tx| {
            Box::pin(async move {
                Ok(groups
                    .start_group_job_in(tx, start.take().unwrap())
                    .await?
                    .task)
            })
        },
    )
    .await?)
}

async fn decisions(
    c: &Context,
    owners: &Owners,
    store: &pg::GroupStore,
    id: Uuid,
) -> Result<(usize, Vec<u8>)> {
    let run = rss_mdm_group::OperationId::parse(&id.to_string())?;
    let mut digest = Sha256::new();
    let mut count = 0;
    let mut after = None;
    loop {
        let page = group::transaction::inspect(
            &owners.storage.runtime,
            c.execution(),
            (store, after),
            move |(store, after), tx| {
                Box::pin(async move {
                    group::transaction::checked(
                        store
                            .build_decisions_in(
                                tx,
                                run,
                                *after,
                                1000,
                                rss_mdm_group::limits::BATCH_BYTES,
                            )
                            .await?,
                    )
                })
            },
        )
        .await?;
        if page.items.is_empty() {
            break;
        }
        for item in page.items {
            assert!(after.is_none_or(|after| after < item.object));
            after = Some(item.object);
            count += 1;
            digest.update(serde_json::to_vec(&item)?);
        }
    }
    Ok((count, digest.finalize().to_vec()))
}

async fn matrix(context: AssetContext) -> Result<()> {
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
    let store = pg::GroupStore::new(
        owners.storage.runtime.clone(),
        c.execution(),
        group::transaction::deadline(),
    )
    .await?;
    let associated = context == AssetContext::AssociatedDevice;
    let (universe, positive) = seed_universe(&c, associated).await?;
    let ids = initial_groups(&c, &owners, &account, context).await?;
    let cases = [
        (999, 0, 0),
        (1000, 1, 0),
        (1001, 0, 1001),
        (2001, 1, 0),
        (0, 1, 0),
    ];
    for (round, (n, members, deleted)) in cases.into_iter().enumerate() {
        let cut = change_round(&c, &universe, round, n, associated).await?;
        let (delta, full) = publish_pair(&owners, &c, &account, &ids, &cut, deleted != 0).await?;
        let expected = Expected {
            context,
            n,
            positive,
            members,
            deleted,
        };
        let delta = publication(&c, &owners, &store, &expected, delta, true).await?;
        let full = publication(&c, &owners, &store, &expected, full, false).await?;
        assert_eq!(delta, full);
    }
    drop(owners);
    c.close().await;
    Ok(())
}
async fn seed_universe(c: &Context, associated: bool) -> Result<(Vec<Uuid>, Uuid)> {
    let positive = planning::endpoint(c).await?.members[0].device;
    super::preview::os_fact(c, positive).await?;
    let mut universe: Vec<_> = (1..UNIVERSE as u128).map(Uuid::from_u128).collect();
    asset_rows(c, &universe, false).await?;
    universe.push(positive.into_uuid());
    if associated {
        device_cut(c, &super::asset_inputs::cut(c).await?, &universe, &[]).await?;
    }
    // Bulk loading creates an immediately queryable universe. Publish its planner
    // statistics before measuring real worker pages, as a settled deployment does.
    sqlx::query("ANALYZE mdm.asset_changes,mdm_access.asset_authority_history,mdm_devices.object_versions,mdm_devices.object_changes,mdm_devices.object_heads").execute(&c.operator).await?;
    Ok((universe, positive.into_uuid()))
}

async fn initial_groups(
    c: &Context,
    owners: &Owners,
    account: &crate::authority_t2_support::Account,
    context: AssetContext,
) -> Result<Vec<Uuid>> {
    let mut ids = Vec::new();
    for _ in 0..2 {
        let rule = serde_json::from_value(
            json!({"selector":{"kind":"device"},"quantifier":"one","criteria":{"kind":"predicate",
            "field":"device.os.name","op":"eq","value":{"kind":"string","value":"Windows"}}}),
        )?;
        let proof = c.authenticate(account).await?;
        let group = owners
            .create_in_context(c, &proof, Some(rule), context)
            .await?;
        let task=sqlx::query_scalar("SELECT id FROM mdm_assets.group_tasks WHERE tenant_id=$1::uuid AND target=$2 AND kind='group' AND NOT completed")
            .bind(c.tenant.to_string()).bind(group).fetch_one(&c.operator).await?;
        owners.settle(c, task).await.context("publish baseline")?;
        ids.push(group);
    }
    Ok(ids)
}
async fn change_round(
    c: &Context,
    universe: &[Uuid],
    round: usize,
    n: usize,
    associated: bool,
) -> Result<AssetCut> {
    let mut touched = universe[..n.saturating_sub(1)].to_vec();
    if n > 0 {
        let positive = *universe.last().unwrap();
        if round < 2 {
            asset_rows(c, &touched, false).await?;
            let mut tx = seed_transaction(c).await?;
            sqlx::query("UPDATE mdm_access.report_sources SET enabled=$3 WHERE tenant_id=$1::uuid AND device=$2")
                .bind(c.tenant.to_string()).bind(positive).bind(round==1).execute(&mut *tx).await?;
            tx.commit().await?;
            touched.push(positive);
        } else {
            touched.push(positive);
            asset_rows(c, &touched, round == 2).await?;
        }
    }
    let cut = super::asset_inputs::cut(c).await?;
    if associated {
        device_cut(c, &cut, &touched, if round == 2 { &touched } else { &[] }).await?;
    }
    Ok(cut)
}
pub(super) async fn first_object_page(c: &Context, owners: &Owners, task: Uuid) -> Result<()> {
    owners.drive(c, task, true).await?;
    let recovered = Owners::open(c).await?;
    for _ in 0..16 {
        let waiting:bool=sqlx::query_scalar("SELECT j.event_cursor IS NOT NULL AND NOT j.events_complete FROM mdm_assets.group_tasks j WHERE j.id=$1")
            .bind(task).fetch_one(&c.operator).await?;
        if !waiting {
            return Ok(());
        }
        recovered.drive(c, task, true).await?;
    }
    anyhow::bail!("test fixture exceeded its bounded event scan");
}
async fn publish_pair(
    owners: &Owners,
    c: &Context,
    account: &crate::authority_t2_support::Account,
    groups: &[Uuid],
    cut: &AssetCut,
    restart: bool,
) -> Result<(Uuid, Uuid)> {
    let proof = c.authenticate(account).await?;
    let delta = start(owners, c, &proof, groups[0], cut, true, 1000).await?;
    let full = start(owners, c, &proof, groups[1], cut, false, 1000).await?;
    if restart {
        first_object_page(c, owners, delta).await?;
        let (phase,cursor,prior):(String,Option<Uuid>,Uuid)=sqlx::query_as("SELECT r.phase,r.cursor,g.member_set FROM mdm_group.member_runs r JOIN mdm_group.groups g ON(g.tenant_id,g.id)=(r.tenant_id,r.group_id) WHERE r.id=$1")
                .bind(delta).fetch_one(&c.operator).await?;
        assert_eq!(phase, "reading");
        assert!(cursor.is_some());
        assert_ne!(prior, delta);
        Owners::open(c).await?.settle(c, delta).await?;
    } else {
        owners.settle(c, delta).await?;
    }
    owners.settle(c, full).await?;
    Ok((delta, full))
}

struct Expected {
    context: AssetContext,
    n: usize,
    positive: Uuid,
    members: i64,
    deleted: usize,
}
impl Expected {
    fn assert_counts(
        &self,
        sparse: bool,
        selection: &serde_json::Value,
        processed: i64,
        objects: i64,
        members: i64,
        diff: (i64, i64),
    ) {
        let Expected {
            n,
            members: expected_members,
            deleted,
            ..
        } = *self;
        assert_eq!(objects as usize, UNIVERSE - deleted);
        let evaluated = if sparse {
            n - deleted
        } else {
            objects as usize
        };
        assert_eq!(processed as usize, evaluated);
        if sparse {
            assert!(selection.get("delta").is_some());
        } else {
            assert_eq!(*selection, json!({"full":"requested"}));
        }
        assert_eq!(members, expected_members);
        let (expected_added, expected_removed) = match (n, members) {
            (0, _) => (0, 0),
            (_, 1) => (1, 0),
            _ => (0, 1),
        };
        assert_eq!(diff, (expected_added, expected_removed));
    }
}

#[derive(Debug, PartialEq)]
struct Publication {
    members: i64,
    added: i64,
    removed: i64,
    authority: i64,
    version: i64,
    calculation: i64,
    input: String,
    evidence: (usize, Vec<u8>),
    changes: Vec<(i16, Uuid, bool)>,
}
async fn publication(
    c: &Context,
    owners: &Owners,
    store: &pg::GroupStore,
    expected: &Expected,
    task: Uuid,
    sparse: bool,
) -> Result<Publication> {
    let (processed,objects,members,added,removed,authority,version,calculation,selection,input):(i64,i64,i64,i64,i64,i64,i64,i64,serde_json::Value,String)=sqlx::query_as(
              "SELECT r.processed_count,r.object_count,r.member_count,r.added,r.removed,r.authority_version,g.member_version,g.calculation_revision,
               convert_from(r.input,'UTF8')::jsonb->'selection',r.input_version FROM mdm_group.member_runs r JOIN mdm_group.groups g ON(g.tenant_id,g.member_set)=(r.tenant_id,r.id)
               WHERE r.tenant_id=$1::uuid AND r.id=$2 AND r.phase='published'")
               .bind(c.tenant.to_string()).bind(task).fetch_one(&c.operator).await?;
    expected.assert_counts(
        sparse,
        &selection,
        processed,
        objects,
        members,
        (added, removed),
    );
    let Expected {
        context,
        n,
        positive,
        ..
    } = *expected;
    let changes:Vec<(i16,Uuid,bool)>=sqlx::query_as("SELECT object_kind,object_id,added FROM mdm_group.member_changes WHERE tenant_id=$1::uuid AND run_id=$2 ORDER BY 1,2")
                .bind(c.tenant.to_string()).bind(task).fetch_all(&c.operator).await?;
    if n != 0 {
        assert_eq!(changes, vec![(0, positive, members == 1)]);
    }
    let emitted: bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM rss_transactional_messaging.outbox WHERE tenant_id=$1::uuid AND domain='mdm-group' AND message_id=$2)")
                .bind(c.tenant.to_string()).bind(format!("group.changed.v1:{task}")).fetch_one(&c.operator).await?;
    assert_eq!(emitted, n != 0);
    let evidence = decisions(c, owners, store, task).await?;
    assert_eq!(evidence.0, objects as usize);
    eprintln!(
        "Group {context:?} changed={n} selection={selection} evaluated={processed} objects={objects}"
    );
    Ok(Publication {
        members,
        added,
        removed,
        authority,
        version,
        calculation,
        input,
        evidence,
        changes,
    })
}

#[tokio::test]
#[ignore = "T2: endpoint frozen change windows at 999, 1000, 1001 and 2001 match full decision history"]
async fn endpoint_windows_match_full() -> Result<()> {
    matrix(AssetContext::Endpoint).await
}

#[tokio::test]
#[ignore = "T2: associated frozen change windows at 999, 1000, 1001 and 2001 match full decision history"]
async fn associated_windows_match_full() -> Result<()> {
    matrix(AssetContext::AssociatedDevice).await
}

#[tokio::test]
#[ignore = "T2: an interrupted Group array delta publishes its frozen report and schedules the later report once"]
async fn array_checkpoint_and_new_report_survive_restart() -> Result<()> {
    use super::super::software_assets_t2::fixture::{definitions, facts, installation};
    let c = Context::open("planning_workers", &[]).await?;
    let account = c
        .account(&[P::GroupRead, P::GroupWrite, P::InventoryRead])
        .await?;
    let proof = c.authenticate(&account).await?;
    let owners = Owners::open(&c).await?;
    let def = definitions(&c).await?;
    let object = planning::endpoint(&c).await?;
    let rule = serde_json::from_value(
        json!({"selector":{"kind":"device"},"quantifier":"one","criteria":{
        "kind":"predicate","field":"device.software.installations.id","op":"contains_any",
        "values":[{"kind":"string","value":"z-last"}]}}),
    )?;
    let id = owners.create(&c, &proof, Some(rule)).await?;
    let pending = || {
        sqlx::query_scalar::<_,Uuid>("SELECT id FROM mdm_assets.group_tasks WHERE tenant_id=$1::uuid AND target=$2 AND NOT completed").bind(c.tenant.to_string()).bind(id)
    };
    if let Some(task) = pending().fetch_optional(&c.operator).await? {
        owners.settle(&c, task).await?;
    }
    let mut items: Vec<_> = (0..1000)
        .map(|i| installation(&format!("a-{i:04}"), "1"))
        .collect();
    items.push(installation("z-last", "1"));
    facts(&c, &object, &def, items).await?;
    let cut = super::asset_inputs::cut(&c).await?;
    let task = start(&owners, &c, &proof, id, &cut, true, 1000).await?;
    first_object_page(&c, &owners, task).await?;
    let (prior, cursor, processed, arrays): (Uuid, Option<Uuid>, i64, i64) = sqlx::query_as(
        "SELECT g.member_set,r.cursor,r.processed_count,(SELECT count(*) FROM mdm_assets.group_evaluation_arrays WHERE tenant_id=g.tenant_id AND task=r.id) FROM mdm_group.groups g JOIN mdm_group.member_runs r ON(r.tenant_id,r.group_id)=(g.tenant_id,g.id) WHERE r.id=$1")
        .bind(task).fetch_one(&c.operator).await?;
    assert_ne!(prior, task);
    assert_eq!((cursor, processed, arrays), (None, 0, 1));
    facts(&c, &object, &def, vec![installation("later", "1")]).await?;
    drop(owners);
    let recovered = Owners::open(&c).await?;
    recovered.settle(&c, task).await?;
    let publication = || {
        sqlx::query_as::<_,(Uuid,i64,i64)>(
        "SELECT g.member_set,g.member_count,r.processed_count FROM mdm_group.groups g JOIN mdm_group.member_runs r ON(r.tenant_id,r.id)=(g.tenant_id,g.member_set) WHERE g.tenant_id=$1::uuid AND g.id=$2")
        .bind(c.tenant.to_string()).bind(id)
    };
    assert_eq!(publication().fetch_one(&c.operator).await?, (task, 1, 1));
    let next = pending().fetch_all(&c.operator).await?;
    assert_eq!(next.len(), 1);
    recovered.settle(&c, next[0]).await?;
    assert_eq!(publication().fetch_one(&c.operator).await?, (next[0], 0, 1));
    assert!(pending().fetch_optional(&c.operator).await?.is_none());
    drop(recovered);
    c.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "T2: automatic Group admission records catalog, rule and referenced source reasons"]
async fn full_reasons_follow_frozen_inputs() -> Result<()> {
    let c = Context::open("planning_workers", &[]).await?;
    let account = c
        .account(&[P::GroupRead, P::GroupWrite, P::InventoryRead])
        .await?;
    let proof = c.authenticate(&account).await?;
    let owners = Owners::open(&c).await?;
    let device = planning::endpoint(&c).await?.members[0].device;
    super::preview::os_fact(&c, device).await?;
    let criteria = serde_json::from_value(
        json!({"selector":{"kind":"device"},"quantifier":"one","criteria":{"kind":"predicate","field":"device.os.name","op":"eq","value":{"kind":"string","value":"Windows"}}}),
    )?;
    let group = owners.create(&c, &proof, Some(criteria)).await?;
    let pending = || {
        sqlx::query_scalar::<_,Uuid>("SELECT id FROM mdm_assets.group_tasks WHERE tenant_id=$1::uuid AND target=$2 AND kind='group' AND NOT completed")
        .bind(c.tenant.to_string()).bind(group)
    };
    let reason = |task: Uuid| {
        sqlx::query_scalar::<_,String>("SELECT convert_from(input,'UTF8')::jsonb#>>'{selection,full}' FROM mdm_group.member_runs WHERE id=$1").bind(task)
    };
    let initial = pending().fetch_one(&c.operator).await?;
    assert_eq!(reason(initial).fetch_one(&c.operator).await?, "initial");
    owners.settle(&c, initial).await?;
    // Identical values may carry new evidence. The ordinary wake signal is empty,
    // but a frozen delta must see exactly the provenance a full read would return.
    let mut report = seed_transaction(&c).await?;
    sqlx::query("UPDATE mdm.inventory SET observed_at=observed_at+1,received_at=received_at+1,batch_id=$3 WHERE tenant_id=$1::uuid AND registration=$2 AND field='device.os.name'")
        .bind(c.tenant.to_string()).bind(device.into_uuid()).bind(Uuid::new_v4().to_string()).execute(&mut *report).await?;
    report.commit().await?;
    let evidence = |task: Uuid| {
        sqlx::query_scalar::<_,serde_json::Value>("SELECT convert_from(evidence,'UTF8')::jsonb->'provenance' FROM mdm_group.member_rows WHERE run_id=$1 AND object_id=$2")
        .bind(task).bind(device.into_uuid())
    };
    let previous = evidence(initial).fetch_one(&c.operator).await?;
    let cut = super::asset_inputs::cut(&c).await?;
    let delta = start(&owners, &c, &proof, group, &cut, true, 1000).await?;
    owners.settle(&c, delta).await?;
    let current = evidence(delta).fetch_one(&c.operator).await?;
    assert_ne!(previous, current);
    let full = start(&owners, &c, &proof, group, &cut, false, 1000).await?;
    owners.settle(&c, full).await?;
    assert_eq!(current, evidence(full).fetch_one(&c.operator).await?);

    let mut field = rss_mdm_inventory::builtin::fields()
        .into_iter()
        .find(|f| f.key.as_str() == "device.os.name")
        .unwrap();
    field.version += 1;
    let mut tx = seed_transaction(&c).await?;
    assert!(
        rss_mdm_inventory_postgres::publish_field_in(&mut tx, c.tenant, field.version - 1, &field)
            .await?
    );
    tx.commit().await?;
    let cut = super::asset_inputs::cut(&c).await?;
    let catalog = start(&owners, &c, &proof, group, &cut, true, 1000).await?;
    assert_eq!(
        reason(catalog).fetch_one(&c.operator).await?,
        "catalog_changed"
    );
    owners.settle(&c, catalog).await?;
    let source = owners.create(&c, &proof, None).await?;
    let criteria = serde_json::from_value(
        json!({"selector":{"kind":"device"},"quantifier":"one","criteria":{"kind":"group","groupId":source,"op":"member_of"}}),
    )?;
    let edit = owners
        .groups
        .execute(
            &group::Command::Group {
                id: group,
                change: Box::new(group::operation::Operation {
                    operation_id: Uuid::new_v4(),
                    expected_revision: 1,
                    input: group::GroupChange::Rule { criteria },
                }),
            },
            &c.request(&proof)?,
            &proof,
        )
        .await?;
    owners
        .settle(
            &c,
            Uuid::parse_str(edit["task"].as_str().context("rule task")?)?,
        )
        .await?;
    let changed = pending().fetch_one(&c.operator).await?;
    assert_eq!(
        reason(changed).fetch_one(&c.operator).await?,
        "rule_changed"
    );
    owners.settle(&c, changed).await?;
    followup::check_endpoint_source_change(&c, &owners, &proof, source, group, device.into_uuid())
        .await?;
    drop(owners);
    c.close().await;
    Ok(())
}
