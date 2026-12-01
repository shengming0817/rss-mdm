//! Reproduce the production predicates on a private migrated database under the caller's role.
//! ref: PostgreSQL REL_17_6 src/backend/commands/explain.c
use super::*;
use crate::command_runtime_t2_support::seed_transaction;
use rss_mdm_inventory::AssetCut;
use serde_json::Value;
use sqlx::{
    Arguments as _, PgConnection, PgPool, Row,
    postgres::{PgArguments, PgRow},
};

macro_rules! owner_sql {
    ($path:literal) => {
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates/", $path))
    };
}
macro_rules! args {
    ($($value:expr),* $(,)?) => {{
        let mut args = PgArguments::default();
        $(args.add($value).expect("encodable production argument");)*
        args
    }};
}
mod reuse;
mod transactions;

struct Sample<'a> {
    name: &'a str,
    long: bool,
}
// EXPLAIN reports per-loop averages. This deliberately loose check catches a
// whole-history scan even when the planner changes its join algorithm.
fn examined_assets(node: &Value) -> u64 {
    let scanned = if node["Relation Name"] == "asset_changes" {
        [
            "Actual Rows",
            "Rows Removed by Filter",
            "Rows Removed by Index Recheck",
        ]
        .iter()
        .filter_map(|key| node[*key].as_u64())
        .sum::<u64>()
            * node["Actual Loops"].as_u64().unwrap_or(0)
    } else {
        0
    };
    scanned
        + node["Plans"]
            .as_array()
            .into_iter()
            .flatten()
            .map(examined_assets)
            .sum::<u64>()
}
impl Sample<'_> {
    async fn query(
        &self,
        db: &mut PgConnection,
        entry: &str,
        sql: &'static str,
        args: PgArguments,
    ) -> Result<Vec<PgRow>> {
        let clock = crate::clock::monotonic();
        let start = clock.now();
        let rows = sqlx::query_with(sql, args.clone())
            .fetch_all(&mut *db)
            .await?;
        let elapsed = clock.now().saturating_duration_since(start).as_micros();
        if self.long {
            let plan: Value = sqlx::query_scalar_with(
                sqlx::AssertSqlSafe(format!("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {sql}")),
                args,
            )
            .fetch_one(db)
            .await?;
            if (self.name.ends_with("/none") || self.name == "exclusive_xmax")
                && matches!(
                    entry,
                    "group_covers"
                        | "authority_version"
                        | "publish"
                        | "memberships"
                        | "capture"
                        | "inputs_current"
                )
            {
                let examined = examined_assets(&plan[0]["Plan"]);
                assert!(
                    examined < 1_000,
                    "{entry} examined {examined} event rows for an empty window"
                );
            }
            eprintln!(
                "frozen_plan {}",
                json!({"sample":self.name,"entry":entry,"returned":rows.len(),"query_us":elapsed,"plan":plan})
            );
        }
        Ok(rows)
    }
}
async fn begin(
    c: &Context,
    pool: &PgPool,
    read_only: bool,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>> {
    let mut tx = pool.begin().await?;
    if read_only {
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(c.tenant.to_string())
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

async fn facts(c: &Context, count: i32, field: &str, device: Uuid) -> Result<()> {
    let mut tx = seed_transaction(c).await?;
    let result = sqlx::query("INSERT INTO mdm.asset_changes(tenant_id,revision,source_epoch,writer_xid,kind,identity,fields,expected_epoch)
        SELECT $1::uuid,nextval('mdm.asset_event_ids'),epoch.id,pg_current_xact_id(),'manual',
        jsonb_build_object('device',$2::uuid,'fact',$3::text,'operation','updated'),ARRAY[$3::text],1
        FROM generate_series(1,$4) n, mdm.asset_epochs epoch WHERE epoch.active")
        .bind(c.tenant.to_string()).bind(device).bind(field).bind(count).execute(&mut *tx).await?;
    assert_eq!(result.rows_affected(), count as u64);
    tx.commit().await?;
    Ok(())
}

async fn publish_initial(c: &Context, owners: &Owners, id: Uuid) -> Result<()> {
    let initial: Option<Uuid> = sqlx::query_scalar("SELECT id FROM mdm_assets.group_tasks WHERE tenant_id=$1::uuid AND target=$2 AND kind='group' AND NOT completed")
        .bind(c.tenant.to_string()).bind(id).fetch_optional(&c.operator).await?;
    if let Some(task) = initial {
        owners.settle(c, task).await?;
    }
    Ok(())
}

struct Frozen {
    id: Uuid,
    rule: Uuid,
    input: Value,
}
async fn create_rules(
    c: &Context,
    owners: &Owners,
    account: &crate::authority_t2_support::Account,
    count: usize,
) -> Result<Vec<Frozen>> {
    let proof = c.authenticate(account).await?;
    let mut rules = Vec::new();
    for _ in 0..count {
        let condition = serde_json::from_value(
            json!({"selector":{"kind":"device"},"quantifier":"one","criteria":
            {"kind":"predicate","field":"custom.asset.ready","op":"eq","value":{"kind":"boolean","value":true}}}),
        )?;
        let id = owners.create(c, &proof, Some(condition)).await?;
        publish_initial(c, owners, id).await?;
        let rule = asset_inputs::put_rule(c, owners, account, id).await?;
        let input: Value = sqlx::query_scalar("SELECT j.input FROM mdm_compliance.rules r JOIN mdm_compliance.runs j ON(j.tenant_id,j.id)=(r.tenant_id,r.desired) WHERE r.tenant_id=$1::uuid AND r.id=$2")
            .bind(c.tenant.to_string()).bind(rule).fetch_one(&c.operator).await?;
        assert_eq!(input["groups"][0]["ready"], true);
        rules.push(Frozen { id, rule, input });
    }
    Ok(rules)
}

struct Window<'a> {
    c: &'a Context,
    pool: PgPool,
    rules: &'a [Frozen],
    from: AssetCut,
    device: Uuid,
    fixture_start: i64,
}
impl Window<'_> {
    async fn check(
        &self,
        sample: &Sample<'_>,
        to: &AssetCut,
        expected: (usize, usize, bool),
    ) -> Result<()> {
        let (events, relevant, live_dirty) = expected;
        let fixed_dirty = relevant != 0;
        let c = self.c;
        let tenant = c.tenant.to_string();
        let from = self.from.to_json();
        let to = to.to_json();
        let mut tx = begin(c, &self.pool, false).await?;
        self.coverage(sample, &mut tx, &to, fixed_dirty).await?;
        let publish = owner_sql!("group-service/src/group-dirty.sql");
        for g in self.rules {
            let rows = sample
                .query(&mut tx, "publish", publish, args![&tenant, &from, g.id])
                .await?;
            assert_eq!(rows[0].try_get::<bool, _>(0)?, live_dirty);
        }
        let groups: Vec<_> = self
            .rules
            .iter()
            .map(|g| serde_json::json!({"id":g.id,"cut":from}))
            .collect();
        let dirty = sample
            .query(
                &mut tx,
                "capture",
                owner_sql!("compliance-service/src/capture-dirty.sql"),
                args![&tenant, Value::Array(groups)],
            )
            .await?;
        let mut actual = dirty
            .iter()
            .map(|row| row.try_get::<Uuid, _>(0))
            .collect::<Result<Vec<_>, _>>()?;
        let mut expected: Vec<_> = self
            .rules
            .iter()
            .filter(|_| live_dirty)
            .map(|g| g.id)
            .collect();
        actual.sort_unstable();
        expected.sort_unstable();
        assert_eq!(actual, expected);
        let rows = sample
            .query(
                &mut tx,
                "authority_version",
                owner_sql!("group-service/src/identity-changed.sql"),
                args![&tenant, &from, &to],
            )
            .await?;
        assert!(!rows[0].try_get::<bool, _>(0)?);
        self.compliance_freshness(sample, &mut tx, live_dirty)
            .await?;
        self.delta(sample, &mut tx, &to, events, relevant).await?;
        tx.rollback().await?;
        self.membership_freshness(sample, live_dirty).await
    }

    async fn membership_freshness(&self, sample: &Sample<'_>, live_dirty: bool) -> Result<()> {
        let c = self.c;
        let tenant = c.tenant.to_string();
        let from = self.from.to_json();
        let mut read = begin(c, &c.database.archive_pool(), true).await?;
        for g in self.rules {
            let rows = sample
                .query(
                    &mut read,
                    "memberships",
                    owner_sql!("group-service/src/group-dirty.sql"),
                    args![&tenant, &from, g.id],
                )
                .await?;
            assert_eq!(rows[0].try_get::<bool, _>(0)?, live_dirty);
        }
        read.rollback().await?;
        Ok(())
    }

    async fn coverage(
        &self,
        sample: &Sample<'_>,
        db: &mut PgConnection,
        to: &Value,
        fixed_dirty: bool,
    ) -> Result<()> {
        let tenant = self.c.tenant.to_string();
        let group = self.rules[0].id;
        let rows = sample
            .query(
                db,
                "covered_inputs",
                owner_sql!("group-service/src/covered-inputs.sql"),
                args![&tenant, group],
            )
            .await?;
        assert_eq!(rows.len(), 1);
        assert!(rows[0].try_get::<i64, _>(0)? > 0);
        let required: Value = rows[0].try_get(1)?;
        let rows = sample
            .query(
                db,
                "covers_cut",
                owner_sql!("inventory-service/src/assets/planning/covers-cut.sql"),
                args![&required, to],
            )
            .await?;
        assert!(rows[0].try_get::<bool, _>(0)?);
        let rows = sample
            .query(
                db,
                "group_covers",
                owner_sql!("group-service/src/covered-group.sql"),
                args![&tenant, self.from.to_json(), to, group.to_string()],
            )
            .await?;
        assert_eq!(rows[0].try_get::<bool, _>(0)?, fixed_dirty);
        Ok(())
    }

    async fn compliance_freshness(
        &self,
        sample: &Sample<'_>,
        db: &mut PgConnection,
        live_dirty: bool,
    ) -> Result<()> {
        let tenant = self.c.tenant.to_string();
        let inputs: Vec<_> = self.rules.iter().map(|g| &g.input).collect();
        let coordinates: Vec<_> = inputs.iter().map(|x| {
            let g = &x["groups"][0];
            json!({"id":g["id"],"revision":g["revision"],"member_set":g["memberSet"],"member_version":g["memberVersion"]})
        }).collect();
        let current = sample
            .query(
                db,
                "current_memberships",
                owner_sql!("group-postgres/src/current-memberships.sql"),
                args![&tenant, serde_json::to_string(&coordinates)?],
            )
            .await?;
        let memberships = current.iter().map(|row| -> Result<Value> {
            let version: Option<String> = row.try_get(4)?;
            let cut = version.as_deref().map(AssetCut::from_input_version).transpose()?;
            Ok(json!({"id":row.try_get::<Uuid,_>(0)?, "revision":row.try_get::<i64,_>(1)?,
                "member_set":row.try_get::<Option<Uuid>,_>(2)?, "member_version":row.try_get::<i64,_>(3)?,
                "assetCut":cut}))
        }).collect::<Result<Vec<_>>>()?;
        assert_eq!(memberships.len(), self.rules.len());
        let rows = sample
            .query(
                db,
                "inputs_current",
                owner_sql!("compliance-service/src/inputs-current.sql"),
                args![
                    &tenant,
                    serde_json::to_string(&inputs)?,
                    serde_json::to_string(&memberships)?
                ],
            )
            .await?;
        let got: std::collections::BTreeSet<String> = rows.iter().map(|r| r.get(0)).collect();
        let expected = self
            .rules
            .iter()
            .filter(|_| !live_dirty)
            .map(|r| r.rule.to_string())
            .collect();
        assert_eq!(got, expected);
        Ok(())
    }

    async fn delta(
        &self,
        sample: &Sample<'_>,
        db: &mut PgConnection,
        to: &Value,
        events: usize,
        relevant: usize,
    ) -> Result<()> {
        const SQL: &str = concat!(
            owner_sql!("inventory-service/src/assets/planning/change-ranges.sql"),
            owner_sql!("inventory-service/src/assets/planning/changed-devices.sql")
        );
        let (mut epoch, mut lower, mut writer, mut revision) =
            (None::<Uuid>, None::<String>, None::<String>, None::<i64>);
        let mut total = 0;
        let mut pages = 0;
        let mut devices = std::collections::BTreeSet::new();
        loop {
            let rows = sample
                .query(
                    db,
                    "delta_page",
                    SQL,
                    args![
                        self.c.tenant.to_string(),
                        self.from.to_json(),
                        to,
                        vec!["custom.asset.ready"],
                        epoch,
                        lower.as_deref(),
                        writer.as_deref(),
                        revision,
                        1000i64
                    ],
                )
                .await?;
            let Some(row) = rows.first() else { break };
            pages += 1;
            let count: i64 = row.try_get(4)?;
            total += count as usize;
            devices.extend(row.try_get::<Vec<Uuid>, _>(6)?);
            if count < 1000 && !row.try_get::<bool, _>(5)? {
                break;
            }
            epoch = Some(row.try_get(0)?);
            lower = Some(row.try_get(1)?);
            writer = if count == 1000 { row.try_get(2)? } else { None };
            revision = if count == 1000 { row.try_get(3)? } else { None };
        }
        // The page budget charges physical candidates, including a writer at
        // the upper snapshot's exclusive xmax. Count this serial fixture's
        // visible writes independently from the production range predicate.
        let (visible, matching): (i64, i64) = sqlx::query_as(
            "SELECT count(*),count(*) FILTER(WHERE 'custom.asset.ready'=ANY(fields))
            FROM mdm.asset_changes WHERE tenant_id=$1::uuid AND revision>$2
            AND pg_visible_in_snapshot(writer_xid,($3::jsonb->>'snapshot')::pg_snapshot)
            AND NOT pg_visible_in_snapshot(writer_xid,($4::jsonb->>'snapshot')::pg_snapshot)",
        )
        .bind(self.c.tenant.to_string())
        .bind(self.fixture_start)
        .bind(to)
        .bind(self.from.to_json())
        .fetch_one(&mut *db)
        .await?;
        assert_eq!((visible, matching), (events as i64, relevant as i64));
        assert!(total >= events);
        assert_eq!(
            devices,
            if relevant > 0 {
                [self.device].into()
            } else {
                Default::default()
            }
        );
        eprintln!(
            "frozen_window {}",
            json!({"sample":sample.name,"pages":pages,"examined":total,"visible":visible,"matching":matching,"devices":devices.len()})
        );
        Ok(())
    }
}
async fn publication_lock(
    c: &Context,
    owners: &Owners,
    store: &rss_mdm_group_postgres::GroupStore,
    id: Uuid,
    upper: &AssetCut,
    changed: bool,
    sample: &str,
) -> Result<()> {
    let gid = rss_mdm_group::GroupId::parse(&id.to_string())?;
    let clock = crate::clock::monotonic();
    let start = clock.now();
    let (covered, lower) = group::transaction::inspect(
        &owners.storage.runtime,
        c.execution(),
        (store, &owners.groups, upper, gid),
        |(store, groups, upper, gid), tx| {
            Box::pin(async move {
                let current =
                    group::transaction::checked(store.lock_reference_target_in(tx, *gid).await?)?;
                let clock = crate::clock::monotonic();
                let held = clock.now();
                let covered = groups.group_covers_in(tx, &current, upper).await?;
                Ok((covered, clock.now().saturating_duration_since(held)))
            })
        },
    )
    .await?;
    assert_eq!(covered, !changed);
    eprintln!(
        "frozen_lock {}",
        json!({"trial":"coverage","sample":sample,
        "held_lower_us":lower.as_micros(),"transaction_upper_us":clock.now().saturating_duration_since(start).as_micros()})
    );
    Ok(())
}

#[tokio::test]
#[ignore = "T2: frozen asset decisions with a private PostgreSQL history"]
async fn frozen_decisions_with_long_history() -> Result<()> {
    let long = std::env::var("RSS_MDM_FROZEN_INPUT_TRIAL").as_deref() == Ok("1");
    let hot = Context::open("frozen_inputs", &[]).await?;
    let cold = Context::open("frozen_inputs", &[]).await?;
    let tenants = [
        (
            &hot,
            if long { 40_000 } else { 128 },
            if long { 8 } else { 2 },
            "hot",
        ),
        (&cold, 64, 1, "cold"),
    ];
    let device = Uuid::from_u128(3411);
    for (c, history, _, _) in tenants {
        asset_inputs::definition(c).await?;
        facts(c, history / 2, "custom.asset.unrelated", device).await?;
        facts(c, history - history / 2, "custom.asset.ready", device).await?;
    }
    for (c, history, fanout, prefix) in tenants {
        let owners = Owners::open(c).await?;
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
        let rules = create_rules(c, &owners, &account, fanout).await?;
        let store = rss_mdm_group_postgres::GroupStore::new(
            owners.storage.runtime.clone(),
            c.execution(),
            group::transaction::deadline(),
        )
        .await?;
        sqlx::raw_sql("ANALYZE mdm.asset_changes; ANALYZE mdm_assets.group_fields")
            .execute(&c.operator)
            .await?;
        let window = Window {
            c,
            pool: c.inputs.pool(&c.profile, "mdm_inventory_runtime").await?,
            rules: &rules,
            from: asset_inputs::cut(c).await?,
            device,
            fixture_start: sqlx::query_scalar(
                "SELECT max(revision) FROM mdm.asset_changes WHERE tenant_id=$1::uuid",
            )
            .bind(c.tenant.to_string())
            .fetch_one(&c.operator)
            .await?,
        };
        let mut demand = seed_transaction(c).await?;
        sqlx::query("UPDATE mdm_group.groups SET input_revision=input_revision+1,input_cut=$3 WHERE tenant_id=$1::uuid AND id=$2")
            .bind(c.tenant.to_string()).bind(rules[0].id).bind(window.from.to_json())
            .execute(&mut *demand).await?;
        demand.commit().await?;
        let mut events = 0;
        let mut matching = 0;
        for (case, n, field) in [
            ("none", 0, "custom.asset.unrelated"),
            ("unrelated", 127, "custom.asset.unrelated"),
            ("rare", 1, "custom.asset.ready"),
            ("concentrated", 1001, "custom.asset.ready"),
        ] {
            if n > 0 {
                facts(c, n, field, device).await?;
            }
            events += n as usize;
            if field == "custom.asset.ready" {
                matching += n as usize;
            }
            let to = asset_inputs::cut(c).await?;
            let name = format!("{prefix}/{history}/{fanout}/{case}");
            window
                .check(
                    &Sample { name: &name, long },
                    &to,
                    (events, matching, matching > 0),
                )
                .await?;
            if long {
                publication_lock(c, &owners, &store, rules[0].id, &to, matching > 0, &name).await?;
            }
            if case == "rare" {
                window
                    .check(
                        &Sample {
                            name: "late_to_fixed",
                            long,
                        },
                        &window.from,
                        (0, 0, true),
                    )
                    .await?;
            }
        }
        planning::endpoint(c).await?;
        let upper = asset_inputs::cut(c).await?;
        let mut tx = begin(c, &window.pool, false).await?;
        let rows = Sample {
            name: "first_identity",
            long,
        }
        .query(
            &mut tx,
            "authority_version",
            owner_sql!("group-service/src/identity-changed.sql"),
            args![c.tenant.to_string(), None::<Value>, upper.to_json()],
        )
        .await?;
        assert!(rows[0].try_get::<bool, _>(0)?);
        tx.rollback().await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "T2: a fixed cut excludes an entire writer at its exclusive upper bound"]
async fn fixed_window_excludes_the_boundary_writer_from_the_index_scan() -> Result<()> {
    let c = &Context::open("frozen_inputs", &[]).await?;
    let id = Uuid::new_v4();
    facts(c, 12_000, "custom.asset.ready", id).await?;
    let writer:String=sqlx::query_scalar("SELECT writer_xid::text FROM mdm.asset_changes WHERE tenant_id=$1::uuid AND identity->>'device'=$2 LIMIT 1")
        .bind(c.tenant.to_string()).bind(id.to_string()).fetch_one(&c.operator).await?;
    // Derive a valid fixture snapshot from the observed writer. Concurrent XID
    // allocation elsewhere in the cluster cannot move this regression's boundary.
    let mut cut = asset_inputs::cut(c).await?.to_json();
    cut["snapshot"] = json!(format!("{writer}:{writer}:"));
    sqlx::query("ANALYZE mdm.asset_changes")
        .execute(&c.operator)
        .await?;
    let pool = c.inputs.pool(&c.profile, "mdm_inventory_runtime").await?;
    let mut tx = begin(c, &pool, false).await?;
    let tenant = c.tenant.to_string();
    let sample = Sample {
        name: "exclusive_xmax",
        long: true,
    };
    for (entry, sql, args) in [
        (
            "group_covers",
            owner_sql!("group-service/src/covered-group.sql"),
            args![&tenant, &cut, &cut, id.to_string()],
        ),
        (
            "authority_version",
            owner_sql!("group-service/src/identity-changed.sql"),
            args![&tenant, &cut, &cut],
        ),
    ] {
        let rows = sample.query(&mut tx, entry, sql, args).await?;
        assert!(!rows[0].try_get::<bool, _>(0)?);
    }
    tx.rollback().await?;
    Ok(())
}
