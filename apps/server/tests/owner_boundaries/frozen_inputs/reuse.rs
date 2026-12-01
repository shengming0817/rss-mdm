use super::*;
use crate::authority_t2_support::Account;
use rss_mdm_group_postgres::BuildRequest;
use tokio::sync::Notify;

const REUSE: &str = owner_sql!("group-service/src/reuse-calculation.sql");

async fn history(c: &Context, task: Uuid, n: i32) -> Result<()> {
    let mut tx = seed_transaction(c).await?;
    // Clone the actual serialized request. Change the operation identity, retain
    // its specific definition and source list, and recompute the storage digest.
    let added=sqlx::query("WITH copies AS MATERIALIZED (
        SELECT md5($2::text||':'||i)::uuid id FROM generate_series(1,$3::int) i
      ), added AS (
        INSERT INTO mdm_group.member_runs(tenant_id,id,group_id,base_revision,rule_version,input_version,
            fingerprint,input,phase,as_of,base_calculation,floor_revision)
        SELECT b.tenant_id,x.id,b.group_id,b.base_revision,b.rule_version,b.input_version,sha256(doc.body),doc.body,
            'superseded',b.as_of,b.base_calculation,b.floor_revision
        FROM mdm_group.member_runs b CROSS JOIN copies x CROSS JOIN LATERAL
            (SELECT convert_to(jsonb_set(convert_from(b.input,'UTF8')::jsonb,'{id}',to_jsonb(x.id))::text,'UTF8') body) doc
        WHERE b.tenant_id=$1::uuid AND b.id=$2::text::uuid RETURNING tenant_id,id)
        INSERT INTO mdm_assets.group_tasks(tenant_id,id,target,expected_epoch,kind,input,completed,failure)
        SELECT a.tenant_id,a.id,j.target,j.expected_epoch,j.kind,j.input,true,'superseded'
        FROM added a JOIN mdm_assets.group_tasks j ON j.tenant_id=a.tenant_id AND j.id=$2::text::uuid")
        .bind(c.tenant.to_string()).bind(task.to_string()).bind(n).execute(&mut *tx).await?;
    assert_eq!(added.rows_affected(), n as u64);
    tx.commit().await?;
    sqlx::raw_sql("ANALYZE mdm_group.member_runs; ANALYZE mdm_assets.group_tasks")
        .execute(&c.operator)
        .await?;
    Ok(())
}

async fn io(c: &Context) -> Result<(i64, i64)> {
    sqlx::query_as("SELECT toast_blks_hit+tidx_blks_hit,toast_blks_read+tidx_blks_read FROM pg_statio_all_tables WHERE relid='mdm_group.member_runs'::regclass")
        .fetch_one(&c.operator).await.map_err(Into::into)
}
struct Lookup<'a> {
    c: &'a Context,
    build: &'a BuildRequest,
    group: Uuid,
    base: i64,
    covered: i64,
    authority: Value,
}
impl Lookup<'_> {
    async fn measure(
        &self,
        sample: &Sample<'_>,
        pool: &PgPool,
        sources: Value,
        version: &str,
        automatic: bool,
        expected: Option<Uuid>,
    ) -> Result<()> {
        let mut conn = pool.acquire().await?;
        sqlx::query("SELECT pg_stat_force_next_flush()")
            .execute(&mut *conn)
            .await?;
        let before = io(self.c).await?;
        let mut tx = sqlx::Acquire::begin(&mut *conn).await?;
        let tenant = self.c.tenant.to_string();
        sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
            .bind(&tenant)
            .execute(&mut *tx)
            .await?;
        let args = args![
            tenant,
            self.group,
            self.build.rule_version.as_deref(),
            version,
            self.base,
            sources,
            None::<i64>,
            automatic,
            self.covered,
            &self.authority,
            true
        ];
        let clock = crate::clock::monotonic();
        let start = clock.now();
        let got: Option<Uuid> = sqlx::query_scalar_with(REUSE, args.clone())
            .fetch_optional(&mut *tx)
            .await?;
        let us = clock.now().saturating_duration_since(start).as_micros();
        assert_eq!(got, expected, "{}", sample.name);
        sqlx::query("SELECT pg_stat_force_next_flush()")
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        let after = io(self.c).await?;
        if sample.long {
            let mut tx = begin(self.c, pool, false).await?;
            sample.query(&mut tx, "reuse", REUSE, args.clone()).await?;
            // Separate diagnostic replay. Local counters include both the sources and manual-selection conversions.
            sqlx::raw_sql("CREATE FUNCTION pg_temp.frozen_decode(value bytea, enc name) RETURNS text
              LANGUAGE plpgsql STABLE STRICT COST 1 AS $$ BEGIN
                PERFORM set_config('trial.calls',(current_setting('trial.calls')::bigint+1)::text,true),
                    set_config('trial.bytes',(current_setting('trial.bytes')::bigint+octet_length(value))::text,true);
                RETURN convert_from(value,enc); END $$;
              SET LOCAL trial.calls='0'; SET LOCAL trial.bytes='0'").execute(&mut *tx).await?;
            let replay = REUSE.replace("convert_from(b.input,", "pg_temp.frozen_decode(b.input,");
            assert_ne!(replay, REUSE);
            let plan: Value = sqlx::query_scalar_with(
                sqlx::AssertSqlSafe(format!("EXPLAIN (FORMAT JSON) {replay}")),
                args.clone(),
            )
            .fetch_one(&mut *tx)
            .await?;
            let probe: Option<Uuid> = sqlx::query_scalar_with(sqlx::AssertSqlSafe(replay), args)
                .fetch_optional(&mut *tx)
                .await?;
            assert_eq!(probe, got);
            let (calls,bytes):(i64,i64)=sqlx::query_as("SELECT current_setting('trial.calls')::bigint,current_setting('trial.bytes')::bigint").fetch_one(&mut *tx).await?;
            eprintln!(
                "frozen_reuse {}",
                json!({"sample":sample.name,"task":got,"query_us":us,"toast_hits":after.0-before.0,"toast_reads":after.1-before.1,"probe_calls":calls,"probe_bytes":bytes,"probe_plan":plan})
            );
            tx.rollback().await?;
        }
        Ok(())
    }
}

pub(super) async fn exercise(
    c: &Context,
    owners: &Owners,
    account: &Account,
    long: bool,
) -> Result<()> {
    let proof = c.authenticate(account).await?;
    // Empty static sources are valid production coordinates. Only the dependent
    // rule, its frozen build and the competing admissions need the service path.
    let mut tx = seed_transaction(c).await?;
    let ids:Vec<Uuid> = sqlx::query_scalar("WITH sources AS (
        INSERT INTO mdm_group.groups(tenant_id,id,kind,presentation,revision,member_version,member_count,asset_context)
        SELECT $1::uuid,md5('frozen-source:'||i)::uuid,'static',jsonb_build_object('name','source '||i,'description',''),1,0,0,'endpoint'
        FROM generate_series(1,$2::int) i RETURNING tenant_id,id)
        INSERT INTO mdm_group.source_state(tenant_id,group_id,definition_version,authority_version)
        SELECT tenant_id,id,1,0 FROM sources RETURNING group_id")
        .bind(c.tenant.to_string()).bind(if long {128} else {2}).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    let members: Vec<_> = ids
        .iter()
        .map(|id| json!({"kind":"group","groupId":id,"op":"member_of"}))
        .collect();
    let criteria = serde_json::from_value(
        json!({"selector":{"kind":"device"},"quantifier":"one","criteria":{"kind":"or","children":members}}),
    )?;
    let group = owners.create(c, &proof, Some(criteria)).await?;
    publish_initial(c, owners, group).await?;
    let cut = asset_inputs::cut(c).await?;
    let task = competing_starts(c, owners, &proof, group, &cut).await?;
    let (body,covered,authority,base):(Vec<u8>,i64,Value,i64)=sqlx::query_as("SELECT b.input,(j.input->>'covered_inputs')::bigint,j.input->'authority',g.calculation_revision
        FROM mdm_group.member_runs b JOIN mdm_assets.group_tasks j USING(tenant_id,id)
        JOIN mdm_group.groups g ON (g.tenant_id,g.id)=(b.tenant_id,b.group_id) WHERE b.tenant_id=$1::uuid AND b.id=$2")
        .bind(c.tenant.to_string()).bind(task).fetch_one(&c.operator).await?;
    let build: BuildRequest = serde_json::from_slice(&body)?;
    let n = if long { 2048 } else { 16 };
    history(c, task, n).await?;
    let (total,outside,narrow):(i64,i64,i64)=sqlx::query_as("SELECT count(*),count(pg_column_toast_chunk_id(b.input)),count(*) FILTER(WHERE b.rule_version IS NOT DISTINCT FROM $3 AND b.input_version=$4 AND b.base_calculation=$5 AND b.phase IN ('reading','diff','ready') AND j.failure IS NULL)
        FROM mdm_group.member_runs b JOIN mdm_assets.group_tasks j USING(tenant_id,id) WHERE b.tenant_id=$1::uuid AND b.group_id=$2")
        .bind(c.tenant.to_string()).bind(group).bind(&build.rule_version).bind(&build.input_version).bind(base).fetch_one(&c.operator).await?;
    assert_eq!(narrow, 1);
    if long {
        assert!(outside > 0, "expected on-disk TOAST");
    }
    eprintln!(
        "frozen_history {}",
        json!({"runs":total,"out_of_line":outside,"narrow_active":narrow,"sources":build.sources.len(),"active_bytes":body.len()})
    );
    let pool = c.inputs.pool(&c.profile, "mdm_inventory_runtime").await?;
    let lookup = Lookup {
        c,
        build: &build,
        group,
        base,
        covered,
        authority,
    };
    let exact = serde_json::to_value(&build.sources)?;
    let mut near = exact.clone();
    near[0]["coordinates"]["authorityVersion"] =
        json!(build.sources[0].coordinates.authority_version + 1);
    let other = asset_inputs::cut(c).await?.input_version();
    assert_ne!(other, build.input_version);
    for (name, source, version, hit) in [
        ("no_input", exact.clone(), other.as_str(), None),
        ("near_source", near, build.input_version.as_str(), None),
        (
            "active",
            exact.clone(),
            build.input_version.as_str(),
            Some(task),
        ),
    ] {
        lookup
            .measure(&Sample { name, long }, &pool, source, version, false, hit)
            .await?;
    }
    owners.settle(c, task).await?;
    let published = Lookup {
        base: base + 1,
        ..lookup
    };
    published
        .measure(
            &Sample {
                name: "published",
                long,
            },
            &pool,
            exact,
            &build.input_version,
            true,
            Some(task),
        )
        .await?;
    assert_eq!(
        group_delta::start(owners, c, &proof, group, &cut, true, 0).await?,
        task
    );
    Ok(())
}

async fn competing_starts(
    c: &Context,
    owners: &Owners,
    proof: &AuthorizedPrincipal,
    id: Uuid,
    cut: &AssetCut,
) -> Result<Uuid> {
    let ready = Notify::new();
    let release = Notify::new();
    let revision: i64 = sqlx::query_scalar(
        "SELECT revision FROM mdm_group.groups WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(c.tenant.to_string())
    .bind(id)
    .fetch_one(&c.operator)
    .await?;
    let start = group::GroupStart {
        id,
        task: Uuid::new_v4(),
        expected: revision as u64,
        asset_cut: cut.clone(),
        automatic: false,
        at: rss_contract::Timepoint::try_from(0)?,
        authority: vec![],
        patch: None,
    };
    let request = c.request(proof)?;
    let winner = group::transaction::run(
        &owners.storage.audit,
        &owners.storage.runtime,
        c.execution(),
        &request,
        (&owners.groups, Some(start), &ready, &release),
        |(groups, start, ready, release), tx| {
            Box::pin(async move {
                let task = groups
                    .start_group_job_in(tx, start.take().unwrap())
                    .await?
                    .task;
                ready.notify_one();
                release.notified().await;
                Ok(task)
            })
        },
    );
    let observer = async {
        // The winner still holds the same tenant/group advisory lock. Observe it
        // independently before the losing admission and release it afterwards.
        tokio::time::timeout(std::time::Duration::from_secs(6), ready.notified()).await?;
        let clock = crate::clock::monotonic();
        let start = clock.now();
        let held: bool =
            sqlx::query_scalar("SELECT NOT pg_try_advisory_xact_lock(hashtextextended($1,2387))")
                .bind(format!("group:{}:{id}", c.tenant))
                .fetch_one(&c.operator)
                .await?;
        let loser = group_delta::start(owners, c, proof, id, cut, false, 0).await;
        release.notify_one();
        assert!(held);
        assert!(loser.is_err(), "competing admission unexpectedly succeeded");
        Ok::<_, anyhow::Error>(clock.now().saturating_duration_since(start))
    };
    let clock = crate::clock::monotonic();
    let begin = clock.now();
    let (winner, observed) = tokio::join!(winner, observer);
    let winner = winner?;
    let held = observed?;
    eprintln!(
        "frozen_lock {}",
        json!({"trial":"controlled_contention","held_lower_us":held.as_micros(),"transaction_upper_us":clock.now().saturating_duration_since(begin).as_micros()})
    );
    assert_eq!(
        group_delta::start(owners, c, proof, id, cut, false, 0).await?,
        winner
    );
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM mdm_assets.group_tasks j JOIN mdm_group.member_runs b USING(tenant_id,id) WHERE j.tenant_id=$1::uuid AND j.target=$2 AND NOT j.completed").bind(c.tenant.to_string()).bind(id).fetch_one(&c.operator).await?;
    assert_eq!(count, 1);
    Ok(winner)
}
