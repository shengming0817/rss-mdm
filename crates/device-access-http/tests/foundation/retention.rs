//! Exercise the actual single-page maintenance entry point against the sealed cold backup.
use super::*;
use rss_da_app::{config, reclaim};
use serde_json::{Value, json};
use sqlx::Connection;

/// Hold a fixture-only catalog lock and observe the actual worker release its database wait.
pub(super) async fn bounded_retirement(c: &Context) -> Result<()> {
    let mut held = c.operator.begin().await?;
    sqlx::query("LOCK TABLE rss_da.report_retirements IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *held)
        .await?;
    let (pid,start):(i32,String)=tokio::time::timeout(Duration::from_secs(20),async {
        loop {
            if let Some(row)=sqlx::query_as("SELECT pid,query_start::text FROM pg_stat_activity WHERE usename=$1 AND wait_event_type='Lock' AND query LIKE '%retire_drained_report()%' LIMIT 1").bind(&c.inputs.database("da_report_projection").user)
                .fetch_optional(&c.operator).await? {return Ok::<_,sqlx::Error>(row)}
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }).await??;
    tokio::time::timeout(Duration::from_secs(5),async {
        loop {
            let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE pid=$1 AND query_start::text=$2 AND wait_event_type='Lock')").bind(pid).bind(&start).fetch_one(&c.operator).await?;
            if !waiting{return Ok::<_,sqlx::Error>(())}
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }).await??;
    held.rollback().await?;
    Ok(())
}
pub(super) async fn verify(
    inputs: &Inputs,
    administrator: &config::Database,
    runtime: &config::Config,
    expected: &recovery::Expected,
    backup: Uuid,
    manifest: &str,
) -> Result<Value> {
    let mut c = sqlx::PgConnection::connect_with(&administrator.options()?).await?;
    let tenant = runtime.installation.tenant;
    let device = expected.revoked.device.into_uuid();
    let (epoch,scope):(Uuid,String)=sqlx::query_as("SELECT r.registration_epoch,s.scope FROM rss_da.report_retirements r
        JOIN rss_observation.streams s ON s.tenant_id=r.tenant_id AND s.object_id=r.device::text||':'||r.kind
         AND s.registration_id=r.registration_epoch::text WHERE r.tenant_id=$1 AND r.device=$2 AND r.kind='status' AND s.retired")
        .bind(tenant).bind(device).fetch_one(&mut c).await?;
    let operation = Uuid::new_v4();
    let request = json!({"database":inputs.database("da_observation_maintenance"),"audit_database":inputs.database("da_access"),"installation":runtime.installation,"audit":runtime.audit,
        "tenant":tenant,"device":device,"registration_epoch":epoch,"kind":"status","operation_id":operation,"backup_id":backup,
        "backup_manifest_sha256":manifest,"page":1,"page_size":1});
    async fn run(value: &Value) -> rss_da_app::Result<Value> {
        reclaim::page(serde_json::from_value(value.clone()).expect("valid fixture request")).await
    }
    use rss_da_app::Error;
    // Keep the provider window open while the two product clocks have both expired.
    let clocks:(i64,i64,i64)=sqlx::query_as("SELECT closed_at,delivered_at,history_seconds FROM rss_da.report_retirements WHERE tenant_id=$1 AND device=$2 AND kind='status'")
        .bind(tenant).bind(device).fetch_one(&mut c).await?;
    let update_clocks = "UPDATE rss_da.report_retirements SET closed_at=$3,delivered_at=$4 WHERE tenant_id=$1 AND device=$2 AND kind='status'";
    let expired = clocks.0.min(clocks.1) - clocks.2 - 1;
    sqlx::query(update_clocks)
        .bind(tenant)
        .bind(device)
        .bind(expired)
        .bind(expired)
        .execute(&mut c)
        .await?;
    anyhow::ensure!(matches!(run(&request).await, Err(Error::ReportWindow)));
    sqlx::query("UPDATE rss_observation.batches SET received_at=received_at-90001 WHERE tenant_id=$1 AND scope=$2")
        .bind(tenant).bind(&scope).execute(&mut c).await?;
    for (closed, delivered) in [(clocks.0, expired), (expired, clocks.1)] {
        sqlx::query(update_clocks)
            .bind(tenant)
            .bind(device)
            .bind(closed)
            .bind(delivered)
            .execute(&mut c)
            .await?;
        anyhow::ensure!(matches!(run(&request).await, Err(Error::ReportWindow)));
    }
    sqlx::query(update_clocks)
        .bind(tenant)
        .bind(device)
        .bind(expired)
        .bind(expired)
        .execute(&mut c)
        .await?;
    for (key, value) in [
        ("tenant", json!(runtime.installation.management_tenant)),
        ("device", json!(expected.active.device)),
        ("registration_epoch", json!(Uuid::new_v4())),
        ("backup_id", json!(Uuid::new_v4())),
        ("backup_manifest_sha256", json!("0".repeat(64))),
        ("page", json!(2)),
        ("page_size", json!(1025)),
    ] {
        let mut denied = request.clone();
        denied[key] = value;
        let error = run(&denied)
            .await
            .expect_err("invalid coordinates accepted");
        let correct = match key {
            "page" => matches!(error, Error::ReportConflict),
            "backup_id" | "backup_manifest_sha256" => {
                matches!(error, Error::ReportCoverage)
            }
            _ => matches!(error, Error::Configuration),
        };
        anyhow::ensure!(correct, "unexpected error for {key}: {error:?}");
    }
    let checkpoint:i64=sqlx::query_scalar("SELECT position FROM rss_projection.checkpoints WHERE tenant_id=$1 AND projection_id='da-inventory'").bind(tenant).fetch_one(&mut c).await?;
    let update_checkpoint = "UPDATE rss_projection.checkpoints SET position=$2 WHERE tenant_id=$1 AND projection_id='da-inventory'";
    let final_position: i64 = sqlx::query_scalar("SELECT max(log_position) FROM rss_observation.batches WHERE tenant_id=$1 AND scope=$2 AND applicable")
        .bind(tenant).bind(&scope).fetch_one(&mut c).await?;
    anyhow::ensure!(final_position > 1 && checkpoint >= final_position);
    for position in [None, Some(final_position - 1)] {
        sqlx::query(update_checkpoint)
            .bind(tenant)
            .bind(position)
            .execute(&mut c)
            .await?;
        anyhow::ensure!(matches!(run(&request).await, Err(Error::ReportCoverage)));
    }
    let untouched: bool = sqlx::query_scalar("SELECT NOT EXISTS(SELECT FROM rss_observation.batches WHERE tenant_id=$1 AND scope=$2 AND raw IS NULL)
        AND NOT EXISTS(SELECT FROM rss_da.report_reclaim_pages WHERE tenant_id=$1 AND operation=$3)
        AND NOT EXISTS(SELECT FROM rss_audit.records WHERE tenant_id=$1 AND source_id='da.business'
        AND event_id='e-'||encode(sha256(convert_to('report-reclaim:'||$3::uuid||':1','UTF8')),'hex'))")
        .bind(tenant).bind(&scope).bind(operation).fetch_one(&mut c).await?;
    anyhow::ensure!(untouched);
    sqlx::query(update_checkpoint)
        .bind(tenant)
        .bind(checkpoint)
        .execute(&mut c)
        .await?;
    let through: i64 = sqlx::query_scalar(
        "SELECT through_position FROM rss_da.report_backups WHERE tenant_id=$1 AND backup=$2",
    )
    .bind(tenant)
    .bind(backup)
    .fetch_one(&mut c)
    .await?;
    sqlx::query(
        "UPDATE rss_da.report_backups SET through_position=0 WHERE tenant_id=$1 AND backup=$2",
    )
    .bind(tenant)
    .bind(backup)
    .execute(&mut c)
    .await?;
    anyhow::ensure!(run(&request).await.is_err(), "incomplete baseline");
    sqlx::query(
        "UPDATE rss_da.report_backups SET through_position=$3 WHERE tenant_id=$1 AND backup=$2",
    )
    .bind(tenant)
    .bind(backup)
    .bind(through)
    .execute(&mut c)
    .await?;
    let writer_config: config::Database =
        serde_json::from_value(request["audit_database"].clone())?;
    let issuer_config: config::Database = serde_json::from_value(request["database"].clone())?;
    let mut writer = sqlx::PgConnection::connect_with(&writer_config.options()?).await?;
    let mut issuer = sqlx::PgConnection::connect_with(&issuer_config.options()?).await?;
    let separated:bool=sqlx::query_scalar("SELECT NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname IN ('rss_audit','rss_ledger','rss_observation') AND has_function_privilege('da_observation_maintenance',p.oid,'EXECUTE'))
        AND NOT has_function_privilege('da_access','rss_da.approve_report_page(uuid,uuid,text,jsonb,bytea,integer)','EXECUTE')
        AND NOT has_function_privilege('da_report_projection','rss_observation.retire(text,numeric)','EXECUTE')
        AND NOT has_column_privilege('da_report_projection','rss_da.report_retirements','retired_at','UPDATE')
        AND NOT has_function_privilege('da_access','rss_observation.reclaim(text,bigint,bigint,numeric,integer)','EXECUTE')").fetch_one(&mut c).await?;
    anyhow::ensure!(separated);
    for independent_approval in [false, true] {
        let mut tx = writer.begin().await?;
        sqlx::query("SELECT set_config('rss.tenant_id',$1,true),set_config('rss.execution_epoch',$2,true),
            set_config('rss.storage_target',encode($3,'hex'),true),set_config('rss.storage_lineage',encode($4,'hex'),true)")
            .bind(tenant.to_string()).bind(runtime.installation.epoch.to_string()).bind(runtime.installation.target.as_slice()).bind(runtime.installation.lineage.as_slice()).execute(&mut *tx).await?;
        let xid: String = sqlx::query_scalar("SELECT pg_current_xact_id()::text")
            .fetch_one(&mut *tx)
            .await?;
        if independent_approval {
            sqlx::query("SELECT rss_da.approve_report_page($1,$2,$3,$4,NULL,NULL)")
                .bind(tenant)
                .bind(operation)
                .bind(xid)
                .bind(json!([
                    tenant,
                    runtime.installation.instance,
                    operation,
                    backup,
                    manifest,
                    device,
                    epoch,
                    "status",
                    1,
                    1
                ]))
                .execute(&mut issuer)
                .await?;
        }
        let released = sqlx::query_scalar::<_, Value>(
            "SELECT rss_da.reclaim_report_page($1,$2,$3,$4,$5,$6,$7,'status',1,1)",
        )
        .bind(tenant)
        .bind(runtime.installation.instance)
        .bind(operation)
        .bind(backup)
        .bind(manifest)
        .bind(device)
        .bind(epoch)
        .fetch_one(&mut *tx)
        .await;
        let failure = if independent_approval {
            anyhow::ensure!(released?["new"] == true);
            tx.commit()
                .await
                .expect_err("no independently witnessed Audit fact")
        } else {
            let err = released.expect_err("no independent approval");
            tx.rollback().await?;
            err
        };
        anyhow::ensure!(
            failure
                .as_database_error()
                .and_then(|e| e.code())
                .as_deref()
                == Some("DA001"),
            "{failure}"
        );
    }
    writer.close().await?;
    issuer.close().await?;
    // Perturb only the stored page in this fixture. Its canonical Audit fact still describes the original page.
    sqlx::raw_sql("CREATE FUNCTION public.change_fixture_receipt() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.receipt=NEW.receipt||jsonb_build_object('reclaimed',-1); RETURN NEW; END $$;
        CREATE TRIGGER change_fixture_receipt BEFORE INSERT ON rss_da.report_reclaim_pages FOR EACH ROW EXECUTE FUNCTION public.change_fixture_receipt()").execute(&mut c).await?;
    anyhow::ensure!(run(&request).await.is_err());
    sqlx::raw_sql("DROP TRIGGER change_fixture_receipt ON rss_da.report_reclaim_pages; DROP FUNCTION public.change_fixture_receipt()").execute(&mut c).await?;
    let mut lock = c.begin().await?;
    sqlx::query("LOCK TABLE rss_da.report_reclaim_approvals IN SHARE MODE")
        .execute(&mut *lock)
        .await?;
    let bounded = tokio::time::timeout(Duration::from_secs(8), run(&request)).await?;
    anyhow::ensure!(matches!(bounded, Err(Error::Storage)));
    lock.rollback().await?;
    let rolled_back:bool=sqlx::query_scalar("SELECT NOT EXISTS(SELECT FROM rss_da.report_reclaims WHERE operation=$1) AND NOT EXISTS(SELECT FROM rss_observation.batches WHERE tenant_id=$2 AND scope=$3 AND raw IS NULL)")
        .bind(operation).bind(tenant).bind(&scope).fetch_one(&mut c).await?;
    anyhow::ensure!(rolled_back);
    let mut resumed = request;
    for page in 1..=1000 {
        resumed["page"] = json!(page);
        let receipt = run(&resumed).await?;
        anyhow::ensure!(
            receipt["reclaimed"] == 1
                && receipt["scanned"] == 1
                && receipt["releasedBytes"].as_i64().unwrap_or(0) > 0
        );
        anyhow::ensure!(
            run(&resumed).await? == receipt,
            "lost response changed the receipt"
        );
        if receipt["complete"] == true {
            break;
        }
    }
    let (done,pages,audits):(bool,i64,i64)=sqlx::query_as("SELECT j.complete,j.pages,
      (SELECT count(*) FROM rss_da.report_reclaim_pages p JOIN rss_audit.records a ON a.tenant_id=p.tenant_id AND a.source_id='da.business'
       AND a.event_id='e-'||encode(sha256(convert_to(p.audit_key,'UTF8')),'hex') WHERE p.operation=j.operation AND p.tenant_id=j.tenant_id)
      FROM rss_da.report_reclaims j WHERE j.tenant_id=$1 AND j.operation=$2").bind(tenant).bind(operation).fetch_one(&mut c).await?;
    anyhow::ensure!(done && pages > 1 && pages == audits);
    let safe: bool = sqlx::query_scalar(
        "SELECT bool_and((scope=$2)=(raw IS NULL)) FROM rss_observation.batches WHERE tenant_id=$1",
    )
    .bind(tenant)
    .bind(scope)
    .fetch_one(&mut c)
    .await?;
    anyhow::ensure!(safe);
    // Keep an unfinished operation in the next cold backup. Its original writer approvals are disposable.
    resumed["operation_id"] = json!(Uuid::new_v4());
    resumed["page"] = json!(1);
    let first = run(&resumed).await?;
    anyhow::ensure!(first["complete"] == false);
    resumed["page"] = json!(2);
    c.close().await?;
    Ok(resumed)
}
