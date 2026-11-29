//! Exercise the actual single-page maintenance entry point against the sealed cold backup.
use super::*;
use rss_da_app::{config, reclaim};
use serde_json::{Value, json};
use sqlx::Connection;

pub(super) async fn verify(
    inputs: &Inputs,
    administrator: &config::Database,
    runtime: &config::Config,
    expected: &recovery::Expected,
    backup: Uuid,
    manifest: &str,
) -> Result<()> {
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
    async fn run(value: &Value) -> Result<Value> {
        Ok(reclaim::page(serde_json::from_value(value.clone())?).await?)
    }
    anyhow::ensure!(
        run(&request).await.is_err(),
        "product retention window still open"
    );
    // Advance both product clocks and the provider retry/safety age only in this disposable fixture.
    sqlx::query("UPDATE rss_da.report_retirements SET closed_at=closed_at-history_seconds-1, delivered_at=delivered_at-history_seconds-1 WHERE tenant_id=$1 AND device=$2 AND kind='status'")
        .bind(tenant).bind(device).execute(&mut c).await?;
    sqlx::query("UPDATE rss_observation.batches SET received_at=received_at-90001 WHERE tenant_id=$1 AND scope=$2")
        .bind(tenant).bind(&scope).execute(&mut c).await?;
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
        anyhow::ensure!(run(&denied).await.is_err(), "unexpected release for {key}");
    }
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
        AND NOT has_function_privilege('da_access','rss_da.approve_report_page(uuid,uuid,text,jsonb,bytea)','EXECUTE')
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
            sqlx::query("SELECT rss_da.approve_report_page($1,$2,$3,$4,NULL)")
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
    if runtime.audit.ledger() {
        let linked:i64=sqlx::query_scalar("SELECT count(*) FROM rss_da.report_reclaim_pages p
            JOIN rss_audit.records a ON a.tenant_id=p.tenant_id AND a.source_id='da.business' AND a.event_id='e-'||encode(sha256(convert_to(p.audit_key,'UTF8')),'hex')
            JOIN rss_ledger.entries e ON (e.tenant_id,e.chain_id,e.seq)=(a.tenant_id,'rss.audit.v1',a.ledger_sequence)
            AND e.record_id='v1:'||a.source_id||':'||a.event_id AND e.payload=a.canonical WHERE p.tenant_id=$1 AND p.operation=$2")
            .bind(tenant).bind(operation).fetch_one(&mut c).await?;
        anyhow::ensure!(linked == pages);
    }
    let safe: bool = sqlx::query_scalar(
        "SELECT bool_and((scope=$2)=(raw IS NULL)) FROM rss_observation.batches WHERE tenant_id=$1",
    )
    .bind(tenant)
    .bind(scope)
    .fetch_one(&mut c)
    .await?;
    anyhow::ensure!(safe);
    c.close().await?;
    Ok(())
}
