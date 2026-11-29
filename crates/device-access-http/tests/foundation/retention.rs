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
    let request = json!({"database":inputs.database("da_observation_maintenance"),"installation":runtime.installation,"audit":runtime.audit,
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
    sqlx::raw_sql("CREATE FUNCTION public.reject_reclaim_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'audit fixture'; END $$;
        CREATE TRIGGER reject_reclaim BEFORE INSERT ON rss_audit.records FOR EACH ROW EXECUTE FUNCTION public.reject_reclaim_audit()").execute(&mut c).await?;
    anyhow::ensure!(run(&request).await.is_err());
    let rolled_back:bool=sqlx::query_scalar("SELECT NOT EXISTS(SELECT FROM rss_da.report_reclaims WHERE operation=$1) AND NOT EXISTS(SELECT FROM rss_observation.batches WHERE tenant_id=$2 AND scope=$3 AND raw IS NULL)")
        .bind(operation).bind(tenant).bind(&scope).fetch_one(&mut c).await?;
    anyhow::ensure!(rolled_back);
    sqlx::raw_sql("DROP TRIGGER reject_reclaim ON rss_audit.records; DROP FUNCTION public.reject_reclaim_audit()").execute(&mut c).await?;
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
    c.close().await?;
    Ok(())
}
