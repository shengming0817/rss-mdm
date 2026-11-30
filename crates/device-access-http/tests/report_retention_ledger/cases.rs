use super::*;
use anyhow::ensure;
use rss_da_app::{config, reclaim};
use rss_mdm_install_support::{
    StorageProfile,
    maintenance::{archive, journal::Journal},
};
use serde_json::{Value, json};
use sha2::Digest;
use sqlx::Connection;
use std::time::Duration;
#[path = "seed.rs"]
mod seed;
#[path = "wrong_fact.rs"]
mod wrong_fact;

async fn checkpoint(req: &reclaim::Request, db: &config::Database) -> Result<Value> {
    let heads = rss_mdm_audit_integration::backup::verify_operator(
        StorageProfile::Da,
        req.audit.integrity()?,
        Some("da-foundation"),
        &[req.tenant.to_string()],
        &db.options()?,
        &rss_mdm_audit_integration::budget::AuditBudget::new(Duration::from_secs(30)),
        rss_ledger_postgres::ReadLimit::new(16, 1048576)?,
    )
    .await?;
    Ok(serde_json::to_value(&heads[0])?)
}
fn request(inputs: &Inputs, management: Uuid, tenant: Uuid) -> Value {
    json!({"database":inputs.database("da_observation_maintenance"),"audit_database":inputs.database("da_access"),
        "audit":{"mode":"ledger","key_id":"da-foundation","key_file":inputs.directory.join("da-audit-ledger.key")},
        "installation":{"instance":inputs.installation.instance_id,"target":inputs.installation.target,"lineage":inputs.installation.lineage,
          "tenant":tenant,"management_tenant":management,"epoch":1},
        "tenant":tenant,"device":Uuid::new_v4(),"registration_epoch":Uuid::new_v4(),"kind":"status","operation_id":Uuid::new_v4(),
        "backup_id":Uuid::new_v4(),"backup_manifest_sha256":"a".repeat(64),"page":1,"page_size":1})
}
#[tokio::test]
#[ignore = "T2: PostgreSQL Ledger page settlement and cold archive recovery"]
async fn audited_pages_survive_cold_restore() -> Result<()> {
    let inputs: Inputs = serde_json::from_slice(&std::fs::read(std::env::var("RSS_MDM_T2_ENV")?)?)?;
    let tenant = Uuid::new_v4();
    let management = Uuid::new_v4();
    let host = installation::host(
        &inputs,
        rss_request_context::TenantId::parse(&tenant.to_string())?,
        management,
        true,
    )?;
    rss_mdm_install_support::install(
        &inputs.database("da_owner").options()?,
        &host.binding()?,
        &rss_mdm_device_access_runtime::installation::standalone_units(true),
        &host,
    )
    .await?;
    let mut page = request(&inputs, management, tenant);
    let req: reclaim::Request = serde_json::from_value(page.clone())?;
    let db = inputs.database("postgres").pool().await?;
    seed::covered(&inputs, &req, &db).await?;
    for (actor, action) in [
        ("da_observation_maintenance", "report.history.inspect"),
        ("da_report_projection", "report.history.reclaim"),
    ] {
        wrong_fact::reject(&inputs, &req, &db, actor, action).await?;
    }
    let first = reclaim::page(serde_json::from_value(page.clone())?).await?;
    ensure!(first["complete"] == false && first["reclaimed"] == 1);
    let linked:bool=sqlx::query_scalar("SELECT p.xmin=a.xmin AND a.xmin=e.xmin AND a.canonical=e.payload
        FROM rss_da.report_reclaim_pages p JOIN rss_audit.records a ON a.tenant_id=p.tenant_id AND a.source_id='da.business'
        AND a.event_id='e-'||encode(sha256(convert_to(p.audit_key,'UTF8')),'hex')
        JOIN rss_ledger.entries e ON (e.tenant_id,e.chain_id,e.seq)=(a.tenant_id,'rss.audit.v1',a.ledger_sequence)
        AND e.record_id='v1:'||a.source_id||':'||a.event_id WHERE p.operation=$1 AND p.page=1")
        .bind(req.operation_id).fetch_one(&db).await?;
    ensure!(linked);
    db.close().await;
    let mut admin: config::Database =
        serde_json::from_value(serde_json::to_value(inputs.database("postgres"))?)?;
    let expected = checkpoint(&req, &admin).await?;
    ensure!(expected["verifiedRecords"] == 1);
    let journal = Journal::open(
        &inputs
            .directory
            .join(format!("ledger-reclaim-{}", Uuid::new_v4())),
    )?;
    archive::capture(&journal, &admin.archive()?).await?;
    // Restore into an empty fixture database. The source remains available for comparison.
    let mut cluster =
        sqlx::PgConnection::connect_with(&admin.options()?.database("postgres")).await?;
    let name = format!("t2_reclaim_{}", Uuid::new_v4().simple());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut cluster)
        .await?;
    admin.name.clone_from(&name);
    let result = async {
        archive::restore_database(&journal, &admin.archive()?).await?;
        ensure!(checkpoint(&req, &admin).await? == expected);
        for role in ["database", "audit_database"] {
            page[role]["name"] = json!(name);
        }
        ensure!(reclaim::page(serde_json::from_value(page.clone())?).await? == first);
        page["page"] = json!(2);
        let last = reclaim::page(serde_json::from_value(page)?).await?;
        ensure!(last["complete"] == true && last["reclaimed"] == 1);
        ensure!(checkpoint(&req, &admin).await?["verifiedRecords"] == 2);
        Ok(())
    }
    .await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP DATABASE {name}")))
        .execute(&mut cluster)
        .await?;
    result
}
