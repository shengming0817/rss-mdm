//! One bounded report-maintenance page with an independently held operator credential.
use crate::{
    Error, Result,
    config::{Audit, Database, Installation},
};
use rss_mdm_audit_integration::{AuditIntent, Fact, Origin, RequestAudit, StorageProfile, budget};
use serde::Deserialize;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub database: Database,
    pub installation: Installation,
    pub audit: Audit,
    pub tenant: Uuid,
    pub device: Uuid,
    pub registration_epoch: Uuid,
    pub kind: String,
    pub operation_id: Uuid,
    pub backup_id: Uuid,
    pub backup_manifest_sha256: String,
    pub page: i64,
    pub page_size: i32,
}

pub async fn page(request: Request) -> Result<serde_json::Value> {
    if request.database.user != "da_observation_maintenance"
        || request.operation_id.is_nil()
        || request.backup_id.is_nil()
        || request.page < 1
        || !(1..=1024).contains(&request.page_size)
        || !matches!(request.kind.as_str(), "status" | "application")
        || request.backup_manifest_sha256.len() != 64
        || !request
            .backup_manifest_sha256
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(Error::Configuration);
    }
    request.installation.validate()?;
    let tenant = rss_request_context::TenantId::parse(&request.tenant.to_string())
        .map_err(|_| Error::Configuration)?;
    let binding = request.installation.execution(tenant)?;
    let device = rss_mdm_agent_wire::DeviceId::parse(&request.device.to_string())
        .map_err(|_| Error::Configuration)?;
    let timeout = std::time::Duration::from_secs(30);
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(timeout)
        .connect_with(request.database.options()?)
        .await
        .map_err(|_| Error::Storage)?;
    let result=async {
        let clock=budget::AuditBudget::new(timeout);
        let audit=rss_audit_postgres::PgAudit::new(pool.clone(), request.audit.integrity()?,budget::write_budget(1).map_err(|_|Error::Configuration)?,&clock.control())
            .await.map_err(|_|Error::Admission)?;
        let mut tx=pool.begin().await.map_err(|_|Error::Storage)?;
        sqlx::raw_sql("SET TRANSACTION ISOLATION LEVEL READ COMMITTED; SET LOCAL statement_timeout='30s'; SET LOCAL lock_timeout='5s'")
            .execute(&mut *tx).await.map_err(|_|Error::Storage)?;
        let admitted:bool=sqlx::query_scalar(
            "SELECT current_user=session_user AND current_user='da_observation_maintenance' AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
             AND NOT EXISTS(SELECT FROM pg_auth_members WHERE member=r.oid OR roleid=r.oid)
             AND NOT EXISTS(SELECT FROM pg_proc p WHERE p.pronamespace='rss_observation'::regnamespace AND has_function_privilege(current_user,p.oid,'EXECUTE'))
             AND NOT EXISTS(SELECT FROM pg_class c WHERE c.relnamespace IN ('rss_da'::regnamespace,'rss_projection'::regnamespace,'rss_observation'::regnamespace)
              AND c.relkind='r' AND (has_any_column_privilege(current_user,c.oid,'UPDATE,INSERT') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))
             AND (to_regnamespace('rss_ledger') IS NOT NULL)=$1 FROM pg_roles r WHERE rolname=current_user")
            .bind(request.audit.ledger()).fetch_one(&mut *tx).await.map_err(|_|Error::Storage)?;
        if !admitted {return Err(Error::Admission)}
        sqlx::query("SELECT set_config('rss.tenant_id',$1,true),set_config('rss.storage_target',$2,true),set_config('rss.storage_lineage',$3,true),set_config('rss.execution_epoch',$4,true)")
            .bind(tenant.to_string()).bind(Uuid::from_bytes(binding.storage().target()).simple().to_string())
            .bind(Uuid::from_bytes(binding.storage().lineage()).simple().to_string()).bind(binding.epoch().get().to_string())
            .execute(&mut *tx).await.map_err(|_|Error::Storage)?;
        let receipt:serde_json::Value=sqlx::query_scalar("SELECT rss_da.reclaim_report_page($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)")
            .bind(request.tenant).bind(request.installation.instance).bind(request.operation_id).bind(request.backup_id)
            .bind(&request.backup_manifest_sha256).bind(request.device).bind(request.registration_epoch).bind(&request.kind)
            .bind(request.page).bind(request.page_size).fetch_one(&mut *tx).await.map_err(|_|Error::Admission)?;
        let context=RequestAudit::new(Origin::Background,StorageProfile::Da,binding,"report.history.reclaim",AuditIntent::Management);
        context.identify_service("da_observation_maintenance");
        context.target_device(&device);
        context.operation(request.operation_id,"report.history.reclaim",AuditIntent::Management);
        let key=format!("report-reclaim:{}:{}",request.operation_id,request.page);
        let time=rss_contract::Timepoint::try_from(receipt["recordedAt"].as_i64().ok_or(Error::Storage)?).map_err(|_|Error::Storage)?;
        let fact=Fact::observation(&context,&key,200,"success",None).and_then(|fact|fact.with_details(receipt.clone()))
            .and_then(|fact|fact.event(time)).map_err(|_|Error::Storage)?;
        let record=rss_audit_core::prepare(fact,time).map_err(|_|Error::Storage)?;
        audit.append_in_transaction(&mut tx,&record,&clock.control()).await.map_err(|_|Error::Storage)?;
        tx.commit().await.map_err(|_|Error::Unknown)?;
        Ok(receipt)
    }.await;
    pool.close().await;
    result
}
