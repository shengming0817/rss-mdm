//! One audited page requires a separate approval for the exact PostgreSQL writer transaction.
use crate::{
    Error, Result,
    config::{Audit, Database, Installation},
};
use rss_mdm_audit_integration::{
    AuditIntent, AuditStore, Fact, Origin, RequestAudit, StorageProfile, TransactionError, budget,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, postgres::PgPoolOptions};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub database: Database,
    pub audit_database: Database,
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
impl Request {
    fn coordinates(&self) -> Value {
        json!([
            self.tenant,
            self.installation.instance,
            self.operation_id,
            self.backup_id,
            self.backup_manifest_sha256,
            self.device,
            self.registration_epoch,
            self.kind,
            self.page,
            self.page_size
        ])
    }
    async fn approve(
        &self,
        issuer: &PgPool,
        xid: &str,
        witness: Option<(&[u8], i32)>,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        let mut tx = issuer.begin().await.map_err(database)?;
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(Error::Storage);
        }
        let millis = remaining.as_millis().clamp(1, i32::MAX as u128).to_string();
        sqlx::query(
            "SELECT set_config('statement_timeout',$1,true),set_config('lock_timeout',$2,true)",
        )
        .bind(millis)
        .bind(remaining.as_millis().clamp(1, 2000).to_string())
        .execute(&mut *tx)
        .await
        .map_err(database)?;
        sqlx::query("SELECT rss_da.approve_report_page($1,$2,$3,$4,$5,$6)")
            .bind(self.tenant)
            .bind(self.operation_id)
            .bind(xid)
            .bind(self.coordinates())
            .bind(witness.map(|(digest, _)| digest))
            .bind(witness.map(|(_, size)| size))
            .execute(&mut *tx)
            .await
            .map_err(database)?;
        tx.commit().await.map_err(database)
    }
}
fn database(e: sqlx::Error) -> Error {
    match e.as_database_error().and_then(|e| e.code()).as_deref() {
        Some("DA001" | "42501" | "PZ001") => Error::Admission,
        Some("DA002") => Error::ReportWindow,
        Some("DA003" | "23505") => Error::ReportConflict,
        Some("DA005") => Error::Configuration,
        Some("DA004") => Error::ReportCoverage,
        _ => Error::Storage,
    }
}
impl From<rss_mdm_audit_integration::Error> for Error {
    fn from(_: rss_mdm_audit_integration::Error) -> Self {
        Self::Storage
    }
}
fn rejected(e: TransactionError<Error>) -> Error {
    match e {
        TransactionError::Operation(error) => error,
        _ => Error::Storage,
    }
}
pub async fn page(request: Request) -> Result<Value> {
    if request.database.user != "da_observation_maintenance"
        || request.audit_database.user != "da_access"
        || !request.database.same_database(&request.audit_database)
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
    let issuer = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(timeout)
        .connect_with(request.database.options()?)
        .await
        .map_err(database)?;
    let reader = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(timeout)
        .connect_with(request.audit_database.options()?)
        .await
        .map_err(database)?;
    let runtime = crate::host::runtime(&request.audit_database, &request.installation).await?;
    let result = async {
        let admitted: bool = sqlx::query_scalar(include_str!("reclaim-admission.sql"))
            .bind(request.audit.ledger())
            .fetch_one(&issuer)
            .await
            .map_err(database)?;
        if !admitted {
            return Err(Error::Admission);
        }
        let deadline = tokio::time::Instant::now()+timeout;
        let clock = budget::AuditBudget::new(timeout);
        let store = AuditStore::new(reader.clone(), request.audit.integrity()?, runtime.clone(), binding, &clock.control()).await?;
        let context = RequestAudit::new(Origin::Background, StorageProfile::Da, binding, "report.history.reclaim", AuditIntent::Management);
        context.identify_service("da_observation_maintenance");
        context.target_device(&device);
        context.operation(request.operation_id, "report.history.reclaim", AuditIntent::Management);
        store.write(binding, &clock.source_control(), (&request, &issuer, &store, &context,deadline), |(req,issuer,store,context,deadline),tx| {
            Box::pin(async move {
                let xid = tx.with_connection(|c| Box::pin(async move {
                    if !rss_mdm_device_access_runtime::installation::report_triggers_admitted(c).await.map_err(database)? {
                        return Err(Error::Admission);
                    }
                    sqlx::query_scalar::<_, String>("SELECT pg_current_xact_id()::text")
                        .fetch_one(c).await.map_err(database)
                })).await?;
                req.approve(issuer, &xid, None,*deadline).await?;
                let result: Value = tx.with_connection_context(req, |req,c| Box::pin(async move {
                    sqlx::query_scalar("SELECT rss_da.reclaim_report_page($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)")
                        .bind(req.tenant).bind(req.installation.instance).bind(req.operation_id).bind(req.backup_id)
                        .bind(&req.backup_manifest_sha256).bind(req.device).bind(req.registration_epoch).bind(&req.kind)
                        .bind(req.page).bind(req.page_size).fetch_one(c).await.map_err(database)
                })).await?;
                let receipt = result.get("receipt").ok_or(Error::Storage)?;
                if result["new"].as_bool().ok_or(Error::Storage)? {
                    let key = format!("report-reclaim:{}:{}", req.operation_id, req.page);
                    let fact = Fact::observation(context, &key, 200, "success", None)
                        .and_then(|fact| fact.with_details(receipt.clone())).map_err(|_| Error::Storage)?;
                    let staged = store.stage_fact(tx, &fact).await?;
                    let digest = Sha256::digest(staged.canonical_bytes());
                    req.approve(issuer, &xid, Some((&digest, i32::try_from(fact.payload_len()).map_err(|_|Error::Storage)?)),*deadline).await?;
                }
                Ok(receipt.clone())
            })
        }).await.fold(Ok, |e| Err(rejected(e)), |e| Err(rejected(e)), |_| Err(Error::Unknown), |_| Err(Error::Unknown), |e| Err(rejected(e)))
    }.await;
    runtime.close().await;
    reader.close().await;
    issuer.close().await;
    result
}
