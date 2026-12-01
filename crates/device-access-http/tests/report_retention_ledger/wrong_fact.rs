//! A legitimate inspection fact with this page's receipt cannot settle a reclaim.
use super::*;
use rss_mdm_audit_integration::{
    AuditIntent, AuditStore, Fact, Origin, RequestAudit, budget::AuditBudget,
};

pub(super) async fn reject(
    inputs: &Inputs,
    req: &reclaim::Request,
    admin: &sqlx::PgPool,
    actor: &str,
    action: &'static str,
) -> Result<()> {
    let binding = req
        .installation
        .execution(rss_request_context::TenantId::parse(
            &req.tenant.to_string(),
        )?)?;
    let runtime = rss_da_app::host::runtime(&req.audit_database, &req.installation).await?;
    let reader = inputs.database("da_access").pool().await?;
    let issuer = inputs.database("da_observation_maintenance").pool().await?;
    let budget = AuditBudget::new(Duration::from_secs(20));
    let store = AuditStore::new(
        reader.clone(),
        req.audit.integrity()?,
        runtime.clone(),
        binding,
        &budget.control(),
    )
    .await?;
    let context = RequestAudit::new(
        Origin::Background,
        rss_mdm_install_support::StorageProfile::Da,
        binding,
        action,
        AuditIntent::Management,
    );
    context.identify_service(actor);
    context.target_device(&rss_mdm_agent_wire::DeviceId::parse(
        &req.device.to_string(),
    )?);
    context.operation(req.operation_id, action, AuditIntent::Management);
    let coordinates = json!([
        req.tenant,
        req.installation.instance,
        req.operation_id,
        req.backup_id,
        req.backup_manifest_sha256,
        req.device,
        req.registration_epoch,
        "status",
        1,
        1
    ]);
    let attempt = store.write(
        binding, &budget.source_control(), (req, &issuer, &context, &coordinates, &store),
        |(req, issuer, context, coordinates, store), tx| {
            Box::pin(async move {
                let xid: String = tx.with_connection(|c| Box::pin(async move {
                    Ok::<_,anyhow::Error>(sqlx::query_scalar("SELECT pg_current_xact_id()::text").fetch_one(c).await?)
                })).await?;
                sqlx::query("SELECT rss_da.approve_report_page($1,$2,$3,$4,NULL,NULL)")
                    .bind(req.tenant).bind(req.operation_id).bind(&xid).bind(*coordinates)
                    .execute(*issuer).await?;
                let page: Value = tx.with_connection_context(req, |req, c| Box::pin(async move {
                    let page = sqlx::query_scalar("SELECT rss_da.reclaim_report_page($1,$2,$3,$4,$5,$6,$7,'status',1,1)")
                        .bind(req.tenant).bind(req.installation.instance).bind(req.operation_id)
                        .bind(req.backup_id).bind(&req.backup_manifest_sha256).bind(req.device)
                        .bind(req.registration_epoch).fetch_one(c).await?;
                    Ok::<_,anyhow::Error>(page)
                })).await?;
                ensure!(page["new"] == true && page["receipt"]["reclaimed"] == 1);
                let key = format!("report-reclaim:{}:1", req.operation_id);
                let fact = Fact::observation(context, &key, 200, "success", None)?
                    .with_details(page["receipt"].clone())?;
                let prepared = store.stage_fact(tx, &fact).await?;
                let digest = sha2::Sha256::digest(prepared.canonical_bytes());
                sqlx::query("SELECT rss_da.approve_report_page($1,$2,$3,$4,$5,$6)")
                    .bind(req.tenant).bind(req.operation_id).bind(xid).bind(*coordinates)
                    .bind(digest.as_slice()).bind(i32::try_from(fact.payload_len())?).execute(*issuer).await?;
                Ok::<_,anyhow::Error>(())
            })
        },
    ).await;
    // The callback and Audit append succeeded. The deferred constraint rejected settlement.
    let failure = attempt.fold(|()| None, Some, Some, Some, Some, Some);
    ensure!(matches!(
        failure,
        Some(rss_mdm_audit_integration::TransactionError::Storage(_))
    ));
    let untouched: bool = sqlx::query_scalar(
        "SELECT (SELECT count(raw) FROM rss_observation.batches WHERE tenant_id=$1)=2
      AND NOT EXISTS(SELECT FROM rss_da.report_reclaims WHERE tenant_id=$1)
      AND NOT EXISTS(SELECT FROM rss_audit.records WHERE tenant_id=$1)
      AND NOT EXISTS(SELECT FROM rss_ledger.entries WHERE tenant_id=$1)",
    )
    .bind(req.tenant)
    .fetch_one(admin)
    .await?;
    ensure!(untouched);
    runtime.close().await;
    reader.close().await;
    issuer.close().await;
    Ok(())
}
