//! Populate two genuine provider receipts, then supply the covered product prefix.
use super::*;
use rss_observation::{
    Access, Authority, Epoch, Id, LifecycleGrant, ObservationStore as _, Policy, Registration,
    Scope, VerifiedBatch,
};
use rss_request_context::{Deadline, TenantId};

struct Clock;
impl rss_observation::Clock for Clock {
    fn now(&self) -> std::time::Instant {
        rss_request_context::Clock::now(&rss_mdm_audit_integration::budget::RuntimeTimer)
    }
}
struct Producer(Scope);
impl Authority for Producer {
    fn authorize(&self, access: Access<'_>) -> Result<(), rss_observation::Error> {
        if matches!(access, Access::Activate{scope}|Access::Submit{scope,..} if scope==&self.0) {
            Ok(())
        } else {
            Err(rss_observation::ErrorKind::Unauthorized.into())
        }
    }
}
pub(super) async fn covered(
    inputs: &Inputs,
    req: &reclaim::Request,
    db: &sqlx::PgPool,
) -> Result<()> {
    let tenant = TenantId::parse(&req.tenant.to_string())?;
    let scope = Scope::new(
        tenant,
        Id::new(format!("{}:status", req.device))?,
        Registration::new(req.registration_epoch.to_string())?,
        Id::new(req.installation.instance.to_string())?,
        Id::new("status")?,
        Epoch::new(req.registration_epoch.to_string())?,
    );
    let auth = Producer(scope.clone());
    let deadline = || Deadline::at(rss_observation::Clock::now(&Clock) + Duration::from_secs(30));
    let store = rss_observation_postgres::PgStore::new(
        inputs.database("da_report_projection").pool().await?,
        Clock,
        deadline(),
    )
    .await?;
    store
        .activate(
            &LifecycleGrant::verify(&auth, scope.clone())?,
            None,
            &Policy::new(1, 1, 1)?,
            deadline(),
        )
        .await?;
    for sequence in 1..=2 {
        let batch = rss_mdm_device_access_postgres::reports::inventory::observation_batch(
            "status",
            sequence,
            1,
            json!({"sequence":sequence}),
        )?;
        store
            .receive(
                &VerifiedBatch::verify(&auth, scope.clone(), batch)?,
                deadline(),
            )
            .await?;
    }
    store.close(deadline()).await?;
    let mut tx = db.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(req.tenant.to_string())
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT rss_observation.retire($1,1)")
        .bind(scope.encode()?)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO rss_da.report_retirements(tenant_id,device,registration_epoch,kind,stream_revision,closed_at,final_sequence,history_seconds,delivered_at,delivered_sequence,retired_at) VALUES($1,$2,$3,'status',1,1,2,1,1,2,1)")
        .bind(req.tenant).bind(req.device).bind(req.registration_epoch).execute(&mut *tx).await?;
    let definition = sha2::Sha256::digest(
        rss_mdm_device_access_postgres::reports::inventory::INSTALL_SQL.as_bytes(),
    );
    sqlx::query("INSERT INTO rss_projection.checkpoints(tenant_id,source_id,projection_id,generation,position,replay,definition_identity) VALUES($1,'da.observation.v1','da-inventory','da-report-assets-v1',2,false,$2)")
        .bind(req.tenant).bind(definition.as_slice()).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO rss_da.report_backups(tenant_id,backup,manifest,installation,target,lineage,storage_epoch,definition,through_position) VALUES($1,$2,$3,$4,$5,$6,1,$7,2)")
        .bind(req.tenant).bind(req.backup_id).bind(&req.backup_manifest_sha256).bind(req.installation.instance)
        .bind(req.installation.target.as_slice()).bind(req.installation.lineage.as_slice()).bind(definition.as_slice()).execute(&mut *tx).await?;
    tx.commit().await?;
    // Allow the genuine provider retry and safety windows to expire.
    tokio::time::sleep(Duration::from_secs(2)).await;
    Ok(())
}
