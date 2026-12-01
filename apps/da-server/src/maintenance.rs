//! Explicit operator account initialization and recovery through the Identity SDK.
use crate::{
    Error, Result,
    config::{self, Config, Database},
    host,
};

use rss_identity_core::{
    PrincipalId,
    account::{AccountKey, LoginKey, Password},
};

use rss_identity_postgres::Authority;

use rss_mdm_install_support::{StorageProfile, files::secret};

use rss_runtime::{DynManagedResource, LifecycleScope, ScopeExit, TotalDrainBudget};

use std::{path::PathBuf, sync::Arc};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub runtime_file: PathBuf,
    pub maintenance_database: Database,
    pub tenant: uuid::Uuid,
    pub principal: uuid::Uuid,
    pub login: String,
    pub password_file: PathBuf,
    pub operation_id: uuid::Uuid,
}
pub enum AccountOperation {
    Initialize,
    Recover,
    Authorize,
}
pub async fn account(input: Account, mode: AccountOperation) -> Result<()> {
    let config: Config = config::load(&input.runtime_file)?;

    let compiled = config.compile()?;

    if input.maintenance_database.user != "da_identity_maintenance"
        || !input.maintenance_database.same_database(&config.database)
        || !config
            .installation
            .tenants()?
            .iter()
            .any(|(t, _)| t.to_string() == input.tenant.to_string())
        || input.operation_id.is_nil()
    {
        return Err(Error::Configuration);
    }
    let mut scope = LifecycleScope::<(), Error, std::io::Error>::try_new(
        TotalDrainBudget::new(compiled.http.maintenance).map_err(|_| Error::Lifecycle)?,
        Arc::new(host::Timer),
    )
    .map_err(|_| Error::Lifecycle)?;

    let outcome=scope.drive(|mut startup| {Box::pin(async move {
  let cutoff=rss_request_context::Deadline::from_timeout(&host::Timer,compiled.identity.maintenance).map_err(|_| Error::Configuration)?;
  let runtime=host::runtime(&input.maintenance_database,&config.installation).await?;
startup.stage_resource(DynManagedResource::new_box(host::RuntimeResource(runtime.clone())));

  let kdf=compiled.identity.kdf.clone();
startup.stage_resource(DynManagedResource::new_box(host::Kdf(kdf.clone(), compiled.identity.drain)));

  let tenant=rss_request_context::TenantId::parse(&input.tenant.to_string()).map_err(|_|Error::Configuration)?;
  let binding=config.installation.execution(tenant)?;
  let authority=Authority::connect_maintenance(runtime,kdf.clone(),compiled.identity.authority.clone(),binding,cutoff).await.map_err(|_|Error::Identity)?;



  let key=AccountKey{tenant,principal:PrincipalId::parse(&input.principal.to_string()).map_err(|_|Error::Configuration)?};

  let password=||Password::new(secret(&input.password_file).map_err(|_|Error::Configuration)?.to_string()).map_err(|_|Error::Configuration);

  if matches!(mode,AccountOperation::Initialize) {authority.initialize(binding,key,LoginKey::parse(&input.login).map_err(|_|Error::Configuration)?,password()?,cutoff).await.map_err(|_|Error::Identity)?;
} else if matches!(mode,AccountOperation::Recover) {authority.recover_local_password(binding,key,password()?,cutoff).await.map_err(|_|Error::Identity)?;
startup.commit().finish();
return Ok(())}
  let identity=host::runtime(&config.identity_database,&config.installation).await?;
startup.stage_resource(DynManagedResource::new_box(host::RuntimeResource(identity.clone())));

  let authority=Authority::connect_runtime(identity,kdf,compiled.identity.authority.clone(),binding,Arc::new(rss_mdm_authorization_service::identity_management::IdentityManagementPolicy::new(StorageProfile::Da,&config.installation.instance.to_string()).map_err(|_|Error::Configuration)?),cutoff).await.map_err(|_|Error::Identity)?;

  let pool=sqlx::postgres::PgPoolOptions::new().max_connections(2).connect_with(config.database.options()?).await.map_err(|_|Error::Storage)?;
startup.stage_resource(DynManagedResource::new_box(host::Pool(pool.clone())));

  let transactions=host::runtime(&config.database,&config.installation).await?;
startup.stage_resource(DynManagedResource::new_box(host::RuntimeResource(transactions.clone())));

  let budget=rss_mdm_audit_integration::budget::AuditBudget::until(cutoff);

  let store=rss_mdm_audit_integration::AuditStore::with_budget(pool,config.audit.integrity()?,compiled.identity.write_budget.clone(),transactions,binding,&budget.control()).await.map_err(|_| Error::AdmissionAt("account Audit"))?;

  let audit=rss_mdm_audit_integration::RequestAudit::new(rss_mdm_audit_integration::Origin::Background, StorageProfile::Da,binding,"da_initialize",rss_mdm_audit_integration::AuditIntent::Management);

  let result=rss_mdm_authorization_service::initialization::initialize(StorageProfile::Da,&authority,&store,rss_mdm_authorization_service::initialization::Initialization{expected:rss_mdm_authorization_service::User{tenant_id:tenant.to_string(),instance_id:config.installation.instance.to_string(),principal_id:input.principal.to_string()},login:LoginKey::parse(&input.login).map_err(|_|Error::Configuration)?,password:password()?,operation_id:input.operation_id},&audit,cutoff).await;

  audit.finalize(result.as_ref().err().map(|_|rss_mdm_audit_integration::FailureReason::Transaction));

  result.map_err(|_| Error::AdmissionAt("authorization initialization"))?;
startup.commit().finish();
Ok(())
 })},std::future::pending()).await.map_err(|_|Error::Lifecycle)?;

    match outcome.exit() {
        ScopeExit::Completed(Err(e)) => Err(e.clone()),
        ScopeExit::Completed(Ok(())) if outcome.shutdown().as_ref().is_ok_and(|r| r.is_clean()) => {
            Ok(())
        }
        _ => Err(Error::Lifecycle),
    }
}
/// Asset reads and optional Platform SSO run in the Identity session transaction.
pub(crate) async fn identity_admission(config: &Config) -> Result<()> {
    use sqlx::Connection;
    let mut identity = sqlx::PgConnection::connect_with(&config.identity_database.options()?)
        .await
        .map_err(|_| Error::AdmissionAt("Identity login"))?;
    let admitted: bool = sqlx::query_scalar(
        "SELECT has_schema_privilege(current_user,'rss_da','USAGE')
            AND has_table_privilege(current_user,'identity_authority.sessions','INSERT')
            AND has_table_privilege(current_user,assets,'SELECT')
            AND (current_user::text=$1 OR (
                NOT has_any_column_privilege(current_user,assets,'INSERT,UPDATE,REFERENCES')
                AND NOT has_table_privilege(current_user,assets,'DELETE,TRUNCATE,TRIGGER,MAINTAIN')))
         FROM (SELECT 'rss_da.inventory_assets'::regclass AS assets) a")
        .bind(&config.inventory_database.user)
        .fetch_one(&mut identity).await.map_err(|_| Error::AdmissionAt("Identity runtime permissions"))?;
    if !admitted {
        return Err(Error::AdmissionAt("Identity runtime permissions"));
    }
    use rss_mdm_device_access_runtime::installation::{TaskAccess, verify_task_access};
    verify_task_access(&mut identity, TaskAccess::Management)
        .await
        .map_err(|_| Error::AdmissionAt("DA management task grants"))?;
    if config.platform_sso.is_some() {
        rss_mdm_device_access_postgres::platform_sso::verify_runtime(&mut identity)
            .await
            .map_err(|_| Error::AdmissionAt("Platform SSO permissions"))?;
    }
    identity.close().await.map_err(|_| Error::Storage)
}
/// Assemble without binding network listeners;
// teardown uses the same resource owner as serving.
pub async fn diagnose(config: Config) -> Result<()> {
    host::validate_tls(&config)?;
    let compiled = config.compile()?;
    let mut scope = LifecycleScope::<(), Error, std::io::Error>::try_new(
        TotalDrainBudget::new(compiled.http.maintenance).map_err(|_| Error::Lifecycle)?,
        Arc::new(host::Timer),
    )
    .map_err(|_| Error::Lifecycle)?;

    let outcome = scope
        .drive(
            |mut startup| {
                Box::pin(async move {
                    let cutoff = rss_request_context::Deadline::from_timeout(
                        &host::Timer,
                        compiled.identity.startup,
                    )
                    .map_err(|_| Error::Configuration)?;
                    tokio::time::timeout_at(
                        cutoff.instant().into(),
                        host::assemble(&config, &compiled, cutoff, |r| startup.stage_resource(r)),
                    )
                    .await
                    .map_err(|_| Error::Lifecycle)??;

                    tokio::time::timeout_at(cutoff.instant().into(), async {
                        use sqlx::Connection;
                        let mut c = sqlx::PgConnection::connect_with(&config.database.options()?)
                            .await
                            .map_err(|_| Error::Storage)?;
                        rss_mdm_device_access_runtime::installation::verify_standalone_access(
                            &mut c,
                            config.audit.ledger(),
                        )
                        .await
                        .map_err(|_| Error::AdmissionAt("deployed Access permissions"))?;
                        c.close().await.map_err(|_| Error::Storage)?;
                        identity_admission(&config).await
                    })
                    .await
                    .map_err(|_| Error::Lifecycle)??;
                    startup.commit().finish();

                    Ok(())
                })
            },
            std::future::pending(),
        )
        .await
        .map_err(|_| Error::Lifecycle)?;

    match outcome.exit() {
        ScopeExit::Completed(Err(e)) => Err(e.clone()),
        ScopeExit::Completed(Ok(())) if outcome.shutdown().as_ref().is_ok_and(|r| r.is_clean()) => {
            Ok(())
        }
        _ => Err(Error::Lifecycle),
    }
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalAccount {
    pub tenant: uuid::Uuid,
    pub principal: uuid::Uuid,
    pub login: String,
    pub password_file: PathBuf,
}
/// Verify an existing account and its exact installed authorization;
// never initialize or recover it.
pub async fn verify_account(config: &Config, input: &OriginalAccount) -> Result<()> {
    let ledger = config.audit.ledger();
    let identity_database = config.identity_database.clone();

    let database = config.database.clone();

    let installation = config.installation.clone();
    let compiled = config.compile()?;

    let input = input.clone();

    let mut scope = LifecycleScope::<(), Error, std::io::Error>::try_new(
        TotalDrainBudget::new(compiled.http.maintenance).map_err(|_| Error::Lifecycle)?,
        Arc::new(host::Timer),
    )
    .map_err(|_| Error::Lifecycle)?;

    let outcome=scope.drive(|mut startup| {Box::pin(async move {
 let cutoff=rss_request_context::Deadline::from_timeout(&host::Timer,compiled.identity.maintenance).map_err(|_|Error::Configuration)?;
 let runtime=tokio::time::timeout_at(cutoff.instant().into(), host::runtime(&identity_database,&installation)).await.map_err(|_|Error::Storage)??;

 startup.stage_resource(DynManagedResource::new_box(host::RuntimeResource(runtime.clone())));

 let kdf=compiled.identity.kdf.clone();

 startup.stage_resource(DynManagedResource::new_box(host::Kdf(kdf.clone(), compiled.identity.drain)));

 let binding=installation.execution(rss_request_context::TenantId::parse(&input.tenant.to_string()).map_err(|_|Error::Configuration)?)?;
 let result=tokio::time::timeout_at(cutoff.instant().into(), async {
  let authority=Authority::connect_runtime(runtime.clone(),kdf.clone(),compiled.identity.authority.clone(),binding,Arc::new(rss_mdm_authorization_service::identity_management::IdentityManagementPolicy::new(StorageProfile::Da,&installation.instance.to_string()).map_err(|_|Error::Configuration)?),cutoff).await.map_err(|_|Error::Identity)?;

  let user=rss_mdm_authorization_service::User{instance_id:installation.instance.to_string(),tenant_id:input.tenant.to_string(),principal_id:input.principal.to_string()};

  let verified=rss_mdm_authorization_service::initialization::verify_local(&authority,binding,user,LoginKey::parse(&input.login).map_err(|_|Error::Configuration)?,Password::new(secret(&input.password_file).map_err(|_|Error::Configuration)?.to_string()).map_err(|_|Error::Configuration)?,cutoff).await.map_err(|_| Error::AdmissionAt("original account authentication"))?;

  use sqlx::Connection;

  let mut c=sqlx::PgConnection::connect_with(&database.options()?).await.map_err(|_|Error::Storage)?;

  let result=async {
   rss_mdm_device_access_runtime::installation::verify_standalone_access(&mut c,ledger).await.map_err(|_| Error::AdmissionAt("restored Access permissions"))?;
   let mut tx=c.begin().await.map_err(|_|Error::Storage)?;

   let remaining=cutoff.remaining(rss_request_context::Clock::now(&host::Timer)).ok_or(Error::Storage)?;
   let milliseconds=remaining.as_millis().clamp(1,i32::MAX as u128).to_string();
   sqlx::query("SELECT set_config('rss.tenant_id',$1,true),set_config('statement_timeout',$2,true),set_config('lock_timeout',$2,true)").bind(input.tenant.to_string()).bind(milliseconds).execute(&mut *tx).await.map_err(|_|Error::Storage)?;

   let rules=rss_mdm_authorization_service::snapshot_on(StorageProfile::Da,&mut tx,&input.tenant.to_string(),&installation.instance.to_string()).await.map_err(|_| Error::AdmissionAt("original authorization"))?;

   let allowed=rules.rules.iter().filter_map(|r|r.value.as_ref()).any(|r|matches!(&r.subject,rss_mdm_authorization_service::Subject::User{user} if user==verified.user())&&r.grants.iter().any(|g|g.operation==rss_mdm_authorization_service::Permission::AuthorizationWrite&&g.scope==rss_mdm_authorization_service::Scope::Tenant));

   tx.rollback().await.map_err(|_|Error::Storage)?;
if allowed{Ok(())}else{Err(Error::Admission)}
  }.await;

  let close=c.close().await.map_err(|_|Error::Storage);
result.and(close)
 }).await.unwrap_or(Err(Error::Storage));

 result?;
startup.commit().finish();
Ok(())
 })},std::future::pending()).await.map_err(|_|Error::Lifecycle)?;

    match outcome.exit() {
        ScopeExit::Completed(Err(e)) => Err(e.clone()),
        ScopeExit::Completed(Ok(())) if outcome.shutdown().as_ref().is_ok_and(|r| r.is_clean()) => {
            Ok(())
        }
        _ => Err(Error::Lifecycle),
    }
}
