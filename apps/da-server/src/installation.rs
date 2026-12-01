//! Standalone installation consumes capability-owned SQL and the existing resumable executor.
use crate::{
    Error, Result,
    config::{Audit, Database, Installation},
};

use rss_mdm_device_access_runtime::installation as owner;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub database: Database,
    pub installation: Installation,
    pub audit: Audit,
}
pub fn composition(i: &Installation, ledger: bool) -> Result<owner::Standalone> {
    i.validate()?;

    Ok(owner::Standalone {
        product: owner::Composition {
            instance: i.instance,
            management_tenant: i.management_tenant,
        },
        target: i.target,
        lineage: i.lineage,
        tenants: i.tenants()?,
        ledger,
    })
}
pub async fn install(input: Input) -> Result<()> {
    if input.database.user != "da_owner" {
        return Err(Error::Configuration);
    }
    let host = composition(&input.installation, input.audit.ledger())?;

    let binding = host.binding().map_err(|_| Error::Configuration)?;

    rss_mdm_install_support::install(
        &input.database.options()?,
        &binding,
        &owner::standalone_units(input.audit.ledger()),
        &host,
    )
    .await
    .map_err(|_| Error::Storage)
}
pub fn describe() -> serde_json::Value {
    serde_json::json!({"product":"da","version":env!("CARGO_PKG_VERSION"),"plain":rss_mdm_install_support::manifest(&owner::standalone_units(false)),"ledger":rss_mdm_install_support::manifest(&owner::standalone_units(true))})
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseInput {
    pub administrator: Database,
    pub runtime_file: std::path::PathBuf,
    pub passwords: std::collections::BTreeMap<String, std::path::PathBuf>,
}
/// Prepare installation-owned accounts and grant the runtime connections their capabilities.
pub async fn prepare_database(input: DatabaseInput) -> Result<()> {
    use rss_mdm_install_support::files::secret;
    use sqlx::Connection;
    use std::collections::BTreeMap;

    let runtime: crate::config::Config = crate::config::load(&input.runtime_file)?;
    runtime.installation.validate()?;
    if !input.administrator.same_database(&runtime.database)
        || !runtime.database.same_database(&runtime.identity_database)
        || !runtime.database.same_database(&runtime.inventory_database)
    {
        return Err(Error::Configuration);
    }
    let fixed = [
        "da_owner",
        "da_identity_maintenance",
        "da_identity_provisioning",
    ];
    if input.passwords.len() != fixed.len() {
        return Err(Error::Configuration);
    }
    let mut secrets = BTreeMap::new();
    for role in fixed {
        let path = input.passwords.get(role).ok_or(Error::Configuration)?;
        secrets.insert(role, secret(path).map_err(|_| Error::Configuration)?);
    }
    let mut grants = BTreeMap::new();
    for (role, db) in [
        ("da_access", &runtime.database),
        ("da_identity_runtime", &runtime.identity_database),
        ("da_report_projection", &runtime.inventory_database),
    ] {
        let user = db.user.as_str();
        if user.is_empty() || user.len() > 63 || user.contains('\0') || fixed.contains(&user) {
            return Err(Error::Configuration);
        }
        let password = secret(&db.password_file).map_err(|_| Error::Configuration)?;
        if let Some(previous) = secrets.insert(user, password.clone())
            && *previous != *password
        {
            return Err(Error::Configuration);
        }
        grants.insert(role, user);
    }
    let encoded = zeroize::Zeroizing::new(
        serde_json::to_string(
            &secrets
                .iter()
                .map(|(k, v)| (*k, v.as_str()))
                .collect::<BTreeMap<_, _>>(),
        )
        .map_err(|_| Error::Configuration)?,
    );
    let mut c = sqlx::PgConnection::connect_with(&input.administrator.options()?)
        .await
        .map_err(|_| Error::Storage)?;
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    sqlx::query("SELECT pg_advisory_xact_lock(3094)")
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Storage)?;
    let marker = format!("rss-da:{}", runtime.installation.instance);
    let old: Option<Option<String>> = sqlx::query_scalar(
        "SELECT shobj_description(oid,'pg_authid') FROM pg_roles WHERE rolname='da_owner'",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| Error::Storage)?;
    if let Some(old) = old {
        if old.as_deref() != Some(&marker) {
            return Err(Error::Admission);
        }
        let prepared: bool = sqlx::query_scalar("SELECT NOT EXISTS (
            SELECT FROM jsonb_each_text($1::jsonb) g(capability,login)
            LEFT JOIN pg_roles r ON r.rolname=g.login WHERE r.oid IS NULL OR NOT r.rolcanlogin
            OR NOT pg_has_role(r.oid,g.capability,'USAGE') OR NOT has_database_privilege(r.oid,current_database(),'CONNECT'))")
            .bind(serde_json::to_string(&grants).map_err(|_|Error::Configuration)?)
            .fetch_one(&mut *tx).await.map_err(|_|Error::Storage)?;
        if !prepared {
            return Err(Error::Admission);
        }
    } else {
        let empty: bool = sqlx::query_scalar("SELECT NOT EXISTS(SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT IN('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%' AND c.relkind IN('r','p','v','m','S','f'))")
            .fetch_one(&mut *tx).await.map_err(|_| Error::Storage)?;
        if !empty {
            return Err(Error::Admission);
        }
        sqlx::raw_sql(owner::ROLES_SQL)
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Storage)?;
        sqlx::query("SELECT set_config('rss.da.marker',$1,true),set_config('rss.da.passwords',$2,true),set_config('rss.da.grants',$3,true)")
            .bind(marker).bind(encoded.as_str()).bind(serde_json::to_string(&grants).map_err(|_|Error::Configuration)?)
            .execute(&mut *tx).await.map_err(|_|Error::Storage)?;
        sqlx::raw_sql(r#"
            CREATE ROLE rss_tmsg_relay NOLOGIN NOSUPERUSER NOBYPASSRLS;
            CREATE ROLE mdm_audit_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
            CREATE ROLE mdm_ledger_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
            GRANT rss_tmsg_relay,mdm_audit_owner,mdm_ledger_owner,da_identity_runtime,da_identity_maintenance,da_identity_provisioning TO da_owner;
            DO $prepare$
            DECLARE login text; capability text; password text;
            BEGIN
                EXECUTE format('COMMENT ON ROLE da_owner IS %L',current_setting('rss.da.marker'));
                EXECUTE format('GRANT CREATE ON DATABASE %I TO da_owner,mdm_audit_owner,mdm_ledger_owner',current_database());
                EXECUTE format('REVOKE CONNECT ON DATABASE %I FROM PUBLIC',current_database());
                FOR login IN SELECT DISTINCT value FROM jsonb_each_text(current_setting('rss.da.grants')::jsonb) LOOP
                    EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION',login);
                END LOOP;
                FOR capability,login IN SELECT key,value FROM jsonb_each_text(current_setting('rss.da.grants')::jsonb) LOOP
                    EXECUTE format('GRANT %I TO %I WITH INHERIT TRUE, SET FALSE',capability,login);
                END LOOP;
                FOR login,password IN SELECT key,value FROM jsonb_each_text(current_setting('rss.da.passwords')::jsonb) LOOP
                    EXECUTE format('ALTER ROLE %I LOGIN PASSWORD %L',login,password);
                    EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I',current_database(),login);
                END LOOP;
            END $prepare$;
        "#).execute(&mut *tx).await.map_err(|_| Error::Storage)?;
    }
    tx.commit().await.map_err(|_| Error::Storage)?;
    c.close().await.map_err(|_| Error::Storage)
}
