//! One-time restricted role preparation, owned by the deployment operator.
//! ref: PostgreSQL CREATE ROLE/CREATE DATABASE; sqlx 0.9.0 src/sql_str.rs.
use super::{Error, Result, install::Input};
use sqlx::Connection;
use std::collections::BTreeMap;

/// Maintenance runs alongside admitted runtime load. Reserve the telemetry/installer slot,
/// the S3 listener/scan pool and both publication pools at their actual configured limits.
pub(crate) async fn connection_budget(connection: &mut sqlx::PgConnection) -> Result<u32> {
    let available: i32 = sqlx::query_scalar(
        "SELECT current_setting('max_connections')::int \
         - current_setting('superuser_reserved_connections')::int \
         - current_setting('reserved_connections')::int - $1::int",
    )
    .bind(
        (1 + super::providers::reconcile::SCAN_CONNECTIONS
            + 2 * super::content_storage::PUBLISH_POOL_LIMIT) as i32,
    )
    .fetch_one(connection)
    .await
    .map_err(|_| Error::Storage)?;
    u32::try_from(available).map_err(|_| Error::Input)
}

/// Verify the effective memberships of the configured logins, including on install re-entry.
pub(super) async fn verify_logins(
    c: &mut sqlx::PgConnection,
    input: &super::install::DatabaseInput,
) -> Result<()> {
    let (groups, logins): (Vec<_>, Vec<_>) = input
        .grants()
        .into_iter()
        .map(|(group, login)| (group, login.user.as_str()))
        .unzip();
    let missing: Option<String> = sqlx::query_scalar(
        "SELECT g.capability FROM unnest($1::text[],$2::text[]) g(capability,login)
         LEFT JOIN pg_roles l ON l.rolname=g.login LEFT JOIN pg_roles r ON r.rolname=g.capability
         WHERE l.rolcanlogin IS NOT TRUE OR pg_has_role(l.oid,r.oid,'USAGE') IS NOT TRUE
            OR has_database_privilege(l.oid,current_database(),'CONNECT') IS NOT TRUE LIMIT 1",
    )
    .bind(groups)
    .bind(logins)
    .fetch_optional(c)
    .await
    .map_err(|_| Error::Storage)?;
    if let Some(capability) = missing {
        tracing::error!(target: "rss_mdm_app::storage_diagnostic", %capability, "installed login is missing an assigned capability");
        return Err(Error::Conflict);
    }
    Ok(())
}

const ROLE_BOOTSTRAP: &[&str] = &[
    "CREATE ROLE mdm_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION; CREATE ROLE mdm_api NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION; CREATE ROLE mdm_access NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;",
    include_str!("../../schema/business-roles.sql"),
    include_str!("../../../../crates/device-access-runtime/schema/roles.sql"),
    include_str!("../../schema/software-publication-roles.sql"),
    include_str!("../../schema/commands-roles.sql"),
    include_str!("../../schema/identity-roles.sql"),
    include_str!("../../schema/audit-roles.sql"),
    include_str!("../../schema/webhook-roles.sql"),
    "CREATE ROLE mdm_group_owner NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION; GRANT rss_tmsg_relay TO mdm_group_owner; GRANT CREATE ON SCHEMA public TO mdm_owner,mdm_group_owner;",
];

/// All bootstrap statements use literal, unquoted names after CREATE ROLE.
pub(super) fn reserved_role(name: &str) -> bool {
    ROLE_BOOTSTRAP.iter().any(|sql| {
        sql.split("CREATE ROLE ")
            .skip(1)
            .any(|statement| statement.split_ascii_whitespace().next() == Some(name))
    })
}

const PREPARE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);
pub(super) async fn available_connections(input: &Input) -> Result<u32> {
    tokio::time::timeout(PREPARE_TIMEOUT, async {
        let options = input
            .database
            .administrator
            .options()
            .map_err(|_| Error::Input)?;
        let mut connection = sqlx::PgConnection::connect_with(&options)
            .await
            .map_err(|_| Error::Storage)?;
        let names: Vec<_> = input
            .database
            .grants()
            .iter()
            .map(|(_, login)| login.user.clone())
            .collect();
        let occupied: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_roles WHERE rolname::text=ANY($1))")
                .bind(names)
                .fetch_one(&mut connection)
                .await
                .map_err(|_| Error::Storage)?;
        if occupied {
            return Err(Error::Conflict);
        }
        let budget = connection_budget(&mut connection).await?;
        connection.close().await.map_err(|_| Error::Storage)?;
        Ok(budget)
    })
    .await
    .map_err(|_| Error::Storage)?
}
pub(super) async fn prepare(input: &Input, instance: uuid::Uuid) -> Result<()> {
    tokio::time::timeout(PREPARE_TIMEOUT, prepare_inner(input, instance))
        .await
        .map_err(|_| Error::Storage)?
}
async fn prepare_inner(input: &Input, instance: uuid::Uuid) -> Result<()> {
    let admin = &input.database.administrator;
    let tag = format!("rss-mdm-installation:{instance}");
    let mut passwords = BTreeMap::new();
    for (role, _) in input.database.password_inputs()? {
        passwords.insert(
            role,
            crate::config::secret(&input.database(role)?.password_file)
                .map_err(|_| Error::Corrupt)?,
        );
    }
    let secrets =
        zeroize::Zeroizing::new(serde_json::to_string(&passwords).map_err(|_| Error::Input)?);
    let mut c = sqlx::PgConnection::connect_with(&admin.options().map_err(|_| Error::Input)?)
        .await
        .map_err(|_| Error::Storage)?;
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    sqlx::query("SELECT pg_advisory_xact_lock(2823,2),set_config('rss.installation.identity',$1,true),set_config('rss.installation.roles',$2,true)")
        .bind(&tag).bind(secrets.as_str()).execute(&mut *tx).await.map_err(|_|Error::Storage)?;
    sqlx::raw_sql(r#"DO $prepare$
DECLARE tag text := current_setting('rss.installation.identity'); actual text;
BEGIN
 SELECT shobj_description(oid,'pg_authid') INTO actual FROM pg_roles WHERE rolname='mdm_owner';
 IF FOUND THEN
  IF actual IS DISTINCT FROM tag||':reserved' AND actual IS DISTINCT FROM tag||':ready' THEN
   RAISE EXCEPTION 'installation role ownership mismatch';
  END IF;
 ELSE
  CREATE ROLE mdm_owner LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
  EXECUTE format('ALTER ROLE mdm_owner PASSWORD %L',current_setting('rss.installation.roles')::jsonb->>'mdm_owner');
  EXECUTE format('COMMENT ON ROLE mdm_owner IS %L',tag||':reserved');
 END IF;
END $prepare$;"#).execute(&mut *tx).await.map_err(|_|Error::Conflict)?;
    tx.commit().await.map_err(|_| Error::Storage)?;
    let owner: Option<String> =
        sqlx::query_scalar("SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname=$1")
            .bind(&input.database.name)
            .fetch_optional(&mut c)
            .await
            .map_err(|_| Error::Storage)?;
    if let Some(owner) = owner {
        if owner != "mdm_owner" {
            return Err(Error::Conflict);
        }
    } else {
        // CREATE DATABASE cannot use a bind parameter or run inside a transaction. Only the
        // checked ASCII identifier is interpolated; all credentials remain bind parameters.
        let name = identifier(&input.database.name)?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE {name} OWNER mdm_owner TEMPLATE template0"
        )))
        .execute(&mut c)
        .await
        .map_err(|_| Error::Storage)?;
    }
    c.close().await.map_err(|_| Error::Storage)?;
    prepare_roles(input, &tag, &secrets).await
}
async fn prepare_roles(input: &Input, tag: &str, secrets: &str) -> Result<()> {
    let admin = &input.database.administrator;
    let mut target = admin.clone();
    target.name = input.database.name.clone();
    let mut c = sqlx::PgConnection::connect_with(&target.options().map_err(|_| Error::Input)?)
        .await
        .map_err(|_| Error::Storage)?;
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    sqlx::query("SELECT pg_advisory_xact_lock(2823,2),set_config('rss.installation.identity',$1,true),set_config('rss.installation.roles',$2,true)")
        .bind(tag).bind(secrets).execute(&mut *tx).await.map_err(|_|Error::Storage)?;
    let marker: Option<String> = sqlx::query_scalar(
        "SELECT shobj_description(oid,'pg_authid') FROM pg_roles WHERE rolname='mdm_owner'",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| Error::Storage)?;
    if marker.as_deref() == Some(format!("{tag}:reserved").as_str()) {
        for &sql in ROLE_BOOTSTRAP {
            sqlx::raw_sql(sql)
                .execute(&mut *tx)
                .await
                .map_err(|_| Error::Storage)?;
        }
        // These roles are new installation-owned logins. CREATE and all grants share the
        // reservation transaction, so an existing unrelated role is never adopted or altered.
        let grants: BTreeMap<_, _> = input
            .database
            .grants()
            .into_iter()
            .map(|(role, login)| (role, login.user.as_str()))
            .collect();
        sqlx::query("SELECT set_config('rss.installation.grants',$1,true)")
            .bind(serde_json::to_string(&grants).map_err(|_| Error::Input)?)
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Storage)?;
        sqlx::raw_sql(r#"GRANT rss_tmsg_relay TO da_owner;
DO $profiles$
DECLARE role_name text; secret text; entry record;
BEGIN
 EXECUTE format('REVOKE CONNECT ON DATABASE %I FROM PUBLIC',current_database());
 FOR role_name IN SELECT DISTINCT value FROM jsonb_each_text(current_setting('rss.installation.grants')::jsonb) LOOP
  EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION',role_name);
  EXECUTE format('ALTER ROLE %I SET default_transaction_isolation TO %L',role_name,'read committed');
 END LOOP;
 FOR entry IN SELECT key,value FROM jsonb_each_text(current_setting('rss.installation.grants')::jsonb) LOOP
  EXECUTE format('GRANT %I TO %I',entry.key,entry.value);
 END LOOP;
 FOR role_name,secret IN SELECT key,value FROM jsonb_each_text(current_setting('rss.installation.roles')::jsonb) LOOP
  EXECUTE format('ALTER ROLE %I LOGIN PASSWORD %L',role_name,secret);
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I',current_database(),role_name);
 END LOOP;
 EXECUTE format('GRANT CREATE ON DATABASE %I TO mdm_owner,mdm_audit_owner,mdm_ledger_owner,mdm_group_owner,da_owner',current_database());
 EXECUTE format('COMMENT ON ROLE mdm_owner IS %L',current_setting('rss.installation.identity')||':ready');
END $profiles$;"#).execute(&mut *tx).await.map_err(|error| {
            let code = error.as_database_error().and_then(|e|e.code());
            tracing::error!(target: "rss_mdm_app::storage_diagnostic", sqlstate=code.as_deref(), "installation role creation failed");
            match code.as_deref() { Some("42710") => Error::Conflict, Some("42939") => Error::Input, _ => Error::Storage }
        })?;
    } else if marker.as_deref() != Some(format!("{tag}:ready").as_str()) {
        return Err(Error::Conflict);
    }
    tx.commit().await.map_err(|_| Error::Storage)?;
    c.close().await.map_err(|_| Error::Storage)?;
    Ok(())
}
fn identifier(name: &str) -> Result<String> {
    if name.is_empty()
        || name.len() > 63
        || !name.as_bytes()[0].is_ascii_lowercase()
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(Error::Input);
    }
    Ok(format!("\"{name}\""))
}

#[cfg(test)]
#[path = "../../tests/setup/postgres.rs"]
mod tests;
