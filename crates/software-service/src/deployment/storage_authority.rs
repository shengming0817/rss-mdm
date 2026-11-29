//! Owner-specific trusted authorization and fencing functions.
//! Function bodies use installation SQL directly; no deparser or schema snapshot is involved.
/// Reject a missing or altered privileged kernel before exposing this capability.
pub async fn verify_authority(connection: &mut sqlx::PgConnection) -> Result<(), sqlx::Error> {
    let recovery_key = crate::deployment::INSTALL_SQL
        .split_once("CREATE FUNCTION mdm_software_deployment.recovery_key(")
        .expect("recovery key")
        .1
        .split("$$")
        .nth(1)
        .expect("recovery key body");
    let rejected: Option<String> = sqlx::query_scalar(include_str!("authority-admission.sql"))
        .bind(recovery_key)
        .fetch_optional(connection)
        .await?;
    if let Some(signature) = rejected {
        return Err(sqlx::Error::Protocol(format!(
            "trusted function rejected: {signature}"
        )));
    }
    Ok(())
}

/// Both participants insert frozen Device coordinates. Only the execution state is mutable.
pub async fn verify_effect_storage(c: &mut sqlx::PgConnection) -> Result<(), sqlx::Error> {
    let valid: bool = sqlx::query_scalar(
        "SELECT count(*) = 2 AND bool_and(has_column_privilege(attrelid,attnum,'SELECT')
             AND has_column_privilege(attrelid,attnum,'INSERT')
             AND NOT has_column_privilege(attrelid,attnum,'UPDATE'))
         FROM pg_attribute WHERE attrelid='mdm_software_deployment.action_runs'::regclass
           AND NOT attisdropped AND (attname,atttypid) IN
           (('effect_association','uuid'::regtype),('effect_association_version','bigint'::regtype))"
    ).fetch_one(c).await?;
    if !valid {
        tracing::error!("Software effect association storage rejected");
        return Err(sqlx::Error::Protocol(
            "Software effect association storage rejected".into(),
        ));
    }
    Ok(())
}
