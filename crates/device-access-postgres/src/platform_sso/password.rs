//! Password login reserves one nonce, calls the IdP without SQL locks, then rechecks all authority.
//! ref: Apple AuthenticationServices/creating-and-validating-a-login-request.
use super::{Context, crypto, service, store};
use crate::{Error, database::db};
use rss_mdm_agent_wire::platform_sso::{
    AuthenticationMode, GRANT, LOGIN_TYPE, SCOPE, TOKEN_SECONDS,
};
use rss_mdm_audit_integration::{Fact, RequestAudit, budget::AuditBudget};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};
use std::{sync::Arc, time::Duration};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Encryption {
    alg: String,
    enc: String,
    apv: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    iss: String,
    client_id: String,
    aud: String,
    sub: String,
    username: String,
    iat: i64,
    exp: i64,
    nonce: String,
    request_nonce: String,
    scope: String,
    grant_type: String,
    jwe_crypto: Encryption,
    #[serde(deserialize_with = "password")]
    password: Zeroizing<String>,
}
fn password<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}
#[derive(Clone, Serialize, Deserialize)]
struct Reservation {
    user: store::Source,
    device: Uuid,
    device_version: i64,
    principal: Uuid,
    client_nonce: String,
    apv: String,
}
struct Prepared {
    id: Uuid,
    expires: i64,
    started_at: i64,
    reservation: Reservation,
    provider: Arc<super::password_provider::Provider>,
}
/// Authenticate the device once before choosing its registered login method.
pub async fn login_if_password(
    execution: rss_transactional_messaging::fence::ExecutionBinding,
    app: &Context,
    audit: &RequestAudit,
    token: &str,
    deadline: rss_request_context::Deadline,
) -> Result<Option<Value>, Error> {
    use rss_mdm_audit_integration::budget::RuntimeTimer;
    use rss_request_context::{Clock, Deadline};
    let now = RuntimeTimer.now();
    let remaining = deadline.remaining(now).ok_or(Error::Deadline)?;
    // The already-consumed nonce and provider outcome must settle within the original cutoff.
    let provider_cutoff =
        Deadline::at(deadline.instant() - (remaining / 4).min(Duration::from_secs(5)));
    let device = tokio::time::timeout_at(
        provider_cutoff.instant().into(),
        signing_device(execution, app, token),
    )
    .await
    .map_err(|_| Error::Deadline)??;
    let bytes = crypto::verified_payload(
        token,
        device.signing.as_ref().ok_or(Error::Unauthorized)?,
        LOGIN_TYPE,
    )?;
    #[derive(Deserialize)]
    struct Method {
        grant_type: String,
    }
    let method: Method = serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)?;
    match method.grant_type.as_str() {
        GRANT => return Ok(None),
        "password" => {}
        _ => return Err(Error::Malformed),
    }
    audit.bind_scope(execution)?;
    let claims: Claims = serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)?;
    drop(bytes);
    let user = Uuid::parse_str(&claims.sub).map_err(|_| Error::Unauthorized)?;
    let budget = AuditBudget::until(provider_cutoff.capped(&RuntimeTimer, Duration::from_secs(10)));
    let operation = Uuid::new_v4();
    audit.owned_operation(
        rss_mdm_audit_integration::operation::OperationOwner::DeviceAccess,
        operation,
        "apple_platform_password",
        rss_mdm_audit_integration::AuditIntent::Management,
    );
    let prepared = app
        .audit_store
        .write(
            audit.binding()?,
            &budget.source_control(),
            (app, &claims, &device, user, audit, operation),
            |(app, claims, device, user, audit, operation), tx| {
                Box::pin(async move {
                    let prepared = tx
                        .with_connection_context(
                            &mut (*app, *claims, *device, *user),
                            |(app, claims, device, user), c| {
                                Box::pin(prepare(execution, app, c, claims, device, *user))
                            },
                        )
                        .await?;
                    let fact = Fact::business(
                        audit,
                        rss_mdm_audit_integration::operation::OperationOwner::DeviceAccess,
                        &format!("psso-password-prepare:{operation}"),
                        200,
                        "success",
                        None,
                    )?;
                    app.audit_store.append(tx, &fact).await?;
                    audit.mark_commit_started();
                    Ok(prepared)
                })
            },
        )
        .await;
    let prepared: Prepared = crate::service::settle(prepared, audit)?;
    let verified = tokio::time::timeout_at(
        provider_cutoff
            .capped(&RuntimeTimer, Duration::from_secs(8))
            .instant()
            .into(),
        prepared.provider.verify(
            prepared
                .reservation
                .user
                .password_identity
                .as_ref()
                .ok_or(Error::Unauthorized)?,
            &claims.password,
            prepared.started_at,
        ),
    )
    .await
    .unwrap_or(Err(Error::Deadline));
    drop(claims);
    let state = match &verified {
        Ok(()) => "succeeded",
        Err(Error::Unauthorized | Error::Forbidden) => "rejected",
        Err(_) => "unavailable",
    };
    let final_budget = AuditBudget::until(deadline.capped(&RuntimeTimer, Duration::from_secs(5)));
    let result = app
        .audit_store
        .write(
            audit.binding()?,
            &final_budget.source_control(),
            (app, &prepared, state, audit, operation),
            |(app, prepared, state, audit, operation), tx| {
                Box::pin(async move {
                    let value = tx
                        .with_connection_context(
                            &mut (*app, *prepared, *state),
                            |(app, prepared, state), c| {
                                Box::pin(finish(execution, app, c, prepared, state))
                            },
                        )
                        .await?;
                    let fact = Fact::business(
                        audit,
                        rss_mdm_audit_integration::operation::OperationOwner::DeviceAccess,
                        &format!("psso-password-finish:{operation}"),
                        if *state == "succeeded" {
                            200
                        } else if *state == "rejected" {
                            401
                        } else {
                            503
                        },
                        match *state {
                            "succeeded" => "success",
                            "rejected" => "denied",
                            _ => "unknown",
                        },
                        None,
                    )?;
                    app.audit_store.append(tx, &fact).await?;
                    audit.mark_commit_started();
                    Ok(value)
                })
            },
        )
        .await;
    let result = crate::service::settle(result, audit)?;
    verified?;
    Ok(Some(result))
}
async fn signing_device(
    execution: rss_transactional_messaging::fence::ExecutionBinding,
    app: &Context,
    token: &str,
) -> Result<store::Source, Error> {
    let kid = crypto::signing_key_id(token)?;
    let mut tx = app.access.begin(&execution.tenant().to_string()).await?;
    let id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM rss_da.psso_sources WHERE tenant_id=$1::uuid AND kind='device' AND signing_kid=$2 AND NOT revoked")
        .bind(execution.tenant().to_string()).bind(kid).fetch_optional(&mut *tx).await.map_err(db)?;
    let device = store::read(
        &mut tx,
        &execution.tenant().to_string(),
        id.ok_or(Error::Unauthorized)?,
    )
    .await?;
    tx.rollback().await.map_err(db)?;
    Ok(device)
}
async fn prepare(
    execution: rss_transactional_messaging::fence::ExecutionBinding,

    app: &Context,
    c: &mut PgConnection,
    claims: &Claims,
    device: &store::Source,
    id: Uuid,
) -> Result<Prepared, Error> {
    let tenant = execution.tenant().to_string();
    let candidate = store::read(c, &tenant, id).await?;
    service::admit(app, c, &candidate).await?;
    let (user, parent, binding) = store::current_user(execution, app, c, id, false).await?;
    let now = store::now(c).await?;
    super::deployment::ready(execution, app, c, &user.object, now).await?;
    let rt = app.runtime()?;
    if user.login_configuration.authentication != AuthenticationMode::Password
        || user.signing.is_some()
        || parent.id != device.id
        || parent.version != device.version
        || parent.signing != device.signing
        || user.subject != candidate.subject
        || user.subject_version != candidate.subject_version
        || claims.iss != rt.configuration.client_id.to_string()
        || claims.client_id != claims.iss
        || claims.aud
            != rt
                .endpoints(
                    uuid::Uuid::parse_str(&execution.tenant().to_string())
                        .map_err(|_| Error::Malformed)?,
                )?
                .token
        || claims.username != claims.sub
        || claims.sub != user.id.to_string()
        || claims.scope != SCOPE
        || claims.grant_type != "password"
        || claims.iat > now
        || claims.iat < now.saturating_sub(300)
        || claims.exp <= now
        || claims.exp <= claims.iat
        || claims.exp.saturating_sub(claims.iat) > 300
        || claims.request_nonce.len() != 43
        || !(16..=256).contains(&claims.nonce.len())
        || claims.jwe_crypto.alg != "ECDH-ES"
        || claims.jwe_crypto.enc != "A256GCM"
        || claims.jwe_crypto.apv.len() > 4096
        || claims.password.is_empty()
        || claims.password.len() > 4096
    {
        return Err(Error::Unauthorized);
    }
    let provider = rt.password_provider(&user.login_configuration)?;
    provider.check_on(c, execution.tenant()).await?;
    if user.password_identity.as_ref().is_none_or(|identity| {
        identity.person != binding.person || identity.provider != provider.configuration.id
    }) {
        return Err(Error::Unauthorized);
    }
    sqlx::query("DELETE FROM rss_da.psso_password_attempts WHERE tenant_id=$1::uuid AND id IN(SELECT id FROM rss_da.psso_password_attempts WHERE tenant_id=$1::uuid AND expires_at<$2-86400 ORDER BY expires_at LIMIT 128)")
        .bind(&tenant).bind(now).execute(&mut *c).await.map_err(db)?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rss_da.psso_password_attempts WHERE tenant_id=$1::uuid AND state='verifying' AND expires_at>$2",
    )
    .bind(&tenant)
    .bind(now)
    .fetch_one(&mut *c)
    .await
    .map_err(db)?;
    if count >= 4096 {
        return Err(Error::Capacity);
    }
    let accepted: Option<Uuid> = sqlx::query_scalar("UPDATE rss_da.psso_challenges SET consumed=true WHERE expected_epoch=current_setting('rss.execution_epoch')::bigint AND tenant_id=$1::uuid AND purpose='login' AND nonce_digest=$2 AND NOT consumed AND expires_at>$3 RETURNING id")
        .bind(&tenant).bind(crypto::digest(&claims.request_nonce)).bind(now).fetch_optional(&mut *c).await.map_err(db)?;
    let id = accepted.ok_or(Error::Unauthorized)?;
    let reservation = Reservation {
        user,
        device: parent.id,
        device_version: parent.version,
        principal: binding.person.principal,
        client_nonce: claims.nonce.clone(),
        apv: claims.jwe_crypto.apv.clone(),
    };
    let expires = claims.exp.min(now + 120);
    sqlx::query("INSERT INTO rss_da.psso_password_attempts(tenant_id,id,source,version,provider,provider_fingerprint,context,expires_at,state) VALUES($1::uuid,$2,$3,$4,$5,$6,$7,$8,'verifying')")
        .bind(&tenant).bind(id).bind(reservation.user.id).bind(reservation.user.version).bind(provider.configuration.id)
        .bind(provider.fingerprint()?).bind(serde_json::to_value(&reservation).map_err(|_| Error::Malformed)?).bind(expires)
        .execute(c).await.map_err(db)?;
    Ok(Prepared {
        id,
        expires,
        started_at: now,
        reservation,
        provider,
    })
}
async fn finish(
    execution: rss_transactional_messaging::fence::ExecutionBinding,

    app: &Context,
    c: &mut PgConnection,
    prepared: &Prepared,
    state: &str,
) -> Result<Value, Error> {
    let tenant = execution.tenant().to_string();
    service::admit(app, c, &prepared.reservation.user).await?;
    let (user, parent, binding) =
        store::current_user(execution, app, c, prepared.reservation.user.id, false).await?;
    let now = store::now(c).await?;
    super::deployment::ready(execution, app, c, &user.object, now).await?;
    prepared.provider.check_on(c, execution.tenant()).await?;
    if now >= prepared.expires
        || user.version != prepared.reservation.user.version
        || user.configuration != prepared.reservation.user.configuration
        || user.login_configuration != prepared.reservation.user.login_configuration
        || user.subject != prepared.reservation.user.subject
        || user.subject_version != prepared.reservation.user.subject_version
        || parent.id != prepared.reservation.device
        || parent.version != prepared.reservation.device_version
        || binding.person.principal != prepared.reservation.principal
    {
        return Err(Error::Unauthorized);
    }
    let row = sqlx::query("SELECT state,context,provider_fingerprint FROM rss_da.psso_password_attempts WHERE expected_epoch=current_setting('rss.execution_epoch')::bigint AND tenant_id=$1::uuid AND id=$2 FOR UPDATE")
        .bind(&tenant).bind(prepared.id).fetch_one(&mut *c).await.map_err(db)?;
    if row.try_get::<String, _>("state").map_err(db)? != "verifying"
        || row.try_get::<Value, _>("context").map_err(db)?
            != serde_json::to_value(&prepared.reservation).map_err(|_| Error::Malformed)?
        || row
            .try_get::<String, _>("provider_fingerprint")
            .map_err(db)?
            != prepared.provider.fingerprint()?
    {
        return Err(Error::Conflict);
    }
    let result = if state == "succeeded" {
        let access = crypto::random()?;
        let refresh = crypto::random()?;
        sqlx::query("DELETE FROM rss_da.psso_tokens WHERE tenant_id=$1::uuid AND source=$2")
            .bind(&tenant)
            .bind(user.id)
            .execute(&mut *c)
            .await
            .map_err(db)?;
        sqlx::query("INSERT INTO rss_da.psso_tokens(tenant_id,digest,source,version,expires_at) VALUES($1::uuid,$2,$3,$4,$5)")
            .bind(&tenant).bind(crypto::digest(&access)).bind(user.id).bind(user.version).bind(now+TOKEN_SECONDS).execute(&mut *c).await.map_err(db)?;
        super::native::response(
            app.runtime()?,
            &user,
            &prepared.reservation.client_nonce,
            &prepared.reservation.apv,
            now,
            &access,
            &refresh,
        )?
    } else {
        json!({"state":state})
    };
    sqlx::query(
        "UPDATE rss_da.psso_password_attempts SET state=$3 WHERE expected_epoch=current_setting('rss.execution_epoch')::bigint AND tenant_id=$1::uuid AND id=$2",
    )
    .bind(&tenant)
    .bind(prepared.id)
    .bind(state)
    .execute(c)
    .await
    .map_err(db)?;
    Ok(result)
}
