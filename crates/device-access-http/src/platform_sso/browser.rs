use super::*;

pub(super) async fn begin(
    Extension(address): Extension<rss_mdm_identity_http::ClientAddress>,
    Extension(deadline): Extension<rss_request_context::Deadline>,
    State(app): State<Arc<HttpState>>,
    Path(_tenant): Path<Uuid>,
    Extension(execution): Extension<ExecutionBinding>,
    BeginHeaders(headers): BeginHeaders,
    body: Result<Json<BrowserBegin>, axum::extract::rejection::JsonRejection>,
) -> Result<CookieJson<BrowserChallenge>, crate::identity::ChallengeError> {
    let platform = runtime(&app)?;
    origin(&app, &headers)?;
    let input = body.map_err(|_| Error::Malformed)?.0;
    let browser = crypto::random()?;
    let challenge = app
        .authority
        .begin_platform_login(
            execution,
            input.binding_id,
            rss_identity_postgres::platform::PlatformPurpose::BrowserLogin,
            browser.clone(),
            rss_identity_postgres::AttemptSource::parse(&address.0.to_string())
                .map_err(|_| Error::Malformed)?,
            deadline,
        )
        .await?;
    let cookie = format!(
        "{COOKIE}={}.{}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=120",
        challenge.id, browser
    );
    let challenge = BrowserChallenge {
        id: challenge.id,
        nonce: challenge.nonce,
        expires_at: challenge.expires_at,
        audience: platform.browser_audience.clone(),
    };
    Ok(CookieJson {
        body: challenge,
        cookie: Some(HeaderValue::from_str(&cookie).map_err(|_| Error::Malformed)?),
    })
}

pub(super) async fn complete(
    Extension(deadline): Extension<rss_request_context::Deadline>,
    State(app): State<Arc<HttpState>>,
    Path(_tenant): Path<Uuid>,
    Extension(execution): Extension<ExecutionBinding>,
    CompleteHeaders(headers): CompleteHeaders,
    body: Result<Json<BrowserComplete>, axum::extract::rejection::JsonRejection>,
) -> Result<CookieJson<Coordinates>, Error> {
    runtime(&app)?;
    origin(&app, &headers)?;
    let input = body.map_err(|_| Error::Malformed)?.0;
    if input.proof.is_empty() {
        return Err(Error::Unauthorized);
    }
    let value = browser_cookie(&headers)?;
    let (id, secret) = value.split_once('.').ok_or(Error::Unauthorized)?;
    if id != input.challenge_id.to_string() || crypto::decode(secret)?.len() != 32 {
        return Err(Error::Unauthorized);
    }
    let tenant = execution.tenant();
    let login = app
        .authority
        .complete_platform_login(
            execution,
            input.challenge_id,
            input.nonce,
            secret.into(),
            input.proof.into_bytes(),
            deadline,
        )
        .await
        .map_err(crate::identity::failure)?;
    if login.assertion.is_some() {
        return Err(Error::Unauthorized);
    }
    let session = login.session;
    let body = Coordinates {
        session_id: session.view().id.as_uuid(),
        principal_id: session.identity().principal_id.as_uuid(),
    };
    let expires = session.view().issued_at + 120;
    let sealed = app
        .context
        .protection
        .seal_bytes(
            session.secret().expose().as_bytes(),
            &body.aad(&app, tenant, expires)?,
        )
        .map_err(|_| Error::Unavailable)?;
    let pending = format!(
        "{COOKIE}={expires}.{}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=120",
        crypto::encode(&sealed)
    );
    Ok(CookieJson {
        body,
        cookie: Some(HeaderValue::from_str(&pending).map_err(|_| Error::Unavailable)?),
    })
}

#[derive(serde::Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Coordinates {
    session_id: Uuid,
    principal_id: Uuid,
}
impl Coordinates {
    fn aad(
        &self,
        app: &HttpState,
        tenant: rss_request_context::TenantId,
        expires: i64,
    ) -> Result<rss_mdm_native_protection::DerivedAad, Error> {
        rss_mdm_native_protection::canonical::aad(
            tenant,
            "platform-browser-confirm",
            &(app.context.installation, &app.origin, self, expires),
        )
        .map_err(|_| Error::Unavailable)
    }
}

fn browser_cookie(headers: &HeaderMap) -> Result<&str, Error> {
    let mut cookies = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|h| h.split(';'))
        .filter_map(|p| p.trim().split_once('='))
        .filter(|(k, _)| *k == COOKIE);
    let (_, value) = cookies.next().ok_or(Error::Unauthorized)?;
    if cookies.next().is_some() {
        return Err(Error::Unauthorized);
    }
    Ok(value)
}

pub(super) async fn confirm(
    Extension(deadline): Extension<rss_request_context::Deadline>,
    State(app): State<Arc<HttpState>>,
    Path(_tenant): Path<Uuid>,
    Extension(execution): Extension<ExecutionBinding>,
    CompleteHeaders(headers): CompleteHeaders,
    body: Result<Json<Coordinates>, axum::extract::rejection::JsonRejection>,
) -> Result<IdentityCompletion, Error> {
    runtime(&app)?;
    origin(&app, &headers)?;
    let coordinates = body.map_err(|_| Error::Malformed)?.0;
    let (expires, sealed) = browser_cookie(&headers)?
        .split_once('.')
        .ok_or(Error::Unauthorized)?;
    let expires: i64 = expires.parse().map_err(|_| Error::Unauthorized)?;
    let current_time = || {
        time::OffsetDateTime::from(rss_mdm_audit_integration::budget::RuntimeTimer::wall_time())
            .unix_timestamp()
    };
    if current_time() >= expires {
        return Err(Error::Unauthorized);
    }
    let bytes = crypto::decode(sealed).map_err(|_| Error::Unauthorized)?;
    let original = app
        .context
        .protection
        .open_bytes(&bytes, &coordinates.aad(&app, execution.tenant(), expires)?)
        .map_err(|e| match e {
            rss_mdm_native_protection::OpenError::Invalid => Error::Unauthorized,
            rss_mdm_native_protection::OpenError::MissingKey => Error::Unavailable,
        })?;
    let secret = rss_identity_core::session::SessionSecret::parse(
        std::str::from_utf8(original.expose())
            .map_err(|_| Error::Unavailable)?
            .into(),
    )
    .map_err(|_| Error::Unavailable)?;
    // Rotation consumes the sealed credential once and rechecks current Identity authority.
    let session = app
        .authority
        .refresh_session(execution, secret, deadline)
        .await;
    let result = activation(session)?;
    if current_time() >= expires {
        return Err(Error::Unauthorized);
    }
    Ok(result)
}
pub(super) fn activation(
    outcome: Result<rss_identity_postgres::IssuedSession, rss_identity_postgres::AuthorityError>,
) -> Result<IdentityCompletion, Error> {
    let session = outcome.map_err(crate::identity::failure)?;
    let (body, cookie) =
        rss_mdm_identity_http::issued_session_parts(&session).map_err(|_| Error::Unavailable)?;
    let mut response = Json(body).into_response();
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "__Host-rss-psso=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
        ),
    );
    Ok(IdentityCompletion(response))
}
