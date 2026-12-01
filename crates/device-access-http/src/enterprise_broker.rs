//! Controlled native Broker ingress and authenticated RP backend handoff.
use crate::{business_error::Error, identity::failure};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
};
use rss_mdm_agent_wire::{enterprise as wire, runtime::Secret};
use rss_mdm_audit_integration::RequestAudit;
use rss_mdm_device_access_postgres::{Service, enterprise::broker::Client};
use rss_mdm_http_contract::{
    Operation, Router, catalog,
    routing::{get, post},
};
use std::sync::Arc;
use uuid::Uuid;
pub struct Services {
    pub registration: Arc<Service>,
    pub admission: Arc<dyn rss_mdm_device_access_postgres::device_access::Admission>,
    pub identity: Arc<crate::identity::Identity>,
    pub origin: String,
    pub platform_configuration: serde_json::Value,
}
pub fn routes(
    registration: Option<Arc<Service>>,
    admission: Arc<dyn rss_mdm_device_access_postgres::device_access::Admission>,
    identity: Arc<crate::identity::Identity>,
    host: &str,
    platform_configuration: serde_json::Value,
) -> Router<(), impl rss_mdm_http_contract::module::Declaration + use<>> {
    let enabled = registration.is_some();
    mount(
        registration.map(|registration| {
            Arc::new(Services {
                registration,
                admission,
                identity,
                origin: format!("https://{host}"),
                platform_configuration,
            })
        }),
        enabled,
    )
}
pub fn mount(
    runtime: Option<Arc<Services>>,
    enabled: bool,
) -> Router<(), impl rss_mdm_http_contract::module::Declaration + use<>> {
    register()
        .bind_with(runtime.as_ref(), Clone::clone)
        .when("device_access", enabled)
}
fn register() -> Router<Arc<Services>, impl rss_mdm_http_contract::module::Declaration + use<>> {
    {
        rss_mdm_http_contract::route_module! { struct RegisterModule1 for [Browser] { post_initialize, post_begin, post_complete, get_status, post_cancel, post_consume, get_current } }
        let cookie = axum::middleware::from_fn(crate::browser_ingress::cookie_route);
        RegisterModule1 {
            post_initialize: rss_mdm_http_contract::module::Route::new(
                "/api/v1/tenants/{tenant}/device-access/broker/browser",
                post(initialize, &catalog::DEVICE_ACCESS, &[Operation::Action])
                    .layer(cookie.clone()),
            ),
            post_begin: rss_mdm_http_contract::module::Route::new(
                "/api/v1/tenants/{tenant}/device-access/broker",
                post(begin, &catalog::DEVICE_ACCESS, &[Operation::Action]).layer(cookie.clone()),
            ),
            post_complete: rss_mdm_http_contract::module::Route::new(
                "/api/v1/tenants/{tenant}/device-access/broker/complete",
                post(complete, &catalog::DEVICE_ACCESS, &[Operation::Action]).layer(cookie.clone()),
            ),
            get_status: rss_mdm_http_contract::module::Route::new(
                "/api/v1/tenants/{tenant}/device-access/broker/{id}",
                get(status, &catalog::DEVICE_ACCESS, &[Operation::Action]).layer(cookie.clone()),
            ),
            post_cancel: rss_mdm_http_contract::module::Route::new(
                "/api/v1/tenants/{tenant}/device-access/broker/{id}/cancel",
                post(cancel, &catalog::DEVICE_ACCESS, &[Operation::Action]).layer(cookie.clone()),
            ),
            post_consume: rss_mdm_http_contract::module::Route::new(
                "/api/v1/tenants/{tenant}/device-access/relying-parties/{rp}/consume",
                post(consume, &catalog::DEVICE_ACCESS, &[Operation::Action]),
            ),
            get_current: rss_mdm_http_contract::module::Route::new(
                "/api/v1/tenants/{tenant}/device-access/relying-parties/{rp}/sessions/{id}",
                get(current, &catalog::DEVICE_ACCESS, &[Operation::Action]),
            ),
        }
        .assemble()
    }
}
fn browser(
    s: &Services,
    h: &HeaderMap,
    create: bool,
    require_origin: bool,
) -> Result<Secret, Error> {
    let origins = h.get_all("origin").iter().count();
    if (require_origin && origins != 1)
        || origins > 1
        || (origins == 1
            && h.get("origin").and_then(|v| v.to_str().ok()) != Some(s.origin.as_str()))
        || h.get("sec-fetch-site").is_some_and(|v| v != "same-origin")
        || h.contains_key("authorization")
        || h.contains_key("x-api-key")
    {
        return Err(Error::Forbidden);
    }
    let mut values = Vec::new();
    for header in h.get_all("cookie").iter() {
        for pair in header.to_str().map_err(|_| Error::Malformed)?.split(';') {
            if let Some((name, value)) = pair.trim().split_once('=')
                && name == "__Host-rss-broker"
            {
                values.push(value);
            }
        }
    }
    match values.as_slice() {
        [value] => Secret::parse(value).map_err(|_| Error::Malformed),
        [] if create => {
            use base64::Engine;
            let mut bytes = [0u8; 32];
            bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
            bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
            Secret::parse(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
                .map_err(|_| Error::Malformed)
        }
        _ => Err(Error::Unauthorized),
    }
}
fn client<'a>(
    s: &'a Services,
    execution: rss_transactional_messaging::fence::ExecutionBinding,
    rp: &str,
) -> Result<&'a dyn Client, Error> {
    s.identity
        .enterprise_clients
        .get(rp)
        .filter(|c| c.tenant() == execution.tenant())
        .map(|c| c.as_ref())
        .ok_or(Error::Forbidden)
}
fn backend<'a>(
    s: &'a Services,
    execution: rss_transactional_messaging::fence::ExecutionBinding,
    rp: &str,
    h: &HeaderMap,
) -> Result<&'a dyn Client, Error> {
    if h.get_all("authorization").iter().count() != 1 || h.contains_key("cookie") {
        return Err(Error::Unauthorized);
    }
    let credential = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(Error::Unauthorized)?;
    let c = client(s, execution, rp)?;
    if !c.authenticate(credential) {
        return Err(Error::Unauthorized);
    }
    Ok(c)
}
#[expect(
    clippy::too_many_arguments,
    reason = "the typed broker signature includes the verified client address, tenant, execution context and browser credentials"
)]
async fn begin(
    Extension(address): Extension<rss_mdm_identity_http::ClientAddress>,
    Path(_tenant): Path<Uuid>,
    Extension(execution): Extension<rss_transactional_messaging::fence::ExecutionBinding>,
    Extension(control): Extension<rss_axum::RequestControl>,
    State(s): State<Arc<Services>>,
    Extension(a): Extension<RequestAudit>,
    BrowserWriteHeaders(h): BrowserWriteHeaders,
    Json(input): Json<wire::Begin>,
) -> Result<BrowserResponse<wire::Challenge>, crate::identity::ChallengeError> {
    use rss_identity_postgres::AuthorityError;
    use rss_mdm_device_access_postgres::enterprise::broker::{Preparation, RetryAdmission};
    let browser = browser(&s, &h, false, true)?;
    let client = client(&s, execution, &input.relying_party)?;
    let preparation = s
        .registration
        .broker_prepare(&input, &browser, client, s.admission.as_ref(), &a)
        .await?;
    let challenge = match preparation {
        Preparation::Replay(challenge) => challenge,
        Preparation::Limited(retry_after_seconds) => {
            return Err(AuthorityError::RateLimited {
                retry_after_seconds,
            }
            .into());
        }
        Preparation::Start => {
            let challenge = match s
                .identity
                .authority
                .begin_platform_login(
                    execution,
                    input.binding_id,
                    rss_identity_postgres::platform::PlatformPurpose::EnterpriseRp(
                        input.relying_party,
                    ),
                    browser.expose().to_owned(),
                    rss_identity_postgres::AttemptSource::parse(&address.0.to_string())
                        .map_err(failure)?,
                    control.deadline(),
                )
                .await
            {
                Ok(challenge) => challenge,
                Err(
                    error @ AuthorityError::RateLimited {
                        retry_after_seconds,
                    },
                ) => {
                    let admission = s
                        .registration
                        .broker_rate_limited(input.operation_id, &browser, retry_after_seconds, &a)
                        .await?;
                    return Err(match admission {
                        RetryAdmission::Queued => error.into(),
                        RetryAdmission::QueueFull => {
                            crate::identity::ChallengeError::BrokerWaitQueueFull
                        }
                    });
                }
                Err(error) => return Err(error.into()),
            };
            s.registration
                .broker_attach_challenge(
                    input.operation_id,
                    &browser,
                    challenge,
                    s.admission.as_ref(),
                    &a,
                )
                .await?
        }
    };
    Ok(BrowserResponse::new(challenge, &browser)?)
}

async fn complete(
    Path(_tenant): Path<Uuid>,
    Extension(execution): Extension<rss_transactional_messaging::fence::ExecutionBinding>,
    Extension(control): Extension<rss_axum::RequestControl>,
    State(s): State<Arc<Services>>,
    Extension(a): Extension<RequestAudit>,
    BrowserWriteHeaders(h): BrowserWriteHeaders,
    Json(input): Json<wire::Complete>,
) -> Result<Json<wire::Status>, Error> {
    let browser = browser(&s, &h, false, true)?;
    let context = s
        .registration
        .broker_claim(&input, &browser, s.admission.as_ref(), &a)
        .await?;
    let attempt = context.attempt.ok_or(Error::Conflict)?;
    let result = async {
        let client = client(&s, execution, &context.relying_party.id)?;
        if client.fingerprint() != context.relying_party.target_fingerprint {
            return Err(Error::Forbidden);
        }
        let evidence = zeroize::Zeroizing::new(
            serde_json::to_vec(&input.proof).map_err(|_| Error::Malformed)?,
        );
        let login = s
            .identity
            .authority
            .complete_platform_login(
                execution,
                input.challenge_id,
                input.nonce,
                browser.expose().to_owned(),
                evidence.to_vec(),
                control.deadline(),
            )
            .await
            .map_err(failure)?;
        let assertion = login.assertion.ok_or(Error::Forbidden)?;
        if assertion.target != *client.target() {
            return Err(Error::Forbidden);
        }
        let session = rss_identity_core::session::SessionSecret::parse(
            login.session.secret().expose().to_owned(),
        )
        .map_err(|_| Error::Unauthorized)?;
        let actor = s
            .identity
            .authority
            .inspect_session(execution, session, control.deadline())
            .await
            .map_err(failure)?;
        let token = client
            .exchange(
                assertion.expose(),
                assertion.expires_at,
                &context.subject.subject,
                control.deadline(),
            )
            .await?;
        s.registration
            .broker_finish(
                input.operation_id,
                attempt,
                &browser,
                &actor,
                &s.identity.authority,
                token,
                s.admission.as_ref(),
                &a,
            )
            .await
            .map_err(Error::from)
    }
    .await;
    match result {
        Ok(status) => Ok(Json(status)),
        Err(error) => {
            // Once claimed, a lost response can follow committed Identity/IdP work. Never replay it.
            s.registration
                .broker_fail(input.operation_id, attempt, &browser, true, &a)
                .await?;
            Err(error)
        }
    }
}
async fn status(
    Extension(execution): Extension<rss_transactional_messaging::fence::ExecutionBinding>,
    State(s): State<Arc<Services>>,
    Path((_tenant, id)): Path<(Uuid, Uuid)>,
    BrowserStatusHeaders(h): BrowserStatusHeaders,
) -> Result<Json<wire::Status>, Error> {
    let browser = browser(&s, &h, false, false)?;
    Ok(Json(
        s.registration
            .broker_status(execution, id, &browser, s.admission.as_ref())
            .await?,
    ))
}
async fn cancel(
    Extension(_execution): Extension<rss_transactional_messaging::fence::ExecutionBinding>,
    State(s): State<Arc<Services>>,
    Path((_tenant, id)): Path<(Uuid, Uuid)>,
    Extension(a): Extension<RequestAudit>,
    BrowserWriteHeaders(h): BrowserWriteHeaders,
) -> Result<Json<Cancelled>, Error> {
    let browser = browser(&s, &h, false, true)?;
    s.registration.broker_cancel(id, &browser, &a).await?;
    Ok(Json(Cancelled { cancelled: true }))
}
#[derive(schemars::JsonSchema, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Consume {
    session: Uuid,
    operation_id: Uuid,
    continuation: Secret,
}
async fn consume(
    Extension(execution): Extension<rss_transactional_messaging::fence::ExecutionBinding>,
    Extension(control): Extension<rss_axum::RequestControl>,
    State(s): State<Arc<Services>>,
    Path((_tenant, rp)): Path<(Uuid, String)>,
    Extension(a): Extension<RequestAudit>,
    BackendHeaders(h): BackendHeaders,
    Json(input): Json<Consume>,
) -> Result<Json<rss_mdm_device_access_postgres::enterprise::broker::Consumed>, Error> {
    let client = backend(&s, execution, &rp, &h)?;
    let reference = s
        .registration
        .broker_reference(
            execution,
            client,
            input.session,
            Some(&input.continuation),
            s.admission.as_ref(),
        )
        .await?;
    let facts = s
        .identity
        .authority
        .recheck_session_reference(execution, &reference, control.deadline())
        .await
        .map_err(failure)?;
    s.registration
        .broker_consume(
            client,
            input.session,
            input.operation_id,
            &input.continuation,
            &facts,
            s.admission.as_ref(),
            &a,
        )
        .await?;
    Ok(Json(
        s.registration
            .broker_release(
                execution,
                &s.identity.authority,
                client,
                input.session,
                input.operation_id,
                &input.continuation,
                s.platform_configuration.clone(),
                s.admission.as_ref(),
                control.deadline(),
            )
            .await?,
    ))
}

async fn current(
    Extension(execution): Extension<rss_transactional_messaging::fence::ExecutionBinding>,
    Extension(control): Extension<rss_axum::RequestControl>,
    State(s): State<Arc<Services>>,
    Path((_tenant, rp, id)): Path<(Uuid, String, Uuid)>,
    BackendHeaders(h): BackendHeaders,
) -> Result<Json<CurrentSession>, Error> {
    let client = backend(&s, execution, &rp, &h)?;
    let principal = s
        .registration
        .broker_current(
            execution,
            &s.identity.authority,
            client,
            id,
            s.platform_configuration.clone(),
            s.admission.as_ref(),
            control.deadline(),
        )
        .await?;
    Ok(Json(CurrentSession {
        active: true,
        session: id,
        principal,
    }))
}

async fn initialize(
    Path(_tenant): Path<Uuid>,
    Extension(_execution): Extension<rss_transactional_messaging::fence::ExecutionBinding>,
    State(s): State<Arc<Services>>,
    InitializeHeaders(h): InitializeHeaders,
) -> Result<BrowserResponse<Ready>, Error> {
    let browser = browser(&s, &h, true, true)?;
    BrowserResponse::new(Ready { ready: true }, &browser)
}

struct InitializeHeaders(pub axum::http::HeaderMap);
impl<S: Send + Sync> axum::extract::FromRequestParts<S> for InitializeHeaders {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.headers.clone()))
    }
}
impl rss_mdm_http_contract::signature::Input for InitializeHeaders {
    fn request() -> rss_mdm_http_contract::signature::Request {
        use rss_mdm_http_contract::signature::{Direction, Request, Schema};
        Request { headers:[("cookie".into(), Schema { direction: Direction::Request, value: serde_json::json!({"type":"string", "description":"__Host-rss-broker possession cookie"}) }), ("origin".into(), Schema { direction: Direction::Request, value: serde_json::json!({"type":"string","format":"uri"}) }), ("sec-fetch-site".into(), Schema { direction: Direction::Request, value: serde_json::json!({"type":"string","const":"same-origin"}) }), ("authorization".into(), Schema { direction: Direction::Request, value: serde_json::json!(false) }), ("x-api-key".into(), Schema { direction: Direction::Request, value: serde_json::json!(false) })].into(), required_headers:vec!["origin"], ..Request::default() }
    }
}

struct BrowserStatusHeaders(pub axum::http::HeaderMap);
impl<S: Send + Sync> axum::extract::FromRequestParts<S> for BrowserStatusHeaders {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.headers.clone()))
    }
}
impl rss_mdm_http_contract::signature::Input for BrowserStatusHeaders {
    fn request() -> rss_mdm_http_contract::signature::Request {
        use rss_mdm_http_contract::signature::{Direction, Request, Schema};
        Request { headers:[("cookie".into(), Schema { direction: Direction::Request, value: serde_json::json!({"type":"string", "description":"__Host-rss-broker possession cookie"}) }), ("origin".into(), Schema { direction: Direction::Request, value: serde_json::json!({"type":"string","format":"uri"}) }), ("sec-fetch-site".into(), Schema { direction: Direction::Request, value: serde_json::json!({"type":"string","const":"same-origin"}) }), ("authorization".into(), Schema { direction: Direction::Request, value: serde_json::json!(false) }), ("x-api-key".into(), Schema { direction: Direction::Request, value: serde_json::json!(false) })].into(), required_headers:vec!["cookie"], ..Request::default() }
    }
}

struct BrowserWriteHeaders(pub axum::http::HeaderMap);
impl<S: Send + Sync> axum::extract::FromRequestParts<S> for BrowserWriteHeaders {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.headers.clone()))
    }
}
impl rss_mdm_http_contract::signature::Input for BrowserWriteHeaders {
    fn request() -> rss_mdm_http_contract::signature::Request {
        use rss_mdm_http_contract::signature::{Direction, Request, Schema};
        Request { headers:[("cookie".into(), Schema { direction: Direction::Request, value: serde_json::json!({"type":"string", "description":"__Host-rss-broker possession cookie"}) }), ("origin".into(), Schema { direction: Direction::Request, value: serde_json::json!({"type":"string","format":"uri"}) }), ("sec-fetch-site".into(), Schema { direction: Direction::Request, value: serde_json::json!({"type":"string","const":"same-origin"}) }), ("authorization".into(), Schema { direction: Direction::Request, value: serde_json::json!(false) }), ("x-api-key".into(), Schema { direction: Direction::Request, value: serde_json::json!(false) })].into(), required_headers:vec!["cookie", "origin"], ..Request::default() }
    }
}

struct BackendHeaders(pub axum::http::HeaderMap);
impl<S: Send + Sync> axum::extract::FromRequestParts<S> for BackendHeaders {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.headers.clone()))
    }
}
impl rss_mdm_http_contract::signature::Input for BackendHeaders {
    fn request() -> rss_mdm_http_contract::signature::Request {
        use rss_mdm_http_contract::signature::{Direction, Request, Schema};
        Request { headers:[("authorization".into(), Schema { direction: Direction::Request, value: serde_json::json!({"type":"string", "pattern":"^Bearer .+", "description":"Relying-party backend credential; not an Identity session"}) }), ("cookie".into(), Schema { direction: Direction::Request, value: serde_json::json!(false) })].into(), required_headers:vec!["authorization"], ..Request::default() }
    }
}

#[derive(serde::Serialize, schemars::JsonSchema)]
struct Ready {
    ready: bool,
}
struct BrowserResponse<T> {
    body: T,
    cookie: HeaderValue,
}
impl<T> BrowserResponse<T> {
    fn new(body: T, browser: &Secret) -> Result<Self, Error> {
        Ok(Self {
            body,
            cookie: HeaderValue::from_str(&format!(
                "__Host-rss-broker={}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=600",
                browser.expose()
            ))
            .map_err(|_| Error::Malformed)?,
        })
    }
}
impl<T: serde::Serialize> IntoResponse for BrowserResponse<T> {
    fn into_response(self) -> Response {
        let mut response = Json(self.body).into_response();
        response.headers_mut().insert("set-cookie", self.cookie);
        response
    }
}
impl<T: schemars::JsonSchema> rss_mdm_http_contract::signature::Output for BrowserResponse<T> {
    fn responses() -> Vec<rss_mdm_http_contract::signature::Response> {
        let mut response = rss_mdm_http_contract::signature::Response::json::<T>(200);
        response.headers.insert(
            "set-cookie".into(),
            rss_mdm_http_contract::signature::Schema::response::<String>(),
        );
        vec![response]
    }
}

#[derive(serde::Serialize, schemars::JsonSchema)]
struct Cancelled {
    cancelled: bool,
}
#[derive(serde::Serialize, schemars::JsonSchema)]
struct CurrentSession {
    active: bool,
    session: Uuid,
    principal: Uuid,
}
