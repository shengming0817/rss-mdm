use crate::business_error::Error;
use rss_mdm_device_access_postgres::platform_sso::{
    self as psso, Context, Runtime, crypto, service,
};
use rss_mdm_identity_http::CookieJson;
use rss_transactional_messaging::fence::ExecutionBinding;
use std::sync::Arc;
pub struct HttpState {
    pub context: Arc<Context>,
    pub authority: rss_identity_postgres::Authority,
    pub origin: String,
}
fn runtime(app: &HttpState) -> Result<&Runtime, Error> {
    app.context.runtime().map_err(Into::into)
}

use axum::{
    Extension, Json,
    extract::{DefaultBodyLimit, Form, Path, State},
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Response},
};
use rss_mdm_agent_wire::platform_sso::{
    Bootstrap, BrowserBegin, BrowserChallenge, BrowserComplete, GRANT, StatusQuery,
};
use rss_mdm_audit_integration::RequestAudit;
use rss_mdm_http_contract::{Operation as RouteOperation, catalog as contracts};
use rss_mdm_http_contract::{
    Router,
    routing::{get, post},
};
use rss_mdm_registration_service::{DevicePrincipal, agent::Service};
use serde::Deserialize;
use serde_json::json;
use service::Action;
use uuid::Uuid;
const COOKIE: &str = "__Host-rss-psso";
#[derive(Clone)]
struct AgentState {
    app: Arc<HttpState>,
    service: Authentication,
}
pub fn agent_routes(
    app: Arc<HttpState>,
    service: Authentication,
) -> Router<(), impl rss_mdm_http_contract::module::Declaration + use<>> {
    mount_agent(Some((app, service)))
}
pub fn mount_agent(
    runtime: Option<(Arc<HttpState>, Authentication)>,
) -> Router<(), impl rss_mdm_http_contract::module::Declaration + use<>> {
    {
 rss_mdm_http_contract::route_module! { struct MountAgentModule1 for [Agent,Da] { get_status, post_bootstrap, post_register, post_revoke } }
 MountAgentModule1 { get_status: rss_mdm_http_contract::module::Route::new("/platform-sso/status", get(status, &contracts::PROTOCOL_APPLE_CHANNEL,
                &[RouteOperation::Action])),
post_bootstrap: rss_mdm_http_contract::module::Route::new("/platform-sso/bootstrap", post(bootstrap, &contracts::PROTOCOL_APPLE_CHANNEL,
                &[RouteOperation::Action])),
post_register: rss_mdm_http_contract::module::Route::new("/platform-sso/register", post(register, &contracts::PROTOCOL_APPLE_CHANNEL,
                &[RouteOperation::Action])),
post_revoke: rss_mdm_http_contract::module::Route::new("/platform-sso/sources/{id}/revoke", post(revoke, &contracts::PROTOCOL_APPLE_CHANNEL,
                &[RouteOperation::Action])) }.assemble()
}
        .layer(DefaultBodyLimit::max(65536))
        .fixed_response_headers(&[
            ("cache-control", "no-store"),
            ("referrer-policy", "no-referrer"),
        ])
        .bind_with(runtime.as_ref(), |(app, service)| AgentState {
            app: app.clone(),
            service: service.clone(),
        })
}
pub fn browser_routes()
-> Router<Arc<HttpState>, impl rss_mdm_http_contract::module::Declaration + use<>> {
    {
 rss_mdm_http_contract::route_module! { struct BrowserRoutesModule1 for [Browser] { get_association, get_jwks, post_nonce, post_token, post_begin, post_complete } }
 BrowserRoutesModule1 { get_association: rss_mdm_http_contract::module::Route::new("/.well-known/apple-app-site-association", get(association, &contracts::PROTOCOL_APPLE_CHANNEL,
                &[RouteOperation::Action])),
get_jwks: rss_mdm_http_contract::module::Route::new("/api/v1/apple/platform-sso/{tenant}/jwks", get(jwks, &contracts::PROTOCOL_APPLE_CHANNEL,
                &[RouteOperation::Action])),
post_nonce: rss_mdm_http_contract::module::Route::new("/api/v1/apple/platform-sso/{tenant}/nonce", post(nonce, &contracts::PROTOCOL_APPLE_CHANNEL,
                &[RouteOperation::Action])),
post_token: rss_mdm_http_contract::module::Route::new("/api/v1/apple/platform-sso/{tenant}/token", post(token, &contracts::PROTOCOL_APPLE_CHANNEL,
                &[RouteOperation::Action]).settles_transaction()),
post_begin: rss_mdm_http_contract::module::Route::new("/api/v1/apple/platform-sso/{tenant}/browser/begin", post(begin, &contracts::PROTOCOL_APPLE_CHANNEL,
                &[RouteOperation::Action]).settles_transaction().layer(axum::middleware::from_fn(crate::browser_ingress::cookie_route))),
post_complete: rss_mdm_http_contract::module::Route::new("/api/v1/apple/platform-sso/{tenant}/browser/complete", post(complete, &contracts::PROTOCOL_APPLE_CHANNEL,
                &[RouteOperation::Action]).settles_transaction().layer(axum::middleware::from_fn(crate::browser_ingress::cookie_route))) }.assemble()
}
        .layer(DefaultBodyLimit::max(65536))
        .fixed_response_headers(&[
            ("cache-control", "no-store"),
            ("referrer-policy", "no-referrer"),
        ])
}
type Management = (Arc<HttpState>, Arc<rss_mdm_device_access_postgres::Service>);
pub fn management_routes(
    runtime: Option<Management>,
) -> Router<(), impl rss_mdm_http_contract::module::Declaration + use<>> {
    {
        rss_mdm_http_contract::route_module! { struct ManagementRoutesModule1 for [Browser] { get_configuration, platform_status } }
        ManagementRoutesModule1 {
            platform_status: rss_mdm_http_contract::module::Route::new(
                "/api/v1/tenants/{tenant}/apple/platform-sso/status",
                get(
                    platform_status,
                    &contracts::PROTOCOL_APPLE_CHANNEL,
                    &[RouteOperation::Action],
                ),
            ),
            get_configuration: rss_mdm_http_contract::module::Route::new(
                "/api/v1/tenants/{tenant}/apple/platform-sso/configuration",
                get(
                    configuration,
                    &contracts::PLATFORM_SSO_CONFIGURATION,
                    &[RouteOperation::Get],
                ),
            ),
        }
        .assemble()
        .bind_with(runtime.as_ref(), Clone::clone)
    }
}
async fn principal(
    origin: Option<&rss_mdm_certificate::GatewayOrigin>,
    s: &AgentState,
    h: &HeaderMap,
    peer: Option<Extension<rss_mdm_certificate::ClientCertificateEvidence>>,
    audit: &RequestAudit,
) -> Result<DevicePrincipal, Error> {
    if h.contains_key(header::AUTHORIZATION) {
        return Err(Error::Unauthorized);
    }
    let p = s
        .service
        .authenticate(&peer.ok_or(Error::Unauthorized)?.0, origin)
        .await
        .map_err(|e| e.source.map(Error::from).unwrap_or(Error::Unavailable))?;
    audit
        .bind_scope(p.binding())
        .map_err(|_| Error::Unavailable)?;
    audit.identify_device(p.device());
    audit.target_device(p.device());
    Ok(p)
}
async fn bootstrap(
    origin: Option<Extension<rss_mdm_certificate::GatewayOrigin>>,
    State(s): State<AgentState>,
    AgentHeaders(headers): AgentHeaders,
    peer: Option<Extension<rss_mdm_certificate::ClientCertificateEvidence>>,
    (Extension(audit), Extension(control)): (
        Extension<RequestAudit>,
        Extension<rss_axum::RequestControl>,
    ),
    body: Result<Json<Bootstrap>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<rss_mdm_agent_wire::platform_sso::BootstrapResponse>, Error> {
    let p = principal(origin.as_ref().map(|v| &v.0), &s, &headers, peer, &audit).await?;
    service::mutate(
        p.binding(),
        s.app.context.as_ref(),
        Some(&p),
        &audit,
        control.deadline(),
        Action::Bootstrap(body.map_err(|_| Error::Malformed)?.0),
    )
    .await
    .and_then(service::Outcome::bootstrap)
    .map(Json)
    .map_err(Into::into)
}
async fn register(
    origin: Option<Extension<rss_mdm_certificate::GatewayOrigin>>,
    State(s): State<AgentState>,
    AgentHeaders(headers): AgentHeaders,
    peer: Option<Extension<rss_mdm_certificate::ClientCertificateEvidence>>,
    (Extension(audit), Extension(control)): (
        Extension<RequestAudit>,
        Extension<rss_axum::RequestControl>,
    ),
    body: Result<
        Json<rss_mdm_agent_wire::platform_sso::Registration>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Result<Json<rss_mdm_agent_wire::platform_sso::RegistrationReceipt>, Error> {
    let p = principal(origin.as_ref().map(|v| &v.0), &s, &headers, peer, &audit).await?;
    service::mutate(
        p.binding(),
        s.app.context.as_ref(),
        Some(&p),
        &audit,
        control.deadline(),
        Action::Register(body.map_err(|_| Error::Malformed)?.0),
    )
    .await
    .and_then(service::Outcome::registration)
    .map(Json)
    .map_err(Into::into)
}
async fn revoke(
    origin: Option<Extension<rss_mdm_certificate::GatewayOrigin>>,
    State(s): State<AgentState>,
    Path(id): Path<Uuid>,
    AgentHeaders(headers): AgentHeaders,
    peer: Option<Extension<rss_mdm_certificate::ClientCertificateEvidence>>,
    (Extension(audit), Extension(control)): (
        Extension<RequestAudit>,
        Extension<rss_axum::RequestControl>,
    ),
    body: Result<
        Json<rss_mdm_agent_wire::platform_sso::Revocation>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Result<Json<rss_mdm_agent_wire::platform_sso::RevocationReceipt>, Error> {
    let p = principal(origin.as_ref().map(|v| &v.0), &s, &headers, peer, &audit).await?;
    service::mutate(
        p.binding(),
        s.app.context.as_ref(),
        Some(&p),
        &audit,
        control.deadline(),
        Action::Revoke(id, body.map_err(|_| Error::Malformed)?.0),
    )
    .await
    .and_then(service::Outcome::revocation)
    .map(Json)
    .map_err(Into::into)
}
async fn jwks(
    State(app): State<Arc<HttpState>>,
    Path(_tenant): Path<Uuid>,
    Extension(_execution): Extension<ExecutionBinding>,
) -> Result<Json<psso::Jwks>, Error> {
    Ok(Json(runtime(&app)?.jwks()))
}
async fn nonce(
    State(app): State<Arc<HttpState>>,
    Path(_tenant): Path<Uuid>,
    Extension(execution): Extension<ExecutionBinding>,
) -> Result<Json<service::Nonce>, Error> {
    Ok(Json(service::login_nonce(runtime(&app)?, execution)?))
}
#[derive(schemars::JsonSchema, Deserialize)]
#[serde(deny_unknown_fields)]
struct Token {
    platform_sso_version: String,
    grant_type: String,
    assertion: String,
}
impl Drop for Token {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.assertion.zeroize();
    }
}
async fn token(
    State(app): State<Arc<HttpState>>,
    Path(_tenant): Path<Uuid>,
    Extension(execution): Extension<ExecutionBinding>,
    Extension(deadline): Extension<rss_request_context::Deadline>,
    Extension(audit): Extension<RequestAudit>,
    body: Result<Form<Token>, axum::extract::rejection::FormRejection>,
) -> Result<JoseResponse, NativeError> {
    runtime(&app)?;
    let mut input = body.map_err(|_| Error::Malformed)?.0;
    if input.platform_sso_version != "1.0" || input.grant_type != GRANT {
        return Err(Error::Malformed.into());
    }
    let assertion = zeroize::Zeroizing::new(std::mem::take(&mut input.assertion));
    let context = app.context.as_ref();
    let result = if let Some(value) =
        psso::password::login_if_password(execution, context, &audit, &assertion, deadline).await?
    {
        value
    } else {
        service::mutate(
            execution,
            context,
            None,
            &audit,
            deadline,
            Action::Login(assertion.to_string()),
        )
        .await?
        .login()?
    };
    Ok(JoseResponse(
        result.as_str().ok_or(Error::Malformed)?.to_owned(),
    ))
}

struct NativeError(Error);
impl From<rss_mdm_device_access_postgres::Error> for NativeError {
    fn from(e: rss_mdm_device_access_postgres::Error) -> Self {
        Self(e.into())
    }
}
impl From<Error> for NativeError {
    fn from(error: Error) -> Self {
        Self(error)
    }
}
#[derive(Clone, Copy, serde::Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum NativeCode {
    InvalidGrant,
    InvalidRequest,
    TemporarilyUnavailable,
}
impl NativeCode {
    const ALL: [Self; 3] = [
        Self::InvalidGrant,
        Self::InvalidRequest,
        Self::TemporarilyUnavailable,
    ];
    fn status(self) -> u16 {
        match self {
            Self::InvalidGrant | Self::InvalidRequest => 400,
            Self::TemporarilyUnavailable => 503,
        }
    }
}
#[derive(serde::Serialize, schemars::JsonSchema)]
struct NativeErrorBody {
    error: NativeCode,
}
impl IntoResponse for NativeError {
    fn into_response(self) -> Response {
        let error = match &self.0 {
            Error::Unauthorized | Error::Forbidden | Error::Conflict => NativeCode::InvalidGrant,
            Error::Malformed | Error::RequestTooLarge => NativeCode::InvalidRequest,
            _ => NativeCode::TemporarilyUnavailable,
        };
        let mut response = (
            axum::http::StatusCode::from_u16(error.status()).expect("native status"),
            Json(NativeErrorBody { error }),
        )
            .into_response();
        if let Some(f) = self.0.failure() {
            response.extensions_mut().insert(f);
        }
        response.extensions_mut().insert(self.0);
        response
    }
}
impl rss_mdm_http_contract::signature::Output for NativeError {
    fn responses() -> Vec<rss_mdm_http_contract::signature::Response> {
        NativeCode::ALL
            .into_iter()
            .map(|code| {
                let mut response = rss_mdm_http_contract::signature::Response::json::<
                    NativeErrorBody,
                >(code.status());
                response.body.as_mut().unwrap().schema.value["properties"]["error"] =
                    json!({"type":"string","const":code});
                response
            })
            .collect()
    }
}

fn origin(app: &HttpState, h: &HeaderMap) -> Result<(), Error> {
    if h.get_all(header::ORIGIN).iter().count() != 1
        || h.get(header::ORIGIN).and_then(|h| h.to_str().ok()) != Some(app.origin.as_str())
        || h.contains_key(header::AUTHORIZATION)
    {
        return Err(Error::Unauthorized);
    }
    Ok(())
}
async fn begin(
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

async fn complete(
    Extension(deadline): Extension<rss_request_context::Deadline>,
    State(app): State<Arc<HttpState>>,
    Path(_tenant): Path<Uuid>,
    Extension(execution): Extension<ExecutionBinding>,
    CompleteHeaders(headers): CompleteHeaders,
    body: Result<Json<BrowserComplete>, axum::extract::rejection::JsonRejection>,
) -> Result<IdentityCompletion, Error> {
    runtime(&app)?;
    origin(&app, &headers)?;
    let input = body.map_err(|_| Error::Malformed)?.0;
    let mut cookies = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|h| h.split(';'))
        .filter_map(|p| p.trim().split_once('='))
        .filter(|(k, _)| *k == COOKIE);
    let (_, value) = cookies.next().ok_or(Error::Unauthorized)?;
    if cookies.next().is_some() || input.proof.is_empty() {
        return Err(Error::Unauthorized);
    }
    let (id, secret) = value.split_once('.').ok_or(Error::Unauthorized)?;
    if id != input.challenge_id.to_string() || crypto::decode(secret)?.len() != 32 {
        return Err(Error::Unauthorized);
    }
    let outcome = app
        .authority
        .complete_platform_login(
            execution,
            input.challenge_id,
            input.nonce,
            secret.into(),
            input.proof.into_bytes(),
            deadline,
        )
        .await;
    completion(outcome)
}

fn completion(
    outcome: Result<
        rss_identity_postgres::platform::PlatformLogin,
        rss_identity_postgres::AuthorityError,
    >,
) -> Result<IdentityCompletion, Error> {
    let session = outcome.map_err(crate::identity::failure)?;
    if session.assertion.is_some() {
        return Err(Error::Unauthorized);
    }
    let (body, cookie) = rss_mdm_identity_http::issued_session_parts(&session.session)
        .map_err(|_| Error::Unavailable)?;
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
#[derive(schemars::JsonSchema, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConfigurationQuery {
    device_id: rss_mdm_agent_wire::DeviceId,
}
async fn configuration(
    axum::extract::Path(_tenant): axum::extract::Path<uuid::Uuid>,
    State((app, _)): State<Management>,
    Extension(auth): Extension<rss_mdm_authorization_service::context::RequestAuth>,
    axum::extract::Query(query): axum::extract::Query<ConfigurationQuery>,
) -> Result<Json<ConfigurationView>, Error> {
    auth.proof
        .manage(rss_mdm_authorization_service::Permission::RegistrationConfigurationRead)?;
    let rt = runtime(&app)?;
    let ctx = app.context.as_ref();
    let mut tx = ctx
        .access
        .begin(&auth.proof.binding().tenant().to_string())
        .await?;
    let object = rss_mdm_registration_service::device::endpoints::current_da_in(
        &mut tx,
        &auth.proof.binding().tenant().to_string(),
        &query.device_id,
    )
    .await?
    .ok_or(Error::NotFound)?;
    let login =
        psso::deployment::configuration_for_object(&mut tx, auth.proof.binding().tenant(), &object)
            .await?;
    let profile = rt.profile(
        Uuid::parse_str(auth.proof.tenant_id()).map_err(|_| Error::Malformed)?,
        &login,
    )?;
    tx.rollback().await.map_err(|_| Error::Unavailable)?;
    auth.proof.check_live()?;
    Ok(Json(ConfigurationView {
        configuration: rt.configuration.clone(),
        endpoints: rt
            .endpoints(Uuid::parse_str(auth.proof.tenant_id()).map_err(|_| Error::Malformed)?)?,
        profile,
        protocol_version: "1.0",
        login_configuration: login,
        target_sdk: "26.4",
        registration_trust: rss_mdm_agent_wire::platform_sso::RegistrationTrust::DaDevicePop,
        hardware_attested: false,
        refresh_method: "fresh_native_login",
        deployment_order: [
            "signed_application",
            "extensible_sso_profile",
            "device_registration",
            "user_registration",
            "login_ready",
        ],
    }))
}

async fn status(
    origin: Option<Extension<rss_mdm_certificate::GatewayOrigin>>,
    State(s): State<AgentState>,
    axum::extract::Query(query): axum::extract::Query<StatusQuery>,
    AgentHeaders(headers): AgentHeaders,
    peer: Option<Extension<rss_mdm_certificate::ClientCertificateEvidence>>,
    Extension(audit): Extension<RequestAudit>,
) -> Result<Json<rss_mdm_agent_wire::platform_sso::Status>, Error> {
    let p = principal(origin.as_ref().map(|v| &v.0), &s, &headers, peer, &audit).await?;
    psso::status::read(p.binding(), s.app.context.as_ref(), &p, query.binding_id)
        .await
        .map(Json)
        .map_err(Into::into)
}

async fn association(State(app): State<Arc<HttpState>>) -> Result<Json<psso::Association>, Error> {
    Ok(Json(runtime(&app)?.association()))
}

struct AgentHeaders(HeaderMap);
impl<S: Send + Sync> axum::extract::FromRequestParts<S> for AgentHeaders {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.headers.clone()))
    }
}
impl rss_mdm_http_contract::signature::Input for AgentHeaders {
    fn request() -> rss_mdm_http_contract::signature::Request {
        let mut request = rss_mdm_http_contract::signature::Request::default();
        request.headers.insert(
            "authorization".into(),
            rss_mdm_http_contract::signature::Schema {
                direction: rss_mdm_http_contract::signature::Direction::Request,
                value: serde_json::Value::Bool(false),
            },
        );
        request
    }
}

struct BeginHeaders(HeaderMap);
impl<S: Send + Sync> axum::extract::FromRequestParts<S> for BeginHeaders {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.headers.clone()))
    }
}
impl rss_mdm_http_contract::signature::Input for BeginHeaders {
    fn request() -> rss_mdm_http_contract::signature::Request {
        let mut request = rss_mdm_http_contract::signature::Request::default();
        request.headers.insert(
            "origin".into(),
            rss_mdm_http_contract::signature::Schema::request::<String>(),
        );
        request.required_headers.push("origin");
        request.headers.insert(
            "authorization".into(),
            rss_mdm_http_contract::signature::Schema {
                direction: rss_mdm_http_contract::signature::Direction::Request,
                value: serde_json::Value::Bool(false),
            },
        );
        request
    }
}

struct CompleteHeaders(HeaderMap);
impl<S: Send + Sync> axum::extract::FromRequestParts<S> for CompleteHeaders {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.headers.clone()))
    }
}
impl rss_mdm_http_contract::signature::Input for CompleteHeaders {
    fn request() -> rss_mdm_http_contract::signature::Request {
        let mut request = rss_mdm_http_contract::signature::Request::default();
        request.headers.insert(
            "origin".into(),
            rss_mdm_http_contract::signature::Schema::request::<String>(),
        );
        request.required_headers.push("origin");
        request.headers.insert(
            "cookie".into(),
            rss_mdm_http_contract::signature::Schema::request::<String>(),
        );
        request.required_headers.push("cookie");
        request.headers.insert(
            "authorization".into(),
            rss_mdm_http_contract::signature::Schema {
                direction: rss_mdm_http_contract::signature::Direction::Request,
                value: serde_json::Value::Bool(false),
            },
        );
        request
    }
}

struct JoseResponse(String);
impl JoseResponse {
    const MEDIA: &'static str = "application/jose";
}
impl IntoResponse for JoseResponse {
    fn into_response(self) -> Response {
        ([(header::CONTENT_TYPE, Self::MEDIA)], self.0).into_response()
    }
}
impl rss_mdm_http_contract::signature::Output for JoseResponse {
    fn responses() -> Vec<rss_mdm_http_contract::signature::Response> {
        use rss_mdm_http_contract::signature::{Representation, Response, Schema};
        let mut response = Response::empty(200);
        response.body = Some(Representation {
            content_type: Self::MEDIA,
            schema: Schema::response::<String>(),
        });
        vec![response]
    }
}
struct IdentityCompletion(Response);
impl IntoResponse for IdentityCompletion {
    fn into_response(self) -> Response {
        self.0
    }
}

impl rss_mdm_http_contract::signature::Output for IdentityCompletion {
    fn responses() -> Vec<rss_mdm_http_contract::signature::Response> {
        rss_mdm_identity_http::CookieJson::<rss_mdm_identity_http::SessionBody>::responses()
    }
}

#[derive(serde::Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct ConfigurationView {
    configuration: rss_mdm_agent_wire::platform_sso::Configuration,
    endpoints: rss_mdm_agent_wire::platform_sso::Endpoints,
    profile: rss_mdm_apple_mdm::native::profiles::ProfileInput,
    protocol_version: &'static str,
    login_configuration: rss_mdm_agent_wire::platform_sso::LoginConfiguration,
    target_sdk: &'static str,
    registration_trust: rss_mdm_agent_wire::platform_sso::RegistrationTrust,
    hardware_attested: bool,
    refresh_method: &'static str,
    deployment_order: [&'static str; 5],
}

#[derive(Clone)]
pub enum Authentication {
    Agent(Arc<Service>),
    Da(Arc<rss_mdm_registration_service::agent::da::RegistrationService>),
}
impl Authentication {
    pub(crate) async fn authenticate(
        &self,
        peer: &rss_mdm_certificate::ClientCertificateEvidence,
        origin: Option<&rss_mdm_certificate::GatewayOrigin>,
    ) -> Result<DevicePrincipal, rss_mdm_registration_service::agent::Failure> {
        match self {
            Self::Agent(s) => {
                let p = s.authenticate(peer).await?;
                s.require_connection_origin(
                    origin.ok_or(rss_mdm_registration_service::Error::Unauthorized)?,
                )?;
                Ok(p)
            }
            Self::Da(s) => s.authenticate(peer).await,
        }
    }
}
#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PlatformQuery {
    device_id: rss_mdm_agent_wire::DeviceId,
    binding_id: Option<Uuid>,
}
async fn platform_status(
    State((app, business)): State<Management>,
    Extension(auth): Extension<rss_mdm_authorization_service::context::RequestAuth>,
    Path(_tenant): Path<Uuid>,
    axum::extract::Query(q): axum::extract::Query<PlatformQuery>,
) -> Result<
    Json<rss_mdm_device_access_postgres::platform_sso::status::ManagementStatus>,
    crate::business_error::Error,
> {
    Ok(Json(
        business
            .platform_status(&app.context, &auth.proof, q.device_id, q.binding_id)
            .await?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn settled_provider_outage_preserves_the_native_token_error() {
        let response =
            NativeError::from(rss_mdm_device_access_postgres::Error::Runtime).into_response();
        assert_eq!(response.status(), 503);
        assert!(
            response
                .extensions()
                .get::<rss_mdm_audit_integration::completion::ResponseFailure>()
                .is_none()
        );
        let bytes = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            json!({"error":"temporarily_unavailable"})
        );
    }

    #[tokio::test]
    async fn uncertain_identity_completion_preserves_outcome_and_issues_no_cookie() {
        use rss_identity_postgres::{AuthorityError, StorageFailure};
        for (error, code) in [
            (
                AuthorityError::CommitUnknown(StorageFailure::DeadlineElapsed),
                "operation_unknown",
            ),
            (
                AuthorityError::RollbackFailed(StorageFailure::DeadlineElapsed),
                "operation_rollback_unconfirmed",
            ),
        ] {
            let response = completion(Err(error)).into_response();
            assert_eq!(response.status(), 503);
            assert!(!response.headers().contains_key(header::SET_COOKIE));
            let bytes = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
                json!({"code":code})
            );
        }
    }
}
