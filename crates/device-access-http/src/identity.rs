use crate::business_error::Error;
use axum::http::HeaderMap;
use rss_identity_postgres::{Authority, AuthorityError};
use rss_request_context::TenantId;
pub struct Identity {
    pub enterprise_administrators: std::collections::BTreeMap<
        uuid::Uuid,
        std::sync::Arc<rss_mdm_device_access_postgres::enterprise::keycloak::Administrator>,
    >,
    pub enterprise_clients: std::collections::BTreeMap<
        String,
        std::sync::Arc<dyn rss_mdm_device_access_postgres::enterprise::broker::Client>,
    >,
    pub federation: Option<rss_identity_postgres::Federation>,
    pub excluded_federation_tenant: Option<TenantId>,
    pub authority: Authority,
    pub webauthn: rss_identity_postgres::WebauthnAuthority,
    pub http: rss_identity_web_credentials::HttpConfig,
    pub storage: rss_transactional_messaging::fence::StorageIdentity,
    pub expected_epoch: rss_transactional_messaging::fence::Epoch,
    pub rp_generation: rss_identity_postgres::RpGeneration,
}
pub(crate) fn failure(e: AuthorityError) -> Error {
    match e {
        AuthorityError::Rejected | AuthorityError::ReauthenticationFailed => Error::Unauthorized,
        AuthorityError::RuleRejected(
            rss_identity_core::account::AccountRuleError::InsufficientPrivilege
            | rss_identity_core::account::AccountRuleError::ReauthenticationRequired,
        ) => Error::Forbidden,
        AuthorityError::DeadlineElapsed => {
            Error::Classified(rss_mdm_audit_integration::completion::ResponseFailure::Deadline)
        }
        AuthorityError::CommitUnknown(_) => Error::CommitUnknown,
        AuthorityError::RollbackFailed(_) => Error::RollbackFailed,
        _ => Error::Unavailable,
    }
}
/// Challenge creation shares Identity's rate-limit projection and its published Retry-After header.
pub(crate) enum ChallengeError {
    Product(Error),
    BrokerWaitQueueFull,
    Limited(rss_mdm_identity_http::HttpError),
}
impl From<Error> for ChallengeError {
    fn from(value: Error) -> Self {
        Self::Product(value)
    }
}
impl From<rss_mdm_device_access_postgres::Error> for ChallengeError {
    fn from(value: rss_mdm_device_access_postgres::Error) -> Self {
        Self::Product(value.into())
    }
}
impl From<AuthorityError> for ChallengeError {
    fn from(value: AuthorityError) -> Self {
        match value {
            AuthorityError::RateLimited { .. } => Self::Limited(value.into()),
            _ => Self::Product(failure(value)),
        }
    }
}
impl axum::response::IntoResponse for ChallengeError {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::Product(error) => error.into_response(),
            Self::Limited(error) => error.into_response(),
            Self::BrokerWaitQueueFull => (
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(crate::business_error::Body {
                    code: "broker_wait_queue_full",
                }),
            )
                .into_response(),
        }
    }
}
impl rss_mdm_http_contract::signature::Output for ChallengeError {
    fn responses() -> Vec<rss_mdm_http_contract::signature::Response> {
        let mut responses = Error::responses();
        responses.extend(
            rss_mdm_identity_http::HttpError::responses()
                .into_iter()
                .filter(|r| r.status == 429),
        );
        responses
    }
}
impl Identity {
    pub fn execution(
        &self,
        tenant: TenantId,
    ) -> rss_transactional_messaging::fence::ExecutionBinding {
        rss_transactional_messaging::fence::ExecutionBinding::new(
            self.storage,
            tenant,
            self.expected_epoch,
        )
    }
    /// Reborrow a request credential when a component ceremony requires an owned session proof.
    pub(crate) async fn ceremony_actor(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        headers: &HeaderMap,
        deadline: rss_request_context::Deadline,
    ) -> Result<rss_identity_postgres::AuthenticatedSession, Error> {
        rss_identity_web_credentials::authenticate_request(
            &self.authority,
            &self.http,
            binding,
            headers,
            rss_identity_web_credentials::SessionActivity::Active,
            deadline,
        )
        .await
        .map(|(session, _)| session)
        .map_err(|error| match error {
            rss_identity_web_credentials::CredentialError::Authority(error) => failure(error),
            rss_identity_web_credentials::CredentialError::Deadline => {
                Error::Classified(rss_mdm_audit_integration::completion::ResponseFailure::Deadline)
            }
            _ => Error::Unauthorized,
        })
    }
}
pub(crate) struct CeremonyHeaders(pub(crate) axum::http::HeaderMap);
impl<S: Send + Sync> axum::extract::FromRequestParts<S> for CeremonyHeaders {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.headers.clone()))
    }
}
impl rss_mdm_http_contract::signature::Input for CeremonyHeaders {
    fn request() -> rss_mdm_http_contract::signature::Request {
        use rss_mdm_http_contract::signature::{Direction, Request, Schema};
        Request { headers:[("cookie".into(), Schema { direction: Direction::Request, value: serde_json::json!({"type":"string", "description":"Identity session cookie; validated by Identity Active authentication"}) }), ("origin".into(), Schema { direction: Direction::Request, value: serde_json::json!({"type":"string", "format":"uri"}) }), ("x-identity-request".into(), Schema { direction: Direction::Request, value: serde_json::json!({"type":"string", "const":"1"}) }), ("x-csrf-token".into(), Schema { direction: Direction::Request, value: serde_json::json!({"type":"string"}) })].into(), required_headers:vec!["cookie", "origin", "x-identity-request", "x-csrf-token"], ..Request::default() }
    }
}

pub fn routes(
    services: Option<&crate::browser::Services>,
    oidc: bool,
) -> rss_mdm_http_contract::Router<(), impl rss_mdm_http_contract::module::Declaration + use<>> {
    use rss_mdm_identity_http as shared;
    let state = services.map(|s| s.identity.as_ref());
    let local = state.map(|s| shared::AppState {
        wall_time: rss_mdm_audit_integration::budget::RuntimeTimer::wall_time,
        authority: s.authority.clone(),
        config: s.http.clone(),
    });
    rss_mdm_http_contract::route_module! {struct DaCurrentProfile for [Browser]{current}}
    let profile = DaCurrentProfile {
        current: rss_mdm_http_contract::module::Route::new(
            "/api/v1/identity/tenants/{tenant}/profile",
            shared::current_profile_method(),
        ),
    }
    .assemble();
    let profile =
        shared::browser(profile, local.as_ref(), 98_304).bind_with(local.as_ref(), Clone::clone);
    let federation = state
        .and_then(|s| s.federation.as_ref())
        .zip(local.as_ref());
    rss_mdm_http_contract::route_module! {struct DaIdentity for [Browser]{local,bearer,profile,tenants [optional],callback [optional]}}
    let cookie = axum::middleware::from_fn(crate::browser_ingress::cookie_route);
    let mut bearer = shared::bearer_routes(local.as_ref());
    if let Some(services) = services {
        bearer = bearer.route_layer(axum::middleware::from_fn_with_state(
            services.authorization.clone(),
            crate::browser_ingress::bearer_route,
        ));
    }
    DaIdentity {
        local: shared::local_routes(local.as_ref().zip(state.map(|s| &s.webauthn)))
            .layer(cookie.clone()),
        bearer,
        profile: profile.layer(cookie.clone()),
        tenants: shared::federation_routes(federation)
            .layer(cookie.clone())
            .when("oidc", oidc),
        callback: shared::callback_route(federation)
            .layer(cookie)
            .when("oidc", oidc),
    }
    .assemble()
}
