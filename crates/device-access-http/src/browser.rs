//! DA browser composition over one host-owned Identity authority.
//! ref: axum 0.8.9 axum/src/routing/mod.rs.
use crate::{business_error::Error, identity::Identity};
use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use rss_mdm_audit_integration::{
    AuditIntent, RequestAudit,
    completion::{Replacement, complete},
};
use rss_mdm_authorization_service::context::{AuthorizedPrincipal, Principal, RequestAuth};
use rss_mdm_http_contract::{Router, module::Declaration};
use std::{sync::Arc, time::Duration};
pub struct Services {
    pub request_budget: rss_axum::RequestBudget,
    pub vault: Arc<rss_mdm_vault_sync::Service>,
    pub identity: Arc<Identity>,
    pub authorization: Arc<rss_mdm_authorization_service::Store>,
    pub audit: Arc<rss_mdm_audit_integration::AuditStore>,
    pub business: Arc<crate::device_access::Services>,
    pub management: Arc<crate::management::Services>,
    pub pki: Arc<crate::pki::HttpState>,
    pub platform: Arc<crate::platform_sso::HttpState>,
    pub origin: String,
    pub host: String,
    pub platform_configuration: serde_json::Value,
    pub requests: Arc<tokio::sync::Semaphore>,
}
pub fn router(state: Option<&Arc<Services>>) -> Router<(), impl Declaration + use<>> {
    let business = state.map(|s| s.business.clone());
    let platform = state.map(|s| s.platform.clone());
    rss_mdm_http_contract::route_module! {struct Management for [Browser]{access [optional],administration,pki,networks}}
    let management = Management {
        networks: crate::administration::network_routes().bind_with(state, Arc::clone),
        access: crate::device_access::mount(business.clone(), true),
        administration: crate::administration::routes().bind_with(business.as_ref(), Arc::clone),
        pki: crate::pki::routes().bind_with(state.map(|s| &s.pki), Arc::clone),
    }
    .assemble();
    rss_mdm_http_contract::route_module! {struct Protected for [Browser]{management at "/api/v1/tenants/{tenant}",registration,inventory,vault,platform}}
    let mut protected = Protected {
        inventory: crate::configurations::standalone_inventory()
            .bind_with(state.map(|s| &s.management), Arc::clone),
        registration: crate::management::routes()
            .bind_with(state.map(|s| &s.management), Arc::clone),
        vault: crate::vault::routes(state.map(|s| s.vault.clone())),
        management,
        platform: crate::platform_sso::management_routes(
            platform
                .clone()
                .zip(business.as_ref().map(|s| s.registration.clone())),
        ),
    }
    .assemble()
    .authentication(authentication);
    if let Some(s) = state {
        protected = protected.layer(axum::middleware::from_fn_with_state(
            s.clone(),
            authenticate,
        ));
    }
    rss_mdm_http_contract::route_module! {struct Browser for [Browser]{protected,broker [optional],platform}}
    Browser {
        protected,
        broker: crate::enterprise_broker::mount(
            state.map(|s| {
                Arc::new(crate::enterprise_broker::Services {
                    registration: s.business.registration.clone(),
                    admission: s.business.admission.clone(),
                    identity: s.identity.clone(),
                    origin: s.origin.clone(),
                    platform_configuration: s.platform_configuration.clone(),
                })
            }),
            true,
        ),
        platform: crate::platform_sso::browser_routes().bind_with(platform.as_ref(), Arc::clone),
    }
    .assemble()
}
pub fn with_identity<M: rss_mdm_http_contract::module::Declaration>(
    state: Option<&Arc<Services>>,
    identity: Router<(), M>,
) -> Router<(), impl Declaration + use<M>> {
    rss_mdm_http_contract::route_module! {struct DaBrowser for [Browser]{product,identity}}
    DaBrowser {
        product: router(state),
        identity,
    }
    .assemble()
    .rejections(scope_rejections)
}
fn scope_rejections(_: &str, path: &str) -> Vec<rss_mdm_http_contract::signature::Response> {
    use rss_mdm_http_contract::signature::{Output, Response};
    if path == rss_mdm_identity_http::CALLBACK_PATH {
        return Vec::new();
    }
    let mut responses = vec![Response::empty(400), Response::empty(403)];
    responses.extend(
        Error::responses()
            .into_iter()
            .filter(|r| matches!(r.status, 400 | 403 | 413 | 503)),
    );
    let mut secured: Vec<_> = responses
        .into_iter()
        .map(|r| {
            let close = r.status == 413;
            rejection_headers(r, close)
        })
        .collect();
    // Reading the body can also time out with a closed connection before a transaction starts.
    if let Some(deadline) = Error::responses().into_iter().find(|r| r.status == 503) {
        secured.push(rejection_headers(deadline, true));
    }
    secured
}
fn bearer_allowed(path: &str) -> bool {
    path.starts_with("/api/v1/tenants/{tenant}/da/")
        || path.ends_with("/apple/platform-sso/status")
        || path.contains("/device-access/credential-policies")
        || path.contains("/device-access/credential-operations")
        || path.ends_with("/device-access/materials")
}
fn authentication(method: &str, path: &str) -> rss_mdm_http_contract::authentication::Description {
    use rss_mdm_http_contract::signature::Output;
    rss_mdm_http_contract::authentication::Description {
        owner: "device-access-http::browser::authenticate",
        alternatives: rss_mdm_http_contract::authentication::identity_credentials(
            method,
            bearer_allowed(path),
            false,
        ),
        rejections: Error::responses()
            .into_iter()
            .chain(rss_mdm_identity_http::credential_rejections())
            .collect(),
        conditional_response_headers: if bearer_allowed(path) {
            vec![rss_mdm_http_contract::authentication::ConditionalHeader {
                status: 401,
                name: "www-authenticate",
                value: "Bearer",
                request_header_present: "authorization",
                request_headers_absent: vec![],
            }]
        } else {
            vec![]
        },
    }
}
async fn authenticate(State(s): State<Arc<Services>>, request: Request, next: Next) -> Response {
    let bearer = request.headers().contains_key("authorization")
        && request
            .extensions()
            .get::<axum::extract::MatchedPath>()
            .is_some_and(|p| bearer_allowed(p.as_str()));
    let mut response = authenticate_request(s, request, next, bearer).await;
    if bearer && response.status() == axum::http::StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            axum::http::header::WWW_AUTHENTICATE,
            axum::http::HeaderValue::from_static("Bearer"),
        );
    }
    response
}
async fn authenticate_request(
    s: Arc<Services>,
    mut request: Request,
    next: Next,
    bearer: bool,
) -> Response {
    let Some((cutoff, cancellation)) =
        rss_mdm_identity_http::settlement::lifetime(request.extensions())
    else {
        return Error::Unavailable.into_response();
    };
    let activity = if matches!(
        *request.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    ) {
        rss_identity_web_credentials::SessionActivity::Passive
    } else {
        rss_identity_web_credentials::SessionActivity::Active
    };
    let Some(binding) = request
        .extensions()
        .get::<rss_transactional_messaging::fence::ExecutionBinding>()
        .copied()
    else {
        return Error::Malformed.into_response();
    };
    let deadline = cutoff;
    let headers = request.headers();
    if headers.contains_key("x-api-key") {
        return Error::Forbidden.into_response();
    }
    let authenticated = if headers.contains_key("authorization") {
        if !bearer {
            return Error::Forbidden.into_response();
        }
        let Some(address) = request
            .extensions()
            .get::<rss_mdm_identity_http::ClientAddress>()
        else {
            return Error::Forbidden.into_response();
        };
        if let Err(e) = s.authorization.require_api_source(address.0).await {
            return Error::from(e).into_response();
        }
        rss_identity_web_credentials::authenticate_bearer_request(
            &s.identity.authority,
            &s.identity.http,
            binding,
            headers,
            deadline,
        )
        .await
        .map(|(session, _)| session)
    } else {
        if matches!(
            request.extensions().get::<crate::browser_ingress::Peer>(),
            Some(crate::browser_ingress::Peer::Programmatic(_))
        ) {
            return Error::Forbidden.into_response();
        }
        rss_identity_web_credentials::authenticate_request(
            &s.identity.authority,
            &s.identity.http,
            binding,
            headers,
            activity,
            deadline,
        )
        .await
        .map(|(session, _)| session)
    };
    let management_tenant = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .is_some_and(|p| {
            p.as_str().strip_prefix("/api/v1/tenants/{tenant}")
                == Some(crate::administration::NETWORK_POLICY_PATH)
        });
    let session = match authenticated {
        Ok(s) => s,
        Err(error) => return rss_mdm_identity_http::HttpError::from(error).into_response(),
    };
    let audit = request.extensions().get::<RequestAudit>().cloned();
    let deadline = cutoff.instant();
    let result = tokio::time::timeout_at(deadline.into(), async {
        let principal = Principal::new(&s.identity.authority, session, binding)?;
        let proof = AuthorizedPrincipal::from_identity(&s.authorization, principal)?;
        let audit = audit
            .as_ref()
            .ok_or(rss_mdm_authorization_service::Error::Storage)?;
        proof.bind_audit(audit)?;
        s.authorization
            .require_tenant_purpose(&proof, management_tenant)
            .await?;
        proof.load_authorization(&s.authorization).await
    })
    .await
    .unwrap_or(Err(rss_mdm_authorization_service::Error::Deadline));
    match result {
        Ok(proof) => {
            request.extensions_mut().insert(RequestAuth {
                proof: Arc::new(proof),
                sessions: rss_mdm_authorization_service::session::SessionAuthority::new(
                    s.identity.authority.clone(),
                ),
                deadline,
                cancellation,
            });
            if rss_mdm_identity_http::settlement::owner_settles(request.extensions()) {
                return next.run(request).await;
            }
            tokio::time::timeout_at(deadline.into(), next.run(request))
                .await
                .unwrap_or_else(|_| {
                    Error::from(rss_mdm_authorization_service::Error::Deadline).into_response()
                })
        }
        Err(e) => Error::from(e).into_response(),
    }
}
/// Audit completion also covers the host's Identity routes, without trusting forwarded identity.
pub fn envelope<M: Declaration>(router: Router<(), M>, state: Arc<Services>) -> axum::Router {
    let owned: Arc<std::collections::BTreeSet<_>> = Arc::new(
        router
            .endpoints()
            .iter()
            .filter(|e| e.settles_transaction)
            .map(|e| (e.path.clone(), e.method))
            .collect(),
    );
    let control_state = state.clone();
    router
        .into_checked_axum(rss_mdm_http_contract::module::Listener::Browser)
        .layer(axum::extract::DefaultBodyLimit::max(131072))
        .layer(axum::middleware::from_fn_with_state(state, admit))
        .layer(axum::middleware::from_fn(
            move |request: Request, next: Next| {
                let owned = owned.clone();
                let state = control_state.clone();
                async move {
                    let selected = request
                        .extensions()
                        .get::<axum::extract::MatchedPath>()
                        .is_some_and(|p| {
                            owned.iter().any(|(path, method)| {
                                p.as_str() == path && *method == request.method().as_str()
                            })
                        });
                    if selected {
                        let timer = state.identity.authority.execution_timer();
                        let deadline = rss_request_context::Deadline::from_timeout(
                            timer,
                            state.identity.http.timeout(),
                        )
                        .expect("compiled identity timeout");
                        rss_mdm_identity_http::settlement::dispatch(request, next, deadline).await
                    } else {
                        rss_axum::request_control(State(state.request_budget), request, next).await
                    }
                }
            },
        ))
}
async fn admit(State(s): State<Arc<Services>>, mut request: Request, next: Next) -> Response {
    let locator = ["/api/v1/tenants/", "/api/v1/apple/platform-sso/"]
        .into_iter()
        .find_map(|prefix| {
            request
                .uri()
                .path()
                .strip_prefix(prefix)
                .and_then(|rest| rest.split('/').next())
        });
    let binding = locator
        .and_then(|tenant| rss_request_context::TenantId::parse(tenant).ok())
        .map(|tenant| s.identity.execution(tenant));
    let invalid_tenant = locator.is_some() && binding.is_none();
    let audit = match binding {
        Some(binding) => {
            request.extensions_mut().insert(binding);
            RequestAudit::new(
                rss_mdm_audit_integration::Origin::Request,
                rss_mdm_install_support::StorageProfile::Da,
                binding,
                "da_browser",
                AuditIntent::Routine,
            )
        }
        None => RequestAudit::unresolved(
            rss_mdm_audit_integration::Origin::Request,
            rss_mdm_install_support::StorageProfile::Da,
            "da_browser",
            AuditIntent::Routine,
        ),
    };
    let request_id = audit.request_id();
    let permit = match s.requests.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            audit.finalize(None);
            return secure(Error::Unavailable.into_response(), request_id);
        }
    };
    let invalid = invalid_tenant
        || request.headers().get_all("host").iter().count() != 1
        || request.headers().get("host").and_then(|h| h.to_str().ok()) != Some(s.host.as_str())
        || request.uri().to_string().len() > 8192
        || request.headers().contains_key("x-client-certificate")
        || request.headers().contains_key("x-ssl-client-cert");
    let Some((cutoff, _)) = rss_mdm_identity_http::settlement::lifetime(request.extensions())
    else {
        audit.finalize(None);
        return secure(Error::Unavailable.into_response(), request_id);
    };
    let body_deadline = cutoff.capped(
        s.identity.authority.execution_timer(),
        Duration::from_secs(5),
    );
    request.extensions_mut().insert(audit.clone());
    let admission = if invalid {
        Err(Error::Malformed)
    } else {
        crate::browser_ingress::bind(&mut request)
    };
    let response = tokio::spawn(async move {
        let _permit = permit;
        let mut response = if let Err(error) = admission {
            error.into_response()
        } else {
            let (parts, body) = request.into_parts();
            match tokio::time::timeout_at(
                body_deadline.instant().into(),
                axum::body::to_bytes(body, 131072),
            )
            .await
            {
                Ok(Ok(body)) => {
                    next.run(Request::from_parts(parts, axum::body::Body::from(body)))
                        .await
                }
                failed => {
                    let mut response = if failed.is_err() {
                        Error::Classified(
                            rss_mdm_audit_integration::completion::ResponseFailure::Deadline,
                        )
                    } else {
                        Error::RequestTooLarge
                    }
                    .into_response();
                    response
                        .headers_mut()
                        .insert("connection", axum::http::HeaderValue::from_static("close"));
                    response
                }
            }
        };
        let failure = response
            .extensions()
            .get::<Error>()
            .and_then(Error::failure)
            .or_else(|| {
                response
                    .extensions()
                    .get::<rss_mdm_audit_integration::completion::ResponseFailure>()
                    .copied()
            });
        if let Some(replacement) = complete(
            &s.audit,
            &audit,
            response.status().as_u16(),
            failure,
            rss_request_context::Deadline::from_timeout(
                &rss_mdm_audit_integration::budget::RuntimeTimer,
                Duration::from_secs(2),
            )
            .expect("bounded DA settlement"),
        )
        .await
        {
            response = match replacement {
                Replacement::CommitUnknown => Error::CommitUnknown,
                Replacement::RollbackFailed => Error::RollbackFailed,
                Replacement::Audit(_) => Error::Unavailable,
            }
            .into_response()
        }
        response
    })
    .await
    .unwrap_or_else(|_| Error::CommitUnknown.into_response());
    secure(response, request_id)
}
const SECURITY_HEADERS: [(&str, &str); 2] = [
    ("cache-control", "no-store"),
    ("x-content-type-options", "nosniff"),
];
fn secure(mut response: Response, request_id: uuid::Uuid) -> Response {
    for (name, value) in SECURITY_HEADERS {
        response
            .headers_mut()
            .insert(name, axum::http::HeaderValue::from_static(value));
    }
    response.headers_mut().insert(
        "x-request-id",
        axum::http::HeaderValue::from_str(&request_id.to_string()).expect("UUID"),
    );
    response
}
pub(crate) fn rejection_headers(
    mut response: rss_mdm_http_contract::signature::Response,
    close: bool,
) -> rss_mdm_http_contract::signature::Response {
    use rss_mdm_http_contract::signature::Schema;
    for (name, value) in SECURITY_HEADERS
        .into_iter()
        .chain(close.then_some(("connection", "close")))
    {
        let mut schema = Schema::response::<String>();
        schema.value["const"] = value.into();
        response.headers.insert(name.into(), schema);
    }
    response
        .headers
        .insert("x-request-id".into(), Schema::response::<uuid::Uuid>());
    response
}
