//! Only the browser TLS listener constructs a peer. A gateway attests each HTTP request
//! separately, including when its upstream connection is reused by different clients.
use crate::business_error::Error;
use axum::{
    extract::Request,
    http::{HeaderMap, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use rss_mdm_identity_http::ClientAddress;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Copy)]
pub(crate) enum Peer {
    Direct(IpAddr),
    Programmatic(IpAddr),
    Gateway,
}

impl Peer {
    fn address(self, headers: &mut HeaderMap) -> Result<IpAddr, Error> {
        const SOURCE: &str = "x-forwarded-for";
        if headers.keys().any(|name| {
            let name = name.as_str();
            matches!(name, "forwarded" | "x-real-ip")
                || (name.starts_with("x-forwarded-") && name != SOURCE)
        }) {
            return Err(Error::Malformed);
        }
        match self {
            Self::Direct(ip) | Self::Programmatic(ip) => {
                if headers.contains_key(SOURCE) {
                    return Err(Error::Forbidden);
                }
                Ok(ip)
            }
            Self::Gateway => {
                if headers.contains_key(header::AUTHORIZATION) || headers.contains_key("x-api-key")
                {
                    return Err(Error::Forbidden);
                }
                let mut values = headers.get_all(SOURCE).iter();
                let ip = values
                    .next()
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<IpAddr>().ok())
                    .ok_or(Error::Malformed)?
                    .to_canonical();
                if values.next().is_some()
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || ip == IpAddr::V4(Ipv4Addr::BROADCAST)
                {
                    return Err(Error::Malformed);
                }
                headers.remove(SOURCE);
                Ok(ip)
            }
        }
    }
}

pub(crate) fn bind(request: &mut Request) -> Result<(), Error> {
    let peer = request
        .extensions()
        .get::<Peer>()
        .copied()
        .ok_or(Error::Forbidden)?;
    let ip = peer.address(request.headers_mut())?;
    request.extensions_mut().insert(ClientAddress(ip));
    Ok(())
}

pub(crate) async fn cookie_route(request: Request, next: Next) -> Response {
    // Embedded MDM binds ClientAddress in its own authenticated gateway. Only the
    // standalone gateway topology distinguishes direct programmatic connections.
    if request.extensions().get::<ClientAddress>().is_none()
        || matches!(
            request.extensions().get::<Peer>(),
            Some(Peer::Programmatic(_))
        )
    {
        return Error::Forbidden.into_response();
    }
    next.run(request).await
}

pub(crate) async fn bearer_route(
    axum::extract::State(authorization): axum::extract::State<
        std::sync::Arc<rss_mdm_authorization_service::Store>,
    >,
    request: Request,
    next: Next,
) -> Response {
    let Some(Peer::Direct(ip) | Peer::Programmatic(ip)) = request.extensions().get::<Peer>() else {
        return Error::Forbidden.into_response();
    };
    if let Err(error) = authorization.require_api_source(*ip).await {
        return Error::from(error).into_response();
    }
    next.run(request).await
}
