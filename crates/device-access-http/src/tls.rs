//! DA TLS preparation delegates connection capacity, HTTP budgets and drain to RSS.
//! ref: rss aa7d4d72a06046691a07237c63a336d8100e9900 crates/axum/src/server.rs.
use crate::Services;
use axum::Extension;
use rss_axum::{AcceptedConnectionInfo, ConnectionTransport, EstablishedTransport};
use rss_mdm_certificate::ClientCertificateEvidence;
use std::{net::SocketAddr, sync::Arc};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer},
    },
    server::TlsStream,
};
#[derive(Clone)]
struct Peer(Option<ClientCertificateEvidence>);
struct Transport(TlsAcceptor);
impl ConnectionTransport for Transport {
    type Io = TlsStream<TcpStream>;
    type Metadata = Peer;
    type Guard = ();
    type Error = std::io::Error;
    async fn prepare(
        &self,
        tcp: TcpStream,
        _: SocketAddr,
    ) -> Result<EstablishedTransport<Self::Io, Peer, ()>, Self::Error> {
        let tls = self.0.accept(tcp).await?;
        let peer = ClientCertificateEvidence::from_tls(&tls).map_err(std::io::Error::other)?;
        Ok(EstablishedTransport::new(tls, Peer(peer), ()))
    }
}
/// Prepare a managed listener using the live registration verifier, including anonymous bootstrap.
/// The host supplies validated capacity, TLS/establishment/header budgets and drain policy.
/// RSS retains each connection from TCP acceptance through HTTP completion and shutdown.
pub fn registration(
    tcp: TcpListener,
    certificates: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    services: Arc<Services>,
    policy: rss_axum::Http1ServePolicy,
) -> std::io::Result<rss_runtime::ManagedTaskRegistration> {
    let config = ServerConfig::builder()
        .with_client_cert_verifier(rss_mdm_certificate::possession_verifier())
        .with_single_cert(certificates, key)
        .map_err(std::io::Error::other)?;
    let router = crate::router(Some(services))
        .into_checked_axum(rss_mdm_http_contract::module::Listener::Da)
        .layer(axum::middleware::from_fn(
            |Extension(info): Extension<AcceptedConnectionInfo<Peer>>,
             mut request: axum::extract::Request,
             next: axum::middleware::Next| async move {
                if let Some(evidence) = &info.metadata().0 {
                    request.extensions_mut().insert(evidence.clone());
                }
                next.run(request).await
            },
        ));
    Ok(rss_axum::serve_http1_registration(
        tcp,
        router,
        Transport(TlsAcceptor::from(Arc::new(config))),
        "da-http",
        policy,
    ))
}

/// TLS identity and HTTP attribution are configured together for the standalone browser port.
/// ref: rustls 0.23.46 rustls/src/webpki/client_verifier.rs.
pub struct BrowserTls {
    acceptor: TlsAcceptor,
    gateway_enabled: bool,
}

impl BrowserTls {
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        gateway_roots: Option<tokio_rustls::rustls::RootCertStore>,
    ) -> std::io::Result<Self> {
        let gateway_enabled = gateway_roots.is_some();
        let builder = ServerConfig::builder();
        let builder = match gateway_roots {
            Some(roots) => {
                // Programmatic clients may connect anonymously. Only a verified client leaf
                // from the dedicated gateway CA can attest browser request sources.
                let verifier =
                    tokio_rustls::rustls::server::WebPkiClientVerifier::builder(roots.into())
                        .allow_unauthenticated()
                        .build()
                        .map_err(std::io::Error::other)?;
                builder.with_client_cert_verifier(verifier)
            }
            None => builder.with_no_client_auth(),
        };
        let config = builder
            .with_single_cert(chain, key)
            .map_err(std::io::Error::other)?;
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            gateway_enabled,
        })
    }

    pub fn serve(
        self,
        tcp: TcpListener,
        router: axum::Router,
        policy: rss_axum::Http1ServePolicy,
    ) -> rss_runtime::ManagedTaskRegistration {
        let gateway_enabled = self.gateway_enabled;
        let router = router.layer(axum::middleware::from_fn(
            move |Extension(info): Extension<AcceptedConnectionInfo<Peer>>,
                  mut request: axum::extract::Request,
                  next: axum::middleware::Next| async move {
                use crate::browser_ingress::Peer;
                let ip = info.socket_peer().ip().to_canonical();
                let peer = if !gateway_enabled {
                    Peer::Direct(ip)
                } else if info.metadata().0.is_some() {
                    Peer::Gateway
                } else {
                    Peer::Programmatic(ip)
                };
                request.extensions_mut().insert(peer);
                next.run(request).await
            },
        ));
        rss_axum::serve_http1_registration(
            tcp,
            router,
            Transport(self.acceptor),
            "da-browser",
            policy,
        )
    }
}
