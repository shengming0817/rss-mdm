//! Real TLS, HTTP adapter and persisted SyncML package recovery with the real business participant.
#[path = "fixture.rs"]
mod fixture;
mod identity_cases;
#[path = "wake.rs"]
mod wake;
use crate::{
    authority_t2_support::Context, command_runtime_t2_support as command,
    native_identity_t2_support as identity,
};
use anyhow::Result;
use axum::{
    extract::{ConnectInfo, Request, State},
    middleware::Next,
    response::Response,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use fixture::Fixture;
use rss_mdm_windows_mdm::{CodecLimits, Secret, syncml as s};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
#[derive(Clone)]
struct Peer {
    address: SocketAddr,
    certificate: Option<rss_mdm_certificate::ClientCertificateEvidence>,
}
impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Peer")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}
struct Listener {
    tcp: tokio::net::TcpListener,
    tls: TlsAcceptor,
}
impl axum::serve::Listener for Listener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = Peer;
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let Ok((socket, address)) = self.tcp.accept().await else {
                continue;
            };
            let gateway = rss_mdm_certificate::GatewayConnection::from_stream(
                &socket,
                "127.0.0.1".parse().unwrap(),
            )
            .unwrap();
            let Ok(stream) = self.tls.accept(socket).await else {
                continue;
            };
            use x509_cert::der::{Decode, EncodePem};
            let der = &stream.get_ref().1.peer_certificates().unwrap()[0];
            let pem = x509_cert::Certificate::from_der(der)
                .unwrap()
                .to_pem(x509_cert::der::pem::LineEnding::LF)
                .unwrap();
            let certificate = gateway.client_certificate(&pem).unwrap();
            return (
                stream,
                Peer {
                    address,
                    certificate: Some(certificate),
                },
            );
        }
    }
    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(Peer {
            address: self.tcp.local_addr()?,
            certificate: None,
        })
    }
}
impl<'a> axum::extract::connect_info::Connected<axum::serve::IncomingStream<'a, Listener>>
    for Peer
{
    fn connect_info(stream: axum::serve::IncomingStream<'a, Listener>) -> Self {
        stream.remote_addr().clone()
    }
}
async fn attest(
    State(admission): State<Arc<crate::native::admission::Admission>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    mut request: Request,
    next: Next,
) -> Response {
    request
        .extensions_mut()
        .insert(peer.certificate.expect("actual TLS handshake"));
    request.extensions_mut().insert(
        admission
            .gate(peer.address.ip())
            .expect("isolated transport budget"),
    );
    next.run(request).await
}
struct Host {
    receipts: crate::owner_storage::OwnerRuntime,
    state: Arc<rss_mdm_windows_channel::HttpState>,
    address: SocketAddr,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
    assembly: Fixture,
    lifecycle: rss_runtime::ShutdownStack,
    control: rss_runtime::AdmissionControl,
}
impl Host {
    async fn close(self) -> Result<()> {
        self.control.close();
        let mut drain = self.lifecycle.shutdown();
        anyhow::ensure!(
            drain.wait().await.as_ref().is_ok_and(|r| r.is_clean()),
            "lifecycle drain"
        );
        self.stop
            .send(())
            .map_err(|_| anyhow::anyhow!("listener stopped early"))?;
        tokio::time::timeout(Duration::from_secs(15), self.task).await???;
        anyhow::ensure!(
            tokio::net::TcpStream::connect(self.address).await.is_err(),
            "listener must close"
        );
        self.receipts.runtime.close().await;
        Fixture::close(self.assembly).await
    }
}
async fn host(
    c: &Context,
    n: &identity::Native,
    w: Arc<rss_mdm_windows_channel::Windows>,
) -> Result<Host> {
    host_with_configuration(c, n, w, None, false).await
}
#[allow(
    clippy::disallowed_methods,
    reason = "the real host monotonic clock is part of this fixture"
)]
async fn host_with_provider(
    c: &Context,
    n: &identity::Native,
    w: Arc<rss_mdm_windows_channel::Windows>,
    provider: Option<(u16, reqwest::Certificate)>,
) -> Result<Host> {
    host_with_configuration(c, n, w, provider, false).await
}
#[allow(
    clippy::disallowed_methods,
    reason = "the real host monotonic clock is part of this fixture"
)]
async fn host_with_configuration(
    c: &Context,
    n: &identity::Native,
    w: Arc<rss_mdm_windows_channel::Windows>,
    provider: Option<(u16, reqwest::Certificate)>,
    native_software: bool,
) -> Result<Host> {
    let receipts = crate::owner_storage::OwnerRuntime::open(
        &c.inputs.database(&c.profile, "mdm_wns_runtime"),
        c.execution(),
        crate::background::WNS_RECEIPT_CONNECTIONS,
        c.audit.clone(),
        "wns-receipts-t2",
        |_| {},
    )
    .await?;
    let configure: fn(&mut serde_json::Value) = if native_software {
        |config| config["software_distribution"]["mdm_enabled"] = true.into()
    } else {
        |_| {}
    };
    let a = Fixture::open_with(c, configure).await?;
    let monotonic = Arc::new(crate::Monotonic(std::time::Instant::now));
    let audit = Arc::new(
        c.audit
            .on_runtime(
                a.resources.storage.runtime.clone(),
                c.execution(),
                &rss_mdm_audit_integration::budget::AuditBudget::new(Duration::from_secs(5))
                    .control(),
            )
            .await?,
    );
    let requests = Arc::new(tokio::sync::Semaphore::new(128 * 1024 * 1024));
    let providers = w.providers.clone();
    let pki = Arc::new(rss_mdm_pki_service::registry::Registry::new(
        rss_mdm_install_support::StorageProfile::Mdm,
        c.database.archive_pool(),
        c.audit.clone(),
        c.execution(),
        providers.clone(),
    ));
    // Original native fixture material, consumed by the same current-trust owner as production.
    let material = command::seed_transaction(c).await?;

    material.commit().await?;
    let policy = crate::identity::policy::RuntimePolicy::installation();
    let compiled = policy.compile(
        rss_identity_core::InstanceId::parse(&c.inputs.installation.instance_id)?,
        rss_audit_postgres::Integrity::Plain,
    )?;
    let verifier = Arc::new(rss_identity_oidc::entra::HttpEntra::new(
        rss_mdm_device_access_runtime::oidc::provider_clock(),
        compiled.transport,
        policy.jwks.max_token_bytes,
        compiled.jwks,
    )?);
    let windows = rss_mdm_windows_channel::runtime_materials::Runtime::new(
        w.enrollment_origin.clone(),
        w.management_origin.clone(),
        w.additional_management_origins.clone(),
        a.resources.protection.clone(),
        c.authority.clone(),
        verifier,
        monotonic.clone(),
    );
    let windows = Arc::new(match provider {
        Some((port, root)) => windows.with_loopback_provider(port, root),
        None => windows,
    });
    let state = Arc::new(rss_mdm_windows_channel::HttpState {
        pki,
        providers,
        storage: c.execution().storage(),
        expected_epoch: c.execution().epoch(),
        query_cursor: rss_mdm_query::cursor::CursorCodec::new(&[7; 32])?,
        protection: a.resources.protection.clone(),
        mount: rss_mdm_registration_service::device::ChannelMount::new(
            rss_mdm_install_support::StorageProfile::Mdm,
            rss_mdm_inventory::ReportSource::MdmWindows,
            rss_mdm_registration_service::Purpose::Primary,
        ),
        audit_store: c.audit.clone(),
        access: c.database.windows_store(),
        clock: Arc::new(identity::Clock),
        delivery: Arc::new(rss_mdm_windows_channel::management::exchange::Delivery {
            runtime: a.resources.storage.runtime.clone(),

            audit,
            protection: a.resources.protection.clone(),
            business: Arc::new(crate::assembly::windows_business::WindowsBusiness(
                a.service.clone(),
                a.configuration.clone(),
                a.collections.clone(),
                a.software.service.clone(),
                a.registration.native.clone(),
            )),
        }),
        enrollment_authority: a.registration.enrollment.clone(),
        departure: Arc::new(crate::assembly::windows_business::WindowsBusiness(
            a.service.clone(),
            a.configuration.clone(),
            a.collections.clone(),
            a.software.service.clone(),
            a.registration.native.clone(),
        )),
        credentials: Arc::new(crate::enrollment::credentials::Credentials::new(
            monotonic.clone(),
            32,
        )),
        devices: Arc::new(crate::device::DeviceService::new(
            c.database.registration(),
            c.audit.clone(),
        )),
        identity: Arc::new(
            rss_mdm_authorization_service::session::SessionAuthority::new(c.authority.clone()),
        ),
        windows: Some(windows),
    });
    let boundary = || rss_mdm_windows_channel::boundary::Envelope {
        request_budget: rss_axum::RequestBudget::new(std::time::Duration::from_secs(8)).unwrap(),

        host: "localhost".into(),
        clock: monotonic.clone(),
        audit_store: c.audit.clone(),
        buffered_bytes: requests.clone(),
    };
    let (_, router) = rss_mdm_windows_channel::routers(state.clone(), boundary(), boundary());
    let admission = crate::native::admission::Admission::new(monotonic, "windows-t2");
    let mut lifecycle = rss_runtime::ShutdownStack::try_new(
        rss_runtime::TotalDrainBudget::new(Duration::from_secs(15))?,
        Arc::new(crate::lifecycle::RuntimeTimer),
    )?;
    let (control, gate) = lifecycle
        .startup()?
        .commit()
        .finish_with_admission("windows-t2", Duration::from_secs(10));
    control.open()?;
    let router = router
        .layer(axum::middleware::from_fn(
            crate::native::admission::admit_windows,
        ))
        .into_checked_axum(rss_mdm_http_contract::module::Listener::WindowsManagement)
        .layer(axum::middleware::from_fn_with_state(admission, attest))
        .layer(axum::Extension(gate));
    let cert = CertificateDer::from_pem_file(n.directory.join("server.pem"))?;
    let key = PrivateKeyDer::from_pem_file(n.directory.join("server.key"))?;
    let tls = rustls::ServerConfig::builder()
        .with_client_cert_verifier(w.ca.verifier())
        .with_single_cert(vec![cert], key)?;
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = tcp.local_addr()?;
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        axum::serve(
            Listener {
                tcp,
                tls: TlsAcceptor::from(Arc::new(tls)),
            },
            router.into_make_service_with_connect_info::<Peer>(),
        )
        .with_graceful_shutdown(async {
            let _ = stopped.await;
        })
        .await
    });
    Ok(Host {
        receipts,
        state,
        address,
        stop,
        task,
        assembly: a,
        lifecycle,
        control,
    })
}
fn client(n: &identity::Native) -> Result<reqwest::Client> {
    let mut pem = std::fs::read(n.directory.join("client.pem"))?;
    pem.extend(std::fs::read(n.directory.join("client.key"))?);
    Ok(reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(reqwest::Certificate::from_der(&n.root)?)
        .identity(reqwest::Identity::from_pem(&pem)?)
        .timeout(Duration::from_secs(10))
        .build()?)
}
async fn send(client: &reqwest::Client, host: &Host, bytes: &[u8]) -> Result<Vec<u8>> {
    send_at(client, host, "/ManagementServer/MDM.svc", bytes).await
}
async fn send_at(
    client: &reqwest::Client,
    host: &Host,
    path: &str,
    bytes: &[u8],
) -> Result<Vec<u8>> {
    let r = response_at(client, host, path, bytes).await?;
    let status = r.status();
    let bytes = r.bytes().await?.to_vec();
    anyhow::ensure!(
        status.is_success(),
        "HTTP {status}: {}",
        String::from_utf8_lossy(&bytes)
    );
    Ok(bytes)
}
async fn response_at(
    client: &reqwest::Client,
    host: &Host,
    path: &str,
    bytes: &[u8],
) -> Result<reqwest::Response> {
    Ok(client
        .post(format!("https://{}{path}", host.address))
        .header("host", "localhost")
        .header("content-type", "application/vnd.syncml.dm+xml")
        .header("connection", "close")
        .body(bytes.to_vec())
        .send()
        .await?)
}
fn next(n: &identity::Native, id: u32, code: u16, final_message: bool) -> s::Message {
    s::Message {
        header: s::Header {
            session_id: 17,
            message_id: id,
            target: "https://localhost/ManagementServer/MDM.svc".into(),
            source: n.device.to_string(),
            credential: None,
            meta: None,
        },
        commands: vec![s::Command::Status(s::Status {
            id: 1,
            message_ref: id - 1,
            command_ref: 0,
            command: s::CommandName::SyncHdr,
            target_refs: vec![],
            source_refs: vec![],
            code,
            items: vec![],
            challenge: None,
            credential: None,
        })],
        final_message,
    }
}
pub(crate) async fn windows(
    c: &Context,
    n: &identity::Native,
) -> Result<Arc<rss_mdm_windows_channel::Windows>> {
    let protection = crate::device_material_support::protection(c)?;
    let trust = rss_mdm_device_trust::DeviceTrust::new(
        n.trust.clone(),
        rss_mdm_agent_wire::pki::Purpose::Windows,
        time::OffsetDateTime::now_utc().unix_timestamp(),
    )?;
    let ca = rss_mdm_device_trust::windows::WindowsDeviceTrust::from_trust(trust)?;
    let poll = serde_json::from_value(
        serde_json::json!({"interval_for_first_set_of_retries":1,"number_of_first_retries":3,"interval_for_second_set_of_retries":5,"number_of_second_retries":3,"interval_for_remaining_scheduled_retries":15,"number_of_remaining_scheduled_retries":0,"poll_on_login":false,"all_users_poll_on_first_login":false}),
    )?;
    let configuration = rss_mdm_windows_channel::protocol_identity(
        "https://localhost",
        "https://localhost",
        "rss-t2",
        &protection,
        &poll,
    )?;
    let csr = rss_mdm_certificate::windows::Csr::verify(&n.csr)?;
    let profile = ca
        .profile(
            &csr,
            &n.device,
            time::OffsetDateTime::now_utc().unix_timestamp(),
        )?
        .encode()?;
    let aad = rss_mdm_native_protection::ProtectionContext::new(
        c.tenant,
        &n.request.to_string(),
        "windows.registration-secrets",
        1,
    )?
    .derive();
    let secrets=protection.seal_bytes(&serde_json::to_vec(&serde_json::json!({"client_password":"client-secret","server_password":"server-secret","server_nonce":vec![7u8;32]}))?,&aad)?;
    let mut tx = command::seed_transaction(c).await?;
    sqlx::query("INSERT INTO mdm_windows.enrollment_configuration(tenant_id,provider_id,poll,lifetime,entra_callbacks) VALUES($1::uuid,'rss-t2',$2,$3,ARRAY[]::text[]) ON CONFLICT DO NOTHING").bind(c.tenant.to_string()).bind(serde_json::to_value(&poll)?).bind(serde_json::to_value(rss_mdm_certificate::windows::Lifetime::Production)?).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_access.enrollment_intents (tenant_id, request_id, csr, profile, issuer, configuration, device, credential, epoch, secrets, signing_attempt, protocol_device) VALUES (CAST($1 AS uuid), $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)").bind(c.tenant.to_string()).bind(n.request).bind(&n.csr).bind(profile).bind(&n.root).bind(configuration).bind(n.device.into_uuid()).bind(n.credential).bind(n.epoch).bind(secrets).bind(n.attempt).bind(n.device.to_string()).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_access.enrollment_certificates(tenant_id,request_id,certificate,server_nonce) VALUES($1::uuid,$2,$3,$4)").bind(c.tenant.to_string()).bind(n.request).bind(&n.certificate).bind(vec![7u8;32]).execute(&mut *tx).await?;
    tx.commit().await?;
    let w = Arc::new(rss_mdm_windows_channel::Windows::new(
        "https://localhost".into(),
        "https://localhost".into(),
        "rss-t2".into(),
        ca,
        Arc::new(rss_mdm_pki_service::providers::Providers::new(vec![])?),
        protection,
        poll,
    )?);
    Ok(w)
}

#[tokio::test]
#[ignore = "T2: actual TLS/HTTP, WNS revocation and persisted unfinished SyncML package across owner restart"]
async fn unfinished_package_resumes_after_restart_and_replays_exact_bytes() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let other = Context::open("shared", &[]).await?;
    let (held, c) = if other.tenant.to_string() < c.tenant.to_string() {
        (other, c)
    } else {
        (c, other)
    };
    let n = identity::seed(&c, "windows").await?;
    let w = windows(&c, &n).await?;
    let native_id = "Windows-DeviceID-MixedCase-01";
    assert!(rss_mdm_agent_wire::DeviceId::parse(native_id).is_err());
    let mut tx = command::seed_transaction(&c).await?;
    sqlx::query("UPDATE mdm_access.enrollment_intents SET protocol_device=$3 WHERE tenant_id=$1::uuid AND request_id=$2")
        .bind(c.tenant.to_string()).bind(n.request).bind(native_id).execute(&mut *tx).await?;
    tx.commit().await?;
    let native_next = |id, code, final_message| {
        let mut message = next(&n, id, code, final_message);
        message.header.source = native_id.into();
        message
    };
    let h = host(&c, &n, w.clone()).await?;
    // WNS OAuth qualification is a precondition, not the seam exercised here.
    // Persist the qualified material locally; this test sends no WNS network request.
    let tenant = c.tenant.to_string();
    let protection = &h.assembly.resources.protection;
    let mut tx = command::seed_transaction(&c).await?;
    let material = rss_mdm_windows_channel::wns_materials::prepare(
        &mut tx,
        &tenant,
        uuid::Uuid::new_v4(),
        "windows-protocol-test",
        &rss_mdm_windows_channel::wns_materials::Request {
            expected_revision: 0,
            package_family_name: "Rss.Test_0123456789abc".into(),
            sid: "ms-app://rss-test".to_owned().into(),
            client_secret: "test-secret".to_owned().into(),
        },
        protection,
    )
    .await?;
    sqlx::query("UPDATE mdm_wns.versions SET qualified_at=1,selected=true WHERE tenant_id=$1::uuid AND revision=$2")
        .bind(&tenant).bind(material.revision).execute(&mut *tx).await?;
    sqlx::query("UPDATE mdm_wns.heads SET desired_revision=$2 WHERE tenant_id=$1::uuid")
        .bind(&tenant)
        .bind(material.revision)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    assert!(h.state.windows(c.execution()).await?.push.is_some());
    let http = client(&n)?;
    let mut first = s::decode(
        include_bytes!("../../../../crates/windows-mdm/tests/fixtures/initialization.xml"),
        &CodecLimits::default(),
    )?;
    first.header.session_id = 17;
    first.header.target = "https://localhost/ManagementServer/MDM.svc".into();
    first.header.source = native_id.into();
    for command in &mut first.commands {
        if let s::Command::DevInfo { items, .. } = command {
            for item in items {
                if item.source.as_deref() == Some("./DevInfo/DevId") {
                    item.data = Some(Secret(native_id.into()));
                }
            }
        }
    }
    first.header.credential = Some(s::Credential {
        meta: s::Meta {
            media_type: Some("syncml:auth-basic".into()),
            format: Some("b64".into()),
            ..Default::default()
        },
        data: Secret(STANDARD.encode(format!("{}:client-secret", n.device.clone()))),
    });
    first.final_message = false;
    let response = send(&http, &h, &s::encode(&first, &CodecLimits::default())?).await?;
    assert!(
        !s::decode_request(&response, &CodecLimits::default())?
            .0
            .final_message
    );
    assert_eq!(
        s::decode_request(&response, &CodecLimits::default())?
            .0
            .header
            .target,
        native_id
    );
    let mut tx = command::seed_transaction(&c).await?;
    rss_mdm_windows_channel::wns_materials::revoke(
        &mut tx,
        &tenant,
        uuid::Uuid::new_v4(),
        "windows-protocol-test",
        &rss_mdm_windows_channel::wns_materials::RevokeRequest {
            expected_revision: material.revision,
            material_revision: material.revision,
        },
        protection,
    )
    .await?;
    tx.commit().await?;
    assert!(h.state.windows(c.execution()).await?.push.is_none());
    let substituted = s::encode(&next(&n, 2, 212, false), &CodecLimits::default())?;
    assert!(
        send(&http, &h, &substituted).await.is_err(),
        "internal UUID is not the native DeviceID"
    );
    let second = s::encode(&native_next(2, 212, false), &CodecLimits::default())?;
    send(&http, &h, &second).await?;
    let before:(String,i64)=sqlx::query_as("SELECT state, last_message FROM mdm_access.management_sessions WHERE tenant_id = CAST($1 AS uuid) AND device = $2 AND session_id = '17'").bind(c.tenant.to_string()).bind(n.device.into_uuid()).fetch_one(&c.operator).await?;
    assert_eq!(before, ("collecting".into(), 2));
    drop(http);
    h.close().await?;
    let h = host(&c, &n, w).await?;
    assert!(h.state.windows(c.execution()).await?.push.is_none());
    let http = client(&n)?;
    let third = s::encode(&native_next(3, 200, true), &CodecLimits::default())?;
    let response = send(&http, &h, &third).await?;
    let decoded = s::decode_request(&response, &CodecLimits::default())?.0;
    assert_eq!(decoded.header.session_id, 17);
    assert_eq!(decoded.header.message_id, 3);
    assert_eq!(decoded.header.target, native_id);
    assert!(
        decoded
            .commands
            .iter()
            .any(|cmd| matches!(cmd, s::Command::Get { .. })),
        "continuation must dispatch a real prerequisite query"
    );
    let count = || {
        sqlx::query_as::<_,(i64,i64)>("SELECT (SELECT count(*) FROM mdm_access.management_messages WHERE tenant_id = CAST($1 AS uuid) AND device = $2 AND session_id = '17'), (SELECT count(*) FROM mdm_windows.capability_queries WHERE tenant_id = CAST($1 AS uuid) AND device = $2 AND session_id = '17')").bind(c.tenant.to_string()).bind(n.device.into_uuid()).fetch_one(&c.operator)
    };
    let committed = count().await?;
    assert_eq!(committed, (3, 1));
    assert_eq!(send(&http, &h, &third).await?, response);
    assert_eq!(count().await?, committed);
    let wrong = s::encode(&native_next(5, 200, true), &CodecLimits::default())?;
    assert!(send(&http, &h, &wrong).await.is_err());
    assert_eq!(count().await?, committed);
    // Retention has its own discovery cursor. Two batches must drain without a wake
    // while the live session and its replayable responses stay intact.
    let discovery = c.database.archive_pool();
    let discovered = || {
        sqlx::query_scalar::<_,bool>(
        "SELECT EXISTS(SELECT FROM mdm_windows.retention_scopes(NULL,NULL) WHERE tenant_id=$1::uuid)")
        .bind(c.tenant.to_string()).fetch_one(&discovery)
    };
    assert!(!discovered().await?);
    let mut tx = command::seed_transaction(&c).await?;
    let seeded = sqlx::query("INSERT INTO mdm_access.management_sessions
        (tenant_id,device,protocol_epoch,session_id,credential,state,last_message,client_authenticated,login_user,nonce,expires_at)
        SELECT s.tenant_id,s.device,s.protocol_epoch,n::text,s.credential,'superseded',s.last_message,s.client_authenticated,
               s.login_user,s.nonce,statement_timestamp()-interval '1 second'
        FROM mdm_access.management_sessions s CROSS JOIN generate_series(100,132) n
        WHERE s.tenant_id=$1::uuid AND s.device=$2 AND s.session_id='17'")
        .bind(c.tenant.to_string()).bind(n.device.into_uuid()).execute(&mut *tx).await?;
    assert_eq!(seeded.rows_affected(), 33);
    tx.commit().await?;
    let prior = identity::seed(&held, "windows").await?;
    let mut seed = command::seed_transaction(&held).await?;
    sqlx::query("INSERT INTO mdm_access.management_sessions(tenant_id,device,protocol_epoch,session_id,credential,state,last_message,client_authenticated,login_user,nonce,expires_at)
        VALUES($1::uuid,$2,$3,'101',$4,'superseded',1,true,false,$5,clock_timestamp()-interval '1 second')")
        .bind(held.tenant.to_string()).bind(prior.device.into_uuid()).bind(prior.epoch).bind(prior.credential)
        .bind([0u8;16].as_slice()).execute(&mut *seed).await?;
    sqlx::query("INSERT INTO mdm_windows.push_queries(tenant_id,device,protocol_epoch,credential,session,message,command,configuration,request)
        VALUES($1::uuid,$2,$3,$4,101,1,1024,$5,$6)")
        .bind(held.tenant.to_string()).bind(prior.device.into_uuid()).bind(prior.epoch).bind(prior.credential)
        .bind([0u8;32].as_slice()).bind([0u8;68].as_slice()).execute(&mut *seed).await?;
    seed.commit().await?;
    let mut lock = command::seed_transaction(&held).await?;
    let lock_pid:i32=sqlx::query_scalar("SELECT pg_backend_pid() FROM mdm_windows.push_queries WHERE tenant_id=$1::uuid AND device=$2 FOR UPDATE")
        .bind(held.tenant.to_string()).bind(prior.device.into_uuid()).fetch_one(&mut *lock).await?;

    assert!(discovered().await?);
    let mut stack = rss_runtime::ShutdownStack::try_new(
        rss_runtime::TotalDrainBudget::new(Duration::from_secs(15))?,
        Arc::new(crate::lifecycle::RuntimeTimer),
    )?;
    let mut launch = stack.startup()?.commit();
    launch.stage_deferred_task_with_token(
        rss_mdm_windows_channel::retention::registration(
            h.state.clone(),
            Arc::new(tokio::sync::Notify::new()),
        )
        .critical(),
    );
    launch.finish();
    let drained = tokio::time::timeout(Duration::from_secs(15), async {
        while discovered().await? {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))",
            )
            .bind(lock_pid)
            .fetch_one(&held.operator)
            .await?;
            if blocked {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok::<_, sqlx::Error>(())
    })
    .await;
    lock.rollback().await?;
    drained??;
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let remains:bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM mdm_access.management_sessions WHERE tenant_id=$1::uuid AND session_id='101')")
                .bind(held.tenant.to_string()).fetch_one(&held.operator).await?;
            if !remains { break; }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok::<_, sqlx::Error>(())
    }).await??;
    assert!(stack.shutdown().join().await?.is_clean());
    held.close().await;
    let retained: Vec<String> = sqlx::query_scalar("SELECT session_id FROM mdm_access.management_sessions WHERE tenant_id=$1::uuid AND device=$2 ORDER BY session_id")
        .bind(c.tenant.to_string()).bind(n.device.into_uuid()).fetch_all(&c.operator).await?;
    assert_eq!(retained, ["17"]);
    assert_eq!(send(&http, &h, &third).await?, response);
    assert_eq!(count().await?, committed);
    drop(http);
    h.close().await?;
    c.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "T2: revoke a Windows registration through the real MDM runtime role and replay the original receipt"]
async fn windows_revocation_preserves_device_access_role_isolation() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let n = identity::seed(&c, "windows").await?;
    let account = c
        .account(&[rss_mdm_authorization_service::Permission::Credentials])
        .await?;
    let proof = c.authenticate(&account).await?;
    let devices = crate::device::DeviceService::new(c.database.registration(), c.audit.clone());
    let da_binding_access: bool = sqlx::query_scalar(
        "SELECT has_any_column_privilege('mdm_access','rss_da.bindings','SELECT,UPDATE')",
    )
    .fetch_one(&c.operator)
    .await?;
    assert!(!da_binding_access);
    let operation = uuid::Uuid::new_v4();
    let audit = || -> Result<_> {
        let audit = c.request(&proof)?;
        audit.operation(
            operation,
            "credential_revoke",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        Ok(audit)
    };
    let receipt = devices
        .revoke_inner(&proof, &n.device, operation, &audit()?)
        .await?;
    let replay = devices
        .revoke_inner(&proof, &n.device, operation, &audit()?)
        .await?;
    assert_eq!(receipt, replay);
    let state: (String, String, bool) = sqlx::query_as(
        "SELECT r.state,k.state,s.enabled FROM mdm_access.devices r \
         JOIN mdm_access.credentials k ON (r.tenant_id,r.id)=(k.tenant_id,k.device) \
         JOIN mdm_access.report_sources s ON (r.tenant_id,r.id)=(s.tenant_id,s.device) \
         WHERE r.tenant_id=$1::uuid AND r.id=$2 AND k.id=$3 AND s.source='mdm.windows'",
    )
    .bind(c.tenant.to_string())
    .bind(n.device.into_uuid())
    .bind(n.credential)
    .fetch_one(&c.operator)
    .await?;
    assert_eq!(state, ("revoked".into(), "revoked".into(), false));
    drop(devices);
    c.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "T2: installation facts use the channel adapter and original SQL transaction"]
async fn installation_facts_correlate_receipts_and_post_dispatch_collection() -> Result<()> {
    use rss_mdm_windows_channel::results::{InstallationDelivery as Delivery, InstallationRead};
    use uuid::Uuid;
    let c = Context::open("shared", &[]).await?;
    let n = identity::seed(&c, "windows").await?;
    let a = Fixture::open(&c).await?;
    let operation = Uuid::new_v4();
    let before = Uuid::new_v4();
    let after = Uuid::new_v4();
    let mut tx = command::seed_transaction(&c).await?;
    let command_device = Uuid::new_v4();
    let sentinel = Uuid::new_v4();
    let prepared = Uuid::new_v4();
    let unrelated = Uuid::new_v4();
    let msi_uri = rss_mdm_windows_mdm::software::property(
        rss_mdm_windows_mdm::native::Scope::Device,
        "11111111-1111-4111-8111-111111111111",
        "DownloadInstall",
    )?;
    let other_uri = "./Vendor/MSFT/EnterpriseDesktopAppManagement";
    sqlx::query("INSERT INTO mdm_access.command_authorities (tenant_id, device, command_device, generation, epoch) VALUES (CAST($1 AS uuid), $2, $3, 1, 1)").bind(c.tenant.to_string()).bind(n.device.into_uuid()).bind(command_device).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO rss_device_command.authorities(tenant_id,device_id,generation,authority_epoch) VALUES($1::uuid,$2,1,1)").bind(c.tenant.to_string()).bind(command_device).execute(&mut *tx).await?;
    for id in [operation, sentinel, prepared, unrelated] {
        sqlx::query("INSERT INTO rss_device_command.commands(tenant_id,command_id,device_id,generation,authority_epoch,expected_digest,deadline,queued_at,outbox_domain,outbox_message_id,outbox_fingerprint,status,dispatched_at,version) VALUES($1::uuid,$2,$3,1,1,$4,100000000000000000,1,'mdm.commands.v1',$2,$4,'published',1,2)").bind(c.tenant.to_string()).bind(id.to_string()).bind(command_device).bind(vec![0u8;32]).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO mdm_windows.native_commands (tenant_id, id, device) VALUES (CAST($1 AS uuid), $2, $3)").bind(c.tenant.to_string()).bind(id).bind(n.device.into_uuid()).execute(&mut *tx).await?;
    }
    for (ordinal, phase, status, accepted, id, kind, uri) in [
        (1i64, "prepare", 500i32, true, operation, "exec", other_uri),
        (2, "execute", 202, true, operation, "exec", other_uri),
        (3, "execute", 500, false, operation, "exec", other_uri),
        (4, "observe", 500, true, operation, "exec", other_uri),
        (5, "execute", 500, true, sentinel, "exec", other_uri),
        (6, "prepare", 418, true, prepared, "add", msi_uri.as_str()),
        (7, "prepare", 418, true, unrelated, "add", other_uri),
    ] {
        let attempt = Uuid::new_v4();
        sqlx::query("INSERT INTO mdm_windows.attempts (tenant_id, id, operation, device, ordinal, credential, session, message, phase, request, protocol_epoch) VALUES (CAST($1 AS uuid), $2, $3, $4, $5, $6, 17, 1, $7, $8, $9)").bind(c.tenant.to_string()).bind(attempt).bind(id).bind(n.device.into_uuid()).bind(ordinal).bind(n.credential).bind(phase).bind(vec![0u8;68]).bind(n.epoch).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO mdm_windows.attempt_items(tenant_id,attempt,command,item_ordinal,kind,uri,status,receipt_accepted) VALUES($1::uuid,$2,2048,0,$5,$6,$3,$4)").bind(c.tenant.to_string()).bind(attempt).bind(status).bind(accepted).bind(kind).bind(uri).execute(&mut *tx).await?;
    }
    let state = serde_json::json!({"probes":[],"statuses":[200],"values":["1"]});
    for (snapshot, first_command) in [(before, 2048i64), (after, 2049)] {
        sqlx::query("INSERT INTO mdm_access.collection_runs (tenant_id, id, device, source, epoch, scope, sequence, started_at, attempts, result, evidence) VALUES (CAST($1 AS uuid), $2, $3, 'mdm.windows', $4, 'device', $5, 1, '{\"fields\":{}}', 'pending', '{}')")
            .bind(c.tenant.to_string()).bind(snapshot).bind(n.device.into_uuid()).bind(n.epoch).bind(first_command).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO mdm_windows.collections (tenant_id, id, device, session_id, request_message, first_command, kind, template_state, channel_state, protocol_epoch) VALUES (CAST($1 AS uuid), $2, $3, '17', 1, $4, 'agent', $5, $6, $7)")
            .bind(c.tenant.to_string()).bind(snapshot).bind(n.device.into_uuid()).bind(first_command).bind(vec![0u8;68]).bind(&state).bind(n.epoch).execute(&mut *tx).await?;
    }
    sqlx::query("SET LOCAL ROLE mdm_command_runtime")
        .execute(&mut *tx)
        .await?;
    for (device, snapshot, expected_delivery, correlated) in [
        (n.device, before, Delivery::Acknowledged, false),
        (n.device, after, Delivery::Acknowledged, true),
        (
            rss_mdm_agent_wire::DeviceId::new_v4(),
            after,
            Delivery::Unknown,
            false,
        ),
    ] {
        let facts = rss_mdm_windows_channel::results::Results {
            protection: a.resources.protection.clone(),
        }
        .installations(
            &mut tx,
            c.tenant,
            &[InstallationRead {
                id: operation,
                device,

                snapshot: Some(snapshot),
            }],
        )
        .await?;
        assert_eq!(facts[&operation].delivery, expected_delivery);
        assert_eq!(
            facts[&operation].channel_state.as_ref(),
            correlated.then_some(&state)
        );
    }
    for (id, expected) in [
        (sentinel, Delivery::Rejected),
        (prepared, Delivery::Unknown),
        (unrelated, Delivery::Rejected),
    ] {
        let facts = rss_mdm_windows_channel::results::Results {
            protection: a.resources.protection.clone(),
        }
        .installations(
            &mut tx,
            c.tenant,
            &[InstallationRead {
                id,
                device: n.device,
                snapshot: Some(after),
            }],
        )
        .await?;
        assert_eq!(facts[&id].delivery, expected);
    }
    // Same borrowed transaction sees uncommitted receipt progress; no second checkout can substitute.
    sqlx::query("UPDATE mdm_windows.attempt_items i SET receipt_accepted=false FROM mdm_windows.attempts a WHERE (i.tenant_id,i.attempt)=(a.tenant_id,a.id) AND a.tenant_id=$1::uuid AND a.operation=$2 AND a.phase='execute'")
        .bind(c.tenant.to_string()).bind(operation).execute(&mut *tx).await?;
    let facts = rss_mdm_windows_channel::results::Results {
        protection: a.resources.protection.clone(),
    }
    .installations(
        &mut tx,
        c.tenant,
        &[InstallationRead {
            id: operation,
            device: n.device,

            snapshot: None,
        }],
    )
    .await?;
    assert_eq!(
        facts[&operation].delivery,
        Delivery::Rejected,
        "accepted prepare failure is authoritative without an accepted execute receipt"
    );
    tx.rollback().await?;
    let persisted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mdm_windows.attempts WHERE tenant_id=$1::uuid AND operation=$2",
    )
    .bind(c.tenant.to_string())
    .bind(operation)
    .fetch_one(&c.operator)
    .await?;
    assert_eq!(persisted, 0);
    Fixture::close(a).await?;
    c.close().await;
    Ok(())
}

/// Legal signed channel material; binding and renewal below use the production identity owner.
async fn protocol_peer(c: &Context, n: &identity::Native, label: &str) -> Result<identity::Native> {
    use uuid::Uuid;
    let request = Uuid::new_v4();
    let attempt = Uuid::new_v4();
    let output = tokio::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../hack/native_protocol_materials.py"
        ))
        .arg(&c.inputs.directory)
        .args([
            "windows",
            &n.device.to_string(),
            &request.to_string(),
            &attempt.to_string(),
            label,
        ])
        .output()
        .await?;
    anyhow::ensure!(
        output.status.success(),
        "independent native certificate material"
    );
    let paths: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let directory = std::path::PathBuf::from(paths["directory"].as_str().unwrap());
    Ok(identity::Native {
        certificate: identity::der("x509", &directory.join("client.pem")).await?,
        csr: identity::der("req", &directory.join("client.csr")).await?,
        directory,
        request,
        attempt,
        credential: Uuid::new_v4(),
        epoch: Uuid::new_v4(),
        device: n.device,
        root: n.root.clone(),
        trust: n.trust.clone(),
    })
}

fn first_package(
    n: &identity::Native,
    path: &str,
    password: &str,
    session: u32,
) -> Result<Vec<u8>> {
    let mut first = s::decode(
        include_bytes!("../../../../crates/windows-mdm/tests/fixtures/initialization.xml"),
        &CodecLimits::default(),
    )?;
    first.header.session_id = session;
    first.header.target = format!("https://localhost{path}");
    first.header.source = n.device.to_string();
    for command in &mut first.commands {
        if let s::Command::DevInfo { items, .. } = command {
            for item in items {
                if item.source.as_deref() == Some("./DevInfo/DevId") {
                    item.data = Some(Secret(n.device.to_string()));
                }
            }
        }
    }
    first.header.credential = Some(s::Credential {
        meta: s::Meta {
            media_type: Some("syncml:auth-basic".into()),
            format: Some("b64".into()),
            ..Default::default()
        },
        data: Secret(STANDARD.encode(format!("{}:{password}", n.device))),
    });
    first.final_message = false;
    Ok(s::encode(&first, &CodecLimits::default())?)
}

#[tokio::test]
#[ignore = "T2: production WinDC identity transactions and real TLS SyncML isolate equal session IDs"]
async fn declared_context_isolates_sessions_and_survives_exact_credential_replacement() -> Result<()>
{
    use rss_mdm_install_support::StorageProfile::Mdm;
    use rss_mdm_inventory::ReportSource::MdmWindows;
    use rss_mdm_registration_service::{
        Purpose,
        device::{self, store},
    };
    use sha2::{Digest, Sha256};
    use uuid::Uuid;
    let c = Context::open("shared", &[]).await?;
    let n = identity::seed(&c, "windows").await?;
    let w = windows(&c, &n).await?;
    let old_child = protocol_peer(&c, &n, "declared-old").await?;
    let child = protocol_peer(&c, &n, "declared").await?;
    let primary_mount = device::ChannelMount::new(Mdm, MdmWindows, Purpose::Primary);
    let declared_mount = device::ChannelMount::new(Mdm, MdmWindows, Purpose::WindowsDeclared);
    let parent_evidence =
        primary_mount.credential(c.execution(), Sha256::digest(&n.certificate).into())?;
    let child_evidence =
        declared_mount.credential(c.execution(), Sha256::digest(&child.certificate).into())?;
    let protection = crate::device_material_support::protection(&c)?;
    let aad = rss_mdm_native_protection::ProtectionContext::new(
        c.tenant,
        &child.request.to_string(),
        "windows.registration-secrets",
        1,
    )?
    .derive();
    let secrets = protection.seal_bytes(
        &serde_json::to_vec(&serde_json::json!({
            "client_password": "declared-secret", "server_password": "declared-server",
            "server_nonce": vec![9u8;32]
        }))?,
        &aad,
    )?;
    let profile =
        w.ca.profile(
            &rss_mdm_certificate::windows::Csr::verify(&child.csr)?,
            &n.device,
            time::OffsetDateTime::now_utc().unix_timestamp(),
        )?
        .encode()?;
    let mut tx = command::seed_transaction(&c).await?;
    sqlx::query(
        "UPDATE mdm_access.requests SET windows_profile='Full' WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(c.tenant.to_string())
    .bind(n.request)
    .execute(&mut *tx)
    .await?;
    let parent = store::management_in(Mdm, &mut tx, &parent_evidence).await?;
    let old_evidence =
        declared_mount.credential(c.execution(), Sha256::digest(&old_child.certificate).into())?;
    device::linked::request_in(Mdm, &mut tx, &parent, old_child.request, Uuid::new_v4()).await?;
    device::linked::bind_in(
        Mdm,
        &mut tx,
        &parent,
        &old_evidence,
        old_child.request,
        [old_child.credential, old_child.epoch],
    )
    .await?;
    device::linked::request_in(Mdm, &mut tx, &parent, child.request, Uuid::new_v4()).await?;
    let receipt = device::linked::bind_in(
        Mdm,
        &mut tx,
        &parent,
        &child_evidence,
        child.request,
        [child.credential, child.epoch],
    )
    .await?;
    assert_eq!(receipt.device, n.device);
    assert_ne!(receipt.epoch, n.epoch);
    // The primary enrollment query must select its credential while WinDC is also active.

    for peer in [&n, &child] {
        rss_mdm_pki_service::certificates::record_in(
            Mdm,
            &mut tx,
            &c.tenant.to_string(),
            "windows",
            &n.device,
            &n.trust.issuers[0].digest,
            &peer.certificate,
        )
        .await?;
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    assert!(
        rss_mdm_pki_service::certificates::current_native_credential_in(
            Mdm,
            &mut tx,
            &c.tenant.to_string(),
            &n.device,
            rss_mdm_agent_wire::pki::Purpose::Windows,
            now,
        )
        .await?
    );
    sqlx::query("SAVEPOINT primary_availability")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE mdm_access.credentials SET state='revoked' WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(c.tenant.to_string())
    .bind(n.credential)
    .execute(&mut *tx)
    .await?;
    assert!(
        !rss_mdm_pki_service::certificates::current_native_credential_in(
            Mdm,
            &mut tx,
            &c.tenant.to_string(),
            &n.device,
            rss_mdm_agent_wire::pki::Purpose::Windows,
            now,
        )
        .await?,
        "WinDC cannot make an unavailable primary credential usable"
    );
    sqlx::query("ROLLBACK TO SAVEPOINT primary_availability")
        .execute(&mut *tx)
        .await?;
    // Signed certificate and provisioning material are prerequisites to this session proof.
    sqlx::query("INSERT INTO mdm_access.enrollment_intents(tenant_id,request_id,csr,profile,issuer,configuration,device,credential,epoch,secrets,signing_attempt,protocol_device)
        SELECT tenant_id,$2,$3,$4,issuer,configuration,device,$5,$6,$7,$8,protocol_device FROM mdm_access.enrollment_intents WHERE tenant_id=$1::uuid AND request_id=$9")
        .bind(c.tenant.to_string()).bind(child.request).bind(&child.csr).bind(profile)
        .bind(child.credential).bind(child.epoch).bind(secrets).bind(child.attempt).bind(n.request)
        .execute(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_access.enrollment_certificates(tenant_id,request_id,certificate,server_nonce) VALUES($1::uuid,$2,$3,$4)")
        .bind(c.tenant.to_string()).bind(child.request).bind(&child.certificate).bind(vec![9u8;32])
        .execute(&mut *tx).await?;
    tx.commit().await?;
    let h = host(&c, &n, w.clone()).await?;
    identity_cases::prepare(&c, &n, &child, &old_child, &h.assembly).await?;
    let parent_http = client(&n)?;
    let child_http = client(&child)?;
    let parent_bytes = first_package(&n, "/ManagementServer/MDM.svc", "client-secret", 17)?;
    let child_bytes = first_package(
        &child,
        "/ManagementServer/Declared.svc",
        "declared-secret",
        17,
    )?;
    let parent_reply = send(&parent_http, &h, &parent_bytes).await?;
    let child_reply = send_at(
        &child_http,
        &h,
        "/ManagementServer/Declared.svc",
        &child_bytes,
    )
    .await?;
    assert_ne!(parent_reply, child_reply);
    // Finish each authenticated package before expecting native work to dispatch.
    let parent_work = s::encode(&next(&n, 2, 212, true), &CodecLimits::default())?;
    let mut child_work = next(&child, 2, 212, true);
    child_work.header.target = "https://localhost/ManagementServer/Declared.svc".into();
    let child_work = s::encode(&child_work, &CodecLimits::default())?;
    let parent_work_reply = send(&parent_http, &h, &parent_work).await?;
    let child_work_reply = send_at(
        &child_http,
        &h,
        "/ManagementServer/Declared.svc",
        &child_work,
    )
    .await?;
    identity_cases::routed(&c, &n, &child, &old_child).await?;
    let rows: Vec<(Uuid, Uuid, i64)> = sqlx::query_as(
        "SELECT protocol_epoch,credential,last_message FROM mdm_access.management_sessions
         WHERE tenant_id=$1::uuid AND device=$2 AND session_id='17' ORDER BY protocol_epoch",
    )
    .bind(c.tenant.to_string())
    .bind(n.device.into_uuid())
    .fetch_all(&c.operator)
    .await?;
    assert_eq!(rows.len(), 2);
    assert!(rows.contains(&(n.epoch, n.credential, 2)));
    assert!(rows.contains(&(child.epoch, child.credential, 2)));
    // Reload both contexts and replay each immutable transcript under its own epoch.
    h.close().await?;
    let h = host(&c, &n, w).await?;
    assert_eq!(send(&parent_http, &h, &parent_bytes).await?, parent_reply);
    assert_eq!(
        send_at(
            &child_http,
            &h,
            "/ManagementServer/Declared.svc",
            &child_bytes
        )
        .await?,
        child_reply
    );
    let messages: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mdm_access.management_messages WHERE tenant_id=$1::uuid AND device=$2 AND session_id='17'")
        .bind(c.tenant.to_string()).bind(n.device.into_uuid()).fetch_one(&c.operator).await?;
    assert_eq!(messages, 4);
    assert_eq!(
        send(&parent_http, &h, &parent_work).await?,
        parent_work_reply
    );
    assert_eq!(
        send_at(
            &child_http,
            &h,
            "/ManagementServer/Declared.svc",
            &child_work
        )
        .await?,
        child_work_reply
    );
    let renewed = protocol_peer(&c, &n, "declared-renewed").await?;
    let fingerprint = format!("{:x}", Sha256::digest(&renewed.certificate));
    let mut tx = command::seed_transaction(&c).await?;
    store::replace_mdm_credential_in(
        Mdm,
        &mut tx,
        &c.tenant.to_string(),
        &n.device,
        child.credential,
        &fingerprint,
    )
    .await?;
    assert!(
        store::replace_mdm_credential_in(
            Mdm,
            &mut tx,
            &c.tenant.to_string(),
            &n.device,
            child.credential,
            &fingerprint
        )
        .await
        .is_err(),
        "exact predecessor is single use"
    );
    let renewed_evidence =
        declared_mount.credential(c.execution(), Sha256::digest(&renewed.certificate).into())?;
    let active = store::management_in(Mdm, &mut tx, &renewed_evidence).await?;
    assert_eq!(*active.device(), n.device);
    assert_eq!(active.protocol_request(), Some(child.request));
    assert_eq!(active.epoch(), child.epoch);
    assert_ne!(active.credential(), child.credential);
    assert_eq!(
        store::management_in(Mdm, &mut tx, &parent_evidence)
            .await?
            .credential(),
        n.credential
    );
    assert!(
        store::management_in(Mdm, &mut tx, &child_evidence)
            .await
            .is_err()
    );
    let devices: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mdm_access.devices WHERE tenant_id=$1::uuid")
            .bind(c.tenant.to_string())
            .fetch_one(&mut *tx)
            .await?;
    assert_eq!(
        devices, 1,
        "WinDC and credential replacement never allocate a device"
    );
    tx.commit().await?;
    let renewed_http = client(&renewed)?;
    let renewed_bytes = first_package(
        &renewed,
        "/ManagementServer/Declared.svc",
        "declared-secret",
        18,
    )?;
    send_at(
        &renewed_http,
        &h,
        "/ManagementServer/Declared.svc",
        &renewed_bytes,
    )
    .await?;
    assert!(
        send_at(
            &child_http,
            &h,
            "/ManagementServer/Declared.svc",
            &child_bytes
        )
        .await
        .is_err()
    );
    assert_eq!(send(&parent_http, &h, &parent_bytes).await?, parent_reply);
    h.close().await?;
    c.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "T2: promoted Windows registration accepts a late Delete receipt and reads back the original effect"]
async fn promoted_policy_receives_delete_then_verifies_with_get() -> Result<()> {
    let mut c = Context::open("shared", &[]).await?;
    let n = identity::seed(&c, "windows").await?;
    let windows = windows(&c, &n).await?;
    let h = host(&c, &n, windows.clone()).await?;
    let id = uuid::Uuid::new_v4();
    // This dynamic text node has a documented Get and deletion proves absence.
    let configuration = serde_json::from_value(serde_json::json!({
        "target":{"kind":"device"},"apply":{"platform":"windows","request":{"kind":"sync_ml","request":{
            "kind":"node","node":"./Device/Vendor/MSFT/DMClient/Provider/*/FirstSyncStatus/CustomErrorText",
            "instance":["rss-t2"],"operation":"delete","value":null
        }}},"remove":null
    }))?;
    identity_cases::seed_group(
        &c,
        &n,
        &h.assembly.resources.protection,
        &configuration,
        &[id],
    )
    .await?;
    let mut tx = command::seed_transaction(&c).await?;
    sqlx::query("INSERT INTO mdm_windows.capabilities(tenant_id,device,protocol_epoch,os_version,edition,session,observed_at) VALUES($1::uuid,$2,$3,'10.0.22631.0',48,17,1)")
        .bind(c.tenant.to_string()).bind(n.device.into_uuid()).bind(n.epoch).execute(&mut *tx).await?;
    tx.commit().await?;
    let http = client(&n)?;
    let limits = CodecLimits::default();
    send(
        &http,
        &h,
        &first_package(&n, "/ManagementServer/MDM.svc", "client-secret", 17)?,
    )
    .await?;
    let request = s::encode(&next(&n, 2, 212, true), &limits)?;
    let sent = send(&http, &h, &request).await?;
    let sent = s::decode(&sent, &limits)?;
    let (delete, uri) = sent
        .commands
        .iter()
        .find_map(|cmd| match cmd {
            s::Command::Delete { id, items, .. } => Some((*id, items.first()?.target.clone()?)),
            _ => None,
        })
        .ok_or_else(|| anyhow::anyhow!("expected original Delete"))?;
    h.close().await?;
    c.promote_tenant().await?;
    let h = host(&c, &n, windows).await?;
    assert!(
        send(&http, &h, &request).await.is_err(),
        "cached mutation must be fenced"
    );
    let ack = |message: u32, cmd: u32, name, code| {
        let mut input = next(&n, message, 212, true);
        input.commands.push(s::Command::Status(s::Status {
            id: 2,
            message_ref: message - 1,
            command_ref: cmd,
            command: name,
            target_refs: vec![uri.clone()],
            source_refs: vec![],
            code,
            items: vec![],
            challenge: None,
            credential: None,
        }));
        s::encode(&input, &limits)
    };
    let response = send(&http, &h, &ack(3, delete, s::CommandName::Delete, 200)?).await?;
    let reply = s::decode(&response, &limits)?;
    assert!(reply.commands.iter().all(|c| !matches!(
        c,
        s::Command::Delete { .. }
            | s::Command::Replace { .. }
            | s::Command::Exec { .. }
            | s::Command::Add { .. }
    )));
    let status: String = sqlx::query_scalar(
        "SELECT status FROM rss_device_command.commands WHERE tenant_id=$1::uuid AND command_id=$2",
    )
    .bind(c.tenant.to_string())
    .bind(id.to_string())
    .fetch_one(&c.operator)
    .await?;
    assert_eq!(status, "received", "late native Execute receipt");
    // Business receipt settlement commits after preparing the ACK response. Start
    // the next real management session to collect the independently authorized Get.
    send(
        &http,
        &h,
        &first_package(&n, "/ManagementServer/MDM.svc", "client-secret", 18)?,
    )
    .await?;
    let mut poll = next(&n, 2, 212, true);
    poll.header.session_id = 18;
    let poll = s::encode(&poll, &limits)?;
    let response = send(&http, &h, &poll).await?;
    assert_eq!(
        send(&http, &h, &poll).await?,
        response,
        "lost readback response replays its exact bytes"
    );
    let reply = s::decode(&response, &limits)?;
    let get = reply
        .commands
        .iter()
        .find_map(|cmd| match cmd {
            s::Command::Get { id, items, .. }
                if items.iter().any(|i| i.target.as_deref() == Some(&uri)) =>
            {
                Some(*id)
            }
            _ => None,
        })
        .ok_or_else(|| anyhow::anyhow!("expected readback of original Delete"))?;
    let mut observed = s::decode(&ack(3, get, s::CommandName::Get, 404)?, &limits)?;
    observed.header.session_id = 18;
    send(&http, &h, &s::encode(&observed, &limits)?).await?;
    let (status,mutations):(String,i64)=sqlx::query_as("SELECT c.status,(SELECT count(*) FROM mdm_windows.attempts a WHERE a.tenant_id=c.tenant_id AND a.operation=$2 AND a.phase='execute') FROM rss_device_command.commands c WHERE tenant_id=$1::uuid AND command_id=$2::uuid::text")
        .bind(c.tenant.to_string()).bind(id).fetch_one(&c.operator).await?;
    assert_eq!((status.as_str(), mutations), ("applied", 1));
    h.close().await?;
    c.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "T2: current Windows polling skips a published historical native control and fences its cached Execute after promotion"]
async fn native_control_dispatch_and_replay_follow_the_authorized_epoch() -> Result<()> {
    use rss_mdm_device_service::control::device_control::{Action, Input};
    let mut c = Context::open("shared", &[]).await?;
    let n = identity::seed(&c, "windows").await?;
    let windows = windows(&c, &n).await?;
    let h = host(&c, &n, windows.clone()).await?;
    let mut tx = command::seed_transaction(&c).await?;
    sqlx::query("INSERT INTO mdm_windows.capabilities(tenant_id,device,protocol_epoch,os_version,edition,session,observed_at) VALUES($1::uuid,$2,$3,'10.0.22631.0',4,17,1)").bind(c.tenant.to_string()).bind(n.device.into_uuid()).bind(n.epoch).execute(&mut *tx).await?;
    tx.commit().await?;
    let account = c
        .account(&[rss_mdm_authorization_service::Permission::DeviceWipe])
        .await?;
    let proof = c.authenticate(&account).await?;
    let old = uuid::Uuid::from_u128(1);
    let input = |id| Input {
        operation_id: id,
        deadline: time::OffsetDateTime::now_utc().unix_timestamp() + 300,
        action: Action::Wipe { confirmed: true },
    };
    h.assembly
        .service
        .create_control(&proof, &n.device, &input(old), &c.request(&proof)?)
        .await?;
    assert_eq!(
        h.assembly
            .service
            .project_batch(c.execution(), vec![()])
            .await?
            .completed,
        1
    );
    let before = command::native_facts(&c, false, old).await?;
    assert_eq!(before["command"]["status"], "published");
    assert_eq!(before["attempts"], serde_json::json!([]));
    h.close().await?;
    c.promote_tenant().await?;
    let h = host(&c, &n, windows.clone()).await?;
    let proof = c.authenticate(&account).await?;
    let current = uuid::Uuid::from_u128(2);
    h.assembly
        .service
        .create_control(&proof, &n.device, &input(current), &c.request(&proof)?)
        .await?;
    assert_eq!(
        h.assembly
            .service
            .project_batch(c.execution(), vec![()])
            .await?
            .completed,
        1
    );
    let http = client(&n)?;
    let limits = CodecLimits::default();
    send(
        &http,
        &h,
        &first_package(&n, "/ManagementServer/MDM.svc", "client-secret", 17)?,
    )
    .await?;
    let request = s::encode(&next(&n, 2, 212, true), &limits)?;
    let sent = send(&http, &h, &request).await?;
    assert!(
        s::decode(&sent, &limits)?
            .commands
            .iter()
            .any(|cmd| matches!(cmd, s::Command::Exec { .. }))
    );
    let attempts:Vec<uuid::Uuid>=sqlx::query_scalar("SELECT operation FROM mdm_windows.attempts WHERE tenant_id=$1::uuid AND device=$2 AND phase='execute' ORDER BY operation").bind(c.tenant.to_string()).bind(n.device.into_uuid()).fetch_all(&c.operator).await?;
    assert_eq!(attempts, vec![current]);
    assert_eq!(command::native_facts(&c, false, old).await?, before);
    let issued = command::native_facts(&c, false, current).await?;
    h.close().await?;
    c.promote_tenant().await?;
    let h = host(&c, &n, windows).await?;
    let refused = response_at(&http, &h, "/ManagementServer/MDM.svc", &request).await?;
    assert_eq!(refused.status(), reqwest::StatusCode::FORBIDDEN);
    assert_eq!(
        refused.json::<serde_json::Value>().await?,
        serde_json::json!({"code":"permission_denied"})
    );
    assert_eq!(command::native_facts(&c, false, current).await?, issued);
    h.close().await?;
    c.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "T2: real MSI Execute receipts and Status/Version Get settle the original Software Run after promotion"]
async fn historical_msi_readback_settles_the_original_run() -> Result<()> {
    msi_promotion(false).await
}

#[tokio::test]
#[ignore = "T2: current MSI authorization resumes an existing Prepare node and alone executes after promotion"]
async fn current_msi_resumes_an_existing_prepare_node() -> Result<()> {
    msi_promotion(true).await
}

#[expect(
    clippy::cognitive_complexity,
    reason = "share the real MSI exchange while retaining each promotion cut and its original evidence in chronological order"
)]
async fn msi_promotion(after_prepare: bool) -> Result<()> {
    use crate::assembly::software_t2::{self as software, support as sw};
    use rss_mdm_agent_wire::runtime::PolicyEventDecision;
    use rss_mdm_software_service::deployment as owner;
    use uuid::Uuid;
    let mut c = Context::open("shared", &[]).await?;
    let n = identity::seed(&c, "windows").await?;
    let windows = windows(&c, &n).await?;
    sw::native_observation(&c, n.device, vec![]).await?;
    let object = rss_mdm_inventory_service::objects::DeviceObject {
        object: rss_mdm_agent_wire::ObjectRef::Endpoint(n.device),
        association_version: None,
        verified: true,
        members: vec![
            rss_mdm_registration_service::device::endpoints::PrimaryRegistration {
                device: n.device,
                channel: rss_mdm_inventory::Channel::Mdm,
            },
        ],
    };
    let scope = crate::planning_t2_support::published(&c, &object)
        .await?
        .scope;
    let resource = sw::software(&c, "late-msi-result").await?;
    let (policy, _) = sw::policy(
        &c,
        &resource,
        scope,
        rss_mdm_policy::SoftwareChannel::Mdm,
        vec![],
    )
    .await?;
    let target = owner::Target { device: n.device };
    let id = Uuid::new_v4();
    let fixture = software::reopen(&c).await?;
    assert!(matches!(
        sw::accept(&c, &fixture, policy, &target, id).await?,
        PolicyEventDecision::Accepted { .. }
    ));
    assert_eq!(
        fixture
            .software
            .service
            .project_batch(c.execution(), vec![()])
            .await?
            .completed,
        1
    );
    sw::recover_run(&c, &fixture, id, n.device).await?;
    assert_eq!(
        fixture
            .software
            .service
            .project_batch(c.execution(), vec![()])
            .await?
            .completed,
        1
    );
    fixture.close().await?;
    let source = command::native_facts(&c, true, id).await?["source"].clone();
    let mut tx = command::seed_transaction(&c).await?;
    sqlx::query("INSERT INTO mdm_windows.capabilities(tenant_id,device,protocol_epoch,os_version,edition,session,observed_at) VALUES($1::uuid,$2,$3,'10.0.22631.0',4,17,1)").bind(c.tenant.to_string()).bind(n.device.into_uuid()).bind(n.epoch).execute(&mut *tx).await?;
    tx.commit().await?;
    let h = host_with_configuration(&c, &n, windows.clone(), None, true).await?;
    let http = client(&n)?;
    let limits = CodecLimits::default();
    send(
        &http,
        &h,
        &first_package(&n, "/ManagementServer/MDM.svc", "client-secret", 17)?,
    )
    .await?;
    let bytes = send(&http, &h, &s::encode(&next(&n, 2, 212, true), &limits)?).await?;
    let prepared = s::decode(&bytes, &limits)?;
    let (add, uri) = prepared
        .commands
        .iter()
        .find_map(|command| match command {
            s::Command::Add { id, items, .. } => items.iter().find_map(|item| {
                item.target
                    .as_ref()
                    .filter(|uri| uri.ends_with("/DownloadInstall"))
                    .map(|uri| (*id, uri.clone()))
            }),
            _ => None,
        })
        .ok_or_else(|| anyhow::anyhow!("expected original MSI Prepare"))?;
    let msi_root = uri.strip_suffix("/DownloadInstall").unwrap().to_owned();
    let ack = |message, command_ref, command, target_refs, code| {
        let mut request = next(&n, message, 212, true);
        request.commands.push(s::Command::Status(s::Status {
            id: 2,
            message_ref: message - 1,
            command_ref,
            command,
            target_refs,
            source_refs: vec![],
            code,
            items: vec![],
            challenge: None,
            credential: None,
        }));
        request
    };
    let original_exec = if after_prepare {
        None // The device created the node, but its Add receipt has not reached us.
    } else {
        let bytes = send(
            &http,
            &h,
            &s::encode(
                &ack(3, add, s::CommandName::Add, vec![uri.clone()], 200),
                &limits,
            )?,
        )
        .await?;
        let executed = s::decode(&bytes, &limits)?;
        Some(
            executed
                .commands
                .iter()
                .find_map(|command| match command {
                    s::Command::Exec { id, .. } => Some(*id),
                    _ => None,
                })
                .ok_or_else(|| anyhow::anyhow!("expected original MSI Execute"))?,
        )
    };
    let old_facts = command::native_facts(&c, true, id).await?;
    let old_run: serde_json::Value = sqlx::query_scalar("SELECT to_jsonb(r) FROM mdm_software_deployment.action_runs r WHERE tenant_id=$1::uuid AND id=$2")
        .bind(c.tenant.to_string()).bind(id).fetch_one(&c.operator).await?;
    let old_items: Vec<serde_json::Value> = sqlx::query_scalar("SELECT to_jsonb(i) FROM mdm_windows.attempt_items i JOIN mdm_windows.attempts a ON (a.tenant_id,a.id)=(i.tenant_id,i.attempt) WHERE a.tenant_id=$1::uuid AND a.operation=$2 ORDER BY a.ordinal,i.command,i.item_ordinal")
        .bind(c.tenant.to_string()).bind(id).fetch_all(&c.operator).await?;
    let old_collections: Vec<serde_json::Value> = sqlx::query_scalar("SELECT to_jsonb(r) FROM mdm_access.collection_runs r WHERE tenant_id=$1::uuid AND device=$2 AND expected_epoch=1 ORDER BY id")
        .bind(c.tenant.to_string()).bind(n.device.into_uuid()).fetch_all(&c.operator).await?;
    assert!(old_collections.iter().any(|r| r["sealed_at"].is_null()));
    h.close().await?;
    c.promote_tenant().await?;
    let active = if after_prepare {
        sw::native_observation(&c, n.device, vec![]).await?;
        let current = Uuid::new_v4();
        let fixture = software::reopen(&c).await?;
        assert!(matches!(
            sw::accept(&c, &fixture, policy, &target, current).await?,
            PolicyEventDecision::Accepted { .. }
        ));
        assert_eq!(
            fixture
                .software
                .service
                .project_batch(c.execution(), vec![()])
                .await?
                .completed,
            1
        );
        sw::recover_run(&c, &fixture, current, n.device).await?;
        assert_eq!(
            fixture
                .software
                .service
                .project_batch(c.execution(), vec![()])
                .await?
                .completed,
            1
        );
        fixture.close().await?;
        current
    } else {
        id
    };
    let h = host_with_configuration(&c, &n, windows, None, true).await?;
    if let Some(exec) = original_exec {
        send(
            &http,
            &h,
            &s::encode(
                &ack(4, exec, s::CommandName::Exec, vec![uri.clone()], 200),
                &limits,
            )?,
        )
        .await?;
    } else {
        send(
            &http,
            &h,
            &first_package(&n, "/ManagementServer/MDM.svc", "client-secret", 18)?,
        )
        .await?;
        let mut poll = next(&n, 2, 212, true);
        poll.header.session_id = 18;
        let bytes = send(&http, &h, &s::encode(&poll, &limits)?).await?;
        let prepared = s::decode(&bytes, &limits)?;
        let add = prepared
            .commands
            .iter()
            .find_map(|command| match command {
                s::Command::Add { id, items, .. }
                    if items
                        .iter()
                        .any(|item| item.target.as_deref() == Some(uri.as_str())) =>
                {
                    Some(*id)
                }
                _ => None,
            })
            .ok_or_else(|| anyhow::anyhow!("expected current MSI Prepare for the same node"))?;
        let mut exists = ack(3, add, s::CommandName::Add, vec![uri.clone()], 418);
        exists.header.session_id = 18;
        let bytes = send(&http, &h, &s::encode(&exists, &limits)?).await?;
        let executed = s::decode(&bytes, &limits)?;
        let executions = executed
            .commands
            .iter()
            .filter_map(|command| match command {
                s::Command::Exec { id, items, .. } => items
                    .iter()
                    .find(|item| item.target.as_deref() == Some(uri.as_str()))
                    .map(|item| (*id, item)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(executions.len(), 1);
        let (exec, item) = executions[0];
        let job = &item.data.as_ref().unwrap().0;
        assert!(job.contains(&active.to_string()));
        assert!(!job.contains(&id.to_string()));
        let pending = command::native_facts(&c, true, active).await?;
        assert_eq!(
            pending["command"]["status"], "published",
            "existing node is not an execution acknowledgement"
        );
        let raw: (i32, bool) = sqlx::query_as("SELECT i.status,i.receipt_accepted FROM mdm_windows.attempts a JOIN mdm_windows.attempt_items i ON (i.tenant_id,i.attempt)=(a.tenant_id,a.id) WHERE a.tenant_id=$1::uuid AND a.operation=$2 AND a.phase='prepare'")
            .bind(c.tenant.to_string()).bind(active).fetch_one(&c.operator).await?;
        assert_eq!(raw, (418, true));
        let mut received = ack(4, exec, s::CommandName::Exec, vec![uri.clone()], 200);
        received.header.session_id = 18;
        send(&http, &h, &s::encode(&received, &limits)?).await?;
    }
    let observation_session = if after_prepare { 19 } else { 18 };
    send(
        &http,
        &h,
        &first_package(
            &n,
            "/ManagementServer/MDM.svc",
            "client-secret",
            observation_session,
        )?,
    )
    .await?;
    let mut poll = next(&n, 2, 212, true);
    poll.header.session_id = observation_session;
    let bytes = send(&http, &h, &s::encode(&poll, &limits)?).await?;
    let observed = s::decode(&bytes, &limits)?;
    // The same authenticated session may install trust. Only the original MSI's
    // mutation URIs must remain silent while its Status/Version reads continue.
    assert!(observed.commands.iter().all(|command| match command {
        s::Command::Add { items, .. }
        | s::Command::Exec { items, .. }
        | s::Command::Delete { items, .. }
        | s::Command::Replace { items, .. } => items.iter().all(|item| {
            !item
                .target
                .as_deref()
                .is_some_and(|uri| uri.starts_with(&msi_root))
        }),
        _ => true,
    }));
    let (get, uris) = observed
        .commands
        .iter()
        .find_map(|command| match command {
            s::Command::Get { id, items, .. }
                if items.iter().any(|item| {
                    item.target
                        .as_ref()
                        .is_some_and(|uri| uri.ends_with("/Status"))
                }) =>
            {
                Some((
                    *id,
                    items
                        .iter()
                        .map(|item| item.target.clone().unwrap())
                        .collect::<Vec<_>>(),
                ))
            }
            _ => None,
        })
        .ok_or_else(|| anyhow::anyhow!("expected Status/Version Get for historical MSI"))?;
    assert_eq!(uris.len(), 2);
    assert!(uris.iter().any(|uri| uri.ends_with("/Version")));
    let mut result = ack(3, get, s::CommandName::Get, uris.clone(), 200);
    result.header.session_id = observation_session;
    result.commands.push(s::Command::Results(s::Results {
        id: 3,
        message_ref: Some(2),
        command_ref: Some(get),
        command: Some(s::CommandName::Get),
        meta: None,
        items: uris
            .into_iter()
            .map(|uri| s::Item {
                more_data: false,
                target: None,
                meta: None,
                data: Some(Secret(if uri.ends_with("/Status") {
                    "70".into()
                } else {
                    "1.2".into()
                })),
                source: Some(uri),
            })
            .collect(),
    }));
    send(&http, &h, &s::encode(&result, &limits)?).await?;
    let (epoch, execution, effect, mutations):(i64,String,String,i64)=sqlx::query_as("SELECT r.expected_epoch,r.state->>'execution',r.result->>'effect',(SELECT count(*) FROM mdm_windows.attempts a WHERE a.tenant_id=r.tenant_id AND a.operation=r.id AND a.phase='execute') FROM mdm_software_deployment.action_runs r WHERE r.tenant_id=$1::uuid AND r.id=$2").bind(c.tenant.to_string()).bind(active).fetch_one(&c.operator).await?;
    assert_eq!(
        (epoch, execution.as_str(), effect.as_str(), mutations),
        (
            if after_prepare { 2 } else { 1 },
            "succeeded",
            "verified",
            1
        )
    );
    assert_eq!(command::native_facts(&c, true, id).await?["source"], source);
    if after_prepare {
        assert_eq!(command::native_facts(&c, true, id).await?, old_facts);
        let retained_run: serde_json::Value = sqlx::query_scalar("SELECT to_jsonb(r) FROM mdm_software_deployment.action_runs r WHERE tenant_id=$1::uuid AND id=$2")
            .bind(c.tenant.to_string()).bind(id).fetch_one(&c.operator).await?;
        assert_eq!(retained_run, old_run);
        let retained_items: Vec<serde_json::Value> = sqlx::query_scalar("SELECT to_jsonb(i) FROM mdm_windows.attempt_items i JOIN mdm_windows.attempts a ON (a.tenant_id,a.id)=(i.tenant_id,i.attempt) WHERE a.tenant_id=$1::uuid AND a.operation=$2 ORDER BY a.ordinal,i.command,i.item_ordinal")
            .bind(c.tenant.to_string()).bind(id).fetch_all(&c.operator).await?;
        assert_eq!(retained_items, old_items);
        assert!(
            old_facts["attempts"]
                .as_array()
                .unwrap()
                .iter()
                .all(|a| a["phase"] == "prepare")
        );
        let current = command::native_facts(&c, true, active).await?;
        assert_eq!(current["operation"]["expected_epoch"], 2);
        assert_eq!(current["source"]["source_epoch"], 2);
        assert_eq!(
            current["operation"]["dispatch_fingerprint"],
            current["source"]["fingerprint"]
        );
        assert_eq!(
            current["command"]["outbox_fingerprint"],
            current["source"]["fingerprint"]
        );
    }
    let retained_collections: Vec<serde_json::Value> = sqlx::query_scalar("SELECT to_jsonb(r) FROM mdm_access.collection_runs r WHERE tenant_id=$1::uuid AND device=$2 AND expected_epoch=1 ORDER BY id")
        .bind(c.tenant.to_string()).bind(n.device.into_uuid()).fetch_all(&c.operator).await?;
    assert_eq!(retained_collections, old_collections);

    // New authorization needs current channel readiness independently of the
    // package effect above. Reuse the normal native-channel fixture evidence.
    sw::native_observation(&c, n.device, vec![]).await?;
    let fixture = software::reopen(&c).await?;
    let repeat = sw::accept(&c, &fixture, policy, &target, Uuid::new_v4()).await?;
    assert!(
        matches!(&repeat, PolicyEventDecision::NoChange { reason } if reason=="software_verified"),
        "current authorization after verified MSI: {repeat:?}"
    );
    fixture.close().await?;
    h.close().await?;
    c.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "T2: an authenticated SyncML packet retains an old template reply and commits its current template result"]
async fn old_and_current_template_replies_share_a_promoted_session() -> Result<()> {
    use uuid::Uuid;
    let mut c = Context::open("shared", &[]).await?;
    let n = identity::seed(&c, "windows").await?;
    let windows = windows(&c, &n).await?;
    let old = fixture::native_collection(&c, &n).await?;
    let mut tx = command::seed_transaction(&c).await?;
    sqlx::query("INSERT INTO mdm_windows.capabilities(tenant_id,device,protocol_epoch,os_version,edition,session,observed_at) VALUES($1::uuid,$2,$3,'10.0.22631.0',4,17,1)")
        .bind(c.tenant.to_string()).bind(n.device.into_uuid()).bind(n.epoch).execute(&mut *tx).await?;
    tx.commit().await?;
    let h = host(&c, &n, windows.clone()).await?;
    let http = client(&n)?;
    let limits = CodecLimits::default();
    let command_id = |message: &s::Message| {
        message
            .commands
            .iter()
            .find_map(|cmd| match cmd {
                s::Command::Get { id, items, .. }
                    if items.iter().any(|item| {
                        item.target.as_deref() == Some("./DevDetail/Ext/Microsoft/DeviceName")
                    }) =>
                {
                    Some(*id)
                }
                _ => None,
            })
            .ok_or_else(|| anyhow::anyhow!("missing formal template Get"))
    };
    send(
        &http,
        &h,
        &first_package(&n, "/ManagementServer/MDM.svc", "client-secret", 17)?,
    )
    .await?;
    let bytes = send(&http, &h, &s::encode(&next(&n, 2, 212, true), &limits)?).await?;
    let old_command = command_id(&s::decode(&bytes, &limits)?)?;
    let before: serde_json::Value = sqlx::query_scalar(
        "SELECT jsonb_build_object('report',to_jsonb(r),'window',to_jsonb(w)) FROM mdm_access.collection_runs r JOIN mdm_windows.collections w USING(tenant_id,id) WHERE r.tenant_id=$1::uuid AND r.id=$2 AND w.session_id='17'",
    )
    .bind(c.tenant.to_string())
    .bind(old)
    .fetch_one(&c.operator)
    .await?;
    assert!(before["report"]["sealed_at"].is_null());
    h.close().await?;
    c.promote_tenant().await?;
    let current = fixture::native_collection(&c, &n).await?;
    let h = host(&c, &n, windows).await?;
    let bytes = send(&http, &h, &s::encode(&next(&n, 3, 212, true), &limits)?).await?;
    let current_command = command_id(&s::decode(&bytes, &limits)?)?;
    let mut report = next(&n, 4, 212, true);
    for (index, (message, command, value)) in [
        (2, old_command, "old-name"),
        (3, current_command, "current-name"),
    ]
    .into_iter()
    .enumerate()
    {
        let uri = "./DevDetail/Ext/Microsoft/DeviceName".to_owned();
        report.commands.push(s::Command::Status(s::Status {
            id: 2 + index as u32 * 2,
            message_ref: message,
            command_ref: command,
            command: s::CommandName::Get,
            target_refs: vec![uri.clone()],
            source_refs: vec![],
            code: 200,
            items: vec![],
            challenge: None,
            credential: None,
        }));
        report.commands.push(s::Command::Results(s::Results {
            id: 3 + index as u32 * 2,
            message_ref: Some(message),
            command_ref: Some(command),
            command: Some(s::CommandName::Get),
            meta: None,
            items: vec![s::Item {
                more_data: false,
                target: None,
                source: Some(uri),
                meta: None,
                data: Some(Secret(value.into())),
            }],
        }));
    }
    send(&http, &h, &s::encode(&report, &limits)?).await?;
    let retained: serde_json::Value = sqlx::query_scalar(
        "SELECT jsonb_build_object('report',to_jsonb(r),'window',to_jsonb(w)) FROM mdm_access.collection_runs r JOIN mdm_windows.collections w USING(tenant_id,id) WHERE r.tenant_id=$1::uuid AND r.id=$2 AND w.session_id='17'",
    )
    .bind(c.tenant.to_string())
    .bind(old)
    .fetch_one(&c.operator)
    .await?;
    assert_eq!(retained, before);
    let result:(i64,String,bool)=sqlx::query_as("SELECT expected_epoch,reason,batch IS NOT NULL FROM mdm_access.collection_runs WHERE tenant_id=$1::uuid AND id=$2")
        .bind(c.tenant.to_string()).bind(current).fetch_one(&c.operator).await?;
    assert_eq!(result, (2, "complete".into(), true));
    let sent:Vec<(Uuid,i64)>=sqlx::query_as("SELECT id,request_message FROM mdm_windows.collections WHERE tenant_id=$1::uuid AND id=ANY($2) AND kind='template' ORDER BY request_message")
        .bind(c.tenant.to_string()).bind([old,current].as_slice()).fetch_all(&c.operator).await?;
    assert_eq!(sent, vec![(old, 2), (current, 3)]);
    h.close().await?;
    c.close().await;
    Ok(())
}
