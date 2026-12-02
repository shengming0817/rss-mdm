//! Ephemeral HTTPS destination for native provider and Webhook worker tests.
use anyhow::Result;
use std::{net::SocketAddr, path::Path, sync::Arc};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
pub(crate) struct Listener(tokio::net::TcpListener, TlsAcceptor);
impl axum::serve::Listener for Listener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = SocketAddr;
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (tcp, addr) = self.0.accept().await.expect("fixture listener");
            if let Ok(tls) = self.1.accept(tcp).await {
                return (tls, addr);
            }
        }
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.0.local_addr()
    }
}
impl Listener {
    pub(crate) async fn open(dir: &Path) -> Result<Self> {
        Self::from_files(&dir.join("server.pem"), &dir.join("server.key")).await
    }
    pub(crate) async fn from_files(certificate: &Path, key: &Path) -> Result<Self> {
        let cert = CertificateDer::from_pem_file(certificate)?;
        let key = PrivateKeyDer::from_pem_file(key)?;
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Self(tcp, TlsAcceptor::from(Arc::new(tls))))
    }
    pub(crate) async fn smtp_data(
        &mut self,
        id: uuid::Uuid,
    ) -> Result<tokio_rustls::server::TlsStream<tokio::net::TcpStream>> {
        use anyhow::ensure;
        use axum::serve::Listener as _;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let (stream, _) = self.accept().await;
        let mut stream = BufReader::new(stream);
        stream.get_mut().write_all(b"220 ready\r\n").await?;
        for (prefix, response) in [
            ("EHLO ", "250 AUTH PLAIN\r\n"),
            ("AUTH PLAIN ", "235 authenticated\r\n"),
            ("MAIL FROM:", "250 sender\r\n"),
            ("RCPT TO:", "250 recipient\r\n"),
            ("DATA\r\n", "354 send message\r\n"),
        ] {
            let mut line = String::new();
            stream.read_line(&mut line).await?;
            ensure!(line.starts_with(prefix), "unexpected SMTP command");
            stream.get_mut().write_all(response.as_bytes()).await?;
        }
        let mut message_id = None;
        loop {
            let mut line = String::new();
            ensure!(
                stream.read_line(&mut line).await? > 0,
                "message ended early"
            );
            if line == ".\r\n" {
                break;
            }
            if line.starts_with("Message-ID:") {
                message_id = Some(line);
            }
        }
        ensure!(message_id == Some(format!("Message-ID: <{id}@rss-mdm.invalid>\r\n")));
        Ok(stream.into_inner())
    }

    pub(crate) async fn accept_message(&mut self, id: uuid::Uuid) -> Result<()> {
        use tokio::io::AsyncWriteExt;
        self.smtp_data(id)
            .await?
            .write_all(b"250 accepted\r\n")
            .await?;
        Ok(())
    }
    pub(crate) fn address(&self) -> Result<SocketAddr> {
        Ok(self.0.local_addr()?)
    }
}
