//! Verify tenant workload credentials against a host-trusted S3 origin.
use super::super::{Error, Result, local::Journal};
use super::signed_http::Client;
use reqwest::Method;
use rss_mdm_content_service::connections::{Credentials as Workload, Target};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    pub endpoint: String,
    pub ca_file: PathBuf,
    pub boundary_verifier: Verifier,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verifier {
    pub access_key_file: PathBuf,
    pub secret_key_file: PathBuf,
    pub session_token_file: Option<PathBuf>,
}
struct Secrets {
    access: Zeroizing<String>,
    secret: Zeroizing<String>,
    token: Option<Zeroizing<String>>,
}
impl rss_mdm_content_s3::Secrets for Secrets {
    fn resolve(
        &self,
        reference: &str,
    ) -> rss_mdm_content_s3::Result<rss_mdm_content_s3::Credentials> {
        if reference != "qualification" {
            return Err(rss_mdm_content_s3::Error::Configuration);
        }
        rss_mdm_content_s3::Credentials::new(
            self.access.to_string(),
            self.secret.to_string(),
            self.token.as_ref().map(|v| v.to_string()),
            None,
        )
    }
}
fn budget() -> Result<rss_mdm_content_s3::Budget> {
    rss_mdm_content_s3::Budget::new(
        std::sync::Arc::new(crate::lifecycle::RuntimeTimer),
        std::time::Duration::from_secs(12),
        std::time::Duration::from_secs(4),
        4096,
        8,
    )
    .map_err(|_| Error::Input)
}
async fn store(
    target: &Target,
    namespace: String,
    ca: &[u8],
    material: &Workload,
) -> Result<rss_mdm_content_s3::Store> {
    let config = rss_mdm_content_s3::Config {
        endpoint: target.endpoint.clone(),
        region: target.region.clone(),
        bucket: target.bucket.clone(),
        namespace,
        credentials_reference: "qualification".into(),
        private_ca_pem: Some(ca.to_vec()),
        max_concurrent: 1,
        connect_timeout: std::time::Duration::from_secs(4),
    };
    rss_mdm_content_s3::Store::connect(
        config,
        std::sync::Arc::new(Secrets {
            access: material.access_key.clone(),
            secret: material.secret_key.clone(),
            token: material.session_token.clone(),
        }),
        std::sync::Arc::new(crate::lifecycle::RuntimeTimer),
        budget()?,
    )
    .await
    .map_err(|_| Error::Storage)
}
async fn probe(
    store: &rss_mdm_content_s3::Store,
    journal: &Journal,
    name: &str,
    operation: uuid::Uuid,
    body: &[u8],
) -> Result<rss_mdm_content_s3::Verified> {
    use rss_mdm_content_s3::{Content, Mutation, Recovery, Written};
    use sha2::{Digest, Sha256};
    let content = Content {
        length: body.len() as u64,
        sha256: Sha256::digest(body).into(),
    };
    let write = store
        .write(
            store
                .target(&format!("{name}-{operation}.probe"))
                .map_err(|_| Error::Input)?,
            &operation.to_string(),
            content,
        )
        .map_err(|_| Error::Input)?;
    journal.secret(
        &format!("{name}-intent.json"),
        &serde_json::to_vec(&write).map_err(|_| Error::Input)?,
    )?;
    if let Some(object) = journal.load(&format!("{name}-object.json"))? {
        return store
            .verify(&object, content, budget()?)
            .await
            .map_err(|_| Error::Storage);
    }
    let recovered = store
        .recover(&write, budget()?)
        .await
        .map_err(|_| Error::Storage)?;
    let written = match recovered {
        Recovery::Matched(value) => value,
        Recovery::Unresolved => {
            let bytes = axum::body::Bytes::copy_from_slice(body);
            let stream: rss_mdm_content_s3::ByteStreamInput =
                Box::pin(futures::stream::once(async move { Ok(bytes) }));
            match store
                .put(&write, stream, budget()?)
                .await
                .map_err(|_| Error::Storage)?
            {
                Mutation::Confirmed(value) => value,
                Mutation::Unknown(_) => return Err(Error::Storage),
            }
        }
    };
    let object = match written {
        Written::Verified(value) => value,
        Written::Unverified { .. } => return Err(Error::Storage),
    };
    journal.save(&format!("{name}-object.json"), object.object())?;
    Ok(object)
}
/// Probe only the fixed workload and boundary coordinates below the approved origin.
pub async fn prepare(
    directory: &std::path::Path,
    target: &Target,
    verifier: &Verifier,
    ca: &[u8],
    tenant: uuid::Uuid,
    operation: uuid::Uuid,
    material: &Workload,
) -> Result<i64> {
    let namespace = format!("{}/{tenant}", target.prefix);
    // An operator may replace a bad CA and retry this same candidate. Never import probe
    // coordinates obtained under the previous trust material into a new qualification.
    use sha2::{Digest, Sha256};
    let ca_digest = Sha256::digest(ca);
    let journal =
        Journal::open(&directory.join(format!("storage-{tenant}-{operation}-{ca_digest:x}")))?;
    let workload = store(target, namespace.clone(), ca, material).await?;
    let verifier = Workload {
        expires_at: None,
        access_key: crate::config::secret(&verifier.access_key_file).map_err(|_| Error::Input)?,
        secret_key: crate::config::secret(&verifier.secret_key_file).map_err(|_| Error::Input)?,
        session_token: verifier
            .session_token_file
            .as_ref()
            .map(|p| crate::config::secret(p).map_err(|_| Error::Input))
            .transpose()?,
    };
    let foreign_namespace = format!("{}/.rss-qualification/{tenant}", target.prefix);
    let boundary = store(target, foreign_namespace.clone(), ca, &verifier).await?;
    let body = format!("rss-mdm-storage:{tenant}:{operation}");
    let foreign = probe(&boundary, &journal, "boundary", operation, body.as_bytes()).await?;
    let client = Client::new(
        &target.endpoint,
        &target.region,
        ca,
        material.access_key.clone(),
        material.secret_key.clone(),
        material.session_token.clone(),
    )?;
    let denied = client
        .request(
            Method::HEAD,
            &format!(
                "/{}/{}/boundary-{}.probe",
                target.bucket, foreign_namespace, operation
            ),
            &[("versionId", foreign.object().version())],
            &[],
            "application/octet-stream",
        )
        .await?;
    if denied.status.is_server_error() || matches!(denied.status.as_u16(), 408 | 429) {
        return Err(Error::Storage);
    }
    if denied.status != reqwest::StatusCode::FORBIDDEN {
        return Err(Error::Conflict);
    }
    qualify_workload(&workload, &journal, operation, body.as_bytes()).await?;
    // Exact probe versions are retained as qualification evidence for recovery/re-observation;
    // they are not inferred from mutable current objects or a successful metadata-only request.
    crate::clock::Clock::unix_seconds(&crate::clock::SystemClock).map_err(|_| Error::Storage)
}

async fn qualify_workload(
    workload: &rss_mdm_content_s3::Store,
    journal: &Journal,
    operation: uuid::Uuid,
    body: &[u8],
) -> Result<()> {
    use futures::StreamExt;
    let own = probe(workload, journal, "workload", operation, body).await?;
    let mut stream = workload
        .read(&own, 0, body.len() as u64, budget()?)
        .await
        .map_err(|_| Error::Storage)?;
    let mut actual = Vec::new();
    while let Some(bytes) = stream.next().await {
        actual.extend_from_slice(&bytes.map_err(|_| Error::Storage)?);
        if actual.len() > 4096 {
            return Err(Error::Storage);
        }
    }
    if actual != body {
        return Err(Error::Conflict);
    }
    let cleanup_name = "cleanup-object.json";
    let cleanup = if let Some(object) = journal.load::<rss_mdm_content_s3::Object>(cleanup_name)? {
        object
    } else {
        probe(workload, journal, "cleanup", operation, body)
            .await?
            .object()
            .clone()
    };
    match workload
        .delete(&cleanup, budget()?)
        .await
        .map_err(|_| Error::Storage)?
    {
        rss_mdm_content_s3::Mutation::Confirmed(()) => (),
        rss_mdm_content_s3::Mutation::Unknown(_) => return Err(Error::Storage),
    }
    if !matches!(
        workload.inspect(&cleanup, budget()?).await,
        Err(rss_mdm_content_s3::Error::Missing)
    ) {
        return Err(Error::Storage);
    }
    Ok(())
}
