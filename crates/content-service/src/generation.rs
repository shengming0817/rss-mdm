//! Storage generation identity is independent of connection credentials and logical content.
use crate::{Error, Storage, journal};
use rss_mdm_native_protection::Protector;
use rss_request_context::TenantId;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Generation {
    pub id: Uuid,
    pub storage: Storage,
    pub backend_identity: serde_json::Value,
}
impl Generation {
    pub(crate) fn seal(
        &self,
        protector: &Protector,
        tenant: TenantId,
    ) -> Result<serde_json::Value, Error> {
        journal::sign_document(protector, tenant, &format!("generation:{}", self.id), self)
    }
    pub(crate) fn open(
        protector: &Protector,
        tenant: TenantId,
        id: Uuid,
        document: serde_json::Value,
    ) -> Result<Self, Error> {
        let generation: Self =
            journal::verify_document(protector, tenant, &format!("generation:{id}"), document)?;
        if generation.id != id || id.is_nil() {
            return Err(Error::Invariant);
        }
        Ok(generation)
    }
}

impl crate::Store {
    /// Resolve current committed storage at operation entry; the returned snapshot never changes.
    pub(crate) async fn current(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
    ) -> Result<Self, Error> {
        self.resolve(binding, false).await
    }
    pub(crate) async fn resolve(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        allow_initial_volume: bool,
    ) -> Result<Self, Error> {
        let mut tx = self.scope_tx(binding).await?;
        let active: Option<(Uuid, i64)> = sqlx::query_as(
            "SELECT active_generation,revision FROM mdm_content.settings WHERE tenant_id=$1::uuid",
        )
        .bind(binding.tenant().to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| crate::storage())?;
        tx.rollback().await.map_err(|_| crate::storage())?;
        if let Some((active, revision)) = active {
            let cached = self.current_cache.lock().await;
            if let Some(cached) = &*cached
                && cached.tenant == binding.tenant()
                && cached.id == active
                && cached.revision == revision
                && cached.backend.available()
            {
                return Ok(Self {
                    generation: active,
                    storage_revision: revision,
                    config: cached.config.clone(),
                    backend: cached.backend.clone(),
                    ..self.clone()
                });
            }
        }
        let opened = self.load_generation(binding, allow_initial_volume).await?;
        if !opened.backend.available() {
            return Err(Error::Storage);
        }
        let mut tx = opened.tx(binding).await?;
        sqlx::query("SELECT mdm_content.observe_generation($1)")
            .bind(opened.generation)
            .execute(&mut *tx)
            .await
            .map_err(|_| crate::storage())?;
        crate::journal::commit(tx).await?;
        if let Some(Storage::S3(s3)) = &opened.config.storage {
            // Remember only observed revision numbers, independently of backend/credential eviction.
            let mut observations = self.observations.lock().await;
            observations.retain(|(b, _)| b.tenant() != binding.tenant());
            observations.push_front((
                binding,
                i64::try_from(s3.revision).map_err(|_| Error::Invariant)?,
            ));
            observations.truncate(1024);
        }
        *self.current_cache.lock().await = Some(CachedGeneration {
            tenant: binding.tenant(),
            id: opened.generation,
            revision: opened.storage_revision,
            config: opened.config.clone(),
            backend: opened.backend.clone(),
        });
        Ok(opened)
    }
}

impl crate::Store {
    pub(crate) async fn observed_s3_revision(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
    ) -> Option<i64> {
        self.observations
            .lock()
            .await
            .iter()
            .find(|(b, _)| *b == binding)
            .map(|(_, revision)| *revision)
    }
}

impl crate::Store {
    /// A persisted exact marker distinguishes a changed provider behind an unchanged URL.
    /// Only an uninitialized generation may create it; a missing established marker is fatal.
    pub(crate) async fn verify_marker(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
    ) -> Result<(), Error> {
        let mut tx = self.tx(binding).await?;
        let marker: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT marker FROM mdm_content.generations WHERE tenant_id=$1::uuid AND id=$2",
        )
        .bind(binding.tenant().to_string())
        .bind(self.generation)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| crate::storage())?;
        crate::journal::commit(tx).await?;
        let document = marker.ok_or(Error::Invariant)?;
        read_marker(
            &self.backend,
            &self.protection,
            binding.tenant(),
            self.generation,
            document,
            self.deadline()?,
        )
        .await
    }
}

fn marker_payload(tenant: TenantId, generation: Uuid) -> (Vec<u8>, rss_mdm_content_s3::Content) {
    use sha2::{Digest, Sha256};
    let bytes = Sha256::digest(format!("rss-mdm-storage-marker:{tenant}:{generation}")).to_vec();
    let content = rss_mdm_content_s3::Content {
        length: bytes.len() as u64,
        sha256: Sha256::digest(&bytes).into(),
    };
    (bytes, content)
}

pub(crate) async fn read_marker(
    backend: &crate::backend::Backend,
    protection: &Protector,
    tenant: TenantId,
    generation: Uuid,
    document: serde_json::Value,
    deadline: rss_request_context::Deadline,
) -> Result<(), Error> {
    let (_, content) = marker_payload(tenant, generation);
    let location = crate::location::Location::open(
        protection, tenant, generation, generation, content, document,
    )?;
    backend
        .read(
            location.coordinate.as_ref().ok_or(Error::Invariant)?,
            content,
            0,
            content.length,
            deadline,
            (),
        )
        .await?;
    Ok(())
}

/// Prepare a create-only marker at the original operation coordinate before publishing a generation.
pub(crate) async fn prepare_marker(
    backend: &crate::backend::Backend,
    protection: &Protector,
    tenant: TenantId,
    generation: Uuid,
    deadline: rss_request_context::Deadline,
) -> Result<serde_json::Value, Error> {
    let (bytes, content) = marker_payload(tenant, generation);
    let intent = backend.intent_in(generation, generation, content)?;
    let coordinate = match backend.recover(&intent, content, deadline).await? {
        Some(c)
            if backend
                .read(&c, content, 0, content.length, deadline, ())
                .await
                .is_ok() =>
        {
            c
        }
        _ => {
            let c = backend
                .write(&intent, content, bytes, deadline, ())
                .await
                .map_err(|error| match error {
                    crate::backend::WriteFailure::NotWritten(e)
                    | crate::backend::WriteFailure::Unresolved(e) => e,
                })?;
            backend
                .read(&c, content, 0, content.length, deadline, ())
                .await?;
            c
        }
    };
    crate::location::Location {
        generation,
        piece: generation,
        content,
        intent,
        coordinate: Some(coordinate),
    }
    .seal(protection, tenant)
}

pub(crate) struct CachedGeneration {
    tenant: TenantId,
    id: Uuid,
    revision: i64,
    config: crate::Config,
    backend: crate::backend::Backend,
}
