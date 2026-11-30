use rss_mdm_inventory as model;
mod fields;
use rss_observation_postgres::PgSource;
use rss_projection::{DefinitionIdentity, EventWith, Phase, Position, ProjectionScope};
use rss_projection_postgres::{PgEffect, PgEffectOutcome, PgOperationError, PgTransaction};
use sha2::{Digest, Sha256};
use std::sync::Arc;

const JOURNAL: &str = "mdm.observation.v1";
const PROJECTION: &str = "inventory";
const GENERATION: &str = "inventory-projection-v1";

/// The product's canonical journal and read-model generation, shared by writer and reader.
pub fn projection_scope(tenant: rss_request_context::TenantId) -> ProjectionScope {
    ProjectionScope::new(
        rss_projection::SourceScope::new(tenant, JOURNAL).expect("static inventory journal"),
        PROJECTION,
        GENERATION,
    )
    .expect("static inventory projection")
}
/// Return the deterministic projection definition digest binding generation, field semantics
/// and the initial migration bytes. Performs no schema inspection or migration.
pub fn definition() -> DefinitionIdentity {
    let mut digest = Sha256::new();
    digest.update(GENERATION);
    digest.update(":registered-collection:typed-fields-v1:exact-scope:observed-received:");
    digest.update(crate::MIGRATION_SQL);
    DefinitionIdentity::new(digest.finalize().into())
}
/// Inventory effect consumes a source without exposing its internal handle.
/// Applies only the canonical tenant projection scope; other datasets are filtered.
/// Snapshot batches replace only fields selected by the frozen definition within
/// the exact tenant/journal/generation/scope; deltas upsert or delete individual fields. Source and model
/// validation occur before writes. Writes use the supplied projection transaction;
/// the owner controls commit/rollback and checkpoint recovery. A callback result
/// does not prove commit, and cancellation/provider failure does not prove rollback.
/// ```compile_fail
/// fn bypass<C: rss_observation::Clock>(effect: rss_mdm_inventory_postgres::Inventory<C>) {
///     let _ = effect.source;
/// }
/// ```
pub struct Inventory<C: rss_observation::Clock> {
    source: Arc<PgSource<C, rss_observation_postgres::LocalPages>>,
    binding: rss_transactional_messaging::fence::ExecutionBinding,
}
impl<C: rss_observation::Clock> Inventory<C> {
    /// Bind the caller-owned Observation source without I/O or spawning tasks.
    /// The host must supply its correctly configured runtime, schema and admission checks.
    pub fn new(
        source: Arc<PgSource<C, rss_observation_postgres::LocalPages>>,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
    ) -> Self {
        Self { source, binding }
    }
}
impl<C: rss_observation::Clock> PgEffect for Inventory<C> {
    type Item = EventWith<rss_observation_postgres::VerifiedObservation>;
    const ISOLATION: rss_projection_postgres::EffectIsolation =
        rss_projection_postgres::EffectIsolation::ReadCommitted;

    async fn apply(
        &self,
        tx: &mut PgTransaction<'_>,
        projection: &ProjectionScope,
        item: &Self::Item,
    ) -> Result<PgEffectOutcome, PgOperationError> {
        let event = item.as_ref();
        if projection != &projection_scope(self.binding.tenant())
            || tx.tenant() != self.binding.tenant()
        {
            return Err(rejected(
                event.position(),
                rss_projection::ErrorKind::ScopeMismatch,
            ));
        }
        let binding = self.binding;
        tx.with_connection(move |c| Box::pin(async move {
            sqlx::query("SELECT set_config('rss.storage_target',$1,true),set_config('rss.storage_lineage',$2,true),set_config('rss.execution_epoch',$3,true)")
                .bind(uuid::Uuid::from_bytes(binding.storage().target()).simple().to_string())
                .bind(uuid::Uuid::from_bytes(binding.storage().lineage()).simple().to_string())
                .bind(binding.epoch().get().to_string()).execute(&mut *c).await?;
            sqlx::query("SELECT rss_transactional_messaging.check_execution()").execute(&mut *c).await?;
            Ok(())
        })).await?;
        let applicable = self
            .source
            .resolve_in_transaction(tx, item)
            .await
            .map_err(|error| source_error(error, event.position()))?;
        let record = applicable.record();
        let tenant = projection.source().tenant();
        let source = model::Source::parse(record.scope().source().as_str())
            .map_err(|e| rejected(event.position(), e))?;
        let coverage = serde_json::to_string(record.batch().coverage())
            .map_err(|e| rejected(event.position(), e))?;
        let expected = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    crate::collection_in(c, tenant, source, &coverage)
                        .await
                        .map_err(|_| {
                            sqlx::Error::Protocol("unregistered inventory collection".into())
                        })
                })
            })
            .await?;
        expected
            .validate_scope(record.scope())
            .map_err(|e| rejected(event.position(), e))?;
        let report_scope = record.scope().clone();
        let report_batch = record.batch().clone();
        let frozen = expected.clone();
        let progress = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    crate::collection_result_in(c, &report_scope, &report_batch, &frozen)
                        .await
                        .map_err(|_| {
                            sqlx::Error::Protocol("invalid collection result reference".into())
                        })
                })
            })
            .await?;
        let scope = record
            .scope()
            .encode()
            .map_err(|error| rejected(event.position(), error))?;
        let coverage = serde_json::to_string(record.batch().coverage())
            .map_err(|error| rejected(event.position(), error))?;
        let tenant_id = projection.source().tenant();
        let body = progress
            .body()
            .map_err(|e| rejected(event.position(), e))?
            .ok_or_else(|| rejected(event.position(), rss_projection::ErrorKind::SourceContract))?;
        let report = fields::Report {
            tenant: tenant_id,
            journal: projection.source().source().to_owned(),
            generation: projection.generation().to_owned(),
            scope,
            coverage,
            batch: record.batch().id().as_str().to_owned(),
            observed: record.batch().observed_at_seconds(),
            received: i64::try_from(record.received_at())
                .map_err(|e| rejected(event.position(), e))?,
            registration: rss_mdm_agent_wire::DeviceId::parse(
                record.scope().registration().as_str(),
            )
            .map_err(|e| rejected(event.position(), e))?
            .into_uuid(),
            source,
            epoch: record.scope().epoch().as_str().to_owned(),
            sequence: i64::try_from(record.batch().sequence())
                .map_err(|e| rejected(event.position(), e))?,
        };
        tx.with_connection(move |conn| {
            Box::pin(async move { report.write(conn, &progress, &body).await })
        })
        .await?;
        Ok(PgEffectOutcome::Applied)
    }
}

fn rejected(
    position: Position,
    source: impl std::error::Error + Send + Sync + 'static,
) -> PgOperationError {
    PgOperationError::rejected(Phase::Application, None, Some(position), source)
}

// ref: rss crates/examples/src/observation/model.rs@e1dddb241c2bb015e7a8a71d0881d790d879fe9c
fn source_error(error: rss_projection::Error, event_position: Position) -> PgOperationError {
    use rss_projection::ErrorKind;
    let diagnostic = error.diagnostic();
    let phase = diagnostic.map_or(Phase::Application, |d| d.phase());
    let position = diagnostic
        .and_then(|d| d.position())
        .unwrap_or(event_position);
    let sqlstate = diagnostic.and_then(|d| d.sqlstate()).map(str::to_owned);
    match error.kind() {
        ErrorKind::HistoryExpired => PgOperationError::history_expired(Some(position), error),
        ErrorKind::Unavailable
        | ErrorKind::Deadline
        | ErrorKind::Cancelled
        | ErrorKind::CommitUnknown
        | ErrorKind::RollbackFailed => {
            PgOperationError::unavailable(phase, sqlstate.as_deref(), Some(position), error)
        }
        ErrorKind::InvalidInput
        | ErrorKind::ScopeMismatch
        | ErrorKind::OutOfOrder
        | ErrorKind::SourceContract
        | ErrorKind::Conflict
        | ErrorKind::Fenced
        | ErrorKind::Rejected
        | ErrorKind::StorageContract => {
            PgOperationError::rejected(phase, sqlstate.as_deref(), Some(position), error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_scope_binds_the_current_definition() {
        let tenant =
            rss_request_context::TenantId::parse("11111111-1111-4111-8111-111111111111").unwrap();
        assert_eq!(
            projection_scope(tenant).generation(),
            "inventory-projection-v1"
        );
    }
    #[test]
    fn source_failures_preserve_recovery_and_safe_context() {
        use rss_projection::{Error, ErrorKind};
        let position = Position::new(7).unwrap();
        for (kind, expected) in [
            (ErrorKind::Unavailable, ErrorKind::Unavailable),
            (ErrorKind::Deadline, ErrorKind::Unavailable),
            (ErrorKind::Cancelled, ErrorKind::Unavailable),
            (ErrorKind::StorageContract, ErrorKind::Rejected),
            (ErrorKind::SourceContract, ErrorKind::Rejected),
        ] {
            let source = Error::provider(
                kind,
                Phase::Restore,
                Some("08006"),
                Some(position),
                std::io::Error::other("synthetic-secret"),
            );
            let result = Error::from(source_error(source, Position::new(9).unwrap()));
            assert_eq!(result.kind(), expected);
            let diagnostic = result.diagnostic().unwrap();
            assert_eq!(diagnostic.phase(), Phase::Restore);
            assert_eq!(diagnostic.sqlstate(), Some("08006"));
            assert_eq!(diagnostic.position(), Some(position));
            assert!(!format!("{result:?}").contains("synthetic-secret"));
        }
        let expired = Error::from(source_error(ErrorKind::HistoryExpired.into(), position));
        assert_eq!(expired.kind(), ErrorKind::HistoryExpired);
        assert_eq!(expired.diagnostic().unwrap().phase(), Phase::Restore);
        assert_eq!(expired.diagnostic().unwrap().position(), Some(position));
        let result = Error::from(source_error(ErrorKind::Conflict.into(), position));
        assert_eq!(result.diagnostic().unwrap().position(), Some(position));
    }
}
