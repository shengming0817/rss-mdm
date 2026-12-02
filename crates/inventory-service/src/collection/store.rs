use super::*;
use crate::database::db;
use rss_observation::{Batch, Scope};
use sqlx::{Row, postgres::PgRow};
use uuid::Uuid;

// All restore paths use this shape before minting a Run or recovery capability.

#[derive(PartialEq, Eq)]
pub struct Run {
    pub id: Uuid,
    pub scope: Scope,
    pub sequence: u64,
    pub started_at: i64,
    pub sealed_at: Option<i64>,
    pub attempts: Attempts,
    pub result: RunResult,
    pub reason: Option<FinishReason>,
    batch: Option<Batch>,
}
fn restored_scope(row: &PgRow) -> Result<Scope, Error> {
    let scope = serde_json::from_str::<Scope>(&row.try_get::<String, _>("scope").map_err(db)?)
        .map_err(|_| corrupt())?;
    if scope.tenant().to_string() != row.try_get::<String, _>("tenant_id").map_err(db)?
        || rss_mdm_agent_wire::DeviceId::parse(scope.registration().as_str())
            .map_err(|_| corrupt())?
            != row
                .try_get::<uuid::Uuid, _>("device")
                .and_then(|id| {
                    rss_mdm_agent_wire::DeviceId::try_from(id)
                        .map_err(|e| sqlx::Error::Decode(Box::new(e)))
                })
                .map_err(db)?
        || scope.source().as_str() != row.try_get::<String, _>("source").map_err(db)?
        || scope.epoch().as_str() != row.try_get::<String, _>("epoch").map_err(db)?
        || rss_mdm_inventory::Source::parse(scope.source().as_str()).is_err()
    {
        return Err(corrupt());
    }
    Ok(scope)
}

fn restored_batch(
    row: &PgRow,
    scope: &Scope,
    progress: &Attempts,
) -> Result<(Uuid, u64, Option<Batch>), Error> {
    let definition = progress.definition();
    let id =
        Uuid::parse_str(&row.try_get::<String, _>("id").map_err(db)?).map_err(|_| corrupt())?;
    let sequence =
        u64::try_from(row.try_get::<i64, _>("sequence").map_err(db)?).map_err(|_| corrupt())?;
    let batch = row
        .try_get::<Option<Vec<u8>>, _>("batch")
        .map_err(db)?
        .map(|b| {
            let batch = Batch::decode(&b).map_err(|_| corrupt())?;
            let digest = fingerprint(&batch, scope)?;
            if batch.encode() != b
                || batch.id().as_str() != id.to_string()
                || batch.sequence() != sequence
                || batch.coverage() != &definition.coverage().map_err(|_| corrupt())?
                || Some(digest) != row.try_get::<Option<String>, _>("digest").map_err(db)?
            {
                return Err(corrupt());
            }
            let reference = rss_mdm_inventory::CollectionReference::from_batch(definition, &batch)
                .map_err(|_| corrupt())?;
            use sha2::{Digest, Sha256};
            if format!(
                "{:x}",
                Sha256::digest(serde_json::to_vec(progress).map_err(|_| corrupt())?)
            ) != reference.digest()
            {
                return Err(corrupt());
            }
            Ok(batch)
        })
        .transpose()?;
    Ok((id, sequence, batch))
}

impl Run {
    pub fn from_row(row: PgRow) -> Result<Self, Error> {
        let scope = restored_scope(&row)?;
        let attempts: Attempts =
            serde_json::from_str(row.try_get("attempts").map_err(db)?).map_err(|_| corrupt())?;
        attempts
            .definition()
            .validate_scope(&scope)
            .map_err(|_| corrupt())?;
        let (id, sequence, batch) = restored_batch(&row, &scope, &attempts)?;
        Ok(Self {
            id,
            scope,
            sequence,
            batch,
            started_at: row.try_get("started_at").map_err(db)?,
            sealed_at: row.try_get("sealed_at").map_err(db)?,
            attempts,
            result: RunResult::parse(&row.try_get::<String, _>("result").map_err(db)?)?,
            reason: row
                .try_get::<Option<String>, _>("reason")
                .map_err(db)?
                .as_deref()
                .map(FinishReason::parse)
                .transpose()?,
        })
    }
    pub fn batch(&self) -> Option<&Batch> {
        self.batch.as_ref()
    }
}
pub(crate) fn fingerprint(batch: &Batch, scope: &Scope) -> Result<String, Error> {
    Ok(batch
        .fingerprint(scope)
        .map_err(|_| corrupt())?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Persist a pending native run on the caller's transaction after registration allocation.
pub async fn start_in(
    profile: rss_mdm_install_support::StorageProfile,
    tx: &mut sqlx::PgConnection,
    scope: &Scope,
    sequence: i64,
    definition: rss_mdm_inventory::CollectionDefinition,
) -> Result<Uuid, Error> {
    if scope.source().as_str() != "mdm.windows" || sequence < 0 {
        return Err(Error::Malformed);
    }
    definition
        .validate_scope(scope)
        .map_err(|_| Error::Malformed)?;
    rss_mdm_inventory_postgres::register_collection_in(tx, scope.tenant(), &definition)
        .await
        .map_err(|_| corrupt())?;
    let attempts = Attempts::new(definition);
    let id = Uuid::new_v4();
    sqlx::query(crate::storage_profile::sql(profile).collection_store_start_in_1)
        .bind(scope.tenant().to_string())
        .bind(id.to_string())
        .bind(
            rss_mdm_agent_wire::DeviceId::parse(scope.registration().as_str())
                .map_err(|_| Error::Malformed)?
                .into_uuid(),
        )
        .bind(scope.source().as_str())
        .bind(scope.epoch().as_str())
        .bind(scope.encode().map_err(|_| corrupt())?)
        .bind(sequence)
        .bind(serde_json::to_string(&attempts).expect("closed attempts"))
        .execute(tx)
        .await
        .map_err(db)?;
    Ok(id)
}
pub async fn save_attempts_in(
    profile: rss_mdm_install_support::StorageProfile,
    tx: &mut sqlx::PgConnection,
    run: &Run,
) -> Result<(), Error> {
    sqlx::query(crate::storage_profile::sql(profile).collection_store_save_attempts_in_1)
        .bind(run.scope.tenant().to_string())
        .bind(run.id.to_string())
        .bind(serde_json::to_string(&run.attempts).expect("closed attempts"))
        .execute(tx)
        .await
        .map_err(db)?;
    Ok(())
}
pub async fn seal(
    execution: rss_transactional_messaging::fence::ExecutionBinding,
    profile: rss_mdm_install_support::StorageProfile,
    tx: &mut sqlx::PgConnection,
    run: &mut Run,
    reason: &str,
) -> Result<Option<rss_mdm_audit_integration::Fact>, Error> {
    run.attempts.finish();
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
    let body = run.attempts.body().map_err(|_| corrupt())?;
    let result = match body {
        Some(Body::Snapshot(_)) => "snapshot",
        Some(Body::Partial(_)) => "partial",
        _ => "failed",
    };
    let batch = if body.is_some() {
        Some(
            rss_mdm_inventory_postgres::seal_collection_in(
                tx,
                rss_mdm_inventory_postgres::CollectionCompletion {
                    trusted: true,
                    scope: &run.scope,
                    run: &run.id.to_string(),
                    sequence: run.sequence,
                    observed_at: run
                        .attempts
                        .fields()
                        .values()
                        .filter_map(|f| f.received_at)
                        .max()
                        .ok_or_else(corrupt)?,
                    progress: &run.attempts,
                },
            )
            .await
            .map_err(|_| corrupt())?,
        )
    } else {
        None
    };
    let digest = batch
        .as_ref()
        .map(|b| fingerprint(b, &run.scope))
        .transpose()?;
    let changed = sqlx::query(crate::storage_profile::sql(profile).collection_store_seal_1)
        .bind(run.scope.tenant().to_string())
        .bind(run.id.to_string())
        .bind(serde_json::to_string(&run.attempts).expect("closed attempts"))
        .bind(result)
        .bind(reason)
        .bind(batch.as_ref().map(|b| b.encode()))
        .bind(&digest)
        .bind(now)
        .bind(batch.is_some())
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
    if changed == 0 {
        return Ok(None);
    }
    if batch.is_some() {
        crate::wake::notify(tx).await.map_err(db)?;
    }
    // The terminal fact is audited in the caller's transaction. Its owner records commit
    // uncertainty (HTTP envelope or retention task); this helper never commits independently.
    let audit = rss_mdm_audit_integration::RequestAudit::new(
        rss_mdm_audit_integration::Origin::Background,
        profile,
        execution,
        "collection_finish",
        rss_mdm_audit_integration::AuditIntent::Management,
    );
    audit.owned_operation(
        rss_mdm_audit_integration::operation::OperationOwner::Collection,
        run.id,
        "collection_finish",
        rss_mdm_audit_integration::AuditIntent::Management,
    );
    audit.target_device(
        &rss_mdm_agent_wire::DeviceId::parse(run.scope.registration().as_str())
            .map_err(|_| corrupt())?,
    );
    audit.identify_service("service:collection-finalizer");
    let details = serde_json::json!({"collectionResult":result,"reason":reason,"batchDigest":digest,"sealedAt":now});

    let fact = rss_mdm_audit_integration::Fact::business(
        &audit,
        rss_mdm_audit_integration::operation::OperationOwner::Collection,
        &format!("collection:{}:finish", run.id),
        200,
        if result == "failed" {
            "failed"
        } else {
            "success"
        },
        None,
    )
    .and_then(|fact| fact.with_details(details))
    .map_err(Error::from);
    audit.finalize(None);
    fact.map(Some)
}
/// Terminalize accepted facts before disposing protocol state. Never accepts new device input.
pub async fn terminate(
    execution: rss_transactional_messaging::fence::ExecutionBinding,
    profile: rss_mdm_install_support::StorageProfile,
    tx: &mut sqlx::PgConnection,
    facts: &mut Vec<rss_mdm_audit_integration::Fact>,
    tenant: &str,
    registration: &rss_mdm_agent_wire::DeviceId,
    reason: &str,
) -> Result<(), Error> {
    let rows = sqlx::query(crate::storage_profile::sql(profile).collection_store_terminate_1)
        .bind(tenant)
        .bind(registration.into_uuid())
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
    for row in rows {
        facts.extend(seal(execution, profile, tx, &mut Run::from_row(row)?, reason).await?);
    }
    Ok(())
}
/// Only a persisted server-authored sealed run can mint this recovery capability.
/// It deliberately has no wire constructor or Deserialize implementation.
pub struct DurableReport {
    expected_epoch: rss_transactional_messaging::fence::Epoch,
    scope: Scope,
    batch: Batch,
}
impl DurableReport {
    pub fn expected_epoch(&self) -> rss_transactional_messaging::fence::Epoch {
        self.expected_epoch
    }
    pub fn scope(&self) -> &Scope {
        &self.scope
    }
    pub fn batch(&self) -> &Batch {
        &self.batch
    }
}

/// Read-only identity of a retained, sealed product report.
pub struct SealedReport {
    pub scope: Scope,
    pub digest: String,
    pub received_at: i64,
}

pub async fn sealed_report_in(
    profile: rss_mdm_install_support::StorageProfile,
    connection: &mut sqlx::PgConnection,
    scope: &Scope,
    id: Uuid,
) -> Result<Option<SealedReport>, Error> {
    let device = rss_mdm_agent_wire::DeviceId::parse(scope.registration().as_str())
        .map_err(|_| Error::Malformed)?;
    let row: Option<(String, String, i64)> =
        sqlx::query_as(crate::storage_profile::sql(profile).sealed_report)
            .bind(scope.tenant().to_string())
            .bind(device.into_uuid())
            .bind(scope.source().as_str())
            .bind(scope.epoch().as_str())
            .bind(id.to_string())
            .fetch_optional(connection)
            .await
            .map_err(db)?;
    row.map(|(raw, digest, received_at)| {
        let sealed: Scope = serde_json::from_str(&raw).map_err(|_| corrupt())?;
        let expected = crate::device::scope_dataset(
            profile,
            scope.tenant(),
            &device,
            scope.source().as_str(),
            Uuid::parse_str(scope.epoch().as_str()).map_err(|_| corrupt())?,
            sealed.dataset().as_str(),
        )
        .map_err(|_| corrupt())?;
        if sealed != expected {
            return Err(corrupt());
        }
        Ok(SealedReport {
            scope: sealed,
            digest,
            received_at,
        })
    })
    .transpose()
}

pub async fn collection(
    profile: rss_mdm_install_support::StorageProfile,
    database: &crate::Store,
    scope: &Scope,
    id: Option<Uuid>,
) -> Result<Option<Run>, Error> {
    let mut tx = database.begin(&scope.tenant().to_string()).await?;
    let row = sqlx::query(crate::storage_profile::sql(profile).collection_store_collection_1)
        .bind(scope.tenant().to_string())
        .bind(
            rss_mdm_agent_wire::DeviceId::parse(scope.registration().as_str())
                .map_err(|_| Error::Malformed)?
                .into_uuid(),
        )
        .bind(scope.source().as_str())
        .bind(scope.epoch().as_str())
        .bind(id.map(|v| v.to_string()))
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
    let run = row.map(Run::from_row).transpose()?;
    tx.commit().await.map_err(db)?;
    Ok(run)
}

fn durable_report(row: PgRow) -> Result<DurableReport, Error> {
    let scope = restored_scope(&row)?;
    let attempts: Attempts =
        serde_json::from_str(row.try_get("attempts").map_err(db)?).map_err(|_| corrupt())?;
    attempts
        .definition()
        .validate_scope(&scope)
        .map_err(|_| corrupt())?;
    let (_, _, batch) = restored_batch(&row, &scope, &attempts)?;
    if row
        .try_get::<Option<i64>, _>("sealed_at")
        .map_err(db)?
        .is_none()
    {
        return Err(corrupt());
    }
    let batch = batch.ok_or_else(corrupt)?;
    Ok(DurableReport {
        expected_epoch: rss_transactional_messaging::fence::Epoch::new(
            row.try_get("expected_epoch").map_err(db)?,
        )
        .map_err(|_| corrupt())?,
        scope,
        batch,
    })
}

pub async fn load_on(
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut sqlx::PgConnection,
    tenant: &str,
    id: Uuid,
) -> Result<Run, Error> {
    Run::from_row(
        sqlx::query(crate::storage_profile::sql(profile).collection_store_load_on_1)
            .bind(tenant)
            .bind(id.to_string())
            .fetch_one(c)
            .await
            .map_err(db)?,
    )
}

/// Restore immutable evidence for an authorized read without taking a mutation lock.
pub async fn read_on(
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut sqlx::PgConnection,
    tenant: &str,
    id: Uuid,
) -> Result<Run, Error> {
    Run::from_row(
        sqlx::query(crate::storage_profile::sql(profile).collection_store_read_on_1)
            .bind(tenant)
            .bind(id.to_string())
            .fetch_one(c)
            .await
            .map_err(db)?,
    )
}

/// The durable delivery queue consumed by the Inventory worker.
pub struct Delivery {
    audit_store: std::sync::Arc<rss_mdm_audit_integration::AuditStore>,
    database: std::sync::Arc<crate::Store>,
}
/// Metadata only. A candidate is neither a claim nor authority to submit a batch.
pub(crate) struct DeliveryHead {
    pub scope: String,
    pub id: Uuid,
    pub charge: i64,
}

/// Source admission, row-lock and settlement outcomes for the Inventory worker.
#[derive(Debug, thiserror::Error)]
pub(crate) enum DeliveryError {
    #[error("delivery acknowledgement temporarily unavailable")]
    Temporary,
    #[error("delivery acknowledgement commit unconfirmed")]
    CommitUnknown,
    #[error("delivery acknowledgement rejected")]
    Permanent(#[source] Error),
}
fn acknowledgement_error(error: sqlx::Error, committing: bool) -> DeliveryError {
    match error {
        sqlx::Error::Io(_) | sqlx::Error::Tls(_) | sqlx::Error::Protocol(_) => {
            if committing {
                DeliveryError::CommitUnknown
            } else {
                DeliveryError::Temporary
            }
        }
        sqlx::Error::PoolTimedOut => DeliveryError::Temporary,
        sqlx::Error::Database(ref e)
            if matches!(
                e.code().as_deref(),
                Some("55P03" | "57014" | "40001" | "40P01")
            ) =>
        {
            DeliveryError::Temporary
        }
        other => DeliveryError::Permanent(db(other)),
    }
}
impl Delivery {
    pub fn profile(&self) -> rss_mdm_install_support::StorageProfile {
        self.database.profile()
    }
    pub fn new(
        database: std::sync::Arc<crate::Store>,
        audit_store: std::sync::Arc<rss_mdm_audit_integration::AuditStore>,
    ) -> Self {
        Self {
            database,
            audit_store,
        }
    }

    /// Bounded count of real pending delivery rows; 1001 is the overflow sentinel.
    pub async fn pending_count(&self, tenant: &str) -> Result<u64, Error> {
        let profile = self.profile();

        let mut tx = self.database.begin_read(tenant).await?;
        let count: i64 = sqlx::query_scalar(
            crate::storage_profile::sql(profile).collection_store_pending_count_1,
        )
        .bind(tenant)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        tx.rollback().await.map_err(db)?;
        Ok(count as u64)
    }
    pub(crate) async fn next_head(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        after: &str,
    ) -> Result<Option<DeliveryHead>, Error> {
        let query = sqlx::query_as(crate::storage_profile::sql(self.profile()).next_delivery_head)
            .bind(Uuid::from_bytes(binding.tenant().octets()))
            .bind(binding.epoch().get())
            .bind(after);
        let row: Option<(String, Uuid, i64)> = self
            .database
            .metadata_row(&binding.tenant().to_string(), query)
            .await?;
        Ok(row.map(|(scope, id, charge)| DeliveryHead { scope, id, charge }))
    }
    /// Database clock hint. The caller can cancel this read before admitting a write.
    pub(crate) async fn next_expiry(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
    ) -> Result<Option<i64>, Error> {
        let tenant = binding.tenant().to_string();
        let query =
            sqlx::query_as(crate::storage_profile::sql(self.profile()).next_collection_expiry)
                .bind(&tenant)
                .bind(binding.epoch().get());
        let row: Option<(Option<i64>,)> = self.database.metadata_row(&tenant, query).await?;
        Ok(row.and_then(|(ms,)| ms))
    }

    pub(crate) async fn expire_due(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        deadline: rss_request_context::Deadline,
    ) -> Result<usize, Error> {
        let profile = self.profile();
        let tenant = binding.tenant().to_string();
        let tenant = tenant.as_str();
        let audit = rss_mdm_audit_integration::RequestAudit::new(
            rss_mdm_audit_integration::Origin::Background,
            profile,
            binding,
            "collection_finish",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        audit.identify_service("service:inventory-delivery");
        let budget = rss_mdm_audit_integration::budget::AuditBudget::retirement(Some(deadline));
        let attempt = self
            .audit_store
            .write(
                binding,
                &budget.source_control(),
                (&self.audit_store, tenant, &audit),
                |(store, tenant, audit), tx| {
                    Box::pin(async move {
                        let mut facts = Vec::new();
                        let count = tx
                            .with_connection_context(
                                &mut (*tenant, &mut facts),
                                |(tenant, facts), c| {
                                    Box::pin(async move {
                                        expire_timed(binding, profile, c, facts, tenant).await
                                    })
                                },
                            )
                            .await?;
                        for fact in &facts {
                            store.append(tx, fact).await.map_err(Error::from)?;
                        }
                        audit.mark_commit_started();
                        Ok(count)
                    })
                },
            )
            .await;
        let result = crate::operations::settle(attempt, &audit);
        audit.finalize(
            result
                .as_ref()
                .err()
                .map(|_| rss_mdm_audit_integration::FailureReason::Transaction),
        );
        result
    }
    pub(crate) async fn scopes(
        &self,
        after: Option<(Uuid, i64)>,
    ) -> Result<Vec<(Uuid, i64)>, Error> {
        self.database.delivery_scopes(after).await
    }
    pub(crate) async fn execution(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
    ) -> Result<sqlx::Transaction<'_, sqlx::Postgres>, DeliveryError> {
        self.database
            .begin_execution(binding)
            .await
            .map_err(|e| acknowledgement_error(e, false))
    }
    /// The source execution transaction owns the nonblocking stream lock through
    /// Observation I/O and the original ACK. Recheck the head in a fresh statement
    /// after locking: another worker can finish it between discovery and admission.
    pub(crate) async fn lock_head(
        &self,
        tx: &mut sqlx::PgConnection,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        head: &DeliveryHead,
    ) -> Result<Option<DurableReport>, DeliveryError> {
        let locked: bool =
            sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1,3407))")
                .bind(&head.scope)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| acknowledgement_error(e, false))?;
        if !locked {
            return Ok(None);
        }
        let row = sqlx::query(crate::storage_profile::sql(self.profile()).read_delivery_head)
            .bind(Uuid::from_bytes(binding.tenant().octets()))
            .bind(binding.epoch().get())
            .bind(&head.scope)
            .bind(head.id)
            .fetch_optional(tx)
            .await
            .map_err(|e| acknowledgement_error(e, false))?;
        row.map(durable_report)
            .transpose()
            .map_err(DeliveryError::Permanent)
    }

    pub(crate) async fn acknowledge(
        &self,
        mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
        report: &DurableReport,
        deadline: rss_request_context::Deadline,
    ) -> Result<(), DeliveryError> {
        let scope = report
            .scope
            .encode()
            .map_err(|_| DeliveryError::Permanent(corrupt()))?;
        let digest = fingerprint(&report.batch, &report.scope).map_err(DeliveryError::Permanent)?;
        let id = Uuid::parse_str(report.batch.id().as_str())
            .map_err(|_| DeliveryError::Permanent(corrupt()))?;
        let cutoff = deadline.instant().into();
        let changed = tokio::time::timeout_at(
            cutoff,
            sqlx::query(crate::storage_profile::sql(self.profile()).ack_delivery_head)
                .bind(Uuid::from_bytes(report.scope.tenant().octets()))
                .bind(report.expected_epoch.get())
                .bind(scope)
                .bind(id)
                .bind(report.batch.sequence() as i64)
                .bind(digest)
                .execute(&mut *tx),
        )
        .await
        .map_err(|_| DeliveryError::Temporary)?
        .map_err(|e| acknowledgement_error(e, false))?
        .rows_affected();
        if changed != 1 {
            return Err(DeliveryError::Permanent(corrupt()));
        }
        tokio::time::timeout_at(cutoff, tx.commit())
            .await
            .map_err(|_| DeliveryError::CommitUnknown)?
            .map_err(|e| acknowledgement_error(e, true))
    }
}

pub async fn expire_timed(
    execution: rss_transactional_messaging::fence::ExecutionBinding,
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut sqlx::PgConnection,
    facts: &mut Vec<rss_mdm_audit_integration::Fact>,
    tenant: &str,
) -> Result<usize, Error> {
    let ids = sqlx::query_as::<_, (String, String)>(
        crate::storage_profile::sql(profile).collection_store_expire_timed_2,
    )
    .bind(tenant)
    .fetch_all(&mut *c)
    .await
    .map_err(db)?;
    let count = ids.len();
    for (id, dataset) in ids {
        if dataset == rss_mdm_inventory::builtin::AGENT_INSTALLATION.as_str() {
            facts.extend(
                super::channel::abandon_in(
                    execution,
                    profile,
                    c,
                    tenant,
                    Uuid::parse_str(&id).map_err(|_| super::corrupt())?,
                    "timeout",
                )
                .await?,
            );
            continue;
        }
        let mut run = load_on(
            profile,
            c,
            tenant,
            Uuid::parse_str(&id).map_err(|_| super::corrupt())?,
        )
        .await?;
        facts.extend(seal(execution, profile, c, &mut run, "timeout").await?);
    }
    Ok(count)
}

/// Freeze published field versions when a native adapter admits a run.
pub async fn freeze_in(
    _profile: rss_mdm_install_support::StorageProfile,
    c: &mut sqlx::PgConnection,
    scope: &Scope,
    version: u64,
    keys: &[rss_mdm_inventory::FieldKey],
) -> Result<rss_mdm_inventory::CollectionDefinition, Error> {
    let catalog = rss_mdm_inventory_postgres::catalog_in(c, scope.tenant())
        .await
        .map_err(|_| corrupt())?;
    let fields = keys
        .iter()
        .map(|key| catalog.definition(*key).cloned())
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| Error::Malformed)?;
    use sha2::{Digest, Sha256};
    let version = format!(
        "{version}.{:x}",
        Sha256::digest(serde_json::to_vec(&fields).map_err(|_| corrupt())?)
    );
    let definition = rss_mdm_inventory::CollectionDefinition::new(
        scope.dataset().as_str(),
        version,
        rss_mdm_inventory::Source::parse(scope.source().as_str()).map_err(|_| Error::Malformed)?,
        {
            let scope = rss_mdm_inventory::CollectionScope::Device;
            let fields: Vec<rss_mdm_inventory::FieldDefinition> = fields;
            fields
                .into_iter()
                .map(|definition| rss_mdm_inventory::CollectionField {
                    definition,
                    scope: scope.clone(),
                })
                .collect()
        },
    )
    .map_err(|_| Error::Malformed)?;
    rss_mdm_inventory_postgres::register_collection_in(c, scope.tenant(), &definition)
        .await
        .map_err(|_| corrupt())?;
    Ok(definition)
}
