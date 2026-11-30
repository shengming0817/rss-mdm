//! Management queries retain tenant, device and sensitive-field authorization through the read.
use crate::{Error, Service};
use rss_mdm_audit_integration::RequestAudit;
use rss_mdm_authorization_service::{Permission, context::AuthorizedPrincipal};
use rss_request_context::Deadline;
use rss_timeseries::*;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use std::{
    num::NonZeroU32,
    sync::{Arc, Mutex},
};
/// A bounded product query. No SQL, tenant override or client-authored definition is accepted.
#[derive(Clone)]
pub struct HistoryRequest {
    pub device: rss_mdm_agent_wire::DeviceId,
    pub field: String,
    pub resource: String,
    pub start_micros: i64,
    pub end_micros: i64,
    pub max_points: NonZeroU32,
    pub mode: QueryMode,
    pub after: Option<String>,
}
enum ReadKind {
    History,
    Aggregate(Box<AggregateRequest>),
    Health,
    Resources,
}
/// Receipt-window health, with per-field quality counts and no sampled values.
#[derive(schemars::JsonSchema, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HealthRequest {
    pub device: rss_mdm_agent_wire::DeviceId,
    pub field: String,
    pub received_from: i64,
    pub received_until: i64,
    pub max_batches: NonZeroU32,
}
/// Resource identities are public ordering keys, not authorization tokens.
#[derive(schemars::JsonSchema, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceRequest {
    pub device: rss_mdm_agent_wire::DeviceId,
    pub field: String,
    pub after: Option<String>,
    pub limit: NonZeroU32,
}
struct ReadAuthority<'a>(&'a Query);
impl Authority for ReadAuthority<'_> {
    fn authorize(&self, access: Access<'_>) -> Result<(), rss_timeseries::Error> {
        match access {
            Access::Query(q) if q.binding()? == self.0.binding()? => Ok(()),
            _ => Err(rss_timeseries::Error::Unauthorized),
        }
    }
}
impl Service {
    /// Enumerate only this authorized device/field; every continuation repeats authorization.
    pub async fn resources(
        self: &Arc<Self>,
        auth: &rss_mdm_authorization_service::context::RequestAuth,
        input: &ResourceRequest,
        audit: &RequestAudit,
    ) -> Result<Resources, Error> {
        if let Some(after) = &input.after {
            Id::new(after)?;
        }
        let query = HistoryRequest {
            device: input.device,
            field: input.field.clone(),
            resource: "device".into(),
            start_micros: 0,
            end_micros: 1,
            max_points: input.limit,
            mode: QueryMode::History,
            after: input.after.clone(),
        };
        self.execute(auth, &query, ReadKind::Resources, audit)
            .await
            .and_then(Reply::resources)
    }
    /// Every page checks current account/device grants; backend cursors grant no authority.
    pub async fn history(
        self: &Arc<Self>,
        auth: &rss_mdm_authorization_service::context::RequestAuth,
        input: &HistoryRequest,
        audit: &RequestAudit,
    ) -> Result<History, Error> {
        self.execute(auth, input, ReadKind::History, audit)
            .await
            .and_then(Reply::history)
    }
    /// Aggregate one exact immutable definition and source incarnation with explicit gap semantics.
    pub async fn aggregate(
        self: &Arc<Self>,
        auth: &rss_mdm_authorization_service::context::RequestAuth,
        input: &AggregateRequest,
        audit: &RequestAudit,
    ) -> Result<Aggregate, Error> {
        if input.query.mode != QueryMode::History {
            return Err(Error::Invalid);
        }
        self.execute(
            auth,
            &input.query,
            ReadKind::Aggregate(Box::new(input.clone())),
            audit,
        )
        .await
        .and_then(Reply::aggregate)
    }
    /// Health applies the same device and sensitive-field checks as sample reads.
    pub async fn health(
        self: &Arc<Self>,
        auth: &rss_mdm_authorization_service::context::RequestAuth,
        input: &HealthRequest,
        audit: &RequestAudit,
    ) -> Result<Health, Error> {
        Interval::new(
            Timestamp::new(input.received_from)?,
            Timestamp::new(input.received_until)?,
        )?;
        let query = HistoryRequest {
            device: input.device,
            field: input.field.clone(),
            resource: "device".into(),
            start_micros: input.received_from,
            end_micros: input.received_until,
            max_points: input.max_batches,
            mode: QueryMode::History,
            after: None,
        };
        self.execute(auth, &query, ReadKind::Health, audit)
            .await
            .and_then(Reply::health)
    }
    async fn execute(
        self: &Arc<Self>,
        auth: &rss_mdm_authorization_service::context::RequestAuth,
        input: &HistoryRequest,
        kind: ReadKind,
        audit: &RequestAudit,
    ) -> Result<Reply, Error> {
        let proof = &auth.proof;
        proof.check_live().map_err(|_| Error::Denied)?;
        let service = self.clone();
        let proof = proof.clone();
        let input = input.clone();
        let audit = audit.clone();
        let failure = Arc::new(Mutex::new(None));
        let rejected = failure.clone();
        let cutoff = Deadline::at(auth.deadline);
        let read = self.runtime.local_tx(
            proof.binding(),
            rss_transactional_messaging::policy::OperationDeadline::from_cutoff(
                cutoff,
                &crate::backend::SystemClock,
            ),
            move |tx| {
                Box::pin(async move {
                    service
                        .audit_store
                        .bind_in(tx)
                        .await
                        .map_err(crate::storage_error)?;
                    let read_service = service.clone();
                    let read_audit = audit.clone();
                    let result = tx
                        .with_connection(move |c| {
                            Box::pin(async move {
                                read_on(
                                    &read_service,
                                    c,
                                    &proof,
                                    &input,
                                    &kind,
                                    &read_audit,
                                    cutoff,
                                )
                                .await
                                .map_err(|e| {
                                    *rejected.lock().expect("query rejection") = Some(e);
                                    sqlx::Error::Protocol("telemetry query rejected".into())
                                })
                            })
                        })
                        .await?;

                    Ok(result)
                })
            },
        );
        let settled = tokio::select! {
            biased;
            () = auth.cancellation.cancelled() => return Err(Error::Deadline),
            result = read => result,
            () = tokio::time::sleep_until(cutoff.instant().into()) => return Err(Error::Deadline),
        };
        if cutoff.is_expired(rss_request_context::Clock::now(
            &crate::backend::SystemClock,
        )) {
            return Err(Error::Deadline);
        }
        settled.fold(
            Ok,
            |_| Err(Error::Storage),
            |_| {
                Err(failure
                    .lock()
                    .expect("query rejection")
                    .unwrap_or(Error::Storage))
            },
            |_| Err(Error::Storage),
            |_| Err(Error::Storage),
            |_| Err(Error::Storage),
        )
    }
}
async fn read_on(
    service: &Service,
    c: &mut sqlx::PgConnection,
    proof: &AuthorizedPrincipal,
    input: &HistoryRequest,
    kind: &ReadKind,
    _audit: &RequestAudit,
    cutoff: Deadline,
) -> Result<Reply, Error> {
    rss_mdm_authorization_service::lock_shared_on(
        rss_mdm_install_support::StorageProfile::Mdm,
        c,
        proof.tenant_id(),
        proof.instance_id(),
    )
    .await
    .map_err(crate::authorization_error)?;
    let authorization = rss_mdm_authorization_service::snapshot_on(
        rss_mdm_install_support::StorageProfile::Mdm,
        c,
        proof.tenant_id(),
        proof.instance_id(),
    )
    .await
    .map_err(crate::authorization_error)?;
    authorization
        .require(proof, Permission::InventoryRead, Some(&input.device))
        .map_err(|_| Error::Denied)?;
    let key = rss_mdm_inventory::FieldKey::parse(&input.field).map_err(|_| Error::Invalid)?;
    let (field, retired) =
        rss_mdm_inventory_postgres::historical_field_in(c, proof.binding().tenant(), key)
            .await
            .map_err(|_| Error::Storage)?
            .ok_or(Error::Invalid)?;
    if field.sensitivity == rss_mdm_inventory::Sensitivity::Secret {
        return Err(Error::Denied);
    }
    if field.time_series.is_none() && !matches!(kind, ReadKind::Health) {
        return Err(Error::Invalid);
    }
    let backend = service
        .backend_until(c, proof.binding().tenant(), cutoff, false)
        .await?;
    if input.max_points.get() > backend.budget.points.get() {
        return Err(Error::Capacity);
    }
    if let ReadKind::Aggregate(aggregate) = kind {
        let result = aggregate_on(proof.binding(), &backend, c, input, aggregate, cutoff).await?;
        proof.check_live().map_err(|_| Error::Denied)?;
        return Ok(Reply::Aggregate(result));
    }
    if let ReadKind::Resources = kind {
        let mut resources:Vec<String>=sqlx::query_scalar("SELECT resource FROM mdm_telemetry.resources WHERE tenant_id=$1::uuid AND device=$2 AND field=$3 AND ($4::text IS NULL OR resource>$4) ORDER BY resource LIMIT $5")
            .bind(proof.binding().tenant().to_string()).bind(input.device.into_uuid()).bind(&input.field).bind(&input.after).bind(i64::from(input.max_points.get())+1).fetch_all(c).await?;
        let more = resources.len() > input.max_points.get() as usize;
        resources.truncate(input.max_points.get() as usize);
        let next = if more {
            resources.last().cloned()
        } else {
            None
        };
        proof.check_live().map_err(|_| Error::Denied)?;
        return Ok(Reply::Resources(Resources {
            resources,
            next_after: next,
            retired,
        }));
    }
    if let ReadKind::Health = kind {
        let mut rows=sqlx::query(concat!(include_str!("batch_receipts.sql"), "SELECT id,received_at,first_observed,last_observed,delivery,quality->$3 AS quality FROM batch_receipts WHERE tenant_id=$1::uuid AND device=$2 AND $3=ANY(fields) AND received_at>=$4 AND received_at<$5 ORDER BY received_at DESC,id DESC LIMIT $6"))
            .bind(proof.binding().tenant().to_string()).bind(input.device.into_uuid()).bind(&input.field).bind(input.start_micros).bind(input.end_micros).bind(i64::from(input.max_points.get())+1).fetch_all(&mut *c).await?;
        let batches_truncated = rows.len() > input.max_points.get() as usize;
        rows.truncate(input.max_points.get() as usize);
        use sqlx::Row;
        let rows = rows
            .into_iter()
            .map(|row| {
                Ok(HealthBatch {
                    batch_id: row.try_get("id")?,
                    received_at: row.try_get("received_at")?,
                    first_observed: row.try_get("first_observed")?,
                    last_observed: row.try_get("last_observed")?,
                    delivery: crate::admission::delivery(row.try_get("delivery")?)?,
                    quality_counts: serde_json::from_value(row.try_get("quality")?)
                        .map_err(|_| Error::Storage)?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let mut retention=sqlx::query("SELECT resource,version,due_at,phase,result FROM mdm_telemetry.retention_targets WHERE tenant_id=$1::uuid AND device=$2 AND field=$3 ORDER BY due_at,id LIMIT $4")
            .bind(proof.binding().tenant().to_string()).bind(input.device.into_uuid()).bind(&input.field).bind(i64::from(input.max_points.get())+1).fetch_all(c).await?;
        let retention_truncated = retention.len() > input.max_points.get() as usize;
        retention.truncate(input.max_points.get() as usize);
        let retention = retention
            .into_iter()
            .map(|row| {
                Ok(Retention {
                    resource: row.try_get("resource")?,
                    definition_version: row.try_get("version")?,
                    due_at: row.try_get("due_at")?,
                    phase: row.try_get("phase")?,
                    progress: row
                        .try_get::<Option<Json>, _>("result")?
                        .map(serde_json::from_value)
                        .transpose()
                        .map_err(|_| Error::Storage)?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        proof.check_live().map_err(|_| Error::Denied)?;
        return Ok(Reply::Health(Health {
            batches: rows,
            batches_truncated,
            retention,
            retention_truncated,
            quality_order: [Quality::Valid, Quality::Missing, Quality::Failed],
            retired,
        }));
    }
    if input.mode == QueryMode::Latest && input.after.is_some() {
        return Err(Error::Invalid);
    }
    let query = Query::new(
        Selection::Resource {
            scope: Scope::new(proof.binding().tenant(), Id::new("mdm.telemetry")?),
            subject: Id::new(input.device.to_string())?,
            resource: Id::new(&input.resource)?,
            keys: [Id::new(&input.field)?].into(),
        },
        Interval::new(
            Timestamp::new(input.start_micros)?,
            Timestamp::new(input.end_micros)?,
        )?,
        QueryBudget {
            max_series: backend.budget.series,
            max_points: if input.mode == QueryMode::Latest {
                backend.budget.points
            } else {
                input.max_points
            },
        },
        input.mode,
    )?;
    let binding = query.binding()?;
    let cursor = input
        .after
        .as_ref()
        .map(|v| rss_contract::PageCursor::parse(v).map(|v| Continuation::new(binding, v)))
        .transpose()
        .map_err(|_| Error::Invalid)?;
    let live = rss_mdm_registration_service::device::store::live_collection_streams_on(
        rss_mdm_install_support::StorageProfile::Mdm,
        c,
        proof.binding().tenant(),
        &input.device,
    )
    .await
    .map_err(|_| Error::Storage)?;
    let authorized = Authorized::<Query>::verify(&ReadAuthority(&query), query.clone())?;
    let mut page = backend
        .query(&authorized, cursor.as_ref(), cutoff)
        .await
        .map_err(Error::from_query)?;
    let mut candidates = std::mem::take(&mut page.rows);
    if input.mode == QueryMode::Latest {
        // Never resolve source priority from an incomplete page. A bounded exact resource read
        // either sees all candidates or fails explicitly; history retains provider pagination.
        while let Some(next) = page.next.take() {
            let part = backend
                .query(&authorized, Some(&next), cutoff)
                .await
                .map_err(Error::from_query)?;
            if candidates.len().saturating_add(part.rows.len())
                > backend.budget.series.get() as usize
            {
                return Err(Error::Capacity);
            }
            candidates.extend(part.rows);
            page.next = part.next;
            page.availability
                .excluded
                .extend(part.availability.excluded);
            if page.availability.excluded.len() > backend.budget.series.get() as usize {
                return Err(Error::Capacity);
            }
        }
    }
    enum Rows {
        Latest(Vec<LatestRow>),
        History(Vec<HistoryRow>),
    }
    let rows = match input.mode {
        QueryMode::Latest => Rows::Latest(latest(
            candidates,
            &live,
            &field,
            retired,
            input.max_points.get() as usize,
        )?),
        QueryMode::History => Rows::History(
            candidates
                .into_iter()
                .map(|row| {
                    let live_source = !retired && source(&row, &live).is_some();
                    HistoryRow {
                        sample: row.sample,
                        received_at: row.received_at.micros(),
                        live_source,
                    }
                })
                .collect(),
        ),
    };
    let unavailable = page
        .availability
        .excluded
        .into_iter()
        .map(Unavailable::from)
        .collect::<Vec<_>>();
    let next = page
        .next
        .as_ref()
        .map(|v| v.verify(binding).map(|v| v.as_str().to_owned()))
        .transpose()?;
    proof.check_live().map_err(|_| Error::Denied)?;
    Ok(Reply::History(match rows {
        Rows::Latest(rows) => History::Latest {
            rows,
            unavailable,
            next,
            retired,
        },
        Rows::History(rows) => History::History {
            rows,
            unavailable,
            next,
            retired,
        },
    }))
}

/// Explicit statistical semantics and exact source/definition identity, returned by history.
#[derive(Clone)]
pub struct AggregateRequest {
    pub query: HistoryRequest,
    pub definition_version: std::num::NonZeroU64,
    pub source: rss_mdm_inventory::Source,
    pub epoch: uuid::Uuid,
    pub dimensions: std::collections::BTreeMap<String, String>,
    pub resolution_micros: std::num::NonZeroU64,
    pub operation: AggregateOp,
    pub coverage: CoveragePolicy,
    pub max_gap_micros: Option<std::num::NonZeroU64>,
}
struct AggregateAuthority<'a>(&'a AggregateQuery);
impl Authority for AggregateAuthority<'_> {
    fn authorize(&self, access: Access<'_>) -> Result<(), rss_timeseries::Error> {
        match access {
            Access::Aggregate(q) if q.binding()? == self.0.binding()? => Ok(()),
            _ => Err(rss_timeseries::Error::Unauthorized),
        }
    }
}
async fn aggregate_on(
    execution: rss_transactional_messaging::fence::ExecutionBinding,
    backend: &crate::backend::Selected,
    c: &mut sqlx::PgConnection,
    input: &HistoryRequest,
    request: &AggregateRequest,
    cutoff: Deadline,
) -> Result<Aggregate, Error> {
    if request.definition_version.get() > i64::MAX as u64 || request.dimensions.len() > 1024 {
        return Err(Error::Invalid);
    }
    let raw:Option<String>=sqlx::query_scalar("SELECT definition::text FROM mdm.field_versions WHERE tenant_id=$1::uuid AND field=$2 AND version=$3 AND definition IS NOT NULL")
        .bind(execution.tenant().to_string()).bind(&input.field).bind(request.definition_version.get() as i64).fetch_optional(c).await?;
    let field: rss_mdm_inventory::FieldDefinition =
        serde_json::from_str(&raw.ok_or(Error::Invalid)?)?;
    field.validate().map_err(|_| Error::Invalid)?;
    let operation = match request.operation {
        AggregateOp::Min => rss_mdm_inventory::TelemetryAggregation::Min,
        AggregateOp::Max => rss_mdm_inventory::TelemetryAggregation::Max,
        AggregateOp::Sum => rss_mdm_inventory::TelemetryAggregation::Sum,
        AggregateOp::Count => rss_mdm_inventory::TelemetryAggregation::Count,
        AggregateOp::Mean => rss_mdm_inventory::TelemetryAggregation::Mean,
        AggregateOp::Increase => rss_mdm_inventory::TelemetryAggregation::Increase,
        AggregateOp::Rate => rss_mdm_inventory::TelemetryAggregation::Rate,
        AggregateOp::Timeline => rss_mdm_inventory::TelemetryAggregation::Timeline,
        AggregateOp::Transitions => rss_mdm_inventory::TelemetryAggregation::Transitions,
        AggregateOp::Coverage => rss_mdm_inventory::TelemetryAggregation::Coverage,
    };
    if !field
        .time_series
        .as_ref()
        .ok_or(Error::Invalid)?
        .aggregations
        .contains(&operation)
        || !field.sources.contains_key(&request.source)
    {
        return Err(Error::Denied);
    }
    let rules = &field.time_series.as_ref().ok_or(Error::Invalid)?.dimensions;
    if request.dimensions.iter().any(|(key, value)| {
        rules
            .get(key)
            .is_none_or(|rule| !rule.values.contains(value))
    }) {
        return Err(Error::Invalid);
    }
    let scope = Scope::new(execution.tenant(), Id::new("mdm.telemetry")?);
    let stream = Stream::new(
        scope.clone(),
        Id::new(format!("{}:{}", input.device, request.source.as_str()))?,
        Id::new(request.epoch.to_string())?,
    );
    let series = Series::new(
        field
            .time_series_definition(scope)
            .map_err(|_| Error::Invalid)?,
        Id::new(input.device.to_string())?,
        Id::new(&input.resource)?,
        request
            .dimensions
            .iter()
            .map(|(k, v)| Ok((Id::new(k)?, Id::new(v)?)))
            .collect::<Result<_, rss_timeseries::Error>>()?,
    )?;
    let spec = SummarySpec::new(
        stream,
        series,
        request.resolution_micros,
        request.coverage,
        request.max_gap_micros,
    )?;
    let query = AggregateQuery::new(
        spec,
        Interval::new(
            Timestamp::new(input.start_micros)?,
            Timestamp::new(input.end_micros)?,
        )?,
        QueryBudget {
            max_series: NonZeroU32::new(1).expect("one series"),
            max_points: input.max_points,
        },
        request.operation,
    )?;
    let binding = query.binding()?;
    let cursor = input
        .after
        .as_ref()
        .map(|v| rss_contract::PageCursor::parse(v).map(|v| Continuation::new(binding, v)))
        .transpose()
        .map_err(|_| Error::Invalid)?;
    let authorized =
        Authorized::<AggregateQuery>::verify(&AggregateAuthority(&query), query.clone())?;
    let page = backend
        .aggregate(&authorized, cursor.as_ref(), cutoff)
        .await
        .map_err(Error::from_query)?;
    let unavailable = page
        .availability
        .excluded
        .into_iter()
        .map(Unavailable::from)
        .collect::<Vec<_>>();
    let next = page
        .next
        .as_ref()
        .map(|v| v.verify(binding).map(|v| v.as_str().to_owned()))
        .transpose()?;
    Ok(Aggregate {
        buckets: page.buckets,
        unavailable,
        resolution_micros: page.resolution_micros,
        refreshed_through: page.refreshed_through.map(|v| v.micros()),
        next,
    })
}

fn source(
    row: &ObservedSample,
    live: &[(rss_mdm_agent_wire::DeviceId, String, uuid::Uuid)],
) -> Option<rss_mdm_inventory::Source> {
    live.iter()
        .find(|(registration, source, epoch)| {
            row.sample.input().stream.source().as_str() == format!("{registration}:{source}")
                && row.sample.input().stream.generation().as_str() == epoch.to_string()
        })
        .and_then(|(_, source, _)| rss_mdm_inventory::Source::parse(source).ok())
}
fn latest(
    rows: Vec<ObservedSample>,
    live: &[(rss_mdm_agent_wire::DeviceId, String, uuid::Uuid)],
    field: &rss_mdm_inventory::FieldDefinition,
    retired: bool,
    limit: usize,
) -> Result<Vec<LatestRow>, Error> {
    use std::collections::BTreeMap;
    if retired {
        return Ok(Vec::new());
    }
    let mut per_source = BTreeMap::<(Vec<u8>, rss_mdm_inventory::Source), ObservedSample>::new();
    for row in rows {
        let Some(source) = source(&row, live).filter(|v| field.sources.contains_key(v)) else {
            continue;
        };
        let key = (
            serde_json::to_vec(row.sample.input().series.dimensions())?,
            source,
        );
        let tuple = |r: &ObservedSample| {
            (
                r.sample.input().observed_at,
                r.sample.input().sequence,
                r.sample.input().id.as_str().to_owned(),
            )
        };
        if per_source
            .get(&key)
            .is_none_or(|old| tuple(&row) > tuple(old))
        {
            per_source.insert(key, row);
        }
    }
    let mut selected = BTreeMap::<Vec<u8>, (u16, Vec<ObservedSample>)>::new();
    for ((dimensions, source), row) in per_source {
        let priority = field.sources[&source];
        let (best, rows) = selected.entry(dimensions).or_insert((priority, Vec::new()));
        if priority < *best {
            *best = priority;
            rows.clear();
        }
        if priority == *best {
            rows.push(row);
        }
    }
    if selected.values().map(|(_, v)| v.len()).sum::<usize>() > limit {
        return Err(Error::Capacity);
    }
    let mut result = Vec::new();
    for (_, (_, rows)) in selected {
        let conflict = rows
            .windows(2)
            .any(|v| v[0].sample.input().reading != v[1].sample.input().reading);
        for row in rows {
            result.push(LatestRow {
                sample: row.sample,
                received_at: row.received_at.micros(),
                effective_source: !conflict,
                source_conflict: conflict,
            });
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(
        registration: &rss_mdm_agent_wire::DeviceId,
        epoch: uuid::Uuid,
        source: rss_mdm_inventory::Source,
        at: i64,
        value: i64,
    ) -> ObservedSample {
        let scope = Scope::new(
            rss_request_context::TenantId::parse("11111111-1111-4111-8111-111111111111").unwrap(),
            Id::new("mdm.telemetry").unwrap(),
        );
        let stream = Stream::new(
            scope,
            Id::new(format!("{registration}:{}", source.as_str())).unwrap(),
            Id::new(epoch.to_string()).unwrap(),
        );
        let definition = crate::tests::fields()
            .remove(0)
            .time_series_definition(stream.scope().clone())
            .unwrap();
        let sample = Sample::new(SampleInput {
            stream,
            series: Series::new(
                definition,
                Id::new("device").unwrap(),
                Id::new("device").unwrap(),
                Default::default(),
            )
            .unwrap(),
            id: Id::new(uuid::Uuid::new_v4().to_string()).unwrap(),
            sequence: at as u64,
            observed_at: Timestamp::new(at).unwrap(),
            interval: None,
            reading: Reading::Valid(rss_timeseries::Value::Number(Number::I64(value))),
        })
        .unwrap();
        ObservedSample {
            sample,
            received_at: Timestamp::new(3_000_000).unwrap(),
        }
    }
    #[test]
    fn latest_uses_live_incarnation_and_source_priority_instead_of_receipt_order() {
        use rss_mdm_inventory::Source::{AgentNative, AgentScript};
        let registration =
            &rss_mdm_agent_wire::DeviceId::try_from(uuid::Uuid::from_u128(1)).unwrap();
        let epoch = uuid::Uuid::new_v4();
        let mut field = crate::tests::fields().remove(0);
        field.sources.insert(AgentNative, 0);
        field.sources.insert(AgentScript, 1);
        let live = vec![
            (*registration, AgentNative.as_str().into(), epoch),
            (*registration, AgentScript.as_str().into(), epoch),
        ];
        let values = vec![
            row(registration, epoch, AgentNative, 100, 1),
            row(registration, epoch, AgentNative, 200, 2),
            row(registration, epoch, AgentScript, 300, 3),
            row(
                &rss_mdm_agent_wire::DeviceId::try_from(uuid::Uuid::from_u128(2)).unwrap(),
                epoch,
                AgentNative,
                400,
                4,
            ),
        ];
        let result = latest(values.clone(), &live, &field, false, 16).unwrap();
        assert_eq!(result.len(), 1);
        let selected = &result[0].sample;
        assert_eq!(selected.input().observed_at.micros(), 200);
        assert!(result[0].effective_source);
        assert!(
            latest(values.clone(), &live, &field, true, 16)
                .unwrap()
                .is_empty()
        );
        field.sources.insert(AgentScript, 0);
        let conflict = latest(values, &live, &field, false, 16).unwrap();
        assert_eq!(conflict.len(), 2);
        assert!(
            conflict
                .iter()
                .all(|v| v.source_conflict && !v.effective_source)
        );
    }
}

#[derive(Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Resources {
    pub resources: Vec<String>,
    pub next_after: Option<String>,
    pub retired: bool,
}
#[derive(Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Health {
    pub batches: Vec<HealthBatch>,
    pub batches_truncated: bool,
    pub retention: Vec<Retention>,
    pub retention_truncated: bool,
    pub quality_order: [Quality; 3],
    pub retired: bool,
}
#[derive(Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct HealthBatch {
    pub batch_id: uuid::Uuid,
    pub received_at: i64,
    pub first_observed: i64,
    pub last_observed: i64,
    pub delivery: rss_mdm_agent_wire::runtime::TelemetryDelivery,
    pub quality_counts: [u32; 3],
}
#[derive(Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Retention {
    pub resource: String,
    pub definition_version: i64,
    pub due_at: i64,
    #[schemars(extend("enum"=[0,1,2]))]
    pub phase: i16,
    pub progress: Option<RetentionProgress>,
}
/// Progress retained by the automatic retention worker for this target.
#[derive(Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum RetentionProgress {
    Unknown,
    Blocked { reason: RetentionBlock },
    More { processed: u32 },
    Complete { processed: u32 },
}
#[derive(Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum RetentionBlock {
    Provider(
        #[schemars(schema_with = "crate::contract_schema::maintenance_block")]
        rss_timeseries::MaintenanceBlock,
    ),
    Product(RetentionLimit),
}
#[derive(Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RetentionLimit {
    AcceptedBatchesPending,
    BudgetExceeded,
}
#[derive(Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Quality {
    Valid,
    Missing,
    Failed,
}

pub enum History {
    History {
        rows: Vec<HistoryRow>,
        unavailable: Vec<Unavailable>,
        next: Option<String>,
        retired: bool,
    },
    Latest {
        rows: Vec<LatestRow>,
        unavailable: Vec<Unavailable>,
        next: Option<String>,
        retired: bool,
    },
}

pub struct HistoryRow {
    pub sample: Sample,
    pub received_at: i64,
    pub live_source: bool,
}

pub struct LatestRow {
    pub sample: Sample,
    pub received_at: i64,
    pub effective_source: bool,
    pub source_conflict: bool,
}

pub struct Unavailable {
    pub selection: Selection,
    pub window: Interval,
    pub reason: UnavailableCause,
}

#[derive(Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnavailableCause {
    Deleted,
    Pruned,
}
impl From<UnavailableRange> for Unavailable {
    fn from(value: UnavailableRange) -> Self {
        Self {
            selection: value.selection,
            window: value.window,
            reason: match value.reason {
                UnavailableReason::Deleted => UnavailableCause::Deleted,
                UnavailableReason::Pruned => UnavailableCause::Pruned,
            },
        }
    }
}

pub struct Aggregate {
    pub buckets: Vec<AggregateBucket>,
    pub unavailable: Vec<Unavailable>,
    pub resolution_micros: std::num::NonZeroU64,
    pub refreshed_through: Option<i64>,
    pub next: Option<String>,
}
enum Reply {
    Resources(Resources),
    Health(Health),
    History(History),
    Aggregate(Aggregate),
}
impl Reply {
    fn resources(self) -> Result<Resources, Error> {
        match self {
            Self::Resources(value) => Ok(value),
            _ => Err(Error::Storage),
        }
    }
}
impl Reply {
    fn health(self) -> Result<Health, Error> {
        match self {
            Self::Health(value) => Ok(value),
            _ => Err(Error::Storage),
        }
    }
}
impl Reply {
    fn history(self) -> Result<History, Error> {
        match self {
            Self::History(value) => Ok(value),
            _ => Err(Error::Storage),
        }
    }
}
impl Reply {
    fn aggregate(self) -> Result<Aggregate, Error> {
        match self {
            Self::Aggregate(value) => Ok(value),
            _ => Err(Error::Storage),
        }
    }
}
