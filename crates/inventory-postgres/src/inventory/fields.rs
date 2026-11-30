use crate::arrays;
use rss_mdm_inventory::{
    CollectedValue, CollectionDefinition, CollectionField, CollectionProgress, FieldKey, Scalar,
    Source, UnknownReason, ValueType,
};
use rss_observation::Body;
use rss_request_context::TenantId;
use sqlx::{PgConnection, postgres::PgBindIterExt};
use std::collections::HashSet;

const ROWS: usize = 128;
const BYTES: usize = 1024 * 1024;

pub(super) struct Report {
    pub tenant: TenantId,
    pub journal: String,
    pub generation: String,
    pub scope: String,
    pub coverage: String,
    pub batch: String,
    pub observed: i64,
    pub received: i64,
    pub registration: uuid::Uuid,
    pub source: Source,
    pub epoch: String,
    pub sequence: i64,
}

/// Explicit changes first, then absent snapshot fields, both in their original order.
fn changes<'a>(
    definition: &'a CollectionDefinition,
    body: &'a Body,
) -> impl Iterator<Item = (&'a CollectionField, Option<&'a [u8]>)> {
    let bindings = definition.bindings();
    let explicit = body.changes().iter().map(|change| {
        let key = change.key().as_str();
        let i = bindings
            .binary_search_by(|b| b.definition.key.as_str().cmp(key))
            .expect("validated collection change");
        (&bindings[i], change.value())
    });
    let mut present = body.changes().iter().peekable();
    let missing = bindings
        .iter()
        .take(if matches!(body, Body::Snapshot(_)) {
            bindings.len()
        } else {
            0
        })
        .filter(move |b| {
            present
                .next_if(|c| c.key().as_str() == b.definition.key.as_str())
                .is_none()
        })
        .map(|b| (b, None));
    explicit.chain(missing)
}

struct FieldRow {
    key: FieldKey,
    scope: String,
    received: i64,
    state: &'static str,
    value: Option<String>,
    array: Option<arrays::Prepared>,
}

impl FieldRow {
    fn new(
        field: &CollectionField,
        bytes: Option<&[u8]>,
        received: i64,
    ) -> Result<Self, sqlx::Error> {
        let definition = &field.definition;
        let scope = field
            .scope
            .canonical()
            .map_err(|_| sqlx::Error::Protocol("invalid field scope".into()))?;
        let outcome = bytes
            .map(|b| CollectedValue::decode(definition, b))
            .transpose()
            .map_err(|_| sqlx::Error::Protocol("invalid collected value".into()))?;
        let mut row = Self {
            key: definition.key,
            scope,
            received,
            state: "deleted",
            value: None,
            array: None,
        };
        row.state = match outcome {
            Some(CollectedValue::Value(value)) => {
                let value = definition
                    .canonical_value(value)
                    .map_err(|_| sqlx::Error::Protocol("invalid asset value".into()))?;
                if let Scalar::Array(items) = value {
                    row.array =
                        Some(arrays::prepare(definition, &items).map_err(arrays::storage_error)?);
                } else {
                    row.value =
                        Some(serde_json::to_string(&value).expect("canonical scalar encoding"));
                }
                "known"
            }
            Some(CollectedValue::Unknown { reason }) => match reason {
                UnknownReason::UnorderedConflict => "unknown_conflict",
                UnknownReason::Incomplete => "unknown_incomplete",
                UnknownReason::NativeStatus => "unknown_native",
                UnknownReason::EvidenceLimit => "unknown_limit",
            },
            Some(CollectedValue::Null) => "null",
            Some(CollectedValue::Unsupported) => "unsupported",
            None | Some(CollectedValue::Deleted) => "deleted",
        };
        Ok(row)
    }
    fn version(&self) -> Option<&str> {
        self.array.as_ref().map(|a| a.metadata.version.as_str())
    }
    fn bind_bytes(&self) -> usize {
        // Six array element lengths (including NULLs), one int8, and five text payloads.
        6 * 4
            + 8
            + self.key.as_str().len()
            + self.scope.len()
            + self.state.len()
            + self.value.as_deref().map_or(0, str::len)
            + self.version().map_or(0, str::len)
    }
}

impl Report {
    fn fixed_bytes(&self) -> usize {
        // Seventeen parameter lengths, six 1-D array headers, two UUIDs, two int8s.
        17 * 4
            + 6 * 20
            + 2 * 16
            + 2 * 8
            + self.journal.len()
            + self.generation.len()
            + self.scope.len()
            + self.coverage.len()
            + self.batch.len()
            + self.source.as_str().len()
            + self.epoch.len()
    }

    pub(super) async fn write(
        &self,
        conn: &mut PgConnection,
        progress: &CollectionProgress,
        body: &Body,
    ) -> Result<(), sqlx::Error> {
        let fixed = self.fixed_bytes();
        let mut rows = Vec::with_capacity(ROWS);
        let mut bound = fixed;
        let mut array_bytes = 0;
        for (field, bytes) in changes(progress.definition(), body) {
            // Only versions go over the wire here. Limit the input retained for array preparation
            // separately, before preparing the next array. A large single field still makes progress.
            let input = if matches!(field.definition.value_type, ValueType::Array { .. }) {
                bytes.map_or(0, <[u8]>::len)
            } else {
                0
            };
            if !rows.is_empty() && (rows.len() == ROWS || array_bytes + input > BYTES) {
                self.flush(conn, &rows).await?;
                rows.clear();
                bound = fixed;
                array_bytes = 0;
            }
            let received = if self.source == Source::AgentBuiltin {
                progress.fields()[&field.definition.key]
                    .received_at
                    .unwrap_or(self.received)
            } else {
                self.received
            };
            let row = FieldRow::new(field, bytes, received)?;
            let cost = row.bind_bytes();
            if !rows.is_empty() && bound + cost > BYTES {
                self.flush(conn, &rows).await?;
                rows.clear();
                bound = fixed;
                array_bytes = 0;
            }
            bound += cost;
            array_bytes += input;
            rows.push(row);
        }
        if !rows.is_empty() {
            self.flush(conn, &rows).await?;
        }
        Ok(())
    }
    async fn flush(&self, conn: &mut PgConnection, rows: &[FieldRow]) -> Result<(), sqlx::Error> {
        let updated: Vec<String> = sqlx::query_scalar(include_str!("fields.sql"))
            .bind(uuid::Uuid::from_bytes(self.tenant.octets()))
            .bind(&self.journal)
            .bind(&self.generation)
            .bind(&self.scope)
            .bind(&self.coverage)
            .bind(&self.batch)
            .bind(self.observed)
            .bind(self.registration)
            .bind(self.source.as_str())
            .bind(&self.epoch)
            .bind(self.sequence)
            .bind(rows.iter().map(|r| r.key.as_str()).bind_iter())
            .bind(rows.iter().map(|r| r.scope.as_str()).bind_iter())
            .bind(rows.iter().map(|r| r.received).bind_iter())
            .bind(rows.iter().map(|r| r.state).bind_iter())
            .bind(rows.iter().map(|r| r.value.as_deref()).bind_iter())
            .bind(rows.iter().map(FieldRow::version).bind_iter())
            .fetch_all(&mut *conn)
            .await?;
        let updated: HashSet<_> = updated.iter().map(String::as_str).collect();
        for row in rows {
            if let Some(array) = &row.array
                && updated.contains(row.key.as_str())
            {
                arrays::store(conn, self.tenant, array)
                    .await
                    .map_err(arrays::storage_error)?;
            }
        }
        Ok(())
    }
}
