use crate::arrays;
use rss_mdm_inventory::{CollectedValue, CollectionField, FieldKey, Scalar, Source, UnknownReason};
use rss_request_context::TenantId;
use sqlx::{PgConnection, postgres::PgBindIterExt};
use std::collections::HashSet;

const ROWS: usize = 128;
// Ordinary groups share this budget. A validated scalar exceeding it occupies one statement.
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
        outcome: CollectedValue,
        received: i64,
    ) -> Result<Self, sqlx::Error> {
        let definition = &field.definition;
        let scope = field
            .scope
            .canonical()
            .map_err(|_| sqlx::Error::Protocol("invalid field scope".into()))?;
        let mut row = Self {
            key: definition.key,
            scope,
            received,
            state: "deleted",
            value: None,
            array: None,
        };
        row.state = match outcome {
            CollectedValue::Value(value) => {
                let value = definition
                    .canonical_value(value)
                    .map_err(|_| sqlx::Error::Protocol("invalid asset value".into()))?;
                if let Scalar::Array(items) = value {
                    row.array = Some(
                        arrays::prepare_canonical(definition, items)
                            .map_err(arrays::storage_error)?,
                    );
                } else {
                    row.value =
                        Some(serde_json::to_string(&value).expect("canonical scalar encoding"));
                }
                "known"
            }
            CollectedValue::Unknown { reason } => match reason {
                UnknownReason::UnorderedConflict => "unknown_conflict",
                UnknownReason::Incomplete => "unknown_incomplete",
                UnknownReason::NativeStatus => "unknown_native",
                UnknownReason::EvidenceLimit => "unknown_limit",
            },
            CollectedValue::Null => "null",
            CollectedValue::Unsupported => "unsupported",
            CollectedValue::Deleted => "deleted",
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
        fields: impl Iterator<Item = (CollectionField, CollectedValue, Option<i64>)>,
    ) -> Result<(), sqlx::Error> {
        let fixed = self.fixed_bytes();
        let mut rows = Vec::with_capacity(ROWS);
        let mut bound = fixed;
        let mut array_bytes = 0;
        for (field, value, field_time) in fields {
            let received = if self.source == Source::AgentBuiltin {
                field_time.unwrap_or(self.received)
            } else {
                self.received
            };
            let row = FieldRow::new(&field, value, received)?;
            let cost = row.bind_bytes();
            // Version references are short even when the retained canonical array is large.
            let input = row.array.as_ref().map_or(0, |array| array.metadata.bytes);
            if !rows.is_empty()
                && (rows.len() == ROWS || bound + cost > BYTES || array_bytes + input > BYTES)
            {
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
        if rows.iter().all(|row| row.array.is_none()) {
            return Ok(());
        }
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
