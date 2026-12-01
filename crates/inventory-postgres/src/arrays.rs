//! Immutable canonical arrays with ordinal and cumulative-byte indexes.
//! ref: PostgreSQL REL_17_STABLE executor; admit bounded metadata before fetching payload.
use anyhow::{Result, ensure};
use rss_mdm_inventory::{FieldDefinition, FieldKey, Scalar};
use rss_request_context::TenantId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Connection, PgConnection, Row, postgres::PgBindIterExt};
use std::collections::BTreeMap;
use std::io::{self, Write};
mod scan;
pub use scan::{ArrayScanState, ScanChunk, advance_scan, start_scan};
const PREFIX: &[u8] = b"{\"kind\":\"array\",\"value\":[";
const SUFFIX: &[u8] = b"]}";

const MAX_ITEMS_PER_WRITE: usize = 128;
const WRITE_BYTES: usize = 1024 * 1024;
// Sixfold JSON text escaping and structural overhead within the whole-value scalar budget.
const MAX_CANONICAL_ITEM: usize = 6 * 16 * 1024 * 1024 + 128 * 200_000;
// Five parameter lengths, hyphenated tenant UUID, hex version, three binary array headers.
const FIXED_BIND_BYTES: usize = 5 * 4 + 36 + 64 + 3 * 20;
const ITEM_BIND_BYTES: usize = 3 * 4 + 2 * 8;

/// Immutable version metadata. Resolve resource/source authority before reading this value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Metadata {
    /// Content and immutable field-definition binding.
    pub version: String,
    /// Owning field.
    pub field: FieldKey,
    /// SHA-256 of the immutable definition used to validate these items.
    pub definition_digest: String,
    /// Number of ordinal items, including zero for an empty known array.
    pub count: usize,
    /// Exact canonical Scalar bytes, including array punctuation.
    pub bytes: usize,
    /// SHA-256 of the full canonical Scalar representation.
    pub digest: String,
}
/// Producer-owned preparation; insertion borrows the original transaction.
pub(crate) struct Prepared {
    pub metadata: Metadata,
    definition: Vec<u8>,
    items: Vec<Scalar>,
    ends: Vec<i64>,
}
// SHA and offsets see the same bytes, without allocating an encoded copy of the array.
#[derive(Default)]
struct CanonicalHash {
    hash: Sha256,
    bytes: usize,
}
impl Write for CanonicalHash {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes = self
            .bytes
            .checked_add(buf.len())
            .ok_or_else(|| io::Error::other("array byte overflow"))?;
        self.hash.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Both producers supply the owned output of canonical_value for this frozen definition.
pub(crate) fn prepare_canonical(
    definition: &FieldDefinition,
    items: Vec<Scalar>,
) -> Result<Prepared> {
    let field = definition.key;
    let definition = serde_json::to_vec(definition)?;
    ensure!(
        definition.len() <= rss_mdm_inventory::MAX_FIELD_DEFINITION_BYTES,
        "array field definition capacity"
    );
    let definition_digest = format!("{:x}", Sha256::digest(&definition));
    let mut encoded = CanonicalHash::default();
    encoded.write_all(PREFIX)?;
    let mut ends = Vec::with_capacity(items.len());
    for (ordinal, item) in items.iter().enumerate() {
        if ordinal > 0 {
            encoded.write_all(b",")?;
        }
        let start = encoded.bytes;
        serde_json::to_writer(&mut encoded, item)?;
        ensure!(
            encoded.bytes - start <= MAX_CANONICAL_ITEM,
            "array item size"
        );
        ends.push(i64::try_from(encoded.bytes - PREFIX.len())?);
    }
    encoded.write_all(SUFFIX)?;
    let digest = format!("{:x}", encoded.hash.finalize());
    let version = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&(1, &definition_digest, &digest))?)
    );
    // Field is bound independently of the digest by the immutable definition hash.
    Ok(Prepared {
        metadata: Metadata {
            version,
            field,
            definition_digest,
            count: items.len(),
            bytes: encoded.bytes,
            digest,
        },
        definition,
        items,
        ends,
    })
}

impl Prepared {
    fn item_bytes(&self, ordinal: usize) -> usize {
        let start = if ordinal == 0 {
            0
        } else {
            self.ends[ordinal - 1] + 1
        };
        (self.ends[ordinal] - start) as usize
    }

    fn batch_end(&self, start: usize) -> usize {
        let mut bytes = FIXED_BIND_BYTES;
        let limit = self.items.len().min(start + MAX_ITEMS_PER_WRITE);
        for ordinal in start..limit {
            bytes += ITEM_BIND_BYTES + self.item_bytes(ordinal);
            if bytes > WRITE_BYTES {
                // A validated oversized item makes progress alone.
                return ordinal.max(start + 1);
            }
        }
        limit
    }
}

// Release oversized socket capacity even if the statement future is dropped.
// SQLx preserves any bytes still required for protocol recovery.
struct ItemConnection<'a> {
    connection: &'a mut PgConnection,
    oversized: bool,
}
impl Drop for ItemConnection<'_> {
    fn drop(&mut self) {
        if self.oversized {
            self.connection.shrink_buffers();
        }
    }
}

pub(crate) async fn store(c: &mut PgConnection, tenant: TenantId, value: &Prepared) -> Result<()> {
    crate::reader::assert_tenant(c, tenant).await?;
    let m = &value.metadata;
    let changed=sqlx::query("INSERT INTO mdm.array_versions(tenant_id,version,format,field,definition_digest,item_count,canonical_bytes,digest,definition) VALUES($1::uuid,$2,1,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING")
        .bind(tenant.to_string()).bind(&m.version).bind(m.field.as_str()).bind(&m.definition_digest).bind(m.count as i64).bind(m.bytes as i64).bind(&m.digest).bind(&value.definition).execute(&mut *c).await?.rows_affected();
    if changed == 0 {
        let old = metadata(c, tenant, std::slice::from_ref(&m.version)).await?;
        ensure!(
            old.get(&m.version) == Some(m),
            "array immutable identity mismatch"
        );
        return Ok(());
    }
    let mut start = 0;
    while start < value.items.len() {
        let end = value.batch_end(start);
        let mut items = Vec::with_capacity(end - start);
        for ordinal in start..end {
            let mut payload = Vec::with_capacity(value.item_bytes(ordinal));
            serde_json::to_writer(&mut payload, &value.items[ordinal])?;
            items.push(payload);
        }
        let write = ItemConnection {
            connection: c,
            oversized: FIXED_BIND_BYTES + ITEM_BIND_BYTES + value.item_bytes(start) > WRITE_BYTES,
        };
        sqlx::query("INSERT INTO mdm.array_items(tenant_id,version,ordinal,payload,digest,prefix_bytes) SELECT $1::uuid,$2,q.ordinal,q.payload,sha256(q.payload),q.bytes FROM unnest($3::bigint[],$4::bytea[],$5::bigint[]) q(ordinal,payload,bytes)")
            .bind(tenant.to_string()).bind(&m.version).bind((start as i64..end as i64).bind_iter()).bind(items).bind(&value.ends[start..end]).execute(&mut *write.connection).await?;
        start = end;
    }
    Ok(())
}
/// Fetch only small version metadata for a bounded authorized set.
pub async fn metadata(
    c: &mut PgConnection,
    tenant: TenantId,
    versions: &[String],
) -> Result<BTreeMap<String, Metadata>> {
    if versions.is_empty() {
        return Ok(BTreeMap::new());
    }
    crate::reader::assert_tenant(c, tenant).await?;
    let rows=sqlx::query("SELECT version,format,field,definition_digest,item_count,canonical_bytes,digest FROM mdm.array_versions WHERE tenant_id=$1::uuid AND version=ANY($2)")
        .bind(tenant.to_string()).bind(versions).fetch_all(c).await?;
    let mut result = BTreeMap::new();
    for row in rows {
        ensure!(row.try_get::<i32, _>("format")? == 1, "array format");
        let m = Metadata {
            version: row.try_get("version")?,
            field: FieldKey::parse(row.try_get("field")?)?,
            definition_digest: row.try_get("definition_digest")?,
            count: usize::try_from(row.try_get::<i64, _>("item_count")?)?,
            bytes: usize::try_from(row.try_get::<i64, _>("canonical_bytes")?)?,
            digest: row.try_get("digest")?,
        };
        result.insert(m.version.clone(), m);
    }
    ensure!(
        versions.iter().all(|v| result.contains_key(v)),
        "missing array version"
    );
    Ok(result)
}
/// A page admitted by item count and canonical payload bytes before decoding.
pub struct Page {
    /// Complete immutable version metadata.
    pub metadata: Metadata,
    /// Only admitted items.
    pub items: Vec<Scalar>,
    /// Next ordinal, absent after the final item.
    pub next: Option<usize>,
}
/// Read one authorized immutable array, without taking a whole-array allocation.
pub async fn page(
    c: &mut PgConnection,
    tenant: TenantId,
    version: &str,
    after: usize,
    limit: usize,
    byte_limit: usize,
) -> Result<Page> {
    ensure!(
        (1..=1024).contains(&limit) && (1..=16 * 1024 * 1024).contains(&byte_limit),
        "array page budget"
    );
    let m = metadata(c, tenant, &[version.to_owned()])
        .await?
        .remove(version)
        .ok_or_else(|| anyhow::anyhow!("array metadata"))?;
    ensure!(after <= m.count, "array cursor ordinal");
    let definition:Vec<u8>=sqlx::query_scalar("SELECT definition FROM mdm.array_versions WHERE tenant_id=$1::uuid AND version=$2 AND octet_length(definition)<=1048576")
        .bind(tenant.to_string()).bind(version).fetch_one(&mut *c).await?;
    ensure!(
        format!("{:x}", Sha256::digest(&definition)) == m.definition_digest,
        "array definition digest"
    );
    let definition: FieldDefinition = serde_json::from_slice(&definition)?;
    ensure!(definition.key == m.field, "array definition field");
    let rows:Vec<(i64,i64,i32)>=sqlx::query_as("SELECT ordinal,prefix_bytes,item_bytes FROM mdm.array_items WHERE tenant_id=$1::uuid AND version=$2 AND ordinal>=$3 ORDER BY ordinal LIMIT $4")
        .bind(tenant.to_string()).bind(version).bind(after as i64).bind(limit as i64).fetch_all(&mut *c).await?;
    ensure!(
        after + rows.len() <= m.count,
        "array metadata/item count mismatch"
    );
    let mut selected = Vec::new();
    let mut used = 0usize;
    let mut previous = None;
    for (ordinal, end, size) in rows {
        ensure!(
            ordinal as usize == after + selected.len() && size > 0,
            "array ordinal integrity"
        );
        if let Some(previous) = previous {
            ensure!(
                end - previous == i64::from(size) + 1,
                "array byte index integrity"
            );
        }
        if used
            .checked_add(size as usize)
            .is_none_or(|total| total > byte_limit)
        {
            break;
        }
        used += size as usize;
        selected.push(ordinal);
        previous = Some(end);
    }
    ensure!(
        after == m.count || !selected.is_empty(),
        "array item exceeds page budget or is missing"
    );
    let items=sqlx::query_as::<_,(Vec<u8>,Vec<u8>)>("SELECT payload,digest FROM mdm.array_items WHERE tenant_id=$1::uuid AND version=$2 AND ordinal=ANY($3) ORDER BY ordinal")
        .bind(tenant.to_string()).bind(version).bind(&selected).fetch_all(c).await?;
    ensure!(items.len() == selected.len(), "array page missing item");
    let items = items
        .into_iter()
        .map(|(bytes, digest)| {
            ensure!(
                Sha256::digest(&bytes).as_slice() == digest,
                "array item digest"
            );
            Ok(serde_json::from_slice(&bytes)?)
        })
        .collect::<Result<Vec<_>>>()?;
    for item in &items {
        definition.validate_item(item)?;
    }
    let end = after + selected.len();
    Ok(Page {
        metadata: m.clone(),
        items,
        next: (end < m.count).then_some(end),
    })
}

pub(crate) fn storage_error(error: anyhow::Error) -> sqlx::Error {
    match error.downcast::<sqlx::Error>() {
        Ok(error) => error,
        Err(_) => sqlx::Error::Protocol("array storage invariant".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn definition() -> FieldDefinition {
        let mut definition = rss_mdm_inventory::builtin::fields()
            .into_iter()
            .find(|d| d.key == rss_mdm_inventory::builtin::OFFICE_FLOOR)
            .unwrap();
        definition.value_type = rss_mdm_inventory::ValueType::Array {
            items: Box::new(rss_mdm_inventory::ValueType::String {
                max_length: 256,
                allow_empty: true,
            }),
            max_items: 32,
        };
        definition
    }
    fn prepare(definition: &FieldDefinition, items: &[Scalar]) -> Result<Prepared> {
        let Scalar::Array(items) = definition.canonical_value(Scalar::Array(items.to_vec()))?
        else {
            anyhow::bail!("expected array");
        };
        prepare_canonical(definition, items)
    }
    #[test]
    fn ordinal_index_and_digest_preserve_exact_empty_and_unicode_canonical_arrays() {
        let definition = definition();
        for values in [
            vec![],
            vec![
                Scalar::String("中文🙂\n\"".into()),
                Scalar::String(String::new()),
                Scalar::String("a\\b".into()),
            ],
        ] {
            let prepared = prepare(&definition, &values).unwrap();
            let canonical = serde_json::to_vec(&Scalar::Array(values.clone())).unwrap();
            assert_eq!(prepared.metadata.field, definition.key);
            assert_eq!(prepared.metadata.bytes, canonical.len());
            assert_eq!(
                prepared.metadata.digest,
                format!("{:x}", Sha256::digest(&canonical))
            );
            assert_eq!(prepared.metadata.count, values.len());
            let mut bytes = 0;
            for (ordinal, item) in prepared.items.iter().enumerate() {
                bytes += serde_json::to_vec(item).unwrap().len() + usize::from(ordinal > 0);
                assert_eq!(prepared.ends[ordinal], bytes as i64);
                assert_eq!(item, &values[ordinal]);
            }
            assert_eq!(
                prepare(&definition, &values).unwrap().metadata,
                prepared.metadata
            );
        }
    }
    #[test]
    fn versions_bind_field_definition_and_reject_wrong_element_types() {
        let mut definition = definition();
        let values = vec![Scalar::String("same".into())];
        let first = prepare(&definition, &values).unwrap();
        definition.version += 1;
        let second = prepare(&definition, &values).unwrap();
        assert_ne!(first.metadata.version, second.metadata.version);
        assert_eq!(first.metadata.digest, second.metadata.digest);
        assert!(prepare(&definition, &[Scalar::Integer(1)]).is_err());
    }
}

/// One authorized observed array's metadata and exact source coordinates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct InventoryArray {
    /// Complete encoded observation scope.
    pub scope: String,
    /// Catalog field key.
    pub field: FieldKey,
    /// Source state without item payloads.
    pub fact: rss_mdm_inventory::ArrayFact,
}
fn value(meta: &Metadata, field: FieldKey) -> Result<rss_mdm_inventory::ArrayValue> {
    ensure!(meta.field == field, "array field binding");
    Ok(rss_mdm_inventory::ArrayValue {
        version: meta.version.clone(),
        count: meta.count,
        bytes: meta.bytes,
        digest: meta.digest.clone(),
    })
}
/// Fixed-cut metadata read; no array payload is fetched or decoded.
pub async fn read_at_in(
    c: &mut PgConnection,
    tenant: TenantId,
    scopes: &[rss_observation::Scope],
    cut: &rss_mdm_inventory::AssetCut,
    fields: &[FieldKey],
) -> Result<Vec<InventoryArray>> {
    let rows = crate::history::rows_at_in(c, tenant, scopes, cut, fields).await?;
    decode_observed(c, tenant, rows).await
}

pub(crate) async fn decode_observed(
    c: &mut PgConnection,
    tenant: TenantId,
    rows: Vec<sqlx::postgres::PgRow>,
) -> Result<Vec<InventoryArray>> {
    let rows = rows
        .into_iter()
        .map(|row| crate::snapshot_record::Record::observed(&row))
        .collect::<Result<Vec<_>>>()?;
    let mut versions = std::collections::BTreeSet::new();
    for row in &rows {
        for column in ["value_version", "last_known_version"] {
            if let Some(id) = row.try_get::<Option<String>, _>(column)? {
                versions.insert(id);
            }
        }
    }
    let versions = metadata(c, tenant, &versions.into_iter().collect::<Vec<_>>()).await?;
    decode_observed_records(rows, &versions)
}
pub(crate) fn decode_observed_records(
    rows: Vec<crate::snapshot_record::Record>,
    versions: &BTreeMap<String, Metadata>,
) -> Result<Vec<InventoryArray>> {
    rows.into_iter()
        .map(|row| {
            use rss_mdm_inventory::{
                ArrayFact, ArrayKnownValue, ArrayState as S, UnknownReason as U,
            };
            let envelope = crate::reader::envelope(&row)?;
            ensure!(
                matches!(
                    envelope.definition.value_type,
                    rss_mdm_inventory::ValueType::Array { .. }
                ),
                "non-array metadata request"
            );
            let get = |column: &str| -> Result<Option<rss_mdm_inventory::ArrayValue>> {
                row.try_get::<Option<String>, _>(column)?
                    .map(|id| {
                        value(
                            versions
                                .get(&id)
                                .ok_or_else(|| anyhow::anyhow!("missing array version"))?,
                            envelope.field,
                        )
                    })
                    .transpose()
            };
            let state = match row.try_get::<&str, _>("state")? {
                "known" => S::Known(
                    get("value_version")?
                        .ok_or_else(|| anyhow::anyhow!("missing current array"))?,
                ),
                "null" => S::Null,
                "deleted" => S::Deleted,
                "unsupported" => S::Unsupported,
                "unknown_conflict" => S::Unknown {
                    reason: U::UnorderedConflict,
                },
                "unknown_incomplete" => S::Unknown {
                    reason: U::Incomplete,
                },
                "unknown_native" => S::Unknown {
                    reason: U::NativeStatus,
                },
                "unknown_limit" => S::Unknown {
                    reason: U::EvidenceLimit,
                },
                _ => anyhow::bail!("invalid array source state"),
            };
            let last_known = get("last_known_version")?
                .map(|value| {
                    let mut evidence = envelope.evidence.clone();
                    evidence.snapshot_id = row.try_get("last_known_batch")?;
                    evidence.observed_at = row.try_get("last_known_observed")?;
                    evidence.received_at = row.try_get("last_known_received")?;
                    Ok::<_, anyhow::Error>(ArrayKnownValue { value, evidence })
                })
                .transpose()?;
            Ok(InventoryArray {
                scope: envelope.scope,
                field: envelope.field,
                fact: ArrayFact {
                    state,
                    last_known,
                    evidence: envelope.evidence,
                },
            })
        })
        .collect()
}
/// Manual array metadata at a frozen cut.
#[derive(Clone, Debug, Serialize)]
pub struct ManualArray {
    /// Authorized owning endpoint.
    pub device: rss_mdm_agent_wire::DeviceId,
    /// Field key.
    pub field: FieldKey,
    /// Manual CAS revision.
    pub revision: i64,
    /// Source state without array item payloads.
    pub fact: rss_mdm_inventory::ArrayFact,
}
/// Read selected manual array fields without materializing current or last-known arrays.
pub async fn manual_at_in(
    c: &mut PgConnection,
    tenant: TenantId,
    devices: &[rss_mdm_agent_wire::DeviceId],
    cut: &rss_mdm_inventory::AssetCut,
    fields: &[FieldKey],
) -> Result<Vec<ManualArray>> {
    ensure!(
        devices.len() <= 10_000 && cut.tenant().to_string() == tenant.to_string(),
        "manual array request bound"
    );
    crate::reader::assert_tenant(c, tenant).await?;
    let rows=sqlx::query("WITH latest AS (SELECT DISTINCT ON(device,field) document FROM mdm.manual_history WHERE tenant_id=$1::uuid AND device=ANY($2) AND mdm.asset_visible($3,revision) AND field=ANY($4) ORDER BY device,field,revision DESC) SELECT r.device,r.field,r.revision,r.fact,r.value_version,r.last_known_version FROM latest h CROSS JOIN LATERAL jsonb_populate_record(NULL::mdm.manual_assignments,h.document) r WHERE h.document IS NOT NULL ORDER BY r.device,r.field")
        .bind(tenant.to_string()).bind(devices.iter().map(|id| id.into_uuid()).collect::<Vec<_>>()).bind(cut.to_json()).bind(fields.iter().map(|f|f.as_str()).collect::<Vec<_>>()).fetch_all(&mut *c).await?;
    decode_manual(c, tenant, rows).await
}

pub(crate) async fn decode_manual(
    c: &mut PgConnection,
    tenant: TenantId,
    rows: Vec<sqlx::postgres::PgRow>,
) -> Result<Vec<ManualArray>> {
    let rows = rows
        .into_iter()
        .map(crate::snapshot_record::Record::manual)
        .collect::<Result<Vec<_>>>()?;
    let mut versions = std::collections::BTreeSet::new();
    for row in &rows {
        for column in ["value_version", "last_known_version"] {
            if let Some(id) = row.try_get::<Option<String>, _>(column)? {
                versions.insert(id);
            }
        }
    }
    let versions = metadata(c, tenant, &versions.into_iter().collect::<Vec<_>>()).await?;
    decode_manual_records(rows, &versions)
}
pub(crate) fn decode_manual_records(
    rows: Vec<crate::snapshot_record::Record>,
    versions: &BTreeMap<String, Metadata>,
) -> Result<Vec<ManualArray>> {
    rows.into_iter()
        .map(|row| {
            let field = FieldKey::parse(row.try_get("field")?)?;
            let mut document: serde_json::Value = row.try_get("fact")?;
            for (column, target) in [
                ("value_version", "state"),
                ("last_known_version", "lastKnown"),
            ] {
                if let Some(id) = row.try_get::<Option<String>, _>(column)? {
                    ensure!(
                        document[target].is_object() && document[target].get("value").is_none(),
                        "manual metadata shape"
                    );
                    document[target]["value"] = serde_json::to_value(value(
                        versions
                            .get(&id)
                            .ok_or_else(|| anyhow::anyhow!("missing array version"))?,
                        field,
                    )?)?;
                }
            }
            Ok(ManualArray {
                device: rss_mdm_agent_wire::DeviceId::try_from(
                    row.try_get::<uuid::Uuid, _>("device")?,
                )?,
                field,
                revision: row.try_get("revision")?,
                fact: serde_json::from_value(document)?,
            })
        })
        .collect()
}
