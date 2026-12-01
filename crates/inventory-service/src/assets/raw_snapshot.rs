//! Raw persistence and source qualification are captured once; resolution stays in Inventory.
use super::*;
use rss_mdm_inventory::{ArrayFact, Catalog, CollectionScope, Source, SourceFact, ValueType};

#[derive(serde::Deserialize)]
struct SourceRow {
    device: rss_mdm_agent_wire::DeviceId,
    channel: String,
    source: String,
    epoch: String,
    dataset: String,
    scope: String,
}
fn check_result(raw: &Value) -> Result<()> {
    match raw.get("error").and_then(Value::as_str) {
        None => Ok(()),
        Some("sources") => Err(Error::Unavailable(Failure::AssetSourceLimit).into()),
        Some("bytes") => Err(Error::Unavailable(Failure::AssetBytesLimit).into()),
        Some(_) => Err(Error::Unavailable(Failure::AssetsStorage).into()),
    }
}

pub(super) fn resolved<T>(value: std::result::Result<T, rss_mdm_inventory::Invalid>) -> Result<T> {
    value.map_err(|reason| match reason {
        rss_mdm_inventory::Invalid::SourceLimit => {
            Error::Unavailable(Failure::AssetSourceLimit).into()
        }
        _ => Error::Unavailable(Failure::AssetsStorage).into(),
    })
}

/// The catalog included by the same SQL snapshot as the facts.
pub fn catalog(value: &Value) -> Result<Catalog> {
    check_result(value)?;
    if value["ok"] != true {
        return Err(Error::Unavailable(Failure::AssetsStorage).into());
    }
    stored(Catalog::new(stored(serde_json::from_value(
        value["catalog"].clone(),
    ))?))
}
/// Compose on the caller's transaction; no source, publication or writer locks are acquired.
pub async fn read_on(
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut sqlx::PgConnection,
    tenant: TenantId,
    cut: &rss_mdm_inventory::AssetCut,
    ids: &[rss_mdm_agent_wire::DeviceId],
    catalog: &Catalog,
    scope: &CollectionScope,
) -> Result<Vec<DeviceSummary>> {
    let raw = select_on(profile, c, tenant, cut, ids, catalog, scope, None).await?;
    decode(profile, tenant, ids, catalog, scope, raw)
}
#[allow(clippy::too_many_arguments)]
pub(super) async fn select_on(
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut sqlx::PgConnection,
    tenant: TenantId,
    cut: &AssetCut,
    ids: &[rss_mdm_agent_wire::DeviceId],
    catalog: &Catalog,
    scope: &CollectionScope,
    roots: Option<&[String]>,
) -> Result<Value> {
    if cut.tenant() != Uuid::from_bytes(tenant.octets()) {
        return Err(Error::Forbidden.into());
    }
    if ids.len() > 1024 {
        return Err(Error::Unavailable(Failure::AssetSourceLimit).into());
    }
    let keys = catalog
        .fields()
        .filter(|f| {
            fields::visible(f) && rss_mdm_inventory::personnel::DeviceUser::for_key(f.key).is_none()
        })
        .map(|f| f.key.as_str())
        .collect::<Vec<_>>();
    tracing::trace!(target:"asset_evaluation", summary_reads=u64::from(roots.is_none()), summary_devices=if roots.is_none(){ids.len()}else{0}, probe_devices=if roots.is_some(){ids.len()}else{0}, "snapshot read");
    let raw: Value =
        sqlx::query_scalar(crate::storage_profile::sql(profile).assets_raw_snapshot_read_on_1)
            .bind(tenant.to_string())
            .bind(ids.iter().map(|id| id.into_uuid()).collect::<Vec<_>>())
            .bind(keys)
            .bind(cut.to_json())
            .bind(stored(serde_json::to_value(scope))?)
            .bind(roots)
            .fetch_one(c)
            .await?;
    check_result(&raw)?;
    Ok(raw)
}

/// Decode a composed SELECT using the same provenance checks and resolvers as standalone reads.
pub fn decode(
    profile: rss_mdm_install_support::StorageProfile,
    tenant: TenantId,
    ids: &[rss_mdm_agent_wire::DeviceId],
    catalog: &Catalog,
    scope: &CollectionScope,
    raw: Value,
) -> Result<Vec<DeviceSummary>> {
    check_result(&raw)?;
    if raw["ok"] != true || ids.len() > 1024 {
        return Err(Error::Unavailable(Failure::AssetsStorage).into());
    }
    let sources: Vec<SourceRow> = stored(serde_json::from_value(raw["sources"].clone()))?;
    let mut subjects = BTreeMap::new();
    let mut devices = ids
        .iter()
        .map(|id| {
            (
                *id,
                DeviceView {
                    collection_scope: scope.clone(),
                    device: *id,
                    channels: BTreeSet::new(),
                    fields: BTreeMap::new(),
                    lists: BTreeMap::new(),
                    quality: Vec::new(),
                    revisions: BTreeMap::new(),
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
    for row in sources {
        let source = stored(Source::parse(&row.source))?;
        if source.channel().map(|c| c.as_str()) != Some(row.channel.as_str()) {
            return Err(Error::Unavailable(Failure::AssetsStorage).into());
        }
        let expected = crate::device::scope_dataset(
            profile,
            tenant,
            &row.device,
            &row.source,
            stored(Uuid::parse_str(&row.epoch))?,
            &row.dataset,
        )?;
        if stored(expected.encode())? != row.scope {
            return Err(Error::Unavailable(Failure::AssetsStorage).into());
        }
        let device = devices
            .get_mut(&row.device)
            .ok_or(Error::Unavailable(Failure::AssetsStorage))?;
        device.channels.insert(row.channel);
        subjects.insert(row.scope, row.device);
    }
    let facts = stored(rss_mdm_inventory_postgres::snapshot::decode(
        stored(serde_json::from_value(raw["observed"].clone()))?,
        stored(serde_json::from_value(raw["manual"].clone()))?,
        stored(serde_json::from_value(raw["versions"].clone()))?,
    ))?;
    let mut scalars: BTreeMap<(rss_mdm_agent_wire::DeviceId, FieldKey), Vec<SourceFact>> =
        BTreeMap::new();
    let mut arrays: BTreeMap<(rss_mdm_agent_wire::DeviceId, FieldKey), Vec<ArrayFact>> =
        BTreeMap::new();
    for row in facts.scalars {
        if &row.fact.evidence.scope != scope {
            continue;
        }
        let device = subjects
            .get(&row.scope)
            .ok_or(Error::Unavailable(Failure::AssetsStorage))?;
        scalars
            .entry((*device, row.field))
            .or_default()
            .push(row.fact);
    }
    for row in facts.arrays {
        if &row.fact.evidence.scope != scope {
            continue;
        }
        let device = subjects
            .get(&row.scope)
            .ok_or(Error::Unavailable(Failure::AssetsStorage))?;
        arrays
            .entry((*device, row.field))
            .or_default()
            .push(row.fact);
    }
    for row in facts.manual {
        devices
            .get_mut(&row.device)
            .ok_or(Error::Unavailable(Failure::AssetsStorage))?
            .revisions
            .insert(row.field, row.revision);
        scalars
            .entry((row.device, row.field))
            .or_default()
            .push(row.fact);
    }
    for row in facts.manual_arrays {
        devices
            .get_mut(&row.device)
            .ok_or(Error::Unavailable(Failure::AssetsStorage))?
            .revisions
            .insert(row.field, row.revision);
        arrays
            .entry((row.device, row.field))
            .or_default()
            .push(row.fact);
    }
    let quality_rows: Vec<Value> = stored(serde_json::from_value(raw["quality"].clone()))?;
    for value in quality_rows {
        let row: quality::Record = stored(serde_json::from_value(value.clone()))?;
        let device = subjects
            .get(&row.scope)
            .ok_or(Error::Unavailable(Failure::CollectionQuery))?;
        let mut quality = quality::decode_record(&row)?;
        let selected: Vec<String> =
            stored(serde_json::from_value(value["selected_fields"].clone()))?;
        quality
            .fields
            .retain(|f| &f.scope == scope && selected.iter().any(|key| key == f.field.as_str()));
        devices
            .get_mut(device)
            .ok_or(Error::Unavailable(Failure::AssetsStorage))?
            .quality
            .push(quality);
    }
    devices
        .into_iter()
        .map(|(id, mut device)| {
            let mut resolved_arrays = BTreeMap::new();
            for definition in catalog.fields().filter(|f| {
                fields::visible(f)
                    && rss_mdm_inventory::personnel::DeviceUser::for_key(f.key).is_none()
            }) {
                let key = definition.key;
                if matches!(definition.value_type, ValueType::Array { .. }) {
                    let facts = arrays
                        .remove(&(id, key))
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|f| definition.sources.contains_key(&f.evidence.source))
                        .collect();
                    resolved_arrays.insert(
                        key,
                        resolved(rss_mdm_inventory::resolve_array(definition, facts))?,
                    );
                } else {
                    let facts = scalars
                        .remove(&(id, key))
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|f| definition.sources.contains_key(&f.evidence.source))
                        .collect();
                    device.fields.insert(
                        key,
                        resolved(rss_mdm_inventory::resolve(definition, facts))?,
                    );
                }
            }
            restrict_fields(&mut device, catalog);
            Ok(DeviceSummary {
                personnel: Default::default(),
                scalars: device,
                arrays: resolved_arrays,
            })
        })
        .collect()
}

/// Scalar projection for callers already holding an authorized connection and fixed asset cut.
pub async fn scalar_devices_on(
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut sqlx::PgConnection,
    tenant: TenantId,
    cut: &AssetCut,
    ids: &[rss_mdm_agent_wire::DeviceId],
    catalog: &Catalog,
) -> Result<Vec<DeviceView>> {
    let catalog = stored(Catalog::new(
        catalog
            .fields()
            .filter(|f| !matches!(f.value_type, ValueType::Array { .. }))
            .cloned()
            .collect(),
    ))?;
    Ok(read_on(
        profile,
        c,
        tenant,
        cut,
        ids,
        &catalog,
        &CollectionScope::Device,
    )
    .await?
    .into_iter()
    .map(|view| view.scalars)
    .collect())
}
