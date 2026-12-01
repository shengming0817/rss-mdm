//! Rule-bound projection and resumable integrity evidence, never an array value cache.
use super::*;
use rss_mdm_group as g;
use rss_mdm_inventory::{ArrayState, ArrayValue, Catalog, Scalar};
use rss_mdm_inventory_postgres::arrays::{self, ArrayScanState};
use serde::{Deserialize, Serialize};

/// One bounded evaluation step. The task owner persists progress or results in its transaction.
pub enum EvaluationStep {
    Pending(Box<EvaluationDelta>),
    Ready(super::filter::FactPage),
}

/// A single changed immutable version in this task's transaction.
pub struct EvaluationDelta {
    previous: EvaluationProgress,
    version: String,
    state: ArrayProgress,
}
impl EvaluationDelta {
    pub fn resume(self) -> EvaluationProgress {
        let mut progress = self.previous;
        progress.arrays.insert(self.version, self.state);
        progress
    }

    pub fn encode(&self) -> std::result::Result<(String, String, String), serde_json::Error> {
        let state = serde_json::to_string(&self.state)?;
        tracing::trace!(target:"asset_evaluation", serialized_versions=1u64, state_parameter_bytes=state.len(), "checkpoint write");
        Ok((self.previous.binding.clone(), self.version.clone(), state))
    }
}

/// Results of the completed SQL statement, including SQL parameter payloads before protocol framing.
pub fn record_checkpoint_write(header: bool, child: bool, bytes: i32) {
    tracing::trace!(target:"asset_evaluation", checkpoint_commands=1u64, headers_inserted=u64::from(header),
        child_rows_written=u64::from(child), checkpoint_parameter_bytes=i64::from(bytes) as u64, "checkpoint statement");
}

pub type EarlierRows<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = std::result::Result<Vec<(String, String)>, sqlx::Error>>
            + Send
            + 'a,
    >,
>;
pub type ReadEarlier =
    for<'a> fn(&'a mut sqlx::PgConnection, TenantId, Uuid, String) -> EarlierRows<'a>;

/// An in-memory preview owns its whole prefix. A durable task initially decodes only its tail.
pub struct EvaluationProgress {
    pub(super) binding: String,
    arrays: BTreeMap<String, ArrayProgress>,
    earlier: Option<(Uuid, ReadEarlier)>,
}
impl EvaluationProgress {
    pub(super) fn new(binding: String) -> Self {
        Self {
            binding,
            arrays: BTreeMap::new(),
            earlier: None,
        }
    }

    pub fn restore(
        task: Uuid,
        binding: Option<String>,
        version: Option<String>,
        state: Option<String>,
        read: ReadEarlier,
    ) -> std::result::Result<Option<Self>, sqlx::Error> {
        match (binding, version, state) {
            (None, None, None) => Ok(None),
            (Some(binding), Some(version), Some(state)) => {
                let state = decode_state(&state)?;
                tracing::trace!(target:"asset_evaluation", active_versions_decoded=1u64, "checkpoint resume");
                Ok(Some(Self {
                    binding,
                    arrays: [(version, state)].into(),
                    earlier: Some((task, read)),
                }))
            }
            _ => Err(sqlx::Error::Protocol(
                "incomplete evaluation checkpoint".into(),
            )),
        }
    }
}
fn decode_state(raw: &str) -> std::result::Result<ArrayProgress, sqlx::Error> {
    serde_json::from_str(raw)
        .map_err(|_| sqlx::Error::Protocol("invalid evaluation checkpoint".into()))
}

/// One version's validation state and rule-relevant leaves, not the original items.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArrayProgress {
    pub scan: ArrayScanState,
    pub hits: BTreeMap<FieldKey, BTreeSet<Scalar>>,
}
pub(super) type Operands = BTreeMap<FieldKey, BTreeSet<Scalar>>;
pub(super) fn operands(rule: &g::Rule) -> Result<Operands> {
    fn convert(v: &g::Scalar) -> Scalar {
        match v {
            g::Scalar::String(v) => Scalar::String(v.clone()),
            g::Scalar::Integer(v) => Scalar::Integer(*v),
            g::Scalar::Boolean(v) => Scalar::Boolean(*v),
            g::Scalar::Number(v) => Scalar::Number(*v),
            g::Scalar::Time(v) => Scalar::Time(v.unix_seconds()),
        }
    }
    fn visit(node: &g::Criteria, out: &mut Operands) -> Result<()> {
        match node.view() {
            g::CriteriaView::Predicate(p) => {
                if matches!(p.op, g::Op::ContainsAny | g::Op::ContainsAll) {
                    let key = checked_input(FieldKey::parse(&p.field))?;
                    let Some(g::Operand {
                        value: g::Value::Set { values, .. },
                        ..
                    }) = &p.operand
                    else {
                        return Err(Error::Malformed.into());
                    };
                    out.entry(key)
                        .or_default()
                        .extend(values.iter().map(convert));
                }
            }
            g::CriteriaView::And(children) | g::CriteriaView::Or(children) => {
                for c in children {
                    visit(c, out)?;
                }
            }
            g::CriteriaView::Membership { .. } => (),
        }
        Ok(())
    }
    let mut out = Operands::new();
    visit(rule.view().criteria, &mut out)?;
    Ok(out)
}
pub(super) fn versions(
    devices: &[DeviceSummary],
    catalog: &Catalog,
    rule: &g::Rule,
) -> Result<BTreeMap<String, (FieldKey, ArrayValue)>> {
    let mut roots = BTreeSet::new();
    for name in rule.view().fields.keys() {
        let key = checked_input(FieldKey::parse(name))?;
        if rss_mdm_inventory::personnel::attribute(key).is_none() {
            roots.insert(checked_input(catalog.path(key))?.root.key);
        }
    }
    let mut versions = BTreeMap::new();
    for device in devices {
        for (key, field) in &device.arrays {
            if !roots.contains(key) {
                continue;
            }
            let mut add = |value: &ArrayValue| {
                if let Some(prior) = versions.insert(value.version.clone(), (*key, value.clone()))
                    && prior != (*key, value.clone())
                {
                    return Err(Error::Conflict.into());
                }
                Ok::<_, crate::transaction::Fault>(())
            };
            if let ArrayState::Known(value) = &field.state {
                add(value)?;
            }
            for source in &field.sources {
                if let ArrayState::Known(value) = &source.state {
                    add(value)?;
                }
                if let Some(old) = &source.last_known {
                    add(&old.value)?;
                }
            }
        }
    }
    Ok(versions)
}
fn validate_entry(
    tenant: TenantId,
    field: FieldKey,
    expected: &ArrayValue,
    entry: &ArrayProgress,
    catalog: &Catalog,
    operands: &Operands,
) -> Result<()> {
    let m = entry.scan.metadata();
    if !entry.scan.belongs_to(tenant)
        || m.field != field
        || m.version != expected.version
        || m.count != expected.count
        || m.bytes != expected.bytes
        || m.digest != expected.digest
    {
        return Err(Error::Conflict.into());
    }
    for (key, hits) in &entry.hits {
        if checked_input(catalog.path(*key))?.root.key != field
            || !operands
                .get(key)
                .is_some_and(|allowed| hits.is_subset(allowed))
        {
            return Err(Error::Conflict.into());
        }
    }
    Ok(())
}

/// Advance at most one payload chunk. Earlier verified rows are needed only to publish.
pub(super) async fn advance_on(
    c: &mut sqlx::PgConnection,
    tenant: TenantId,
    expected: &BTreeMap<String, (FieldKey, ArrayValue)>,
    catalog: &Catalog,
    operands: &Operands,
    mut progress: EvaluationProgress,
) -> Result<std::ops::ControlFlow<EvaluationDelta, EvaluationProgress>> {
    let next = if let Some((v, tail)) = progress.arrays.last_key_value() {
        let (field, value) = expected.get(v).ok_or(Error::Conflict)?;
        validate_entry(tenant, *field, value, tail, catalog, operands)?;
        if tail.scan.verified() {
            expected
                .range((
                    std::ops::Bound::Excluded(v.clone()),
                    std::ops::Bound::Unbounded,
                ))
                .next()
        } else {
            expected.get_key_value(v)
        }
    } else {
        expected.first_key_value()
    };
    if let Some((version, (root, value))) = next {
        let mut entry = match progress.arrays.remove(version) {
            Some(entry) => entry,
            None => ArrayProgress {
                scan: stored(arrays::start_scan(c, tenant, version).await)?,
                hits: BTreeMap::new(),
            },
        };
        validate_entry(tenant, *root, value, &entry, catalog, operands)?;
        let chunk = stored(arrays::advance_scan(c, tenant, entry.scan).await)?;
        let field = chunk.state.metadata().field;
        let current = stored(catalog.definition(field))?;
        for item in &chunk.items {
            stored(current.validate_item(item))?;
        }
        for (key, wanted) in operands {
            if rss_mdm_inventory::personnel::attribute(*key).is_some() {
                continue;
            }
            let path = checked_input(catalog.path(*key))?;
            if path.root.key != field {
                continue;
            }
            let hits = entry.hits.entry(*key).or_default();
            for item in &chunk.items {
                for leaf in checked_input(path.item_values(item))? {
                    if wanted.contains(leaf) {
                        hits.insert(leaf.clone());
                    }
                }
            }
        }
        entry.scan = chunk.state;
        if !entry.scan.verified() || expected.last_key_value().is_some_and(|(v, _)| v != version) {
            return Ok(std::ops::ControlFlow::Break(EvaluationDelta {
                previous: progress,
                version: version.clone(),
                state: entry,
            }));
        }
        progress.arrays.insert(version.clone(), entry);
    }
    if let Some((task, read)) = progress.earlier {
        let last = expected.last_key_value().ok_or(Error::Conflict)?.0;
        let prior = read(c, tenant, task, last.clone()).await?;
        tracing::trace!(target:"asset_evaluation", earlier_versions_decoded=prior.len(), "checkpoint completion");
        for (version, state) in prior {
            progress.arrays.insert(version, decode_state(&state)?);
        }
    }
    if !expected.keys().eq(progress.arrays.keys()) {
        return Err(Error::Conflict.into());
    }
    for (version, (field, value)) in expected {
        let entry = &progress.arrays[version];
        validate_entry(tenant, *field, value, entry, catalog, operands)?;
        if !entry.scan.verified() {
            return Err(Error::Conflict.into());
        }
    }
    Ok(std::ops::ControlFlow::Continue(progress))
}
pub(super) fn array_state(
    state: &ArrayState,
    key: FieldKey,
    kind: g::ScalarType,
    progress: &EvaluationProgress,
) -> Result<g::FactState> {
    Ok(match state {
        ArrayState::Known(value) => {
            let entry = progress
                .arrays
                .get(&value.version)
                .filter(|p| p.scan.verified())
                .ok_or(Error::Unavailable(Failure::AssetsStorage))?;
            let values = entry
                .hits
                .get(&key)
                .into_iter()
                .flatten()
                .map(filter::scalar)
                .collect::<Result<_>>()?;
            g::FactState::Known(g::Value::Set {
                element: kind,
                values,
            })
        }
        ArrayState::Null => g::FactState::Null,
        ArrayState::Unknown { .. } | ArrayState::Missing => g::FactState::Missing,
        ArrayState::Deleted => g::FactState::Deleted,
        ArrayState::Unsupported => g::FactState::Unsupported,
        ArrayState::Conflict => g::FactState::Conflict,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn condition(op: Operator, values: &[&str]) -> Criteria {
        Criteria::Predicate {
            field: FieldKey::parse("custom.stream").unwrap(),
            op,
            value: None,
            values: Some(values.iter().map(|s| Scalar::String((*s).into())).collect()),
        }
    }
    #[test]
    fn rule_projection_preserves_all_leaf_explanations_and_empty_sets() {
        let tenant = TenantId::parse("11111111-1111-4111-8111-111111111111").unwrap();
        let mut definition = rss_mdm_inventory::builtin::fields()
            .into_iter()
            .find(|f| f.key == rss_mdm_inventory::builtin::OFFICE_FLOOR)
            .unwrap();
        definition.key = FieldKey::parse("custom.stream").unwrap();
        definition.value_type = rss_mdm_inventory::ValueType::Array {
            items: Box::new(rss_mdm_inventory::ValueType::String {
                max_length: 64,
                allow_empty: true,
            }),
            max_items: 100,
        };
        let catalog = Catalog::new(vec![definition]).unwrap();
        let criteria = Criteria::And {
            children: vec![
                condition(Operator::ContainsAll, &["a", "b"]),
                Criteria::Or {
                    children: vec![
                        condition(Operator::ContainsAny, &["c"]),
                        condition(Operator::ContainsAll, &[]),
                    ],
                },
                condition(Operator::ContainsAny, &[]),
            ],
        };
        let rule = filter::rule(tenant, Uuid::nil(), &criteria, &catalog).unwrap();
        let wanted = operands(&rule).unwrap();
        let key = FieldKey::parse("custom.stream").unwrap();
        let coverage = [key.as_str().to_owned()].into();
        for raw in [
            vec![],
            vec!["outside"],
            vec!["a", "a", "outside"],
            vec!["a", "b", "c", "outside"],
        ] {
            let all: BTreeSet<_> = raw.iter().map(|s| Scalar::String((*s).into())).collect();
            let selected: BTreeSet<_> = all.intersection(&wanted[&key]).cloned().collect();
            let evaluate = |values: &BTreeSet<Scalar>| {
                let fact = g::Fact {
                    state: g::FactState::Known(g::Value::Set {
                        element: g::ScalarType::String,
                        values: values
                            .iter()
                            .map(filter::scalar)
                            .collect::<Result<_>>()
                            .unwrap(),
                    }),
                    source: "source".into(),
                    snapshot_id: "full-source-manifest".into(),
                    observed_at: Timepoint::try_from(1).unwrap(),
                };
                let objects = [g::ObjectSnapshot::single(
                    g::ObjectKey::new(
                        tenant,
                        rss_mdm_agent_wire::ObjectRef::Endpoint(
                            rss_mdm_agent_wire::DeviceId::try_from(uuid::Uuid::from_u128(1))
                                .unwrap(),
                        ),
                    )
                    .unwrap(),
                    [(key.as_str().into(), fact)].into(),
                )];
                rule.evaluate_page(
                    &g::PageInput {
                        tenant,
                        id: "input",
                        version: "frozen",
                        dictionary_version: rss_mdm_inventory::DICTIONARY,
                        coverage: &coverage,
                        objects: &objects,
                        after: None,
                    },
                    Timepoint::try_from(2).unwrap(),
                )
                .unwrap()
            };
            assert_eq!(evaluate(&all), evaluate(&selected));
            assert_eq!(
                evaluate(&selected).objects[0].contexts["default"]
                    .explanations
                    .len(),
                4
            );
        }
    }
    #[test]
    fn field_evidence_changes_when_only_last_known_content_changes() {
        use rss_mdm_inventory::{
            ArrayFact, ArrayKnownValue, CollectionScope, Evidence, ResolvedArray, Source,
        };
        let tenant = TenantId::parse("11111111-1111-4111-8111-111111111111").unwrap();
        let mut definition = rss_mdm_inventory::builtin::fields()
            .into_iter()
            .find(|f| f.key == rss_mdm_inventory::builtin::OFFICE_FLOOR)
            .unwrap();
        definition.key = FieldKey::parse("custom.stream").unwrap();
        definition.value_type = rss_mdm_inventory::ValueType::Array {
            items: Box::new(rss_mdm_inventory::ValueType::String {
                max_length: 64,
                allow_empty: true,
            }),
            max_items: 100,
        };
        let key = definition.key;
        let catalog = Catalog::new(vec![definition]).unwrap();
        let rule = filter::rule(
            tenant,
            Uuid::nil(),
            &condition(Operator::ContainsAny, &["wanted"]),
            &catalog,
        )
        .unwrap();
        let value = ArrayValue {
            version: "a".repeat(64),
            digest: "b".repeat(64),
            bytes: 100,
            count: 2,
        };
        let evidence = Evidence {
            scope: CollectionScope::Device,
            source: Source::Manual,
            dataset: None,
            device_id: None,

            epoch: None,
            snapshot_id: "source".into(),
            observed_at: 1,
            received_at: 1,
            actor: Some("actor".into()),
        };
        let mut device = DeviceSummary {
            scalars: DeviceView {
                collection_scope: CollectionScope::Device,
                device: rss_mdm_agent_wire::DeviceId::parse("921af465-7e0a-5bc3-80bf-96ae31b07ccd")
                    .unwrap(),
                channels: BTreeSet::new(),
                fields: BTreeMap::new(),
                lists: BTreeMap::new(),
                quality: vec![],
                revisions: BTreeMap::new(),
            },
            arrays: [(
                key,
                ResolvedArray {
                    field: key,
                    state: ArrayState::Deleted,
                    sources: vec![ArrayFact {
                        state: ArrayState::Deleted,
                        last_known: Some(ArrayKnownValue {
                            value,
                            evidence: evidence.clone(),
                        }),
                        evidence,
                    }],
                },
            )]
            .into(),
        };
        let progress = EvaluationProgress::new(String::new());
        let before = filter::page(
            tenant,
            std::slice::from_ref(&device),
            &catalog,
            &rule,
            &BTreeMap::new(),
            &progress,
        )
        .unwrap();
        device.arrays.get_mut(&key).unwrap().sources[0]
            .last_known
            .as_mut()
            .unwrap()
            .value
            .digest = "c".repeat(64);
        let after = filter::page(
            tenant,
            &[device],
            &catalog,
            &rule,
            &BTreeMap::new(),
            &progress,
        )
        .unwrap();
        let original = &before.objects[0].contexts["default"][key.as_str()];
        let changed = &after.objects[0].contexts["default"][key.as_str()];
        assert_eq!(original.state, changed.state);
        assert_ne!(original.snapshot_id, changed.snapshot_id);
    }
}
