use super::*;
use rss_mdm_group as g;
use rss_mdm_inventory::{Catalog, FieldPath, State, ValueType};
pub fn scalar(value: &Scalar) -> Result<g::Scalar> {
    checked_input(value.validate())?;
    Ok(match value {
        Scalar::String(v) => g::Scalar::String(v.clone()),
        Scalar::Integer(v) => g::Scalar::Integer(*v),
        Scalar::Number(v) => g::Scalar::Number(*v),
        Scalar::Array(_) | Scalar::Object(_) => return Err(Error::Malformed.into()),
        Scalar::Boolean(v) => g::Scalar::Boolean(*v),
        Scalar::Time(v) => g::Scalar::Time(checked_input(Timepoint::try_from(*v))?),
    })
}
pub fn op(value: Operator) -> g::Op {
    match value {
        Operator::Eq => g::Op::Eq,
        Operator::Ne => g::Op::Ne,
        Operator::In => g::Op::In,
        Operator::NotIn => g::Op::NotIn,
        Operator::Lt => g::Op::Lt,
        Operator::Le => g::Op::Le,
        Operator::Gt => g::Op::Gt,
        Operator::Ge => g::Op::Ge,
        Operator::Contains => g::Op::Contains,
        Operator::NotContains => g::Op::NotContains,
        Operator::ContainsAny => g::Op::ContainsAny,
        Operator::ContainsAll => g::Op::ContainsAll,
        Operator::IsNull => g::Op::IsNull,
        Operator::IsNotNull => g::Op::IsNotNull,
    }
}
pub(super) fn kind(value: rss_mdm_inventory::Kind) -> Result<g::ScalarType> {
    Ok(match value {
        rss_mdm_inventory::Kind::String => g::ScalarType::String,
        rss_mdm_inventory::Kind::Integer => g::ScalarType::Integer,
        rss_mdm_inventory::Kind::Number => g::ScalarType::Number,
        rss_mdm_inventory::Kind::Array | rss_mdm_inventory::Kind::Object => {
            return Err(Error::Malformed.into());
        }
        rss_mdm_inventory::Kind::Boolean => g::ScalarType::Boolean,
        rss_mdm_inventory::Kind::Time => g::ScalarType::Time,
    })
}
pub fn criteria(
    c: &Criteria,
    catalog: &Catalog,
    fields: &mut BTreeMap<String, g::Field>,
    depth: usize,
    nodes: &mut usize,
) -> Result<g::Criteria> {
    *nodes += 1;
    if depth > g::limits::DEPTH || *nodes > g::limits::NODES {
        return Err(Error::Malformed.into());
    }
    match c {
        Criteria::And { children } => checked_input(g::Criteria::and(
            children
                .iter()
                .map(|c| criteria(c, catalog, fields, depth + 1, nodes))
                .collect::<Result<_>>()?,
        )),
        Criteria::Or { children } => checked_input(g::Criteria::or(
            children
                .iter()
                .map(|c| criteria(c, catalog, fields, depth + 1, nodes))
                .collect::<Result<_>>()?,
        )),
        Criteria::Predicate {
            field,
            op: operation,
            value,
            values,
        } => {
            let path = checked_input(catalog.path(*field))?;
            let definition = dictionary_field(*field, &path)?;
            let unit = definition.unit.clone();
            fields.insert(field.as_str().into(), definition);
            let operand = match operation {
                Operator::IsNull | Operator::IsNotNull if value.is_none() && values.is_none() => {
                    None
                }
                Operator::In | Operator::NotIn | Operator::ContainsAny | Operator::ContainsAll
                    if value.is_none() && values.is_some() =>
                {
                    let values = values.as_ref().expect("checked set");
                    if values.len() > g::limits::SET_ITEMS {
                        return Err(Error::Malformed.into());
                    }
                    Some(g::Value::Set {
                        element: kind(path.value_type.kind())?,
                        values: values.iter().map(scalar).collect::<Result<_>>()?,
                    })
                }
                Operator::IsNull
                | Operator::IsNotNull
                | Operator::In
                | Operator::NotIn
                | Operator::ContainsAny
                | Operator::ContainsAll => {
                    return Err(Error::Malformed.into());
                }
                _ if values.is_none() && value.is_some() => Some(g::Value::Scalar(scalar(
                    value.as_ref().expect("checked scalar"),
                )?)),
                _ => return Err(Error::Malformed.into()),
            };
            checked_input(g::Criteria::predicate(g::Predicate {
                field: field.as_str().into(),
                op: op(*operation),
                operand: operand.map(|value| g::Operand { value, unit }),
            }))
        }
    }
}
pub(crate) fn dictionary_field(key: FieldKey, path: &FieldPath<'_>) -> Result<g::Field> {
    if !path.root.searchable {
        return Err(Error::Malformed.into());
    }
    let element = kind(path.value_type.kind())?;
    let mut operations = if path.many {
        vec![g::Op::ContainsAny, g::Op::ContainsAll]
    } else {
        vec![g::Op::Eq, g::Op::Ne, g::Op::In, g::Op::NotIn]
    };
    if !path.many {
        match path.value_type {
            ValueType::String { .. } => operations.extend([g::Op::Contains, g::Op::NotContains]),
            ValueType::Integer | ValueType::Number | ValueType::Time => {
                operations.extend([g::Op::Lt, g::Op::Le, g::Op::Gt, g::Op::Ge])
            }
            _ => (),
        }
    }
    if path.root.nullable {
        operations.extend([g::Op::IsNull, g::Op::IsNotNull]);
    }
    Ok(g::Field {
        key: key.as_str().into(),
        kind: if path.many {
            g::FieldType::Set(element)
        } else {
            g::FieldType::Scalar(element)
        },
        unit: if key == path.root.key {
            path.root.unit.clone()
        } else {
            None
        },
        operations: operations.into_iter().collect(),
        nullable: path.root.nullable,
    })
}
pub fn rule(tenant: TenantId, id: Uuid, c: &Criteria, catalog: &Catalog) -> Result<g::Rule> {
    let mut fields = BTreeMap::new();
    let criteria = criteria(c, catalog, &mut fields, 1, &mut 0)?;
    checked_input(g::Rule::new(
        tenant,
        id.to_string(),
        rss_mdm_inventory::DICTIONARY,
        fields.into_values().collect(),
        criteria,
    ))
}
pub fn criteria_view(c: &g::Criteria) -> Result<Criteria> {
    fn value(v: &g::Scalar) -> Scalar {
        match v {
            g::Scalar::String(s) => Scalar::String(s.clone()),
            g::Scalar::Integer(i) => Scalar::Integer(*i),
            g::Scalar::Number(n) => Scalar::Number(*n),
            g::Scalar::Boolean(b) => Scalar::Boolean(*b),
            g::Scalar::Time(t) => Scalar::Time(t.unix_seconds()),
        }
    }
    Ok(match c.view() {
        g::CriteriaView::And(cs) => Criteria::And {
            children: cs.iter().map(criteria_view).collect::<Result<_>>()?,
        },
        g::CriteriaView::Or(cs) => Criteria::Or {
            children: cs.iter().map(criteria_view).collect::<Result<_>>()?,
        },
        g::CriteriaView::Membership { .. } => return Err(Error::Malformed.into()),
        g::CriteriaView::Predicate(p) => {
            let field = checked_input(FieldKey::parse(&p.field))?;
            let operation = match p.op {
                g::Op::Eq => Operator::Eq,
                g::Op::Ne => Operator::Ne,
                g::Op::In => Operator::In,
                g::Op::NotIn => Operator::NotIn,
                g::Op::Lt => Operator::Lt,
                g::Op::Le => Operator::Le,
                g::Op::Gt => Operator::Gt,
                g::Op::Ge => Operator::Ge,
                g::Op::Contains => Operator::Contains,
                g::Op::NotContains => Operator::NotContains,
                g::Op::ContainsAny => Operator::ContainsAny,
                g::Op::ContainsAll => Operator::ContainsAll,
                g::Op::IsNull => Operator::IsNull,
                g::Op::IsNotNull => Operator::IsNotNull,
            };
            let (v, vs) = match p.operand.as_ref().map(|o| &o.value) {
                None => (None, None),
                Some(g::Value::Scalar(v)) => (Some(value(v)), None),
                Some(g::Value::Set { values, .. }) => {
                    (None, Some(values.iter().map(value).collect()))
                }
            };
            Criteria::Predicate {
                field,
                op: operation,
                value: v,
                values: vs,
            }
        }
    })
}
enum InputState {
    Scalar(rss_mdm_inventory::State),
    Array(rss_mdm_inventory::ArrayState),
}
fn server_input<'a>(
    facts: impl Iterator<Item = &'a personnel::Fact>,
    verified: bool,
    expected: usize,
) -> Result<(InputState, String, i64)> {
    let facts: Vec<_> = facts.collect();
    let state = match facts.first() {
        Some(first)
            if verified
                && facts
                    .iter()
                    .all(|f| f.subject == first.subject && f.value == first.value) =>
        {
            if facts.len() == expected {
                first.value.clone().map_or(State::Missing, State::Known)
            } else {
                State::Missing
            }
        }
        Some(_) => State::Conflict,
        None => State::Missing,
    };
    Ok((
        InputState::Scalar(state),
        digest(&facts)?,
        facts.iter().map(|f| f.observed_at).max().unwrap_or(0),
    ))
}

fn object(
    tenant: TenantId,
    key: rss_mdm_agent_wire::ObjectRef,
    catalog: &Catalog,
    rule: &g::Rule,
    progress: &evaluation::EvaluationProgress,
    mut field: impl FnMut(FieldKey) -> Result<(InputState, String, i64)>,
) -> Result<g::ObjectSnapshot> {
    let operands = evaluation::operands(rule)?;
    let mut facts = BTreeMap::new();
    for (name, expected) in rule.view().fields {
        let key = checked_input(FieldKey::parse(name))?;
        let path = catalog.path(key);
        if rss_mdm_inventory::personnel::attribute(key).is_some()
            && path
                .as_ref()
                .ok()
                .and_then(|p| dictionary_field(key, p).ok())
                .as_ref()
                != Some(expected)
        {
            // The saved rule owns its type. An unavailable input evaluates to Unknown.
            continue;
        }
        let path = checked_input(path)?;
        if &dictionary_field(key, &path)? != expected {
            return Err(Error::Malformed.into());
        }
        let (state, snapshot_id, observed_at) = field(path.root.key)?;
        let state = match state {
            InputState::Array(state) => {
                evaluation::array_state(&state, key, kind(path.value_type.kind())?, progress)?
            }
            InputState::Scalar(state) => match state {
                State::Known(value) => {
                    let leaves = checked_input(path.values(&value))?;
                    let value = if path.many {
                        let wanted = operands.get(&key);
                        g::Value::Set {
                            element: kind(path.value_type.kind())?,
                            values: leaves
                                .into_iter()
                                .filter(|v| wanted.is_some_and(|w| w.contains(*v)))
                                .map(scalar)
                                .collect::<Result<_>>()?,
                        }
                    } else {
                        g::Value::Scalar(scalar(leaves.first().ok_or(Error::Malformed)?)?)
                    };
                    g::FactState::Known(value)
                }
                State::Null => g::FactState::Null,
                State::Unknown { .. } | State::Missing => g::FactState::Missing,
                State::Deleted => g::FactState::Deleted,
                State::Unsupported => g::FactState::Unsupported,
                State::Conflict => g::FactState::Conflict,
            },
        };
        facts.insert(
            name.clone(),
            g::Fact {
                state,
                source: "resolved-inventory".into(),
                snapshot_id,
                observed_at: checked_input(Timepoint::try_from(observed_at))?,
            },
        );
    }
    Ok(g::ObjectSnapshot::single(
        checked_input(g::ObjectKey::new(tenant, key))?,
        facts,
    ))
}
pub(super) fn page(
    tenant: TenantId,
    devices: &[DeviceSummary],
    catalog: &Catalog,
    rule: &g::Rule,
    personnel: &personnel::Facts,
    progress: &evaluation::EvaluationProgress,
) -> Result<FactPage> {
    let objects = devices
        .iter()
        .map(|device| {
            object(
                tenant,
                rss_mdm_agent_wire::ObjectRef::Endpoint(device.scalars.device),
                catalog,
                rule,
                progress,
                |key| {
                    if rss_mdm_inventory::personnel::DeviceUser::for_key(key).is_some() {
                        return server_input(
                            personnel
                                .get(&device.scalars.device)
                                .and_then(|fields| fields.get(&key))
                                .into_iter(),
                            true,
                            1,
                        );
                    }
                    if let Some(f) = device.arrays.get(&key) {
                        Ok((
                            InputState::Array(f.state.clone()),
                            digest(&("inventory-manifest-v1", f))?,
                            f.sources
                                .iter()
                                .map(|s| s.evidence.observed_at)
                                .max()
                                .unwrap_or(0),
                        ))
                    } else {
                        let f = device.scalars.fields.get(&key).ok_or(Error::Malformed)?;
                        Ok((
                            InputState::Scalar(f.state.clone()),
                            digest(&("inventory-manifest-v1", f))?,
                            f.sources
                                .iter()
                                .map(|s| s.evidence.observed_at)
                                .max()
                                .unwrap_or(0),
                        ))
                    }
                },
            )
        })
        .collect::<Result<_>>()?;
    Ok(FactPage {
        coverage: rule.view().fields.keys().cloned().collect(),
        objects,
    })
}
pub(super) fn member_rows<'a>(
    inputs: &[crate::objects::DeviceObject],
    devices: &'a [DeviceSummary],
) -> Result<Vec<Vec<&'a DeviceSummary>>> {
    let index: BTreeMap<_, _> = devices.iter().map(|d| (d.scalars.device, d)).collect();
    let rows: Vec<Vec<_>> = inputs
        .iter()
        .map(|o| {
            o.members
                .iter()
                .map(|m| m.device)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .map(|id| {
                    index
                        .get(&id)
                        .copied()
                        .ok_or(Error::Unavailable(Failure::AssetsStorage).into())
                })
                .collect::<Result<_>>()
        })
        .collect::<Result<_>>()?;
    tracing::trace!(target:"asset_evaluation", indexed_devices=index.len(), member_edges=rows.iter().map(Vec::len).sum::<usize>(), "associated facts");
    Ok(rows)
}

pub(super) fn associated_page(
    tenant: TenantId,
    inputs: &[crate::objects::DeviceObject],
    members: &[Vec<&DeviceSummary>],
    catalog: &Catalog,
    rule: &g::Rule,
    personnel: &personnel::Facts,
    progress: &evaluation::EvaluationProgress,
) -> Result<FactPage> {
    let mut objects = Vec::new();
    for (input, devices) in inputs.iter().zip(members) {
        objects.push(object(
            tenant,
            input.object,
            catalog,
            rule,
            progress,
            |key| {
                if rss_mdm_inventory::personnel::DeviceUser::for_key(key).is_some() {
                    return server_input(
                        devices
                            .iter()
                            .filter_map(|d| personnel.get(&d.scalars.device)?.get(&key)),
                        input.verified,
                        devices.len(),
                    );
                }
                let definition = checked_input(catalog.definition(key))?;
                let allowed = |device: &DeviceSummary, e: &rss_mdm_inventory::Evidence| {
                    e.device_id.as_ref() == Some(&device.scalars.device)
                };
                if matches!(definition.value_type, ValueType::Array { .. }) {
                    let sources = devices
                        .iter()
                        .flat_map(|d| {
                            d.arrays
                                .get(&key)
                                .into_iter()
                                .flat_map(|f| f.sources.iter())
                                .filter(|f| allowed(d, &f.evidence))
                                .map(|f| rss_mdm_inventory::EndpointArrayFact {
                                    endpoint: d.scalars.device,
                                    fact: f.clone(),
                                })
                        })
                        .collect();
                    let f = raw_snapshot::resolved(rss_mdm_inventory::resolve_device_array(
                        definition, sources,
                    ))?;
                    let state = if input.verified {
                        f.state.clone()
                    } else {
                        rss_mdm_inventory::ArrayState::Conflict
                    };
                    Ok((
                        InputState::Array(state),
                        digest(&("inventory-manifest-v1", input, &f))?,
                        f.sources
                            .iter()
                            .map(|s| s.fact.evidence.observed_at)
                            .max()
                            .unwrap_or(0),
                    ))
                } else {
                    let sources = devices
                        .iter()
                        .flat_map(|d| {
                            d.scalars
                                .fields
                                .get(&key)
                                .into_iter()
                                .flat_map(|f| f.sources.iter())
                                .filter(|f| allowed(d, &f.evidence))
                                .map(|f| rss_mdm_inventory::EndpointSourceFact {
                                    endpoint: d.scalars.device,
                                    fact: f.clone(),
                                })
                        })
                        .collect();
                    let f = raw_snapshot::resolved(rss_mdm_inventory::resolve_device(
                        definition, sources,
                    ))?;
                    let state = if input.verified {
                        f.state.clone()
                    } else {
                        State::Conflict
                    };
                    Ok((
                        InputState::Scalar(state),
                        digest(&("inventory-manifest-v1", input, &f))?,
                        f.sources
                            .iter()
                            .map(|s| s.fact.evidence.observed_at)
                            .max()
                            .unwrap_or(0),
                    ))
                }
            },
        )?);
    }
    Ok(FactPage {
        coverage: rule.view().fields.keys().cloned().collect(),
        objects,
    })
}

pub struct FactPage {
    pub coverage: BTreeSet<String>,
    pub objects: Vec<g::ObjectSnapshot>,
}

/// Secret fields cannot enter ordinary conditions or searches.
pub fn require_visible(catalog: &Catalog, criteria: &Criteria) -> Result<()> {
    let mut pending = vec![(criteria, 1)];
    let mut nodes = 0;
    while let Some((current, depth)) = pending.pop() {
        nodes += 1;
        if depth > g::limits::DEPTH || nodes > g::limits::NODES {
            return Err(Error::Malformed.into());
        }
        match current {
            Criteria::Predicate { field, .. } => {
                if checked_input(catalog.path(*field))?.root.sensitivity
                    == rss_mdm_inventory::Sensitivity::Secret
                {
                    return Err(Error::Forbidden.into());
                }
            }
            Criteria::And { children } | Criteria::Or { children } => {
                if children.len() > g::limits::NODES {
                    return Err(Error::Malformed.into());
                }
                pending.extend(children.iter().map(|c| (c, depth + 1)));
            }
        }
    }
    Ok(())
}

/// Check the actual field dependencies of a compiled rule, including a group rule.
pub fn require_visible_rule(catalog: &Catalog, rule: &g::Rule) -> Result<()> {
    for name in rule.view().fields.keys() {
        let key = checked_input(FieldKey::parse(name))?;
        if rss_mdm_inventory::personnel::attribute(key).is_some()
            && catalog.definition(key).is_err()
        {
            continue;
        }
        if checked_input(catalog.path(key))?.root.sensitivity
            == rss_mdm_inventory::Sensitivity::Secret
        {
            return Err(Error::Forbidden.into());
        }
    }
    Ok(())
}

/// Drafts must still be executable with the currently visible dictionary.
pub fn require_current_rule(catalog: &Catalog, rule: &g::Rule) -> Result<()> {
    for (name, expected) in rule.view().fields {
        let key = checked_input(FieldKey::parse(name))?;
        let path = checked_input(catalog.path(key))?;
        if path.root.sensitivity == rss_mdm_inventory::Sensitivity::Secret {
            return Err(Error::Forbidden.into());
        }
        if &dictionary_field(key, &path)? != expected {
            return Err(Error::Malformed.into());
        }
    }
    Ok(())
}
