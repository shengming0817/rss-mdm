use rss_mdm_inventory::{
    CollectedValue, CollectionDefinition, CollectionProgress, Quality, Scalar, Source, builtin,
};
use rss_observation::Body;
fn definition() -> CollectionDefinition {
    CollectionDefinition::new("native-basic", 1, Source::MdmWindows, {
        let scope = rss_mdm_inventory::CollectionScope::Device;
        let fields: Vec<rss_mdm_inventory::FieldDefinition> = builtin::fields()
            .into_iter()
            .filter(|f| [builtin::MODEL, builtin::OS_VERSION].contains(&f.key))
            .collect();
        fields
            .into_iter()
            .map(|definition| rss_mdm_inventory::CollectionField {
                definition,
                scope: scope.clone(),
            })
            .collect()
    })
    .unwrap()
}
#[test]
fn status_and_value_must_both_succeed_before_becoming_a_fact() {
    let mut p = CollectionProgress::new(definition());
    p.observe_value(
        builtin::MODEL,
        CollectedValue::Value(Scalar::String("A".into())),
        10,
    )
    .unwrap();
    assert!(matches!(p.body().unwrap(), Some(Body::Partial(v)) if v.is_empty()));
    p.observe_status(builtin::MODEL, 200, 11).unwrap();
    assert!(matches!(p.body().unwrap(),Some(Body::Partial(v)) if v.len()==1));
    p.observe_status(builtin::OS_VERSION, 501, 12).unwrap();
    assert!(matches!(p.body().unwrap(),Some(Body::Snapshot(v)) if v.len()==2));
}
#[test]
fn restored_progress_rejects_changed_values_unknown_keys_and_forged_quality() {
    let mut p = CollectionProgress::new(definition());
    p.observe_status(builtin::MODEL, 200, 10).unwrap();
    p.observe_value(
        builtin::MODEL,
        CollectedValue::Value(Scalar::String("A".into())),
        10,
    )
    .unwrap();
    let mut restored: CollectionProgress =
        serde_json::from_slice(&serde_json::to_vec(&p).unwrap()).unwrap();
    assert!(
        restored
            .observe_value(
                builtin::MODEL,
                CollectedValue::Value(Scalar::String("B".into())),
                11
            )
            .is_err()
    );
    assert!(
        restored
            .observe_status(builtin::OSQUERY_VERSION, 200, 11)
            .is_err()
    );
    let mut doc = serde_json::to_value(p).unwrap();
    doc["fields"][builtin::OS_VERSION.as_str()]["quality"] = serde_json::json!("success");
    assert!(serde_json::from_value::<CollectionProgress>(doc).is_err());
}
#[test]
fn missing_and_failed_fields_never_clear_previous_facts() {
    let mut p = CollectionProgress::new(definition());
    p.finish();
    assert!(p.body().unwrap().is_none());
    assert_eq!(p.fields()[&builtin::MODEL].quality, Quality::Missing);
    let mut p = CollectionProgress::new(definition());
    p.observe_status(builtin::MODEL, 500, 10).unwrap();
    p.finish();
    assert!(matches!(p.body().unwrap(), Some(Body::Failed { .. })));
}
#[test]
fn observation_carries_a_complete_result_reference_even_for_partial_collections() {
    let d = definition();
    let batch = rss_mdm_inventory::CollectionReference::batch(
        rss_observation::Id::new("run").unwrap(),
        3,
        rss_contract::Timepoint::try_from(10).unwrap(),
        &d,
        "a".repeat(64),
    )
    .unwrap();
    assert!(matches!(batch.body(),Body::Snapshot(v) if v.len()==1));
    assert_eq!(
        rss_mdm_inventory::CollectionReference::from_batch(&d, &batch)
            .unwrap()
            .digest(),
        "a".repeat(64)
    );
}

#[test]
fn partial_coverage_never_becomes_complete_just_because_all_named_values_are_present() {
    let d = definition();
    let changes = d
        .fields()
        .map(|f| {
            rss_observation::Change::upsert(
                rss_observation::Id::new(f.key.as_str()).unwrap(),
                CollectedValue::Value(Scalar::String("x".into()))
                    .encode(f)
                    .unwrap(),
            )
        })
        .collect();
    let p = CollectionProgress::reported(d, &Body::Partial(changes), 10).unwrap();
    assert!(matches!(p.body().unwrap(), Some(Body::Partial(_))));
}

#[test]
fn typed_projection_emits_explicit_fields_then_snapshot_deletions() {
    let definition = definition();
    let ordered: Vec<_> = definition.fields().map(|f| f.key).collect();
    let value = CollectedValue::Value(Scalar::String("present".into()));
    let change = rss_observation::Change::upsert(
        rss_observation::Id::new(ordered[1].as_str()).unwrap(),
        value.encode(definition.field(ordered[1]).unwrap()).unwrap(),
    );
    for (body, complete) in [
        (Body::Snapshot(vec![change.clone()]), true),
        (Body::Partial(vec![change]), false),
    ] {
        let progress = CollectionProgress::reported(definition.clone(), &body, 10).unwrap();
        let actual: Vec<_> = progress
            .into_projection_fields()
            .unwrap()
            .map(|(field, value, at)| (field.definition.key, value, at))
            .collect();
        let mut expected = vec![(ordered[1], value.clone(), Some(10))];
        if complete {
            expected.push((ordered[0], CollectedValue::Deleted, Some(10)));
        }
        assert_eq!(actual, expected);
    }
}

#[test]
fn invalid_list_items_are_recorded_without_replacing_previous_list_facts() {
    use rss_mdm_inventory::{FieldKey, Invalid, NativeValue, ValueType};
    let mut field = definition().fields().next().unwrap().clone();
    field.key = FieldKey::parse("custom.test_items").unwrap();
    field.value_type = ValueType::Array {
        items: Box::new(ValueType::Integer),
        max_items: 10,
    };
    let def = CollectionDefinition::new("list", 1, Source::MdmWindows, {
        let scope = rss_mdm_inventory::CollectionScope::Device;
        let fields: Vec<rss_mdm_inventory::FieldDefinition> = vec![field.clone()];
        fields
            .into_iter()
            .map(|definition| rss_mdm_inventory::CollectionField {
                definition,
                scope: scope.clone(),
            })
            .collect()
    })
    .unwrap();
    let outcome = NativeValue::list(
        &field,
        vec![Ok(Scalar::Integer(1)), Err(Invalid::TypeMismatch)],
    )
    .unwrap();
    let progress = CollectionProgress::native(def, [(field.key, outcome)].into(), 10).unwrap();
    assert_eq!(
        progress.fields()[&field.key].items(),
        &[Quality::Success, Quality::Invalid]
    );
    assert_eq!(progress.fields()[&field.key].quality, Quality::Invalid);
    assert!(!progress.coverage_complete());
    let evidence = serde_json::to_value(&progress).unwrap();
    assert_eq!(
        evidence["fields"][field.key.as_str()]["value"]["value"]["value"],
        serde_json::json!([{"kind":"integer","value":1}])
    );
    let mut corrupt = evidence.clone();
    corrupt["fields"][field.key.as_str()]["items"] = serde_json::json!(["invalid", "invalid"]);
    assert!(serde_json::from_value::<CollectionProgress>(corrupt).is_err());
    assert!(matches!(
        progress.body().unwrap(),
        Some(Body::Failed { .. })
    ));
    let restored: CollectionProgress =
        serde_json::from_slice(&serde_json::to_vec(&progress).unwrap()).unwrap();
    assert_eq!(progress, restored);
}

#[test]
fn installed_software_empty_snapshot_is_confirmed_not_missing_or_partial() {
    use rss_mdm_inventory::FieldKey;
    let key = FieldKey::parse("device.software.installations").unwrap();
    let d = CollectionDefinition::new("installed-software", 1, Source::MdmWindows, {
        let scope = rss_mdm_inventory::CollectionScope::Device;
        let fields: Vec<rss_mdm_inventory::FieldDefinition> = builtin::fields()
            .into_iter()
            .filter(|f| f.key == key)
            .collect();
        fields
            .into_iter()
            .map(|definition| rss_mdm_inventory::CollectionField {
                definition,
                scope: scope.clone(),
            })
            .collect()
    })
    .unwrap();
    let mut empty = CollectionProgress::new(d.clone());
    empty
        .observe_value(key, CollectedValue::Value(Scalar::Array(vec![])), 1)
        .unwrap();
    empty.observe_status(key, 200, 1).unwrap();
    assert!(matches!(empty.body().unwrap(), Some(Body::Snapshot(values)) if values.len() == 1));
    let mut missing = CollectionProgress::new(d.clone());
    missing.finish();
    assert!(missing.body().unwrap().is_none());
    assert_eq!(missing.fields()[&key].quality, Quality::Missing);
    let partial = CollectionProgress::reported(d, &Body::Partial(vec![]), 1).unwrap();
    assert!(matches!(partial.body().unwrap(), Some(Body::Partial(values)) if values.is_empty()));
}

#[test]
fn bulk_values_keep_the_aggregate_budget_and_do_not_charge_rejected_values() {
    use rss_mdm_inventory::{CollectionField, CollectionScope, FieldKey, NativeValue, ValueType};
    let template = builtin::fields()
        .into_iter()
        .find(|f| f.key == builtin::MODEL)
        .unwrap();
    let mut fields = (0..256)
        .map(|i| {
            let mut field = template.clone();
            field.key = FieldKey::parse(&format!("custom.budget.f{i:03}")).unwrap();
            field.value_type = ValueType::String {
                max_length: 65536,
                allow_empty: false,
            };
            field
        })
        .collect::<Vec<_>>();
    let rejected = fields[255].key;
    let mut small = template;
    small.key = FieldKey::parse("custom.budget.zz").unwrap();
    small.value_type = ValueType::Boolean;
    let small_key = small.key;
    fields.push(small);
    let values = fields
        .iter()
        .enumerate()
        .map(|(i, f)| {
            (
                f.key,
                NativeValue::Value(CollectedValue::Value(if i == 256 {
                    Scalar::Boolean(true)
                } else {
                    Scalar::String("x".repeat(65536))
                })),
            )
        })
        .collect();
    let definition = CollectionDefinition::new(
        "bounded-native",
        1,
        Source::MdmWindows,
        fields
            .into_iter()
            .map(|definition| CollectionField {
                definition,
                scope: CollectionScope::Device,
            })
            .collect(),
    )
    .unwrap();
    let progress = CollectionProgress::native(definition, values, 10).unwrap();
    assert_eq!(
        progress
            .fields()
            .values()
            .filter(|f| f.quality == Quality::Success)
            .count(),
        256
    );
    assert_eq!(progress.fields()[&rejected].quality, Quality::Invalid);
    assert_eq!(progress.fields()[&small_key].quality, Quality::Success);
    assert!(progress.value_bytes().unwrap() <= 16 * 1024 * 1024);
}
