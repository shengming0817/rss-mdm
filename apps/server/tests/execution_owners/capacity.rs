//! Product seams for the current complete report: authenticated intake, durable replay and projection.
use super::*;
use rss_mdm_agent_channel as agent;
use rss_mdm_inventory_service::{collection, inventory_runtime as rt};
use tower::ServiceExt;

#[tokio::test]
#[ignore = "T2: 4096-field escaped report crosses Agent HTTP, authoritative definitions, Observation and Projection without truncation"]
#[expect(
    clippy::disallowed_methods,
    reason = "real host HTTP clock and bounded integration polling"
)]
async fn complete_large_report_survives_authenticated_intake_replay_and_projection()
-> anyhow::Result<()> {
    // This proof starts the whole host and observes installation-wide readiness.
    let h = Harness::open_in("inventory_capacity").await?;
    let vocabulary = (0..1024)
        .map(|i| format!("state{i:04}{}", "s".repeat(128)))
        .collect::<std::collections::BTreeSet<_>>();
    let id = Uuid::new_v4();
    let observed_at = now();
    // Grow declared enum fields without inflating the Observation result-reference envelope.
    let mut enum_fields = 1;
    let (fields, definition, wire, values, report, body) = loop {
        let fields = (0..4096)
            .map(|i| {
                Ok(FieldDefinition {
                    key: FieldKey::parse(&format!("custom.capacity.f{i:04}_{}", "x".repeat(96)))?,
                    version: 1,
                    value_type: match i {
                        0 => ValueType::Array {
                            items: Box::new(ValueType::String {
                                max_length: 65536,
                                allow_empty: false,
                            }),
                            max_items: 128,
                        },
                        i if i <= enum_fields => ValueType::Enum {
                            values: vocabulary.clone(),
                        },
                        _ => ValueType::Boolean,
                    },
                    nullable: false,
                    manual: false,
                    sources: [(Source::AgentBuiltin, 0)].into(),
                    platforms: [Platform::Windows, Platform::Macos].into(),
                    sensitivity: Sensitivity::Standard,
                    unit: None,
                    searchable: false,
                    item_key: None,
                    time_series: None,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        assert!(serde_json::to_vec(&fields[1])?.len() > 65536);
        let definition = CollectionDefinition::new(
            "capacity",
            1,
            Source::AgentBuiltin,
            fields
                .iter()
                .cloned()
                .map(|definition| CollectionField {
                    definition,
                    scope: CollectionScope::Device,
                })
                .collect(),
        )?;
        assert!(serde_json::to_vec(&definition)?.len() > 1024 * 1024);
        let wire = collection::wire::to_wire(&definition)?;
        let values = wire
            .fields()
            .iter()
            .enumerate()
            .map(|(i, f)| w::FieldValue {
                field: f.key,
                value: w::CollectedValue::Value(match i {
                    0 => w::Scalar::Array(vec![w::Scalar::String("\\\"".repeat(1024)); 128]),
                    i if i <= enum_fields => w::Scalar::String(vocabulary.first().unwrap().clone()),
                    _ => w::Scalar::Boolean(true),
                }),
            })
            .collect::<Vec<_>>();
        assert!(serde_json::to_vec(&values[0])?.len() > 65536);
        let report = w::ReportRequest::new(
            id,
            1,
            observed_at,
            wire.clone(),
            w::ReportBody::Snapshot(values.clone()),
        )?;
        let body = report.canonical()?;
        if body.len() >= w::MAX_REPORT_BYTES - 150 * 1024 {
            break (fields, definition, wire, values, report, body);
        }
        enum_fields += 1;
        anyhow::ensure!(enum_fields < 32);
    };
    eprintln!("mdm_inventory_input_bytes={}", body.len());
    let mut tx = command::seed_transaction(&h.c).await?;
    // Exercise the actual publication boundary for the large definition. The remaining independent
    // authoritative history is one minimal seed, avoiding thousands of repeated catalog reads.
    assert!(
        rss_mdm_inventory_postgres::publish_field_in(&mut tx, h.c.tenant, 0, &fields[1]).await?
    );
    let others = fields
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != 1)
        .map(|(_, f)| f)
        .collect::<Vec<_>>();
    sqlx::query("SELECT mdm.append_field_version($1::uuid,f->>'key',1,f) FROM jsonb_array_elements($2::jsonb) f")
        .bind(h.c.tenant.to_string()).bind(serde_json::to_value(others)?).execute(&mut *tx).await?;
    rss_mdm_inventory_postgres::register_collection_in(&mut tx, h.c.tenant, &definition).await?;
    if let Some(path) = std::env::var_os("RSS_MDM_CAPACITY_FIXTURE") {
        let registered:serde_json::Value=sqlx::query_scalar("SELECT to_jsonb(d)-'tenant_id' FROM mdm.collection_definitions d WHERE tenant_id=$1::uuid AND dataset=$2 AND version=$3")
            .bind(h.c.tenant.to_string()).bind(definition.dataset()).bind(definition.version()).fetch_one(&mut *tx).await?;
        let fixture = serde_json::json!({"fields":fields,"definition":registered,"report":report});
        std::fs::write(path, serde_json::to_vec(&fixture)?)?;
    }
    tx.commit().await?;
    let batch = agent::report_batch(&report)?;
    assert!(batch.encode().len() <= 4 * 1024 * 1024);

    let resources = &h.a.resources;
    let n = crate::native_identity_t2_support::seed(&h.c, "windows").await?;
    let materials = crate::assembly::registration_installation_t2::support::materials(
        &h.c,
        &n,
        Uuid::new_v4(),
        Uuid::new_v4(),
    )
    .await?;
    let native = Arc::new(
        rss_mdm_software_service::deployment::managed_registration::AuthorityReader {
            instance: resources.config.identity.instance_id.clone(),
            source: Arc::new(crate::assembly::software_sources::Source(
                resources.source.clone(),
            )),
            inventory: Arc::new(crate::assembly::software_sources::Inventory),
            lifecycle: Arc::new(crate::assembly::software_sources::Lifecycle),
            protection: resources.protection.clone(),
            software_distribution: resources.config.software_distribution,
        },
    );
    let enrollment = Arc::new(
        crate::assembly::registration_installation_t2::support::service(
            &h.c,
            &n,
            native,
            resources.protection.clone(),
            &materials,
        )
        .await?,
    );
    // A complete 4096-field projection is one atomic event; the configured pass must
    // cover its SQL work, including settlement, while still bounding lock contention.
    let mut runtime_policy = resources.config.inventory_runtime.clone();
    runtime_policy.pass_seconds = 20;
    runtime_policy.drain_seconds = 21;
    let clock = rt::Clock::new(crate::clock::monotonic(), runtime_policy.compile()?);
    let cancel = tokio_util::sync::CancellationToken::new();
    let control = rss_projection::Control::new(&clock, clock.startup_cutoff(), &cancel);
    let observation = rt::ObservationResource::open(
        h.c.inputs.options(&h.c.profile, "mdm_runtime")?,
        clock.clone(),
    )
    .await?;
    let projection = rt::ProjectionResource::open(
        h.c.inputs.options(&h.c.profile, "mdm_runtime")?,
        clock.clone(),
        &control,
    )
    .await?;
    let inventory = Arc::new(rt::InventoryRuntime::new(
        observation.store.clone(),
        projection.store.clone(),
        h.c.database.inventory(),
        h.c.database.long_operations.clone(),
        h.c.audit.clone(),
        h.c.execution().storage(),
        h.c.execution().epoch(),
        clock,
        Arc::new(rt::Readiness::default()),
    ));
    let state = Arc::new(agent::HttpState {
        content: None,
        telemetry: None,
        enrollment: enrollment.clone(),
        audit_store: h.c.audit.clone(),
        access: Arc::new(h.c.database.agent_store()),
        inventory: inventory.clone(),
    });
    let envelope = agent::boundary::Envelope {
        profile: rss_mdm_install_support::StorageProfile::Mdm,

        buffered_bytes: Arc::new(tokio::sync::Semaphore::new(128 * 1024 * 1024)),
        host: "mdm.example.test".into(),
        clock: Arc::new(crate::Monotonic(std::time::Instant::now)),
        audit_store: h.c.audit.clone(),

        request_budget: rss_axum::RequestBudget::new(std::time::Duration::from_secs(30))?,
    };
    let mut lifecycle = rss_runtime::ShutdownStack::try_new(
        rss_runtime::TotalDrainBudget::new(std::time::Duration::from_secs(30))?,
        Arc::new(crate::lifecycle::RuntimeTimer),
    )?;
    let launch = lifecycle.startup()?.commit();
    let (admission, gate) =
        launch.finish_with_admission("report-capacity", std::time::Duration::from_secs(10));
    admission.open()?;
    let router = agent::router(state, envelope)
        .into_checked_axum(rss_mdm_http_contract::module::Listener::Agent)
        .layer(axum::Extension(gate));
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let _client = tokio::net::TcpStream::connect(socket.local_addr()?).await?;
    let (stream, _) = socket.accept().await?;
    let gateway =
        rss_mdm_certificate::GatewayConnection::from_stream(&stream, "127.0.0.1".parse()?)?;
    let router = router.layer(axum::Extension(gateway.request_origin(
        crate::assembly::registration_installation_t2::support::AGENT_ORIGIN.into(),
    )));
    let evidence = report_certificate(&h.c, &h.p, &gateway).await?;
    let send_as =
        |bytes: Vec<u8>, evidence: Option<rss_mdm_certificate::ClientCertificateEvidence>| {
            let router = router.clone();
            async move {
                let mut request = axum::http::Request::builder()
                    .method("POST")
                    .uri("/reports")
                    .header("host", "mdm.example.test")
                    .header("content-type", "application/json");
                if let Some(evidence) = evidence {
                    request = request.extension(evidence);
                }
                let response = router
                    .oneshot(request.body(axum::body::Body::from(bytes))?)
                    .await?;
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
                Ok::<_, anyhow::Error>((status, bytes))
            }
        };
    let poll = |id: Uuid, credential: rss_mdm_certificate::ClientCertificateEvidence| {
        let router = router.clone();
        async move {
            let request = axum::http::Request::builder()
                .uri(format!("/reports/{id}"))
                .header("host", "mdm.example.test")
                .extension(credential)
                .body(axum::body::Body::empty())?;
            let response = router.oneshot(request).await?;
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 65536).await?;
            Ok::<_, anyhow::Error>((status.as_u16(), bytes))
        }
    };
    let send = |bytes, authenticated: bool| send_as(bytes, authenticated.then(|| evidence.clone()));
    assert_eq!(send(body.clone(), false).await?.0, 401);
    let first = send(body.clone(), true).await?;
    assert_eq!(first.0, 202, "{}", String::from_utf8_lossy(&first.1));
    let pending = poll(id, evidence.clone()).await?;
    assert_eq!(pending.0, 200);
    let pending: w::ReportStatus = serde_json::from_slice(&pending.1)?;
    assert_eq!(pending.observation, w::ObservationStatus::Pending);
    assert_eq!(pending.projection, w::ProjectionStatus::Pending);
    assert_eq!(
        serde_json::to_value(&pending.ack)?,
        serde_json::from_slice::<serde_json::Value>(&first.1)?
    );
    let mut padded = body.clone();
    padded.resize(4 * 1024 * 1024, b' ');
    assert_eq!(send(padded.clone(), true).await?, first);
    padded.push(b' ');
    let (status, error) = send(padded, true).await?;
    assert_eq!(status, 400);
    assert_eq!(
        serde_json::from_slice::<w::ErrorBody>(&error)?.code,
        w::ErrorCode::MalformedRequest
    );
    let mut changed = values;
    changed.last_mut().expect("registered boolean field").value =
        w::CollectedValue::Value(w::Scalar::Boolean(false));
    let conflict = w::ReportRequest::new(
        id,
        1,
        report.observed_at(),
        wire.clone(),
        w::ReportBody::Snapshot(changed),
    )?;
    assert_eq!(send(conflict.canonical()?, true).await?.0, 409);
    let mut tx = command::seed_transaction(&h.c).await?;
    let stored = collection::store::read_on(
        rss_mdm_install_support::StorageProfile::Mdm,
        &mut tx,
        &h.c.tenant.to_string(),
        id,
    )
    .await?;
    let canonical: String = sqlx::query_scalar("SELECT evidence->>'agentReport' FROM mdm_access.collection_runs WHERE tenant_id=$1::uuid AND id=$2")
        .bind(h.c.tenant.to_string()).bind(id).fetch_one(&mut *tx).await?;
    assert_eq!(canonical.as_bytes(), body);
    assert_eq!(stored.attempts.fields().len(), 4096);
    assert_eq!(stored.attempts.body()?.as_ref(), Some(batch.body()));
    tx.rollback().await?;
    let second = w::ReportRequest::new(
        Uuid::new_v4(),
        2,
        report.observed_at(),
        wire,
        w::ReportBody::Partial(report.values().to_vec()),
    )?;
    assert_eq!(send(second.canonical()?, true).await?.0, 202);
    let (code, bytes) = poll(second.report_id(), evidence.clone()).await?;
    assert_eq!(code, 200);
    let partial: w::ReportStatus = serde_json::from_slice(&bytes)?;
    assert_eq!(partial.projection, w::ProjectionStatus::Pending);
    let delivery = collection::store::Delivery::new(h.c.database.inventory(), h.c.audit.clone());
    assert_eq!(delivery.pending_count(&h.c.tenant.to_string()).await?, 2);
    eprintln!(
        "mdm_observation_canonical_bytes={}",
        stored.batch().unwrap().encode().len()
    );

    // One tenant/object row is enough to exhaust a pass without blocking unrelated T2 consumers.
    sqlx::query("INSERT INTO rss_observation.objects(tenant_id,object_id,revision) VALUES($1::uuid,$2,0) ON CONFLICT DO NOTHING")
        .bind(h.c.tenant.to_string()).bind(stored.scope.object().as_str()).execute(&h.c.operator).await?;
    let mut locked = h.c.operator.begin().await?;
    sqlx::query("SELECT revision FROM rss_observation.objects WHERE tenant_id=$1::uuid AND object_id=$2 FOR UPDATE")
        .bind(h.c.tenant.to_string()).bind(stored.scope.object().as_str()).fetch_one(&mut *locked).await?;
    let mut worker_lifecycle = rss_runtime::ShutdownStack::try_new(
        rss_runtime::TotalDrainBudget::new(std::time::Duration::from_secs(30))?,
        Arc::new(crate::lifecycle::RuntimeTimer),
    )?;
    let mut launch = worker_lifecycle.startup()?.commit();
    launch.stage_resource(rss_runtime::DynManagedResource::new_box(observation));
    launch.stage_resource(rss_runtime::DynManagedResource::new_box(projection));
    let notify = Arc::new(tokio::sync::Notify::new());
    let status = launch.stage_task_with_token(inventory.clone().registration(notify.clone()));
    launch.finish();
    tokio::time::sleep(std::time::Duration::from_secs(
        runtime_policy.pass_seconds + 1,
    ))
    .await;
    assert_eq!(status.current(), rss_runtime::TaskState::Running);
    locked.rollback().await?;
    notify.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        loop {
            assert_eq!(status.current(), rss_runtime::TaskState::Running);
            let (code, bytes) = poll(id, evidence.clone()).await?;
            assert_eq!(code, 200);
            let received: w::ReportStatus = serde_json::from_slice(&bytes)?;
            if received.projection == w::ProjectionStatus::Applied
                && delivery.pending_count(&h.c.tenant.to_string()).await? == 0
            {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await??;
    let mut tx = command::seed_transaction(&h.c).await?;
    let rows: Vec<(String, String, Option<String>)> = sqlx::query_as("SELECT field,state,value FROM mdm.inventory WHERE tenant_id=$1::uuid AND scope=$2 ORDER BY field")
        .bind(h.c.tenant.to_string()).bind(stored.scope.encode()?).fetch_all(&mut *tx).await?;
    assert_eq!(rows.len(), 4096);
    assert_eq!(
        rows.iter()
            .map(|r| r.0.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        4096
    );
    for ((key, state, value), field) in rows.iter().zip(&fields) {
        assert_eq!(key, field.key.as_str());
        assert_eq!(state, "known");
        let expected = match &field.value_type {
            ValueType::Boolean => Scalar::Boolean(true),
            ValueType::Enum { values } => Scalar::String(values.first().unwrap().clone()),
            ValueType::Array { .. } => continue,
            _ => anyhow::bail!("unexpected fixture field"),
        };
        assert_eq!(
            serde_json::from_str::<Scalar>(value.as_ref().unwrap())?,
            expected
        );
    }
    let projected = rss_mdm_inventory_postgres::read_in(
        &mut tx,
        h.c.tenant,
        std::slice::from_ref(&stored.scope),
        &[fields[0].key, fields[1].key],
    )
    .await?;
    assert_eq!(projected.scalars.len(), 1);
    assert_eq!(
        projected.scalars[0].fact.state,
        State::Known(Scalar::String(vocabulary.first().unwrap().clone()))
    );
    assert_eq!(projected.arrays.len(), 1);
    let rss_mdm_inventory::ArrayState::Known(array) = &projected.arrays[0].fact.state else {
        anyhow::bail!("known complete array")
    };
    assert_eq!(array.count, 128);
    let page = rss_mdm_inventory_postgres::arrays::page(
        &mut tx,
        h.c.tenant,
        &array.version,
        0,
        1024,
        4 * 1024 * 1024,
    )
    .await?;
    assert_eq!(page.items, vec![Scalar::String("\\\"".repeat(1024)); 128]);
    assert!(page.next.is_none());
    tx.rollback().await?;
    // This tenant's management catalog contains only the built-in fields used by the client.
    let module_context = Context::open(&h.c.profile, &[]).await?;
    crate::assembly::registration_installation_t2::support::publish_agent_trust(
        &module_context,
        n.trust.clone(),
    )
    .await?;
    let (device, grant) = material::seed_registration(&module_context).await?;
    let capabilities = vec![w::Capability::InventoryCollectionV1];
    let peer = material::authenticated_agent(&module_context, grant, &device, capabilities.clone())
        .await?;
    let module_certificate = report_certificate(&module_context, &peer, &gateway).await?;
    use rss_mdm_inventory::builtin::{CLIENT_MODULES, MDM_ENROLLMENT};
    use rss_mdm_registration_service::agent::{Binding, RuntimeBinding};
    let profile = rss_mdm_install_support::StorageProfile::Mdm;
    let scope = rss_mdm_registration_service::device::scope_dataset(
        profile,
        module_context.tenant,
        &device,
        "agent.builtin",
        peer.epoch(),
        MDM_ENROLLMENT.as_str(),
    )?;
    let mut tx = command::seed_transaction(&module_context).await?;
    for field in rss_mdm_inventory::builtin::fields()
        .into_iter()
        .filter(|f| [CLIENT_MODULES, MDM_ENROLLMENT].contains(&f.key))
    {
        rss_mdm_inventory_postgres::publish_field_in(&mut tx, module_context.tenant, 0, &field)
            .await?;
    }
    let negotiated = agent::Bindings::new(profile)
        .bind(
            &mut tx,
            Binding {
                profile,
                tenant: module_context.tenant,
                device,
                epoch: peer.epoch(),
                operation: Uuid::new_v4(),
            },
            &rss_mdm_agent_wire::enroll::RuntimeProfile {
                platform: w::TaskPlatform::Windows,
                architecture: w::TaskArchitecture::X86_64,
                execution_context: context(),
                capabilities,
            },
        )
        .await?;
    tx.commit().await?;
    let [frozen] = negotiated.collections.as_slice() else {
        anyhow::bail!("expected one built-in collection")
    };
    let modules = w::Scalar::Object(
        [
            (
                "da".into(),
                w::Scalar::Object([("enabled".into(), w::Scalar::Boolean(false))].into()),
            ),
            (
                "mdm".into(),
                w::Scalar::Object(
                    [
                        ("enabled".into(), w::Scalar::Boolean(true)),
                        ("installed".into(), w::Scalar::Boolean(true)),
                    ]
                    .into(),
                ),
            ),
            ("application".into(), w::Scalar::String("applied".into())),
        ]
        .into(),
    );
    let enrollment_fact = w::FieldValue {
        field: w::FieldKey::parse(MDM_ENROLLMENT.as_str())?,
        value: w::CollectedValue::Value(w::Scalar::String("unenrolled".into())),
    };
    let module_fact = w::FieldValue {
        field: w::FieldKey::parse(CLIENT_MODULES.as_str())?,
        value: w::CollectedValue::Value(modules.clone()),
    };
    let report = w::ReportRequest::new(
        Uuid::new_v4(),
        3,
        now() - 120,
        frozen.clone(),
        w::ReportBody::Snapshot(vec![enrollment_fact.clone(), module_fact]),
    )?;
    let body = report.canonical()?;
    let accepted = send_as(body.clone(), Some(module_certificate.clone())).await?;
    assert_eq!(accepted.0, 202, "{}", String::from_utf8_lossy(&accepted.1));
    assert_eq!(
        send_as(body, Some(module_certificate.clone())).await?,
        accepted
    );
    let enrolled = "this_organization";
    let partial = w::ReportRequest::new(
        Uuid::new_v4(),
        4,
        now() - 120,
        frozen.clone(),
        w::ReportBody::Partial(vec![w::FieldValue {
            field: enrollment_fact.field,
            value: w::CollectedValue::Value(w::Scalar::String(enrolled.into())),
        }]),
    )?;
    assert_eq!(
        send_as(partial.canonical()?, Some(module_certificate.clone()))
            .await?
            .0,
        202
    );

    assert_eq!(poll(id, module_certificate.clone()).await?.0, 404);
    let receipt: w::ReportAck = serde_json::from_slice(&accepted.1)?;
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        loop {
            let mut tx = command::seed_transaction(&module_context).await?;
            let facts = rss_mdm_inventory_postgres::read_in(
                &mut tx,
                module_context.tenant,
                std::slice::from_ref(&scope),
                &[CLIENT_MODULES, MDM_ENROLLMENT],
            )
            .await?;
            tx.rollback().await?;
            if facts.scalars.iter().any(|f| {
                f.field == MDM_ENROLLMENT
                    && matches!(&f.fact.state, State::Known(Scalar::String(v)) if v == enrolled)
            }) && let Some(fact) = facts.scalars.iter().find(|f| f.field == CLIENT_MODULES)
            {
                assert_eq!(fact.fact.evidence.received_at, receipt.received_at);
                assert_eq!(fact.fact.evidence.observed_at, report.observed_at());
                let State::Known(actual) = &fact.fact.state else {
                    anyhow::bail!("expected complete module report")
                };
                assert_eq!(
                    serde_json::to_value(actual)?,
                    serde_json::to_value(&modules)?
                );
                return anyhow::Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await??;
    let mut read = command::seed_transaction(&module_context).await?;
    let channel = rss_mdm_inventory_service::assets::channel::detail_in(
        profile,
        &mut read,
        module_context.tenant,
        device,
        rss_mdm_inventory::ReportSource::AgentBuiltin,
    )
    .await?;
    let rss_mdm_inventory::channel::Observation::Ready(current) = channel else {
        anyhow::bail!("expected projected enrollment after partial report");
    };
    assert_eq!(current.state, enrolled);
    assert_eq!(current.snapshot, partial.report_id());
    // Keep the older snapshot on the first pass and remove all retained runs on the second.
    for removed in [Some(partial.report_id()), None] {
        let n = sqlx::query("DELETE FROM mdm_access.collection_runs WHERE tenant_id=$1::uuid AND device=$2 AND source='agent.builtin' AND ($3::uuid IS NULL OR id=$3)")
            .bind(module_context.tenant.to_string()).bind(device.into_uuid()).bind(removed).execute(&mut *read).await?.rows_affected();
        assert!(n > 0);
        let pruned = rss_mdm_inventory_service::assets::channel::detail_in(
            profile,
            &mut read,
            module_context.tenant,
            device,
            rss_mdm_inventory::ReportSource::AgentBuiltin,
        )
        .await?;
        assert!(
            matches!(pruned,rss_mdm_inventory::channel::Observation::Ready(fact) if fact.snapshot==current.snapshot && fact.received_at==current.received_at && fact.state==current.state)
        );
    }
    read.rollback().await?;
    assert_eq!(
        poll(partial.report_id(), module_certificate.clone())
            .await?
            .0,
        200
    );
    assert!(worker_lifecycle.shutdown().join().await?.is_clean());
    Box::pin(check_module_detail(
        &module_context,
        device,
        &receipt,
        &modules,
    ))
    .await?;

    let mut revoke = command::seed_transaction(&module_context).await?;
    sqlx::query(
        "UPDATE mdm_access.credentials SET state='revoked' WHERE tenant_id=$1::uuid AND id=$2",
    )
    .bind(module_context.tenant.to_string())
    .bind(peer.credential())
    .execute(&mut *revoke)
    .await?;
    revoke.commit().await?;
    assert_eq!(poll(partial.report_id(), module_certificate).await?.0, 401);
    module_context.close().await;
    // A still-valid certificate must not authenticate through either Agent entry after a tenant restore.
    assert!(enrollment.authenticate(&evidence).await.is_ok());
    let origin = gateway.request_origin(
        crate::assembly::registration_installation_t2::support::AGENT_ORIGIN.into(),
    );
    let mut held = h.c.operator.begin().await?;
    let locker:i32=sqlx::query_scalar("SELECT pg_backend_pid() FROM rss_transactional_messaging.tenant_epoch WHERE tenant_id=$1::uuid FOR UPDATE")
        .bind(h.c.tenant.to_string()).fetch_one(&mut *held).await?;
    let cutoff = rss_request_context::Deadline::from_timeout(
        &crate::lifecycle::RuntimeTimer,
        std::time::Duration::from_millis(400),
    )?;
    let (blocked, auth) = tokio::join!(
        h.c.wait_blocked(locker),
        enrollment.authenticate_at_origin(&evidence, &origin, cutoff)
    );
    held.rollback().await?;
    blocked?;
    anyhow::ensure!(
        matches!(
            auth,
            Err(rss_mdm_registration_service::agent::Failure {
                code: rss_mdm_agent_wire::enroll::ErrorCode::ServiceUnavailable,
                ..
            })
        ),
        "a blocked execution fence must not report an epoch conflict"
    );

    assert_eq!(sqlx::query("UPDATE rss_transactional_messaging.tenant_epoch SET epoch=2 WHERE tenant_id=$1::uuid AND epoch=1")
        .bind(h.c.tenant.to_string()).execute(&h.c.operator).await?.rows_affected(),1);
    let deadline = rss_request_context::Deadline::from_timeout(
        &crate::lifecycle::RuntimeTimer,
        std::time::Duration::from_secs(5),
    )?;
    assert!(matches!(
        enrollment
            .authenticate_at_origin(&evidence, &origin, deadline)
            .await,
        Err(rss_mdm_registration_service::agent::Failure {
            source: Some(rss_mdm_registration_service::Error::Conflict),
            ..
        })
    ));
    assert!(matches!(
        enrollment.authenticate(&evidence).await,
        Err(rss_mdm_registration_service::agent::Failure {
            source: Some(rss_mdm_registration_service::Error::Conflict),
            ..
        })
    ));
    assert_eq!(poll(id, evidence.clone()).await?.0, 401);
    assert!(lifecycle.shutdown().join().await?.is_clean());
    // Other tests start installation-wide workers against this same database.
    // Return this fixture's report stream to its original execution after the fence proof.
    assert_eq!(
        sqlx::query("UPDATE rss_transactional_messaging.tenant_epoch SET epoch=1 WHERE tenant_id=$1::uuid AND epoch=2")
            .bind(h.c.tenant.to_string())
            .execute(&h.c.operator)
            .await?
            .rows_affected(),
        1
    );
    h.close().await
}

async fn check_module_detail(
    c: &Context,
    device: rss_mdm_agent_wire::DeviceId,
    receipt: &w::ReportAck,
    modules: &w::Scalar,
) -> anyhow::Result<()> {
    use rss_mdm_authorization_service::{Permission, credential::RequestCredential};
    let reader = c.account(&[Permission::InventoryRead]).await?;
    let other = c.account(&[Permission::AccountWrite]).await?;
    let cookie = |a: &crate::authority_t2_support::Account| -> anyhow::Result<String> {
        let RequestCredential::Cookie(secret) = a.credential()? else {
            anyhow::bail!("expected cookie session")
        };
        Ok(format!("__Host-identity-session={}", secret.expose()))
    };
    let reader = cookie(&reader)?;
    let other = cookie(&other)?;
    let address = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let config =
        crate::host_t2_support::configuration(&c.inputs, &c.profile, address, Uuid::new_v4())
            .await?;
    crate::host_t2_support::run(config, |client, base| async move {
        let url = format!("{base}/api/v1/tenants/{}/devices/{device}/inventory", c.tenant);
        let get = |session: &str| client.get(&url).header("cookie", session).send();
        assert_eq!(get(&other).await?.status(), 403);
        let data = get(&reader).await?.error_for_status()?.json::<Value>().await?;
        let detail = &data["asset"];
        assert_eq!(detail["moduleObservationStale"], false);
        let field = &detail["device"]["fields"]["channel.client.modules"];
        assert_eq!(field["state"]["value"], serde_json::to_value(modules)?);
        assert_eq!(field["sources"][0]["evidence"]["receivedAt"], receipt.received_at);

        let mut tx = command::seed_transaction(c).await?;
        let changed = sqlx::query(
            "UPDATE mdm.inventory SET state='unknown_native',value=NULL,received_at=$3 WHERE tenant_id=$1::uuid AND registration=$2 AND field='channel.client.modules'"
        ).bind(c.tenant.to_string()).bind(device.into_uuid()).bind(receipt.received_at-901).execute(&mut *tx).await?;
        assert_eq!(changed.rows_affected(),1);
        tx.commit().await?;
        let stale = get(&reader).await?.error_for_status()?.json::<Value>().await?;
        assert_eq!(stale["asset"]["moduleObservationStale"], true);

        let mut tx = command::seed_transaction(c).await?;
        sqlx::query(
            "UPDATE mdm.inventory SET state='deleted',value=NULL WHERE tenant_id=$1::uuid AND registration=$2 AND field='channel.client.modules'"
        ).bind(c.tenant.to_string()).bind(device.into_uuid()).execute(&mut *tx).await?;
        tx.commit().await?;
        let unknown = get(&reader).await?.error_for_status()?.json::<Value>().await?;
        assert!(unknown["asset"]["moduleObservationStale"].is_null());
        Ok(())
    }).await
}

async fn report_certificate(
    c: &Context,
    p: &rss_mdm_registration_service::DevicePrincipal,
    gateway: &rss_mdm_certificate::GatewayConnection,
) -> anyhow::Result<rss_mdm_certificate::ClientCertificateEvidence> {
    let certificate: String = sqlx::query_scalar("SELECT certificate_chain->>0 FROM mdm_access.certificate_issuances WHERE tenant_id=$1::uuid AND credential=$2")
        .bind(c.tenant.to_string()).bind(p.credential()).fetch_one(&c.operator).await?;
    Ok(gateway.client_certificate(&format!(
        "-----BEGIN CERTIFICATE-----\n{certificate}\n-----END CERTIFICATE-----\n"
    ))?)
}
