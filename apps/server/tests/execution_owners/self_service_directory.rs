//! The real Agent HTTP handler authenticates the current certificate before bounded qualification.
use super::*;
use rss_mdm_agent_channel as agent;
use tower::ServiceExt;
async fn publish(c: &Context, ids: &[Uuid], visible: &[Uuid]) -> Result<()> {
    let mut tx = command::seed_transaction(c).await?;
    for &id in ids {
        let name = if visible.contains(&id) {
            "Directory Install"
        } else {
            "Sentinel"
        };
        sqlx::query("UPDATE mdm_policy.policies SET definition=jsonb_set(definition,'{selfService}',$3) WHERE tenant_id=$1::uuid AND id=$2").bind(c.tenant.to_string()).bind(id)
            .bind(json!({"access":{"kind":"device"},"published":true,"allowAi":false,"riskLevel":2,"presentation":{"displayName":name,"category":"Tools","description":"","prerequisites":"","sideEffects":"","keywords":[]}})).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}
#[tokio::test]
#[ignore = "T2: authenticated Agent HTTP directory derives the real public row and preserves eligibility/paging"]
#[expect(
    clippy::disallowed_methods,
    reason = "The real Agent HTTP boundary receives its host monotonic clock"
)]
async fn authenticated_self_service_filters_typed_fields_and_business_search() -> Result<()> {
    let h = Harness::open_in("residual_reads").await?;
    let (policy, _) = h.policy("directory-self-service").await?;
    let (sentinel, _) = h.policy("directory-sentinel").await?;
    let mut ids = vec![policy, sentinel];
    for n in 0..7 {
        ids.push(h.policy(&format!("catalog-{n}")).await?.0);
    }
    ids.sort_unstable();
    // Matches on both sides of seven empty pages exercise continuation across sort ties.
    let policy = *ids.last().unwrap();
    publish(&h.c, &ids, &[ids[0], policy]).await?;
    let announcement = w::TaskClaimRequest::new(
        Uuid::new_v4(),
        vec![w::ExecutorProfile::PowerShell7],
        context(),
    )?;
    assert!(
        h.delivery
            .claim(&h.p, &announcement, &request(&h.c))
            .await?
            .task()
            .is_none()
    );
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
    let tasks = Arc::new(crate::assembly::agent_tasks::AgentTasks {
        access: h.a.access_execution.service.clone(),
        credentials: vec![],
        software: h.a.software.service.clone(),
        registration: h.a.registration.enrollment.clone(),
        content: None,
        requests: h.a.self_service.clone(),
        device_control: h.a.service.clone(),
        scripts: h.a.scripts.clone(),
        collections: h.a.collections.clone(),
    });
    let delivery = Arc::new(agent::delivery::Delivery {
        runtime: resources.storage.runtime.clone(),

        audit: h.audit.clone(),
        signing: resources.signing.clone(),
        tasks: tasks.clone(),
        content: None,
    });
    let state = Arc::new(agent::TaskState {
        access: Arc::new(h.c.database.agent_store()),
        enrollment,
        delivery,
        self_service: tasks.clone(),
        installation: tasks,
        task_trust: Arc::new(material::service(&h.c, resources.protection.clone())?),
        identity: resources.sessions.clone(),
        authorization: h.c.access(),
    });
    let envelope = agent::boundary::Envelope {
        request_budget: rss_axum::RequestBudget::new(std::time::Duration::from_secs(8)).unwrap(),
        profile: rss_mdm_install_support::StorageProfile::Mdm,

        buffered_bytes: Arc::new(tokio::sync::Semaphore::new(128 * 1024 * 1024)),
        host: "mdm.example.test".into(),
        clock: Arc::new(crate::Monotonic(std::time::Instant::now)),
        audit_store: h.audit.clone(),
    };
    let mut lifecycle = rss_runtime::ShutdownStack::try_new(
        rss_runtime::TotalDrainBudget::new(std::time::Duration::from_secs(15))?,
        Arc::new(crate::lifecycle::RuntimeTimer),
    )?;
    let (control, gate) = lifecycle
        .startup()?
        .commit()
        .finish_with_admission("self-service-directory", std::time::Duration::from_secs(10));
    control.open()?;
    let router =
        agent::task_router::<crate::assembly::agent_tasks::SelfServiceQuery>(state, envelope)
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
    let trust:Value=sqlx::query_scalar("SELECT body FROM mdm_task_signing.versions WHERE tenant_id=$1::uuid AND usage='agent_task' AND revision=1").bind(h.c.tenant.to_string()).fetch_one(&h.c.operator).await?;
    let (other, _, _, _) = Harness::endpoint(&h.c, &serde_json::from_value(trust)?, &[]).await?;
    h.delivery
        .claim(&other, &announcement, &request(&h.c))
        .await?;
    let foreign = Harness::open_in("residual_reads").await?;
    crate::assembly::registration_installation_t2::support::publish_agent_trust(
        &foreign.c,
        n.trust.clone(),
    )
    .await?;
    let (foreign_id, _) = foreign.policy("foreign-catalog").await?;
    publish(&foreign.c, &[foreign_id], &[foreign_id]).await?;
    foreign
        .delivery
        .claim(&foreign.p, &announcement, &request(&foreign.c))
        .await?;
    let cert = |c: &Context, principal: &rss_mdm_registration_service::DevicePrincipal| {
        let db = c.operator.clone();
        let tenant = c.tenant.to_string();
        let credential = principal.credential();
        let gateway = &gateway;
        async move {
            let der: String = sqlx::query_scalar("SELECT certificate_chain->>0 FROM mdm_access.certificate_issuances WHERE tenant_id=$1::uuid AND credential=$2")
                .bind(tenant).bind(credential).fetch_one(&db).await?;
            Ok::<_, anyhow::Error>(gateway.client_certificate(&format!(
                "-----BEGIN CERTIFICATE-----\n{der}\n-----END CERTIFICATE-----\n"
            ))?)
        }
    };
    let evidence = cert(&h.c, &h.p).await?;
    let other_evidence = cert(&h.c, &other).await?;
    let foreign_evidence = cert(&foreign.c, &foreign.p).await?;
    for fields in [None, Some("policyId,capability")] {
        let mut q = url::form_urlencoded::Serializer::new(String::new());
        q.append_pair("source", "human").append_pair(
            "filter",
            &format!(
                "policyId=={policy};displayName=='Directory Install';capability.objectType==policy"
            ),
        );
        if let Some(fields) = fields {
            q.append_pair("fields", fields);
        }
        let response = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!("/self-service?{}", q.finish()))
                    .header("host", "mdm.example.test")
                    .extension(evidence.clone())
                    .body(axum::body::Body::empty())?,
            )
            .await?;
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
        let page: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(status, 200, "{page}");
        assert_eq!(page["items"].as_array().unwrap().len(), 1);
        assert_eq!(page["items"][0]["policyId"], policy.to_string());
        if fields.is_some() {
            assert!(page["items"][0].get("task").is_none());
        }
    }
    let fetch = |evidence: &rss_mdm_certificate::ClientCertificateEvidence,
                 source: &str,
                 filter: &str,
                 cursor: Option<&str>| {
        let mut q = url::form_urlencoded::Serializer::new(String::new());
        q.extend_pairs([
            ("source", source),
            ("filter", filter),
            ("sort", "policyRevision,policyId"),
            ("fields", "policyId"),
            ("limit", "1"),
        ]);
        if let Some(token) = cursor {
            q.append_pair("cursor", token);
        }
        let uri = format!("/self-service?{}", q.finish());
        let router = router.clone();
        let evidence = evidence.clone();
        async move {
            let response = router
                .oneshot(
                    axum::http::Request::builder()
                        .uri(uri)
                        .header("host", "mdm.example.test")
                        .extension(evidence)
                        .body(axum::body::Body::empty())?,
                )
                .await?;
            let status = response.status();
            let body: Value = serde_json::from_slice(
                &axum::body::to_bytes(response.into_body(), 1024 * 1024).await?,
            )?;
            Ok::<_, anyhow::Error>((status, body))
        }
    };
    for (source, eligible) in [("human", true), ("ai", false)] {
        let absent = Uuid::new_v4();
        let filter = format!(
            "policyId=ge={};(policyId=={absent},displayName=='Directory Install')",
            ids[0]
        );
        let mut cursor = None::<String>;
        let mut found = Vec::new();
        for n in 0..ids.len() {
            let input = cursor.as_deref();
            let ((status, page), reads) = super::super::read_cost::measure(
                &h.c,
                "self_service",
                &format!("{source}-{n}"),
                fetch(&evidence, source, &filter, input),
            )
            .await?;
            assert_eq!(status, 200, "{page}");
            assert_eq!(
                reads["self_service.candidates"][0],
                if n + 1 == ids.len() { 1 } else { 2 }
            );
            assert_eq!(reads["policy.routing"][0], 1);
            assert_eq!(reads["policy.snapshot"][0], if eligible { 2 } else { 1 });
            let items = page["items"].as_array().unwrap();
            assert_eq!(
                items.len(),
                usize::from(eligible && (n == 0 || n + 1 == ids.len()))
            );
            found.extend(
                items
                    .iter()
                    .filter_map(|v| v["policyId"].as_str().map(str::to_owned)),
            );
            if n == 1 {
                for other in [&other_evidence, &foreign_evidence] {
                    assert_eq!(fetch(other, source, &filter, input).await?.0, 409);
                }
                let (_, again) = fetch(&evidence, source, &filter, input).await?;
                assert_eq!(again["items"], page["items"]);
                assert_eq!(again["nextCursor"], page["nextCursor"]);
                assert_eq!(
                    fetch(
                        &evidence,
                        if eligible { "ai" } else { "human" },
                        &filter,
                        input
                    )
                    .await?
                    .0,
                    409
                );
            }
            cursor = page["nextCursor"].as_str().map(str::to_owned);
            assert_eq!(cursor.is_some(), n + 1 < ids.len());
        }
        assert_eq!(
            found,
            if eligible {
                vec![ids[0].to_string(), policy.to_string()]
            } else {
                vec![]
            }
        );
    }
    for (principal, expected) in [
        (&other_evidence, vec![]),
        (&foreign_evidence, vec![foreign_id.to_string()]),
    ] {
        let mut cursor = None::<String>;
        let mut found = Vec::new();
        for _ in 0..=ids.len() {
            let (status, page) = fetch(
                principal,
                "human",
                "displayName=='Directory Install'",
                cursor.as_deref(),
            )
            .await?;
            assert_eq!(status, 200, "{page}");
            found.extend(
                page["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v["policyId"].as_str().unwrap().to_owned()),
            );
            cursor = page["nextCursor"].as_str().map(str::to_owned);
            if cursor.is_none() {
                break;
            }
        }
        assert!(cursor.is_none());
        assert_eq!(found, expected);
    }
    foreign.close().await?;
    let response = router
        .oneshot(
            axum::http::Request::builder()
                .uri("/self-service?source=human")
                .header("host", "mdm.example.test")
                .body(axum::body::Body::empty())?,
        )
        .await?;
    assert_eq!(response.status(), 401);
    assert!(lifecycle.shutdown().join().await?.is_clean());
    h.close().await
}
