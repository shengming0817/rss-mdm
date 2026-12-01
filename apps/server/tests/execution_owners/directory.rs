//! A real aggregate read retains native ownership through the production collection response.
mod budget;
use super::*;
use axum::response::IntoResponse;
use rss_mdm_authorization_service::Permission;
use rss_mdm_management_http::operation_reads::{Reads, SCHEMA};
use rss_mdm_query::cursor::CursorCodec;

#[tokio::test]
#[ignore = "T2: real browser listeners bind the operation directory and Policy history to the same original run"]
async fn mounted_directory_links_to_policy_history() -> Result<()> {
    use rss_mdm_authorization_service::credential::RequestCredential;
    let h = Harness::open_in("operations_http_host").await?;
    let prepared = async {
        let (policy, version) = h.policy("mounted-history").await?;
        let run = h.run(version, "mounted-history", now() + 300).await?;
        let account =
            h.c.account(&[Permission::OperationRead, Permission::PolicyRead])
                .await?;
        let RequestCredential::Cookie(secret) = account.credential()? else {
            anyhow::bail!("expected a browser session");
        };
        let address = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        let config = crate::host_t2_support::configuration(
            &h.c.inputs,
            &h.c.profile,
            address,
            Uuid::new_v4(),
        )
        .await?;
        Ok::<_, anyhow::Error>((
            config,
            h.c.tenant,
            policy,
            run,
            format!("__Host-identity-session={}", secret.expose()),
        ))
    }
    .await;
    h.close().await?;
    let (config, tenant, policy, run, cookie) = prepared?;
    crate::host_t2_support::run(config, |client, base| async move {
        let prefix = format!("/api/v1/tenants/{tenant}");
        let get = |path: &str| {
            client
                .get(format!("{base}{path}"))
                .header("cookie", &cookie)
        };
        let directory: Value = get(&format!("{prefix}/operations"))
            .query(&[("filter", format!("id=={run}"))])
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let rows = directory["items"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], run.to_string());
        let history_path = format!("{prefix}/policies/{policy}/runs");
        let detail_path = rows[0]["detailUrl"].as_str().unwrap();
        assert_eq!(detail_path, format!("{history_path}/{run}"));
        let history: Value = get(&history_path)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert!(
            history["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["taskId"] == run.to_string())
        );
        let detail: Value = get(detail_path)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert_eq!(detail["taskId"], run.to_string());
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "T2: real native directory reads preserve nested owners and match the mounted HTTP schema"]
async fn native_directory_serializes_the_actual_owner_and_respects_projection() -> Result<()> {
    let mut h = Harness::open().await?;
    let result = async {
        let native = super::retirement::native_controls(&mut h, 1).await?;
        let account = h.c.account(&[Permission::OperationRead]).await?;
        let proof = Arc::new(h.c.authenticate(&account).await?);
        let operations = crate::assembly::operation_reads::Operations {
            budgets: Default::default(),
            apple: Arc::new(rss_mdm_apple_channel::flow_store::Store {
                protection: h.a.resources.protection.clone(),
            }),
            snapshot: h.a.snapshot.clone(),
            configuration: h.a.configuration.clone(),
            software: h.a.software.queries.clone(),
            device_control: h.a.device_queries.clone(),
            registration: h.a.registration.native.clone(),
            recovery: None,
        };
        let locator = rss_mdm_management_http::operation_diagnostics::LocatorQuery {
            device: Some(native.device),
            ..Default::default()
        };
        let result = operations
            .diagnostic(
                &h.c.read_auth(proof.clone()),
                rss_mdm_audit_integration::operation::OperationOwner::DeviceControl,
                Uuid::from_u128(1),
                &locator,
            )
            .await?;
        assert_eq!(result.original.unwrap().executions, [Uuid::from_u128(1)]);
        assert!(matches!(
            result.execution?,
            Some(rss_mdm_management_http::operation_reads::Evidence::Native { .. })
        ));
        let other = operations
            .diagnostic(
                &h.c.read_auth(proof.clone()),
                rss_mdm_audit_integration::operation::OperationOwner::SoftwareDeployment,
                Uuid::from_u128(1),
                &locator,
            )
            .await?;
        assert!(
            other.original.is_none() && other.execution?.is_none(),
            "another owner cannot claim the same UUID"
        );
        let codec = CursorCodec::new(&[7; 32])?;
        let document = crate::http_contract_document().map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let endpoint = document["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["method"] == "GET" && e["path"] == "/api/v1/tenants/{tenant}/operations")
            .unwrap();
        let response = endpoint["responses"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["status"] == 200)
            .unwrap();
        let schema = response["body"]["schema"]["schemaId"].as_str().unwrap();
        let validator = jsonschema::validator_for(&document["schemas"][schema])?;

        for fields in [None, Some("id,kind,device")] {
            let mut parameters = url::form_urlencoded::Serializer::new(String::new());
            parameters.append_pair("filter", &format!("device=={}", native.device));
            if let Some(fields) = fields {
                parameters.append_pair("fields", fields);
            }
            let query = SCHEMA.parse(&parameters.finish())?;
            let request = h.c.read_auth(Arc::new(h.c.authenticate(&account).await?));
            let audit = h.c.request(&proof)?;
            let mut fence = h.c.operator.begin().await?;
            rss_mdm_authorization_service::lock_on(
                rss_mdm_install_support::StorageProfile::Mdm,
                &mut fence,
                proof.tenant_id(),
                proof.instance_id(),
            )
            .await?;
            let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *fence)
                .await?;
            let read = operations.directory(&request, &query, &codec, &audit);
            let write = async {
                h.c.wait_blocked(pid).await?;
                crate::planning_t2_support::endpoint(&h.c).await?;
                fence.rollback().await?;
                Ok::<_, anyhow::Error>(())
            };
            let (page, ()) =
                tokio::try_join!(async { Ok::<_, anyhow::Error>(read.await?) }, write)?;
            assert_eq!(page.items.len(), 1);
            let response =
                rss_mdm_http_contract::CollectionResponse(axum::Json(page)).into_response();
            assert_eq!(response.status(), axum::http::StatusCode::OK);
            let bytes = axum::body::to_bytes(response.into_body(), 65536).await?;
            let value: Value = serde_json::from_slice(&bytes)?;
            validator
                .validate(&value)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            let row = &value["items"][0];
            assert_eq!(row["id"], Uuid::from_u128(1).to_string());
            if fields.is_none() {
                assert_eq!(row["evidence"]["owner"], "native");
                assert_eq!(row["evidence"]["detail"]["owner"], "device");
                assert_eq!(row["evidence"]["detail"]["operationId"], row["id"]);
            } else {
                assert!(row.get("evidence").is_none());
            }
        }
        Ok(())
    }
    .await;
    h.close().await?;
    result
}

#[tokio::test]
#[ignore = "T2: production HTTP directory includes Script and both Collection channels with matching statistics and authorization"]
async fn recurring_owners_share_http_pagination_statistics_and_redacted_evidence() -> Result<()> {
    use tower::ServiceExt;
    let h = Harness::open().await?;
    let result=async {
        let (policy,version)=h.policy("directory-script").await?;
        let script=h.run(version,"directory-script",now()+300).await?;
        let (definition,frozen,_)=super::mixed::agent(&h)?;
        let collection_policy=Uuid::new_v4();
        let collection_version=super::mixed::publish(&h,collection_policy,1,definition,frozen).await?;
        let collection=super::mixed::run(&h,collection_version,now()).await?;
        let (native_policy,native,native_object)=super::retirement::native(&h,Some("timeout")).await?;
        let mut tx=command::seed_transaction(&h.c).await?;
        sqlx::query("UPDATE mdm_script.runs SET state=jsonb_set(jsonb_set(state,'{execution}','\"unknown\"'),'{startedAt}',to_jsonb($3::bigint)) WHERE tenant_id=$1::uuid AND id=$2").bind(h.c.tenant.to_string()).bind(script).bind(now()).execute(&mut *tx).await?;
        tx.commit().await?;
        let account=h.c.account(&[Permission::OperationRead,Permission::PolicyRead,Permission::InventoryRead]).await?;
        let proof=Arc::new(h.c.authenticate(&account).await?);
        let operations=Arc::new(crate::assembly::operation_reads::Operations {
            budgets: Default::default(),
            apple:Arc::new(rss_mdm_apple_channel::flow_store::Store{protection:h.a.resources.protection.clone()}),
            snapshot: h.a.snapshot.clone(), configuration: h.a.configuration.clone(), software: h.a.software.queries.clone(), device_control: h.a.device_queries.clone(),registration:h.a.registration.native.clone(),recovery:None,
        });
        for (owner,id,device) in [(rss_mdm_audit_integration::operation::OperationOwner::Script,script,h.p.device()),(rss_mdm_audit_integration::operation::OperationOwner::CollectionExecution,collection,h.p.device()),(rss_mdm_audit_integration::operation::OperationOwner::CollectionExecution,native,&native_object.members[0].device)] {
            let locator=rss_mdm_management_http::operation_diagnostics::LocatorQuery{device:Some(*device),..Default::default()};
            let result=operations.diagnostic(&h.c.read_auth(proof.clone()),owner,id,&locator).await?;
            assert_eq!(result.original.unwrap().accepted,Some(true));
            let evidence=serde_json::to_value(result.execution?.unwrap())?;
            assert_eq!(evidence["owner"],if owner==rss_mdm_audit_integration::operation::OperationOwner::Script{"script"}else{"collection"});
            assert!(!evidence.to_string().contains("stdout"));
            let wrong=rss_mdm_management_http::operation_diagnostics::LocatorQuery{device:Some(rss_mdm_agent_wire::DeviceId::new_v4()),..Default::default()};
            let missing=operations.diagnostic(&h.c.read_auth(proof.clone()),owner,id,&wrong).await?;
            assert!(missing.original.is_none() && missing.execution?.is_none());
        }
        // A damaged execution projection must not discard independently confirmed admission.
        let mut tx=command::seed_transaction(&h.c).await?;
        sqlx::query("UPDATE mdm_script.runs SET result=$3 WHERE tenant_id=$1::uuid AND id=$2")
            .bind(h.c.tenant.to_string()).bind(script).bind(json!({"private":"must-not-escape"})).execute(&mut *tx).await?;
        tx.commit().await?;
        let result=operations.diagnostic(&h.c.read_auth(proof.clone()),rss_mdm_audit_integration::operation::OperationOwner::Script,script,&rss_mdm_management_http::operation_diagnostics::LocatorQuery{device:Some(*h.p.device()),..Default::default()}).await?;
        assert_eq!(result.original.unwrap().accepted,Some(true));
        assert!(matches!(result.execution,Err(rss_mdm_management_http::Error::Unavailable(_))));
        let mut tx=command::seed_transaction(&h.c).await?;
        sqlx::query("UPDATE mdm_script.runs SET result=NULL WHERE tenant_id=$1::uuid AND id=$2").bind(h.c.tenant.to_string()).bind(script).execute(&mut *tx).await?;
        tx.commit().await?;
        let cursor = CursorCodec::new(&[8; 32])?;
        let operations_router = rss_mdm_management_http::operation_reads::http::read_routes()
            .with_state::<()>(operations.clone())
            .layer(axum::Extension(cursor.clone())).into_axum();
        let policy_router = rss_mdm_management_http::policy_task_reads::http::routes(Some(cursor))
            .with_state::<()>(h.a.policy_task_reads.clone()).into_axum();
        let router = operations_router.merge(policy_router)
            .layer(axum::Extension(h.c.read_auth(proof.clone())))
            .layer(axum::Extension(h.c.request(&proof)?));
        let router = axum::Router::new().nest("/api/v1/tenants/{tenant}", router);
        // Exercise the real mounted handlers and HTTP encoders over loopback transport.
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address=listener.local_addr()?;
        let (stop,stopped)=tokio::sync::oneshot::channel::<()>();
        let server=tokio::spawn(async move {
            axum::serve(listener,router).with_graceful_shutdown(async{let _=stopped.await;}).await
        });
        let http=async {
            let client=reqwest::Client::builder().timeout(std::time::Duration::from_secs(6)).build()?;
            let base=format!("http://{address}/api/v1/tenants/{}", h.c.tenant);
            let mut cursor=None::<String>;
            let mut ids=std::collections::BTreeSet::new();
            loop {
                let mut query=vec![("limit".to_owned(),"1".into())];
                if let Some(c)=&cursor{query.push(("cursor".into(),c.clone()));}
                let response=client.get(format!("{base}/operations")).query(&query).send().await?;
                assert_eq!(response.status(),reqwest::StatusCode::OK);
                let value:Value=response.json().await?;
                let rows=value["items"].as_array().unwrap();
                assert_eq!(rows.len(),1);
                let row=&rows[0];
                let id=Uuid::parse_str(row["id"].as_str().unwrap())?;
                assert!(ids.insert(id));
                let owner=if id==script{"script"}else{"collection"};
                assert_eq!(row["evidence"]["owner"],owner);
                assert_eq!(row["kind"],"action_run");
                assert!(row["evidence"].get("native").is_none());
                if id==native{assert_eq!(row["status"],"expired");assert_eq!(row["evidence"]["report"]["reason"],"timeout");}
                let policy=if id==script{policy}else if id==collection{collection_policy}else{native_policy};
                assert_eq!(row["detailUrl"],format!("/api/v1/tenants/{}/policies/{policy}/runs/{id}", h.c.tenant));
                cursor=value["nextCursor"].as_str().map(str::to_owned);
                if cursor.is_none(){break;}
                assert!(ids.len()<4);
            }
            assert_eq!(ids,[script,collection,native].into());
            for (filter,count,unknown) in [
                (String::new(),3,1),
                (format!("device=={}",h.p.device()),2,1),
                (format!("policy=={policy}"),1,1),
                ("status==unknown".into(),1,1),
                ("status==expired".into(),1,0),
            ] {
                let query=if filter.is_empty(){vec![]}else{vec![("filter",filter.as_str())]};
                let page:Value=client.get(format!("{base}/operations")).query(&query).send().await?.error_for_status()?.json().await?;
                let stats:Value=client.get(format!("{base}/operations/statistics")).query(&query).send().await?.error_for_status()?.json().await?;
                assert_eq!(page["items"].as_array().unwrap().len(),count);
                assert_eq!(stats["statistics"]["total"],count);
                assert_eq!(stats["statistics"]["actionRuns"],count);
                assert_eq!(stats["statistics"]["unknown"],unknown);
            }
            let history_url = format!("{base}/policies/{policy}/runs");
            let history: Value = client.get(&history_url).send().await?.error_for_status()?.json().await?;
            let items = history["items"].as_array().unwrap();
            assert_eq!(items.len(), 1);
            assert_eq!(items[0]["taskId"], script.to_string());
            // Raw Agent collection evidence requires additional permission.
            let raw = client.get(format!("{base}/policies/{collection_policy}/runs/{collection}")).send().await?;
            assert_eq!(raw.status(), reqwest::StatusCode::FORBIDDEN);
            let detail: Value = client.get(format!("{base}/policies/{native_policy}/runs/{native}"))
                .send().await?.error_for_status()?.json().await?;
            assert_eq!(detail["kind"], "collection");
            let rule=rss_mdm_authorization_service::Rule{subject:rss_mdm_authorization_service::Subject::User{user:account.user.clone()},grants:vec![
                rss_mdm_authorization_service::Grant{operation:Permission::PolicyRead,scope:rss_mdm_authorization_service::Scope::Tenant},
                rss_mdm_authorization_service::Grant{operation:Permission::OperationRead,scope:rss_mdm_authorization_service::Scope::Device{id:*h.p.device()}},
            ]};
            sqlx::query("UPDATE mdm_access.authorization_rules SET document=$3,revision=revision+1 WHERE tenant_id=$1::uuid AND id=$2").bind(h.c.tenant.to_string()).bind(account.rule).bind(serde_json::to_value(rule)?).execute(&h.c.operator).await?;
            let page:Value=client.get(format!("{base}/operations")).send().await?.error_for_status()?.json().await?;
            assert_eq!(page["items"].as_array().unwrap().len(),2);
            assert!(page["items"].as_array().unwrap().iter().all(|v|v["device"]==h.p.device().to_string()));
            let stats:Value=client.get(format!("{base}/operations/statistics")).send().await?.error_for_status()?.json().await?;
            assert_eq!(stats["statistics"]["total"],2);
            assert_eq!(client.get(&history_url).send().await?.status(), reqwest::StatusCode::FORBIDDEN);
            Ok::<(),anyhow::Error>(())
        }.await;
        let _=stop.send(());
        tokio::time::timeout(std::time::Duration::from_secs(10),server).await???;
        http?;
        // A verified identity lacking OperationRead is rejected by the same production handler.
        let denied=h.c.account(&[Permission::PolicyRead]).await?;
        let denied=Arc::new(h.c.authenticate(&denied).await?);
        let router=rss_mdm_management_http::operation_reads::http::read_routes().with_state::<()>(operations)
            .layer(axum::Extension(CursorCodec::new(&[8;32])?))
            .layer(axum::Extension(h.c.read_auth(denied.clone())))
            .layer(axum::Extension(h.c.request(&denied)?)).into_axum();
        let router = axum::Router::new().nest("/api/v1/tenants/{tenant}", router);
        let wrong_binding = CursorCodec::new(&[8;32])?.encode("different authority", &rss_mdm_query::directory::Position(vec![json!(script), json!("action_run")]))?;
        for suffix in [String::new(), format!("?cursor={}",wrong_binding.as_str())] {
            let response=router.clone().oneshot(axum::http::Request::builder().uri(format!("/api/v1/tenants/{}/operations{suffix}", h.c.tenant)).body(axum::body::Body::empty())?).await?;
            assert_eq!(response.status(),axum::http::StatusCode::FORBIDDEN);
        }
        Ok(())
    }.await;
    h.close().await?;
    result
}

#[tokio::test]
#[ignore = "T2: PostgreSQL directory CASE and the native report owner share the exact terminal truth table"]
async fn native_report_sql_matches_the_owner_terminal_projection() -> Result<()> {
    let h = Harness::open().await?;
    let result=async {
        use rss_mdm_inventory_service::collection::execution::{model,queries};
        for (sealed,reason,result) in [(false,"timeout","failed"),(true,"complete","failed"),(true,"complete","snapshot"),(true,"complete","partial"),(true,"timeout","failed"),(true,"revoked","partial")] {
            let sql=format!("SELECT {} FROM (SELECT $1::bigint AS sealed_at,$2::text AS reason,$3::text AS result) report CROSS JOIN (SELECT 'sent'::text AS native_delivery) r",queries::NATIVE_STATUS_SQL);
            let actual:String=sqlx::QueryBuilder::<sqlx::Postgres>::new(sql).build_query_scalar().bind(sealed.then_some(1i64)).bind(reason).bind(result).fetch_one(&h.c.operator).await?;
            assert_eq!(actual,model::native_terminal_status(sealed,reason,result).unwrap_or("sent"));
        }
        Ok(())
    }.await;
    h.close().await?;
    result
}

#[tokio::test]
#[ignore = "T2: controlled concurrent writes cannot mix an execution snapshot; Identity revocation rejects delivery"]
async fn request_snapshot_is_stable_and_revalidates_identity() -> Result<()> {
    let h = Harness::open().await?;
    let result = async {
        let account = h.c.account(&[Permission::OperationRead]).await?;
        let request = h.c.read_auth(Arc::new(h.c.authenticate(&account).await?));
        let tenant = h.c.tenant.to_string();
        let (observed, wait_observed) = tokio::sync::oneshot::channel();
        let (committed, wait_committed) = tokio::sync::oneshot::channel();
        let writer = async {
            wait_observed.await?;
            crate::planning_t2_support::endpoint(&h.c).await?;
            committed.send(()).unwrap();
            Ok::<_, anyhow::Error>(())
        };
        let reader = h.a.snapshot.read(
            &request,
            (tenant.clone(), Some(observed), Some(wait_committed)),
            |state, c, _, _| {
                Box::pin(async move {
                    let before: i64 = sqlx::query_scalar(
                        "SELECT count(*) FROM mdm_access.devices WHERE tenant_id=$1::uuid",
                    )
                    .bind(&state.0)
                    .fetch_one(&mut *c)
                    .await
                    .map_err(crate::assembly::query_snapshot::sql)?;
                    state.1.take().unwrap().send(()).unwrap();
                    state.2.take().unwrap().await.unwrap();
                    let after: i64 = sqlx::query_scalar(
                        "SELECT count(*) FROM mdm_access.devices WHERE tenant_id=$1::uuid",
                    )
                    .bind(&state.0)
                    .fetch_one(&mut *c)
                    .await
                    .map_err(crate::assembly::query_snapshot::sql)?;
                    assert_eq!(before, after);
                    Ok(before)
                })
            },
        );
        let (before, ()) =
            tokio::try_join!(async { Ok::<_, anyhow::Error>(reader.await?) }, writer)?;
        let after: i64 =
            sqlx::query_scalar("SELECT count(*) FROM mdm_access.devices WHERE tenant_id=$1::uuid")
                .bind(&tenant)
                .fetch_one(&h.c.operator)
                .await?;
        assert_eq!(after, before + 1);
        let rss_mdm_authorization_service::credential::RequestCredential::Cookie(secret) =
            account.credential()?
        else {
            unreachable!()
        };
        let session =
            h.c.authority
                .inspect_session(h.c.execution(), secret, request.cutoff())
                .await?;
        let mut revoked = false;
        let rejected =
            h.a.snapshot
                .read(
                    &request,
                    (&h.c.authority, Some(session), &mut revoked),
                    |state, _, _, _| {
                        Box::pin(async move {
                            state
                            .0
                            .revoke_current_session(
                                state.1.take().unwrap(),
                                rss_request_context::Deadline::from_timeout(
                                    &rss_mdm_audit_integration::budget::RuntimeTimer,
                                    std::time::Duration::from_secs(3),
                                )
                                .expect("bounded fixture deadline"),
                            )
                            .await
                            .expect(
                                "Identity revocation must commit before testing the response tail",
                            );
                            *state.2 = true;
                            Ok(())
                        })
                    },
                )
                .await;
        assert!(
            revoked,
            "the failure must occur after the callback committed revocation"
        );
        assert!(matches!(
            rejected,
            Err(rss_mdm_management_http::Error::Unauthorized)
        ));
        Ok(())
    }
    .await;
    h.close().await?;
    result
}

#[tokio::test]
#[ignore = "T2: raw directory and detail consume actual access/command roles and the same Inventory snapshot"]
async fn raw_devices_use_authorized_presence_and_detail_connections() -> Result<()> {
    use rss_mdm_management_http::enrollment::directory as http;
    use tower::ServiceExt;
    let h = Harness::open().await?;
    let result = async {
        let endpoint = crate::planning_t2_support::endpoint(&h.c).await?;
        let device = endpoint.members[0].device;
        let manual = crate::planning_t2_support::endpoint(&h.c).await?.members[0].device;
        let empty = crate::planning_t2_support::endpoint(&h.c).await?.members[0].device;
        let mut seed = command::seed_transaction(&h.c).await?;
        let field = rss_mdm_inventory::FieldKey::parse("custom.query_presence")?;
        let definition_field:rss_mdm_inventory::FieldDefinition=serde_json::from_value(json!({"key":field,"version":1,"valueType":{"kind":"string","maxLength":256,"allowEmpty":false},"nullable":true,"manual":true,"sources":{"mdm.windows":0,"manual":0},"platforms":["windows","macos"],"sensitivity":"standard","unit":null,"searchable":true,"itemKey":null}))?;
        assert!(rss_mdm_inventory_postgres::publish_field_in(&mut seed,h.c.tenant,0,&definition_field).await?);
        let definition = rss_mdm_inventory::CollectionDefinition::new("presence", "1", rss_mdm_inventory::Source::MdmWindows, vec![rss_mdm_inventory::CollectionField{definition:definition_field,scope:rss_mdm_inventory::CollectionScope::Device}])?;
        rss_mdm_inventory_postgres::register_collection_in(&mut seed,h.c.tenant,&definition).await?;
        let registration = &endpoint.members[0].device;
        let epoch:Uuid=sqlx::query_scalar("SELECT epoch FROM mdm_access.report_sources WHERE tenant_id = CAST($1 AS uuid) AND device = $2 AND source = 'mdm.windows'").bind(h.c.tenant.to_string()).bind(registration.into_uuid()).fetch_one(&mut *seed).await?;
        let scope=rss_mdm_registration_service::device::scope_dataset(rss_mdm_install_support::StorageProfile::Mdm,h.c.tenant,registration,"mdm.windows",epoch,"presence")?.encode()?;
        let projection=rss_mdm_inventory_postgres::projection_scope(h.c.tenant);
        sqlx::query("INSERT INTO mdm.inventory(tenant_id,journal,generation,scope,coverage,field,value,batch_id,observed_at,received_at,state,registration,source,epoch,collection_sequence,field_scope) VALUES($1::uuid,$2,$3,$4,$5,$6,$7,$8,1,2,'known',$9,'mdm.windows',$10,1,'{\"kind\":\"device\"}')")
            .bind(h.c.tenant.to_string()).bind(projection.source().source()).bind(projection.generation()).bind(scope).bind(serde_json::to_string(&definition.coverage()?)?).bind(field.as_str()).bind(serde_json::to_string(&rss_mdm_inventory::Scalar::String("observed".into()))?).bind(Uuid::new_v4().to_string()).bind(registration.into_uuid()).bind(epoch.to_string()).execute(&mut *seed).await?;
        let evidence=rss_mdm_inventory::Evidence{scope:rss_mdm_inventory::CollectionScope::Device,source:rss_mdm_inventory::Source::Manual,dataset:None,device_id:None,epoch:None,snapshot_id:Uuid::new_v4().to_string(),observed_at:1,received_at:2,actor:Some("presence-fixture".into())};
        assert_eq!(rss_mdm_inventory_postgres::assign_in(&mut seed,h.c.tenant,&manual,field,0,&rss_mdm_inventory::State::Known(rss_mdm_inventory::Scalar::String("manual".into())),&evidence).await?,Some(1));
        seed.commit().await?;
        let expected=std::collections::BTreeMap::from([(device,true),(manual,true),(empty,false)]);
        let devices = Arc::new(rss_mdm_registration_service::DeviceService::new(h.c.database.registration(), h.c.audit.clone()));
        let reads = Arc::new(crate::assembly::device_reads::Devices {
            snapshot: h.a.snapshot.clone(), software: h.a.software.queries.clone(), device_control: h.a.device_queries.clone(), content_available: h.a.resources.config.content.is_some(), recovery_enabled: false,
            devices: devices.clone(),
            windows: true,
            apple: false,
        });
        let account = h.c.account(&[Permission::InventoryRead]).await?;
        let proof = Arc::new(h.c.authenticate(&account).await?);
        let app = http::routes()
            .into_axum()
            .with_state(Arc::new(http::HttpState {
                cursor: CursorCodec::new(&[7; 32])?,
                devices,
                reads,
            }))
            .layer(axum::Extension(h.c.read_auth(proof.clone())))
            .layer(axum::Extension(h.c.request(&proof)?));
        let app = axum::Router::new().nest("/api/v1/tenants/{tenant}", app);
        for path in [
            "/devices?limit=100".to_owned(),
            format!("/devices/{device}"),
            format!("/devices/{manual}"),
            format!("/devices/{empty}"),
            "/devices/statistics".to_owned(),
        ] {
            let response = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .uri(format!("/api/v1/tenants/{}{path}", h.c.tenant))
                        .body(axum::body::Body::empty())?,
                )
                .await?;
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1_048_576).await?;
            let value: Value = serde_json::from_slice(&bytes)?;
            assert_eq!(status, axum::http::StatusCode::OK, "{path}: {value}");
            if path == "/devices/statistics" {
                assert!(value["statistics"]["total"].as_u64().is_some_and(|n| n >= expected.len() as u64));
                assert!(value["asOf"].as_i64().is_some());
            } else if path.starts_with("/devices?") {
                let rows = value["items"].as_array().expect("directory must contain an items array");
                for (id,present) in &expected {
                    let row=rows.iter().find(|row|row["id"]==id.to_string()).expect("seeded endpoint in directory");
                    assert_eq!(row["inventoryAvailable"],*present);
                }
            } else {
                let id = value["id"].as_str().expect("detail must contain its endpoint id");
                assert_eq!(path,format!("/devices/{id}"));
                assert_eq!(value["inventoryAvailable"],expected[&rss_mdm_agent_wire::DeviceId::parse(id)?]);
                assert!(!value["capabilities"].as_array().expect("detail capabilities").is_empty());
            }
        }
        let mut seed=command::seed_transaction(&h.c).await?;
        sqlx::query("UPDATE mdm_access.report_sources SET enabled = FALSE WHERE tenant_id = CAST($1 AS uuid) AND device = $2").bind(h.c.tenant.to_string()).bind(registration.into_uuid()).execute(&mut *seed).await?;
        seed.commit().await?;
        let response=app.oneshot(axum::http::Request::builder().uri(format!("/api/v1/tenants/{}/devices/{device}", h.c.tenant)).body(axum::body::Body::empty())?).await?;
        assert_eq!(response.status(),axum::http::StatusCode::OK);
        let value:Value=serde_json::from_slice(&axum::body::to_bytes(response.into_body(),1_048_576).await?)?;
        assert_eq!(value["inventoryAvailable"],false,"revoked source must not count archived observations");
        assert_eq!(value["capabilities"].as_array().unwrap().iter().find(|v|v["action"]=="restart").unwrap()["devicePrerequisite"]["state"],"blocked");
        let registration = h.c.database.registration();
        let mut tx = registration.snapshot(&h.c.tenant.to_string()).await?;
        let raw: bool =
            sqlx::query_scalar("SELECT has_table_privilege(current_user,'mdm.inventory','SELECT')")
                .fetch_one(&mut *tx)
                .await?;
        assert!(
            !raw,
            "presence must not grant the access role raw fact payloads"
        );
        tx.rollback().await?;
        Ok::<_, anyhow::Error>(())
    }
    .await;
    h.close().await?;
    result
}

#[tokio::test]
#[ignore = "T2: current activity projection reads native change coordinates under the admitted access role"]
async fn activity_read_correlates_native_cancellation_with_only_coordinate_privileges() -> Result<()>
{
    use rss_mdm_timeline_service::activities::{Query, Reader};
    let mut h = Harness::open().await?;
    let result = async {
        let native = super::retirement::native_controls(&mut h, 1).await?;
        let account = h.c.account(&[Permission::OperationRead, Permission::OperationCancel]).await?;
        let proof = h.c.authenticate(&account).await?;
        let operation = Uuid::from_u128(1);
        let change = Uuid::new_v4();
        let revision: i64 = sqlx::query_scalar("SELECT revision FROM mdm_devices.control_operations WHERE tenant_id=$1::uuid AND id=$2")
            .bind(h.c.tenant.to_string()).bind(operation).fetch_one(&h.c.operator).await?;
        let audit = RequestAudit::new(rss_mdm_audit_integration::Origin::Request, rss_mdm_install_support::StorageProfile::Mdm, h.c.execution(), "command_cancel", AuditIntent::Management);
        proof.bind_audit(&audit)?;
        audit.operation(change, "command_cancel", AuditIntent::Management);
        h.a.service.change(&proof, &native.device, operation, &rss_mdm_device_service::control::Change { request_id: change, expected_revision: revision }, None, &audit).await?;
        let timeline = h.c.database.timeline(h.c.audit.clone(), &[7;32], rss_mdm_timeline_service::QueryBudget::new(1024, 8 * 1024 * 1024)?)?;
        let reader = Reader::Management { proof: &proof, device: &native.device };
        let query = Query { operation: Some(operation), ..Default::default() };
        let mut found = None;
        for _ in 0..4 {
            let page = timeline.activities(&reader, &query, false).await?;
            if let Some(item) = page.items.into_iter().find(|item| item.links.request == Some(change)) {
                found = Some(item);
                break;
            }
        }
        let item = found.expect("the actual cancellation fact was projected");
        assert_eq!(item.links.operation, Some(operation));
        let detail = timeline.activity_detail(&reader, &item.id, false).await?;
        assert_eq!(detail.activity.id, item.id);
        let pool = h.c.inputs.pool("shared", "mdm_access").await?;
        let mut c = pool.acquire().await?;
        assert!(sqlx::query_scalar::<_,bool>(rss_mdm_timeline_service::ACCESS_ADMISSION_SQL).fetch_one(&mut *c).await?);
        for relation in ["mdm_software_deployment.requests", "mdm_registration_tasks.requests", "mdm_recovery_tasks.requests"] {
            assert!(!sqlx::query_scalar::<_,bool>("SELECT has_column_privilege(current_user,to_regclass($1),'response','SELECT')")
                .bind(relation).fetch_one(&mut *c).await?);
        }
        drop(c);
        pool.close().await;
        // Role and grant changes exist only inside the probe transaction.
        for (groups, drift) in [
            ("mdm_access", "GRANT SELECT(response) ON mdm_recovery_tasks.requests TO timeline_reader"),
            ("mdm_access", "GRANT INSERT ON mdm_script.runs TO timeline_reader"),
            ("mdm_access", "GRANT UPDATE(state) ON mdm_script.runs TO timeline_extra"),
            ("mdm_inventory_runtime,mdm_access", "GRANT INSERT ON mdm_script.runs TO mdm_inventory_runtime"),
            ("mdm_identity_runtime,mdm_access", "GRANT UPDATE(result) ON rss_da.credential_runs TO mdm_identity_runtime"),
            ("mdm_identity_runtime,mdm_access", "ALTER POLICY credential_host_management_read ON rss_da.credential_runs USING (da_execution IS NOT NULL)"),
        ] {
            let mut probe = h.c.operator.begin().await?;
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE ROLE timeline_extra; CREATE ROLE timeline_reader LOGIN IN ROLE timeline_extra,{groups}"))).execute(&mut *probe).await?;
            sqlx::query("SET LOCAL ROLE timeline_reader").execute(&mut *probe).await?;
            assert!(sqlx::query_scalar::<_,bool>(rss_mdm_timeline_service::ACCESS_ADMISSION_SQL).fetch_one(&mut *probe).await?, "original grants");
            sqlx::query("RESET ROLE").execute(&mut *probe).await?;
            sqlx::raw_sql(drift).execute(&mut *probe).await?;
            sqlx::query("SET LOCAL ROLE timeline_reader").execute(&mut *probe).await?;
            assert!(!sqlx::query_scalar::<_,bool>(rss_mdm_timeline_service::ACCESS_ADMISSION_SQL).fetch_one(&mut *probe).await?, "{drift}");
            probe.rollback().await?;
        }
        Ok(())
    }.await;
    h.close().await?;
    result
}
