//! Real independent Group and Compliance consumers of Inventory's bounded facts.
mod asset_inputs;
mod frozen_inputs;
mod group_delta;
mod personnel_fields;
mod preview;
mod retirement_reruns;
mod scope_preview;
use crate::{authority_t2_support::Context, planning_t2_support as planning};
use anyhow::{Context as _, Result};
use rss_mdm_authorization_service::{Permission as P, context::AuthorizedPrincipal};
use rss_mdm_compliance_service as compliance;
use rss_mdm_group_service as group;
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;
pub(super) struct Owners {
    pub(super) storage: crate::owner_storage::OwnerRuntime,
    pub(super) groups: Arc<group::Groups>,
    pub(super) compliance: Arc<compliance::Compliance>,
}
impl Owners {
    pub(super) async fn open(c: &Context) -> Result<Self> {
        Self::with_discovery(c, c.database.archive_pool()).await
    }
    pub(super) async fn with_discovery(c: &Context, discovery: sqlx::PgPool) -> Result<Self> {
        let storage = planning::owner(c, "mdm_inventory_runtime").await?;
        let groups = Arc::new(
            rss_mdm_group_postgres::GroupStore::new(
                storage.runtime.clone(),
                c.execution(),
                group::transaction::deadline(),
            )
            .await?,
        );
        let messaging = Box::pin(rss_reconcile_postgres::PgMessagingStore::new(
            storage.runtime.clone(),
            c.execution(),
            group::transaction::deadline(),
        ))
        .await?;
        let clock = Arc::new(crate::clock::InventoryClock(Arc::new(
            crate::clock::SystemClock,
        )));
        let service = group::Groups::new(group::Dependencies {
            read_pool: discovery.clone(),
            objects: Arc::new(rss_mdm_device_service::planning::PlanningObjects),
            probe: c.execution(),
            groups: groups.clone(),
            cursor_key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &[7; 32]),
            audit_store: storage.audit.clone(),
            runtime: storage.runtime.clone(),
            reconcile_messaging: messaging.clone(),
            clock: clock.clone(),
        })
        .await?;
        let compliance = compliance::Compliance::new(compliance::Dependencies {
            read_pool: discovery,
            audit_store: storage.audit.clone(),
            runtime: storage.runtime.clone(),
            probe: c.execution(),
            clock,
            groups,
            reconcile_messaging: messaging,
            cursor_key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &[7; 32]),
        });
        Ok(Self {
            storage,
            groups: Arc::new(service),
            compliance: Arc::new(compliance),
        })
    }
    pub(super) async fn create(
        &self,
        c: &Context,
        proof: &AuthorizedPrincipal,
        criteria: Option<group::criteria::Condition>,
    ) -> Result<Uuid> {
        self.create_in_context(c, proof, criteria, rss_mdm_group::AssetContext::Endpoint)
            .await
    }
    async fn create_in_context(
        &self,
        c: &Context,
        proof: &AuthorizedPrincipal,
        criteria: Option<group::criteria::Condition>,
        asset_context: rss_mdm_group::AssetContext,
    ) -> Result<Uuid> {
        let id = Uuid::new_v4();
        let result = self
            .groups
            .execute(
                &group::Command::Group {
                    id,
                    change: Box::new(group::operation::Operation {
                        operation_id: Uuid::new_v4(),
                        expected_revision: 0,
                        input: group::GroupChange::Create {
                            presentation: serde_json::from_value(
                                json!({"name":format!("boundary-{id}"),"description":""}),
                            )?,
                            criteria,
                            asset_context,
                        },
                    }),
                },
                &c.request(proof)?,
                proof,
            )
            .await
            .with_context(|| format!("Group creation {id}"))?;
        if let Some(task) = result.get("task").and_then(serde_json::Value::as_str) {
            self.settle(c, Uuid::parse_str(task)?).await?;
        }
        Ok(id)
    }
    async fn claim_group<T: rss_reconcile::Timer>(
        &self,
        c: &Context,
        target: &rss_reconcile::Target,
        control: &rss_reconcile::Control<'_, T>,
    ) -> Result<(
        sqlx::PgPool,
        group::runtime::GroupWork,
        rss_reconcile_postgres::PgClaim,
    )> {
        use rss_reconcile::DurableStore;
        let pool = c.inputs.pool(&c.profile, "mdm_scheduler_runtime").await?;
        let schedule = rss_mdm_work_page::scheduler::Scheduler::new(pool.clone(), control).await?;
        let worker = group::runtime::GroupWork::new(self.groups.clone(), schedule.clone());
        let mut batch = schedule
            .claim_due(
                target.scope(),
                64,
                64,
                std::time::Duration::from_secs(30),
                control,
            )
            .await?;
        let index = batch
            .claims
            .iter()
            .position(|claim| claim.target() == target)
            .expect("accepted task has a durable target");
        let claim = batch.claims.swap_remove(index);
        for other in batch.claims {
            schedule.release(&other, control).await?;
        }
        Ok((pool, worker, claim))
    }
    pub(super) async fn settle(&self, c: &Context, task: Uuid) -> Result<()> {
        self.drive(c, task, false).await
    }
    async fn drive(&self, c: &Context, task: Uuid, pause_after_page: bool) -> Result<()> {
        use rss_reconcile::{DurableStore, ReconcileStep, Reconciler};
        let timer = rss_mdm_device_service::control::recovery::Timer::new();
        let cancel = tokio_util::sync::CancellationToken::new();
        let budget =
            rss_reconcile::Control::new(&timer, std::time::Duration::from_secs(120), &cancel);
        let control = budget.child(std::time::Duration::from_secs(15));
        let target = group::tasks::target(c.tenant, task);
        let (pool, worker, claim) = self.claim_group(c, &target, &control).await?;
        loop {
            let control = budget.child(std::time::Duration::from_secs(20));
            worker
                .renew(&claim, std::time::Duration::from_secs(30), &control)
                .await?;
            let ReconcileStep::Ready(diff) = worker.observe(&claim, &control).await? else {
                anyhow::bail!("Group observation deferred")
            };
            if diff.drift() == rss_reconcile::DriftKind::Converged {
                break;
            }
            if let Err(error) = worker.apply(&claim, diff, &control).await {
                let state:Option<(String,i64,i64)>=sqlx::query_as("SELECT phase,processed_count,object_count FROM mdm_group.member_runs WHERE tenant_id=$1::uuid AND id=$2")
                    .bind(c.tenant.to_string()).bind(task).fetch_optional(&c.operator).await?;
                return Err(error).with_context(|| {
                    format!("apply Group task {task}, committed progress {state:?}")
                });
            }
            if pause_after_page {
                worker.release(&claim, &control).await?;
                pool.close().await;
                return Ok(());
            }
        }
        let control = budget.child(std::time::Duration::from_secs(15));
        let (completed,failure):(bool,Option<String>)=sqlx::query_as("SELECT completed,failure FROM mdm_assets.group_tasks WHERE tenant_id=$1::uuid AND id=$2").bind(c.tenant.to_string()).bind(task).fetch_one(&c.operator).await?;
        worker
            .finish(&claim, rss_reconcile::Completion::Converged, &control)
            .await?;
        pool.close().await;
        anyhow::ensure!(
            completed && failure.is_none(),
            "Group task did not publish: {completed}, {failure:?}"
        );
        Ok(())
    }
}
pub(super) async fn scope(c: &Context, groups: &[Uuid]) -> Result<Uuid> {
    let id = Uuid::new_v4();
    let definition = rss_mdm_scope::ScopeDefinition {
        targets: groups
            .iter()
            .copied()
            .map(rss_mdm_scope::Reference::Group)
            .collect(),
        limitations: None,
        exclusions: Default::default(),
    };
    let mut tx = crate::command_runtime_t2_support::seed_transaction(c).await?;
    sqlx::query(
        "INSERT INTO mdm_scope.scopes(tenant_id,id,policy_id,revision) VALUES($1::uuid,$2,$3,1)",
    )
    .bind(c.tenant.to_string())
    .bind(id)
    .bind(Uuid::new_v4())
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO mdm_scope.scope_versions(tenant_id,id,revision,definition) VALUES($1::uuid,$2,1,$3)").bind(c.tenant.to_string()).bind(id).bind(serde_json::to_value(definition)?).execute(&mut *tx).await?;
    for group in groups {
        sqlx::query("INSERT INTO mdm_scope.scope_sources(tenant_id,scope,kind,target) VALUES($1::uuid,$2,'group',$3)").bind(c.tenant.to_string()).bind(id).bind(group).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(id)
}
#[tokio::test]
#[ignore = "T2: mixed recursive references deduplicate paths before authorization and keyset paging, while hidden references still block deletion"]
async fn mixed_references_are_owned_authorized_and_stable_across_pages() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let account = c
        .account(&[
            P::InventoryRead,
            P::GroupRead,
            P::GroupWrite,
            P::PolicyRead,
            P::ComplianceWrite,
            P::ComplianceRuleRead,
        ])
        .await?;
    let proof = c.authenticate(&account).await?;
    let owners = Owners::open(&c).await?;
    let root = owners.create(&c, &proof, None).await?;
    let child=owners.create(&c,&proof,Some(serde_json::from_value(json!({"selector":{"kind":"device"},"quantifier":"one","criteria":{"kind":"group","groupId":root,"op":"member_of"}}))?)).await?;
    let scoped = scope(&c, &[root, child]).await?;
    let resource = super::software_t2::support::software(&c, "reference-software").await?;
    let (policy, _) = super::software_t2::support::policy(
        &c,
        &resource,
        scoped,
        rss_mdm_policy::SoftwareChannel::Agent,
        vec![super::software_t2::support::stage(scoped)],
    )
    .await?;
    let field = rss_mdm_inventory::builtin::fields()
        .into_iter()
        .find(|field| field.key.as_str() == "device.os.name")
        .expect("builtin OS name");
    let mut seed = crate::command_runtime_t2_support::seed_transaction(&c).await?;
    assert!(rss_mdm_inventory_postgres::publish_field_in(&mut seed, c.tenant, 0, &field).await?);
    seed.commit().await?;
    let rule = Uuid::new_v4();
    let definition: compliance::Definition = serde_json::from_value(
        json!({"presentation":{"name":"boundary"},"severity":"low","enabled":true,"platform":"all","target":{"kind":"groups","ids":[root,child]},"criteria":{"selector":{"kind":"device"},"quantifier":"one","criteria":{"kind":"predicate","field":"device.os.name","op":"eq","value":{"kind":"string","value":"Windows"}}}}),
    )?;
    owners
        .compliance
        .execute(
            &compliance::Command::Put {
                id: rule,
                request: Box::new(compliance::operation::Operation {
                    operation_id: Uuid::new_v4(),
                    expected_revision: 0,
                    input: definition,
                }),
            },
            &c.request(&proof)?,
            &proof,
        )
        .await?;
    let mut entries = Vec::new();
    let mut cursor = None;
    loop {
        let raw = cursor
            .as_ref()
            .map_or_else(|| "limit=1".to_string(), |v| format!("limit=1&cursor={v}"));
        let page = owners
            .groups
            .impacts(
                &proof,
                root,
                &group::impacts::Query::parse(&raw)?,
                &c.request(&proof)?,
            )
            .await?;
        assert!(page.items.len() <= 1);
        entries.extend(page.items);
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
        assert!(entries.len() < 10, "bounded reference set must terminate");
    }
    let keys = entries
        .iter()
        .map(group::impacts::Entry::key)
        .collect::<Vec<_>>();
    assert!(keys.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(keys.len(), 6);
    for id in [child, scoped, policy, rule] {
        assert!(entries.iter().any(|e| e.source.id == id));
    }
    assert_eq!(entries.iter().filter(|e| e.source.id == policy).count(), 1);
    assert!(
        entries
            .iter()
            .find(|e| e.source.id == policy)
            .unwrap()
            .roles
            .iter()
            .any(|r| r == "policy_scope")
    );
    assert!(
        entries
            .iter()
            .find(|e| e.source.id == policy)
            .unwrap()
            .roles
            .iter()
            .any(|r| r == "rollout_stage")
    );
    let hidden = c
        .account(&[P::InventoryRead, P::GroupRead, P::GroupWrite])
        .await?;
    let hidden = c.authenticate(&hidden).await?;
    let page = owners
        .groups
        .impacts(
            &hidden,
            root,
            &group::impacts::Query::parse("limit=20")?,
            &c.request(&hidden)?,
        )
        .await?;
    assert!(page.items.iter().any(|entry| entry.source.id == child));
    assert!(
        page.items
            .iter()
            .all(|e| e.source.kind == group::impacts::Kind::Group)
    );
    assert!(matches!(
        owners
            .groups
            .execute(
                &group::Command::Group {
                    id: root,
                    change: Box::new(group::operation::Operation {
                        operation_id: Uuid::new_v4(),
                        expected_revision: 1,
                        input: group::GroupChange::Delete
                    })
                },
                &c.request(&hidden)?,
                &hidden
            )
            .await,
        Err(group::Error::Referenced)
    ));
    drop(owners);
    c.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "T2: a hidden Scope reference alone blocks Group deletion with an explicit reference conflict"]
async fn hidden_scope_reference_alone_blocks_group_deletion() -> Result<()> {
    let c = Context::open("shared", &[]).await?;
    let account = c
        .account(&[P::InventoryRead, P::GroupRead, P::GroupWrite])
        .await?;
    let proof = c.authenticate(&account).await?;
    let owners = Owners::open(&c).await?;
    let root = owners.create(&c, &proof, None).await?;
    let scoped = scope(&c, &[root]).await?;
    let reader = c.account(&[P::GroupRead]).await?;
    let reader = c.authenticate(&reader).await?;
    let page = owners
        .groups
        .references(
            &reader,
            root,
            &group::references::SCHEMA.parse("limit=20")?.0,
        )
        .await?;
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].id, scoped);
    assert!(page.next_cursor.is_none());
    let deletion = owners
        .groups
        .execute(
            &group::Command::Group {
                id: root,
                change: Box::new(group::operation::Operation {
                    operation_id: Uuid::new_v4(),
                    expected_revision: 1,
                    input: group::GroupChange::Delete,
                }),
            },
            &c.request(&proof)?,
            &proof,
        )
        .await;
    assert!(matches!(deletion, Err(group::Error::Referenced)));
    drop(owners);
    c.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "T2: bounded Inventory changes bind runtime, tenant and fixed cut; Resource reference readers reject foreign runtimes too"]
async fn fact_readers_reject_cross_runtime_and_tenant_and_keep_the_frozen_cut() -> Result<()> {
    use rss_mdm_inventory_service::assets::{cut, planning::SnapshotReader};
    let c = Context::open("shared", &[]).await?;
    let owners = Owners::open(&c).await?;
    let other = planning::owner(&c, "mdm_inventory_runtime").await?;
    let budget =
        rss_mdm_audit_integration::budget::AuditBudget::new(std::time::Duration::from_secs(10));
    let before = cut::capture(&c.audit, c.tenant, &budget).await?;
    let first = planning::endpoint(&c).await?;
    let at = cut::capture(&c.audit, c.tenant, &budget).await?;
    let later = planning::endpoint(&c).await?;
    let reader = SnapshotReader::bind(
        rss_mdm_install_support::StorageProfile::Mdm,
        owners.storage.runtime.clone(),
    );
    let wrong = SnapshotReader::bind(
        rss_mdm_install_support::StorageProfile::Mdm,
        other.runtime.clone(),
    );
    let foreign_context = Context::open("shared", &[]).await?;
    let foreign = cut::capture(&foreign_context.audit, foreign_context.tenant, &budget).await?;
    let refs = rss_mdm_resource_postgres::FieldReferences::bind(other.runtime.clone(), c.tenant);
    group::transaction::inspect(
        &owners.storage.runtime,
        c.execution(),
        (reader, wrong, foreign, refs, before, at),
        |ctx, tx| {
            Box::pin(async move {
                assert!(
                    ctx.1
                        .at_in(
                            tx,
                            &ctx.5,
                            &rss_mdm_inventory_service::assets::ReadScope::all()
                        )
                        .await
                        .is_err()
                );
                assert!(
                    ctx.0
                        .at_in(
                            tx,
                            &ctx.2,
                            &rss_mdm_inventory_service::assets::ReadScope::all()
                        )
                        .await
                        .is_err()
                );
                assert!(
                    ctx.1
                        .changes_exist_in(tx, Some(&ctx.4), None)
                        .await
                        .is_err()
                );
                assert!(
                    ctx.0
                        .changes_exist_in(tx, Some(&ctx.2), None)
                        .await
                        .is_err()
                );
                assert!(ctx.3.used_in(tx, "device.os.name").await.is_err());
                let changes = ctx
                    .0
                    .changes_page_in(tx, Some(&ctx.4), &ctx.5, 0, None, 1000)
                    .await?;
                assert!(
                    changes
                        .iter()
                        .any(|e| e.identity.device.as_ref() == Some(&first.members[0].device))
                );
                assert!(
                    !changes
                        .iter()
                        .any(|e| e.identity.device.as_ref() == Some(&later.members[0].device))
                );
                assert!(changes.windows(2).all(|w| w[0].revision < w[1].revision));
                Ok(())
            })
        },
    )
    .await?;
    drop(other);
    drop(owners);
    foreign_context.close().await;
    c.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "T2: concurrent Group deletion and reference creation serialize, and field retirement fences new conditions"]
async fn reference_creation_serializes_with_group_delete_and_catalog_retirement() -> Result<()> {
    use rss_mdm_inventory::*;
    let c = Context::open("shared", &[]).await?;
    let account = c
        .account(&[P::InventoryRead, P::GroupRead, P::GroupWrite])
        .await?;
    let proof = c.authenticate(&account).await?;
    let owners = Owners::open(&c).await?;
    let root = owners.create(&c, &proof, None).await?;
    let condition = serde_json::from_value(
        json!({"selector":{"kind":"device"},"quantifier":"one","criteria":{"kind":"group","groupId":root,"op":"member_of"}}),
    )?;
    let delete = group::Command::Group {
        id: root,
        change: Box::new(group::operation::Operation {
            operation_id: Uuid::new_v4(),
            expected_revision: 1,
            input: group::GroupChange::Delete,
        }),
    };
    let audit = c.request(&proof)?;
    let (deleted, created) = tokio::join!(
        owners.groups.execute(&delete, &audit, &proof),
        owners.create(&c, &proof, Some(condition))
    );
    assert_ne!(
        deleted.is_ok(),
        created.is_ok(),
        "exactly one incompatible mutation may commit: delete={deleted:?}, create={created:?}"
    );

    let field = FieldDefinition {
        time_series: None,
        key: FieldKey::parse("custom.owner.race")?,
        version: 1,
        value_type: ValueType::Boolean,
        nullable: false,
        manual: false,
        sources: [(Source::AgentScript, 0)].into(),
        platforms: [Platform::Windows].into(),
        sensitivity: Sensitivity::Standard,
        unit: None,
        searchable: true,
        item_key: None,
    };
    let mut seed = crate::command_runtime_t2_support::seed_transaction(&c).await?;
    assert!(rss_mdm_inventory_postgres::publish_field_in(&mut seed, c.tenant, 0, &field).await?);
    seed.commit().await?;
    // Hold the actual catalog writer's fence after retirement until the competing reader waits.
    let mut retirement = crate::command_runtime_t2_support::seed_transaction(&c).await?;
    rss_mdm_inventory_postgres::lock_catalog_write_in(&mut retirement, c.tenant).await?;
    assert!(
        rss_mdm_inventory_postgres::retire_field_in(&mut retirement, c.tenant, field.key, 1)
            .await?
    );
    let retired:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM mdm.field_versions v JOIN mdm.asset_changes a ON(a.tenant_id,a.revision)=(v.tenant_id,v.revision) JOIN rss_transactional_messaging.outbox o ON o.tenant_id=a.tenant_id AND o.domain='mdm-assets' AND o.envelope->>'id'='asset.changed.v1:'||a.source_epoch::text||':'||a.revision::text WHERE v.tenant_id=$1::uuid AND v.field=$2 AND v.version=2 AND v.definition IS NULL AND a.identity->>'operation'='deleted' AND a.identity->>'fact'=$2)").bind(c.tenant.to_string()).bind(field.key.as_str()).fetch_one(&mut *retirement).await?;
    assert!(retired, "retirement and its canonical fact commit together");
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *retirement)
        .await?;
    let condition = serde_json::from_value(
        json!({"selector":{"kind":"device"},"quantifier":"one","criteria":{"kind":"predicate","field":field.key,"op":"eq","value":{"kind":"boolean","value":true}}}),
    )?;
    let release = async {
        let wait=tokio::time::timeout(std::time::Duration::from_secs(4),async {
            loop {
                let blocked:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid)))").bind(pid).fetch_one(&c.operator).await?;
                if blocked {return Ok::<_,anyhow::Error>(());}
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        retirement.commit().await?;
        wait??;
        Ok::<_, anyhow::Error>(())
    };
    let (created, released) = tokio::join!(owners.create(&c, &proof, Some(condition)), release);
    released?;
    assert!(
        created.is_err(),
        "a new condition cannot retain a retired field"
    );
    drop(owners);
    c.close().await;
    Ok(())
}
