//! Software owns its device-source consumption; other owners keep independent checkpoints.
use crate::deployment::transaction::*;
use rss_transactional_messaging_postgres::PgTransaction;
use sqlx::Row;
use std::sync::Arc;
pub async fn pending_in(
    tx: &mut PgTransaction<'_>,
    source: Arc<dyn crate::deployment::scope::Sources>,
) -> Result<bool> {
    let source_tenant = tx.tenant_id();
    let revision = tx
        .with_connection(move |c| {
            Box::pin(async move { Ok(source.change_head(c, source_tenant).await) })
        })
        .await??;
    let tenant = tx.tenant_id().to_string();
    Ok(tx.with_connection(move |c|Box::pin(async move {
        sqlx::query_scalar("WITH input_cut AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context((SELECT from_cut FROM mdm_software_deployment.device_source_dispatch WHERE tenant_id=$1::uuid AND expected_epoch=current_setting('rss.execution_epoch')::bigint))) SELECT EXISTS(SELECT FROM mdm.asset_changes WHERE tenant_id=$1::uuid AND NOT coalesce((SELECT mdm.asset_context_contains(epoch,visibility,ancestors,source_epoch,writer_xid) FROM input_cut),false)) OR $2>coalesce((SELECT relation_consumed FROM mdm_software_deployment.device_source_dispatch WHERE tenant_id=$1::uuid AND expected_epoch=current_setting('rss.execution_epoch')::bigint),0)").bind(tenant).bind(revision).fetch_one(c).await
    })).await?)
}
pub async fn advance_in(
    tx: &mut PgTransaction<'_>,
    messaging: &rss_reconcile_postgres::PgMessagingStore,
    source: Arc<dyn crate::deployment::scope::Sources>,
    candidate: &rss_mdm_inventory::AssetCut,
) -> Result<()> {
    tx.with_connection(|c| Box::pin(verify_storage(c))).await?;
    let tenant = tx.tenant_id().to_string();
    let row=tx.with_connection(move|c|Box::pin(async move {
        sqlx::query("SELECT from_cut,to_cut,event_after,page_through,cursor FROM mdm_software_deployment.device_source_dispatch WHERE tenant_id=$1::uuid AND expected_epoch=current_setting('rss.execution_epoch')::bigint FOR UPDATE").bind(tenant).fetch_one(c).await
    })).await?;
    let from: Option<serde_json::Value> = row.try_get("from_cut")?;
    let to: serde_json::Value = row
        .try_get::<Option<serde_json::Value>, _>("to_cut")?
        .unwrap_or_else(|| candidate.to_json());
    let after: i64 = row.try_get("event_after")?;
    let cursor: Option<uuid::Uuid> = row.try_get("cursor")?;
    let through = match row.try_get::<Option<i64>, _>("page_through")? {
        Some(value) => Some(value),
        None => {
            let tenant = tx.tenant_id().to_string();
            let f = from.clone();
            let t = to.clone();
            tx.with_connection(move|c|Box::pin(async move {
                sqlx::query_scalar::<_,Option<i64>>("WITH cut_2 AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($2)), cut_3 AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($3)) SELECT max(revision) FROM (SELECT revision FROM mdm.asset_changes WHERE tenant_id=$1::uuid AND NOT coalesce((SELECT mdm.asset_context_contains(epoch,visibility,ancestors,source_epoch,writer_xid) FROM cut_2),false) AND coalesce((SELECT mdm.asset_context_contains(epoch,visibility,ancestors,source_epoch,writer_xid) FROM cut_3),false) AND revision>$4 ORDER BY revision LIMIT 1000) page")
                    .bind(tenant).bind(f).bind(t).bind(after).fetch_one(c).await
            })).await?
        }
    };
    let Some(through) = through else {
        let tenant = tx.tenant_id().to_string();
        tx.with_connection(move|c|Box::pin(async move {
            sqlx::query("UPDATE mdm_software_deployment.device_source_dispatch SET from_cut=$2,to_cut=NULL,event_after=0,page_through=NULL,cursor=NULL WHERE tenant_id=$1::uuid AND expected_epoch=current_setting('rss.execution_epoch')::bigint").bind(tenant).bind(to).execute(c).await?;Ok(())
        })).await?;
        return relation_page_in(tx, messaging, source).await;
    };
    let tenant = tx.tenant_id().to_string();
    let frozen = to.clone();
    tx.with_connection(move|c|Box::pin(async move {
        sqlx::query("UPDATE mdm_software_deployment.device_source_dispatch SET to_cut=$2,page_through=$3 WHERE tenant_id=$1::uuid AND expected_epoch=current_setting('rss.execution_epoch')::bigint").bind(tenant).bind(frozen).bind(through).execute(c).await?;Ok(())
    })).await?;
    let tenant = tx.tenant_id().to_string();
    let devices=tx.with_connection(move|c|Box::pin(async move {
        sqlx::query_scalar::<_,uuid::Uuid>(r#"WITH cut_2 AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($2)), cut_3 AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($3)), changed AS (
            SELECT DISTINCT (a.identity->>'device')::uuid AS device
            FROM mdm.asset_changes a WHERE a.tenant_id=$1::uuid AND NOT coalesce((SELECT mdm.asset_context_contains(epoch,visibility,ancestors,a.source_epoch,a.writer_xid) FROM cut_2),false) AND coalesce((SELECT mdm.asset_context_contains(epoch,visibility,ancestors,a.source_epoch,a.writer_xid) FROM cut_3),false) AND a.revision>$4 AND a.revision<=$5
            AND (a.kind IN('device','source','credential') OR 'channel.agent.installation'=ANY(a.fields))
        ) SELECT device FROM changed WHERE device IS NOT NULL AND ($6::uuid IS NULL OR device>$6) ORDER BY device LIMIT 33"#)
            .bind(tenant).bind(from).bind(to).bind(after).bind(through).bind(cursor).fetch_all(c).await.and_then(crate::deployment::database::device_ids)
    })).await?;
    crate::deployment::wake::wake_native_batch_in(
        messaging,
        source.clone(),
        tx,
        &devices[..devices.len().min(32)],
    )
    .await?;
    let more = devices.len() > 32;
    let next = more.then(|| devices[31]);
    let tenant = tx.tenant_id().to_string();
    tx.with_connection(move|c|Box::pin(async move {
        sqlx::query("UPDATE mdm_software_deployment.device_source_dispatch SET event_after=$2,page_through=$3,cursor=$4 WHERE tenant_id=$1::uuid AND expected_epoch=current_setting('rss.execution_epoch')::bigint")
            .bind(tenant).bind(if more {after}else{through}).bind(more.then_some(through)).bind(next.map(|id| id.into_uuid())).execute(c).await?;Ok(())
    })).await?;
    relation_page_in(tx, messaging, source).await
}
pub async fn health_in(tx: &mut PgTransaction<'_>) -> Result<(u64, bool, bool)> {
    let tenant = tx.tenant_id().to_string();
    let row=tx.with_connection(move |c|Box::pin(async move {
        sqlx::query_as::<_,(i64,bool,Option<String>)>("SELECT event_after,to_cut IS NOT NULL,failure FROM mdm_software_deployment.device_source_dispatch WHERE tenant_id=$1::uuid AND expected_epoch=current_setting('rss.execution_epoch')::bigint").bind(tenant).fetch_optional(c).await
    })).await?;
    Ok(row.map_or((0, false, false), |(position, open, f)| {
        (position as u64, open, f.is_some())
    }))
}
pub async fn clear_failure_in(tx: &mut PgTransaction<'_>) -> Result<()> {
    let tenant = tx.tenant_id().to_string();
    tx.with_connection(move |c|Box::pin(async move {sqlx::query("UPDATE mdm_software_deployment.device_source_dispatch SET failure=NULL WHERE tenant_id=$1::uuid AND expected_epoch=current_setting('rss.execution_epoch')::bigint AND failure IS NOT NULL").bind(tenant).execute(c).await?;Ok(())})).await?;
    Ok(())
}
pub async fn fail_in(
    execution: rss_transactional_messaging::fence::ExecutionBinding,
    tx: &mut PgTransaction<'_>,
    audit_store: &rss_mdm_audit_integration::AuditStore,
) -> Result<()> {
    let tenant = tx.tenant_id().to_string();
    let generation=tx.with_connection(move |c|Box::pin(async move {
        sqlx::query_scalar::<_,i64>("UPDATE mdm_software_deployment.device_source_dispatch SET failure='automation_suspended',failure_generation=failure_generation+1 WHERE tenant_id=$1::uuid AND expected_epoch=current_setting('rss.execution_epoch')::bigint AND failure IS NULL RETURNING failure_generation").bind(tenant).fetch_optional(c).await
    })).await?;
    if let Some(generation) = generation {
        let audit = rss_mdm_audit_integration::RequestAudit::new(
            rss_mdm_audit_integration::Origin::Background,
            rss_mdm_audit_integration::StorageProfile::Mdm,
            execution,
            "automation_failed",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        audit.identify_service("service:software-inputs");
        audit.target("asset_ingress");
        let fact = rss_mdm_audit_integration::Fact::business(
            &audit,
            rss_mdm_audit_integration::operation::OperationOwner::SoftwareDeployment,
            &format!("software-device-ingress:{generation}:failed"),
            200,
            "failed",
            None,
        )?;
        audit_store.append_in(tx, &fact).await?;
        audit.finalize(None);
    }
    Ok(())
}
pub async fn verify_storage(c: &mut sqlx::PgConnection) -> std::result::Result<(), sqlx::Error> {
    let valid: bool = sqlx::query_scalar(include_str!("source-changes-admission.sql"))
        .fetch_one(c)
        .await?;
    if !valid {
        return Err(sqlx::Error::Protocol(
            "Software input checkpoint rejected".into(),
        ));
    }
    Ok(())
}

async fn relation_page_in(
    tx: &mut PgTransaction<'_>,
    messaging: &rss_reconcile_postgres::PgMessagingStore,
    source: Arc<dyn crate::deployment::scope::Sources>,
) -> Result<()> {
    let tenant = tx.tenant_id();
    let t = tenant.to_string();
    let (consumed,mut watermark,mut cursor):(i64,i64,Option<i64>)=tx.with_connection(move|c|Box::pin(async move {
        sqlx::query_as("SELECT relation_consumed,relation_watermark,relation_cursor FROM mdm_software_deployment.device_source_dispatch WHERE tenant_id=$1::uuid AND expected_epoch=current_setting('rss.execution_epoch')::bigint FOR UPDATE").bind(t).fetch_one(c).await
    })).await?;
    if consumed == watermark {
        let reader = source.clone();
        watermark = tx
            .with_connection(move |c| {
                Box::pin(async move { Ok(reader.change_head(c, tenant).await) })
            })
            .await??;
        cursor = None;
    }
    if watermark < consumed {
        return Err(crate::deployment::Error::Conflict.into());
    }
    if watermark == consumed {
        return Ok(());
    }
    let reader = source.clone();
    let after = cursor.unwrap_or(consumed);
    let changes = tx
        .with_connection(move |c| {
            Box::pin(async move { Ok(reader.changes(c, tenant, after, watermark, 64).await) })
        })
        .await??;
    let position = changes.last().map_or(watermark, |c| c.position);
    let finished = changes.len() < 64 || position == watermark;
    let devices = changes
        .into_iter()
        .filter(|c| c.identity_changed)
        .flat_map(|c| c.old_devices.into_iter().chain(c.new_devices))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    crate::deployment::wake::wake_native_batch_in(messaging, source, tx, &devices).await?;
    let t = tenant.to_string();
    tx.with_connection(move|c|Box::pin(async move {
        sqlx::query("UPDATE mdm_software_deployment.device_source_dispatch SET relation_consumed=$2,relation_watermark=$3,relation_cursor=$4 WHERE tenant_id=$1::uuid AND expected_epoch=current_setting('rss.execution_epoch')::bigint").bind(t).bind(if finished{watermark}else{consumed}).bind(watermark).bind((!finished).then_some(position)).execute(c).await?;Ok(())
    })).await?;
    Ok(())
}

/// The Software input target shares the existing owner runner and store.
pub fn target(
    tenant: rss_request_context::TenantId,
    epoch: rss_transactional_messaging::fence::Epoch,
) -> rss_reconcile::Target {
    rss_reconcile::Target::new(
        crate::deployment::recovery_scope(tenant),
        rss_mdm_work_page::epoch::key("inputs", epoch),
    )
    .expect("input target")
}

/// Committed input progress; an absent row is initial progress, not a storage failure.
#[derive(Clone, Copy, Debug)]
pub struct IngressHealth {
    pub event_after: u64,
    pub window_open: bool,
    pub suspended: bool,
}
impl crate::deployment::SoftwareService {
    pub async fn ingress_health(
        &self,
        execution: rss_transactional_messaging::fence::ExecutionBinding,
        cutoff: std::time::Instant,
    ) -> std::result::Result<IngressHealth, crate::deployment::Error> {
        self.transactions
            .runtime
            .local_tx(execution, health_deadline(cutoff), |tx| {
                Box::pin(async move {
                    health_in(tx)
                        .await
                        .map(|(event_after, window_open, suspended)| IngressHealth {
                            event_after,
                            window_open,
                            suspended,
                        })
                        .map_err(input_fault)
                })
            })
            .await
            .fold(
                Ok,
                |_| {
                    Err(crate::deployment::Error::Unavailable(
                        crate::deployment::Failure::CommandStorage,
                    ))
                },
                |_| {
                    Err(crate::deployment::Error::Unavailable(
                        crate::deployment::Failure::CommandStorage,
                    ))
                },
                |_| Err(crate::deployment::Error::RollbackFailed),
                |_| Err(crate::deployment::Error::CommitUnknown),
                |_| Err(crate::deployment::Error::Conflict),
            )
    }
    pub async fn input_pending_count(
        &self,
        execution: rss_transactional_messaging::fence::ExecutionBinding,
        cutoff: std::time::Instant,
    ) -> std::result::Result<u64, crate::deployment::Error> {
        self.transactions.runtime.local_tx(execution, health_deadline(cutoff), |tx| Box::pin(async move {
            let tenant=tx.tenant_id().to_string();
            tx.with_connection(move |c| Box::pin(async move {
                sqlx::query_scalar::<_, i64>("WITH input_cut AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context((SELECT from_cut FROM mdm_software_deployment.device_source_dispatch WHERE tenant_id=$1::uuid AND expected_epoch=current_setting('rss.execution_epoch')::bigint))) SELECT count(*) FROM (SELECT 1 FROM mdm.asset_changes WHERE tenant_id=$1::uuid AND NOT coalesce((SELECT mdm.asset_context_contains(epoch,visibility,ancestors,source_epoch,writer_xid) FROM input_cut),false) LIMIT 1001) q").bind(tenant).fetch_one(c).await
            })).await
        })).await.fold(|v|Ok(v as u64), |_| Err(crate::deployment::Error::Unavailable(crate::deployment::Failure::CommandStorage)), |_| Err(crate::deployment::Error::Unavailable(crate::deployment::Failure::CommandStorage)), |_| Err(crate::deployment::Error::RollbackFailed), |_| Err(crate::deployment::Error::CommitUnknown), |_| Err(crate::deployment::Error::Conflict))
    }
    pub(crate) async fn apply_inputs<T: rss_reconcile::Timer>(
        &self,
        execution: rss_transactional_messaging::fence::ExecutionBinding,
        claim: &rss_reconcile_postgres::PgClaim,
        control: &rss_reconcile::Control<'_, T>,
    ) -> std::result::Result<rss_reconcile::ReconcileStep<()>, rss_reconcile::Error> {
        if claim.target() != &target(execution.tenant(), execution.epoch()) {
            return Err(rss_reconcile::Error::new(
                rss_reconcile::ErrorKind::Invariant,
            ));
        }
        control.check()?;
        let budget = rss_mdm_audit_integration::budget::AuditBudget::new(control.remaining());
        let candidate = self
            .transactions
            .inventory
            .capture(&self.transactions.audit_store, execution.tenant(), &budget)
            .await
            .map_err(|_| {
                input_error(sqlx::Error::Protocol("asset input capture failed".into()).into())
            })?;
        self.transactions
            .runtime
            .local_tx_with_context(
                execution,
                rss_transactional_messaging::policy::OperationDeadline::from_remaining(
                    control.remaining(),
                ),
                (self, claim, &candidate),
                |(s, claim, candidate), tx| {
                    Box::pin(async move {
                        s.transactions
                            .audit_store
                            .bind_in(tx)
                            .await
                            .map_err(rss_transactional_messaging_postgres::PgError::from)?;
                        s.transactions
                            .reconcile_messaging
                            .protect_in(tx, claim, (s, *candidate), |(s, candidate), tx| {
                                Box::pin(async move {
                                    advance_in(
                                        tx,
                                        &s.transactions.reconcile_messaging,
                                        s.transactions.source.clone(),
                                        candidate,
                                    )
                                    .await
                                    .map_err(input_fault)?;
                                    clear_failure_in(tx)
                                        .await
                                        .map(rss_reconcile_postgres::ProtectedStep::Ready)
                                        .map_err(input_fault)
                                })
                            })
                            .await
                    })
                },
            )
            .await
            .fold(
                Ok,
                |e| Err(input_error(e)),
                |e| Err(input_error(e)),
                |_| {
                    Err(rss_reconcile::Error::new(
                        rss_reconcile::ErrorKind::RollbackFailed,
                    ))
                },
                |_| {
                    Err(rss_reconcile::Error::new(
                        rss_reconcile::ErrorKind::CommitUnknown,
                    ))
                },
                |e| Err(input_error(e)),
            )
    }
    pub(crate) async fn settle_inputs<T: rss_reconcile::Timer>(
        &self,
        execution: rss_transactional_messaging::fence::ExecutionBinding,
        claim: &rss_reconcile_postgres::PgClaim,
        completion: rss_reconcile::Completion,
        control: &rss_reconcile::Control<'_, T>,
    ) -> std::result::Result<rss_reconcile::ReconcileStep<()>, rss_reconcile::Error> {
        if !matches!(
            completion,
            rss_reconcile::Completion::Converged | rss_reconcile::Completion::Suspended { .. }
        ) {
            return Ok(rss_reconcile::ReconcileStep::Ready(()));
        }
        self.transactions
            .runtime
            .local_tx_with_context(
                execution,
                rss_transactional_messaging::policy::OperationDeadline::from_remaining(
                    control.remaining(),
                ),
                (self, claim),
                |(s, claim), tx| {
                    Box::pin(async move {
                        s.transactions
                            .audit_store
                            .bind_in(tx)
                            .await
                            .map_err(rss_transactional_messaging_postgres::PgError::from)?;
                        s.transactions
                            .reconcile_messaging
                            .protect_in(tx, claim, s, |s, tx| {
                                Box::pin(async move {
                                    if completion == rss_reconcile::Completion::Converged {
                                        clear_failure_in(tx)
                                            .await
                                            .map(rss_reconcile_postgres::ProtectedStep::Ready)
                                            .map_err(input_fault)
                                    } else {
                                        fail_in(execution, tx, &s.transactions.audit_store)
                                            .await
                                            .map(rss_reconcile_postgres::ProtectedStep::Ready)
                                            .map_err(input_fault)
                                    }
                                })
                            })
                            .await
                    })
                },
            )
            .await
            .fold(
                Ok,
                |e| Err(input_error(e)),
                |e| Err(input_error(e)),
                |_| {
                    Err(rss_reconcile::Error::new(
                        rss_reconcile::ErrorKind::RollbackFailed,
                    ))
                },
                |_| {
                    Err(rss_reconcile::Error::new(
                        rss_reconcile::ErrorKind::CommitUnknown,
                    ))
                },
                |e| Err(input_error(e)),
            )
    }
}
fn input_fault(
    error: crate::deployment::transaction::Fault,
) -> rss_transactional_messaging_postgres::PgError {
    match error {
        crate::deployment::transaction::Fault::Storage(e) => e,
        crate::deployment::transaction::Fault::Sql(e) => e.into(),
        crate::deployment::transaction::Fault::Request(_) => {
            sqlx::Error::Protocol("Execution input rejected".into()).into()
        }
    }
}
fn input_error(error: rss_transactional_messaging_postgres::PgError) -> rss_reconcile::Error {
    rss_reconcile::Error::new(
        if error.kind() == rss_transactional_messaging::error::MessagingErrorKind::OwnershipLost {
            rss_reconcile::ErrorKind::Fenced
        } else {
            rss_reconcile::ErrorKind::Transient
        },
    )
}
#[allow(
    clippy::disallowed_methods,
    reason = "monotonic input health read budget"
)]
fn health_deadline(
    cutoff: std::time::Instant,
) -> rss_transactional_messaging::policy::OperationDeadline {
    rss_transactional_messaging::policy::OperationDeadline::from_remaining(
        cutoff.saturating_duration_since(std::time::Instant::now()),
    )
}

/// Durable lifecycle input; notification is only a post-commit latency hint.
pub async fn wake_in(
    store: &rss_reconcile_postgres::PgMessagingStore,
    tx: &mut PgTransaction<'_>,
) -> std::result::Result<(), rss_transactional_messaging_postgres::PgError> {
    tx.with_connection(|c| {
        Box::pin(async move {
            sqlx::query("SELECT mdm_software_deployment.accept_deployment_inputs()")
                .execute(c)
                .await?;
            Ok(())
        })
    })
    .await?;

    store
        .wake_in(
            tx,
            &target(tx.tenant_id(), tx.expected_epoch()),
            &rss_reconcile::ResourceSet::empty(tx.tenant_id()),
            (),
            |_, tx| {
                Box::pin(crate::deployment::worker_wake::notify_in(
                    tx,
                    crate::deployment::worker_wake::Work::CommandRecovery,
                ))
            },
        )
        .await
}
