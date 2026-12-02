//! Once-only tenant baseline orchestration over the existing domain owners.
//! ref: sqlx sqlx-postgres/src/migrate.rs@v0.8.6 (stable intent and serialized recovery).
use crate::Error;
use rss_mdm_audit_integration::RequestAudit;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;
pub(crate) mod manifest;
use manifest::{Action, Manifest, Step};

/// Current initialization progress; domain receipts remain the authority for each step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Pending,
    Blocked,
    Configured,
}

/// Dependencies required to resume the persisted tenant initialization intent.
pub(crate) struct Service {
    pub(crate) long_operations: std::sync::Arc<tokio::sync::Semaphore>,
    pub instance: rss_identity_core::InstanceId,
    pub pool: sqlx::PgPool,
    pub authorization: std::sync::Arc<rss_mdm_authorization_service::Store>,
    pub groups: std::sync::Arc<rss_mdm_group_service::Groups>,
    pub resources: std::sync::Arc<rss_mdm_resource_service::ResourceCatalog>,
    pub content_access: Option<std::sync::Arc<rss_mdm_content_service::service::Access>>,
    pub assets: std::sync::Arc<rss_mdm_inventory_service::assets::AssetService>,
    pub policies: std::sync::Arc<rss_mdm_policy_service::management::Policies>,
    pub telemetry: Option<std::sync::Arc<rss_mdm_telemetry_service::Service>>,
}

/// Persist with the authenticated initialization/account transaction. Never replace old intent.
pub(crate) async fn reserve_on(
    c: &mut sqlx::PgConnection,
    authority: &rss_mdm_authorization_service::baseline::Authority,
) -> Result<bool, Error> {
    let tenant = Uuid::parse_str(&authority.user().tenant_id).map_err(|_| Error::Malformed)?;
    let manifest = manifest::build(tenant)?;
    let inserted=sqlx::query("INSERT INTO mdm_initialization.baselines(tenant_id,authority,manifest) VALUES($1,$2,$3) ON CONFLICT DO NOTHING")
        .bind(tenant).bind(serde_json::to_value(authority).map_err(|_|Error::Malformed)?).bind(serde_json::to_value(manifest).map_err(|_|Error::Malformed)?)
        .execute(&mut *c).await.map_err(|_|Error::Unavailable(crate::Failure::Database))?.rows_affected()==1;
    if inserted {
        sqlx::query("SELECT pg_notify('mdm_work','baseline')")
            .execute(c)
            .await
            .map_err(|_| Error::Unavailable(crate::Failure::Database))?;
    }
    Ok(inserted)
}
/// Resume only existing initialization intent; serve never seeds an arbitrary or historical tenant.
pub(crate) async fn resume(
    state: &Service,
    tenant: rss_request_context::TenantId,
    stop: &tokio_util::sync::CancellationToken,
    cutoff: rss_request_context::Deadline,
) -> Result<
    (
        Option<rss_transactional_messaging::fence::ExecutionBinding>,
        usize,
    ),
    Error,
> {
    let Some(remaining) = cutoff.remaining(rss_request_context::Clock::now(
        &crate::lifecycle::RuntimeTimer,
    )) else {
        return Ok((None, 0));
    };
    if stop.is_cancelled() {
        return Ok((None, 0));
    }
    let _slot = tokio::select! { biased;
        () = stop.cancelled() => return Ok((None, 0)),
        result = tokio::time::timeout(remaining, state.long_operations.acquire()) => match result {
            Ok(Ok(slot)) => slot,
            _ => return Ok((None, 0)),
        },
    };
    let Some(remaining) = cutoff.remaining(rss_request_context::Clock::now(
        &crate::lifecycle::RuntimeTimer,
    )) else {
        return Ok((None, 0));
    };
    let tenant = tenant.to_string();
    let pool = state.pool.clone();
    let Ok(acquired) = tokio::time::timeout(remaining, pool.acquire()).await else {
        return Ok((None, 0));
    };
    let mut c = acquired.map_err(|_| Error::Unavailable(crate::Failure::Database))?;
    c.close_on_drop();
    let Some(remaining) = cutoff.remaining(rss_request_context::Clock::now(
        &crate::lifecycle::RuntimeTimer,
    )) else {
        return Ok((None, 0));
    };
    let milliseconds = remaining.as_millis().clamp(1, 6000).to_string();
    sqlx::query("SELECT set_config('rss.tenant_id',$1,false),set_config('statement_timeout',$2,false),set_config('lock_timeout',$2,false)").bind(&tenant).bind(milliseconds).execute(&mut *c).await.map_err(|_|Error::Unavailable(crate::Failure::Database))?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended($1,2863))")
        .bind(&tenant)
        .fetch_one(&mut *c)
        .await
        .map_err(|_| Error::Unavailable(crate::Failure::Database))?;
    if !locked {
        return Ok((None, 0));
    }
    let row=sqlx::query("SELECT authority,manifest,completed,phase,management_ready FROM mdm_initialization.baselines WHERE tenant_id=$1::uuid").bind(&tenant).fetch_optional(&mut *c).await.map_err(|_|Error::Unavailable(crate::Failure::Database))?;
    let Some(row) = row else { return Ok((None, 0)) };
    let authority: rss_mdm_authorization_service::baseline::Authority =
        serde_json::from_value(row.try_get("authority").map_err(|_| Error::Malformed)?)
            .map_err(|_| Error::Malformed)?;
    if authority.user().tenant_id != tenant
        || authority.user().instance_id != state.instance.to_string()
    {
        return Err(Error::Forbidden);
    }
    let execution = authority.binding()?;
    sqlx::query("SELECT set_config('rss.storage_target',$1,false),set_config('rss.storage_lineage',$2,false),set_config('rss.execution_epoch',$3,false)")
        .bind(Uuid::from_bytes(execution.storage().target()).simple().to_string()).bind(Uuid::from_bytes(execution.storage().lineage()).simple().to_string()).bind(execution.epoch().get().to_string())
        .execute(&mut *c).await.map_err(|_|Error::Unavailable(crate::Failure::Database))?;
    if row
        .try_get::<String, _>("phase")
        .map_err(|_| Error::Malformed)?
        == "configured"
    {
        return Ok((Some(authority.binding()?), 0));
    }
    let manifest: Manifest =
        serde_json::from_value(row.try_get("manifest").map_err(|_| Error::Malformed)?)
            .map_err(|_| Error::Malformed)?;
    if manifest.version != 1 || manifest.steps.len() > 512 {
        return Err(Error::Malformed);
    }
    let mut completed: serde_json::Map<String, Value> =
        serde_json::from_value(row.try_get("completed").map_err(|_| Error::Malformed)?)
            .map_err(|_| Error::Malformed)?;
    let mut advanced = 0;
    let tenant_id = Uuid::parse_str(&tenant).map_err(|_| Error::Malformed)?;
    let management_ready: bool = row
        .try_get("management_ready")
        .map_err(|_| Error::Malformed)?;
    let mut content_available = false;
    for step in &manifest.steps {
        if completed.contains_key(&step.key) {
            continue;
        }
        if stop.is_cancelled()
            || cutoff
                .remaining(rss_request_context::Clock::now(
                    &crate::lifecycle::RuntimeTimer,
                ))
                .is_none()
        {
            return Ok((None, advanced));
        }
        if step.action.needs_content() && !content_available {
            if !management_ready {
                let ready = finish_management(state, &mut c, &tenant, execution, cutoff).await?;
                if !ready {
                    return Ok((None, advanced));
                }
                // Let the provisioning owner freeze its receipt before publishing optional assets.
                return Ok((Some(execution), advanced + 1));
            }
            let explicit_volume = state
                .content_access
                .as_ref()
                .and_then(|a| a.content.as_ref())
                .is_some_and(|store| {
                    store
                        .config
                        .storage
                        .as_ref()
                        .is_some_and(|s| s.volume_directory().is_some())
                });
            content_available = explicit_volume
                || sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM mdm_content.settings WHERE tenant_id=$1::uuid)",
                )
                .bind(&tenant)
                .fetch_one(&mut *c)
                .await
                .map_err(|_| Error::Unavailable(crate::Failure::Database))?;
            if !content_available {
                sqlx::query("WITH fenced AS MATERIALIZED (SELECT rss_transactional_messaging.check_execution()) UPDATE mdm_initialization.baselines SET phase='blocked',blocked='content_unbound' FROM fenced WHERE tenant_id=$1::uuid")
                    .bind(&tenant).execute(&mut *c).await.map_err(|_| Error::CommitUnknown)?;
                return Ok((Some(execution), advanced));
            }
        }
        let result = execute(state, &authority, tenant_id, step, cutoff).await;
        match result {
            Ok(receipt) => {
                use sha2::{Digest, Sha256};
                completed.insert(
                    step.key.clone(),
                    json!(format!(
                        "{:x}",
                        Sha256::digest(serde_json::to_vec(&receipt).map_err(|_| Error::Malformed)?)
                    )),
                );
                sqlx::query("WITH fenced AS MATERIALIZED (SELECT rss_transactional_messaging.check_execution()) UPDATE mdm_initialization.baselines SET completed=$2,phase='pending',blocked=NULL FROM fenced WHERE tenant_id=$1::uuid")
                    .bind(&tenant).bind(Value::Object(completed.clone())).execute(&mut *c).await.map_err(|_|Error::CommitUnknown)?;
                advanced += 1;
            }
            Err(error) => {
                let reason = blocked_reason(&error);
                if reason != "outcome_unknown"
                    && cutoff.is_expired(rss_request_context::Clock::now(
                        &crate::lifecycle::RuntimeTimer,
                    ))
                {
                    return Ok((None, advanced));
                }
                eprintln!("baseline step {} blocked: {}", step.key, error);
                sqlx::query("WITH fenced AS MATERIALIZED (SELECT rss_transactional_messaging.check_execution()) UPDATE mdm_initialization.baselines SET phase='blocked',blocked=$2 FROM fenced WHERE tenant_id=$1::uuid").bind(&tenant).bind(reason).execute(&mut *c).await.map_err(|_|Error::CommitUnknown)?;
                return if reason == "outcome_unknown" {
                    Err(error)
                } else {
                    Ok((None, advanced))
                };
            }
        }
    }
    if stop.is_cancelled() {
        return Ok((None, advanced));
    }
    sqlx::query(
        "WITH fenced AS MATERIALIZED (SELECT rss_transactional_messaging.check_execution()) UPDATE mdm_initialization.baselines SET phase=$2,blocked=$3 FROM fenced WHERE tenant_id=$1::uuid",
    )
    .bind(&tenant)
    .bind("configured")
    .bind(Option::<&str>::None)
    .execute(&mut *c)
    .await
    .map_err(|_| Error::CommitUnknown)?;
    Ok((Some(execution), advanced))
}
async fn finish_management(
    state: &Service,
    c: &mut sqlx::PgConnection,
    tenant: &str,
    execution: rss_transactional_messaging::fence::ExecutionBinding,
    cutoff: rss_request_context::Deadline,
) -> Result<bool, Error> {
    let blocked = match &state.telemetry {
        Some(telemetry) => {
            telemetry
                .admit_default(
                    execution,
                    rss_transactional_messaging::policy::OperationDeadline::from_cutoff(
                        cutoff,
                        &crate::lifecycle::RuntimeTimer,
                    ),
                )
                .await
                .map_err(|error| match error {
                    rss_mdm_telemetry_service::Error::Unknown => Error::CommitUnknown,
                    rss_mdm_telemetry_service::Error::Denied => Error::Forbidden,
                    _ => Error::Unavailable(crate::Failure::Database),
                })?;
            false
        }
        None => true,
    };
    sqlx::query("WITH fenced AS MATERIALIZED (SELECT rss_transactional_messaging.check_execution()) UPDATE mdm_initialization.baselines SET management_ready=$2, phase=CASE WHEN $2 THEN 'pending' ELSE 'blocked' END, blocked=CASE WHEN $2 THEN NULL ELSE 'telemetry_backend' END FROM fenced WHERE tenant_id=$1::uuid")
                    .bind(tenant).bind(!blocked).execute(&mut *c).await.map_err(|_| Error::CommitUnknown)?;
    Ok(!blocked)
}
// Owner wrappers retain the semantic category at this orchestration boundary.
fn blocked_reason(error: &Error) -> &'static str {
    use rss_mdm_authorization_service::Error as A;
    use rss_mdm_content_service::{Error as C, service::Error as U};
    use rss_mdm_inventory_service::Error as I;
    use rss_mdm_policy_service::Error as P;
    use rss_mdm_resource_service::Error as R;
    match error {
        Error::Forbidden
        | Error::Unauthorized
        | Error::Authorization(A::Forbidden | A::Unauthorized)
        | Error::Policy(P::Forbidden | P::Unauthorized)
        | Error::Scope(
            rss_mdm_scope_service::Error::Forbidden | rss_mdm_scope_service::Error::Unauthorized,
        )
        | Error::Resource(R::Forbidden | R::Unauthorized)
        | Error::Inventory(I::Forbidden | I::Unauthorized)
        | Error::Group(
            rss_mdm_group_service::Error::Forbidden | rss_mdm_group_service::Error::Unauthorized,
        )
        | Error::ContentRequest(U::Forbidden | U::Authorization(A::Forbidden | A::Unauthorized)) => {
            "authorization"
        }
        Error::Conflict
        | Error::Authorization(A::Conflict)
        | Error::Policy(P::Conflict | P::PolicyMissing | P::NotFound | P::ResourceMissing)
        | Error::Scope(
            rss_mdm_scope_service::Error::Conflict | rss_mdm_scope_service::Error::NotFound,
        )
        | Error::Resource(R::Conflict | R::Resource(_))
        | Error::Inventory(I::Conflict)
        | Error::Group(
            rss_mdm_group_service::Error::Conflict
            | rss_mdm_group_service::Error::NotFound
            | rss_mdm_group_service::Error::Group(_),
        )
        | Error::Content(C::Conflict)
        | Error::ContentRequest(U::Conflict | U::Missing | U::Content(C::Conflict))
        | Error::Inventory(I::NotFound) => "conflict",
        Error::Unsupported
        | Error::Policy(P::Unsupported)
        | Error::Scope(rss_mdm_scope_service::Error::Unsupported)
        | Error::Resource(R::Unsupported)
        | Error::ContentRequest(U::Unsupported) => "content",
        Error::CommitUnknown
        | Error::RollbackFailed
        | Error::Authorization(A::CommitUnknown | A::RollbackFailed)
        | Error::Policy(P::CommitUnknown | P::RollbackFailed)
        | Error::Scope(
            rss_mdm_scope_service::Error::CommitUnknown
            | rss_mdm_scope_service::Error::RollbackFailed,
        )
        | Error::Resource(R::CommitUnknown | R::RollbackFailed)
        | Error::Inventory(I::CommitUnknown | I::RollbackFailed)
        | Error::Group(
            rss_mdm_group_service::Error::CommitUnknown
            | rss_mdm_group_service::Error::RollbackFailed,
        )
        | Error::Content(C::CommitUnknown)
        | Error::ContentRequest(
            U::CommitUnknown | U::RollbackFailed | U::Content(C::CommitUnknown),
        ) => "outcome_unknown",
        _ => "storage",
    }
}
async fn execute(
    state: &Service,
    authority: &rss_mdm_authorization_service::baseline::Authority,
    tenant: Uuid,
    step: &Step,
    cutoff: rss_request_context::Deadline,
) -> Result<Value, Error> {
    let proof = authority.principal(&state.authorization, cutoff).await?;
    proof.require_initialization_target(&step.target)?;
    let audit = RequestAudit::new(
        rss_mdm_audit_integration::Origin::Background,
        rss_mdm_audit_integration::StorageProfile::Mdm,
        authority.binding()?,
        "baseline_initialize",
        rss_mdm_audit_integration::AuditIntent::Management,
    );
    proof.bind_audit(&audit)?;
    let operation = manifest::id(tenant, &format!("operation:{}", step.key));
    audit.owned_operation(
        rss_mdm_audit_integration::operation::OperationOwner::Initialization,
        operation,
        "baseline_initialize",
        rss_mdm_audit_integration::AuditIntent::Management,
    );
    let result = execute_owned(state, &proof, &audit, operation, step).await;
    audit.finalize(
        result
            .as_ref()
            .err()
            .map(|_| rss_mdm_audit_integration::FailureReason::Transaction),
    );
    result
}
async fn execute_owned(
    state: &Service,
    proof: &rss_mdm_authorization_service::context::AuthorizedPrincipal,
    audit: &RequestAudit,
    operation: Uuid,
    step: &Step,
) -> Result<Value, Error> {
    use rss_mdm_policy_service::operation::Operation;
    let target = || Uuid::parse_str(&step.target).map_err(|_| Error::Malformed);
    match &step.action {
        Action::Group { selector, name } => {
            let command = rss_mdm_group_service::Command::Group {
                id: target()?,
                change: Box::new(rss_mdm_group_service::operation::Operation {
                    operation_id: operation,
                    expected_revision: 0,
                    input: rss_mdm_group_service::GroupChange::CreateSystem {
                        selector: *selector,
                        presentation: serde_json::Map::from_iter([
                            ("name".into(), json!(name)),
                            (
                                "description".into(),
                                json!("成员由受管设备生命周期自动维护"),
                            ),
                        ]),
                    },
                }),
            };
            state
                .groups
                .execute_initialization(&command, audit, proof)
                .await
                .map_err(Error::from)
        }
        Action::Resource { expected, input } => {
            let command = rss_mdm_resource_service::Command::Resource {
                id: step.target.clone(),
                change: rss_mdm_resource_service::Operation {
                    operation_id: operation,
                    expected_revision: *expected,
                    input: serde_json::from_value(input.clone()).map_err(|_| Error::Malformed)?,
                },
            };
            state
                .resources
                .execute(&command, audit, proof)
                .await
                .map(|value| serde_json::to_value(value).expect("asset envelope serializes"))
                .map_err(Error::from)
        }
        Action::Upload {
            version,
            reference,
            platform,
            architecture,
            bytes,
        } => {
            let content = state.content_access.as_deref().ok_or(Error::Unsupported)?;
            rss_mdm_content_service::service::upload(
                content,
                rss_mdm_content_service::service::UploadAuthority::initialization(proof)
                    .map_err(Error::from)?,
                audit,
                &step.target,
                &rss_mdm_content_service::service::Selection {
                    version: version.clone(),
                    variant: match architecture {
                        rss_mdm_resource::Architecture::X86_64 => "x86_64",
                        rss_mdm_resource::Architecture::Aarch64 => "aarch64",
                    }
                    .into(),
                    platform: *platform,
                    architecture: *architecture,
                    artifact: Some(reference.clone()),
                    operation: Some(operation),
                },
                bytes.as_slice(),
            )
            .await
            .map_err(Error::from)?;
            Ok(json!({"uploaded":true}))
        }
        Action::Field { definition } => {
            let command = rss_mdm_inventory_service::assets::Command::FieldWrite {
                field: definition.key,
                change: rss_mdm_inventory_service::operation::Operation {
                    operation_id: operation,
                    expected_revision: 0,
                    input: rss_mdm_inventory_service::assets::FieldChange::Put {
                        definition: Box::new(definition.clone()),
                    },
                },
            };
            state
                .assets
                .execute_initialization(&command, audit, proof)
                .await
                .map(|value| serde_json::to_value(value).expect("asset envelope serializes"))
                .map_err(Error::from)
        }
        Action::Retention { policy } => {
            let command = rss_mdm_inventory_service::assets::Command::RetentionWrite {
                change: rss_mdm_inventory_service::operation::Operation {
                    operation_id: operation,
                    expected_revision: 0,
                    input: policy.clone(),
                },
            };
            state
                .assets
                .execute_initialization(&command, audit, proof)
                .await
                .map(|value| serde_json::to_value(value).expect("asset envelope serializes"))
                .map_err(Error::from)
        }
        Action::Policy { definition } => {
            let policies = &state.policies;
            policies
                .change(
                    proof,
                    target()?,
                    &Operation {
                        operation_id: operation,
                        expected_revision: 0,
                        input: rss_mdm_policy_service::management::Change::Put {
                            enabled: true,
                            definition: Box::new(definition.clone()),
                        },
                    },
                    audit,
                )
                .await
                .map(|view| serde_json::to_value(view).expect("policy view serializes"))
                .map_err(Error::from)
        }
    }
}

/// Persist the first-install intent with its own audited transaction and original authority.
pub(crate) async fn reserve(
    pool: &sqlx::PgPool,
    store: &rss_mdm_audit_integration::AuditStore,
    authority: rss_mdm_authorization_service::baseline::Authority,
) -> Result<(), Error> {
    let tenant = Uuid::parse_str(&authority.user().tenant_id).map_err(|_| Error::Malformed)?;
    // Repeated deployment retains the original immutable intent, even when the
    // bundled catalog has changed. The original provisioning owner already audited it.
    if status(pool, &tenant.to_string()).await?.is_some() {
        return Ok(());
    }
    let operation = manifest::id(tenant, "intent");
    let audit = RequestAudit::new(
        rss_mdm_audit_integration::Origin::Background,
        rss_mdm_audit_integration::StorageProfile::Mdm,
        authority.binding()?,
        "baseline_initialize",
        rss_mdm_audit_integration::AuditIntent::Management,
    );
    audit.set_principal(
        &authority.user().principal_id,
        &authority.user().instance_id,
    );
    audit.owned_operation(
        rss_mdm_audit_integration::operation::OperationOwner::Initialization,
        operation,
        "baseline_initialize",
        rss_mdm_audit_integration::AuditIntent::Management,
    );
    let fact = rss_mdm_audit_integration::Fact::business(
        &audit,
        rss_mdm_audit_integration::operation::OperationOwner::Initialization,
        &format!("baseline:{operation}"),
        200,
        "success",
        None,
    )?;
    let budget =
        rss_mdm_audit_integration::budget::AuditBudget::new(std::time::Duration::from_secs(6));
    let result = store
        .write(
            audit.binding()?,
            &budget.source_control(),
            (store, authority, fact),
            |(store, authority, fact), tx| {
                Box::pin(async move {
                    let authority = authority.clone();
                    let inserted = tx
                        .with_connection(move |c| {
                            Box::pin(async move {
                                reserve_on(c, &authority)
                                    .await
                                    .map_err(|_| rss_mdm_audit_integration::Error::Receipt)
                            })
                        })
                        .await?;
                    (if !inserted {
                        Ok(())
                    } else {
                        store.append(tx, fact).await
                    })?;
                    Ok::<_, rss_mdm_audit_integration::Error>(())
                })
            },
        )
        .await;
    let result = result.fold(
        |_| Ok(()),
        |_| Err(Error::Unavailable(crate::Failure::Database)),
        |_| Err(Error::Unavailable(crate::Failure::Database)),
        |_| Err(Error::RollbackFailed),
        |_| Err(Error::CommitUnknown),
        |_| Err(Error::Unavailable(crate::Failure::Database)),
    );
    audit.finalize(
        result
            .as_ref()
            .err()
            .map(|_| rss_mdm_audit_integration::FailureReason::Transaction),
    );
    result
}

pub(crate) async fn status(
    pool: &sqlx::PgPool,
    tenant: &str,
) -> Result<Option<(String, Option<String>, u64, u64)>, Error> {
    use sqlx::Acquire;
    let mut c = pool
        .acquire()
        .await
        .map_err(|_| Error::Unavailable(crate::Failure::Database))?;
    let mut tx = c
        .begin()
        .await
        .map_err(|_| Error::Unavailable(crate::Failure::Database))?;
    sqlx::query(
        "SELECT set_config('rss.tenant_id',$1,true),set_config('statement_timeout','2000',true)",
    )
    .bind(tenant)
    .execute(&mut *tx)
    .await
    .map_err(|_| Error::Unavailable(crate::Failure::Database))?;
    let row=sqlx::query("SELECT phase,blocked,manifest,completed FROM mdm_initialization.baselines WHERE tenant_id=$1::uuid").bind(tenant).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable(crate::Failure::Database))?;
    tx.rollback()
        .await
        .map_err(|_| Error::Unavailable(crate::Failure::Database))?;
    let Some(row) = row else { return Ok(None) };
    let manifest: Manifest =
        serde_json::from_value(row.try_get("manifest").map_err(|_| Error::Malformed)?)
            .map_err(|_| Error::Malformed)?;
    let completed: serde_json::Map<String, Value> =
        serde_json::from_value(row.try_get("completed").map_err(|_| Error::Malformed)?)
            .map_err(|_| Error::Malformed)?;
    let mut assets = 0;
    let mut telemetry = 0;
    for step in manifest
        .steps
        .iter()
        .filter(|s| !completed.contains_key(&s.key))
    {
        if step.key.starts_with("performance:")
            || step.key.starts_with("profile:")
            || step.key.starts_with("field:")
        {
            telemetry += 1;
        } else {
            assets += 1;
        }
    }
    Ok(Some((
        row.try_get("phase").map_err(|_| Error::Malformed)?,
        row.try_get("blocked").map_err(|_| Error::Malformed)?,
        assets,
        telemetry,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owner_errors_keep_actionable_initialization_diagnostics() {
        assert_eq!(
            blocked_reason(&rss_mdm_authorization_service::Error::Forbidden.into()),
            "authorization"
        );
        assert_eq!(
            blocked_reason(&rss_mdm_inventory_service::Error::Conflict.into()),
            "conflict"
        );
        assert_eq!(
            blocked_reason(&rss_mdm_inventory_service::Error::Conflict.into()),
            "conflict"
        );
        assert_eq!(
            blocked_reason(&rss_mdm_content_service::service::Error::Unsupported.into()),
            "content"
        );
        assert_eq!(
            blocked_reason(
                &rss_mdm_content_service::service::Error::Content(
                    rss_mdm_content_service::Error::CommitUnknown
                )
                .into()
            ),
            "outcome_unknown"
        );
    }
}
