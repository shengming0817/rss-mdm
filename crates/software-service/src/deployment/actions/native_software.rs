//! Native protocol operations belong to the original shared software run.
use super::storage as db;
use crate::deployment::{Error, Result, SoftwareService, storage};
use rss_device_command::Store;
use rss_mdm_task_state::{Cancellation, Execution};
use rss_transactional_messaging_postgres::PgTransaction;
pub async fn advance_run(
    execution: rss_transactional_messaging::fence::ExecutionBinding,
    service: &SoftwareService,
    tx: &mut PgTransaction<'_>,
    run: &mut db::Run,
    policy: &crate::deployment::sources::software::SoftwareExecutionPolicy,
    now: i64,
) -> Result<()> {
    let tenant = tx.tenant_id().to_string();
    let id = run.id;
    let operation: Option<String> = tx.with_connection(move|c|Box::pin(async move {
        sqlx::query_scalar("SELECT d.status FROM mdm_software_deployment.operations o JOIN rss_device_command.commands d ON(d.tenant_id,d.command_id)=(o.tenant_id,o.id::text) WHERE o.tenant_id=$1::uuid AND o.id=$2").bind(tenant).bind(id).fetch_optional(c).await
    })).await?;
    if let Some(status) = operation {
        return observe_run(execution, service, tx, run, policy, now, &status).await;
    }
    if run.state.execution != Execution::NotStarted
        || run.state.cancellation != Cancellation::None
        || run.available_at > now
        || run.deadline <= now
        || !service
            .transactions
            .inputs
            .materials
            .software_distribution
            .mdm_enabled
    {
        return Ok(());
    }
    let tenant = tx.tenant_id().to_string();
    let id = run.id;
    let accepted=tx.with_connection(move|c|Box::pin(async move { sqlx::query_scalar::<_,bool>("SELECT gateway_accepted FROM mdm_software_deployment.action_runs WHERE tenant_id=$1::uuid AND id=$2").bind(tenant).bind(id).fetch_one(c).await })).await?;
    if !accepted {
        return Ok(());
    }
    let crate::deployment::native_software::TargetAdmission::Eligible(
        crate::deployment::native_software::NativeTarget {
            target,
            platform: p,
            architecture: a,
        },
    ) = crate::deployment::native_software::target_admission_in(
        service.transactions.inventory.clone(),
        tx,
        &run.target.device,
    )
    .await?
    else {
        return Ok(());
    };
    if target.device != run.target.device
        || !policy
            .assignment
            .authorized_run_in(
                &service.transactions.admission(),
                tx,
                &run.target.device,
                p,
                a,
                now,
            )
            .await?
    {
        return Ok(());
    }
    let native = policy
        .assignment
        .frozen
        .native
        .as_ref()
        .ok_or(Error::Unsupported)?;
    let package = native
        .packages
        .get(&rss_mdm_policy::SoftwareTarget::new(p, a))
        .ok_or(Error::Unsupported)?;
    let input = crate::deployment::Create {
        operation_id: run.id,
        input_version: policy.id.to_string(),
        target: crate::deployment::NativeTarget::Device,
        task: native.task(
            package,
            run.id,
            &service.transactions.protection,
            execution.tenant(),
        )?,
        deadline: run.deadline,
    };
    let authority = crate::deployment::authority::Authority::Software {
        origin: run.origin,
        retirement: run.retirement,
        target: rss_mdm_policy::SoftwareTarget::new(p, a),
        tenant: tx.tenant_id().to_string(),
        version: policy.id,
        device: run.target.device,
        operation: run.id,
        required: vec![crate::deployment::authorization::Permission::SoftwareDeploy],
    };
    let audit = rss_mdm_audit_integration::RequestAudit::new(
        rss_mdm_audit_integration::Origin::Background,
        rss_mdm_audit_integration::StorageProfile::Mdm,
        execution,
        "command_accept",
        rss_mdm_audit_integration::AuditIntent::Management,
    );
    audit.identify_service("native-software");
    audit.operation(
        run.id,
        "command_accept",
        rss_mdm_audit_integration::AuditIntent::Management,
    );
    audit.plan(policy.id);
    audit.target_device(&run.target.device);
    let fingerprint = crate::deployment::protection::fingerprint(
        &service.transactions.protection,
        execution.tenant(),
        &run.target.device,
        "software-install-command/v1",
        &(&input, policy.id),
    )?;
    service
        .transactions
        .queue_authorized_in(
            tx,
            &run.target.device,
            &input,
            authority,
            fingerprint,
            &audit,
        )
        .await?;
    audit.finalize(None);
    run.state.claim(run.id, now)?;
    run.state.received(run.id, now)?;
    run.state.start(run.id, now)?;
    Ok(())
}

/// Read an existing operation's evidence; this path cannot create or dispatch a command.
#[expect(
    clippy::cognitive_complexity,
    reason = "native receipt and effect predicates retain the original Run identity"
)]
async fn observe_run(
    execution: rss_transactional_messaging::fence::ExecutionBinding,
    service: &SoftwareService,
    tx: &mut PgTransaction<'_>,
    run: &mut db::Run,
    policy: &crate::deployment::sources::software::SoftwareExecutionPolicy,
    now: i64,
    status: &str,
) -> Result<()> {
    let tenant = tx.tenant_id().to_string();
    let id = run.id;
    let dispatched = tx
        .with_connection(move |c| {
            Box::pin(async move {
                Ok(crate::deployment::agent_install::dispatched_on(c, &tenant, id).await)
            })
        })
        .await??;
    if !dispatched
        && (run.state.cancellation != Cancellation::None
            || !service
                .transactions
                .inputs
                .materials
                .software_distribution
                .mdm_enabled
            || run.deadline <= now
            || matches!(status, "failed" | "rejected" | "expired" | "cancelled"))
    {
        run.state.execution = Execution::NotStarted;
        run.state.cancellation = Cancellation::Confirmed;
        run.result = Some(super::result::RunResult::NativeSoftware(
            super::result::NativeSoftware::NotStarted { operation: run.id },
        ));
        return Ok(());
    }
    let op = storage::load(tx, &service.transactions.protection, run.id).await?;
    let command = service.transactions.required_command(tx, &op).await?;
    let observation = crate::deployment::protocol::observation(
        tx,
        service.transactions.windows_results.clone(),
        service.transactions.apple_results.clone(),
        &op,
        command.status(),
        true,
    )
    .await?;
    let apple_received = matches!(
        &observation,
        crate::deployment::queries::records::NativeObservation::Apple {
            facts: rss_mdm_apple_mdm::native::evidence::ReadEvidence::Command { receipts, .. },
            ..
        } if receipts.iter().any(|receipt| {
            use rss_mdm_apple_mdm::native::evidence::{Phase, ReceiptState};
            receipt.accepted && receipt.phase == Phase::Execute
                && matches!(receipt.state, ReceiptState::Acknowledged | ReceiptState::Error)
        })
    );
    if let crate::deployment::queries::records::NativeObservation::Windows { receipts, .. } =
        observation
    {
        let latest = receipts
            .iter()
            .filter(|r| {
                r.phase == crate::deployment::AttemptPhase::Observe
                    && r.accepted == Some(true)
                    && r.result_accepted == Some(true)
                    && r.status == Some(200)
            })
            .map(|r| r.ordinal)
            .max();
        if let Some(latest) = latest {
            let value = |suffix: &str| {
                receipts
                    .iter()
                    .find(|r| {
                        r.ordinal == latest
                            && r.uri.as_deref().is_some_and(|uri| uri.ends_with(suffix))
                            && r.accepted == Some(true)
                            && r.result_accepted == Some(true)
                            && r.status == Some(200)
                    })
                    .and_then(|r| r.value.as_deref())
            };
            let verified = match &op.request.task {
                crate::deployment::Task::Windows {
                    request: rss_mdm_windows_mdm::native::Execution::Msi { job },
                } => {
                    value("/Status") == Some("70")
                        && value("/Version") == Some(job.version.as_str())
                }
                _ => policy
                    .assignment
                    .frozen
                    .native
                    .as_ref()
                    .ok_or(Error::Unsupported)?
                    .package_for_task(
                        run.id,
                        &service.transactions.protection,
                        execution.tenant(),
                        &op.request.task,
                    )?
                    .is_some_and(|p| match &p.identity {
                        crate::deployment::native::Identity::Msix { identity, .. } => {
                            matches!(value("/IsProvisioned"), Some("1" | "true"))
                                && value("/Version")
                                    == Some(
                                        identity.version.map(|v| v.to_string()).join(".").as_str(),
                                    )
                        }
                        _ => false,
                    }),
            };
            if verified {
                if !command.status().is_terminal() {
                    let report = crate::deployment::dc::DeviceReport {
                        source: crate::deployment::dc::ReportSource::Outbox,
                        scope: op.scope,
                        command_id: op.command_id()?,
                        coordinate: op.coordinate,
                        event: crate::deployment::dc::DeviceEvent::Reported(op.request.digest(
                            &service.transactions.protection,
                            execution.tenant(),
                            &op.device,
                        )?),
                    };
                    if service
                        .transactions
                        .store
                        .report(tx, &report)
                        .await?
                        .outcome
                        == crate::deployment::dc::Outcome::OutOfOrder
                    {
                        return Err(Error::Conflict.into());
                    }
                }
                run.state.result(run.id, true)?;
                run.result = Some(super::result::RunResult::NativeSoftware(
                    super::result::NativeSoftware::Verified {
                        operation: run.id,
                        effect_observed_at: now.checked_mul(1_000_000).ok_or(Error::Malformed)?,
                        effect_received_at: super::software::effect_received_at(tx).await?,
                    },
                ));
                return Ok(());
            }
        }
    }
    // Protocol acknowledgement does not prove the package's actual installed state.
    if (apple_received || matches!(status, "applied" | "failed" | "expired" | "cancelled"))
        && matches!(run.state.execution, Execution::Running | Execution::Unknown)
    {
        run.state.uncertain_result(run.id)?;
        run.result = Some(super::result::RunResult::NativeSoftware(
            super::result::NativeSoftware::Unknown {
                operation: run.id,
                protocol: status.into(),
            },
        ));
    }
    Ok(())
}

/// Authenticated protocol settlement may complete its original Run across scheduler generations.
pub(crate) async fn settle_operation_in(
    service: &SoftwareService,
    tx: &mut PgTransaction<'_>,
    op: &storage::Operation,
    status: rss_device_command::Status,
    audit: &rss_mdm_audit_integration::RequestAudit,
) -> Result<()> {
    if !matches!(
        op.authority,
        crate::deployment::authority::Authority::Software { .. }
    ) {
        return Ok(());
    }
    let mut run = db::load_run(tx, op.id).await?;
    if run.expected_epoch != op.expected_epoch || run.expected_epoch > tx.expected_epoch().get() {
        return Err(Error::Conflict.into());
    }
    if run.state.execution == Execution::Succeeded {
        return Ok(());
    }
    let db::ScheduledPolicy::Software(policy) =
        db::load_source(&service.transactions, tx, run.source).await?;
    let previous = run.state.clone();
    let execution = audit.binding()?;
    let now = storage::now(tx).await?;
    observe_run(
        execution,
        service,
        tx,
        &mut run,
        &policy,
        now,
        status.as_str(),
    )
    .await?;
    if run.result.is_some() {
        db::save_native_observation(
            &service.transactions.policy_reader,
            &service.transactions.reconcile_messaging,
            tx,
            &run,
        )
        .await?;
        super::recovery::audit_recovery(execution, service, tx, &run, &previous).await?;
    }
    Ok(())
}
