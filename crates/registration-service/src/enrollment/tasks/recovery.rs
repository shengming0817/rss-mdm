//! Durable Enrollment recovery retains uncertainty until original-attempt evidence arrives.
use crate::enrollment::tasks::{Result, Service, runs::Run, storage};
use rss_mdm_audit_integration::Fact;
use rss_mdm_task_state::{Cancellation, Execution};

use rss_transactional_messaging_postgres::PgTransaction;
use uuid::Uuid;
pub async fn audit_recovery(
    binding: rss_transactional_messaging::fence::ExecutionBinding,
    service: &Service,
    tx: &mut PgTransaction<'_>,
    run: &Run,
    previous: &rss_mdm_task_state::RunState,
) -> Result<()> {
    if *previous != run.state {
        let audit = rss_mdm_audit_integration::RequestAudit::new(
            rss_mdm_audit_integration::Origin::Background,
            service.profile(),
            binding,
            "command_reconcile",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        audit.identify_service("enrollment-recovery");
        audit.owned_operation(
            rss_mdm_audit_integration::operation::OperationOwner::EnrollmentTask,
            run.id,
            "command_reconcile",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        audit.plan(run.policy_version);
        audit.target_device(&run.target.device);
        let bytes =
            crate::enrollment::tasks::checked_input(serde_json::to_vec(&(&previous, &run.state)))?;
        use sha2::Digest;
        let fact = Fact::business(
            &audit,
            rss_mdm_audit_integration::operation::OperationOwner::EnrollmentTask,
            &format!(
                "enrollment:{}:recover:{:x}",
                run.id,
                sha2::Sha256::digest(&bytes)
            ),
            200,
            "success",
            None,
        )?
        .with_details(serde_json::json!({"before":previous,"after":run.state}))?
        .with_activity(&crate::enrollment::tasks::activity::run(
            run,
            rss_mdm_audit_integration::activity::ActivityPhase::Reconciled,
        ))?;
        audit.finalize(None);
        service
            .transactions
            .audit_store
            .append_in(tx, &fact)
            .await?;
    }
    Ok(())
}
impl Service {
    pub async fn accept_action_dispatch(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        id: Uuid,
        fingerprint: Vec<u8>,
    ) -> rss_transactional_messaging::transaction::LocalTxAttempt<(), crate::enrollment::tasks::Error>
    {
        let profile = self.profile();

        let audit = rss_mdm_audit_integration::RequestAudit::new(
            rss_mdm_audit_integration::Origin::Background,
            profile,
            binding,
            "command_dispatch",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        audit.owned_operation(
            rss_mdm_audit_integration::operation::OperationOwner::EnrollmentTask,
            id,
            "command_dispatch",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        audit.target(&id.to_string());
        audit.identify_service("enrollment-dispatch");
        let result = rss_mdm_audit_integration::command_transaction::Transaction::<
            crate::enrollment::tasks::transaction::Fault,
        >::run_attempt(
            &self.transactions.audit_store,
            &self.transactions.runtime,
            binding,
            &audit,
            crate::enrollment::tasks::transaction::deadline(),
            (self, id, fingerprint, &audit),
            |ctx, tx| {
                Box::pin(async move {
                    let (service, id, fingerprint, audit) = ctx;
                    crate::enrollment::tasks::transaction::prepare_audit_in(
                        &service.transactions.audit_store,
                        tx,
                        audit,
                        &[],
                    )
                    .await?;
                    let run = storage::read_run(profile, tx, *id).await?;
                    let fact = Fact::business(
                        audit,
                        rss_mdm_audit_integration::operation::OperationOwner::EnrollmentTask,
                        &format!("enrollment:{id}:dispatch"),
                        200,
                        "success",
                        None,
                    )?
                    .with_activity(
                        &crate::enrollment::tasks::activity::run(
                            &run,
                            rss_mdm_audit_integration::activity::ActivityPhase::Dispatched,
                        ),
                    )?;
                    let tenant = tx.tenant_id().to_string();
                    let id = id.to_string();
                    let fingerprint = fingerprint.clone();
                    let old = tx
                        .with_connection(move |c| {
                            Box::pin(async move {
                                let old = sqlx::query_scalar::<_, bool>(
                                    crate::storage_profile::sql(profile)
                                        .enrollment_tasks_recovery_accept_action_dispatch_1,
                                )
                                .bind(&tenant)
                                .bind(&id)
                                .bind(&fingerprint)
                                .fetch_optional(&mut *c)
                                .await?;
                                if old == Some(false) {
                                    sqlx::query(
                                        crate::storage_profile::sql(profile)
                                            .enrollment_tasks_recovery_accept_action_dispatch_2,
                                    )
                                    .bind(tenant)
                                    .bind(id)
                                    .execute(c)
                                    .await?;
                                }
                                Ok(old)
                            })
                        })
                        .await?
                        .ok_or(crate::enrollment::tasks::Error::Unavailable)?;
                    if old {
                        audit.management_result(
                            rss_mdm_audit_integration::ManagementResult::Replayed,
                        );
                    }
                    (if old {
                        Ok(())
                    } else {
                        service.transactions.audit_store.append_in(tx, &fact).await
                    })?;
                    Ok(())
                })
            },
        )
        .await;
        audit.finalize(
            result
                .as_ref()
                .into_result()
                .err()
                .map(|_| rss_mdm_audit_integration::FailureReason::Transaction),
        );
        result
    }
}

pub async fn recover_one(
    binding: rss_transactional_messaging::fence::ExecutionBinding,
    profile: rss_mdm_install_support::StorageProfile,
    service: &Service,
    tx: &mut PgTransaction<'_>,
    id: Uuid,
) -> Result<()> {
    service.transactions.validate_in(tx)?;
    let target = storage::read_run(profile, tx, id).await?.target;
    storage::lock_device(profile, tx, &target.device).await?;
    let now = storage::now(tx).await?;
    let mut run = storage::load_run(profile, tx, id).await?;
    let plan =
        crate::enrollment::tasks::policy::read_in(&service.transactions, tx, run.policy_version)
            .await?;
    let tenant = tx.tenant_id().to_string();
    let stale = tx
        .with_connection(move |c| {
            Box::pin(crate::device::read::inactive_in(
                profile,
                c,
                tenant,
                target.device,
            ))
        })
        .await?;
    let previous = run.state.clone();
    if stale || !plan.active {
        run.state.cancel();
    }
    run.state.expire(now);
    if run.state.execution == Execution::NotStarted
        && run.state.cancellation == Cancellation::Requested
    {
        run.state.cancel();
    }
    storage::save_run(profile, &service.transactions, tx, &run).await?;
    audit_recovery(binding, service, tx, &run, &previous).await
}
