//! Compose the RSS terminal scheduling decision with the product task result.
//! ref: rss crates/reconcile/src/ports.rs, crates/reconcile-postgres/src/messaging.rs@ec67bd142d70cb8f0d56feae636ac9471e7471fc
use super::*;
use rss_reconcile::{
    ClaimBatch, Completion, Control, DurableStore, Error as ReconcileError, ErrorKind,
    ReconcileStep, ResourceSet, Scope, Target, Timer,
};
use rss_reconcile_postgres::{PgClaim, ProtectedStep};
impl DurableStore for PolicyWork {
    type Claim = PgClaim;
    async fn wake<T: Timer>(
        &self,
        target: &Target,
        resources: &ResourceSet,
        control: &Control<'_, T>,
    ) -> std::result::Result<(), ReconcileError> {
        self.check_scope(target.scope())?;
        if (crate::configuration::recovery::owns_entity(target.entity())
            && self.service.configuration.is_none())
            || target.entity().starts_with("event:")
                != (target.scope().reconciler() == jobs::event_domain(self.profile()))
        {
            return Err(ReconcileError::new(ErrorKind::Invariant));
        }
        self.store.wake(target, resources, control).await
    }
    async fn bind_resources<T: Timer>(
        &self,
        target: &Target,
        resources: &ResourceSet,
        control: &Control<'_, T>,
    ) -> std::result::Result<(), ReconcileError> {
        self.check_scope(target.scope())?;
        if (crate::configuration::recovery::owns_entity(target.entity())
            && self.service.configuration.is_none())
            || target.entity().starts_with("event:")
                != (target.scope().reconciler() == jobs::event_domain(self.profile()))
        {
            return Err(ReconcileError::new(ErrorKind::Invariant));
        }
        self.store.bind_resources(target, resources, control).await
    }
    async fn claim_due<T: Timer>(
        &self,
        scope: &Scope,
        limit: usize,
        scan_budget: u32,
        lease: Duration,
        control: &Control<'_, T>,
    ) -> std::result::Result<ClaimBatch<PgClaim>, ReconcileError> {
        self.check_scope(scope)?;
        self.resume_calendar(scope, control).await?;
        let result = self
            .store
            .claim_due(scope, limit, scan_budget, lease, control)
            .await;
        self.service.record_scan(scope, result.as_ref().map(|_| ()));
        result
    }
    async fn renew<T: Timer>(
        &self,
        claim: &PgClaim,
        lease: Duration,
        control: &Control<'_, T>,
    ) -> std::result::Result<(), ReconcileError> {
        self.check_claim(claim)?;
        self.store.renew(claim, lease, control).await
    }
    async fn release<T: Timer>(
        &self,
        claim: &PgClaim,
        control: &Control<'_, T>,
    ) -> std::result::Result<(), ReconcileError> {
        self.check_claim(claim)?;
        self.store.release(claim, control).await
    }
    fn finish<T: Timer>(
        &self,
        claim: &PgClaim,
        completion: Completion,
        control: &Control<'_, T>,
    ) -> impl std::future::Future<Output = std::result::Result<(), ReconcileError>> + Send {
        let profile = self.profile();

        Box::pin(async move {
            self.check_claim(claim)?;
            // RSS settles with the runner's lifetime control, not the attempt control.
            // Never turn an unbounded process lifetime into PostgreSQL statement_timeout.
            let settlement = control.child(Duration::from_secs(6));
            let control = &settlement;
            let calendar = jobs::calendar_epoch(claim.target().entity()).is_some();
            let configuration =
                crate::configuration::recovery::owns_entity(claim.target().entity());
            let configuration_inputs =
                rss_mdm_work_page::epoch::input(claim.target().entity(), "configuration-inputs")
                    .is_some();
            let binding = match self.binding_for(claim, control).await? {
                ClaimBinding::Active(binding) => binding,
                ClaimBinding::Retired(current) => {
                    if matches!(
                        completion,
                        Completion::Retry { .. } | Completion::Suspended { .. }
                    ) {
                        // The runner emits its prior failure after finish. Keep a clean
                        // observation due to settle both that failure and the original claim.
                        return self
                            .store
                            .finish(
                                claim,
                                Completion::Reobserve(crate::worker_wake::RECOVERY),
                                control,
                            )
                            .await;
                    }
                    if configuration {
                        crate::transaction::inspect_budget(
                            &self.service.runtime,
                            current,
                            rss_transactional_messaging::policy::OperationDeadline::from_remaining(
                                control.remaining(),
                            ),
                            (&self.service, claim.target().entity()),
                            |(service, entity), tx| {
                                Box::pin(async move {
                                    let messaging = &service.reconcile_messaging;
                                    if configuration_inputs {
                                        crate::configuration::wake::inputs_in(
                                            profile, messaging, tx,
                                        )
                                        .await?;
                                    } else {
                                        let config = service
                                            .configuration
                                            .as_ref()
                                            .ok_or(Error::Unsupported)?;
                                        if let Some(device) = config.device_in(tx, entity).await? {
                                            config.wake_devices_in(tx, &[device]).await?;
                                        }
                                    }
                                    Ok(())
                                })
                            },
                        )
                        .await
                        .map_err(reconcile_error)?;
                    }
                    self.store
                        .finish(claim, Completion::Converged, control)
                        .await?;
                    self.service
                        .record_settled(claim.target(), Completion::Converged);
                    return Ok(());
                }
            };
            if configuration_inputs && matches!(completion, Completion::Suspended { .. }) {
                let result = self
                    .service
                    .runtime
                    .local_tx_with_context(
                        binding,
                        rss_transactional_messaging::policy::OperationDeadline::from_remaining(
                            control.remaining(),
                        ),
                        (&self.service, claim),
                        |(service, claim), tx| {
                            Box::pin(async move {
                                service
                                    .audit_store
                                    .bind_in(tx)
                                    .await
                                    .map_err(PgError::from)?;
                                service
                                    .reconcile_messaging
                                    .protect_in(tx, claim, &service.audit_store, |audit, tx| {
                                        Box::pin(async move {
                                            crate::configuration::source_changes::fail_in(
                                                binding, tx, audit,
                                            )
                                            .await
                                            .map(ProtectedStep::Ready)
                                            .map_err(|e| fault(e, &Mutex::new(None)))
                                        })
                                    })
                                    .await
                            })
                        },
                    )
                    .await
                    .fold(
                        Ok,
                        |e| Err(storage_error(e)),
                        |e| Err(storage_error(e)),
                        |_| Err(ReconcileError::new(ErrorKind::RollbackFailed)),
                        |_| Err(ReconcileError::new(ErrorKind::CommitUnknown)),
                        |e| Err(storage_error(e)),
                    )?;
                if let ReconcileStep::Deferred(_) = result {
                    return Err(ReconcileError::new(ErrorKind::BindingChanged));
                }
            }
            if !calendar && !configuration && matches!(completion, Completion::Suspended { .. }) {
                let entity = claim.target().entity();
                let id = jobs::target_job(entity).and_then(|s| Uuid::parse_str(s).ok());
                if id.is_none() {
                    return Err(ReconcileError::new(ErrorKind::Invariant));
                }
                let step = self
                    .work_owner(entity)?
                    .0
                    .local_tx_with_context(
                        binding,
                        rss_transactional_messaging::policy::OperationDeadline::from_remaining(
                            control.remaining(),
                        ),
                        (
                            claim,
                            self.application(entity)?,
                            self.work_owner(entity)?.1,
                            self.work_owner(entity)?.2,
                        ),
                        |(claim, context, messaging, audit_store), tx| {
                            Box::pin(async move {
                                audit_store.bind_in(tx).await.map_err(PgError::from)?;

                                messaging
                                    .protect_in(
                                        tx,
                                        claim,
                                        (context, audit_store),
                                        |(_, audit_store), tx| {
                                            Box::pin(async move {
                                                let result = match id {
                                                    Some(id) => {
                                                        crate::worker::jobs::finish_job_in(
                                                            binding,
                                                            profile,
                                                            tx,
                                                            audit_store,
                                                            id,
                                                            Some("automation_suspended"),
                                                        )
                                                        .await
                                                    }
                                                    None => Err(crate::Error::Malformed.into()),
                                                };
                                                result
                                                    .map(ProtectedStep::Ready)
                                                    .map_err(|e| fault(e, &Mutex::new(None)))
                                            })
                                        },
                                    )
                                    .await
                            })
                        },
                    )
                    .await
                    .fold(
                        Ok,
                        |error| Err(storage_error(error)),
                        |error| Err(storage_error(error)),
                        |_| Err(ReconcileError::new(ErrorKind::RollbackFailed)),
                        |_| Err(ReconcileError::new(ErrorKind::CommitUnknown)),
                        |error| Err(storage_error(error)),
                    )?;
                if let ReconcileStep::Deferred(_) = step {
                    return Err(ReconcileError::new(ErrorKind::BindingChanged));
                }
            }
            let scheduled = if calendar && completion == Completion::Converged {
                Completion::Reobserve(crate::worker_wake::RECOVERY)
            } else {
                completion
            };
            self.store.finish(claim, scheduled, control).await?;
            self.service.record_settled(claim.target(), completion);
            if let Completion::Suspended { failures } = completion {
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"mdm_automation_terminal_attempt","target":claim.target().entity(),"failures":failures})
                );
            }
            Ok(())
        })
    }
}
