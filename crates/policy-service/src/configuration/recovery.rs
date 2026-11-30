//! Configuration work shares the Policy runner budget and preserves owner-local command decoding.
use super::*;
use rss_mdm_audit_integration::budget::RuntimeTimer;
use rss_mdm_audit_integration::{Fact, activity::*};
use rss_request_context::Deadline;
use rss_transactional_messaging::outbox::OutboxRelayStore;
use rss_transactional_messaging::policy::OperationDeadline;
use rss_transactional_messaging_postgres::PgOutboxStore;
pub(crate) fn owns_entity(entity: &str) -> bool {
    entity == "configuration-inputs"
        || entity
            .strip_prefix("configuration:")
            .is_some_and(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
}
impl Transactions {
    pub(crate) async fn device_in(
        &self,
        tx: &mut PgTransaction<'_>,
        entity: &str,
    ) -> Result<Option<rss_mdm_agent_wire::DeviceId>> {
        let digest = entity
            .strip_prefix("configuration:")
            .ok_or(Error::Malformed)?
            .to_owned();
        let tenant = tx.tenant_id().to_string();
        Ok(tx.with_connection(move|c|Box::pin(async move{
            sqlx::query_scalar("SELECT device FROM mdm_planning.configuration_devices WHERE tenant_id=$1::uuid AND mdm_planning.configuration_device_key(device)=$2").bind(tenant).bind(digest).fetch_optional(c).await.and_then(|id|id.map(crate::configuration::device_id).transpose())
        })).await?)
    }
    pub(crate) async fn work_pending_in(
        &self,
        tx: &mut PgTransaction<'_>,
        entity: &str,
    ) -> Result<bool> {
        if entity == "configuration-inputs" {
            return source_changes::pending_in(tx, self.source.clone()).await;
        }
        let Some(device) = self.device_in(tx, entity).await? else {
            return Ok(false);
        };
        let tenant = tx.tenant_id().to_string();
        Ok(tx.with_connection(move|c|Box::pin(async move{
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mdm_planning.configuration_devices WHERE tenant_id=$1::uuid AND device=$2 AND input_revision>observed_revision) OR EXISTS(SELECT 1 FROM mdm_planning.configuration_operations o LEFT JOIN rss_device_command.commands c ON(c.tenant_id,c.command_id)=(o.tenant_id,o.id::text) WHERE o.tenant_id=$1::uuid AND o.device=$2 AND(c.terminal_at IS NULL OR (c.command_id IS NULL OR c.version<>o.observed_command_version OR c.outbox_domain IS DISTINCT FROM $3 OR c.device_id IS DISTINCT FROM (SELECT a.command_device FROM mdm_access.command_authorities a WHERE a.tenant_id=o.tenant_id AND a.device=o.device)))) OR EXISTS(SELECT 1 FROM mdm_planning.configuration_recovery WHERE tenant_id=$1::uuid AND device=$2 AND recovery_after IS NOT NULL) OR EXISTS(SELECT FROM rss_device_command.commands c JOIN mdm_access.command_authorities a ON(a.tenant_id,a.command_device)=(c.tenant_id,c.device_id) LEFT JOIN mdm_planning.configuration_operations o ON(o.tenant_id,o.id::text,o.device)=(c.tenant_id,c.command_id,a.device) WHERE c.tenant_id=$1::uuid AND a.device=$2 AND c.outbox_domain=$3 AND o.id IS NULL)").bind(tenant).bind(device.into_uuid()).bind(messaging_domain().as_str().to_owned()).fetch_one(c).await
        })).await?)
    }
    pub(crate) async fn prepare_work_in(
        &self,
        tx: &mut PgTransaction<'_>,
        entity: &str,
        audit: &RequestAudit,
    ) -> Result<rss_reconcile::ReconcileStep<Option<rss_mdm_agent_wire::DeviceId>>> {
        let device = if entity.starts_with("configuration:") {
            let device = self.device_in(tx, entity).await?;
            if let Some(device) = &device {
                let tenant = tx.tenant_id().to_string();
                let selected = *device;
                let locked = tx
                    .with_connection(move |c| {
                        Box::pin(async move {
                            Ok(
                                rss_mdm_registration_service::lifecycle::try_lock_devices_in(
                                    rss_mdm_install_support::StorageProfile::Mdm,
                                    c,
                                    &tenant,
                                    &[selected],
                                )
                                .await,
                            )
                        })
                    })
                    .await??;
                if !locked {
                    return Ok(rss_reconcile::ReconcileStep::Deferred(
                        std::time::Duration::from_millis(50),
                    ));
                }
                storage::lock_device(tx, device).await?;
                let tenant = tx.tenant_id().to_string();
                let name = *device;
                tx.with_connection(move|c|Box::pin(async move{sqlx::query("SELECT input_revision FROM mdm_planning.configuration_devices WHERE tenant_id=$1::uuid AND device=$2 FOR UPDATE").bind(tenant).bind(name.into_uuid()).fetch_one(c).await?;Ok(())})).await?;
            }
            device
        } else {
            None
        };
        self.audit_store.prepare_in(tx, audit, &[]).await?;
        Ok(rss_reconcile::ReconcileStep::Ready(device))
    }
    pub(crate) async fn advance_work_in(
        &self,
        tx: &mut PgTransaction<'_>,
        entity: &str,
        device: Option<&rss_mdm_agent_wire::DeviceId>,
        cut: Option<&rss_mdm_inventory::AssetCut>,
        audit: &RequestAudit,
    ) -> Result<()> {
        if entity == "configuration-inputs" {
            source_changes::advance_in(tx, self, self.source.clone(), cut.ok_or(Error::Malformed)?)
                .await?;
            return source_changes::clear_failure_in(tx).await;
        }
        if let Some(device) = device {
            if claims::pending(tx, device).await? {
                self.reconcile_in(tx, device, audit).await?;
            }
            self.recover_device_in(tx, device, audit).await?;
        }
        Ok(())
    }
    async fn recover_device_in(
        &self,
        tx: &mut PgTransaction<'_>,
        device: &rss_mdm_agent_wire::DeviceId,
        audit: &RequestAudit,
    ) -> Result<()> {
        match storage::current_registration(
            tx,
            device,
            rss_mdm_registration_service::Purpose::Primary,
        )
        .await
        {
            Ok(_) => {
                rss_mdm_registration_service::command_authority::resolve_in(
                    &self.store,
                    tx,
                    device,
                )
                .await?;
            }
            Err(Fault::Request(Error::Conflict | Error::WindowsDeclaredEnrollmentNotReady)) => {}
            Err(e) => return Err(e),
        }
        let tenant = tx.tenant_id();
        let name = device.to_owned();
        let Some((command_device,_generation,epoch,cursor))=tx.with_connection(move|c|Box::pin(async move{
            sqlx::query_as::<_,(Uuid,i64,i64,Option<String>)>("SELECT a.command_device, a.generation, a.epoch, CASE WHEN r.authority_epoch = a.epoch THEN r.recovery_after END FROM mdm_access.command_authorities AS a LEFT JOIN mdm_planning.configuration_recovery AS r USING (tenant_id, device) WHERE a.tenant_id = CAST($1 AS uuid) AND a.device = $2 FOR UPDATE OF a").bind(tenant.to_string()).bind(name.into_uuid()).fetch_optional(c).await
        })).await? else{return Ok(())};
        let scope = dc::Scope::new(
            tenant,
            stored(dc::DeviceId::parse(&command_device.to_string()))?,
        );
        let after = cursor
            .as_deref()
            .map(dc::CommandId::parse)
            .transpose()
            .map_err(|_| Error::Unavailable(Failure::CommandInvariant))?;
        let candidates =
            command_candidates_in(tx, scope, device, after.as_ref(), self.recovery_batch).await?;
        let ids = candidates
            .operations
            .iter()
            .map(|(id, _)| dc::CommandId::parse(&id.to_string()))
            .collect::<std::result::Result<Vec<_>, _>>();
        let ids = stored(ids)?;
        let page = stored(dc::ExactCommandIds::new(&ids))?;
        let mut commands = self
            .store
            .recover_exact(tx, scope, page)
            .await?
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .ok_or(Error::Unavailable(Failure::CommandInvariant))?;
        for command in &mut commands {
            let id = stored(Uuid::parse_str(command.spec().id().as_str()))?;
            let operation = storage::load(tx, &self.protection, id).await?;
            if !command.status().is_terminal() {
                let now = storage::now(tx).await?;
                if !storage::authority_decision(&self.source, &self.protection, tx, &operation, now)
                    .await?
                    .is_authorized()
                {
                    let transition = self
                        .store
                        .cancel(
                            tx,
                            operation.scope,
                            &operation.command_id()?,
                            operation.coordinate,
                        )
                        .await?;
                    if transition.outcome == dc::Outcome::OutOfOrder {
                        return Err(Error::Conflict.into());
                    }
                    *command = transition.command;
                }
            }
        }
        for ((id, previous_version), command) in candidates.operations.into_iter().zip(commands) {
            let operation = storage::load(tx, &self.protection, id).await?;
            if operation.scope != command.spec().scope()
                || operation.command_id()? != *command.spec().id()
            {
                return Err(Error::Unavailable(Failure::CommandInvariant).into());
            }
            if command.version() == previous_version {
                continue;
            }
            let context = audit.transaction_copy();
            context.identify_service("configuration-recovery");
            context.owned_operation(
                rss_mdm_audit_integration::operation::OperationOwner::Configuration,
                id,
                "command_reconcile",
                rss_mdm_audit_integration::AuditIntent::Management,
            );
            context.target_device(device);
            context.target_device(&operation.device);
            let fact = Fact::business(
                &context,
                rss_mdm_audit_integration::operation::OperationOwner::Configuration,
                &format!("command:{id}:recover:{}", command.version()),
                200,
                "success",
                None,
            )?
            .with_details(serde_json::json!({"version":command.version()}))?
            .with_activity(&activity(
                &operation,
                command.status(),
                ActivityPhase::Reconciled,
            ))?;
            context.finalize(None);
            self.audit_store.append_in(tx, &fact).await?;
            let version = command.version();
            tx.with_connection(move|c|Box::pin(async move{sqlx::query("UPDATE mdm_planning.configuration_operations SET observed_command_version=$3 WHERE tenant_id=$1::uuid AND id=$2").bind(tenant.to_string()).bind(id).bind(version).execute(c).await?;Ok(())})).await?;
            if command.status().is_terminal() {
                self.notify_dependents_in(tx, &[*device]).await?;
                self.wake_devices_in(tx, &[*device]).await?;
            }
        }
        let cursor = candidates.after;
        let name = device.to_owned();
        tx.with_connection(move|c|Box::pin(async move{
            sqlx::query("INSERT INTO mdm_planning.configuration_recovery(tenant_id,device,authority_epoch,recovery_after) VALUES($1::uuid,$2,$3,$4) ON CONFLICT(tenant_id,device) DO UPDATE SET authority_epoch=excluded.authority_epoch,recovery_after=excluded.recovery_after").bind(tenant.to_string()).bind(name.into_uuid()).bind(epoch).bind(cursor).execute(c).await?;Ok(())
        })).await?;
        Ok(())
    }
    pub async fn claim_relay(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        limit: std::num::NonZeroUsize,
        budget: std::time::Duration,
    ) -> rss_transactional_messaging::transaction::LocalTxAttempt<
        Vec<(
            rss_transactional_messaging::outbox::OutboxMessage,
            impl Future<Output = rss_mdm_recovery_observation::RelayAttempt<Error>> + Send + '_,
        )>,
        rss_transactional_messaging::outbox::OutboxFailure,
    > {
        let Ok(cutoff) = Deadline::from_timeout(&RuntimeTimer, budget) else {
            return rss_transactional_messaging::transaction::LocalTxAttempt::not_started(
                rss_transactional_messaging::outbox::OutboxFailure::new(
                    rss_transactional_messaging::error::MessagingError::new(
                        rss_transactional_messaging::error::MessagingErrorKind::Transient,
                        Error::Unavailable(Failure::PolicyStorage),
                    ),
                    Vec::new(),
                ),
            );
        };
        // Claim and business work share the earlier cutoff. A late Retry or
        // Published settlement still has one quarter of the original window.
        let operation = Deadline::at(cutoff.instant() - budget / 4);
        let claims = self
            .outbox
            .claim_partition_heads(
                binding,
                limit,
                OperationDeadline::from_cutoff(operation, &RuntimeTimer),
            )
            .await;
        claims.map(|claims| {
            claims
                .into_iter()
                .map(|claim| {
                    let id = rss_transactional_messaging::outbox::OutboxMessage::new(
                        binding,
                        PgOutboxStore::<()>::message(&claim),
                    );
                    (id, self.relay_claim(binding, claim, operation, cutoff))
                })
                .collect()
        })
    }
    async fn relay_claim(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        claim: rss_transactional_messaging_postgres::PgOutboxClaim,
        operation: Deadline,
        cutoff: Deadline,
    ) -> rss_mdm_recovery_observation::RelayAttempt<Error> {
        use rss_transactional_messaging::transaction::LocalTxAttempt;
        let message = PgOutboxStore::<()>::message(&claim);

        let id = message
            .message_id()
            .as_str()
            .strip_prefix("dispatch.")
            .and_then(|s| Uuid::parse_str(s).ok());
        let business = match id {
            Some(id) => {
                self.accept_dispatch(
                    binding,
                    id,
                    message.fingerprint().as_bytes().to_vec(),
                    OperationDeadline::from_cutoff(operation, &RuntimeTimer),
                )
                .await
            }
            None => LocalTxAttempt::not_started(Error::Unavailable(Failure::CommandInvariant)),
        };
        rss_mdm_work_page::relay::settle(
            &self.outbox,
            claim,
            business,
            |e| {
                matches!(
                    e,
                    Error::Unavailable(Failure::CommandInvariant | Failure::NativeInputIntegrity)
                )
            },
            OperationDeadline::from_cutoff(cutoff, &RuntimeTimer),
        )
        .await
    }
    async fn accept_dispatch(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        id: Uuid,
        fingerprint: Vec<u8>,
        budget: rss_transactional_messaging::policy::OperationDeadline,
    ) -> rss_transactional_messaging::transaction::LocalTxAttempt<(), Error> {
        let audit = RequestAudit::new(
            rss_mdm_audit_integration::Origin::Background,
            rss_mdm_audit_integration::StorageProfile::Mdm,
            binding,
            "command_dispatch",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        audit.identify_service("configuration-dispatch");
        audit.owned_operation(
            rss_mdm_audit_integration::operation::OperationOwner::Configuration,
            id,
            "command_dispatch",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        let result=rss_mdm_audit_integration::command_transaction::Transaction::<crate::transaction::Fault>::run_attempt(&self.audit_store,&self.runtime,binding,&audit,budget,(self,id,fingerprint,&audit),|ctx,tx|Box::pin(async move{
            let (service,id,fingerprint,audit)=ctx;service.audit_store.prepare_in(tx,audit,&[]).await?;
            let tenant=tx.tenant_id().to_string();let operation=*id;let fingerprint=fingerprint.clone();
            let old=tx.with_connection(move|c|Box::pin(async move{
                let old=sqlx::query_scalar::<_,bool>("SELECT gateway_accepted FROM mdm_planning.configuration_operations WHERE tenant_id=$1::uuid AND id=$2 AND dispatch_fingerprint=$3 FOR UPDATE").bind(&tenant).bind(operation).bind(fingerprint).fetch_optional(&mut *c).await?;
                if old==Some(false){sqlx::query("UPDATE mdm_planning.configuration_operations SET gateway_accepted=true WHERE tenant_id=$1::uuid AND id=$2").bind(tenant).bind(operation).execute(c).await?;}
                Ok(old)
            })).await?.ok_or(Error::Unavailable(Failure::PolicyStorage))?;
            if !old{
                let op=storage::load(tx,&service.protection,*id).await?;
                let mut dispatched = activity(&op,service.required_command(tx,&op).await?.status(),ActivityPhase::Dispatched);
                dispatched.delivery=Some(ActivityDelivery::Dispatched);
                let fact=Fact::business(audit, rss_mdm_audit_integration::operation::OperationOwner::Configuration,&format!("command:{}:dispatch",op.id),200,"success",None)?.with_activity(&dispatched)?;
                service.audit_store.append_in(tx,&fact).await?;
                // Channel consumers retain their existing durable candidate scans.
                tx.with_connection(|c|Box::pin(async move{sqlx::query("SELECT pg_notify('mdm_work','apple'),pg_notify('mdm_work','windows_push')").execute(c).await?;Ok(())})).await?;
            }else{audit.management_result(rss_mdm_audit_integration::ManagementResult::Replayed);}
            Ok(())
        })).await;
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

pub(crate) fn activity(
    op: &super::storage::Operation,
    status: dc::Status,
    phase: rss_mdm_audit_integration::activity::ActivityPhase,
) -> rss_mdm_audit_integration::activity::Activity {
    use super::authority::Authority as A;
    use rss_mdm_audit_integration::activity::*;
    let kind = if matches!(&op.authority, A::Policy { .. }) {
        ActivityKind::Configuration
    } else {
        ActivityKind::Execution
    };
    let mut activity = Activity::new(kind, phase);
    activity.target = Some(ActivityTarget { device: op.device });
    activity.links.operation = Some(op.id);
    match &op.authority {
        A::Policy {
            policy,
            version,
            origin,
            ..
        } => {
            activity.links.policy = Some(*policy);
            activity.links.version = Some(*version);
            activity.origin = *origin;
        }
        A::Retirement {
            version,
            origin,
            retirement,
            ..
        } => {
            activity.links.version = Some(*version);
            activity.links.retirement = Some(*retirement);
            activity.origin = *origin;
        }
    }
    activity.execution = Some(match status {
        dc::Status::Queued => ActivityExecution::Queued,
        dc::Status::Claimed => ActivityExecution::Unknown,
        dc::Status::Published => ActivityExecution::Published,
        dc::Status::Received => ActivityExecution::Received,
        dc::Status::Applied => ActivityExecution::Applied,
        dc::Status::Rejected => ActivityExecution::Rejected,
        dc::Status::TimedOut => ActivityExecution::TimedOut,
        dc::Status::Superseded => ActivityExecution::Superseded,
        dc::Status::Cancelled => ActivityExecution::Cancelled,
    });
    activity.delivery = Some(match status {
        dc::Status::Queued => ActivityDelivery::Queued,
        dc::Status::Published => ActivityDelivery::Dispatched,
        dc::Status::Received | dc::Status::Applied | dc::Status::Rejected => {
            ActivityDelivery::Received
        }
        _ => ActivityDelivery::Unknown,
    });
    activity
}

struct CommandCandidates {
    operations: Vec<(Uuid, i64)>,
    after: Option<String>,
}
/// Both directions are bounded in the owner's command-ID order. Missing or mismatched
/// relationships reject the original transaction; recovery never repairs orphan commands.
async fn command_candidates_in(
    tx: &mut PgTransaction<'_>,
    scope: dc::Scope,
    device: &rss_mdm_agent_wire::DeviceId,
    after: Option<&dc::CommandId>,
    limit: dc::BatchLimit,
) -> Result<CommandCandidates> {
    let limit = usize::from(limit.get());
    let tenant = tx.tenant_id().to_string();
    let device = device.to_owned();
    let after = after.map(|id| id.as_str().to_owned());
    let command_device = scope.device().as_uuid();
    let domain = messaging_domain().as_str().to_owned();
    let mut rows: Vec<(String, Option<Uuid>, Option<i64>)> = tx.with_connection(move |c| Box::pin(async move {
        sqlx::query_as(r#"WITH candidates AS (
          (SELECT o.id::text AS command_id, CASE WHEN c.device_id=$4 AND c.outbox_domain=$5 THEN o.id END AS operation, o.observed_command_version AS observed
           FROM mdm_planning.configuration_operations o LEFT JOIN rss_device_command.commands c ON(c.tenant_id,c.command_id)=(o.tenant_id,o.id::text)
           WHERE o.tenant_id=$1::uuid AND o.device=$2 AND ($3::text IS NULL OR o.id::text COLLATE "C">$3 COLLATE "C")
             AND (c.terminal_at IS NULL OR c.version<>o.observed_command_version OR c.device_id IS DISTINCT FROM $4 OR c.outbox_domain IS DISTINCT FROM $5)
           ORDER BY o.id::text COLLATE "C" LIMIT $6)
          UNION ALL
          (SELECT c.command_id,NULL::uuid,NULL::bigint FROM rss_device_command.commands c
           LEFT JOIN mdm_planning.configuration_operations o ON(o.tenant_id,o.id::text,o.device)=(c.tenant_id,c.command_id,$2)
           WHERE c.tenant_id=$1::uuid AND c.device_id=$4 AND c.outbox_domain=$5 AND o.id IS NULL
             AND ($3::text IS NULL OR c.command_id COLLATE "C">$3 COLLATE "C")
           ORDER BY c.command_id COLLATE "C" LIMIT $6)
        ) SELECT command_id,operation,observed FROM candidates ORDER BY command_id COLLATE "C" LIMIT $6"#)
        .bind(tenant).bind(device.into_uuid()).bind(after).bind(command_device).bind(domain).bind((limit + 1) as i64).fetch_all(c).await
    })).await?;
    let more = rows.len() > limit;
    rows.truncate(limit);
    let after = if more {
        rows.last().map(|r| r.0.clone())
    } else {
        None
    };
    let operations = rows
        .into_iter()
        .map(|(_, id, observed)| {
            Ok((
                id.ok_or(Error::Unavailable(Failure::CommandInvariant))?,
                observed.ok_or(Error::Unavailable(Failure::CommandInvariant))?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(CommandCandidates { operations, after })
}
