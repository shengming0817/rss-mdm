//! Configuration work shares the Policy runner budget and preserves owner-local command decoding.
use super::*;
use rss_mdm_audit_integration::{Fact, activity::*};
use rss_transactional_messaging::fence::Epoch;

fn device_target(entity: &str) -> Option<(&str, Epoch)> {
    let (key, raw_epoch) = entity.strip_prefix("configuration:")?.split_once(':')?;
    let epoch = Epoch::new(raw_epoch.parse().ok()?).ok()?;
    (key.len() == 64
        && key
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        && raw_epoch == epoch.get().to_string())
    .then_some((key, epoch))
}

pub(crate) fn target_epoch(entity: &str) -> Option<Epoch> {
    rss_mdm_work_page::epoch::input(entity, "configuration-inputs")
        .or_else(|| device_target(entity).map(|(_, epoch)| epoch))
}

pub(crate) fn owns_entity(entity: &str) -> bool {
    target_epoch(entity).is_some()
}
impl Transactions {
    pub(crate) async fn device_in(
        &self,
        tx: &mut PgTransaction<'_>,
        entity: &str,
    ) -> Result<Option<rss_mdm_agent_wire::DeviceId>> {
        let (digest, epoch) = device_target(entity).ok_or(Error::Malformed)?;
        if epoch != tx.expected_epoch() {
            return Err(Error::Conflict.into());
        }
        let digest = digest.to_owned();
        let tenant = tx.tenant_id().to_string();
        Ok(tx.with_connection(move|c|Box::pin(async move{
            sqlx::query_scalar("SELECT device FROM mdm_planning.configuration_devices WHERE tenant_id=$1::uuid AND mdm_planning.configuration_device_key(device)=$2 AND expected_epoch=$3").bind(tenant).bind(digest).bind(epoch.get()).fetch_optional(c).await.and_then(|id|id.map(crate::configuration::device_id).transpose())
        })).await?)
    }
    pub(crate) async fn work_pending_in(
        &self,
        tx: &mut PgTransaction<'_>,
        entity: &str,
    ) -> Result<bool> {
        if rss_mdm_work_page::epoch::input(entity, "configuration-inputs").is_some() {
            return source_changes::pending_in(tx, self.source.clone()).await;
        }
        let Some(device) = self.device_in(tx, entity).await? else {
            return Ok(false);
        };
        let tenant = tx.tenant_id().to_string();
        let epoch = tx.expected_epoch().get();
        Ok(tx.with_connection(move|c|Box::pin(async move{
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mdm_planning.configuration_devices WHERE tenant_id=$1::uuid AND device=$2 AND expected_epoch=$4 AND input_revision>observed_revision) OR EXISTS(SELECT 1 FROM mdm_planning.configuration_operations o LEFT JOIN rss_device_command.commands c ON(c.tenant_id,c.command_id)=(o.tenant_id,o.id::text) WHERE o.tenant_id=$1::uuid AND o.device=$2 AND o.expected_epoch=$4 AND(c.terminal_at IS NULL OR (c.command_id IS NULL OR c.version<>o.observed_command_version OR c.outbox_domain IS DISTINCT FROM $3 OR c.device_id IS DISTINCT FROM (SELECT a.command_device FROM mdm_access.command_authorities a WHERE a.tenant_id=o.tenant_id AND a.device=o.device)))) OR EXISTS(SELECT 1 FROM mdm_planning.configuration_recovery WHERE tenant_id=$1::uuid AND device=$2 AND expected_epoch=$4 AND recovery_after IS NOT NULL) OR EXISTS(SELECT FROM rss_device_command.commands c JOIN mdm_access.command_authorities a ON(a.tenant_id,a.command_device)=(c.tenant_id,c.device_id) LEFT JOIN mdm_planning.configuration_operations o ON(o.tenant_id,o.id::text,o.device)=(c.tenant_id,c.command_id,a.device) WHERE c.tenant_id=$1::uuid AND a.device=$2 AND c.outbox_domain=$3 AND o.id IS NULL)").bind(tenant).bind(device.into_uuid()).bind(messaging_domain().as_str().to_owned()).bind(epoch).fetch_one(c).await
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
                if !try_lock_device(tx, device).await? {
                    return Ok(rss_reconcile::ReconcileStep::Deferred(
                        std::time::Duration::from_millis(50),
                    ));
                }
                let tenant = tx.tenant_id().to_string();
                let epoch = tx.expected_epoch().get();
                let name = *device;
                tx.with_connection(move|c|Box::pin(async move{sqlx::query("SELECT input_revision FROM mdm_planning.configuration_devices WHERE tenant_id=$1::uuid AND device=$2 AND expected_epoch=$3 FOR UPDATE").bind(tenant).bind(name.into_uuid()).bind(epoch).fetch_one(c).await?;Ok(())})).await?;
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
        if rss_mdm_work_page::epoch::input(entity, "configuration-inputs").is_some() {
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
        let expected_epoch = tx.expected_epoch().get();
        let name = device.to_owned();
        let Some((command_device,_generation,epoch,cursor))=tx.with_connection(move|c|Box::pin(async move{
            sqlx::query_as::<_,(Uuid,i64,i64,Option<String>)>("SELECT a.command_device, a.generation, a.epoch, CASE WHEN r.authority_epoch = a.epoch THEN r.recovery_after END FROM mdm_access.command_authorities AS a LEFT JOIN mdm_planning.configuration_recovery AS r ON (a.tenant_id,a.device)=(r.tenant_id,r.device) AND r.expected_epoch=$3 WHERE a.tenant_id = CAST($1 AS uuid) AND a.device = $2 FOR UPDATE OF a").bind(tenant.to_string()).bind(name.into_uuid()).bind(expected_epoch).fetch_optional(c).await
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
            sqlx::query("INSERT INTO mdm_planning.configuration_recovery(tenant_id,device,expected_epoch,authority_epoch,recovery_after) VALUES($1::uuid,$2,$3,$4,$5) ON CONFLICT(tenant_id,device,expected_epoch) DO UPDATE SET authority_epoch=excluded.authority_epoch,recovery_after=excluded.recovery_after").bind(tenant.to_string()).bind(name.into_uuid()).bind(expected_epoch).bind(epoch).bind(cursor).execute(c).await?;Ok(())
        })).await?;
        Ok(())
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
    let epoch = tx.expected_epoch().get();
    let command_device = scope.device().as_uuid();
    let domain = messaging_domain().as_str().to_owned();
    let mut rows: Vec<(String, Option<Uuid>, Option<i64>)> = tx.with_connection(move |c| Box::pin(async move {
        sqlx::query_as(r#"WITH candidates AS (
          (SELECT o.id::text AS command_id, CASE WHEN c.device_id=$4 AND c.outbox_domain=$5 THEN o.id END AS operation, o.observed_command_version AS observed
           FROM mdm_planning.configuration_operations o LEFT JOIN rss_device_command.commands c ON(c.tenant_id,c.command_id)=(o.tenant_id,o.id::text)
           WHERE o.tenant_id=$1::uuid AND o.device=$2 AND o.expected_epoch=$7 AND ($3::text IS NULL OR o.id::text COLLATE "C">$3 COLLATE "C")
             AND (c.terminal_at IS NULL OR c.version<>o.observed_command_version OR c.device_id IS DISTINCT FROM $4 OR c.outbox_domain IS DISTINCT FROM $5)
           ORDER BY o.id::text COLLATE "C" LIMIT $6)
          UNION ALL
          (SELECT c.command_id,NULL::uuid,NULL::bigint FROM rss_device_command.commands c
           LEFT JOIN mdm_planning.configuration_operations o ON(o.tenant_id,o.id::text,o.device)=(c.tenant_id,c.command_id,$2)
           WHERE c.tenant_id=$1::uuid AND c.device_id=$4 AND c.outbox_domain=$5 AND o.id IS NULL
             AND ($3::text IS NULL OR c.command_id COLLATE "C">$3 COLLATE "C")
           ORDER BY c.command_id COLLATE "C" LIMIT $6)
        ) SELECT command_id,operation,observed FROM candidates ORDER BY command_id COLLATE "C" LIMIT $6"#)
        .bind(tenant).bind(device.into_uuid()).bind(after).bind(command_device).bind(domain).bind((limit + 1) as i64).bind(epoch).fetch_all(c).await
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

pub(super) async fn try_lock_device(
    tx: &mut PgTransaction<'_>,
    device: &rss_mdm_agent_wire::DeviceId,
) -> Result<bool> {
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
    if locked {
        storage::lock_device(tx, device).await?;
    }
    Ok(locked)
}
