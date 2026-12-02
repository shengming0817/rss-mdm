//! Tenant-owned webhook configuration, RSS publishing and authorized management ingress.
use crate as webhooks;
use crate::Error;
use rss_mdm_audit_integration::RequestAudit;
use rss_mdm_authorization_service::{Permission, context::AuthorizedPrincipal};
use rss_request_context::TenantId;
use serde_json::Value;
use sqlx::PgConnection;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use uuid::Uuid;
use webhooks::{PgError, PgRuntime, events, model::*, storage};
mod authority;
mod command;
pub mod response;
mod timer;
pub use command::Command;
pub use response::Reply;
mod recovery;
mod worker;
use webhooks::fanout::Eligibility;

pub trait Clock: Send + Sync {
    fn unix_seconds(&self) -> Result<i64, Error>;
}
pub trait Sources: Send + Sync {
    fn group_member<'a>(
        &'a self,
        c: &'a mut PgConnection,
        tenant: TenantId,
        groups: &'a [Uuid],
        endpoint: &'a rss_mdm_agent_wire::DeviceId,
    ) -> futures::future::BoxFuture<'a, Result<bool, Error>>;
    fn compliance_page<'a>(
        &'a self,
        c: &'a mut PgConnection,
        source: &'a events::CompliancePublication,
        after: Option<rss_mdm_agent_wire::DeviceId>,
    ) -> futures::future::BoxFuture<'a, Result<webhooks::fanout::ChangePage, Error>>;
}
pub struct Dependencies {
    pub runtime: Arc<PgRuntime>,
    pub probe: rss_transactional_messaging::fence::ExecutionBinding,
    pub discovery_pool: sqlx::PgPool,
    pub audit: Arc<rss_mdm_audit_integration::AuditStore>,
    pub clock: Arc<dyn Clock>,
    pub protection: Arc<rss_mdm_native_protection::Protector>,
    pub cursor: rss_mdm_query::cursor::CursorCodec,
    pub recovery: Arc<
        rss_transactional_messaging_postgres::PgRecoveryStore<rss_mdm_native_protection::Protector>,
    >,
    pub policies: crate::network::Policies,
    pub sources: Arc<dyn Sources>,
}

#[derive(Clone)]
pub struct Service {
    storage: rss_transactional_messaging::fence::StorageIdentity,
    discovery_pool: sqlx::PgPool,
    timer: timer::Timer,
    cursor: rss_mdm_query::cursor::CursorCodec,
    runtime: Arc<PgRuntime>,

    host: Arc<authority::Host>,
    audit: Arc<rss_mdm_audit_integration::AuditStore>,
    recovery: Arc<
        rss_transactional_messaging_postgres::PgRecoveryStore<rss_mdm_native_protection::Protector>,
    >,
}
pub(super) fn deadline() -> rss_transactional_messaging::policy::OperationDeadline {
    rss_transactional_messaging::policy::OperationDeadline::from_remaining(Duration::from_secs(6))
}
fn unavailable() -> Error {
    Error::Storage
}
fn operation(c: &Command) -> Option<Uuid> {
    match c {
        Command::Change(_, v) => Some(v.operation_id),
        Command::PrepareMaterial(id, _) | Command::TransitionMaterial(id, _) => Some(*id),
        Command::Test { operation, .. }
        | Command::Replay { operation, .. }
        | Command::Redrive { operation, .. } => Some(*operation),
        _ => None,
    }
}
fn required(c: &Command) -> Permission {
    match c {
        Command::Change(..)
        | Command::Test { .. }
        | Command::PrepareMaterial(..)
        | Command::TransitionMaterial(..) => Permission::WebhookWrite,
        Command::Replay { .. } | Command::Redrive { .. } => Permission::WebhookReplay,
        _ => Permission::WebhookRead,
    }
}
impl Service {
    pub async fn open<T: rss_request_context::ExecutionTimer + 'static>(
        input: Dependencies,
        timer: T,
    ) -> Result<Arc<Self>, Error> {
        let Dependencies {
            runtime,
            probe,
            discovery_pool,
            audit,
            clock,
            protection,
            cursor,
            recovery,
            policies,
            sources,
        } = input;
        let budget = rss_mdm_audit_integration::budget::AuditBudget::new(Duration::from_secs(5));
        let audit = Arc::new(
            audit
                .on_runtime(runtime.clone(), probe, &budget.control())
                .await?,
        );
        let result = Arc::new(Self {
            storage: probe.storage(),
            discovery_pool,
            cursor,
            runtime,

            audit,
            recovery,
            timer: timer::Timer::new(timer),
            host: Arc::new(authority::Host {
                policies,
                protection,
                clock,
                sources,
            }),
        });
        let check=result.runtime.local_tx(probe,deadline(),|tx|Box::pin(async move {
            tx.with_connection(|c|Box::pin(async move {let ok:bool=sqlx::query_scalar("SELECT to_regclass('mdm_webhook.events') IS NOT NULL AND to_regclass('mdm_webhook.deliveries') IS NOT NULL").fetch_one(c).await?;if ok{Ok(())}else{Err(sqlx::Error::Protocol("webhook installation missing".into()))}})).await
        })).await.fold(Ok,Err,Err,Err,Err,Err);
        check.map_err(|_| Error::Storage)?;
        Ok(result)
    }
    /// Whether this tenant's material can sign under the currently loaded receiver policy.
    pub fn material_qualified(&self, tenant: Uuid, material: &crate::materials::Material) -> bool {
        self.host
            .policies
            .resolve(tenant, &material.network_reference, &material.endpoint)
            .is_ok_and(|policy| material.qualified_for(policy))
    }
    pub async fn close_recovery(&self) {
        self.recovery.close().await;
    }
    async fn execute_transaction(
        &self,
        proof: Arc<AuthorizedPrincipal>,
        audit: RequestAudit,
        command: Command,
    ) -> Result<Reply, Error> {
        proof.manage(required(&command))?;
        proof.bind_audit(&audit)?;

        let op = operation(&command);
        if let Some(id) = op {
            if id.is_nil() {
                return Err(Error::Invalid);
            }
            audit.owned_operation(
                rss_mdm_audit_integration::operation::OperationOwner::Webhook,
                id,
                if matches!(command, Command::Redrive { .. }) {
                    "webhook_redrive_intent"
                } else {
                    "webhook_write"
                },
                rss_mdm_audit_integration::AuditIntent::Management,
            );
        } else {
            audit.set_action(
                "webhook_read",
                rss_mdm_audit_integration::AuditIntent::Routine,
            );
        }
        let failure = Mutex::new(None);
        let attempt = self
            .runtime
            .local_tx_with_context(
                proof.binding(),
                deadline(),
                (
                    self,
                    proof.clone(),
                    audit.clone(),
                    command.clone(),
                    &failure,
                ),
                |ctx, tx| {
                    Box::pin(async move {
                        let (backend, proof, audit, command, failure) = ctx;
                        let preserve_audit_error = |error: rss_mdm_audit_integration::Error| {
                            match failure.lock() {
                                Ok(mut failure) => *failure = Some(Error::from(&error)),
                                Err(_) => {
                                    return PgError::from(sqlx::Error::Protocol(
                                        "webhook result lock".into(),
                                    ));
                                }
                            }
                            PgError::from(error)
                        };
                        if matches!(
                            command,
                            Command::PrepareMaterial(..) | Command::TransitionMaterial(..)
                        ) {
                            // The recovery worker takes authorization before this request partition.
                            let tenant = proof.tenant_id().to_owned();
                            let instance = proof.instance_id().to_owned();
                            tx.with_connection(move |c| {
                                Box::pin(async move {
                                    Ok(rss_mdm_authorization_service::lock_on(
                                        rss_mdm_install_support::StorageProfile::Mdm,
                                        c,
                                        &tenant,
                                        &instance,
                                    )
                                    .await)
                                })
                            })
                            .await?
                            .map_err(|_| PgError::from(webhooks::Error::Storage))?;
                        }
                        if operation(command).is_some() {
                            backend
                                .audit
                                .prepare_in(tx, audit, &[])
                                .await
                                .map_err(preserve_audit_error)?;
                        } else {
                            backend
                                .audit
                                .bind_in(tx)
                                .await
                                .map_err(preserve_audit_error)?;
                        }
                        let owned = (*backend).clone();
                        let p = proof.clone();
                        let cmd = command.clone();
                        let result = tx
                            .with_connection(move |c| {
                                Box::pin(async move { Ok(owned.execute_on(c, &p, &cmd).await) })
                            })
                            .await?;
                        let (value, replayed) = match result {
                            Ok(v) => v,
                            Err(error) => {
                                *failure.lock().map_err(|_| {
                                    PgError::from(sqlx::Error::Protocol(
                                        "webhook result lock".into(),
                                    ))
                                })? = Some(error);
                                return Err(webhooks::Error::Invalid.into());
                            }
                        };
                        proof
                            .check_live()
                            .map_err(|_| PgError::from(webhooks::Error::Denied))?;
                        if let Some(id) = operation(command) {
                            let fact = rss_mdm_audit_integration::Fact::business(
                                audit,
                                rss_mdm_audit_integration::operation::OperationOwner::Webhook,
                                &format!("webhook:{id}"),
                                200,
                                "success",
                                None,
                            )
                            .map_err(|_| PgError::from(webhooks::Error::Invalid))?;
                            (if replayed {
                                Ok(())
                            } else {
                                backend.audit.append_in(tx, &fact).await
                            })
                            .map_err(preserve_audit_error)?;
                        } else {
                            audit.require_final_request();
                        }
                        audit.mark_commit_started();
                        Ok(value)
                    })
                },
            )
            .await;
        attempt.fold(
            |v| {
                audit.mark_committed();
                Ok(v)
            },
            |_| Err(unavailable()),
            |_| {
                audit.mark_rolled_back();
                Err(failure
                    .into_inner()
                    .ok()
                    .flatten()
                    .unwrap_or_else(unavailable))
            },
            |_| {
                audit.mark_rollback_failed();
                Err(Error::RollbackFailed)
            },
            |_| Err(Error::CommitUnknown),
            |_| Err(unavailable()),
        )
    }
    fn material_fingerprint(
        &self,
        p: &AuthorizedPrincipal,
        command: &Command,
    ) -> Result<Vec<u8>, Error> {
        let operation = operation(command).ok_or(Error::Invalid)?;
        let context = rss_mdm_native_protection::ProtectionContext::new(
            p.binding().tenant(),
            &operation.to_string(),
            "webhook.material.operation",
            1,
        )
        .map_err(|_| Error::Invalid)?
        .derive();
        let bytes = zeroize::Zeroizing::new(
            serde_json::to_vec(&(p.instance_id(), p.principal_id(), command))
                .map_err(|_| Error::Invalid)?,
        );
        self.host
            .protection
            .mac(&bytes, &context)
            .map(|m| m.to_vec())
            .map_err(|_| Error::Conflict)
    }
    async fn test_on(
        &self,
        c: &mut PgConnection,
        p: &AuthorizedPrincipal,
        subscription: Uuid,
        operation: Uuid,
        device: &rss_mdm_agent_wire::DeviceId,
    ) -> Result<(Value, bool), Error> {
        let t = Uuid::parse_str(p.tenant_id()).map_err(|_| Error::Invalid)?;
        let input = ("test", subscription, operation, device);
        let s = storage::get(c, t, subscription).await?;
        p.require(Permission::InventoryRead, Some(device))?;
        if let Some(old) = storage::replay_operation(c, t, operation, &input).await? {
            return Ok((old, true));
        }
        if !s.enabled || s.deleted {
            return Err(Error::Conflict);
        }
        let event = Event {
            event_id: events::identity(operation, "webhook-test"),
            event_type: EventType::Test,
            version: 1,
            occurred_at: events::now_on(c).await?,
            tenant_id: t,
            device_id: device.to_owned(),
            data: EventData::Test,
        };
        if !self.host.eligible(c, &s, &event).await? {
            return Err(Error::Denied);
        }
        // Test is targeted, so persist its immutable event without broadcasting a source job.
        event.validate()?;
        sqlx::query(
            "INSERT INTO mdm_webhook.events(tenant_id,id,document,body) VALUES($1,$2,$3,$4)",
        )
        .bind(t)
        .bind(event.event_id)
        .bind(serde_json::to_value(&event).map_err(|_| Error::Invalid)?)
        .bind(serde_json::to_vec(&event).map_err(|_| Error::Invalid)?)
        .execute(&mut *c)
        .await
        .map_err(|_| unavailable())?;
        let id = webhooks::fanout::queue(c, &event, &s, Some(operation), None).await?;
        let response = serde_json::json!({"id":id,"eventId":event.event_id});
        storage::record_operation(c, t, operation, &input, &response).await?;
        Ok((response, false))
    }
    async fn directory_on(
        &self,
        c: &mut PgConnection,
        p: &AuthorizedPrincipal,
        mut q: rss_mdm_query::directory::Query,
        deliveries: bool,
        only: Option<Uuid>,
    ) -> Result<Reply, Error> {
        use webhooks::directory;
        let err = |e| directory::query_error(e);
        if !deliveries {
            q.default_filter("deleted", "false").map_err(err)?;
        }
        rss_mdm_authorization_service::lock_on(
            rss_mdm_install_support::StorageProfile::Mdm,
            c,
            p.tenant_id(),
            p.instance_id(),
        )
        .await?;
        let current = rss_mdm_authorization_service::snapshot_on(
            rss_mdm_install_support::StorageProfile::Mdm,
            c,
            p.tenant_id(),
            p.instance_id(),
        )
        .await?;
        current.require(p, Permission::WebhookRead, None)?;
        let binding = q
            .binding(&(
                p.tenant_id(),
                p.instance_id(),
                current.query_binding(p)?,
                only,
            ))
            .map_err(err)?;
        let after = q.after(&self.cursor, &binding).map_err(err)?;
        let rows = if deliveries {
            let mut allowed = Vec::new();
            for kind in EventType::BUSINESS.into_iter().chain([EventType::Test]) {
                match current.devices_for(p, authority::permission(kind)) {
                    Ok(devices) => allowed.push((kind, devices.map(|v| v.into_iter().collect()))),
                    Err(rss_mdm_authorization_service::error::AuthorizationError::Forbidden) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            directory::deliveries(
                c,
                Uuid::parse_str(p.tenant_id()).map_err(|_| Error::Invalid)?,
                &q,
                after.as_ref(),
                &allowed,
                only,
            )
            .await?
        } else {
            directory::subscriptions(
                c,
                Uuid::parse_str(p.tenant_id()).map_err(|_| Error::Invalid)?,
                &q,
                after.as_ref(),
            )
            .await?
        };
        if deliveries {
            for row in &rows {
                let event = storage::event(
                    c,
                    Uuid::parse_str(p.tenant_id()).map_err(|_| Error::Invalid)?,
                    serde_json::from_value(row["eventId"].clone()).map_err(|_| unavailable())?,
                )
                .await?;
                if event.tenant_id != Uuid::parse_str(p.tenant_id()).map_err(|_| Error::Invalid)? {
                    return Err(Error::Denied);
                }
                current.require(
                    p,
                    authority::permission(event.event_type),
                    Some(&event.device_id),
                )?;
            }
        }
        if only.is_some() && rows.is_empty() {
            return Err(Error::NotFound);
        }
        p.check_live()?;
        if deliveries {
            let rows = rows
                .into_iter()
                .map(response::decode::<response::Delivery>)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Reply::Deliveries(
                q.page_typed(rows, &self.cursor, &binding).map_err(err)?,
            ))
        } else {
            let rows = rows
                .into_iter()
                .map(response::decode::<Subscription>)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Reply::Subscriptions(
                q.page_typed(rows, &self.cursor, &binding).map_err(err)?,
            ))
        }
    }
    async fn change_on(
        &self,
        c: &mut PgConnection,
        p: &AuthorizedPrincipal,
        id: Uuid,
        mutation: &storage::Mutation,
    ) -> Result<Value, Error> {
        let t = Uuid::parse_str(p.tenant_id()).map_err(|_| Error::Invalid)?;
        match &mutation.change {
            storage::Change::Put(settings) => authority::settings(p, settings)?,
            storage::Change::Enabled(true) => {
                authority::settings(p, &storage::get(c, t, id).await?.settings)?;
            }
            // Stopping an integration must work even after its network/key config is removed.
            storage::Change::Enabled(false) | storage::Change::Delete => (),
        }
        storage::mutate(
            c,
            t,
            id,
            mutation,
            &self.host.policies,
            &self.host.protection,
        )
        .await
    }
    async fn lock_operation_on(
        &self,
        p: &AuthorizedPrincipal,
        c: &mut PgConnection,
        command: &Command,
    ) -> Result<bool, Error> {
        let t = Uuid::parse_str(p.tenant_id()).map_err(|_| Error::Invalid)?;
        Ok(if let Some(op) = operation(command) {
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,2796))")
                .bind(format!("{t}:{op}"))
                .execute(&mut *c)
                .await
                .map_err(|_| unavailable())?;
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM mdm_webhook.operations WHERE tenant_id=$1 AND id=$2)",
            )
            .bind(t)
            .bind(op)
            .fetch_one(&mut *c)
            .await
            .map_err(|_| unavailable())?
        } else {
            false
        })
    }
    async fn materials_on(
        &self,
        c: &mut PgConnection,
        p: &AuthorizedPrincipal,
        command: &Command,
        replayed: bool,
    ) -> Result<(Value, bool), Error> {
        if matches!(
            command,
            Command::PrepareMaterial(..) | Command::TransitionMaterial(..)
        ) {
            rss_mdm_authorization_service::lock_on(
                rss_mdm_install_support::StorageProfile::Mdm,
                c,
                p.tenant_id(),
                p.instance_id(),
            )
            .await
            .map_err(|_| unavailable())?;
            rss_mdm_authorization_service::snapshot_on(
                rss_mdm_install_support::StorageProfile::Mdm,
                c,
                p.tenant_id(),
                p.instance_id(),
            )
            .await
            .map_err(|_| unavailable())?
            .require(p, Permission::WebhookWrite, None)?;
            let now = self.host.clock.unix_seconds().map_err(|_| unavailable())?;
            if !p.recently_authenticated(now, 300)? {
                return Err(Error::Denied);
            }
        }
        let t = Uuid::parse_str(p.tenant_id()).map_err(|_| Error::Invalid)?;
        let value = match command {
            Command::Materials => {
                serde_json::to_value(webhooks::materials::directory(c, t).await?)?
            }
            Command::MaterialOperation(id) => {
                if let Some(material) = webhooks::materials::by_operation(c, t, *id).await? {
                    serde_json::to_value(material)?
                } else {
                    // Transitions have an immutable receipt; other Webhook operation kinds are private to their route.
                    sqlx::query_scalar::<_,Value>("SELECT response FROM mdm_webhook.operations WHERE tenant_id=$1 AND id=$2 AND response ? 'activeRevision'")
                        .bind(t).bind(id).fetch_optional(&mut *c).await.map_err(|_|unavailable())?.ok_or(Error::NotFound)?
                }
            }
            Command::PrepareMaterial(id, input) => {
                let fingerprint = self.material_fingerprint(p, command)?;
                let request = ("material", fingerprint);
                if let Some(old) = storage::replay_operation(c, t, *id, &request).await? {
                    return Ok((old, true));
                }
                let material = webhooks::materials::prepare(
                    c,
                    t,
                    *id,
                    input,
                    &self.host.policies,
                    &self.host.protection,
                )
                .await?;
                let response = serde_json::to_value(material).map_err(|_| Error::Invalid)?;
                storage::record_operation(c, t, *id, &request, &response).await?;
                response
            }
            Command::TransitionMaterial(id, input) => {
                let fingerprint = self.material_fingerprint(p, command)?;
                let request = ("material", fingerprint);
                if let Some(old) = storage::replay_operation(c, t, *id, &request).await? {
                    return Ok((old, true));
                }
                let value = webhooks::materials::transition(
                    c,
                    t,
                    *id,
                    input,
                    &self.host.policies,
                    &self.host.protection,
                )
                .await?;
                let response = serde_json::to_value(value).map_err(|_| Error::Invalid)?;
                storage::record_operation(c, t, *id, &request, &response).await?;
                response
            }
            _ => return Err(Error::Invalid),
        };
        Ok((value, replayed))
    }
    async fn execute_on(
        &self,
        c: &mut PgConnection,
        p: &AuthorizedPrincipal,
        command: &Command,
    ) -> Result<(Reply, bool), Error> {
        p.manage(required(command))?;
        let t = Uuid::parse_str(p.tenant_id()).map_err(|_| Error::Invalid)?;
        let replayed = self.lock_operation_on(p, c, command).await?;
        let value = match command {
            Command::OperationReceipt(id) => {
                rss_mdm_authorization_service::lock_shared_on(
                    rss_mdm_install_support::StorageProfile::Mdm,
                    c,
                    p.tenant_id(),
                    p.instance_id(),
                )
                .await
                .map_err(|_| Error::Storage)?;
                rss_mdm_authorization_service::snapshot_on(
                    rss_mdm_install_support::StorageProfile::Mdm,
                    c,
                    p.tenant_id(),
                    p.instance_id(),
                )
                .await
                .map_err(|_| Error::Storage)?
                .require(p, Permission::WebhookRead, None)?;
                let raw: Value = sqlx::query_scalar(
                    "SELECT response FROM mdm_webhook.operations WHERE tenant_id=$1 AND id=$2",
                )
                .bind(t)
                .bind(id)
                .fetch_optional(c)
                .await
                .map_err(|_| Error::Storage)?
                .ok_or(Error::NotFound)?;
                let mut summary = rss_mdm_audit_integration::operation::ReceiptSummary::new(*id);
                summary.object = raw["id"].as_str().map(str::to_owned);
                summary.revision = raw["revision"].as_i64();
                summary.enabled = raw["enabled"].as_bool();
                if raw.get("eventId").is_some()
                    && let Some(id) = raw["id"].as_str()
                {
                    summary
                        .executions
                        .push(Uuid::parse_str(id).map_err(|_| Error::Storage)?);
                }
                return Ok((Reply::OperationReceipt(summary), false));
            }
            Command::Materials
            | Command::MaterialOperation(..)
            | Command::PrepareMaterial(..)
            | Command::TransitionMaterial(..) => {
                return self
                    .materials_on(c, p, command, replayed)
                    .await
                    .and_then(|(v, r)| Ok((Reply::from_command(command, v)?, r)));
            }
            Command::Health => {
                let counts=sqlx::query_scalar::<_,Value>("SELECT coalesce(jsonb_agg(jsonb_build_object('domain',domain,'status',status,'count',n)),'[]'::jsonb) FROM (SELECT domain,status,count(*) AS n FROM rss_transactional_messaging.outbox WHERE tenant_id=$1 AND domain IN('mdm-webhook-source','mdm-webhook-delivery') GROUP BY domain,status) s").bind(t).fetch_one(&mut *c).await.map_err(|_|unavailable())?;
                serde_json::json!({"outbox":counts})
            }
            Command::Types => serde_json::json!({"items":EventType::BUSINESS,"version":1}),
            Command::Subscriptions(raw) => {
                return self
                    .directory_on(
                        c,
                        p,
                        raw.parse().map_err(webhooks::directory::query_error)?,
                        false,
                        None,
                    )
                    .await
                    .map(|v| (v, replayed));
            }
            Command::Subscription(id) => {
                serde_json::to_value(storage::get(c, t, *id).await?).map_err(|_| Error::Invalid)?
            }
            Command::Change(id, mutation) => self.change_on(c, p, *id, mutation).await?,

            Command::Test {
                subscription,
                operation,
                device,
            } => {
                return self
                    .test_on(c, p, *subscription, *operation, device)
                    .await
                    .and_then(|(v, r)| Ok((Reply::from_command(command, v)?, r)));
            }

            Command::Deliveries(raw) => {
                return self
                    .directory_on(
                        c,
                        p,
                        raw.parse().map_err(webhooks::directory::query_error)?,
                        true,
                        None,
                    )
                    .await
                    .map(|v| (v, replayed));
            }
            Command::Delivery(id) => {
                return self
                    .directory_on(
                        c,
                        p,
                        webhooks::directory::DeliveryInput::capture("")
                            .parse()
                            .map_err(webhooks::directory::query_error)?,
                        true,
                        Some(*id),
                    )
                    .await
                    .map(|v| (v, replayed));
            }
            Command::Replay {
                delivery,
                operation,
            } => {
                let event = storage::delivery_event(c, t, *delivery).await?;
                authority::read(p, &event)?;
                webhooks::fanout::replay(c, t, *delivery, *operation).await?
            }
            Command::Redrive { delivery, .. } => {
                let b = storage::binding(c, t, *delivery).await?;
                authority::read(p, &b.event)?;
                let op = operation(command).ok_or(Error::Invalid)?;
                let input = ("redrive-intent", command);
                if let Some(old) = storage::replay_operation(c, t, op, &input).await? {
                    return Ok((Reply::from_command(command, old)?, true));
                }
                let response = serde_json::json!({"authorized":true});
                storage::record_operation(c, t, op, &input, &response).await?;
                response
            }
        };
        Ok((Reply::from_command(command, value)?, replayed))
    }
}
impl Service {
    pub async fn execute(
        &self,
        proof: Arc<AuthorizedPrincipal>,
        audit: RequestAudit,
        command: Command,
    ) -> Result<Reply, Error> {
        match &command {
            Command::Test {
                subscription,
                operation,
                ..
            } => {
                audit.owned_operation(
                    rss_mdm_audit_integration::operation::OperationOwner::Webhook,
                    *operation,
                    "webhook_write",
                    rss_mdm_audit_integration::AuditIntent::Management,
                );
                audit.target(&subscription.to_string());
            }
            Command::Replay {
                delivery,
                operation,
            }
            | Command::Redrive {
                delivery,
                operation,
                ..
            } => {
                audit.owned_operation(
                    rss_mdm_audit_integration::operation::OperationOwner::Webhook,
                    *operation,
                    if matches!(&command, Command::Redrive { .. }) {
                        "webhook_redrive"
                    } else {
                        "webhook_write"
                    },
                    rss_mdm_audit_integration::AuditIntent::Management,
                );
                audit.target(&delivery.to_string());
            }
            _ => {}
        }
        if matches!(command, Command::Redrive { .. }) {
            self.redrive(proof, audit, command)
                .await
                .and_then(response::decode)
                .map(Reply::Redrive)
        } else {
            self.execute_transaction(proof, audit, command).await
        }
    }
}
