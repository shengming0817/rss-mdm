//! RP interactions are business contexts, not a second authentication/session authority.
use super::*;
use crate::device_access::{Admission, Binding};
use rss_identity_postgres::{AuthenticatedSession, RevalidatedSession, SessionReference};
use rss_mdm_agent_wire::{
    enterprise as wire,
    runtime::{AccessLocalSession, Secret},
};
use rss_mdm_native_protection::ProtectionContext;
use std::{future::Future, num::NonZeroU32, pin::Pin};
use zeroize::Zeroizing;

const PREPARATION_SECONDS: i64 = 120;
const ACTIVE_LIMIT: i64 = 1024;
const WAITING_LIMIT: i64 = 1024;

pub enum Preparation {
    Start,
    Replay(wire::Challenge),
    Limited(NonZeroU32),
}
/// Durable disposition of a definite Identity rate limit.
pub enum RetryAdmission {
    Queued,
    QueueFull,
}

pub type Pending<'a, T> = Pin<Box<dyn Future<Output = Result<T, Error>> + Send + 'a>>;
/// Configured backend client. No browser input chooses its issuer, credentials or scopes.
pub trait Client: Send + Sync {
    fn tenant(&self) -> rss_request_context::TenantId;
    fn target(&self) -> &rss_identity_core::enterprise::EnterpriseTarget;
    fn provider(&self) -> Uuid;
    fn fingerprint(&self) -> &str;
    fn authenticate(&self, credential: &str) -> bool;
    fn exchange<'a>(
        &'a self,
        assertion: &'a str,
        expires: i64,
        subject: &'a str,
        deadline: rss_request_context::Deadline,
    ) -> Pending<'a, ExchangeToken>;
}
pub struct ExchangeToken {
    pub token: Zeroizing<String>,
    pub subject: String,
    pub expires_at: i64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Context {
    pub id: Uuid,
    pub binding: Binding,
    pub digest: [u8; 32],
    pub local_session: AccessLocalSession,
    pub relying_party: RelyingParty,
    pub subject: Subject,
    pub phase: wire::Phase,
    pub expires_at: i64,
    retry_at: Option<i64>,
    pub challenge: Option<wire::Challenge>,
    pub attempt: Option<Uuid>,
    pub reference: Option<SessionReference>,
    pub identity_session: Option<Uuid>,
    pub consume_operation: Option<Uuid>,
    browser_digest: [u8; 32],
    continuation_digest: Option<[u8; 32]>,
}
#[derive(Serialize, Deserialize)]
struct Handoff {
    #[serde(deserialize_with = "secret_text")]
    access_token: Zeroizing<String>,
    continuation: Secret,
    subject: String,
    expires_at: i64,
}
fn secret_text<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}
#[derive(schemars::JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Consumed {
    pub session: Uuid,
    #[schemars(with = "String")]
    pub access_token: Zeroizing<String>,
    pub subject: String,
    pub expires_at: i64,
}
fn hash(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}
fn random() -> Result<Secret, Error> {
    use base64::Engine;
    let mut bytes = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes)
        .map_err(|_| Error::Runtime)?;
    Secret::parse(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
        .map_err(|_| Error::Corrupt)
}
fn browser_matches(context: &Context, browser: &Secret) -> Result<(), Error> {
    use subtle::ConstantTimeEq;
    if bool::from(context.browser_digest.ct_eq(&hash(browser.expose()))) {
        Ok(())
    } else {
        Err(Error::Unauthorized)
    }
}
fn continuation_matches(context: &Context, continuation: &Secret) -> Result<(), Error> {
    use subtle::ConstantTimeEq;
    if context
        .continuation_digest
        .is_some_and(|d| bool::from(d.ct_eq(&hash(continuation.expose()))))
    {
        Ok(())
    } else {
        Err(Error::Unauthorized)
    }
}
fn aad(
    tenant: rss_request_context::TenantId,
    id: Uuid,
) -> Result<rss_mdm_native_protection::DerivedAad, Error> {
    ProtectionContext::new(tenant, &id.to_string(), "enterprise.broker.handoff", 1)
        .map(|v| v.derive())
        .map_err(|_| Error::Configuration)
}
async fn load(
    c: &mut PgConnection,
    tenant: Uuid,
    id: Uuid,
    locked: bool,
) -> Result<(Context, Option<Vec<u8>>), Error> {
    use sqlx::Row;
    let sql = if locked {
        "SELECT document,sealed FROM rss_da.brokers WHERE tenant_id=$1 AND id=$2 AND expected_epoch=current_setting('rss.execution_epoch')::bigint FOR UPDATE"
    } else {
        "SELECT document,sealed FROM rss_da.brokers WHERE tenant_id=$1 AND id=$2"
    };
    let row = sqlx::query(sql)
        .bind(tenant)
        .bind(id)
        .fetch_optional(c)
        .await
        .map_err(db)?
        .ok_or(Error::NotFound)?;
    let context: Context =
        serde_json::from_value(row.try_get("document").map_err(db)?).map_err(|_| Error::Corrupt)?;
    if context.id != id
        || context.binding.tenant != tenant
        || context.subject.person != context.binding.person
    {
        return Err(Error::Corrupt);
    }
    context.binding.validate()?;
    Ok((context, row.try_get("sealed").map_err(db)?))
}
async fn save(c: &mut PgConnection, value: &Context, sealed: Option<&[u8]>) -> Result<(), Error> {
    sqlx::query("UPDATE rss_da.brokers SET document=$3,sealed=$4,expires_at=$5,phase=$6 WHERE tenant_id=$1 AND id=$2")
        .bind(value.binding.tenant).bind(value.id).bind(serde_json::to_value(value).map_err(|_|Error::Corrupt)?).bind(sealed).bind(value.expires_at)
        .bind(serde_json::to_value(value.phase).map_err(|_|Error::Corrupt)?.as_str().ok_or(Error::Corrupt)?).execute(c).await.map_err(db)?;
    Ok(())
}
// Called under the tenant registration admission lock, for both new and resumed work.
async fn require_active_slot(c: &mut PgConnection, tenant: Uuid, now: i64) -> Result<(), Error> {
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rss_da.brokers WHERE tenant_id=$1 AND expires_at>$2
         AND phase IN ('preparing','awaiting_proof','completing','ready','unknown')",
    )
    .bind(tenant)
    .bind(now)
    .fetch_one(c)
    .await
    .map_err(db)?;
    if count >= ACTIVE_LIMIT {
        return Err(Error::Capacity);
    }
    Ok(())
}

async fn qualify(
    c: &mut PgConnection,
    context: &Context,
    admission: &dyn Admission,
) -> Result<(), Error> {
    let b = crate::device_access::storage::require_active_in(
        c,
        context.binding.tenant,
        context.binding.id,
        context.binding.generation,
    )
    .await?;
    crate::device_access::lifecycle::require_subject_on(c, b.tenant, &b.person).await?;
    if b.definition_digest()? != context.digest
        || admission.binding_session(c, b.tenant, &b).await? != context.local_session
    {
        return Err(Error::Forbidden);
    }
    let policy = admission.policy(c, b.tenant, &b.device, b.policy).await?;
    if policy.version != b.policy_version || policy.configuration != b.configuration {
        return Err(Error::Forbidden);
    }
    let rp = relying_party_on(c, b.tenant, &context.relying_party.id).await?;
    if !rp.enabled
        || rp.revision != context.relying_party.revision
        || rp.callback != context.relying_party.callback
        || rp.target_fingerprint != context.relying_party.target_fingerprint
    {
        return Err(Error::Forbidden);
    }
    let subject = subject_on(c, b.tenant, context.subject.provider, &b.person).await?;
    if subject != context.subject {
        return Err(Error::Forbidden);
    }
    Ok(())
}

fn tenant(execution: rss_transactional_messaging::fence::ExecutionBinding) -> Result<Uuid, Error> {
    Uuid::parse_str(&execution.tenant().to_string()).map_err(|_| Error::Configuration)
}
fn terminal_phase(context: &Context, now: i64) -> wire::Phase {
    if context.phase == wire::Phase::Consumed || context.phase == wire::Phase::Cancelled {
        context.phase
    } else if now >= context.expires_at {
        if context.phase == wire::Phase::Completing {
            wire::Phase::Unknown
        } else {
            wire::Phase::Expired
        }
    } else {
        context.phase
    }
}
impl Service {
    pub async fn broker_prepare(
        &self,
        input: &wire::Begin,
        browser: &Secret,
        client: &dyn Client,
        admission: &dyn Admission,
        audit: &RequestAudit,
    ) -> Result<Preparation, Error> {
        if input.operation_id.is_nil()
            || input.binding_id.is_nil()
            || input.relying_party != client.target().id
        {
            return Err(Error::Malformed);
        }
        audit.operation(
            input.operation_id,
            "enterprise_broker_prepare",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        let key = format!(
            "device-access:broker-prepare:{}:{}",
            input.operation_id,
            audit.request_id()
        );
        self.write_keyed(&self.audit, audit, Some(key), (input, browser, client, admission, audit),
            |_, _| Box::pin(async { Ok(()) }), |ctx, c| Box::pin(async move {
            let (input, browser, client, admission, audit) = ctx;
            let tenant = tenant(audit.binding()?)?;
            // write_keyed already holds the registration admission lock for this tenant.
            let now = rss_mdm_webhook_service::events::now_on(c).await.map_err(|_| Error::Storage)?;
            match load(c, tenant, input.operation_id, true).await {
                Ok((mut old, _)) => {
                    browser_matches(&old, browser)?;
                    if old.binding.id != input.binding_id || old.relying_party.id != input.relying_party
                        || old.relying_party.target_fingerprint != client.fingerprint() {
                        return Err(Error::Conflict);
                    }
                    let result = match terminal_phase(&old, now) {
                        wire::Phase::AwaitingProof => Preparation::Replay(old.challenge.ok_or(Error::Corrupt)?),
                        wire::Phase::Retryable => {
                            let retry_at = old.retry_at.ok_or(Error::Corrupt)?;
                            if now >= retry_at {
                                qualify(c, &old, *admission).await?;
                                require_active_slot(c, tenant, now).await?;
                                old.phase = wire::Phase::Preparing;
                                old.retry_at = None;
                                old.expires_at = now + PREPARATION_SECONDS;
                                save(c, &old, None).await?;
                                return Ok(AuditedChange { value: Preparation::Start, replay: false });
                            }
                            let remaining = u32::try_from(retry_at - now).ok()
                                .and_then(NonZeroU32::new).ok_or(Error::Corrupt)?;
                            Preparation::Limited(remaining)
                        }
                        _ => return Err(Error::Conflict),
                    };
                    return Ok(AuditedChange { value: result, replay: true });
                }
                Err(Error::NotFound) => {}
                Err(error) => return Err(error),
            }
            // Preserve operation receipts; expired backend tokens are the only material discarded here.
            sqlx::query("UPDATE rss_da.brokers SET sealed=NULL WHERE tenant_id=$1 AND id IN(SELECT id FROM rss_da.brokers WHERE tenant_id=$1 AND expires_at<=$2 AND sealed IS NOT NULL LIMIT 128)").bind(tenant).bind(now).execute(&mut *c).await.map_err(db)?;
            require_active_slot(c, tenant, now).await?;
            let candidate=crate::device_access::storage::get_in(c,tenant,input.binding_id).await?;
            let binding=crate::device_access::storage::require_active_in(c,tenant,input.binding_id,candidate.generation).await?;
            crate::device_access::lifecycle::require_subject_on(c,tenant,&binding.person).await?;
            let rp=relying_party_on(c,tenant,&input.relying_party).await?;
            if !rp.enabled||rp.target_fingerprint!=client.fingerprint(){return Err(Error::Forbidden);}
            let local_session=admission.binding_session(c,tenant,&binding).await?;
            let subject=subject_on(c,tenant,client.provider(),&binding.person).await?;
            let value=Context{id:input.operation_id,digest:binding.definition_digest()?,binding,local_session,relying_party:rp,subject,phase:wire::Phase::Preparing,expires_at:now+PREPARATION_SECONDS,retry_at:None,challenge:None,attempt:None,reference:None,identity_session:None,consume_operation:None,browser_digest:hash(browser.expose()),continuation_digest:None};
            qualify(c,&value,*admission).await?;
            sqlx::query("INSERT INTO rss_da.brokers(tenant_id,id,document,expires_at,phase) VALUES($1,$2,$3,$4,'preparing')")
                .bind(tenant).bind(value.id).bind(serde_json::to_value(&value).map_err(|_|Error::Malformed)?).bind(value.expires_at).execute(c).await.map_err(db)?;
            Ok(AuditedChange{value:Preparation::Start, replay:false})
        })).await
    }
    /// The current preparing caller is the only owner of a challenge attempt. A definite
    /// rate-limit result precedes challenge creation. An unknown outcome must never release it.
    pub async fn broker_rate_limited(
        &self,
        id: Uuid,
        browser: &Secret,
        delay: NonZeroU32,
        audit: &RequestAudit,
    ) -> Result<RetryAdmission, Error> {
        audit.operation(
            id,
            "enterprise_broker_rate_limited",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        let key = format!(
            "device-access:broker-rate-limited:{id}:{}",
            audit.request_id()
        );
        self.write_keyed(
            &self.audit,
            audit,
            Some(key),
            (id, browser, delay, audit),
            |_, _| Box::pin(async { Ok(()) }),
            |ctx, c| {
                Box::pin(async move {
                    let (id, browser, delay, audit) = ctx;
                    let tenant = tenant(audit.binding()?)?;
                    let (mut operation, _) = load(c, tenant, *id, true).await?;
                    browser_matches(&operation, browser)?;
                    let now = rss_mdm_webhook_service::events::now_on(c)
                        .await
                        .map_err(|_| Error::Storage)?;
                    if terminal_phase(&operation, now) != wire::Phase::Preparing {
                        return Err(Error::Conflict);
                    }
                    let waiting: i64 = sqlx::query_scalar(
                        "SELECT count(*) FROM rss_da.brokers
                         WHERE tenant_id=$1 AND expires_at>$2 AND phase='retryable'",
                    )
                    .bind(tenant)
                    .bind(now)
                    .fetch_one(&mut *c)
                    .await
                    .map_err(db)?;
                    let disposition = if waiting >= WAITING_LIMIT {
                        audit.set_action(
                            "enterprise_broker_wait_queue_full",
                            rss_mdm_audit_integration::AuditIntent::Management,
                        );
                        operation.phase = wire::Phase::Failed;
                        RetryAdmission::QueueFull
                    } else {
                        let retry_at = now + i64::from(delay.get());
                        operation.phase = wire::Phase::Retryable;
                        operation.retry_at = Some(retry_at);
                        operation.expires_at = retry_at + PREPARATION_SECONDS;
                        RetryAdmission::Queued
                    };
                    save(c, &operation, None).await?;
                    Ok(AuditedChange {
                        value: disposition,
                        replay: false,
                    })
                })
            },
        )
        .await
    }
    pub async fn broker_attach_challenge(
        &self,
        id: Uuid,
        browser: &Secret,
        challenge: rss_identity_postgres::platform::PlatformChallenge,
        admission: &dyn Admission,
        audit: &RequestAudit,
    ) -> Result<wire::Challenge, Error> {
        audit.operation(
            id,
            "enterprise_broker_challenge",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        self.write(
            audit,
            (self, id, browser, challenge, admission, audit),
            |ctx, c| {
                Box::pin(async move {
                    let (_, id, browser, challenge, admission, audit) = ctx;
                    let (mut value, _) = load(c, tenant(audit.binding()?)?, *id, true).await?;
                    browser_matches(&value, browser)?;
                    if value.phase != wire::Phase::Preparing {
                        return Err(Error::Conflict);
                    }
                    qualify(c, &value, *admission).await?;
                    value.expires_at = value.expires_at.min(challenge.expires_at);
                    let response = wire::Challenge {
                        operation_id: *id,
                        challenge_id: challenge.id,
                        nonce: challenge.nonce.clone(),
                        signing_payload: challenge.signing_payload.clone(),
                        local_session: value.local_session.clone(),
                        expires_at: value.expires_at,
                    };
                    value.challenge = Some(response.clone());
                    value.phase = wire::Phase::AwaitingProof;
                    save(c, &value, None).await?;
                    Ok(AuditedChange {
                        value: response,
                        replay: false,
                    })
                })
            },
        )
        .await
    }
    pub async fn broker_claim(
        &self,
        input: &wire::Complete,
        browser: &Secret,
        admission: &dyn Admission,
        audit: &RequestAudit,
    ) -> Result<Context, Error> {
        audit.operation(
            input.operation_id,
            "enterprise_broker_claim",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        self.write(audit, (self, input, browser, admission, audit), |ctx, c| {
            Box::pin(async move {
                let (_, input, browser, admission, audit) = ctx;
                let (mut value, _) =
                    load(c, tenant(audit.binding()?)?, input.operation_id, true).await?;
                browser_matches(&value, browser)?;
                let now = rss_mdm_webhook_service::events::now_on(c)
                    .await
                    .map_err(|_| Error::Storage)?;
                if terminal_phase(&value, now) != wire::Phase::AwaitingProof {
                    return Err(Error::Conflict);
                }
                let challenge = value.challenge.as_ref().ok_or(Error::Corrupt)?;
                if challenge.challenge_id != input.challenge_id || challenge.nonce != input.nonce {
                    return Err(Error::Forbidden);
                }
                qualify(c, &value, *admission).await?;
                value.phase = wire::Phase::Completing;
                value.attempt = Some(Uuid::new_v4());
                save(c, &value, None).await?;
                Ok(AuditedChange {
                    value,
                    replay: false,
                })
            })
        })
        .await
    }
    pub async fn broker_fail(
        &self,
        id: Uuid,
        attempt: Uuid,
        browser: &Secret,
        unknown: bool,
        audit: &RequestAudit,
    ) -> Result<(), Error> {
        audit.operation(
            id,
            "enterprise_broker_failure",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        self.write(
            audit,
            (self, id, attempt, browser, unknown, audit),
            |ctx, c| {
                Box::pin(async move {
                    let (_, id, attempt, browser, unknown, audit) = ctx;
                    let (mut value, sealed) = load(c, tenant(audit.binding()?)?, *id, true).await?;
                    browser_matches(&value, browser)?;
                    if value.attempt != Some(*attempt) {
                        return Err(Error::Conflict);
                    }
                    if value.phase == wire::Phase::Completing {
                        value.phase = if *unknown {
                            wire::Phase::Unknown
                        } else {
                            wire::Phase::Failed
                        };
                        save(c, &value, sealed.as_deref()).await?;
                    }
                    Ok(AuditedChange {
                        value: (),
                        replay: false,
                    })
                })
            },
        )
        .await
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Identity or RP authority, browser proof and frozen operation coordinates are independently validated"
    )]
    pub async fn broker_finish(
        &self,
        id: Uuid,
        attempt: Uuid,
        browser: &Secret,
        actor: &AuthenticatedSession,
        authority: &rss_identity_postgres::Authority,
        token: ExchangeToken,
        admission: &dyn Admission,
        audit: &RequestAudit,
    ) -> Result<wire::Status, Error> {
        audit.operation(
            id,
            "enterprise_broker_ready",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        self.write_admitted(
            &self.access_audit,
            audit,
            (
                self, id, attempt, browser, actor, token, admission, audit, authority,
            ),
            |ctx, c| {
                Box::pin(async move {
                    ctx.8
                        .recheck_authenticated_session_on(c, ctx.4)
                        .await
                        .map_err(|_| Error::Unauthorized)
                })
            },
            |ctx, c| {
                Box::pin(async move {
                    let (service, id, attempt, browser, actor, token, admission, audit, _) = ctx;
                    let (mut value, _) = load(c, tenant(audit.binding()?)?, *id, true).await?;
                    browser_matches(&value, browser)?;
                    let now = rss_mdm_webhook_service::events::now_on(c)
                        .await
                        .map_err(|_| Error::Storage)?;
                    if terminal_phase(&value, now) != wire::Phase::Completing
                        || value.attempt != Some(*attempt)
                        || token.expires_at <= now
                        || token.expires_at > now + 30
                        || token.subject != value.subject.subject
                    {
                        return Err(Error::Conflict);
                    }
                    if actor.account().tenant != audit.binding()?.tenant()
                        || actor.instance().as_uuid() != value.binding.person.instance
                        || actor.account().principal.as_uuid() != value.binding.person.principal
                    {
                        return Err(Error::Forbidden);
                    }
                    qualify(c, &value, *admission).await?;
                    value.reference = Some(actor.reference().map_err(|_| Error::Unauthorized)?);
                    value.identity_session = Some(actor.view().id.as_uuid());
                    let continuation = random()?;
                    value.continuation_digest = Some(hash(continuation.expose()));
                    value.phase = wire::Phase::Ready;
                    value.expires_at = value.expires_at.min(token.expires_at);
                    let handoff = Handoff {
                        access_token: Zeroizing::new(token.token.to_string()),
                        continuation: continuation.clone(),
                        subject: token.subject.clone(),
                        expires_at: token.expires_at,
                    };
                    let plain =
                        Zeroizing::new(serde_json::to_vec(&handoff).map_err(|_| Error::Corrupt)?);
                    let sealed = service
                        .protection
                        .seal_bytes(&plain, &aad(audit.binding()?.tenant(), *id)?)
                        .map_err(|_| Error::Configuration)?;
                    save(c, &value, Some(&sealed)).await?;
                    let status = wire::Status {
                        operation_id: *id,
                        phase: value.phase,
                        expires_at: value.expires_at,
                        callback: Some(value.relying_party.callback.clone()),
                        continuation: Some(continuation),
                    };
                    Ok(AuditedChange {
                        value: status,
                        replay: false,
                    })
                })
            },
        )
        .await
    }
    pub async fn broker_status(
        &self,
        execution: rss_transactional_messaging::fence::ExecutionBinding,
        id: Uuid,
        browser: &Secret,
        admission: &dyn Admission,
    ) -> Result<wire::Status, Error> {
        let mut tx = self.store.begin(&execution.tenant().to_string()).await?;
        let (value, sealed) = load(&mut tx, tenant(execution)?, id, false).await?;
        browser_matches(&value, browser)?;
        let now = rss_mdm_webhook_service::events::now_on(&mut tx)
            .await
            .map_err(|_| Error::Storage)?;
        let phase = terminal_phase(&value, now);
        let (callback, continuation) = if phase == wire::Phase::Ready {
            qualify(&mut tx, &value, admission).await?;
            let plain = self
                .protection
                .open_bytes(
                    &sealed.ok_or(Error::Corrupt)?,
                    &aad(execution.tenant(), id)?,
                )
                .map_err(|_| Error::Corrupt)?;
            let handoff: Handoff =
                serde_json::from_slice(plain.expose()).map_err(|_| Error::Corrupt)?;
            (
                Some(value.relying_party.callback.clone()),
                Some(handoff.continuation),
            )
        } else {
            (None, None)
        };
        tx.rollback().await.map_err(db)?;
        Ok(wire::Status {
            operation_id: id,
            phase,
            expires_at: value.expires_at,
            callback,
            continuation,
        })
    }
    pub async fn broker_cancel(
        &self,
        id: Uuid,
        browser: &Secret,
        audit: &RequestAudit,
    ) -> Result<(), Error> {
        audit.operation(
            id,
            "enterprise_broker_cancel",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        self.write(audit, (self, id, browser, audit), |ctx, c| {
            Box::pin(async move {
                let (_, id, browser, audit) = ctx;
                let (mut value, _) = load(c, tenant(audit.binding()?)?, *id, true).await?;
                browser_matches(&value, browser)?;
                let replay = value.phase == wire::Phase::Cancelled;
                value.phase = wire::Phase::Cancelled;
                save(c, &value, None).await?;
                Ok(AuditedChange { value: (), replay })
            })
        })
        .await
    }
    pub async fn broker_reference(
        &self,
        execution: rss_transactional_messaging::fence::ExecutionBinding,
        client: &dyn Client,
        id: Uuid,
        continuation: Option<&Secret>,
        admission: &dyn Admission,
    ) -> Result<SessionReference, Error> {
        let mut tx = self.store.begin(&execution.tenant().to_string()).await?;
        let (value, _) = load(&mut tx, tenant(execution)?, id, false).await?;
        if value.relying_party.id != client.target().id
            || value.relying_party.target_fingerprint != client.fingerprint()
            || value.subject.provider != client.provider()
        {
            return Err(Error::Forbidden);
        }
        if let Some(continuation) = continuation {
            continuation_matches(&value, continuation)?;
            if !matches!(value.phase, wire::Phase::Ready | wire::Phase::Consumed) {
                return Err(Error::Conflict);
            }
        } else if value.phase != wire::Phase::Consumed {
            return Err(Error::Forbidden);
        }
        qualify(&mut tx, &value, admission).await?;
        let reference = value.reference.ok_or(Error::Conflict)?;
        tx.rollback().await.map_err(db)?;
        Ok(reference)
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Identity or RP authority, browser proof and frozen operation coordinates are independently validated"
    )]
    pub async fn broker_consume(
        &self,
        client: &dyn Client,
        id: Uuid,
        operation: Uuid,
        continuation: &Secret,
        facts: &RevalidatedSession,
        admission: &dyn Admission,
        audit: &RequestAudit,
    ) -> Result<(), Error> {
        if operation.is_nil() {
            return Err(Error::Malformed);
        }
        audit.operation(
            operation,
            "enterprise_broker_consume",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        self.write(
            audit,
            (
                self,
                client,
                id,
                operation,
                continuation,
                facts,
                admission,
                audit,
            ),
            |ctx, c| {
                Box::pin(async move {
                    let (_, client, id, operation, continuation, facts, admission, audit) = ctx;
                    facts.check_live().map_err(|_| Error::Unauthorized)?;
                    let (mut value, sealed) = load(c, tenant(audit.binding()?)?, *id, true).await?;
                    continuation_matches(&value, continuation)?;
                    if value.relying_party.id != client.target().id
                        || value.relying_party.target_fingerprint != client.fingerprint()
                        || value.subject.provider != client.provider()
                        || facts.account().tenant != audit.binding()?.tenant()
                        || facts.instance().as_uuid() != value.binding.person.instance
                        || Some(facts.view().id.as_uuid()) != value.identity_session
                        || facts.account().principal.as_uuid() != value.binding.person.principal
                    {
                        return Err(Error::Forbidden);
                    }
                    let now = rss_mdm_webhook_service::events::now_on(c)
                        .await
                        .map_err(|_| Error::Storage)?;
                    if now >= value.expires_at
                        || !matches!(value.phase, wire::Phase::Ready | wire::Phase::Consumed)
                    {
                        return Err(Error::Conflict);
                    }
                    if value.consume_operation.is_some_and(|op| op != *operation) {
                        return Err(Error::Conflict);
                    }
                    qualify(c, &value, *admission).await?;
                    let sealed = sealed.ok_or(Error::Corrupt)?;
                    let replay = value.phase == wire::Phase::Consumed;
                    value.phase = wire::Phase::Consumed;
                    value.consume_operation = Some(*operation);
                    save(c, &value, Some(&sealed)).await?;
                    Ok(AuditedChange { value: (), replay })
                })
            },
        )
        .await
    }
}

impl Service {
    #[allow(
        clippy::too_many_arguments,
        reason = "Identity authority, RP client, release proof and current product admission are independently rechecked in one snapshot"
    )]
    async fn broker_authorized_snapshot(
        &self,
        execution: rss_transactional_messaging::fence::ExecutionBinding,
        authority: &rss_identity_postgres::Authority,
        client: &dyn Client,
        id: Uuid,
        operation: Option<Uuid>,
        continuation: Option<&Secret>,
        platform: serde_json::Value,
        admission: &dyn Admission,
        deadline: rss_request_context::Deadline,
    ) -> Result<(Context, Option<Vec<u8>>), Error> {
        use sqlx::{Arguments, Row};
        let mut arguments = sqlx::postgres::PgArguments::default();
        arguments
            .add(tenant(execution)?)
            .map_err(|_| Error::Malformed)?;
        arguments
            .add(client.target().id.clone())
            .map_err(|_| Error::Malformed)?;
        arguments
            .add(client.fingerprint().to_owned())
            .map_err(|_| Error::Malformed)?;
        arguments
            .add(client.provider())
            .map_err(|_| Error::Malformed)?;
        arguments.add(id).map_err(|_| Error::Malformed)?;
        arguments.add(platform).map_err(|_| Error::Malformed)?;
        arguments.add(operation).map_err(|_| Error::Malformed)?;
        arguments
            .add(continuation.map(|v| serde_json::json!(hash(v.expose()))))
            .map_err(|_| Error::Malformed)?;
        let query = admission.broker_release_query();
        let rows = authority
            .with_session_references_read(execution, deadline, move |mut read| {
                Box::pin(async move { read.query(query, arguments, 1).await })
            })
            .await
            .map_err(|e| match e {
                rss_identity_postgres::AuthorityError::Rejected => Error::Unauthorized,
                _ => Error::Storage,
            })?;
        if rows.len() != 1 {
            return Err(Error::Forbidden);
        }
        let row = &rows[0];
        let context: Context = serde_json::from_value(row.try_get("document").map_err(db)?)
            .map_err(|_| Error::Corrupt)?;
        Ok((context, row.try_get("sealed").map_err(db)?))
    }
    /// Receipt settlement alone is not authorization. Release uses one current Identity/product snapshot.
    #[allow(
        clippy::too_many_arguments,
        reason = "Identity authority, RP client, release proof and current product admission are independently rechecked in one snapshot"
    )]
    pub async fn broker_release(
        &self,
        execution: rss_transactional_messaging::fence::ExecutionBinding,
        authority: &rss_identity_postgres::Authority,
        client: &dyn Client,
        id: Uuid,
        operation: Uuid,
        continuation: &Secret,
        platform: serde_json::Value,
        admission: &dyn Admission,
        deadline: rss_request_context::Deadline,
    ) -> Result<Consumed, Error> {
        let (context, sealed) = self
            .broker_authorized_snapshot(
                execution,
                authority,
                client,
                id,
                Some(operation),
                Some(continuation),
                platform,
                admission,
                deadline,
            )
            .await?;
        let plain = self
            .protection
            .open_bytes(
                &sealed.ok_or(Error::Conflict)?,
                &aad(execution.tenant(), id)?,
            )
            .map_err(|_| Error::Corrupt)?;
        let handoff: Handoff =
            serde_json::from_slice(plain.expose()).map_err(|_| Error::Corrupt)?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        if handoff.expires_at <= now || context.expires_at <= now {
            return Err(Error::Conflict);
        }
        Ok(Consumed {
            session: id,
            access_token: handoff.access_token,
            subject: handoff.subject,
            expires_at: handoff.expires_at,
        })
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "keep execution scope and existing operation inputs explicit"
    )]
    pub async fn broker_current(
        &self,
        execution: rss_transactional_messaging::fence::ExecutionBinding,
        authority: &rss_identity_postgres::Authority,
        client: &dyn Client,
        id: Uuid,
        platform: serde_json::Value,
        admission: &dyn Admission,
        deadline: rss_request_context::Deadline,
    ) -> Result<Uuid, Error> {
        let (context, _) = self
            .broker_authorized_snapshot(
                execution, authority, client, id, None, None, platform, admission, deadline,
            )
            .await?;
        Ok(context.binding.person.principal)
    }
}
