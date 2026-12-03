//! Durable Windows exchanges retain group and item correlation without brand-specific tasks.
use crate::participants::AttemptPhase;
use crate::{Error, Failure};
use crate::{database::db, device::DevicePrincipal};
use rss_mdm_windows_mdm::{
    CodecLimits,
    native::{Context, Execution as W, Scope},
    syncml::{self as s, Command, Item, Message},
};
use rss_request_context::TenantId;
use sqlx::{PgConnection, Row};
use uuid::Uuid;
mod outbound;
pub use outbound::{Continuation, continue_on, outgoing_on};
use rss_mdm_windows_mdm::native::receipt::{self, CommandKind, ItemEvidence, ReceiptRole};
use s::terminal_status;
const VERSION: &str = "./DevDetail/SwV";
const EDITION: &str = "./Vendor/MSFT/DeviceStatus/OS/Edition";
fn protocol() -> Error {
    Error::Unavailable(Failure::Protocol)
}
fn get(id: u32, uri: &str) -> Command {
    Command::Get {
        id,
        meta: None,
        items: vec![Item {
            more_data: false,
            target: Some(uri.into()),
            source: None,
            meta: None,
            data: None,
        }],
    }
}
fn refs(c: &Command) -> Option<(u32, u32)> {
    match c {
        Command::Status(s) if s.command_ref != 0 => Some((s.message_ref, s.command_ref)),
        Command::Results(r) => Some((r.message_ref.unwrap_or(1), r.command_ref.unwrap_or(1))),
        _ => None,
    }
}
fn correlate(
    expected: &s::Expected,
    message: &Message,
    ids: &[u32],
) -> std::result::Result<s::Correlated, Error> {
    let limits = CodecLimits::default();
    let response = Message {
        header: message.header.clone(),
        commands: message
            .commands
            .iter()
            .filter(|c| {
                matches!(c,Command::Status(status) if status.command_ref==0)
                    || refs(c).is_some_and(|(_, id)| ids.contains(&id))
            })
            .cloned()
            .collect(),
        final_message: message.final_message,
    };
    s::correlate(expected, &response, &limits).map_err(|_| Error::Conflict)
}
/// One encryption identity shared by native collection persistence and replay admission.
pub fn collection_aad(
    scope: &rss_observation::Scope,
    id: uuid::Uuid,
    session: u32,
) -> std::result::Result<rss_mdm_native_protection::DerivedAad, Error> {
    let owner = serde_json::to_string(&(
        scope.registration().as_str(),
        scope.epoch().as_str(),
        id,
        session,
    ))
    .map_err(|_| protocol())?;
    rss_mdm_native_protection::ProtectionContext::new(
        scope.tenant(),
        &owner,
        "windows.collection.request",
        1,
    )
    .map(|c| c.derive())
    .map_err(|_| protocol())
}
/// Open the single persisted collection state, also used to authorize continuation and replay.
pub fn open_collection_state(
    protection: &rss_mdm_native_protection::Protector,
    scope: &rss_observation::Scope,
    id: uuid::Uuid,
    session: u32,
    bytes: &[u8],
) -> std::result::Result<rss_mdm_windows_mdm::native::collection::State, Error> {
    if bytes.len() > CodecLimits::default().object_bytes + 128 {
        return Err(protocol());
    }
    let plain = protection
        .open_bytes(bytes, &collection_aad(scope, id, session)?)
        .map_err(|_| protocol())?;
    serde_json::from_slice(plain.expose()).map_err(|_| protocol())
}
/// A large-object continuation is a further data request and needs current operation authority.
/// Resolve the exact producer before applying its current collection/prerequisite authority.
pub async fn result_eligible_on(
    source: &dyn crate::participants::Business,
    c: &mut PgConnection,
    protection: &rss_mdm_native_protection::Protector,
    p: &DevicePrincipal,
    session: u32,
    reference: &s::Reference,
) -> std::result::Result<bool, Error> {
    let row=sqlx::query("SELECT a.operation, a.phase AS receipt_phase, a.ordinal = (SELECT max(b.ordinal) FROM mdm_windows.attempts AS b WHERE b.tenant_id = a.tenant_id AND b.operation = a.operation AND b.phase = a.phase) AS latest FROM mdm_windows.attempts AS a INNER JOIN mdm_windows.attempt_items AS i ON (i.tenant_id, i.attempt) = (a.tenant_id, a.id) WHERE (a.tenant_id = CAST($1 AS uuid) AND a.device = $2 AND a.credential = $3 AND a.session = $4 AND a.message = $5 AND i.command = $6 AND i.uri = $7) AND a.protocol_epoch = $8")
 .bind(p.tenant().to_string()).bind(p.device().into_uuid()).bind(p.credential()).bind(i64::from(session)).bind(i64::from(reference.message_id)).bind(i64::from(reference.command_id)).bind(&reference.uri).bind(p.epoch()).fetch_optional(&mut *c).await.map_err(db)?;
    let Some(row) = row else {
        return collection_result_eligible(source, c, protection, p, session, reference).await;
    };
    Ok(receipt_acceptance(source, c, p, &row, true, None).await? == Some(true))
}
async fn collection_result_eligible(
    source: &dyn crate::participants::Business,
    c: &mut PgConnection,
    protection: &rss_mdm_native_protection::Protector,
    p: &DevicePrincipal,
    session: u32,
    reference: &s::Reference,
) -> std::result::Result<bool, Error> {
    let rows=sqlx::query("SELECT w.id, w.kind, w.template_state, r.scope, r.sealed_at IS NULL AND CASE w.kind WHEN 'agent' THEN r.deadline IS NULL OR r.deadline > clock_timestamp() WHEN 'template' THEN r.deadline IS NOT NULL AND r.deadline > clock_timestamp() ELSE FALSE END AS live FROM mdm_windows.collections AS w INNER JOIN mdm_access.collection_runs AS r USING (tenant_id, id) WHERE w.tenant_id = CAST($1 AS uuid) AND w.device = $2 AND w.session_id = $3 AND w.protocol_epoch = $4")
        .bind(p.tenant().to_string()).bind(p.device().into_uuid()).bind(session.to_string()).bind(p.epoch()).fetch_all(&mut *c).await.map_err(db)?;
    for row in rows {
        let id = row.try_get("id").map_err(db)?;
        let scope = serde_json::from_str(&row.try_get::<String, _>("scope").map_err(db)?)
            .map_err(|_| protocol())?;
        let state = open_collection_state(
            protection,
            &scope,
            id,
            session,
            &row.try_get::<Vec<u8>, _>("template_state").map_err(db)?,
        )?;
        if state.owns(reference.message_id, reference.command_id) {
            if !row.try_get::<bool, _>("live").map_err(db)? {
                return Ok(false);
            }
            return if row.try_get::<String, _>("kind").map_err(db)? == "template" {
                source.collection_eligible(c, p, id, true).await
            } else {
                Ok(true)
            };
        }
    }
    // Capability prerequisites are bounded, registration-owned reads, never user operations.
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM mdm_windows.capability_queries WHERE (tenant_id = CAST($1 AS uuid) AND device = $2 AND session = $3 AND ((version_command = $4 AND $5 = './DevDetail/SwV') OR (edition_command = $4 AND $5 = './Vendor/MSFT/DeviceStatus/OS/Edition'))) AND capability_queries.protocol_epoch = $6)" )
        .bind(p.tenant().to_string()).bind(p.device().into_uuid()).bind(i64::from(session)).bind(i64::from(reference.command_id)).bind(&reference.uri).bind(p.epoch()).fetch_one(c).await.map_err(db)
}
/// Consume exact native references under the authenticated registration generation.
pub async fn receive_on(
    source: &dyn crate::participants::Business,
    c: &mut PgConnection,
    protection: &rss_mdm_native_protection::Protector,
    p: &DevicePrincipal,
    message: &Message,
    package: Option<crate::protocol_types::PackageState>,
    history: Option<&s::Expected>,
) -> std::result::Result<Message, Error> {
    if package.is_none() {
        return Ok(message.clone());
    }
    let history = history.ok_or_else(protocol)?;
    let tenant = p.tenant().to_string();
    let session = i64::from(message.header.session_id);
    let rows=sqlx::query("SELECT a.phase AS receipt_phase, a.id, a.operation, a.message, a.request, a.ordinal = (SELECT max(latest.ordinal) FROM mdm_windows.attempts AS latest WHERE latest.tenant_id = a.tenant_id AND latest.operation = a.operation AND latest.phase = a.phase) AS latest FROM mdm_windows.attempts AS a WHERE (a.tenant_id = CAST($1 AS uuid) AND a.device = $2 AND a.credential = $3 AND a.session = $4) AND a.protocol_epoch = $5 ORDER BY a.ordinal")
 .bind(&tenant).bind(p.device().into_uuid()).bind(p.credential()).bind(session).bind(p.epoch()).fetch_all(&mut *c).await.map_err(db)?;
    let mut consumed = std::collections::BTreeSet::new();
    for row in rows {
        let attempt: Uuid = row.try_get("id").map_err(db)?;
        let msg = row.try_get::<i64, _>("message").map_err(db)? as u32;
        if let Some(frames) = outbound::receive(source, c, p, &row, message, history).await? {
            consumed.extend(frames);
            continue;
        }
        let items=sqlx::query("SELECT command,parent_command,item_ordinal,uri,kind,status,value,receipt_accepted,result_accepted FROM mdm_windows.attempt_items WHERE tenant_id=$1::uuid AND attempt=$2 ORDER BY command,item_ordinal FOR UPDATE").bind(&tenant).bind(attempt).fetch_all(&mut *c).await.map_err(db)?;
        let ids = items
            .iter()
            .map(|r| r.try_get::<i64, _>("command").map(|v| v as u32))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(db)?;
        if !message
            .commands
            .iter()
            .any(|command| refs(command).is_some_and(|(m, id)| m == msg && ids.contains(&id)))
        {
            continue;
        }
        let report = correlate(history, message, &ids)?;
        let parents = items
            .iter()
            .map(|item| {
                Ok((
                    item.try_get::<i64, _>("command").map_err(db)?,
                    (
                        item.try_get::<Option<i64>, _>("parent_command")
                            .map_err(db)?,
                        item.try_get::<String, _>("kind").map_err(db)?,
                    ),
                ))
            })
            .collect::<std::result::Result<std::collections::BTreeMap<_, _>, Error>>()?;
        for item in items {
            let id = item.try_get::<i64, _>("command").map_err(db)? as u32;
            let uri: Option<String> = item.try_get("uri").map_err(db)?;
            let status = report
                .statuses
                .iter()
                .find(|s| {
                    s.message_id == msg
                        && s.command_id == id
                        && (s.targets.is_empty()
                            || uri.as_ref().is_some_and(|u| s.targets.contains(u)))
                })
                .map(|s| i32::from(s.code));
            let value = report
                .results
                .iter()
                .find(|r| {
                    r.reference.message_id == msg
                        && r.reference.command_id == id
                        && Some(&r.reference.uri) == uri.as_ref()
                })
                .map(|r| r.value.0.clone());
            if status.is_none() && value.is_none() {
                continue;
            }
            let old_status: Option<i32> = item.try_get("status").map_err(db)?;
            let item_ordinal: i32 = item.try_get("item_ordinal").map_err(db)?;
            let value_aad = result_aad(
                p.tenant(),
                p.device(),
                p.epoch(),
                attempt,
                i64::from(id),
                item_ordinal,
            )?;
            let old_sealed: Option<Vec<u8>> = item.try_get("value").map_err(db)?;
            let old_value = old_sealed
                .as_ref()
                .map(|sealed| {
                    let plain = protection
                        .open_bytes(sealed, &value_aad)
                        .map_err(|_| protocol())?;
                    String::from_utf8(plain.expose().to_vec()).map_err(|_| protocol())
                })
                .transpose()?;
            let atomic = atomic_ancestor(i64::from(id), &parents);
            let kind: String = item.try_get("kind").map_err(db)?;
            if !receipt::compatible_receipt(
                CommandKind::parse(&kind).map_err(|_| protocol())?,
                atomic,
                old_status,
                status,
                old_value.as_deref(),
                value.as_deref(),
            ) {
                return Err(Error::Conflict);
            }
            let new_status = status.is_some_and(terminal_status);
            let new_result = value.is_some();
            let status = status.or(old_status);
            let value = value.or(old_value);
            let old: Option<bool> = item.try_get("receipt_accepted").map_err(db)?;
            // Atomic rollback is a new receipt, not a replay of a child's earlier success.
            // Recheck current permission/deadline/generation instead of inheriting its acceptance.
            let old = if status == old_status { old } else { None };
            let accepted = receipt_acceptance(source, c, p, &row, new_status, old).await?;
            let old_result: Option<bool> = item.try_get("result_accepted").map_err(db)?;
            let result_accepted =
                receipt_acceptance(source, c, p, &row, new_result, old_result).await?;
            let value = if old_sealed.is_some() {
                old_sealed
            } else {
                value
                    .as_ref()
                    .map(|v| {
                        protection
                            .seal_bytes(v.as_bytes(), &value_aad)
                            .map_err(|_| protocol())
                    })
                    .transpose()?
            };
            sqlx::query("UPDATE mdm_windows.attempt_items SET status=$5,value=$6,receipt_accepted=$7,result_accepted=$8,received_at=CASE WHEN $9 AND (received_at IS NULL OR status IS DISTINCT FROM $5) THEN floor(extract(epoch FROM clock_timestamp()))::bigint ELSE received_at END,result_received_at=CASE WHEN $10 AND result_received_at IS NULL THEN floor(extract(epoch FROM clock_timestamp()))::bigint ELSE result_received_at END WHERE tenant_id=$1::uuid AND attempt=$2 AND command=$3 AND item_ordinal=$4")
                .bind(&tenant).bind(attempt).bind(i64::from(id)).bind(item.try_get::<i32,_>("item_ordinal").map_err(db)?).bind(status).bind(value).bind(accepted).bind(result_accepted).bind(new_status).bind(new_result).execute(&mut *c).await.map_err(db)?;
        }
        consumed.extend(ids.into_iter().map(|id| (msg, id)));
    }
    receive_capabilities(source, c, protection, p, message, &mut consumed, history).await?;
    Ok(Message {
        header: message.header.clone(),
        commands: message
            .commands
            .iter()
            .filter(|c| !refs(c).is_some_and(|r| consumed.contains(&r)))
            .cloned()
            .collect(),
        final_message: message.final_message,
    })
}
async fn receive_capabilities(
    source: &dyn crate::participants::Business,
    c: &mut PgConnection,
    protection: &rss_mdm_native_protection::Protector,
    p: &DevicePrincipal,
    message: &Message,
    consumed: &mut std::collections::BTreeSet<(u32, u32)>,
    history: &s::Expected,
) -> std::result::Result<(), Error> {
    let tenant = p.tenant().to_string();
    let reg = p.device().into_uuid();
    let session = i64::from(message.header.session_id);
    let query=sqlx::query("SELECT request, version_command, edition_command, os_version, edition, version_status, edition_status FROM mdm_windows.capability_queries WHERE (tenant_id = CAST($1 AS uuid) AND device = $2 AND session = $3) AND capability_queries.protocol_epoch = $4")
 .bind(&tenant).bind(reg).bind(session).bind(p.epoch()).fetch_optional(&mut *c).await.map_err(db)?;
    if let Some(row) = query {
        let ids = [
            row.try_get::<i64, _>("version_command").map_err(db)? as u32,
            row.try_get::<i64, _>("edition_command").map_err(db)? as u32,
        ];
        if message
            .commands
            .iter()
            .any(|c| refs(c).is_some_and(|(_, id)| ids.contains(&id)))
        {
            let sealed: Vec<u8> = row.try_get("request").map_err(db)?;
            let plain = protection
                .open_bytes(
                    &sealed,
                    &crate::protection::native_aad(
                        p.tenant(),
                        "windows.capability.request",
                        &(p.device(), p.epoch(), session),
                    )?,
                )
                .map_err(|_| protocol())?;
            let request = plain.expose();
            let sent = s::decode(request, &CodecLimits::default()).map_err(|_| protocol())?;
            let report = correlate(history, message, &ids)?;
            let mut values = [
                row.try_get::<Option<String>, _>("os_version").map_err(db)?,
                row.try_get::<Option<String>, _>("edition").map_err(db)?,
            ];
            let mut statuses = [
                row.try_get::<Option<i32>, _>("version_status")
                    .map_err(db)?,
                row.try_get::<Option<i32>, _>("edition_status")
                    .map_err(db)?,
            ];
            for (i, id) in ids.iter().enumerate() {
                for v in report
                    .results
                    .iter()
                    .filter(|v| v.reference.command_id == *id)
                {
                    if values[i].as_ref().is_some_and(|old| old != &v.value.0) {
                        return Err(Error::Conflict);
                    }
                    values[i] = Some(v.value.0.clone());
                }
                for v in report.statuses.iter().filter(|v| v.command_id == *id) {
                    if statuses[i].is_some_and(|old| old != i32::from(v.code)) {
                        return Err(Error::Conflict);
                    }
                    statuses[i] = Some(i32::from(v.code));
                }
                consumed.insert((sent.header.message_id, *id));
            }
            sqlx::query("UPDATE mdm_windows.capability_queries SET os_version = $4, edition = $5, version_status = $6, edition_status = $7 WHERE (tenant_id = CAST($1 AS uuid) AND device = $2 AND session = $3) AND capability_queries.protocol_epoch = $8")
   .bind(&tenant).bind(reg).bind(session).bind(&values[0]).bind(&values[1]).bind(statuses[0]).bind(statuses[1]).bind(p.epoch()).execute(&mut *c).await.map_err(db)?;
            if statuses
                .iter()
                .all(|status| matches!(status, Some(200 | 214)))
                && let [Some(version), Some(edition)] = &values
                && let Some(edition) = edition_id(edition)
                && Context::from_capabilities(
                    version,
                    edition,
                    Scope::Device,
                    enrollment(p.purpose())?,
                )
                .is_ok()
            {
                let changed=sqlx::query_scalar::<_,bool>("SELECT NOT EXISTS (SELECT 1 FROM mdm_windows.capabilities WHERE (tenant_id = CAST($1 AS uuid) AND device = $2 AND os_version = $3 AND edition = $4) AND capabilities.protocol_epoch = $5)").bind(&tenant).bind(reg).bind(version).bind(edition as i32).bind(p.epoch()).fetch_one(&mut *c).await.map_err(db)?;
                sqlx::query("INSERT INTO mdm_windows.capabilities(tenant_id,device,protocol_epoch,os_version,edition,session,observed_at) VALUES($1::uuid,$2,$3,$4,$5,$6,floor(extract(epoch FROM clock_timestamp()))::bigint) ON CONFLICT(tenant_id,device,protocol_epoch) DO UPDATE SET os_version=excluded.os_version,edition=excluded.edition,session=excluded.session,observed_at=excluded.observed_at")
    .bind(&tenant).bind(reg).bind(p.epoch()).bind(version).bind(edition as i32).bind(session).execute(&mut *c).await.map_err(db)?;
                if changed {
                    source.wake_configuration(c, p).await?;
                }
            }
        }
    }
    Ok(())
}

fn enrollment(
    purpose: rss_mdm_registration_service::Purpose,
) -> Result<rss_mdm_windows_mdm::native::Enrollment, Error> {
    use rss_mdm_registration_service::Purpose;
    use rss_mdm_windows_mdm::native::Enrollment;
    match purpose {
        Purpose::Primary => Ok(Enrollment::Primary),
        Purpose::WindowsDeclared => Ok(Enrollment::LinkedCertificate),
        Purpose::DaDevice => Err(Error::Forbidden),
    }
}

fn edition_id(value: &str) -> Option<u32> {
    match value {
        "Professional" | "Pro" => Some(48),
        "Enterprise" => Some(4),
        "Education" => Some(121),
        "IoTEnterprise" => Some(188),
        "IoTEnterpriseS" => Some(191),
        _ => value.parse::<u32>().ok(),
    }
}

/// Persist the exact native request and expected item set before exposing outbound bytes.
/// Admission uses the complete response; a valid tree must not poison every check-in.
fn admit_response(
    response: &Message,
    commands: &[Command],
    limits: &CodecLimits,
) -> std::result::Result<Option<Vec<u8>>, &'static str> {
    match s::admit(response, commands, limits) {
        Ok(s::Admission::Send(bytes)) => Ok(Some(bytes)),
        Ok(s::Admission::Defer) => Ok(None),
        _ => Err("native_response_budget_exceeded"),
    }
}
pub(crate) struct Dispatch<'a> {
    pub enabled: bool,
    pub user_available: bool,
    pub provider_id: &'a str,
    pub management_urls: &'a [String],
    pub limits: &'a CodecLimits,
    pub declared_summaries: &'a [rss_mdm_windows_mdm::native::declared::Summary],
}
pub(crate) async fn send_on(
    source: &dyn crate::participants::Business,
    c: &mut PgConnection,
    protection: &rss_mdm_native_protection::Protector,
    p: &DevicePrincipal,
    response: &mut Message,
    dispatch: Dispatch<'_>,
) -> std::result::Result<bool, Error> {
    let Dispatch {
        enabled: authenticated,
        user_available,
        provider_id,
        management_urls,
        limits,
        declared_summaries,
    } = dispatch;
    if !authenticated {
        return Ok(false);
    }
    let tenant = p.tenant().to_string();
    let session = i64::from(response.header.session_id);
    let msg = i64::from(response.header.message_id);
    if msg as usize >= limits.session_messages {
        return Ok(false);
    }
    let exists:bool=sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM mdm_windows.capability_queries WHERE (tenant_id = CAST($1 AS uuid) AND device = $2 AND session = $3) AND capability_queries.protocol_epoch = $4)").bind(&tenant).bind(p.device().into_uuid()).bind(session).bind(p.epoch()).fetch_one(&mut *c).await.map_err(db)?;
    let mut pending = false;
    if !exists {
        let id = crate::device::store::allocate_commands_in(
            rss_mdm_install_support::StorageProfile::Mdm,
            c,
            p,
            2,
        )
        .await?;
        let mut request = response.clone();
        request.commands = vec![get(id, VERSION), get(id + 1, EDITION)];
        let Some(_) =
            admit_response(response, &request.commands, limits).map_err(|_| protocol())?
        else {
            return Ok(true);
        };
        let wire = s::encode(&request, &CodecLimits::default()).map_err(|_| protocol())?;
        let wire = protection
            .seal_bytes(
                &wire,
                &crate::protection::native_aad(
                    p.tenant(),
                    "windows.capability.request",
                    &(p.device(), p.epoch(), session),
                )?,
            )
            .map_err(|_| protocol())?;
        sqlx::query("INSERT INTO mdm_windows.capability_queries (tenant_id, device, session, request, version_command, edition_command, protocol_epoch) VALUES (CAST($1 AS uuid), $2, $3, $4, $5, $6, $7)").bind(&tenant).bind(p.device().into_uuid()).bind(session).bind(wire).bind(i64::from(id)).bind(i64::from(id+1)).bind(p.epoch()).execute(&mut *c).await.map_err(db)?;
        response.commands.extend(request.commands);
        pending = true;
    }
    let cap=sqlx::query_as::<_,(String,i32)>("SELECT os_version, edition FROM mdm_windows.capabilities WHERE (tenant_id = CAST($1 AS uuid) AND device = $2) AND capabilities.protocol_epoch = $3").bind(&tenant).bind(p.device().into_uuid()).bind(p.epoch()).fetch_optional(&mut *c).await.map_err(db)?;
    for op in source.candidates(c, p).await? {
        if (!op.dispatch && !op.historical_observation)
            || !op.matches
            || (op.user && !user_available)
        {
            continue;
        }
        let request = &op.request;
        let linked = match request {
            W::SyncMl { request } => request
                .requires_linked_enrollment()
                .map_err(|_| Error::Malformed)?,
            _ => false,
        };
        if linked != (p.purpose() == rss_mdm_registration_service::Purpose::WindowsDeclared) {
            continue;
        }
        if let W::SyncMl { request } = request {
            let reason = if request.validate_provider(provider_id).is_err() {
                Some("enrollment_provider_scope")
            } else if request.management_addresses().map_or(true, |urls| {
                urls.iter().any(|u| !management_urls.contains(u))
            }) {
                Some("management_address_not_configured")
            } else {
                None
            };
            if let Some(reason) = reason {
                source
                    .rejected(c, p, op.id, reason.into(), None, None)
                    .await?;
                continue;
            }
        }
        let old=sqlx::query("SELECT a.id,a.ordinal,a.phase,a.session,a.platform,a.declared_versions,a.device,a.protocol_epoch FROM mdm_windows.attempts a WHERE a.tenant_id=$1::uuid AND a.operation=$2 AND a.device=$3 ORDER BY a.ordinal DESC LIMIT 1").bind(&tenant).bind(op.id).bind(p.device().into_uuid()).fetch_optional(&mut *c).await.map_err(db)?;
        let (items, role) = if let Some(old) = &old {
            let items = sqlx::query("SELECT command,item_ordinal,kind,uri,status,receipt_accepted,value,value IS NOT NULL AS has_value,result_accepted FROM mdm_windows.attempt_items WHERE tenant_id=$1::uuid AND attempt=$2")
                .bind(&tenant).bind(old.try_get::<Uuid, _>("id").map_err(db)?)
                .fetch_all(&mut *c).await.map_err(db)?;
            (
                items,
                AttemptPhase::parse(&old.try_get::<String, _>("phase").map_err(db)?)?
                    .receipt_role(),
            )
        } else {
            (Vec::new(), ReceiptRole::Execute)
        };
        let accepted = !items.is_empty()
            && items
                .iter()
                .map(|item| item_evidence(item, role))
                .collect::<std::result::Result<Vec<_>, _>>()?
                .iter()
                .all(ItemEvidence::successful);
        let fresh = cap
            .as_ref()
            .map(|(v, e)| {
                Context::from_capabilities(
                    v,
                    *e as u32,
                    if op.user { Scope::User } else { Scope::Device },
                    enrollment(p.purpose())?,
                )
                .map_err(|_| protocol())
            })
            .transpose()?;
        if let Some(minimum_os) = op.agent_minimum_os
            && let Some(context) = fresh
            && context
                .build
                .is_none_or(|build| build < minimum_os.map(u32::from))
        {
            source
                .rejected(
                    c,
                    p,
                    op.id,
                    "package_minimum_os".into(),
                    Some(AttemptPhase::Prepare),
                    Some(context),
                )
                .await?;
            continue;
        }
        let frozen = old
            .as_ref()
            .map(|r| r.try_get::<Option<serde_json::Value>, _>("platform"))
            .transpose()
            .map_err(db)?
            .flatten()
            .map(|v| serde_json::from_value::<Context>(v).map_err(|_| protocol()))
            .transpose()?;
        let platform = frozen.or(fresh);
        let prepared = match (request, platform) {
            (W::SyncMl { request }, Some(platform)) => {
                match request.resolve().and_then(|r| r.prepare(platform)) {
                    Ok(prepared) => Some(prepared),
                    Err(error) => {
                        source
                            .rejected(
                                c,
                                p,
                                op.id,
                                error.to_string(),
                                Some(AttemptPhase::Prepare),
                                Some(platform),
                            )
                            .await?;
                        continue;
                    }
                }
            }
            _ => None,
        };
        let binding = match (request, platform) {
            (W::SyncMl { request }, Some(platform)) => request
                .enrollment_binding(provider_id, platform)
                .map_err(|_| Error::Unsupported)?,
            _ => None,
        };
        if let (Some(old), Some(binding)) = (&old, &binding)
            && old.try_get::<String, _>("phase").map_err(db)? == "prepare"
            && accepted
        {
            let attempt: Uuid = old.try_get("id").map_err(db)?;
            let items=sqlx::query("SELECT command,item_ordinal,uri,value FROM mdm_windows.attempt_items WHERE tenant_id=$1::uuid AND attempt=$2 AND kind='get'")
                    .bind(&tenant).bind(attempt).fetch_all(&mut *c).await.map_err(db)?;
            let mut matches = items.len() == binding.expected.len();
            for item in items {
                let uri: String = item.try_get("uri").map_err(db)?;
                let sealed: Option<Vec<u8>> = item.try_get("value").map_err(db)?;
                let value = if let Some(sealed) = sealed {
                    let aad = result_aad(
                        p.tenant(),
                        &old.try_get::<Uuid, _>("device")
                            .and_then(crate::database::device_id)
                            .map_err(db)?,
                        old.try_get("protocol_epoch").map_err(db)?,
                        attempt,
                        item.try_get("command").map_err(db)?,
                        item.try_get("item_ordinal").map_err(db)?,
                    )?;
                    Some(
                        protection
                            .open_bytes(&sealed, &aad)
                            .map_err(|_| protocol())?,
                    )
                } else {
                    None
                };
                matches &= binding.expected.get(&uri).is_some_and(|expected| {
                    expected.matches(
                        Some(200),
                        value
                            .as_ref()
                            .and_then(|v| std::str::from_utf8(v.expose()).ok()),
                    )
                });
            }
            if !matches {
                source
                    .rejected(c, p, op.id, "enrollment_account_scope".into(), None, None)
                    .await?;
                continue;
            }
        }
        if let Some(minimum) = op.minimum_os
            && fresh
                .and_then(|ctx| ctx.build)
                .is_none_or(|build| build < minimum.map(u32::from))
        {
            continue;
        }
        let software_observation = op.observation;
        let declared = prepared
            .as_ref()
            .and_then(|p| p.effect.readback())
            .and_then(|plan| {
                plan.declared_versions(declared_summaries)
                    .map(|versions| (plan, versions))
            });
        let versions = declared.as_ref().map(|(_, versions)| versions);
        let summary_changed = if let (Some(old), Some((plan, _))) = (&old, &declared) {
            if old.try_get::<String, _>("phase").map_err(db)? == "observe" {
                if !declared_query_needed(
                    old,
                    &items,
                    p,
                    protection,
                    plan,
                    (session, versions.ok_or_else(protocol)?),
                )? {
                    continue;
                }
                true
            } else {
                false
            }
        } else {
            false
        };
        let (ordinal, phase) = match (&old, request) {
            (None, W::SyncMl { .. }) if binding.is_some() => (1, AttemptPhase::Prepare),
            (Some(old), W::SyncMl { .. })
                if binding.is_some()
                    && old.try_get::<String, _>("phase").map_err(db)? == "prepare" =>
            {
                if accepted {
                    (
                        old.try_get::<i64, _>("ordinal").map_err(db)? + 1,
                        AttemptPhase::Execute,
                    )
                } else if !same_session(old, p, session)? {
                    (
                        old.try_get::<i64, _>("ordinal").map_err(db)? + 1,
                        AttemptPhase::Prepare,
                    )
                } else {
                    continue;
                }
            }
            (None, W::Msi { .. }) => (1, AttemptPhase::Prepare),
            (None, _) => (1, AttemptPhase::Execute),
            (Some(old), W::Msi { .. })
                if old.try_get::<String, _>("phase").map_err(db)? == "prepare" && accepted =>
            {
                (
                    old.try_get::<i64, _>("ordinal")
                        .map_err(db)?
                        .checked_add(1)
                        .ok_or_else(protocol)?,
                    AttemptPhase::Execute,
                )
            }
            (Some(old), W::SyncMl { .. })
                if software_observation.is_some()
                    && ((old.try_get::<String, _>("phase").map_err(db)? == "execute"
                        && accepted)
                        || (old.try_get::<String, _>("phase").map_err(db)? == "observe"
                            && !same_session(old, p, session)?)) =>
            {
                (
                    old.try_get::<i64, _>("ordinal").map_err(db)? + 1,
                    AttemptPhase::Observe,
                )
            }
            (Some(old), W::Msi { .. })
                if op.software
                    && ((old.try_get::<String, _>("phase").map_err(db)? == "execute"
                        && accepted)
                        || (old.try_get::<String, _>("phase").map_err(db)? == "observe"
                            && !same_session(old, p, session)?)) =>
            {
                (
                    old.try_get::<i64, _>("ordinal").map_err(db)? + 1,
                    AttemptPhase::Observe,
                )
            }
            (Some(old), W::SyncMl { request })
                if old.try_get::<String, _>("phase").map_err(db)? == "execute"
                    && !same_session(old, p, session)?
                    && request.read_only().map_err(|_| protocol())? =>
            {
                (
                    old.try_get::<i64, _>("ordinal")
                        .map_err(db)?
                        .checked_add(1)
                        .ok_or_else(protocol)?,
                    AttemptPhase::Execute,
                )
            }
            (Some(old), W::SyncMl { request })
                if (old.try_get::<String, _>("phase").map_err(db)? == "execute" && accepted)
                    || (old.try_get::<String, _>("phase").map_err(db)? == "observe"
                        && (!same_session(old, p, session)? || summary_changed)) =>
            {
                if platform.is_none() {
                    continue;
                }
                if !request
                    .management_addresses()
                    .map_err(|_| Error::Malformed)?
                    .is_empty()
                    && same_session(old, p, session)?
                {
                    continue;
                }
                if prepared
                    .as_ref()
                    .is_none_or(|prepared| prepared.effect.readback().is_none())
                {
                    continue;
                }
                (
                    old.try_get::<i64, _>("ordinal")
                        .map_err(db)?
                        .checked_add(1)
                        .ok_or_else(protocol)?,
                    AttemptPhase::Observe,
                )
            }
            _ => continue,
        };
        if !op.dispatch && phase != AttemptPhase::Observe {
            continue;
        }
        if ordinal > 32 {
            source
                .rejected(
                    c,
                    p,
                    op.id,
                    "native_attempt_budget_exhausted".into(),
                    Some(phase),
                    None,
                )
                .await?;
            continue;
        }
        let readback = if phase == AttemptPhase::Prepare && binding.is_some() {
            binding.as_ref()
        } else if phase == AttemptPhase::Observe {
            prepared.as_ref().and_then(|p| p.effect.readback())
        } else {
            None
        };
        let software_readback = software_observation
            .as_ref()
            .filter(|_| phase == AttemptPhase::Observe);
        if !op.dispatch {
            let verification = software_readback.or_else(|| readback.as_ref().map(|v| &v.request));
            // MSI Observe uses Installer::observe below, which emits only Status/Version Get.
            let msi_observation =
                matches!(request, W::Msi { .. }) && phase == AttemptPhase::Observe;
            if !msi_observation && !verification.is_some_and(|r| r.read_only() == Ok(true)) {
                continue;
            }
        }
        let count = if let Some(request) = software_readback {
            request.command_count().map_err(|_| protocol())?
        } else {
            match (request, &readback) {
                (_, Some(v)) => v.request.command_count().map_err(|_| protocol())?,
                (W::SyncMl { request }, _) => request.command_count().map_err(|_| protocol())?,
                (W::Msi { .. }, _) => 1,
            }
        };
        let id = crate::device::store::allocate_commands_in(
            rss_mdm_install_support::StorageProfile::Mdm,
            c,
            p,
            i64::from(count),
        )
        .await?;
        let command = match request {
            W::SyncMl { .. } => {
                let Some(platform) = platform else {
                    continue;
                };
                match if let Some(request) = software_readback {
                    request.compile(platform, id)
                } else if let Some(readback) = readback {
                    readback.request.compile(platform, id)
                } else if let Some(prepared) = prepared.as_ref() {
                    prepared.command(id)
                } else {
                    continue;
                } {
                    Ok(compiled) => compiled.command,
                    Err(error) => {
                        source
                            .rejected(c, p, op.id, error.to_string(), Some(phase), Some(platform))
                            .await?;
                        continue;
                    }
                }
            }
            W::Msi { job } => {
                let installer = rss_mdm_windows_mdm::software::Installer::new(job.clone())
                    .map_err(|_| protocol())?;
                if phase == AttemptPhase::Prepare {
                    installer.prepare(id)
                } else if phase == AttemptPhase::Observe {
                    installer.observe(id)
                } else {
                    installer.install(id).map_err(|_| protocol())?
                }
            }
        };
        let frame = match s::fragment(response, &command, 0, limits.syncml_bytes, limits) {
            Ok(frame) => frame,
            Err(rss_mdm_windows_mdm::CodecError::LimitExceeded) => {
                let mut minimum = response.clone();
                minimum
                    .commands
                    .retain(|c| matches!(c, Command::Status(v) if v.command_ref == 0));
                if s::fragment(
                    &minimum,
                    &command,
                    0,
                    CodecLimits::default().syncml_bytes,
                    &CodecLimits::default(),
                )
                .is_ok()
                {
                    pending = true;
                    continue;
                }
                source
                    .rejected(
                        c,
                        p,
                        op.id,
                        "native_response_budget_exceeded".into(),
                        Some(phase),
                        None,
                    )
                    .await?;
                continue;
            }
            Err(_) => {
                source
                    .rejected(
                        c,
                        p,
                        op.id,
                        "native_fragment_unsupported".into(),
                        Some(phase),
                        None,
                    )
                    .await?;
                continue;
            }
        };
        let total = match &command {
            Command::Add { items, .. } | Command::Replace { items, .. } if items.len() == 1 => {
                items[0]
                    .data
                    .as_ref()
                    .map(|d| d.0.len())
                    .filter(|total| frame.end < *total)
            }
            _ => None,
        };
        let mut request = frame.message.clone();
        request.commands = vec![frame.message.commands.last().ok_or_else(protocol)?.clone()];
        let (wire, _) =
            s::encode_request(&request, &CodecLimits::default()).map_err(|_| protocol())?;
        let attempt = Uuid::new_v4();
        let wire = protection
            .seal_bytes(
                &wire,
                &crate::protection::native_aad(
                    p.tenant(),
                    "windows.attempt.request",
                    &(p.device(), p.epoch(), attempt),
                )?,
            )
            .map_err(|_| protocol())?;
        sqlx::query("INSERT INTO mdm_windows.attempts (tenant_id, id, operation, ordinal, credential, session, message, phase, request, platform, declared_versions, device, protocol_epoch) VALUES (CAST($1 AS uuid), $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)").bind(&tenant).bind(attempt).bind(op.id).bind(ordinal).bind(p.credential()).bind(session).bind(msg).bind(phase.as_str()).bind(wire).bind(platform.map(serde_json::to_value).transpose().map_err(|_|protocol())?).bind(if phase == AttemptPhase::Observe { versions.map(serde_json::to_value).transpose().map_err(|_|protocol())? } else { None }).bind(p.device().into_uuid()).bind(p.epoch()).execute(&mut *c).await.map_err(db)?;
        for item in expected_items(&command)? {
            sqlx::query("INSERT INTO mdm_windows.attempt_items(tenant_id,attempt,command,item_ordinal,kind,uri,parent_command) VALUES($1::uuid,$2,$3,$4,$5,$6,$7)").bind(&tenant).bind(attempt).bind(i64::from(item.command)).bind(item.ordinal).bind(item.kind).bind(item.uri).bind(item.parent.map(i64::from)).execute(&mut *c).await.map_err(db)?;
        }
        if let Some(total) = total {
            outbound::record(
                c,
                p,
                attempt,
                response.header.message_id,
                command.id(),
                0..frame.end,
                total,
            )
            .await?;
        }
        *response = frame.message;
        pending = true;
        break;
    }
    let rows = sqlx::query("SELECT a.operation, i.kind, i.status, i.value IS NOT NULL AS has_value, i.receipt_accepted, i.result_accepted FROM mdm_windows.attempts AS a INNER JOIN mdm_windows.attempt_items AS i ON (i.tenant_id, i.attempt) = (a.tenant_id, a.id) WHERE (a.tenant_id = CAST($1 AS uuid) AND a.device = $2 AND a.session = $3) AND a.protocol_epoch = $4")
      .bind(&tenant).bind(p.device().into_uuid()).bind(session).bind(p.epoch()).fetch_all(&mut *c).await.map_err(db)?;
    let mut outstanding = false;
    for row in rows {
        if item_evidence(&row, ReceiptRole::Execute)?.pending()
            && source
                .operation(c, p, row.try_get("operation").map_err(db)?)
                .await?
                .dispatch
        {
            outstanding = true;
            break;
        }
    }

    Ok(pending || outstanding)
}
fn same_session(
    old: &sqlx::postgres::PgRow,
    principal: &DevicePrincipal,
    session: i64,
) -> std::result::Result<bool, Error> {
    Ok(
        old.try_get::<Uuid, _>("protocol_epoch").map_err(db)? == principal.epoch()
            && old.try_get::<i64, _>("session").map_err(db)? == session,
    )
}
// Versions are stored with the original attempt under the same tenant transaction.
// A summary only schedules a read; only accepted full Results prove the effect.
fn declared_query_needed(
    old: &sqlx::postgres::PgRow,
    items: &[sqlx::postgres::PgRow],
    p: &DevicePrincipal,
    protection: &rss_mdm_native_protection::Protector,
    plan: &rss_mdm_windows_mdm::native::verification::Verification,
    current: (
        i64,
        &rss_mdm_windows_mdm::native::verification::DeclaredVersions,
    ),
) -> std::result::Result<bool, Error> {
    use rss_mdm_windows_mdm::native::verification::{DeclaredVersions, EffectFact};
    let (session, versions) = current;
    let attempt = old.try_get::<Uuid, _>("id").map_err(db)?;
    let mut facts = Vec::new();
    for item in items {
        let value: Option<Vec<u8>> = item.try_get("value").map_err(db)?;
        let value = value
            .map(|v| {
                let aad = result_aad(
                    p.tenant(),
                    &old.try_get::<Uuid, _>("device")
                        .and_then(crate::database::device_id)
                        .map_err(db)?,
                    old.try_get("protocol_epoch").map_err(db)?,
                    attempt,
                    item.try_get("command").map_err(db)?,
                    item.try_get("item_ordinal").map_err(db)?,
                )?;
                let plain = protection.open_bytes(&v, &aad).map_err(|_| protocol())?;
                String::from_utf8(plain.expose().to_vec()).map_err(|_| protocol())
            })
            .transpose()?;
        let fact = EffectFact {
            uri: item
                .try_get::<Option<String>, _>("uri")
                .map_err(db)?
                .unwrap_or_default(),
            status: item.try_get("status").map_err(db)?,
            value,
            receipt_accepted: item
                .try_get::<Option<bool>, _>("receipt_accepted")
                .map_err(db)?
                == Some(true),
            result_accepted: item
                .try_get::<Option<bool>, _>("result_accepted")
                .map_err(db)?
                == Some(true),
        };
        facts.push(fact);
    }
    let queried: Option<serde_json::Value> = old.try_get("declared_versions").map_err(db)?;
    let queried: Option<DeclaredVersions> = queried
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| protocol())?;
    Ok(plan.declared_query_needed(
        &facts,
        queried.as_ref(),
        versions,
        same_session(old, p, session)?,
    ))
}
pub(super) fn item_evidence(
    row: &sqlx::postgres::PgRow,
    phase: ReceiptRole,
) -> std::result::Result<ItemEvidence, Error> {
    let kind = CommandKind::parse(&row.try_get::<String, _>("kind").map_err(db)?)
        .map_err(|_| protocol())?;
    let phase = if phase == ReceiptRole::Prepare
        && kind == CommandKind::Add
        && row
            .try_get::<Option<String>, _>("uri")
            .map_err(db)?
            .as_deref()
            .is_some_and(rss_mdm_windows_mdm::software::is_preparation_target)
    {
        ReceiptRole::MsiPrepare
    } else {
        phase
    };
    Ok(ItemEvidence {
        phase,
        kind,
        status: row.try_get("status").map_err(db)?,
        receipt_accepted: row
            .try_get::<Option<bool>, _>("receipt_accepted")
            .map_err(db)?
            == Some(true),
        has_value: row.try_get("has_value").map_err(db)?,
        result_accepted: row
            .try_get::<Option<bool>, _>("result_accepted")
            .map_err(db)?
            == Some(true),
    })
}
struct ExpectedItem {
    command: u32,
    ordinal: i32,
    kind: &'static str,
    uri: Option<String>,
    parent: Option<u32>,
}
fn expected_items(command: &Command) -> std::result::Result<Vec<ExpectedItem>, Error> {
    let mut pending = vec![(command, None)];
    let mut out = Vec::new();
    while let Some((command, parent)) = pending.pop() {
        let (kind, items) = match command {
            Command::Get { items, .. } => ("get", items.as_slice()),
            Command::Add { items, .. } => ("add", items.as_slice()),
            Command::Replace { items, .. } => ("replace", items.as_slice()),
            Command::Delete { items, .. } => ("delete", items.as_slice()),
            Command::Exec { items, .. } => ("exec", items.as_slice()),
            Command::Atomic { id, commands } | Command::Sequence { id, commands } => {
                pending.extend(commands.iter().rev().map(|c| (c, Some(*id))));
                out.push(ExpectedItem {
                    command: *id,
                    ordinal: 0,
                    kind: if matches!(command, Command::Atomic { .. }) {
                        "atomic"
                    } else {
                        "sequence"
                    },
                    uri: None,
                    parent,
                });
                continue;
            }
            _ => return Err(protocol()),
        };
        for (ordinal, item) in items.iter().enumerate() {
            out.push(ExpectedItem {
                command: command.id(),
                ordinal: ordinal as i32,
                kind,
                uri: Some(item.target.clone().ok_or_else(protocol)?),
                parent,
            });
        }
    }
    Ok(out)
}
/// Cached command bytes still require a live task authority and deadline.
pub async fn replay_on(
    source: &dyn crate::participants::Business,
    c: &mut PgConnection,
    protection: &rss_mdm_native_protection::Protector,
    p: &DevicePrincipal,
    m: &Message,
) -> std::result::Result<(), Error> {
    let attempts=sqlx::query_as::<_,(Uuid,bool)>("SELECT a.operation, a.phase='observe'
        AND EXISTS(SELECT FROM mdm_windows.attempt_items i WHERE (i.tenant_id,i.attempt)=(a.tenant_id,a.id) AND i.kind='get')
        AND NOT EXISTS(SELECT FROM mdm_windows.attempt_items i WHERE (i.tenant_id,i.attempt)=(a.tenant_id,a.id) AND i.kind NOT IN ('get','sequence','atomic'))
        FROM mdm_windows.attempts AS a WHERE a.tenant_id = CAST($1 AS uuid) AND a.device = $2 AND a.credential = $3 AND a.session = $4 AND (a.message = $5 OR EXISTS (SELECT 1 FROM mdm_windows.attempt_frames AS f WHERE f.tenant_id = a.tenant_id AND f.attempt = a.id AND f.message = $5)) AND a.protocol_epoch = $6")
      .bind(p.tenant().to_string()).bind(p.device().into_uuid()).bind(p.credential()).bind(i64::from(m.header.session_id)).bind(i64::from(m.header.message_id)).bind(p.epoch()).fetch_all(&mut *c).await.map_err(db)?;
    for (id, read_only) in attempts {
        let op = source.operation(c, p, id).await?;
        if !(op.replay || (op.historical_observation && read_only)) {
            return Err(Error::Forbidden);
        }
    }
    let collections=sqlx::query("SELECT w.id, w.template_state, r.scope FROM mdm_windows.collections AS w INNER JOIN mdm_access.collection_runs AS r USING (tenant_id, id) WHERE w.tenant_id = CAST($1 AS uuid) AND w.device = $2 AND w.session_id = $3 AND w.kind = 'template' AND w.protocol_epoch = $4")
        .bind(p.tenant().to_string()).bind(p.device().into_uuid()).bind(m.header.session_id.to_string()).bind(p.epoch()).fetch_all(&mut *c).await.map_err(db)?;
    for row in collections {
        let id = row.try_get("id").map_err(db)?;
        let scope = serde_json::from_str(&row.try_get::<String, _>("scope").map_err(db)?)
            .map_err(|_| protocol())?;
        let state = open_collection_state(
            protection,
            &scope,
            id,
            m.header.session_id,
            &row.try_get::<Vec<u8>, _>("template_state").map_err(db)?,
        )?;
        let continuation=m.commands.iter().any(|command| matches!(command,Command::Results(v) if v.items.iter().any(|i|i.more_data) && v.message_ref.zip(v.command_ref).is_some_and(|(message,command)|state.owns(message,command))));
        if (state.sent_in(m.header.message_id) || continuation)
            && !source.collection_eligible(c, p, id, true).await?
        {
            return Err(Error::Forbidden);
        }
    }
    Ok(())
}

async fn receipt_acceptance(
    source: &dyn crate::participants::Business,
    c: &mut PgConnection,
    p: &DevicePrincipal,
    row: &sqlx::postgres::PgRow,
    received: bool,
    old: Option<bool>,
) -> Result<Option<bool>, Error> {
    let op = source
        .operation(c, p, row.try_get("operation").map_err(db)?)
        .await?;
    if !op.matches {
        return Ok(Some(false));
    }
    if old.is_some() || !received {
        return Ok(old);
    }
    let phase: String = row.try_get("receipt_phase").map_err(db)?;
    Ok(Some(
        row.try_get::<bool, _>("latest").map_err(db)?
            && if phase == "observe" {
                op.observe
            } else {
                op.receipt
            },
    ))
}

fn atomic_ancestor(
    command: i64,
    parents: &std::collections::BTreeMap<i64, (Option<i64>, String)>,
) -> bool {
    let mut next = parents.get(&command).and_then(|(parent, _)| *parent);
    for _ in 0..parents.len() {
        let Some((parent, kind)) = next.and_then(|id| parents.get(&id)) else {
            return false;
        };
        if kind == "atomic" {
            return true;
        }
        next = *parent;
    }
    false
}

pub(crate) fn result_aad(
    tenant: TenantId,
    device: &rss_mdm_agent_wire::DeviceId,
    protocol_epoch: Uuid,
    attempt: Uuid,
    command: i64,
    ordinal: i32,
) -> std::result::Result<rss_mdm_native_protection::DerivedAad, Error> {
    crate::protection::native_aad(
        tenant,
        "windows.attempt.result",
        &(device, protocol_epoch, attempt, command, ordinal),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn response() -> Message {
        Message {
            header: s::Header {
                session_id: 1,
                message_id: 2,
                target: "device".into(),
                source: "https://mdm.example.test".into(),
                credential: None,
                meta: None,
            },
            commands: vec![Command::Status(s::Status {
                id: 1,
                message_ref: 1,
                command_ref: 0,
                command: s::CommandName::SyncHdr,
                target_refs: vec![],
                source_refs: vec![],
                code: 212,
                items: vec![],
                challenge: None,
                credential: None,
            })],
            final_message: true,
        }
    }
    fn tree(children: u32) -> Command {
        Command::Sequence {
            id: 10,
            commands: (0..children)
                .map(|n| get(11 + n, "./DevInfo/Mod"))
                .collect(),
        }
    }
    #[test]
    fn response_admission_accounts_for_header_and_collection_without_splitting_groups() {
        let response = response();
        // SyncHdr and Sequence each require one status; every Get may return
        // both a Status and Results, so 127 children fill the 256-command budget.
        assert!(
            admit_response(&response, &[tree(127)], &CodecLimits::default())
                .unwrap()
                .is_some()
        );
        assert_eq!(
            admit_response(&response, &[tree(128)], &CodecLimits::default()).unwrap_err(),
            "native_response_budget_exceeded"
        );
        let mut with_collection = response.clone();
        with_collection.commands.push(get(2, "./DevInfo/Man"));
        assert!(
            admit_response(&with_collection, &[tree(127)], &CodecLimits::default())
                .unwrap()
                .is_none()
        );
        assert!(
            admit_response(&response, &[tree(127)], &CodecLimits::default())
                .unwrap()
                .is_some()
        );
    }
}
