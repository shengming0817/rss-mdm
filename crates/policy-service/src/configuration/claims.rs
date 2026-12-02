//! Native configuration claims are isolated by target and native object, not one slot per device.
use super::definition::{Configuration, Object};
use super::frozen::Frozen;
use super::policies;
use super::*;
use rss_mdm_policy::Exit;
use rss_mdm_policy::Policy;
use std::collections::{BTreeMap, BTreeSet};
#[derive(Clone, Copy)]
pub enum Diagnosis {
    WaitingScope,
    WaitingRegistration,
    WindowsDeclaredEnrollmentNotReady,
    Conflict,
    GroupConflict,
    RemovalBlocked,
    Removing,
    Unassigned,
}
impl Diagnosis {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WaitingScope => "waiting_scope",
            Self::WaitingRegistration => "waiting_registration",
            Self::WindowsDeclaredEnrollmentNotReady => "windows_declared_enrollment_not_ready",
            Self::Conflict => "configuration_conflict",
            Self::GroupConflict => "native_group_conflict",
            Self::RemovalBlocked => "removal_blocked_by_shared_unit",
            Self::Removing => "removing",
            Self::Unassigned => "unassigned",
        }
    }
}
pub async fn pending(
    tx: &mut PgTransaction<'_>,
    device: &rss_mdm_agent_wire::DeviceId,
) -> Result<bool> {
    let tenant = tx.tenant_id().to_string();
    let device = device.to_owned();
    Ok(tx.with_connection(move|c|Box::pin(async move {sqlx::query_scalar("SELECT coalesce((SELECT input_revision>observed_revision FROM mdm_planning.configuration_devices WHERE tenant_id=$1::uuid AND device=$2 AND expected_epoch=current_setting('rss.execution_epoch')::bigint),false)").bind(tenant).bind(device.into_uuid()).fetch_one(c).await})).await?)
}
pub(crate) struct Desired<'a> {
    policy: &'a Policy,
    native: Configuration,
    digest: Vec<u8>,
    object_digests: BTreeMap<Object, Vec<u8>>,
    objects: Vec<Object>,
    ready: bool,
}
fn desired<'a>(
    tenant: TenantId,
    service: &Transactions,
    device: &rss_mdm_agent_wire::DeviceId,
    policy: &'a Policy,
    frozen: &'a Frozen,
    ready: bool,
) -> Result<Desired<'a>> {
    let Frozen::Configuration { native, .. } = frozen;
    let native = native.open(
        &service.protection,
        tenant,
        super::definition::Owner::Policy {
            policy: policy.id,
            version: policy.version,
        },
    )?;
    let objects = native.objects()?;
    let object_digests = native.object_digests(&service.protection, tenant, device)?;
    Ok(Desired {
        policy,
        digest: super::protection::fingerprint(
            &service.protection,
            tenant,
            device,
            "native-configuration/v1",
            &(&native.target, &native.apply),
        )?,
        objects,
        object_digests,
        native,
        ready,
    })
}
// Read-only planning over loaded claims; transaction code owns applying the decision.
fn claim_diagnosis(
    index: usize,
    inputs: &[Desired<'_>],
    _owners: &BTreeMap<Object, Vec<usize>>,
) -> Option<Diagnosis> {
    let input = &inputs[index];
    for other in inputs {
        if input
            .objects
            .iter()
            .any(|o| other.objects.iter().any(|p| o.overlaps(p)))
        {
            if input.objects.iter().any(|o| {
                other.objects.iter().any(|p| {
                    o.overlaps(p)
                        && (o != p || input.object_digests.get(o) != other.object_digests.get(p))
                })
            }) {
                return Some(Diagnosis::Conflict);
            }
            if input.digest != other.digest {
                return Some(Diagnosis::GroupConflict);
            }
        }
    }
    if !inputs.iter().any(|d| d.digest == input.digest && d.ready) {
        Some(Diagnosis::WaitingScope)
    } else {
        None
    }
}
fn requires_sent_guard(task: &Task, status: dc::Status) -> bool {
    // Profile rejection follows accepted Error plus complete contrary ProfileList evidence.
    status != dc::Status::Applied
        && !(status == dc::Status::Rejected
            && matches!(
                task,
                Task::Macos {
                    request: rss_mdm_apple_mdm::native::request::Request::InstallProfile { .. }
                        | rss_mdm_apple_mdm::native::request::Request::RemoveProfile { .. }
                }
            ))
}
async fn desired_in(
    service: &Transactions,
    tx: &mut PgTransaction<'_>,
    device: &rss_mdm_agent_wire::DeviceId,
) -> Result<(Claims, Claims)> {
    let mut desired = Vec::new();
    let mut waiting = Vec::new();
    let mut after = Uuid::nil();
    loop {
        let tenant = tx.tenant_id();
        let source = service.source.clone();
        let name = device.to_owned();
        let ids = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    Ok(super::candidates::PolicyCandidates {
                        objects: source.required_objects()?.clone(),
                    }
                    .candidates_on(
                        c,
                        tenant,
                        &name,
                        super::candidates::CandidateKind::Configuration,
                        after,
                    )
                    .await)
                })
            })
            .await??;
        let more = ids.has_more;
        after = ids.scanned_after;

        for candidate in ids.items {
            let id = candidate.policy;

            let p = policies::read_in(&service.policy_reader, tx, id)
                .await?
                .ok_or(Error::NotFound)?;
            if !p.state.is_enabled() {
                continue;
            }
            let eligible = policies::eligible_in(&service.source, tx, &p, device)
                .await?
                .is_some();
            let (_, frozen) = policies::version_in(&service.policy_reader, tx, p.version).await?;
            if eligible {
                desired.push((p, frozen));
            } else {
                waiting.push((p, frozen));
            }
        }
        if !more {
            break;
        }
    }
    Ok((desired, waiting))
}
type Claims = Vec<(Policy, Frozen)>;

async fn prior_claims(
    reader: &rss_mdm_policy_postgres::PolicyReader,
    tx: &mut PgTransaction<'_>,
    device: &rss_mdm_agent_wire::DeviceId,
) -> Result<Claims> {
    let tenant = tx.tenant_id().to_string();
    let device = device.to_owned();
    let versions=tx.with_connection(move|c|Box::pin(async move {sqlx::query_scalar::<_,Uuid>("SELECT DISTINCT version FROM mdm_planning.configuration_claims WHERE tenant_id=$1::uuid AND device=$2 ORDER BY version").bind(tenant).bind(device.into_uuid()).fetch_all(c).await})).await?;
    let mut claims = Vec::new();
    for version in versions {
        let (mut policy, frozen) = policies::version_in(reader, tx, version).await?;
        policy.version = version;
        claims.push((policy, frozen));
    }
    Ok(claims)
}
async fn object_rows(
    tx: &mut PgTransaction<'_>,
    device: &rss_mdm_agent_wire::DeviceId,
    objects: &[Object],
) -> Result<Vec<(Option<Uuid>, Option<Vec<u8>>)>> {
    let tenant = tx.tenant_id().to_string();
    let device = device.to_owned();
    let objects = objects.to_vec();
    Ok(tx.with_connection(move|c|Box::pin(async move {let mut rows=Vec::new();for o in objects {
        let row=sqlx::query_as::<_,(Option<Uuid>,Option<Vec<u8>>)>("SELECT operation,digest FROM mdm_planning.configuration_objects WHERE tenant_id=$1::uuid AND device=$2 AND user_key=$3 AND platform=$4 AND object_kind=$5 AND object_key=$6 FOR UPDATE").bind(&tenant).bind(device.into_uuid()).bind(o.user).bind(o.platform).bind(o.kind).bind(o.key).fetch_optional(&mut *c).await?;
        rows.push(row.unwrap_or((None,None)));
    }Ok(rows)})).await?)
}
async fn object_state(
    tx: &mut PgTransaction<'_>,
    device: &rss_mdm_agent_wire::DeviceId,
    objects: &[Object],
) -> Result<Option<Uuid>> {
    let rows = object_rows(tx, device, objects).await?;
    let Some((Some(id), _)) = rows.first() else {
        return Ok(None);
    };
    Ok(rows.iter().all(|r| r.0 == Some(*id)).then_some(*id))
}
async fn cancel_objects(
    service: &Transactions,
    tx: &mut PgTransaction<'_>,
    device: &rss_mdm_agent_wire::DeviceId,
    objects: &[Object],
) -> Result<()> {
    let ids = object_rows(tx, device, objects)
        .await?
        .into_iter()
        .filter_map(|r| r.0)
        .collect::<BTreeSet<_>>();
    for id in ids {
        let op = storage::load(tx, &service.protection, id).await?;
        if op.expected_epoch != tx.expected_epoch().get()
            && !(op.expected_epoch < tx.expected_epoch().get()
                && op.request.profile_target().is_some()
                && !service.execution_may_have_run_in(tx, id).await?)
        {
            // A never-sent Profile reservation needs a terminal RSS command before
            // the channel can reserve its replacement under the same device lock.
            continue;
        }
        let command = service.required_command(tx, &op).await?;
        if !command.status().is_terminal()
            && service
                .store
                .cancel(tx, op.scope, &op.command_id()?, op.coordinate)
                .await?
                .outcome
                == dc::Outcome::OutOfOrder
        {
            return Err(Error::Conflict.into());
        }
        if op.request.profile_target().is_some() {
            let tenant = tx.tenant_id();
            let channels = service.channels.clone();
            tx.with_connection(move |c| {
                Box::pin(async move {
                    Ok(channels
                        .release_unexecuted_profile(c, tenant, op.device, id)
                        .await)
                })
            })
            .await??;
        }
    }
    Ok(())
}
async fn save_objects(
    tx: &mut PgTransaction<'_>,
    device: &rss_mdm_agent_wire::DeviceId,
    objects: &[Object],
    operation: Option<Uuid>,
    digests: Option<&BTreeMap<Object, Vec<u8>>>,
    diagnosis: Option<Diagnosis>,
) -> Result<()> {
    let tenant = tx.tenant_id().to_string();
    let device = device.to_owned();
    let objects = objects.to_vec();
    let digests = digests.cloned();
    let preserve = matches!(
        diagnosis,
        Some(
            Diagnosis::Conflict
                | Diagnosis::GroupConflict
                | Diagnosis::WaitingScope
                | Diagnosis::RemovalBlocked
        )
    );
    let diagnosis = diagnosis.map(Diagnosis::as_str);
    tx.with_connection(move|c|Box::pin(async move {for o in objects {
        let digest = digests.as_ref().and_then(|values| values.get(&o));
        sqlx::query("INSERT INTO mdm_planning.configuration_objects(tenant_id,device,user_key,platform,object_kind,object_key,operation,digest,diagnosis) VALUES($1::uuid,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(tenant_id,device,user_key,platform,object_kind,object_key) DO UPDATE SET operation=CASE WHEN $10 THEN configuration_objects.operation ELSE excluded.operation END,digest=CASE WHEN $10 THEN configuration_objects.digest ELSE excluded.digest END,diagnosis=excluded.diagnosis").bind(&tenant).bind(device.into_uuid()).bind(o.user).bind(o.platform).bind(o.kind).bind(o.key).bind(operation).bind(digest).bind(diagnosis).bind(preserve).execute(&mut *c).await?;
    }Ok(())})).await?;
    Ok(())
}
async fn unassign_objects(
    tx: &mut PgTransaction<'_>,
    device: &rss_mdm_agent_wire::DeviceId,
    objects: &[Object],
    operation: Uuid,
) -> Result<()> {
    replace_claims(tx, device, objects, &[], None).await?;
    save_objects(
        tx,
        device,
        objects,
        Some(operation),
        None,
        Some(Diagnosis::Unassigned),
    )
    .await
}
async fn replace_claims(
    tx: &mut PgTransaction<'_>,
    device: &rss_mdm_agent_wire::DeviceId,
    objects: &[Object],
    policies: &[&Policy],
    operation: Option<Uuid>,
) -> Result<()> {
    let tenant = tx.tenant_id().to_string();
    let device = device.to_owned();
    let objects = objects.to_vec();
    let policies = policies
        .iter()
        .map(|p| (p.id, p.version))
        .collect::<Vec<_>>();
    tx.with_connection(move|c|Box::pin(async move {for o in objects {
        let ids=policies.iter().map(|p|p.0).collect::<Vec<_>>();
        sqlx::query("DELETE FROM mdm_planning.configuration_claims WHERE tenant_id=$1::uuid AND device=$2 AND user_key=$3 AND platform=$4 AND object_kind=$5 AND object_key=$6 AND NOT(policy=ANY($7))").bind(&tenant).bind(device.into_uuid()).bind(&o.user).bind(&o.platform).bind(&o.kind).bind(&o.key).bind(ids).execute(&mut *c).await?;
        for &(policy,version) in &policies {sqlx::query("INSERT INTO mdm_planning.configuration_claims(tenant_id,device,user_key,platform,object_kind,object_key,policy,version,operation) VALUES($1::uuid,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(tenant_id,policy,device,user_key,platform,object_kind,object_key) DO UPDATE SET version=excluded.version,operation=excluded.operation").bind(&tenant).bind(device.into_uuid()).bind(&o.user).bind(&o.platform).bind(&o.kind).bind(&o.key).bind(policy).bind(version).bind(operation).execute(&mut *c).await?;}
    }Ok(())})).await?;
    Ok(())
}
async fn withdraw_claims(
    tx: &mut PgTransaction<'_>,
    device: &rss_mdm_agent_wire::DeviceId,
    policy: &Policy,
) -> Result<()> {
    let tenant = tx.tenant_id().to_string();
    let device = device.to_owned();
    let id = policy.id;
    let version = policy.version;
    tx.with_connection(move |c| Box::pin(async move {
        sqlx::query("DELETE FROM mdm_planning.configuration_claims WHERE tenant_id=$1::uuid AND device=$2 AND policy=$3 AND version=$4")
            .bind(&tenant).bind(device.into_uuid()).bind(id).bind(version).execute(&mut *c).await?;
        sqlx::query("UPDATE mdm_planning.configuration_objects o SET digest=NULL,diagnosis='unassigned' WHERE o.tenant_id=$1::uuid AND o.device=$2 AND o.operation IS NULL AND NOT EXISTS(SELECT 1 FROM mdm_planning.configuration_claims k WHERE (k.tenant_id,k.device,k.user_key,k.platform,k.object_kind,k.object_key)=(o.tenant_id,o.device,o.user_key,o.platform,o.object_kind,o.object_key))")
            .bind(&tenant).bind(device.into_uuid()).execute(&mut *c).await?;
        Ok(())
    })).await?;
    Ok(())
}
async fn desired_claims(
    tx: &mut PgTransaction<'_>,
    device: &rss_mdm_agent_wire::DeviceId,
    objects: &[Object],
    inputs: &[Desired<'_>],
    owners: &BTreeMap<Object, Vec<usize>>,
    operation: Option<Uuid>,
) -> Result<()> {
    for o in objects {
        let policies = owners[o]
            .iter()
            .map(|&i| inputs[i].policy)
            .collect::<Vec<_>>();
        replace_claims(tx, device, std::slice::from_ref(o), &policies, operation).await?;
    }
    Ok(())
}

type ClaimLinks = BTreeSet<(Uuid, Uuid, Option<Uuid>)>;
async fn claim_links(
    tx: &mut PgTransaction<'_>,
    device: &rss_mdm_agent_wire::DeviceId,
) -> Result<ClaimLinks> {
    let tenant = tx.tenant_id().to_string();
    let device = device.to_owned();
    let links:Vec<(Uuid,Uuid,Option<Uuid>)>=tx.with_connection(move|c|Box::pin(async move {
        sqlx::query_as("SELECT DISTINCT policy,version,operation FROM mdm_planning.configuration_claims WHERE tenant_id=$1::uuid AND device=$2").bind(tenant).bind(device.into_uuid()).fetch_all(c).await
    })).await?;
    Ok(links.into_iter().collect())
}
impl Transactions {
    pub(crate) async fn reconcile_configuration_target_in(
        &self,
        tx: &mut PgTransaction<'_>,
        device: &rss_mdm_agent_wire::DeviceId,
        audit: &RequestAudit,
        selected: Option<(Uuid, rss_mdm_audit_integration::activity::ActivityOrigin)>,
    ) -> Result<()> {
        let (selected, origin) = selected.map_or(
            (
                None,
                rss_mdm_audit_integration::activity::ActivityOrigin::Policy,
            ),
            |(id, origin)| (Some(id), origin),
        );
        storage::lock_device(tx, device).await?;
        let t = tx.tenant_id().to_string();
        let d = device.to_owned();
        let retirement:Option<Uuid>=tx.with_connection(move|c|Box::pin(async move {
            sqlx::query_scalar("SELECT retirement FROM mdm_access.devices WHERE tenant_id=$1::uuid AND id=$2").bind(t).bind(d.into_uuid()).fetch_optional(c).await.map(Option::flatten)
        })).await?;
        let tenant = tx.tenant_id().to_string();
        let name = device.to_owned();
        let revision=tx.with_connection(move|c|Box::pin(async move {sqlx::query_scalar::<_,i64>("SELECT input_revision FROM mdm_planning.configuration_devices WHERE tenant_id=$1::uuid AND device=$2 AND expected_epoch=current_setting('rss.execution_epoch')::bigint FOR UPDATE").bind(tenant).bind(name.into_uuid()).fetch_one(c).await})).await?;
        let (wanted, waiting) = if retirement.is_some() {
            (Vec::new(), Vec::new())
        } else {
            desired_in(self, tx, device).await?
        };
        let previous_links = claim_links(tx, device).await?;
        let prior = prior_claims(&self.policy_reader, tx, device).await?;
        let mut inputs = Vec::new();
        for (p, f) in &wanted {
            inputs.push(desired(tx.tenant_id(), self, device, p, f, true)?);
        }
        for (p, f) in &waiting {
            inputs.push(desired(tx.tenant_id(), self, device, p, f, false)?);
        }
        // Unresolved scope or dispatched unknown side effects retain their own exact object range.
        // A retired parent's uncertain Delete must also fence a newly assigned child.
        for (p, f) in &prior {
            if retirement.is_some() {
                break;
            }
            if inputs.iter().any(|d| d.policy.id == p.id) {
                continue;
            }
            let prior_input = desired(tx.tenant_id(), self, device, p, f, false)?;
            let uncertain = if let Some(id) = object_state(tx, device, &prior_input.objects).await?
            {
                let operation = storage::load(tx, &self.protection, id).await?;
                let status = self.required_command(tx, &operation).await?.status();
                requires_sent_guard(&operation.request.task, status)
                    && !self.configuration_withdrawn_in(tx, &operation).await?
                    && self.execution_may_have_run_in(tx, id).await?
            } else {
                false
            };
            if uncertain || !policies::withdrawn_in(&self.source, tx, p, device).await? {
                inputs.push(prior_input);
            }
        }
        let mut owners: BTreeMap<Object, Vec<usize>> = BTreeMap::new();
        for (i, input) in inputs.iter().enumerate() {
            for object in &input.objects {
                owners.entry(object.clone()).or_default().push(i);
            }
        }
        let mut done = BTreeSet::new();
        for (index, input) in inputs.iter().enumerate() {
            if !done.insert(input.digest.clone()) {
                continue;
            }
            let same = inputs
                .iter()
                .filter(|d| d.digest == input.digest)
                .collect::<Vec<_>>();
            if selected.is_some_and(|policy| !same.iter().any(|input| input.policy.id == policy)) {
                continue;
            }
            let diagnosis = claim_diagnosis(index, &inputs, &owners);
            let state = object_state(tx, device, &input.objects).await?;
            let probe = input.native.request(
                Uuid::new_v4(),
                input.policy.version.to_string(),
                storage::now(tx).await? + 3600,
                false,
            )?;
            let unavailable =
                match storage::current_registration(tx, device, probe.task.purpose()?).await {
                    Ok(_) => None,
                    Err(Fault::Request(Error::Conflict)) => Some(Diagnosis::WaitingRegistration),
                    Err(Fault::Request(Error::WindowsDeclaredEnrollmentNotReady)) => {
                        Some(Diagnosis::WindowsDeclaredEnrollmentNotReady)
                    }
                    Err(error) => return Err(error),
                };
            if let Some(diagnosis) = unavailable {
                save_objects(
                    tx,
                    device,
                    &input.objects,
                    state,
                    Some(&input.object_digests),
                    Some(diagnosis),
                )
                .await?;
                desired_claims(tx, device, &input.objects, &inputs, &owners, state).await?;
                continue;
            }

            if let Some(diagnosis) = diagnosis {
                save_objects(
                    tx,
                    device,
                    &input.objects,
                    state,
                    Some(&input.object_digests),
                    Some(diagnosis),
                )
                .await?;
                desired_claims(tx, device, &input.objects, &inputs, &owners, state).await?;
                continue;
            }
            let first = same
                .iter()
                .find(|d| d.ready)
                .copied()
                .unwrap_or(&inputs[index]);
            let id = if let Some(id) = state
                && self.reuse_configuration_in(tx, id, &input.digest).await?
            {
                id
            } else {
                cancel_objects(self, tx, device, &input.objects).await?;
                let id = Uuid::new_v4();
                let deadline = storage::now(tx)
                    .await?
                    .checked_add(3600)
                    .ok_or(Error::Malformed)?;
                let request =
                    first
                        .native
                        .request(id, first.policy.version.to_string(), deadline, false)?;
                self.queue_policy_configuration(
                    tx,
                    device,
                    (first, origin),
                    &request,
                    false,
                    audit,
                )
                .await?;
                id
            };
            save_objects(
                tx,
                device,
                &input.objects,
                Some(id),
                Some(&input.object_digests),
                None,
            )
            .await?;
            desired_claims(tx, device, &input.objects, &inputs, &owners, Some(id)).await?;
        }
        // Withdraw only when every object addressed by this native operation has no remaining owner.
        let mut removed = BTreeSet::new();
        for (policy, frozen) in &prior {
            if selected.is_some_and(|id| id != policy.id) {
                continue;
            }
            let old = desired(tx.tenant_id(), self, device, policy, frozen, false)?;
            if !removed.insert(old.digest.clone()) {
                continue;
            }
            let unowned = old
                .objects
                .iter()
                .filter(|o| !owners.keys().any(|current| o.overlaps(current)))
                .cloned()
                .collect::<Vec<_>>();
            if unowned.is_empty() {
                continue;
            }
            let Frozen::Configuration { exit, .. } = frozen;
            let state = self.publication_in(tx, device, &old).await?;
            let Some(publication) = state else {
                // A conflicting desired claim never established this native publication.
                // Withdraw only this owner's expectation, without touching another owner's work.
                withdraw_claims(tx, device, policy).await?;
                continue;
            };
            let mut removal_contracts = BTreeSet::new();
            let mut retain = !matches!(exit, Exit::Remove);
            for (co_policy, co_frozen) in &prior {
                let co = desired(tx.tenant_id(), self, device, co_policy, co_frozen, false)?;
                if co.digest == old.digest {
                    let Frozen::Configuration { exit, .. } = co_frozen;
                    retain |= !matches!(exit, Exit::Remove);
                    removal_contracts.insert(
                        serde_json::to_vec(&co.native.remove).map_err(|_| Error::Malformed)?,
                    );
                }
            }
            if retirement.is_some() {
                retain = false;
            }
            if !retain && removal_contracts.len() > 1 {
                save_objects(
                    tx,
                    device,
                    &old.objects,
                    state,
                    Some(&old.object_digests),
                    Some(Diagnosis::RemovalBlocked),
                )
                .await?;
                continue;
            }
            if retirement.is_some() && old.native.remove.is_none() {
                save_objects(
                    tx,
                    device,
                    &unowned,
                    state,
                    Some(&old.object_digests),
                    Some(Diagnosis::RemovalBlocked),
                )
                .await?;
                continue;
            }
            if retain || old.native.remove.is_none() {
                unassign_objects(tx, device, &unowned, publication).await?;
                continue;
            }
            // A verified replacement of the same native Profile retires its previous
            // payload guards without issuing RemoveProfile against the new container.
            if let Some(root) = old
                .objects
                .iter()
                .find(|o| o.platform == "macos" && o.kind == "profile")
            {
                let mut replacement = None;
                for current in inputs
                    .iter()
                    .filter(|d| d.ready && d.objects.contains(root))
                {
                    if let Some(id) = object_state(tx, device, &current.objects).await? {
                        let op = storage::load(tx, &self.protection, id).await?;
                        if self.required_command(tx, &op).await?.status() == dc::Status::Applied
                            && self.reuse_configuration_in(tx, id, &current.digest).await?
                        {
                            replacement = Some(id);
                            break;
                        }
                    }
                }
                if let Some(id) = replacement {
                    unassign_objects(tx, device, &unowned, id).await?;
                    continue;
                }
            }
            if unowned.len() != old.objects.len() {
                // Keep the old publication's remaining claims so the last owner's departure
                // wakes this exact native removal. Never cut children from its ordered unit.
                save_objects(
                    tx,
                    device,
                    &unowned,
                    state,
                    Some(&old.object_digests),
                    Some(Diagnosis::RemovalBlocked),
                )
                .await?;
                continue;
            }
            let op = storage::load(tx, &self.protection, publication).await?;
            let command = self.required_command(tx, &op).await?;
            let is_remove = matches!(
                op.authority,
                authority::Authority::Policy { remove: true, .. }
                    | authority::Authority::Retirement { .. }
            );
            if is_remove
                && (command.status() == dc::Status::Applied
                    || self.configuration_withdrawn_in(tx, &op).await?)
            {
                unassign_objects(tx, device, &old.objects, publication).await?;
                continue;
            }
            let reuse = is_remove
                && ((op.expected_epoch == tx.expected_epoch().get()
                    && !command.status().is_terminal())
                    || (requires_sent_guard(&op.request.task, command.status())
                        && self.execution_may_have_run_in(tx, publication).await?));
            let id = if reuse { publication } else { Uuid::new_v4() };
            let deadline = storage::now(tx)
                .await?
                .checked_add(3600)
                .ok_or(Error::Malformed)?;
            let mut request = old
                .native
                .request(id, policy.version.to_string(), deadline, true)?;
            let unavailable =
                match storage::current_registration(tx, device, request.task.purpose()?).await {
                    Ok(_) => None,
                    Err(Fault::Request(Error::Conflict)) => Some(Diagnosis::WaitingRegistration),
                    Err(Fault::Request(Error::WindowsDeclaredEnrollmentNotReady)) => {
                        Some(Diagnosis::WindowsDeclaredEnrollmentNotReady)
                    }
                    Err(error) => return Err(error),
                };
            if let Some(diagnosis) = unavailable {
                save_objects(
                    tx,
                    device,
                    &old.objects,
                    state,
                    Some(&old.object_digests),
                    Some(diagnosis),
                )
                .await?;
                continue;
            }
            if !reuse {
                cancel_objects(self, tx, device, &old.objects).await?;
                if let Task::Macos {
                    request: rss_mdm_apple_mdm::native::request::Request::RemoveProfile { uuid, .. },
                } = &mut request.task
                {
                    let installed = self
                        .owned_profile_in(tx, policy, &op, &previous_links)
                        .await?;
                    let Some(installed) = installed else {
                        unassign_objects(tx, device, &old.objects, publication).await?;
                        continue;
                    };
                    *uuid = installed;
                }
                self.queue_policy_configuration(tx, device, (&old, origin), &request, true, audit)
                    .await?;
            }
            save_objects(
                tx,
                device,
                &old.objects,
                Some(id),
                Some(&old.object_digests),
                Some(Diagnosis::Removing),
            )
            .await?;
            replace_claims(tx, device, &old.objects, &[policy], Some(id)).await?;
        }
        self.record_claim_links(tx, device, &previous_links, audit)
            .await?;
        if selected.is_some() {
            return Ok(());
        }
        let tenant = tx.tenant_id().to_string();
        let device = device.to_owned();
        tx.with_connection(move|c|Box::pin(async move {sqlx::query("UPDATE mdm_planning.configuration_devices SET observed_revision=$3 WHERE tenant_id=$1::uuid AND device=$2 AND expected_epoch=current_setting('rss.execution_epoch')::bigint").bind(tenant).bind(device.into_uuid()).bind(revision).execute(c).await?;Ok(())})).await?;
        Ok(())
    }
    async fn owned_profile_in(
        &self,
        tx: &mut PgTransaction<'_>,
        policy: &Policy,
        publication: &storage::Operation,
        claims: &ClaimLinks,
    ) -> Result<Option<Uuid>> {
        if let Some((_, uuid, false)) = publication.request.profile_target() {
            // A successor of an authorized removal keeps its bound native target.
            return Ok(Some(uuid));
        }
        let tenant = tx.tenant_id();
        let (device, source) = (publication.device, publication.id);
        let channels = self.channels.clone();
        let installation = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    Ok(channels
                        .profile_installation(c, tenant, device, source)
                        .await)
                })
            })
            .await??;
        let Some(id) = installation else {
            return Ok(None);
        };
        let install = match storage::load(tx, &self.protection, id).await {
            Ok(install) => install,
            Err(Fault::Request(Error::NotFound)) => return Ok(None), // Another product owner.
            Err(error) => return Err(error),
        };
        let owned = matches!(install.authority, authority::Authority::Policy { policy: owner, remove: false, .. } if owner == policy.id)
            || claims.contains(&(policy.id, policy.version, Some(id)));
        Ok(install
            .request
            .profile_target()
            .filter(|(_, _, present)| owned && *present)
            .map(|(_, uuid, _)| uuid))
    }
    // A native publication withdrawal settles logical ownership, while its OS effect
    // and any Legacy Profile guards remain governed by their independent evidence.
    pub(crate) async fn configuration_withdrawn_in(
        &self,
        tx: &mut PgTransaction<'_>,
        op: &storage::Operation,
    ) -> Result<bool> {
        if !matches!(
            op.authority,
            authority::Authority::Policy { remove: true, .. }
                | authority::Authority::Retirement { .. }
        ) || !matches!(&op.request.task, Task::Macos { request: rss_mdm_apple_mdm::native::request::Request::Declarations { declarations, .. } } if declarations.is_empty())
        {
            return Ok(false);
        }
        let results = self.channels.clone();
        let tenant = tx.tenant_id().to_string();
        let id = op.id;
        Ok(tx
            .with_connection(move |c| {
                Box::pin(async move { Ok(results.withdrawal_published(c, tenant, id).await) })
            })
            .await??)
    }
    pub(crate) async fn publication_in(
        &self,
        tx: &mut PgTransaction<'_>,
        device: &rss_mdm_agent_wire::DeviceId,
        desired: &Desired<'_>,
    ) -> Result<Option<Uuid>> {
        let removal = desired
            .native
            .remove
            .as_ref()
            .map(|task| {
                super::protection::fingerprint(
                    &self.protection,
                    tx.tenant_id(),
                    device,
                    "native-configuration/v1",
                    &(&desired.native.target, task),
                )
            })
            .transpose()?;
        let ids = object_rows(tx, device, &desired.objects)
            .await?
            .into_iter()
            .filter_map(|row| row.0)
            .collect::<BTreeSet<_>>();
        for id in ids {
            let operation = storage::load(tx, &self.protection, id).await?;
            // The issuing version identifies its own publication, including a withdrawal
            // of an installed Profile UUID inherited from a previous version.
            if operation.request.input_version == desired.policy.version.to_string() {
                return Ok(Some(id));
            }
            let digest = super::protection::fingerprint(
                &self.protection,
                tx.tenant_id(),
                device,
                "native-configuration/v1",
                &(&operation.request.target, &operation.request.task),
            )?;
            // A co-owner can replace one object's operation. The immutable whole task
            // still proves this publication; an overlapping desired claim alone cannot.
            if digest == desired.digest || removal.as_ref() == Some(&digest) {
                return Ok(Some(id));
            }
        }
        Ok(None)
    }
    pub(crate) async fn reuse_configuration_in(
        &self,
        tx: &mut PgTransaction<'_>,
        id: Uuid,
        digest: &[u8],
    ) -> Result<bool> {
        let old = storage::load(tx, &self.protection, id).await?;
        let current =
            storage::current_registration(tx, &old.device, old.request.task.purpose()?).await?;
        let foreign = current != old.device;
        let previous = super::protection::fingerprint(
            &self.protection,
            tx.tenant_id(),
            &old.device,
            "native-configuration/v1",
            &(&old.request.target, &old.request.task),
        )?;
        let command = self.required_command(tx, &old).await?;
        if old.expected_epoch != tx.expected_epoch().get() {
            return Ok(
                (!foreign && previous == digest && command.status() == dc::Status::Applied)
                    || (self.execution_may_have_run_in(tx, id).await?
                        && requires_sent_guard(&old.request.task, command.status())
                        && !self.configuration_withdrawn_in(tx, &old).await?),
            );
        }
        let now = storage::now(tx).await?;
        if matches!(
            command.status(),
            dc::Status::TimedOut
                | dc::Status::Cancelled
                | dc::Status::Rejected
                | dc::Status::Superseded
        ) || (foreign && !command.status().is_terminal())
        {
            let sent = self.execution_may_have_run_in(tx, id).await?;
            if sent
                && requires_sent_guard(&old.request.task, command.status())
                && !self.configuration_withdrawn_in(tx, &old).await?
            {
                return Ok(true);
            }
        }
        // Historical success cannot establish state for a replacement enrollment. The
        // uncertain-sent branch above remains fenced instead of blindly repeating a mutation.
        if foreign {
            return Ok(false);
        }
        if previous == digest
            && (command.status() == dc::Status::Applied
                || storage::authority_decision(&self.source, &self.protection, tx, &old, now)
                    .await?
                    .is_authorized())
            && !matches!(
                command.status(),
                dc::Status::TimedOut
                    | dc::Status::Cancelled
                    | dc::Status::Superseded
                    | dc::Status::Rejected
            )
        {
            return Ok(true);
        }
        if !command.status().is_terminal()
            && self
                .store
                .cancel(tx, old.scope, &old.command_id()?, old.coordinate)
                .await?
                .outcome
                == dc::Outcome::OutOfOrder
        {
            return Err(Error::Conflict.into());
        }
        Ok(false)
    }
    pub(crate) async fn queue_policy_configuration(
        &self,
        tx: &mut PgTransaction<'_>,
        device: &rss_mdm_agent_wire::DeviceId,
        desired: (
            &Desired<'_>,
            rss_mdm_audit_integration::activity::ActivityOrigin,
        ),
        input: &Create,
        remove: bool,
        audit: &RequestAudit,
    ) -> Result<()> {
        let (desired, origin) = desired;
        let policy = desired.policy;
        let unit = desired
            .native
            .unit_key(&self.protection, tx.tenant_id(), device)?;
        let source_objects = if remove {
            vec![]
        } else {
            let source = self.source.clone();
            let tenant = tx.tenant_id();
            let scope = policy.definition.scope;
            let device = device.to_owned();
            tx.with_connection(move |c| {
                Box::pin(async move {
                    Ok(source
                        .evidence_on(c, tenant, scope, rss_mdm_inventory::Channel::Mdm, &device)
                        .await)
                })
            })
            .await??
        };
        let t = tx.tenant_id().to_string();
        let d = device.to_owned();
        let retirement:Option<(Uuid,Uuid,serde_json::Value)>=tx.with_connection(move|c|Box::pin(async move {
            sqlx::query_as("SELECT o.id,o.version,o.origin FROM mdm_access.devices d JOIN mdm_devices.retirements o ON(o.tenant_id,o.id)=(d.tenant_id,d.retirement) WHERE d.tenant_id=$1::uuid AND d.id=$2")
                .bind(t).bind(d.into_uuid()).fetch_optional(c).await
        })).await?;
        let authority = if let Some((retirement, version, origin)) = retirement {
            if !remove {
                return Err(Error::Forbidden.into());
            }
            let registration =
                storage::current_registration(tx, device, input.task.purpose()?).await?;
            let tenant = tx.tenant_id();
            let execution = input.operation_id;
            tx.with_connection(move |c| {
                Box::pin(async move {
                    Ok(rss_mdm_device_service::lifecycle::authorize_execution_in(
                        c,
                        tenant,
                        retirement,
                        registration,
                        execution,
                    )
                    .await
                    .map_err(Error::from))
                })
            })
            .await??;
            authority::Authority::Retirement {
                origin: stored(serde_json::from_value(origin))?,
                tenant: tenant.to_string(),
                retirement,
                version,
                device: *device,

                execution,
                required: input.task.permissions()?,
            }
        } else {
            authority::Authority::Policy {
                origin,
                source_objects,
                unit,
                required: input.task.permissions()?,
                tenant: tx.tenant_id().to_string(),
                policy: policy.id,
                version: policy.version,
                device: *device,
                remove,
            }
        };
        let fingerprint = super::protection::fingerprint(
            &self.protection,
            tx.tenant_id(),
            device,
            "configuration-command/v1",
            &(input, policy.id, policy.version, remove),
        )?;
        let fact_audit = audit.transaction_copy();
        fact_audit.identify_service("configuration-policy");
        fact_audit.owned_operation(
            rss_mdm_audit_integration::operation::OperationOwner::Configuration,
            input.operation_id,
            "command_accept",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        fact_audit.target_device(device);
        let result = self
            .queue_authorized_in(tx, device, input, authority, fingerprint, &fact_audit)
            .await;
        fact_audit.finalize(
            result
                .as_ref()
                .err()
                .map(|_| rss_mdm_audit_integration::FailureReason::Transaction),
        );
        result?;
        let target = super::target(tx.tenant_id(), device, tx.expected_epoch().get());
        self.reconcile_messaging
            .wake_in(
                tx,
                &target,
                &rss_mdm_registration_service::lifecycle::resources::device(
                    target.scope().tenant(),
                    device,
                    rss_mdm_registration_service::lifecycle::resources::Work::Exclusive,
                ),
                (),
                |_, _| Box::pin(async { Ok(()) }),
            )
            .await?;
        Ok(())
    }
    /// Preserve all Policy owners of a shared native operation at the claim transition,
    /// without reconstructing old relationships from today's mutable claims.
    pub(crate) async fn record_claim_links(
        &self,
        tx: &mut PgTransaction<'_>,
        device: &rss_mdm_agent_wire::DeviceId,
        before: &ClaimLinks,
        audit: &RequestAudit,
    ) -> Result<()> {
        use rss_mdm_audit_integration::{AuditIntent, Fact, activity::*};
        let after = claim_links(tx, device).await?;
        for (links, assigned) in [
            (after.difference(before).collect::<Vec<_>>(), true),
            (before.difference(&after).collect(), false),
        ] {
            for &(policy, version, operation) in links {
                let mut activity = Activity::new(
                    ActivityKind::Configuration,
                    if assigned {
                        ActivityPhase::Assigned
                    } else {
                        ActivityPhase::Withdrawn
                    },
                );
                activity.links.policy = Some(policy);
                activity.links.version = Some(version);
                activity.links.operation = operation;
                activity.origin = ActivityOrigin::Policy;
                activity.decision = Some(if assigned {
                    ActivityDecision::Assigned
                } else {
                    ActivityDecision::Unavailable
                });
                activity.target = if let Some(id) = operation {
                    let original = storage::load(tx, &self.protection, id).await?;
                    Some(ActivityTarget {
                        device: original.device,
                    })
                } else {
                    match storage::current_registration(
                        tx,
                        device,
                        rss_mdm_registration_service::Purpose::Primary,
                    )
                    .await
                    {
                        Ok(_) => Some(ActivityTarget { device: *device }),
                        Err(Fault::Request(Error::Conflict)) => None,
                        Err(error) => return Err(error),
                    }
                };
                let context = audit.transaction_copy();
                context.owned_operation(
                    rss_mdm_audit_integration::operation::OperationOwner::Configuration,
                    operation.unwrap_or(policy),
                    "configuration_claim",
                    AuditIntent::Management,
                );
                context.target_device(device);
                context.plan(version);
                if let Some(target) = &activity.target {
                    context.target_device(&target.device);
                }
                let key = format!(
                    "configuration-claim:{}:{policy}:{version}:{}:{assigned}",
                    audit.request_id(),
                    operation.map_or_else(|| "none".into(), |id| id.to_string())
                );
                let fact = Fact::business(
                    &context,
                    rss_mdm_audit_integration::operation::OperationOwner::Configuration,
                    &key,
                    200,
                    "success",
                    None,
                )?
                .with_activity(&activity)?;
                context.finalize(None);
                self.audit_store.append_in(tx, &fact).await?;
            }
        }
        Ok(())
    }
}
