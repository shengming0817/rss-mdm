//! Map frozen sources to one selected original channel before Scope set algebra.
use super::*;
use crate::results::SourceRow as RowInput;
use crate::sources::ScopeInput;
use rss_contract::Timepoint;
use rss_mdm_scope as s;
use rss_mdm_scope::Reference;
use rss_request_context::TenantId;
use sqlx::{PgConnection, Row};
use std::collections::BTreeSet;
use uuid::Uuid;
async fn resolution(
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut PgConnection,
    tenant: TenantId,
    scope: Uuid,
) -> Result<Option<(Uuid, i64, ScopeInput, bool)>, SourceError> {
    crate::results::resolution_on(profile, c, tenant, scope)
        .await
        .map_err(|error| match error {
            sqlx::Error::RowNotFound => SourceError::Missing,
            error => SourceError::Storage(error),
        })
}
async fn rows_for(
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut PgConnection,
    tenant: TenantId,
    run: Uuid,
    channel: Channel,
    device: &rss_mdm_agent_wire::DeviceId,
) -> Result<Vec<RowInput>, SourceError> {
    crate::results::source_rows_on(profile, c, tenant, run, channel, device)
        .await
        .map_err(|error| match error {
            sqlx::Error::RowNotFound => SourceError::Missing,
            error => SourceError::Storage(error),
        })
}
async fn current(
    profile: rss_mdm_install_support::StorageProfile,
    reader: Option<&dyn rss_mdm_inventory_service::objects::ObjectReader>,
    c: &mut PgConnection,
    tenant: TenantId,
    input: &DeviceObject,
    channel: Channel,
) -> Result<Option<rss_mdm_registration_service::device::endpoints::PrimaryRegistration>, SourceError>
{
    if let Some(reader) = reader {
        return Ok(reader.validate(c, tenant, input, channel).await?);
    }
    if !matches!(input.object, ObjectRef::Endpoint(_)) {
        return Err(SourceError::Invariant);
    }
    let locks = input
        .members
        .iter()
        .map(|m| (m.device, m.channel))
        .collect::<Vec<_>>();
    rss_mdm_registration_service::device::store::lock_channels(
        profile,
        c,
        &tenant.to_string(),
        &locks,
    )
    .await
    .map_err(|_| SourceError::Conflict)?;
    let value = serde_json::to_value(input).map_err(|_| SourceError::Invariant)?;
    rss_mdm_registration_service::device::endpoints::current_members_on(profile, c, &value, channel)
        .await
        .map_err(SourceError::Storage)
}

pub async fn admission_on(
    profile: rss_mdm_install_support::StorageProfile,
    reader: Option<&dyn rss_mdm_inventory_service::objects::ObjectReader>,
    c: &mut PgConnection,
    tenant: TenantId,
    scope: Uuid,
    channel: Channel,
    device: &rss_mdm_agent_wire::DeviceId,
) -> Result<ScopeAdmission, SourceError> {
    // Missing/deleted scopes exclude; an existing unpublished scope remains pending.
    let status = rss_mdm_scope_postgres::admission_on(profile, c, tenant, scope).await?;
    match status["state"].as_str() {
        Some("excluded") => return Ok(ScopeAdmission::Excluded),
        Some("pending") => return Ok(ScopeAdmission::Pending),
        Some("fresh") => {}
        _ => return Err(SourceError::Invariant),
    }
    let (run, _, _, fresh) = resolution(profile, c, tenant, scope)
        .await?
        .ok_or(SourceError::Invariant)?;
    if !fresh {
        return Ok(ScopeAdmission::Pending);
    }
    // Preserve the authentication path's bounded object/lifecycle locks. The
    // qualification itself belongs to the same pure SQL kernel used by read models.
    for row in rows_for(profile, c, tenant, run, channel, device).await? {
        if !row.unknown && row.input.verified {
            current(profile, reader, c, tenant, &row.input, channel).await?;
        }
    }
    channel_state_on(profile, c, scope, channel, device).await
}
pub async fn channel_state_on(
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut PgConnection,
    scope: Uuid,
    channel: Channel,
    device: &rss_mdm_agent_wire::DeviceId,
) -> Result<ScopeAdmission, SourceError> {
    let value: serde_json::Value = sqlx::query_scalar(
        crate::storage_profile::sql(profile).channels_targets_channel_state_on_1,
    )
    .bind(scope)
    .bind(channel.as_str())
    .bind(device.into_uuid())
    .fetch_one(c)
    .await?;
    match value["state"].as_str() {
        Some("eligible") => {
            let entry = value["entry"]
                .as_i64()
                .filter(|entry| *entry > 0)
                .ok_or(SourceError::Invariant)?;
            Ok(ScopeAdmission::Eligible { entry })
        }
        Some("pending") => Ok(ScopeAdmission::Pending),
        Some("excluded") => Ok(ScopeAdmission::Excluded),
        _ => Err(SourceError::Invariant),
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "channel explanation keeps product, source, run and target identity explicit"
)]
pub(crate) async fn explanation_on(
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut PgConnection,
    tenant: TenantId,
    run: Uuid,
    frozen: &ScopeInput,
    channel: Channel,
    device: &rss_mdm_agent_wire::DeviceId,
    reader: Option<&dyn rss_mdm_inventory_service::objects::ObjectReader>,
) -> Result<Option<s::MemberExplanation>, SourceError> {
    let rows = rows_for(profile, c, tenant, run, channel, device).await?;
    if reader.is_none() {
        return frozen_explanation(tenant, frozen, device, &rows);
    }
    let at = Timepoint::try_from(frozen.as_of).map_err(|_| SourceError::Invariant)?;
    let mut current_target = false;
    let mut known = BTreeSet::new();
    let mut uncertain = BTreeSet::new();
    for row in &rows {
        let invalid = if row.unknown || !row.input.verified {
            true
        } else if let Some(reader) = reader {
            current(profile, Some(reader), c, tenant, &row.input, channel)
                .await?
                .is_none()
        } else {
            false
        };
        if invalid {
            uncertain.insert(row.source);
        } else {
            known.insert(row.source);
            current_target |= frozen.definition.targets.contains(
                &frozen
                    .sources
                    .get(row.source)
                    .ok_or(SourceError::Invariant)?
                    .reference,
            );
        }
    }
    if reader.is_some() {
        if !current_target {
            return Ok(None);
        }
        // Direct membership is the immutable identity predicate. Current target
        // qualification is checked above; Group evidence may still be unknown.
        for (index, source) in frozen.sources.iter().enumerate() {
            if let Reference::Device(id) = &source.reference {
                uncertain.remove(&index);
                if id == device {
                    known.insert(index);
                } else {
                    known.remove(&index);
                }
            }
        }
    }
    resolve_membership(
        tenant,
        frozen,
        ObjectRef::Endpoint(*device),
        at,
        &known,
        &uncertain,
        None,
    )
}

/// The publication and draft preview interpret exactly the same frozen source rows.
pub(crate) fn frozen_explanation(
    tenant: TenantId,
    frozen: &ScopeInput,
    device: &rss_mdm_agent_wire::DeviceId,
    rows: &[RowInput],
) -> Result<Option<s::MemberExplanation>, SourceError> {
    let mut evidence = FrozenEvidence::default();
    for row in rows {
        evidence.observe(row.source, row.unknown || !row.input.verified);
    }
    evidence.explain(tenant, frozen, device)
}

#[derive(Default)]
pub(crate) struct FrozenEvidence {
    known: BTreeSet<usize>,
    uncertain: BTreeSet<usize>,
}

impl FrozenEvidence {
    pub(crate) fn observe(&mut self, source: usize, unknown: bool) {
        if unknown {
            self.uncertain.insert(source);
        } else {
            self.known.insert(source);
        }
    }

    pub(crate) fn explain(
        &self,
        tenant: TenantId,
        frozen: &ScopeInput,
        device: &rss_mdm_agent_wire::DeviceId,
    ) -> Result<Option<s::MemberExplanation>, SourceError> {
        let at = Timepoint::try_from(frozen.as_of).map_err(|_| SourceError::Invariant)?;
        resolve_membership(
            tenant,
            frozen,
            ObjectRef::Endpoint(*device),
            at,
            &self.known,
            &self.uncertain,
            None,
        )
    }
}

/// A confirmed exclusion dominates uncertainty, including conflicting identities.
pub(crate) fn qualification(
    result: Option<&s::MemberExplanation>,
    identities: usize,
) -> (bool, bool) {
    let excluded =
        result.is_some_and(|r| r.reasons.contains(&s::ExclusionReason::ExplicitExclusion));
    let pending = !excluded
        && (identities != 1
            || result.is_some_and(|r| {
                r.reasons.iter().any(|r| {
                    matches!(
                        r,
                        s::ExclusionReason::UnknownTarget
                            | s::ExclusionReason::UnknownLimitation
                            | s::ExclusionReason::UnknownExclusion
                    )
                })
            }));
    let matched = !pending && result.is_some_and(|r| r.reasons.is_empty());
    (matched, pending)
}

pub(crate) fn resolve_membership(
    tenant: TenantId,
    frozen: &ScopeInput,
    target: ObjectRef,
    at: Timepoint,
    known: &BTreeSet<usize>,
    uncertain: &BTreeSet<usize>,
    object: Option<(&DeviceObject, u64)>,
) -> Result<Option<s::MemberExplanation>, SourceError> {
    let membership = |refs: &BTreeSet<Reference>| -> Result<Vec<s::SourceMembership>, SourceError> {
        frozen
            .sources
            .iter()
            .enumerate()
            .filter(|(_, source)| refs.contains(&source.reference))
            .map(|(index, source)| {
                let id = match &source.reference {
                    Reference::Device(id) => {
                        // Normalize direct endpoint references into the same object
                        // universe as the verified complete-device target. Multiple
                        // member references coalesce to one direct object source.
                        let key = match object {
                            Some((object, _)) if object.members.iter().any(|m| m.device == *id) => {
                                object.object
                            }
                            Some(_) => ObjectRef::Endpoint(*id),
                            None => ObjectRef::Endpoint(*id),
                        };
                        s::SourceId::Direct(
                            s::ScopedObjectId::new(tenant, key)
                                .map_err(|_| SourceError::Invariant)?,
                        )
                    }
                    Reference::Group(id) => s::SourceId::Group(
                        s::GroupId::new(tenant, *id).map_err(|_| SourceError::Invariant)?,
                    ),
                };
                Ok(s::SourceMembership {
                    source: s::SourceRef::new(
                        id,
                        match (object, &source.reference) {
                            (Some((_, revision)), Reference::Device(_)) => revision,
                            _ => {
                                source.coordinates.member_version
                                    + source.coordinates.authority_version
                                    + 1
                            }
                        },
                        at,
                    )
                    .map_err(|_| SourceError::Invariant)?,
                    contains: if known.contains(&index) {
                        s::Membership::Known(true)
                    } else if uncertain.contains(&index) {
                        s::Membership::Unknown
                    } else {
                        s::Membership::Known(false)
                    },
                })
            })
            .collect()
    };
    let result = s::resolve_object(&s::ObjectInput {
        object: s::ScopedObjectId::new(tenant, target).map_err(|_| SourceError::Invariant)?,
        targets: membership(&frozen.definition.targets)?,
        limitations: frozen
            .definition
            .limitations
            .as_ref()
            .map(membership)
            .transpose()?,
        exclusions: membership(&frozen.definition.exclusions)?,
    })
    .map_err(|_| SourceError::Invariant)?;
    Ok(result)
}

pub async fn devices_on(
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut PgConnection,
    tenant: TenantId,
    scope: Uuid,
    channel: Channel,
    after: Option<&rss_mdm_agent_wire::DeviceId>,
) -> Result<ScopePreview, SourceError> {
    devices_page(profile, c, tenant, scope, channel, after, 64).await
}
pub async fn devices_page(
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut PgConnection,
    tenant: TenantId,
    scope: Uuid,
    channel: Channel,
    after: Option<&rss_mdm_agent_wire::DeviceId>,
    limit: usize,
) -> Result<ScopePreview, SourceError> {
    if !(1..=1024).contains(&limit) {
        return Err(SourceError::Invariant);
    }
    let (run, _, frozen) = crate::results::published_on(profile, c, tenant, scope)
        .await?
        .ok_or(SourceError::Conflict)?;
    let targets: Vec<i32> = frozen
        .sources
        .iter()
        .enumerate()
        .filter(|(_, s)| frozen.definition.targets.contains(&s.reference))
        .map(|(i, _)| i as i32)
        .collect();
    let devices = crate::results::source_devices_on(
        profile,
        c,
        tenant,
        run,
        &targets,
        channel,
        after,
        limit + 1,
    )
    .await?;
    Ok(ScopePreview {
        result: run,
        devices,
    })
}
#[allow(
    clippy::too_many_arguments,
    reason = "channel projection uses explicit product, source, run and result coordinates"
)]
pub async fn objects_on(
    profile: rss_mdm_install_support::StorageProfile,
    reader: Option<&dyn rss_mdm_inventory_service::objects::ObjectReader>,
    c: &mut PgConnection,
    tenant: TenantId,
    scope: Uuid,
    channel: Channel,
    after: Option<rss_mdm_agent_wire::ObjectRef>,
    limit: usize,
) -> Result<Vec<AssignmentObject>, SourceError> {
    let Some((run, _, frozen, fresh)) =
        crate::results::read_resolution_on(profile, c, tenant, scope).await?
    else {
        return Ok(Vec::new());
    };
    let targets: Vec<i32> = frozen
        .sources
        .iter()
        .enumerate()
        .filter(|(_, s)| frozen.definition.targets.contains(&s.reference))
        .map(|(i, _)| i as i32)
        .collect();
    let rows =
        crate::results::source_objects_on(profile, c, tenant, run, &targets, after, limit + 1)
            .await?;
    let mut result = Vec::new();
    for row in rows {
        let input: DeviceObject =
            serde_json::from_value(row.input).map_err(|_| SourceError::Invariant)?;
        let target = current(profile, reader, c, tenant, &input, channel).await?;
        let uncertain = row.unknown;
        let admission = if !fresh || uncertain {
            ScopeAdmission::Pending
        } else if let Some(target) = &target {
            channel_state_on(profile, c, scope, channel, &target.device).await?
        } else {
            ScopeAdmission::Pending
        };
        let ready = target.is_some() && matches!(admission, ScopeAdmission::Eligible { .. });
        let sources = if ready {
            rows_for(
                profile,
                c,
                tenant,
                run,
                channel,
                &target.as_ref().unwrap().device,
            )
            .await?
            .into_iter()
            .filter(|row| !row.unknown)
            .map(|row| row.input)
            .collect()
        } else {
            vec![input.clone()]
        };
        result.push(AssignmentObject {
            object: input.object,
            channel,
            availability: if ready {
                Availability::Ready
            } else {
                Availability::Unavailable
            },
            reason: if ready {
                None
            } else {
                Some(
                    if !input.verified {
                        "association_unverified"
                    } else if target.is_none() {
                        "channel_unavailable"
                    } else if admission == ScopeAdmission::Excluded {
                        "scope_excluded"
                    } else {
                        "source_pending"
                    }
                    .into(),
                )
            },
            target,
            admission,
            sources,
            scope_result: run,
        });
    }
    Ok(result)
}

pub async fn evidence_on(
    profile: rss_mdm_install_support::StorageProfile,
    reader: Option<&dyn rss_mdm_inventory_service::objects::ObjectReader>,
    c: &mut PgConnection,
    tenant: TenantId,
    scope: Uuid,
    channel: Channel,
    device: &rss_mdm_agent_wire::DeviceId,
) -> Result<Vec<DeviceObject>, SourceError> {
    match admission_on(profile, reader, c, tenant, scope, channel, device).await? {
        ScopeAdmission::Pending => return Ok(vec![]),
        ScopeAdmission::Excluded => return Err(SourceError::Conflict),
        ScopeAdmission::Eligible { .. } => (),
    }
    let (run, _, _, _) = resolution(profile, c, tenant, scope)
        .await?
        .ok_or(SourceError::Conflict)?;
    Ok(rows_for(profile, c, tenant, run, channel, device)
        .await?
        .into_iter()
        .filter(|r| !r.unknown)
        .map(|r| r.input)
        .collect())
}
pub async fn evidence_valid_on(
    profile: rss_mdm_install_support::StorageProfile,
    reader: Option<&dyn rss_mdm_inventory_service::objects::ObjectReader>,
    c: &mut PgConnection,
    tenant: TenantId,
    channel: Channel,
    device: &rss_mdm_agent_wire::DeviceId,
    evidence: &[DeviceObject],
) -> Result<bool, SourceError> {
    if evidence.is_empty() {
        return Ok(false);
    }
    for input in evidence {
        if current(profile, reader, c, tenant, input, channel)
            .await?
            .is_none_or(|m| m.device != *device)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn historical(
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut PgConnection,
    tenant: TenantId,
    scope: Uuid,
    run: Uuid,
) -> Result<ScopeInput, SourceError> {
    crate::results::historical_on(profile, c, tenant, scope, run)
        .await
        .map_err(|error| match error {
            sqlx::Error::RowNotFound => SourceError::Missing,
            error => SourceError::Storage(error),
        })
}
pub async fn result_admission_on(
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut PgConnection,
    tenant: TenantId,
    scope: Uuid,
    run: Uuid,
    channel: Channel,
    device: &rss_mdm_agent_wire::DeviceId,
) -> Result<ScopeAdmission, SourceError> {
    let frozen = historical(profile, c, tenant, scope, run).await?;
    let result = explanation_on(profile, c, tenant, run, &frozen, channel, device, None).await?;
    Ok(match result {
        Some(result) if result.reasons.is_empty() => {
            published_admission(profile, c, tenant, run, channel, device).await?
        }
        Some(result)
            if result.reasons.iter().any(|r| {
                matches!(
                    r,
                    s::ExclusionReason::UnknownTarget
                        | s::ExclusionReason::UnknownLimitation
                        | s::ExclusionReason::UnknownExclusion
                )
            }) =>
        {
            ScopeAdmission::Pending
        }
        _ => ScopeAdmission::Excluded,
    })
}
#[allow(
    clippy::too_many_arguments,
    reason = "availability joins independent product, source, result and channel facts"
)]
pub async fn result_available_on(
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut PgConnection,
    tenant: TenantId,
    scope: Uuid,
    run: Uuid,
    channel: Channel,
    device: &rss_mdm_agent_wire::DeviceId,
    reader: Option<&dyn rss_mdm_inventory_service::objects::ObjectReader>,
) -> Result<bool, SourceError> {
    let frozen = historical(profile, c, tenant, scope, run).await?;
    Ok(
        explanation_on(profile, c, tenant, run, &frozen, channel, device, reader)
            .await?
            .is_some_and(|result| result.reasons.is_empty()),
    )
}
#[allow(
    clippy::too_many_arguments,
    reason = "device projection joins independent product, source, result and channel facts"
)]
pub async fn result_devices_on(
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut PgConnection,
    tenant: TenantId,
    scope: Uuid,
    run: Uuid,
    channel: Channel,
    after: Option<&rss_mdm_agent_wire::DeviceId>,
    limit: usize,
) -> Result<ScopePreview, SourceError> {
    let frozen = historical(profile, c, tenant, scope, run).await?;
    let targets: Vec<i32> = frozen
        .sources
        .iter()
        .enumerate()
        .filter(|(_, s)| frozen.definition.targets.contains(&s.reference))
        .map(|(i, _)| i as i32)
        .collect();
    let devices = crate::results::source_devices_on(
        profile,
        c,
        tenant,
        run,
        &targets,
        channel,
        after,
        limit + 1,
    )
    .await?;
    Ok(ScopePreview {
        result: run,
        devices,
    })
}

pub async fn result_explanation_on(
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut PgConnection,
    tenant: TenantId,
    scope: Uuid,
    run: Uuid,
    channel: Channel,
    device: &rss_mdm_agent_wire::DeviceId,
) -> Result<Option<s::MemberExplanation>, SourceError> {
    let frozen = historical(profile, c, tenant, scope, run).await?;
    explanation_on(profile, c, tenant, run, &frozen, channel, device, None).await
}

async fn published_admission(
    profile: rss_mdm_install_support::StorageProfile,
    c: &mut PgConnection,
    tenant: TenantId,
    run: Uuid,
    channel: Channel,
    device: &rss_mdm_agent_wire::DeviceId,
) -> Result<ScopeAdmission, SourceError> {
    let row = sqlx::query_as::<_, (bool, bool, i64)>(
        crate::storage_profile::sql(profile).channels_targets_published_admission_1,
    )
    .bind(tenant.to_string())
    .bind(run)
    .bind(channel.as_str())
    .bind(device.into_uuid())
    .fetch_optional(c)
    .await?;
    Ok(match row {
        Some((true, false, entry)) if entry > 0 => ScopeAdmission::Eligible { entry },
        Some((_, true, _)) => ScopeAdmission::Pending,
        _ => ScopeAdmission::Excluded,
    })
}

/// Apply the same Scope algebra to the complete managed object. No member is
/// selected as a proxy transport, and exclusions on either member exclude it.
pub async fn lifecycle_objects_on(
    profile: rss_mdm_install_support::StorageProfile,
    reader: Option<&dyn rss_mdm_inventory_service::objects::ObjectReader>,
    c: &mut PgConnection,
    tenant: TenantId,
    scope: Uuid,
    after: Option<rss_mdm_agent_wire::ObjectRef>,
    limit: usize,
) -> Result<Vec<DeviceAssignment>, SourceError> {
    lifecycle_selection_on(
        profile,
        reader,
        c,
        tenant,
        scope,
        LifecycleSelection::Page { after, limit },
        false,
    )
    .await
}

/// Policy execution also resolves exact Device-owned intentions after their own revocation.
pub async fn retirement_objects_on(
    profile: rss_mdm_install_support::StorageProfile,
    reader: Option<&dyn rss_mdm_inventory_service::objects::ObjectReader>,
    c: &mut PgConnection,
    tenant: TenantId,
    scope: Uuid,
    after: Option<rss_mdm_agent_wire::ObjectRef>,
    limit: usize,
) -> Result<Vec<DeviceAssignment>, SourceError> {
    lifecycle_selection_on(
        profile,
        reader,
        c,
        tenant,
        scope,
        LifecycleSelection::Page { after, limit },
        true,
    )
    .await
}

/// Recheck the exact complete object with the same Scope algebra used for discovery.
pub async fn lifecycle_object_on(
    profile: rss_mdm_install_support::StorageProfile,
    reader: &dyn rss_mdm_inventory_service::objects::ObjectReader,
    c: &mut PgConnection,
    tenant: TenantId,
    scope: Uuid,
    object: &DeviceObject,
) -> Result<Option<DeviceAssignment>, SourceError> {
    Ok(lifecycle_selection_on(
        profile,
        Some(reader),
        c,
        tenant,
        scope,
        LifecycleSelection::Exact(object),
        true,
    )
    .await?
    .pop())
}

enum LifecycleSelection<'a> {
    Page {
        after: Option<ObjectRef>,
        limit: usize,
    },
    Exact(&'a DeviceObject),
}

async fn lifecycle_selection_on(
    profile: rss_mdm_install_support::StorageProfile,
    reader: Option<&dyn rss_mdm_inventory_service::objects::ObjectReader>,
    c: &mut PgConnection,
    tenant: TenantId,
    scope: Uuid,
    selection: LifecycleSelection<'_>,
    retirement: bool,
) -> Result<Vec<DeviceAssignment>, SourceError> {
    let (after, count, exact) = match selection {
        LifecycleSelection::Page { after, limit } => (after, limit + 1, None),
        LifecycleSelection::Exact(object) => (Some(object.object), 1, Some(object)),
    };
    if profile != rss_mdm_install_support::StorageProfile::Mdm || reader.is_none() {
        return Err(SourceError::Unsupported);
    }
    // Device lifecycle requires MDM's complete endpoint/association owner.
    const SOURCE_MEMBER_FACTS: &str = "SELECT tenant_id,input,unknown FROM mdm_scope.scope_source_members WHERE tenant_id=$1::uuid AND run=$2 AND source=ANY($3)";
    const EXACT_SOURCE_FACTS: &str = "SELECT tenant_id,input,unknown FROM mdm_scope.scope_source_members WHERE tenant_id=$1::uuid AND run=$2 AND source=ANY($3) AND ((object_kind=$4 AND object_id=$5) OR (object_kind=0 AND object_id=ANY($8::uuid[])))";
    let Some((run, revision, frozen, fresh)) =
        crate::results::read_resolution_on(profile, c, tenant, scope).await?
    else {
        return Ok(Vec::new());
    };
    let targets: Vec<i32> = frozen
        .sources
        .iter()
        .enumerate()
        .filter(|(_, s)| frozen.definition.targets.contains(&s.reference))
        .map(|(i, _)| i as i32)
        .collect();
    let source = if exact.is_some() {
        EXACT_SOURCE_FACTS
    } else {
        SOURCE_MEMBER_FACTS
    };
    let statement = rss_mdm_device_service::planning::complete_source_objects_sql(source);
    let mut query = sqlx::query(sqlx::AssertSqlSafe(statement.as_str()))
        .bind(tenant.to_string())
        .bind(run)
        .bind(targets)
        .bind(after.map(|o| o.kind()))
        .bind(after.map(|o| o.uuid()))
        .bind(count as i64)
        .bind(exact.is_some());
    if let Some(object) = exact {
        query = query.bind(
            object
                .members
                .iter()
                .map(|m| m.device.into_uuid())
                .collect::<Vec<_>>(),
        );
    }
    let rows = query.fetch_all(&mut *c).await?;
    let at = Timepoint::try_from(frozen.as_of).map_err(|_| SourceError::Invariant)?;
    let mut out = Vec::new();
    for row in rows {
        let input: DeviceObject =
            serde_json::from_value(row.try_get("input")?).map_err(|_| SourceError::Invariant)?;
        let input = rss_mdm_device_service::lifecycle::complete_target_in(c, tenant, &input)
            .await
            .map_err(|_| SourceError::Invariant)?;
        let intention = if fresh && retirement {
            rss_mdm_device_service::lifecycle::existing_retirement_on(c, tenant, &input)
                .await
                .map_err(|_| SourceError::Invariant)?
        } else {
            None
        };
        let cursor = input.object;
        let mut known = BTreeSet::new();
        let mut uncertain = BTreeSet::new();
        let mut valid = fresh
            && input.verified
            && !row.try_get::<bool, _>("unknown")?
            && !input.members.is_empty();
        for member in &input.members {
            valid &= current(profile, reader, c, tenant, &input, member.channel)
                .await?
                .as_ref()
                == Some(member)
                || intention
                    .as_ref()
                    .is_some_and(|prior| prior.confirms(&input, member));
            for source in rows_for(profile, c, tenant, run, member.channel, &member.device).await? {
                if source.unknown
                    || !source.input.verified
                    || (current(profile, reader, c, tenant, &source.input, member.channel)
                        .await?
                        .is_none()
                        && !intention
                            .as_ref()
                            .is_some_and(|prior| prior.confirms(&source.input, member)))
                {
                    uncertain.insert(source.source);
                } else {
                    known.insert(source.source);
                }
            }
        }
        // A direct reference is exact only when its original source snapshot is
        // complete. Do not turn unavailable evidence into a synthetic membership.
        valid &= frozen
            .sources
            .iter()
            .enumerate()
            .all(|(index, source)| match &source.reference {
                Reference::Device(device) => {
                    !uncertain.contains(&index)
                        && known.contains(&index)
                            == input.members.iter().any(|m| m.device == *device)
                }
                Reference::Group(_) => true,
            });
        let result = if valid {
            let mapped_revision = u64::try_from(revision)
                .map_err(|_| SourceError::Invariant)?
                .checked_add(1)
                .ok_or(SourceError::Invariant)?;
            resolve_membership(
                tenant,
                &frozen,
                input.object,
                at,
                &known,
                &uncertain,
                Some((&input, mapped_revision)),
            )?
        } else {
            None
        };
        let admission = if !valid {
            ScopeAdmission::Pending
        } else {
            match result {
                Some(r) if r.reasons.is_empty() => ScopeAdmission::Eligible { entry: revision },
                Some(r)
                    if r.reasons.iter().any(|r| {
                        matches!(
                            r,
                            s::ExclusionReason::UnknownTarget
                                | s::ExclusionReason::UnknownLimitation
                                | s::ExclusionReason::UnknownExclusion
                        )
                    }) =>
                {
                    ScopeAdmission::Pending
                }
                _ => ScopeAdmission::Excluded,
            }
        };
        out.push(DeviceAssignment {
            cursor,
            object: input,
            admission,
            existing_retirement: intention.map(|i| i.operation()),
            scope_result: run,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod lifecycle_mapping_tests {
    use super::*;
    use crate::sources::SourceSet;
    use rss_mdm_scope::ScopeDefinition;
    #[test]
    fn complete_device_direct_sources_keep_limits_and_peer_exclusions() {
        let tenant = TenantId::parse("11111111-1111-1111-1111-111111111111").unwrap();
        let native = Reference::Device(
            rss_mdm_agent_wire::DeviceId::parse("78d7c391-edd7-59f5-b82a-17488662e72c").unwrap(),
        );
        let agent = Reference::Device(
            rss_mdm_agent_wire::DeviceId::parse("eade504c-4515-50ed-a3a7-ef0823e7a753").unwrap(),
        );
        let other =
            Reference::Device(rss_mdm_agent_wire::DeviceId::try_from(Uuid::from_u128(4)).unwrap());
        let object = DeviceObject {
            object: ObjectRef::Association(Uuid::from_u128(1)),
            association_version: Some(1),
            verified: true,
            members: vec![
                rss_mdm_registration_service::device::endpoints::PrimaryRegistration {
                    device: rss_mdm_agent_wire::DeviceId::parse(
                        "78d7c391-edd7-59f5-b82a-17488662e72c",
                    )
                    .unwrap(),
                    channel: Channel::Mdm,
                },
                rss_mdm_registration_service::device::endpoints::PrimaryRegistration {
                    device: rss_mdm_agent_wire::DeviceId::parse(
                        "eade504c-4515-50ed-a3a7-ef0823e7a753",
                    )
                    .unwrap(),
                    channel: Channel::Agent,
                },
            ],
        };
        let mut frozen = ScopeInput {
            definition: ScopeDefinition {
                targets: BTreeSet::from([native.clone(), agent.clone()]),
                limitations: Some(BTreeSet::from([agent.clone()])),
                exclusions: BTreeSet::from([other.clone()]),
            },
            sources: [native.clone(), agent.clone(), other]
                .into_iter()
                .enumerate()
                .map(|(i, reference)| SourceSet {
                    reference,
                    coordinates: rss_mdm_group::SourceCoordinates {
                        member_set: None,
                        member_version: i as u64 + 1,
                        definition_version: 1,
                        authority_version: i as u64,
                        asset_context: rss_mdm_group::AssetContext::Endpoint,
                    },
                    snapshot: None,
                })
                .collect(),
            as_of: 1,
        };
        let at = Timepoint::try_from(1).unwrap();
        let known = BTreeSet::from([0, 1]);
        let unknown = BTreeSet::new();
        let result = resolve_membership(
            tenant,
            &frozen,
            object.object,
            at,
            &known,
            &unknown,
            Some((&object, 10)),
        )
        .unwrap()
        .unwrap();
        assert!(
            result.reasons.is_empty(),
            "two endpoint sources of one device must coalesce despite different source versions"
        );
        frozen.definition.targets = BTreeSet::from([native.clone()]);
        assert!(
            resolve_membership(
                tenant,
                &frozen,
                object.object,
                at,
                &known,
                &unknown,
                Some((&object, 10))
            )
            .unwrap()
            .unwrap()
            .reasons
            .is_empty(),
            "peer membership satisfies the device-level limitation"
        );
        frozen.definition.exclusions = BTreeSet::from([agent]);
        assert!(
            !resolve_membership(
                tenant,
                &frozen,
                object.object,
                at,
                &known,
                &unknown,
                Some((&object, 10))
            )
            .unwrap()
            .unwrap()
            .reasons
            .is_empty(),
            "excluding either endpoint excludes the complete device"
        );
        frozen.definition.limitations = None;
        frozen.definition.exclusions.clear();
        assert!(
            resolve_membership(
                tenant,
                &frozen,
                rss_mdm_agent_wire::ObjectRef::Endpoint(
                    rss_mdm_agent_wire::DeviceId::parse("78d7c391-edd7-59f5-b82a-17488662e72c")
                        .unwrap()
                ),
                at,
                &BTreeSet::from([0]),
                &unknown,
                None
            )
            .unwrap()
            .unwrap()
            .reasons
            .is_empty(),
            "ordinary endpoint resolution keeps its existing identity contract"
        );
    }
}
