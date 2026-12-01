//! Bounded immutable membership construction; RSS and the host own worker fencing.
use crate::{
    GroupStore,
    model::*,
    storage::{self as db, data, digest, stored_shape},
    store::input,
};
use rss_contract::Timepoint;
use rss_mdm_agent_wire::ObjectRef;
use rss_mdm_group::PageInput;
use rss_mdm_group::{GroupId, GroupSource, OperationId};
use rss_transactional_messaging_postgres::PgTransaction;
use serde::{Deserialize, Serialize};
use sqlx::Row;

/// Immutable identity of a caller-frozen input. Contains no full asset collection.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildRequest {
    /// Idempotency and result identity.
    pub id: OperationId,
    /// Owning group.
    pub group: GroupId,
    /// Expected group CAS revision.
    pub expected: Revision,
    /// Published calculation captured at admission, independent of descriptive edits.
    pub base_calculation: i64,
    /// Immutable selection used for all pages of this build.
    pub selection: BuildSelection,
    /// Rule selected when the input was frozen.
    pub rule_version: Option<String>,
    /// Frozen host input identity, unchanged across all pages and retries.
    pub input_version: String,
    /// Frozen source groups, in unique identity order; never filled from latest during recovery.
    pub sources: Vec<GroupSource>,
    /// Explicit evaluation time, not a validity deadline.
    #[serde(with = "time")]
    pub as_of: Timepoint,
}
/// How this run obtains its input keys.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum BuildSelection {
    /// Apply the user's bounded edit.
    Static(MemberPatch),
    /// Enumerate the full object universe at the target cut.
    Full(FullReason),
    /// Enumerate changed keys between this immutable published run and the target.
    Delta {
        /// Immutable lower bound.
        baseline: OperationId,
        /// Normalized catalog roots used to select endpoint changes.
        roots: Vec<String>,
    },
}
impl BuildSelection {
    /// Published lower bound for a sparse run.
    pub fn baseline(&self) -> Option<OperationId> {
        match self {
            Self::Delta { baseline, .. } => Some(*baseline),
            _ => None,
        }
    }
    /// Static membership edits, including an automatic empty patch.
    pub fn patch(&self) -> Option<&MemberPatch> {
        match self {
            Self::Static(patch) => Some(patch),
            _ => None,
        }
    }
}
/// Reason recorded when admission selects a full enumeration.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FullReason {
    /// The caller requested full input.
    Requested,
    /// First published calculation.
    Initial,
    /// The definition no longer matches the baseline.
    RuleChanged,
    /// Asset changes cannot account for the frozen group references.
    GroupSources,
    /// A referenced catalog root changed.
    CatalogChanged,
    /// A time-dependent personnel field may have expired.
    EvaluationTime,
    /// The proposed input does not cover the published baseline.
    NonMonotonicCut,
}

/// A bounded explicit membership edit, applied to a frozen prior member set.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemberPatch {
    /// Device identities to add.
    pub add: Vec<rss_mdm_agent_wire::DeviceId>,
    /// Device identities to remove; overlap with additions is rejected.
    pub remove: Vec<rss_mdm_agent_wire::DeviceId>,
}
fn check_build(group: &Group, request: &BuildRequest) -> CommandOutcome<()> {
    crate::store::active(group)?;
    if group.calculation_revision != request.base_calculation
        || group.rule_version != request.rule_version
    {
        return Err(Rejection::VersionConflict);
    }
    if (group.kind == GroupKind::Static) != request.selection.patch().is_some() {
        return Err(Rejection::KindMismatch);
    }
    Ok(())
}
fn check_sources(
    group: &Group,
    request: &BuildRequest,
    rule: &rss_mdm_group::Rule,
) -> CommandOutcome<()> {
    if request.sources.len() > rss_mdm_group::limits::NODES
        || request.sources.windows(2).any(|s| s[0].group >= s[1].group)
        || request
            .sources
            .iter()
            .any(|s| s.group == group.id || s.coordinates.asset_context != group.asset_context)
        || rule.groups()
            != request
                .sources
                .iter()
                .map(|s| s.group.to_string())
                .collect()
    {
        return Err(Rejection::InvalidInput);
    }
    Ok(())
}

fn check_page_selection(
    tenant: rss_request_context::TenantId,
    request: &BuildRequest,
) -> CommandOutcome<()> {
    if let Some(patch) = request.selection.patch() {
        if patch.add.len() + patch.remove.len() > 1024
            || patch.add.iter().any(|id| patch.remove.contains(id))
        {
            return Err(Rejection::InvalidInput);
        }
        for id in patch.add.iter().chain(&patch.remove) {
            rss_mdm_group::ObjectKey::new(tenant, rss_mdm_agent_wire::ObjectRef::Endpoint(*id))
                .map_err(crate::store::core_rejection)?;
        }
    }
    Ok(())
}

mod time {
    use super::*;
    pub fn serialize<S: serde::Serializer>(value: &Timepoint, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_i64(value.unix_seconds())
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Timepoint, D::Error> {
        Timepoint::try_from(i64::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}
/// Durable membership construction progress. No partial set is current membership.
#[derive(Clone, Debug)]
pub struct MemberBuild {
    /// Original immutable admission.
    pub request: BuildRequest,
    /// Last consumed key, including keys absent from the frozen target.
    pub cursor: Option<rss_mdm_agent_wire::ObjectRef>,
    /// Last key whose membership difference has been durably examined.
    pub difference_cursor: Option<rss_mdm_agent_wire::ObjectRef>,
    /// Current live object count, including inherited decisions.
    pub objects: usize,
    /// Live objects evaluated during this run.
    pub processed: usize,
    /// Current member count, including inherited matches.
    pub members: usize,
    /// Whether input enumeration has been sealed.
    pub input_sealed: bool,
    /// Whether the complete difference has been persisted.
    pub ready: bool,
    /// Final result, once explicitly published.
    pub receipt: Option<Receipt>,
    /// Authorization coordinate acknowledged by this publication, immutable across replay.
    pub published_authority: Option<u64>,
}

/// One bounded difference step and the identities examined in that transaction.
/// The host may resolve identity versions for these keys under its frozen input.
pub struct DifferenceStep {
    /// Durable progress after the step.
    pub build: MemberBuild,
    /// Sorted object keys examined, including unmatched and disappeared objects.
    pub devices: Vec<rss_mdm_agent_wire::ObjectRef>,
}

impl GroupStore {
    /// Find live static groups containing any supplied device in their latest
    /// published membership, optionally including every live dynamic group.
    /// Device input is bounded to 1,000 and result pages to 33; `after`
    /// is an exclusive group cursor. Unpublished changes never affect this view.
    pub async fn affected_groups_in(
        &self,
        tx: &mut PgTransaction<'_>,
        devices: &[rss_mdm_agent_wire::DeviceId],
        include_dynamic: bool,
        after: Option<GroupId>,
        limit: usize,
    ) -> InTransaction<Vec<GroupId>> {
        input!(self.check_transaction(tx)?);
        if devices.len() > 1024 || !(1..=33).contains(&limit) {
            return Ok(Err(Rejection::InvalidInput));
        }
        for device in devices {
            input!(
                rss_mdm_group::ObjectKey::new(
                    tx.tenant_id(),
                    rss_mdm_agent_wire::ObjectRef::Endpoint(*device)
                )
                .map_err(crate::store::core_rejection)
            );
        }
        let tenant = tx.tenant_id().to_string();
        let devices = devices.iter().map(|id| id.into_uuid()).collect::<Vec<_>>();
        let after = after.map(|id| id.to_string());
        let rows: Vec<String> = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    sqlx::query_scalar(
                        r#"
                SELECT id::text FROM (
                    SELECT hit.group_id AS id FROM unnest($2::uuid[]) device
                    CROSS JOIN LATERAL (
                        SELECT latest.group_id FROM (
                            SELECT DISTINCT ON(m.group_id) m.group_id,m.added
                            FROM mdm_group.member_changes m
                            WHERE m.tenant_id=$1::uuid AND m.object_kind=0 AND m.object_id=device
                                AND ($4::uuid IS NULL OR m.group_id>$4::uuid)
                                AND EXISTS(SELECT 1 FROM mdm_group.member_runs r
                                    WHERE r.tenant_id=m.tenant_id AND r.id=m.run_id AND r.phase='published')
                            ORDER BY m.group_id,m.revision DESC
                        ) latest JOIN mdm_group.groups g ON g.tenant_id=$1::uuid AND g.id=latest.group_id
                        WHERE latest.added AND g.kind='static' AND NOT g.deleted
                        ORDER BY latest.group_id LIMIT $5
                    ) hit
                    UNION
                    (SELECT id FROM mdm_group.groups WHERE tenant_id=$1::uuid
                        AND $3 AND kind IN ('dynamic','system') AND NOT deleted
                        AND ($4::uuid IS NULL OR id>$4::uuid)
                     ORDER BY id LIMIT $5)
                ) affected ORDER BY id LIMIT $5
            "#,
                    )
                    .bind(tenant)
                    .bind(devices)
                    .bind(include_dynamic)
                    .bind(after)
                    .bind(limit as i64)
                    .fetch_all(c)
                    .await
                })
            })
            .await?;
        Ok(Ok(rows
            .iter()
            .map(|id| data(GroupId::parse(id)))
            .collect::<Result<_, _>>()?))
    }

    /// Read the immutable current member-set handle; None means the initial empty set.
    pub async fn current_member_set_in(
        &self,
        tx: &mut PgTransaction<'_>,
        group: GroupId,
    ) -> InTransaction<Option<OperationId>> {
        input!(self.check_transaction(tx)?);
        // Owner reads wait for the published snapshot; foreign reference participants do not.
        input!(db::group(tx, group, true).await?.ok_or(Rejection::NotFound));
        self.sources.current_member_set_in(tx, group).await
    }
    /// Admit immutable metadata, not a whole-tenant blob. The host supplies pages
    /// from one frozen source and protects each mutation with its RSS claim.
    pub async fn begin_build_in(
        &self,
        tx: &mut PgTransaction<'_>,
        request: &BuildRequest,
    ) -> InTransaction<MemberBuild> {
        input!(self.check_transaction(tx)?);
        if request.input_version.is_empty()
            || request.input_version.len() > rss_mdm_group::limits::INPUT_VERSION_BYTES
        {
            return Ok(Err(Rejection::InvalidInput));
        }
        let document = input!(serde_json::to_vec(request).map_err(|_| Rejection::InvalidInput));
        let fingerprint = digest(&document);
        let group = input!(
            db::group(tx, request.group, true)
                .await?
                .ok_or(Rejection::NotFound)
        );
        let tenant = tx.tenant_id().to_string();
        let id = request.id.to_string();
        let old = tx.with_connection(move |c| Box::pin(async move {
            sqlx::query_scalar::<_,Vec<u8>>("SELECT fingerprint FROM mdm_group.member_runs WHERE tenant_id=$1::uuid AND id=$2::uuid")
                .bind(tenant).bind(id).fetch_optional(c).await
        })).await?;
        if let Some(old) = old {
            if old != fingerprint {
                return Ok(Err(Rejection::IdentityConflict));
            }
            return self.build_in(tx, request.id).await;
        }
        if group.revision != request.expected {
            return Ok(Err(Rejection::VersionConflict));
        }
        input!(check_build(&group, request));
        if let Some(version) = &request.rule_version {
            let rule = db::rule(tx, group.id, version.clone()).await?;
            input!(check_sources(&group, request, &rule));
        } else if !request.sources.is_empty() {
            return Ok(Err(Rejection::InvalidInput));
        }

        input!(check_page_selection(tx.tenant_id(), request));
        let tenant = tx.tenant_id().to_string();
        let r = request.clone();
        let (base_members, base_objects) = if let Some(previous) = request.selection.baseline() {
            if input!(self.current_member_set_in(tx, group.id).await?) != Some(previous) {
                return Ok(Err(Rejection::VersionConflict));
            }
            (
                group.member_count as i64,
                input!(self.build_in(tx, previous).await?).objects as i64,
            )
        } else {
            (0, 0)
        };
        tx.with_connection(move |c| Box::pin(async move {
            sqlx::query("INSERT INTO mdm_group.member_runs(tenant_id,id,group_id,base_revision,rule_version,input_version,fingerprint,input,phase,as_of,base_calculation,floor_revision,member_count,object_count) VALUES($1::uuid,$2::uuid,$3::uuid,$4,$5,$6,$7,$8,'reading',$9,$10,CASE WHEN $11 THEN (SELECT b.floor_revision FROM mdm_group.groups g JOIN mdm_group.member_runs b ON(b.tenant_id,b.id)=(g.tenant_id,g.member_set) WHERE g.tenant_id=$1::uuid AND g.id=$3::uuid) ELSE $10 END,$12,$13)")
                .bind(tenant).bind(r.id.to_string()).bind(r.group.to_string()).bind(r.expected.get()).bind(r.rule_version)
                .bind(r.input_version).bind(fingerprint).bind(document).bind(r.as_of.unix_seconds()).bind(r.base_calculation).bind(r.selection.baseline().is_some()).bind(base_members).bind(base_objects).execute(c).await?;
            Ok(())
        })).await?;
        self.build_in(tx, request.id).await
    }

    /// Read bounded progress and an optional compact publication receipt.
    pub async fn build_in(
        &self,
        tx: &mut PgTransaction<'_>,
        id: OperationId,
    ) -> InTransaction<MemberBuild> {
        self.sources.build_in(tx, id).await
    }

    /// Persist a nonempty key prefix. All its objects may have disappeared. Original
    /// page retries compare their canonical input fingerprint before any writes.
    pub async fn append_build_page_in(
        &self,
        tx: &mut PgTransaction<'_>,
        id: OperationId,
        page: &PageInput<'_>,
        selected: Option<&[ObjectRef]>,
    ) -> InTransaction<MemberBuild> {
        input!(self.check_transaction(tx)?);
        let build = input!(self.build_in(tx, id).await?);
        let g = input!(
            db::group(tx, build.request.group, true)
                .await?
                .ok_or(Rejection::NotFound)
        );
        let build = input!(self.build_in(tx, id).await?);
        input!(check_build(&g, &build.request));
        if g.kind != GroupKind::Dynamic {
            return Ok(Err(Rejection::KindMismatch));
        }
        if page.tenant != tx.tenant_id()
            || page.version != build.request.input_version
            || g.rule_version != build.request.rule_version
        {
            return Ok(Err(Rejection::VersionConflict));
        }
        let rule = db::rule(
            tx,
            g.id,
            input!(
                build
                    .request
                    .rule_version
                    .clone()
                    .ok_or(Rejection::KindMismatch)
            ),
        )
        .await?;
        let decisions = if page.objects.is_empty() {
            Vec::new()
        } else {
            input!(
                rule.evaluate_page(page, build.request.as_of)
                    .map_err(crate::store::core_rejection)
            )
            .objects
            .into_iter()
            .map(crate::decisions::evaluated)
            .collect()
        };
        let after = page.after.map(|k| k.id());
        let fingerprint = db::fingerprint(&[
            &input!(crate::codec::encode_page(page).map_err(|_| Rejection::PageBudgetExceeded)),
            &data(serde_json::to_vec(&(after, selected)))?,
        ]);
        self.store_page_in(tx, build, after, selected, &decisions, fingerprint)
            .await
    }
    /// Persist one lifecycle page using the same cursor, recovery and publication as rule builds.
    /// The product supplies fixed-cut decisions; no manual patch may enter this path.
    pub async fn append_system_page_in(
        &self,
        tx: &mut PgTransaction<'_>,
        id: OperationId,
        after: Option<ObjectRef>,
        selected: Option<&[ObjectRef]>,
        decisions: &[crate::DecisionRecord],
    ) -> InTransaction<MemberBuild> {
        input!(self.check_transaction(tx)?);
        let build = input!(self.build_in(tx, id).await?);
        let group = input!(
            db::group(tx, build.request.group, true)
                .await?
                .ok_or(Rejection::NotFound)
        );
        let build = input!(self.build_in(tx, id).await?);
        input!(check_build(&group, &build.request));
        if group.kind != GroupKind::System
            || decisions
                .iter()
                .any(|d| d.origin != crate::DecisionOrigin::System)
        {
            return Ok(Err(Rejection::InvalidInput));
        }
        let bytes = input!(
            serde_json::to_vec(&(after, selected, decisions))
                .map_err(|_| Rejection::PageBudgetExceeded)
        );
        self.store_page_in(tx, build, after, selected, decisions, digest(&bytes))
            .await
    }

    // The cursor and replay fingerprint cover the entire consumed key prefix, including
    // objects that disappeared. Only a present object has decision evidence.
    async fn store_page_in(
        &self,
        tx: &mut PgTransaction<'_>,
        build: MemberBuild,
        after: Option<ObjectRef>,
        selected: Option<&[ObjectRef]>,
        decisions: &[crate::DecisionRecord],
        fingerprint: Vec<u8>,
    ) -> InTransaction<MemberBuild> {
        let id = build.request.id;
        let live: Vec<_> = decisions.iter().map(|d| d.object).collect();
        let keys = selected.unwrap_or(&live);
        if build.request.selection.baseline().is_some() != selected.is_some()
            || keys.is_empty()
            || keys.len() > 1000
            || keys.windows(2).any(|w| w[0] >= w[1])
            || live.windows(2).any(|w| w[0] >= w[1])
            || live.iter().any(|key| keys.binary_search(key).is_err())
            || after.is_some_and(|after| keys[0] <= after)
            || keys
                .iter()
                .any(|key| rss_mdm_group::ObjectKey::new(tx.tenant_id(), *key).is_err())
        {
            return Ok(Err(Rejection::InvalidInput));
        }
        let tenant = tx.tenant_id().to_string();
        let first = keys[0];
        let old = tx.with_connection(move|c|Box::pin(async move {
            sqlx::query_scalar::<_,Vec<u8>>("SELECT fingerprint FROM mdm_group.member_pages WHERE tenant_id=$1::uuid AND run_id=$2::uuid AND (first_kind,first_id)=($3,$4)")
                .bind(tenant).bind(id.to_string()).bind(first.kind()).bind(first.uuid()).fetch_optional(c).await
        })).await?;
        if let Some(old) = old {
            return Ok(if old == fingerprint {
                Ok(build)
            } else {
                Err(Rejection::IdentityConflict)
            });
        }
        if build.input_sealed || build.cursor != after {
            return Ok(Err(Rejection::InvalidInput));
        }
        let mut evidence = Vec::with_capacity(keys.len());
        let mut outcomes = Vec::with_capacity(keys.len());
        let mut iter = decisions.iter().peekable();
        for key in keys {
            let decision = iter.next_if(|d| d.object == *key);
            outcomes.push(decision.map(|d| match d.source_outcome() {
                rss_mdm_group::Outcome::Match => "match",
                rss_mdm_group::Outcome::NoMatch => "no_match",
                rss_mdm_group::Outcome::Unknown(rss_mdm_group::UnknownReason::Conflict) => {
                    "conflict"
                }
                rss_mdm_group::Outcome::Unknown(_) => "missing",
            }));
            evidence.push(decision.map(|d| data(serde_json::to_vec(d))).transpose()?);
        }
        if evidence
            .iter()
            .flatten()
            .any(|bytes| bytes.len() > 1024 * 1024)
            || evidence.iter().flatten().map(Vec::len).sum::<usize>() + 1024 * keys.len()
                > 16 * 1024 * 1024
        {
            return Ok(Err(Rejection::PageBudgetExceeded));
        }
        let hashes: Vec<_> = evidence
            .iter()
            .map(|v| v.as_ref().map(|bytes| digest(bytes)))
            .collect();
        let count = live.len() as i64;
        let mut members = decisions
            .iter()
            .filter(|d| d.decision == crate::DecisionValue::Match)
            .count() as i64;
        let mut objects = count;
        if let Some(previous) = build.request.selection.baseline() {
            let old = crate::history::metadata(
                tx,
                previous,
                None,
                Some(keys.to_vec()),
                keys.len(),
                false,
            )
            .await?;
            objects -= old.len() as i64;
            for row in old {
                members -= i64::from(row.try_get::<bool, _>("matched")?);
            }
        } else if !page_fits(build.objects, live.len()) {
            return Ok(Err(Rejection::CapacityExceeded));
        }
        let tenant = tx.tenant_id().to_string();
        let first = *keys.first().ok_or_else(stored_shape)?;
        let last = *keys.last().ok_or_else(stored_shape)?;
        let kinds = keys.iter().map(|o| o.kind()).collect::<Vec<_>>();
        let uuids = keys.iter().map(|o| o.uuid()).collect::<Vec<_>>();
        tx.with_connection(move |c|Box::pin(async move {
            sqlx::query("INSERT INTO mdm_group.member_rows(tenant_id,run_id,object_kind,object_id,decision,evidence,evidence_digest,group_id,base_calculation) SELECT $1::uuid,$2::uuid,v.*,$8::uuid,$9 FROM unnest($3::smallint[],$4::uuid[],$5::text[],$6::bytea[],$7::bytea[]) v")
                .bind(&tenant).bind(id.to_string()).bind(kinds).bind(uuids).bind(outcomes).bind(evidence).bind(hashes).bind(build.request.group.to_string()).bind(build.request.base_calculation).execute(&mut *c).await?;
            sqlx::query("INSERT INTO mdm_group.member_pages(tenant_id,run_id,first_kind,first_id,last_kind,last_id,fingerprint) VALUES($1::uuid,$2::uuid,$3,$4,$5,$6,$7)")
                .bind(&tenant).bind(id.to_string()).bind(first.kind()).bind(first.uuid()).bind(last.kind()).bind(last.uuid()).bind(fingerprint).execute(&mut *c).await?;
            sqlx::query("UPDATE mdm_group.member_runs SET cursor_kind=$3,cursor=$4,object_count=object_count+$5,member_count=member_count+$6,processed_count=processed_count+$7 WHERE tenant_id=$1::uuid AND id=$2::uuid")
                .bind(tenant).bind(id.to_string()).bind(last.kind()).bind(last.uuid()).bind(objects).bind(members).bind(count).execute(c).await?;
            Ok(())
        })).await?;
        self.build_in(tx, id).await
    }

    /// Advance a static patch by one bounded merge page. Static and dynamic
    /// builds share storage, difference computation, CAS and publication.
    pub async fn advance_static_in(
        &self,
        tx: &mut PgTransaction<'_>,
        id: OperationId,
    ) -> InTransaction<MemberBuild> {
        input!(self.check_transaction(tx)?);
        let build = input!(self.build_in(tx, id).await?);
        let group = input!(
            db::group(tx, build.request.group, true)
                .await?
                .ok_or(Rejection::NotFound)
        );
        let build = input!(self.build_in(tx, id).await?);
        input!(check_build(&group, &build.request));
        let patch = input!(
            build
                .request
                .selection
                .patch()
                .cloned()
                .ok_or(Rejection::KindMismatch)
        );
        if build.input_sealed {
            return Ok(Ok(build));
        }
        let wanted: std::collections::BTreeMap<rss_mdm_agent_wire::DeviceId, bool> = patch
            .remove
            .into_iter()
            .map(|id| (id, false))
            .chain(patch.add.into_iter().map(|id| (id, true)))
            .collect();
        let tenant = tx.tenant_id().to_string();
        let group_id = group.id.to_string();
        let selected: Vec<_> = wanted.keys().map(|id| id.into_uuid()).collect();
        let old=tx.with_connection(move |c|Box::pin(async move {
            sqlx::query("SELECT d,coalesce((SELECT m.added FROM mdm_group.member_changes m JOIN mdm_group.member_runs r ON (r.tenant_id,r.id)=(m.tenant_id,m.run_id) WHERE m.tenant_id=$1::uuid AND m.group_id=$2::uuid AND m.object_kind=0 AND m.object_id=d AND r.phase='published' ORDER BY m.revision DESC LIMIT 1),false) AS present FROM unnest($3::uuid[]) d")
                .bind(tenant).bind(group_id).bind(selected).fetch_all(c).await
        })).await?;
        let mut ids = Vec::new();
        let mut values = Vec::new();
        for row in old {
            let key = rss_mdm_agent_wire::DeviceId::try_from(row.try_get::<uuid::Uuid, _>("d")?)
                .map_err(|_| stored_shape())?;
            let new = *wanted.get(&key).ok_or_else(stored_shape)?;
            if new != row.try_get::<bool, _>("present")? {
                ids.push(key.into_uuid());
                values.push(new);
            }
        }
        let added = values.iter().filter(|v| **v).count();
        let removed = values.len() - added;
        let members = input!(member_count_after_patch(group.member_count, added, removed));
        let tenant = tx.tenant_id().to_string();
        let group_id = group.id.to_string();
        let revision = input!(
            group
                .calculation_revision
                .checked_add(1)
                .ok_or(Rejection::VersionExhausted)
        );
        tx.with_connection(move |c|Box::pin(async move {
            sqlx::query("INSERT INTO mdm_group.member_changes(tenant_id,run_id,object_kind,object_id,group_id,revision,added) SELECT $1::uuid,$2::uuid,0,d,$3::uuid,$4,v FROM unnest($5::uuid[],$6::boolean[]) AS p(d,v)")
                .bind(&tenant).bind(id.to_string()).bind(group_id).bind(revision).bind(ids).bind(values).execute(&mut *c).await?;
            sqlx::query("UPDATE mdm_group.member_runs SET object_count=$3,member_count=$3,processed_count=$3,added=$4,removed=$5,phase='diff' WHERE tenant_id=$1::uuid AND id=$2::uuid AND phase='reading'")
                .bind(tenant).bind(id.to_string()).bind(members as i64).bind(added as i64).bind(removed as i64).execute(c).await?;Ok(())
        })).await?;
        self.build_in(tx, id).await
    }

    /// Seal a host-confirmed complete enumeration. This transition is separate
    /// from pages; an empty page is never used as implicit completeness evidence.
    pub async fn seal_build_in(
        &self,
        tx: &mut PgTransaction<'_>,
        id: OperationId,
        objects: usize,
    ) -> InTransaction<MemberBuild> {
        input!(self.check_transaction(tx)?);
        let build = input!(self.build_in(tx, id).await?);
        let group = input!(
            db::group(tx, build.request.group, true)
                .await?
                .ok_or(Rejection::NotFound)
        );
        let build = input!(self.build_in(tx, id).await?);
        input!(check_build(&group, &build.request));
        if build.input_sealed {
            return Ok(Ok(build));
        }
        if objects != build.processed {
            return Ok(Err(Rejection::IncompleteSnapshot));
        }
        if !build.input_sealed {
            let tenant = tx.tenant_id().to_string();
            tx.with_connection(move |c|Box::pin(async move {
                sqlx::query("UPDATE mdm_group.member_runs SET phase='diff' WHERE tenant_id=$1::uuid AND id=$2::uuid AND phase='reading'")
                    .bind(tenant).bind(id.to_string()).execute(c).await?;Ok(())
            })).await?;
        }
        self.build_in(tx, id).await
    }

    /// Merge at most 1,000 keys from two immutable member sets, persisting their
    /// difference and cursor together. Publication never performs this large work.
    pub async fn advance_difference_in(
        &self,
        tx: &mut PgTransaction<'_>,
        id: OperationId,
    ) -> InTransaction<DifferenceStep> {
        input!(self.check_transaction(tx)?);
        let build = input!(self.build_in(tx, id).await?);
        let group = input!(
            db::group(tx, build.request.group, true)
                .await?
                .ok_or(Rejection::NotFound)
        );
        input!(check_build(&group, &build.request));
        let build = input!(self.build_in(tx, id).await?);
        if build.ready {
            return Ok(Ok(DifferenceStep {
                build,
                devices: vec![],
            }));
        }
        if !build.input_sealed {
            return Ok(Err(Rejection::IncompleteSnapshot));
        }
        let previous = input!(self.current_member_set_in(tx, group.id).await?);
        if let Some(step) = input!(self.static_difference_in(tx, id, &build, previous).await?) {
            return Ok(Ok(step));
        }
        if build.request.selection.patch().is_none() {
            return self.decision_difference_in(tx, &build, previous).await;
        }
        let after = build.difference_cursor;
        let old = if let Some(previous) = previous {
            input!(self.build_members_in(tx, previous, after, 1000).await?)
        } else {
            vec![]
        };
        let new = input!(self.build_members_in(tx, id, after, 1000).await?);
        let mut devices: Vec<_> = old.iter().chain(&new).copied().collect();
        devices.sort_unstable();
        devices.dedup();
        let more = old.len() == 1000 || new.len() == 1000 || devices.len() > 1000;
        devices.truncate(1000);
        let last = devices.last().copied().or(after);
        let tenant = tx.tenant_id().to_string();
        tx.with_connection(move|c|Box::pin(async move {
            sqlx::query("UPDATE mdm_group.member_runs SET diff_cursor_kind=$3,diff_cursor=$4,phase=$5 WHERE tenant_id=$1::uuid AND id=$2::uuid")
                .bind(tenant).bind(id.to_string()).bind(last.map(ObjectRef::kind)).bind(last.map(ObjectRef::uuid)).bind(if more {"diff"} else {"ready"}).execute(c).await?;
            Ok(())
        })).await?;
        let build = input!(self.build_in(tx, id).await?);
        Ok(Ok(DifferenceStep { build, devices }))
    }

    async fn static_difference_in(
        &self,
        tx: &mut PgTransaction<'_>,
        id: OperationId,
        build: &MemberBuild,
        previous: Option<OperationId>,
    ) -> InTransaction<Option<DifferenceStep>> {
        // A static edit already has its complete difference. If the host's
        // immutable input is unchanged, only edited identities need refreshing;
        // prior identity authority remains valid for every unchanged member.
        if build.request.selection.patch().is_some() {
            let same_input = match previous {
                None => true,
                Some(previous) => {
                    input!(self.build_in(tx, previous).await?)
                        .request
                        .input_version
                        == build.request.input_version
                }
            };
            if same_input {
                let tenant = tx.tenant_id().to_string();
                let rows=tx.with_connection(move |c|Box::pin(async move {
                    let rows=sqlx::query("SELECT object_kind,object_id FROM mdm_group.member_changes WHERE tenant_id=$1::uuid AND run_id=$2::uuid ORDER BY object_kind,object_id LIMIT 1000")
                        .bind(&tenant).bind(id.to_string()).fetch_all(&mut *c).await?;
                    let last=rows.last().map(|r|Ok::<_,sqlx::Error>((r.try_get::<i16,_>("object_kind")?,r.try_get::<uuid::Uuid,_>("object_id")?))).transpose()?;
                    sqlx::query("UPDATE mdm_group.member_runs SET phase='ready',diff_cursor_kind=$3,diff_cursor=$4 WHERE tenant_id=$1::uuid AND id=$2::uuid")
                        .bind(tenant).bind(id.to_string()).bind(last.map(|v|v.0)).bind(last.map(|v|v.1)).execute(c).await?;Ok(rows)
                })).await?;
                let devices = rows.iter().map(db::object).collect::<Result<Vec<_>, _>>()?;
                return Ok(Ok(Some(DifferenceStep {
                    build: input!(self.build_in(tx, id).await?),
                    devices,
                })));
            }
        }
        Ok(Ok(None))
    }

    /// Publish only a sealed, fully compared set under group CAS. The host declares
    /// the group Outbox partition and composes reference invalidation, audit and its
    /// input-cut/RSS claim checks in this same transaction.
    pub async fn publish_build_in(
        &self,
        tx: &mut PgTransaction<'_>,
        id: OperationId,
        authority: u64,
    ) -> InTransaction<Receipt> {
        input!(self.check_transaction(tx)?);
        let authority_value =
            input!(i64::try_from(authority).map_err(|_| Rejection::VersionExhausted));
        let build = input!(self.build_in(tx, id).await?);
        let mut group = input!(
            db::group(tx, build.request.group, true)
                .await?
                .ok_or(Rejection::NotFound)
        );
        let build = input!(self.build_in(tx, id).await?);
        if let Some(receipt) = build.receipt {
            if build.published_authority != Some(authority) {
                return Ok(Err(Rejection::IdentityConflict));
            }
            return Ok(Ok(receipt));
        }
        input!(check_build(&group, &build.request));
        if !build.ready || group.rule_version != build.request.rule_version {
            return Ok(Err(Rejection::VersionConflict));
        }
        let tenant = tx.tenant_id().to_string();
        let counts=tx.with_connection(move |c|Box::pin(async move {
            sqlx::query("SELECT added,removed,semantics_changed FROM mdm_group.member_runs WHERE tenant_id=$1::uuid AND id=$2::uuid")
                .bind(tenant).bind(id.to_string()).fetch_one(c).await
        })).await?;
        let added = data(usize::try_from(counts.try_get::<i64, _>("added")?))?;
        let removed = data(usize::try_from(counts.try_get::<i64, _>("removed")?))?;
        group.calculation_revision = input!(
            group
                .calculation_revision
                .checked_add(1)
                .ok_or(Rejection::VersionExhausted)
        );
        if build
            .request
            .selection
            .patch()
            .is_some_and(|p| !p.add.is_empty() || !p.remove.is_empty())
        {
            group.revision = input!(group.revision.next());
        }
        group.member_count = build.members;
        let semantic_changed =
            added != 0 || removed != 0 || counts.try_get::<bool, _>("semantics_changed")?;
        if semantic_changed {
            group.member_version = group.calculation_revision;
        }
        let authority_changed = input!(self.advance_authority_in(tx, group.id, authority).await?);
        let receipt = Receipt {
            operation: id,
            group,
            added,
            removed,
        };
        let change = match (semantic_changed, authority_changed) {
            (true, _) => Some(crate::event::GroupChangeKind::MembersChanged),
            (false, true) => Some(crate::event::GroupChangeKind::AuthorityChanged),
            (false, false) => None,
        };
        if let Some(change) = change {
            self.append(tx, build.request.as_of, change, &receipt)
                .await?;
        }
        db::save_group(tx, &receipt.group, false).await?;
        let tenant = tx.tenant_id().to_string();
        let group = receipt.group.id;
        let document = data(serde_json::to_vec(&receipt))?;
        tx.with_connection(move |c|Box::pin(async move {
            sqlx::query("UPDATE mdm_group.groups SET member_set=$3::uuid WHERE tenant_id=$1::uuid AND id=$2::uuid")
                .bind(&tenant).bind(group.to_string()).bind(id.to_string()).execute(&mut *c).await?;
            sqlx::query("UPDATE mdm_group.member_runs SET phase='published',receipt=$3,authority_version=$4 WHERE tenant_id=$1::uuid AND id=$2::uuid AND phase='ready'")
                .bind(tenant).bind(id.to_string()).bind(document).bind(authority_value).execute(c).await?;Ok(())
        })).await?;
        Ok(Ok(receipt))
    }

    /// Read one page of a sealed build's members. The immutable build identity is
    /// the cursor's version; callers must authorize the owning group on every read.
    pub async fn build_members_in(
        &self,
        tx: &mut PgTransaction<'_>,
        id: OperationId,
        after: Option<rss_mdm_agent_wire::ObjectRef>,
        limit: usize,
    ) -> InTransaction<Vec<rss_mdm_agent_wire::ObjectRef>> {
        self.sources.build_members_in(tx, id, after, limit).await
    }
}

fn page_fits(current: usize, added: usize) -> bool {
    current
        .checked_add(added)
        .is_some_and(|n| i64::try_from(n).is_ok())
}

fn member_count_after_patch(
    current: usize,
    added: usize,
    removed: usize,
) -> std::result::Result<usize, Rejection> {
    current
        .checked_add(added)
        .and_then(|n| n.checked_sub(removed))
        .filter(|n| i64::try_from(*n).is_ok())
        .ok_or(Rejection::CapacityExceeded)
}

#[cfg(test)]
mod capacity_tests {
    use super::*;
    #[test]
    fn member_counts_reject_storage_overflow() {
        assert!(page_fits(1_000_000, 1));
        assert!(!page_fits(usize::MAX, 1));
        assert_eq!(member_count_after_patch(1_000_000, 1, 0), Ok(1_000_001));
        assert_eq!(
            member_count_after_patch(i64::MAX as usize, 1, 0),
            Err(Rejection::CapacityExceeded)
        );
        assert_eq!(
            member_count_after_patch(0, 0, 1),
            Err(Rejection::CapacityExceeded)
        );
        assert_eq!(
            member_count_after_patch(usize::MAX, 1, 1),
            Err(Rejection::CapacityExceeded)
        );
    }
}
