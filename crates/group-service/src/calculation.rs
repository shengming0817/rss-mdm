use super::tasks::TaskInput;
use super::*;
use rss_mdm_group_postgres as g;

struct Reuse {
    automatic: bool,
    covered_inputs: i64,
    published: bool,
    authority: Value,
}

impl Groups {
    pub async fn ensure_group_followup_in(
        &self,
        tx: &mut PgTransaction<'_>,
        task: Uuid,
        candidate: &rss_mdm_inventory::AssetCut,
    ) -> Result<()> {
        let job = self.read_task_in(tx, task).await?.input;
        let TaskInput::Calculation {
            group: id,
            asset_cut,
            covered_inputs,
            ..
        } = job
        else {
            return Ok(());
        };
        let group = checked_input(rss_mdm_group::GroupId::parse(&id.to_string()))?;
        let current = match self.groups.lock_reference_target_in(tx, group).await? {
            Ok(group) => group,
            Err(g::Rejection::NotFound | g::Rejection::Deleted) => return Ok(()),
            Err(_) => return Err(Error::Conflict.into()),
        };
        if self.group_covers_in(tx, &current, &asset_cut).await?
            && !self.inputs_uncovered_in(tx, id, covered_inputs).await?
        {
            return Ok(());
        }
        self.schedule_successor_in(tx, task, &current, candidate)
            .await
    }

    async fn schedule_successor_in(
        &self,
        tx: &mut PgTransaction<'_>,
        task: Uuid,
        current: &g::Group,
        candidate: &rss_mdm_inventory::AssetCut,
    ) -> Result<()> {
        let tenant = tx.tenant_id().to_string();
        let id = stored(Uuid::parse_str(&current.id.to_string()))?;
        let base = current.calculation_revision;
        let rule = current.rule_version.clone();
        let (linked,active):(Option<Uuid>,Option<Uuid>)=tx.with_connection(move |c|Box::pin(async move {
            sqlx::query_as("SELECT j.replacement_task,(SELECT r.id FROM mdm_group.member_runs r
                JOIN mdm_assets.group_tasks work ON (work.tenant_id,work.id)=(r.tenant_id,r.id)
                WHERE r.tenant_id=j.tenant_id AND r.group_id=$3 AND r.id<>j.id AND r.base_calculation=$4
                AND r.rule_version IS NOT DISTINCT FROM $5 AND r.phase IN ('reading','diff','ready')
                AND NOT work.completed AND work.input->>'automatic'='true' ORDER BY r.id LIMIT 1)
                FROM mdm_assets.group_tasks j WHERE j.tenant_id=$1::uuid AND j.id=$2")
                .bind(tenant).bind(task).bind(id).bind(base).bind(rule).fetch_one(c).await
        })).await?;
        if linked.is_some() {
            return Ok(());
        }
        let successor = match active {
            Some(successor) => successor,
            None => {
                self.admit_group_job_in(
                    tx,
                    GroupStart {
                        asset_cut: candidate.clone(),
                        authority: vec![],
                        id,
                        task: Uuid::new_v4(),
                        expected: current.revision.get() as u64,
                        patch: (current.kind == g::GroupKind::Static).then(|| g::MemberPatch {
                            add: vec![],
                            remove: vec![],
                        }),
                        automatic: true,
                        at: checked_input(Timepoint::try_from(
                            self.clock
                                .unix_seconds()
                                .ok_or(Error::Unavailable(Failure::Clock))?,
                        ))?,
                    },
                    false,
                )
                .await?
                .task
            }
        };
        self.replace_task_in(tx, task, successor).await
    }
    pub async fn group_covers_in(
        &self,
        tx: &mut PgTransaction<'_>,
        current: &g::Group,
        asset_cut: &rss_mdm_inventory::AssetCut,
    ) -> Result<bool> {
        let Some(run) = checked(self.groups.current_member_set_in(tx, current.id).await?)? else {
            return Ok(false);
        };
        let built = checked(self.groups.build_in(tx, run).await?)?;
        let dirty = if let Some(snapshot) = object_snapshot(&built.request.input_version)? {
            !self.object_cut_current_in(tx, snapshot.id).await?
        } else {
            let before = input_cut(&built.request.input_version)?.to_json();
            let after = asset_cut.to_json();
            let tenant = tx.tenant_id().to_string();
            let group = current.id.to_string();
            tx.with_connection(move |c|Box::pin(async move {
            sqlx::query_scalar("WITH asset_cut_2 AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($2)),asset_cut_3 AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($3)) SELECT EXISTS(SELECT FROM mdm.asset_changes a WHERE a.tenant_id=$1::uuid AND NOT coalesce((SELECT mdm.asset_context_contains(epoch,visibility,ancestors,a.source_epoch,a.writer_xid) FROM asset_cut_2),false) AND coalesce((SELECT mdm.asset_context_contains(epoch,visibility,ancestors,a.source_epoch,a.writer_xid) FROM asset_cut_3),false) AND (a.kind IN('device','source','credential') OR EXISTS(SELECT FROM mdm_assets.group_fields f WHERE f.tenant_id=a.tenant_id AND f.group_id=$4::uuid AND f.field=ANY(a.fields))))")
                .bind(tenant).bind(before).bind(after).bind(group).fetch_one(c).await
        })).await?
        };
        for source in &built.request.sources {
            if !self.source_current_in(tx, source).await? {
                return Ok(false);
            }
            let current = group_checked(self.groups.capture_source_in(tx, source.group).await?)?;
            if current.coordinates.member_version != source.coordinates.member_version
                || current.coordinates.authority_version != source.coordinates.authority_version
                || current.coordinates.definition_version != source.coordinates.definition_version
            {
                return Ok(false);
            }
        }
        Ok(!dirty && built.request.rule_version == current.rule_version)
    }

    pub async fn start_group_job_in(
        &self,
        tx: &mut PgTransaction<'_>,
        start: GroupStart,
    ) -> Result<crate::tasks::JobAccepted> {
        self.admit_group_job_in(tx, start, true).await
    }
    async fn admit_group_job_in(
        &self,
        tx: &mut PgTransaction<'_>,
        start: GroupStart,
        reuse_published: bool,
    ) -> Result<crate::tasks::JobAccepted> {
        let GroupStart {
            mut asset_cut,
            authority,
            id,
            task,
            expected,
            patch,
            automatic,
            at,
        } = start;
        let group = checked_input(rss_mdm_group::GroupId::parse(&id.to_string()))?;
        let current = self.lock_calculation_sources_in(tx, group).await?;
        if current.revision.get() as u64 != expected {
            return Err(Error::Conflict.into());
        }
        let tenant = tx.tenant_id();
        let sources = self
            .group_sources_in(tx, group, current.rule_version.as_deref())
            .await?;
        let previous = match checked(self.groups.current_member_set_in(tx, group).await?)? {
            Some(run) => Some(checked(self.groups.build_in(tx, run).await?)?),
            None => None,
        };
        let roots: Vec<String> = tx.with_connection(move |c| Box::pin(async move {
            sqlx::query_scalar("SELECT field FROM mdm_assets.group_fields WHERE tenant_id=$1::uuid AND group_id=$2 ORDER BY field")
                .bind(tenant.to_string()).bind(id).fetch_all(c).await
        })).await?;
        let time_dependent = roots.iter().any(|s| {
            assets::FieldKey::parse(s)
                .ok()
                .is_some_and(|k| rss_mdm_inventory::personnel::attribute(k).is_some())
        });
        let associated = current.asset_context == rss_mdm_group::AssetContext::AssociatedDevice;
        let full_reason = match previous.as_ref() {
            _ if !automatic => Some(g::FullReason::Requested),
            None => Some(g::FullReason::Initial),
            Some(old) if old.request.rule_version != current.rule_version => {
                Some(g::FullReason::RuleChanged)
            }
            Some(old) if old.request.sources != sources || (!associated && !sources.is_empty()) => {
                Some(g::FullReason::GroupSources)
            }
            Some(_) => None,
        };
        let snapshot = if associated {
            let prior = if full_reason.is_none() {
                previous
                    .as_ref()
                    .map(|b| object_snapshot(&b.request.input_version))
                    .transpose()?
                    .flatten()
                    .map(|s| s.id)
            } else {
                None
            };
            let reader = self.objects.clone();
            let cut = tx
                .with_connection(move |c| {
                    Box::pin(async move { reader.capture(c, tenant, prior).await })
                })
                .await?;
            asset_cut = cut.asset_cut.clone();
            Some(cut)
        } else {
            None
        };
        let selection = if let Some(patch) = patch {
            g::BuildSelection::Static(patch)
        } else if let Some(reason) = full_reason {
            g::BuildSelection::Full(reason)
        } else {
            let old = previous.as_ref().ok_or(Error::Conflict)?;
            let from = input_cut(&old.request.input_version)?;
            let reader = self.asset_reader();
            if !reader.covers_cut_in(tx, &from, &asset_cut).await? {
                g::BuildSelection::Full(g::FullReason::NonMonotonicCut)
            } else if reader
                .catalog_changed_in(tx, &from, &asset_cut, &roots)
                .await?
            {
                g::BuildSelection::Full(g::FullReason::CatalogChanged)
            } else if time_dependent
                && at != old.request.as_of
                && reader
                    .personnel_expiry_in(
                        tx,
                        &asset_cut,
                        &roots,
                        old.request.as_of.unix_seconds(),
                        at.unix_seconds(),
                    )
                    .await?
            {
                g::BuildSelection::Full(g::FullReason::EvaluationTime)
            } else {
                g::BuildSelection::Delta {
                    baseline: old.request.id,
                    roots,
                }
            }
        };
        let input_version = match &snapshot {
            Some(snapshot) => snapshot.group_input(),
            None => asset_cut.input_version(),
        };
        let covered_inputs = self
            .covered_inputs_in(tx, id, &asset_cut, snapshot.as_ref().map(|s| s.id))
            .await?;
        let reusable_authority = checked_input(serde_json::to_value(&authority))?;
        let job = TaskInput::Calculation {
            covered_inputs,
            authority,
            group: id,
            base_revision: current.revision.get(),
            asset_cut,
            automatic,
        };
        if selection.patch().is_none()
            && let Some(existing) = self
                .reusable_group_job_in(
                    tx,
                    &current,
                    &input_version,
                    &sources,
                    time_dependent.then_some(at.unix_seconds()),
                    Reuse {
                        automatic,
                        covered_inputs,
                        published: reuse_published,
                        authority: reusable_authority,
                    },
                )
                .await?
        {
            return Ok(tasks::accepted(tx.tenant_id(), existing, &job));
        }
        let request = g::BuildRequest {
            sources,
            id: checked_input(rss_mdm_group::OperationId::parse(&task.to_string()))?,
            group,
            expected: current.revision,
            base_calculation: current.calculation_revision,
            selection,
            rule_version: current.rule_version,
            input_version,
            as_of: at,
        };
        checked(self.groups.begin_build_in(tx, &request).await?)?;
        self.enqueue_task_in(tx, task, &job).await
    }

    async fn reusable_group_job_in(
        &self,
        tx: &mut PgTransaction<'_>,
        current: &g::Group,
        input_version: &str,
        sources: &[rss_mdm_group::GroupSource],
        as_of: Option<i64>,
        reuse: Reuse,
    ) -> Result<Option<Uuid>> {
        let tenant = tx.tenant_id().to_string();
        let id = current.id.to_string();
        let rule = current.rule_version.clone();
        let version = input_version.to_owned();
        let frozen = checked_input(serde_json::to_value(sources))?;
        let calculation = current.calculation_revision;
        let result=tx.with_connection(move|c|Box::pin(async move {
            sqlx::query_scalar::<_,Uuid>("SELECT j.id FROM mdm_assets.group_tasks j JOIN mdm_group.member_runs b ON(b.tenant_id,b.id)=(j.tenant_id,j.id) JOIN mdm_group.groups g ON(g.tenant_id,g.id)=(b.tenant_id,b.group_id) WHERE j.tenant_id=$1::uuid AND b.group_id=$2::uuid AND b.rule_version IS NOT DISTINCT FROM $3 AND b.input_version=$4 AND convert_from(b.input,'UTF8')::jsonb->'sources'=$6::jsonb AND ($7::bigint IS NULL OR b.as_of=$7) AND j.kind='group' AND j.failure IS NULL AND (j.input->>'covered_inputs')::bigint=$9
                AND j.input->'authority'=$10::jsonb
                AND (($8 AND ((b.base_calculation=$5 AND b.phase IN ('reading','diff','ready')) OR ($11 AND g.member_set=b.id))) OR (NOT $8 AND NOT j.completed AND b.base_calculation=$5 AND b.phase IN ('reading','diff','ready') AND convert_from(b.input,'UTF8')::jsonb#>>'{selection,full}'='requested')) ORDER BY j.completed DESC,j.id LIMIT 1").bind(tenant).bind(id).bind(rule).bind(version).bind(calculation).bind(frozen).bind(as_of).bind(reuse.automatic).bind(reuse.covered_inputs).bind(reuse.authority).bind(reuse.published).fetch_optional(c).await
        })).await?;
        Ok(result)
    }
    /// Reconstruct the same bounded candidate window on every retry. Its width is
    /// independent of the evaluator's adaptive page/array budgets.
    async fn changed_keys_in(
        &self,
        tx: &mut PgTransaction<'_>,
        build: &g::MemberBuild,
    ) -> Result<(Option<Vec<rss_mdm_agent_wire::ObjectRef>>, bool)> {
        use rss_mdm_agent_wire::ObjectRef;
        let g::BuildSelection::Delta { baseline, .. } = &build.request.selection else {
            return Ok((None, false));
        };
        let old = checked(self.groups.build_in(tx, *baseline).await?)?;
        let after = build.cursor;
        const WIDTH: usize = 1000;
        let mut keys = match object_snapshot(&build.request.input_version)? {
            Some(to) => {
                let from = object_snapshot(&old.request.input_version)?.ok_or(Error::Conflict)?;
                let tenant = tx.tenant_id();
                let reader = self.objects.clone();
                tx.with_connection(move |c| {
                    Box::pin(async move {
                        reader
                            .changed_page(c, tenant, from.id, to.id, after, WIDTH + 1)
                            .await
                    })
                })
                .await?
            }
            None => {
                let task = stored(Uuid::parse_str(&build.request.id.to_string()))?;
                let tenant = tx.tenant_id().to_string();
                let after = after
                    .map(crate::input::endpoint)
                    .transpose()?
                    .map(|d| d.into_uuid());
                tx.with_connection(move |c|Box::pin(async move {
                    sqlx::query_scalar::<_,Uuid>("SELECT device FROM mdm_assets.group_changed_devices WHERE tenant_id=$1::uuid AND task=$2 AND ($3::uuid IS NULL OR device>$3) ORDER BY device LIMIT $4")
                        .bind(tenant).bind(task).bind(after).bind(WIDTH as i64+1).fetch_all(c).await
                })).await?.into_iter().map(|id|checked_input(rss_mdm_agent_wire::DeviceId::parse(&id.to_string())).map(ObjectRef::Endpoint)).collect::<Result<Vec<_>>>()?
            }
        };
        let more = keys.len() > WIDTH;
        keys.truncate(WIDTH);
        Ok((Some(keys), more))
    }

    async fn append_group_input_in(
        &self,
        tx: &mut PgTransaction<'_>,
        operation: rss_mdm_group::OperationId,
        build: &g::MemberBuild,
        asset_cut: &rss_mdm_inventory::AssetCut,
    ) -> Result<()> {
        let current = group_checked(
            self.groups
                .lock_reference_target_in(tx, build.request.group)
                .await?,
        )?;
        let (changed, more_changes) = self.changed_keys_in(tx, build).await?;
        let selected = changed.as_deref();
        if selected == Some(&[]) {
            group_checked(
                self.groups
                    .seal_build_in(tx, operation, build.processed)
                    .await?,
            )?;
            return Ok(());
        }
        if let Some(selector) = current.system_selector {
            let tenant = tx.tenant_id().to_string();
            let after = build.cursor.map(crate::input::endpoint).transpose()?;
            let selected_devices = selected
                .map(|keys| {
                    keys.iter()
                        .copied()
                        .map(crate::input::endpoint)
                        .collect::<Result<Vec<_>>>()
                })
                .transpose()?;
            let rows = tx
                .with_connection_context(&mut (asset_cut,), move |(asset_cut,), c| {
                    Box::pin(async move {
                        Ok(
                            rss_mdm_registration_service::device::endpoints::lifecycle_page_at(
                                rss_mdm_install_support::StorageProfile::Mdm,
                                c,
                                &tenant,
                                asset_cut,
                                after,
                                selected_devices,
                                1000,
                            )
                            .await,
                        )
                    })
                })
                .await?
                .map_err(|_| Error::Unavailable(Failure::GroupStorage))?;
            let total = build.processed + rows.len();
            let decisions = rows
                .iter()
                .map(|row| {
                    let decision = if !row.managed {
                        g::DecisionValue::NoMatch
                    } else if selector == g::SystemSelector::AllActive {
                        g::DecisionValue::Match
                    } else if row.platform_conflict {
                        g::DecisionValue::Conflict
                    } else if row.platform.is_none() {
                        g::DecisionValue::Missing
                    } else if matches!(
                        (selector, row.platform),
                        (
                            g::SystemSelector::Windows,
                            Some(rss_mdm_agent_wire::runtime::TaskPlatform::Windows)
                        ) | (
                            g::SystemSelector::Macos,
                            Some(rss_mdm_agent_wire::runtime::TaskPlatform::Macos)
                        )
                    ) {
                        g::DecisionValue::Match
                    } else {
                        g::DecisionValue::NoMatch
                    };
                    g::DecisionRecord {
                        object: rss_mdm_agent_wire::ObjectRef::Endpoint(row.device),
                        origin: g::DecisionOrigin::System,
                        decision: if matches!(
                            decision,
                            g::DecisionValue::Conflict | g::DecisionValue::Missing
                        ) {
                            g::DecisionValue::Unknown
                        } else {
                            decision
                        },
                        explanations: vec![g::PredicateDecision {
                            context: "lifecycle".into(),
                            path: vec![],
                            outcome: decision,
                        }],
                        provenance: vec![],
                    }
                })
                .collect::<Vec<_>>();
            if !decisions.is_empty() || selected.is_some() {
                group_checked(
                    self.groups
                        .append_system_page_in(tx, operation, build.cursor, selected, &decisions)
                        .await?,
                )?;
            }
            if !more_changes && (selected.is_some() || rows.len() < 1000) {
                group_checked(self.groups.seal_build_in(tx, operation, total).await?)?;
            }
            return Ok(());
        }
        if build.request.selection.patch().is_some() {
            group_checked(self.groups.advance_static_in(tx, operation).await?)?;
        } else {
            let version = build
                .request
                .rule_version
                .as_deref()
                .ok_or(Error::Unavailable(Failure::Runtime))?;
            let rule = group_checked(
                self.groups
                    .rule_in(tx, build.request.group, version)
                    .await?,
            )?
            .ok_or(Error::Unavailable(Failure::Runtime))?;
            let condition =
                crate::condition_in(tx, tx.tenant_id(), build.request.group, version, &rule)
                    .await?;
            let snapshot = object_snapshot(&build.request.input_version)?;
            let task = stored(Uuid::parse_str(&operation.to_string()))?;
            let after = build
                .cursor
                .as_ref()
                .map(|s| stored(rss_mdm_group::ObjectKey::new(tx.tenant_id(), *s)))
                .transpose()?;
            let (cap, mut progress) = self.evaluation(tx, task).await?;
            let resumed = progress.is_some();
            let mut limit = if resumed {
                1
            } else {
                cap.unwrap_or(if snapshot.is_some() { 250 } else { 1000 })
            };
            let initial = limit;
            let authorization = assets::ReadScope::all();
            let frozen = self
                .asset_reader()
                .at_in(tx, asset_cut, &authorization)
                .await?;
            let mut pages =
                self.condition_pages(&frozen, snapshot.as_ref(), selected, &condition, &rule)?;
            loop {
                let page = pages
                    .read_in(
                        tx,
                        build.cursor,
                        limit,
                        build.request.as_of.unix_seconds(),
                        progress.take(),
                    )
                    .await;
                let page = match page {
                    Err(Fault::Request(Error::Unavailable(
                        Failure::AssetBytesLimit | Failure::AssetSourceLimit,
                    ))) if limit > 1 => {
                        limit = (limit / 2).max(1);
                        continue;
                    }
                    result => result?,
                };
                let mut data = match page.evaluation {
                    assets::evaluation::EvaluationStep::Pending(progress) => {
                        if limit < initial {
                            self.save_page_limit(tx, task, limit).await?;
                        }
                        self.save_evaluation(tx, task, &progress).await?;
                        return Ok(());
                    }
                    assets::evaluation::EvaluationStep::Ready(facts) => facts,
                };
                match self
                    .fill_group_sources_in(tx, &build.request.sources, &mut data.objects)
                    .await
                {
                    Err(Fault::Request(Error::Unavailable(Failure::AssetBytesLimit)))
                        if limit > 1 =>
                    {
                        limit = (limit / 2).max(1);
                        continue;
                    }
                    result => result?,
                }
                // A short fact page may stop before the end of the selected window.
                // Only absent keys through the last returned live key are proven consumed.
                let consumed = if let Some(keys) = selected
                    && page.more
                {
                    let last = data.objects.last().ok_or(Error::Conflict)?.key.id();
                    Some(&keys[..keys.partition_point(|k| *k <= last)])
                } else {
                    selected
                };
                if !data.objects.is_empty() || consumed.is_some() {
                    let page_input = rss_mdm_group::PageInput {
                        tenant: tx.tenant_id(),
                        id: if snapshot.is_some() {
                            "objects"
                        } else {
                            "assets"
                        },
                        version: &build.request.input_version,
                        dictionary_version: rss_mdm_inventory::DICTIONARY,
                        coverage: &data.coverage,
                        objects: &data.objects,
                        after: after.as_ref(),
                    };
                    match self
                        .groups
                        .append_build_page_in(tx, operation, &page_input, consumed)
                        .await?
                    {
                        Err(g::Rejection::PageBudgetExceeded) if limit > 1 => {
                            limit = (limit / 2).max(1);
                            continue;
                        }
                        result => {
                            group_checked(result)?;
                        }
                    }
                }
                if resumed {
                    self.clear_evaluation(tx, task).await?;
                }
                if limit < initial {
                    self.save_page_limit(tx, task, limit).await?;
                }
                if !page.more && !more_changes {
                    let total = build
                        .processed
                        .checked_add(page.count)
                        .filter(|n| i64::try_from(*n).is_ok())
                        .ok_or(Error::Unavailable(Failure::AssetObjectLimit))?;
                    group_checked(self.groups.seal_build_in(tx, operation, total).await?)?;
                }
                break;
            }
        }
        Ok(())
    }

    async fn advance_group_difference_in(
        &self,
        tx: &mut PgTransaction<'_>,
        operation: rss_mdm_group::OperationId,
    ) -> Result<()> {
        checked(self.groups.advance_difference_in(tx, operation).await?)?;
        Ok(())
    }
    pub async fn advance_group_job_in(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        tx: &mut PgTransaction<'_>,
        task: Uuid,
        job: &TaskInput,
        cursor: Option<Uuid>,
        candidate: &rss_mdm_inventory::AssetCut,
    ) -> Result<()> {
        let TaskInput::Calculation {
            group: id,
            asset_cut,
            ..
        } = job
        else {
            return Err(Error::Unavailable(Failure::GroupStorage).into());
        };
        let id = *id;
        let operation = checked_input(rss_mdm_group::OperationId::parse(&task.to_string()))?;
        let build = checked(self.groups.build_in(tx, operation).await?)?;
        if build.receipt.is_some() {
            return self
                .propagate_group_in(binding, tx, task, id, cursor, candidate)
                .await;
        }
        self.lock_frozen_sources_in(tx, &build.request).await?;
        for source in &build.request.sources {
            if !self.source_ready_in(tx, source).await? {
                return Ok(());
            }
        }
        if !build.input_sealed {
            if !self.stage_endpoint_changes_in(tx, task, &build).await? {
                return Ok(());
            }
            self.append_group_input_in(tx, operation, &build, asset_cut)
                .await?;
            if matches!(build.request.selection, g::BuildSelection::Delta { .. })
                && object_snapshot(&build.request.input_version)?.is_none()
            {
                self.discard_consumed_keys_in(tx, task).await?;
            }
            return Ok(());
        }
        if !build.ready {
            return self.advance_group_difference_in(tx, operation).await;
        }
        self.publish_group_job_in(binding, tx, task, job, &build, candidate)
            .await
    }
    async fn publish_group_job_in(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        tx: &mut PgTransaction<'_>,
        task: Uuid,
        job: &TaskInput,
        build: &g::MemberBuild,
        candidate: &rss_mdm_inventory::AssetCut,
    ) -> Result<()> {
        let TaskInput::Calculation {
            group: id,
            asset_cut,
            covered_inputs,
            ..
        } = job
        else {
            return Err(Error::Malformed.into());
        };
        let id = *id;
        let operation = checked_input(rss_mdm_group::OperationId::parse(&task.to_string()))?;
        // The immutable old input remains historical evidence. Newer input cannot
        // be acknowledged by publishing this old result under its former asset_cut.
        let tenant = tx.tenant_id().to_string();
        let frozen_cut = asset_cut.to_json();
        let mut dirty = if let Some(snapshot) = object_snapshot(&build.request.input_version)? {
            !self.object_cut_current_in(tx, snapshot.id).await?
        } else {
            tx.with_connection(move |c|Box::pin(async move {
            sqlx::query_scalar("WITH asset_cut_2 AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($2)) SELECT EXISTS(SELECT FROM mdm.asset_changes a WHERE a.tenant_id=$1::uuid AND NOT coalesce((SELECT mdm.asset_context_contains(epoch,visibility,ancestors,a.source_epoch,a.writer_xid) FROM asset_cut_2),false) AND (a.kind IN('device','source','credential') OR EXISTS(SELECT FROM mdm_assets.group_fields f WHERE f.tenant_id=a.tenant_id AND f.group_id=$3 AND f.field=ANY(a.fields))))")
                .bind(tenant).bind(frozen_cut).bind(id).fetch_one(c).await
        })).await?
        };
        for source in &build.request.sources {
            if !self.source_current_in(tx, source).await? {
                return Err(Error::Conflict.into());
            }
            let current = self
                .capture_group_source_in(
                    tx,
                    checked_input(Uuid::parse_str(&source.group.to_string()))?,
                )
                .await?;
            dirty |= current.coordinates.member_version != source.coordinates.member_version
                || current.coordinates.authority_version != source.coordinates.authority_version;
        }
        let previous = checked(
            self.groups
                .current_member_set_in(tx, build.request.group)
                .await?,
        )?;
        let previous = match previous {
            Some(id) => Some(checked(self.groups.build_in(tx, id).await?)?),
            None => None,
        };
        // A concurrent publication supersedes this build before it can use the
        // newer result as the lower bound of an older Device change window.
        let current =
            checked(self.groups.get_in(tx, build.request.group).await?)?.ok_or(Error::Conflict)?;
        if current.calculation_revision != build.request.base_calculation
            || current.rule_version != build.request.rule_version
        {
            return Err(Error::Conflict.into());
        }
        let definition_changed = previous
            .as_ref()
            .is_none_or(|b| b.request.rule_version != build.request.rule_version);
        let previous_cut = previous
            .as_ref()
            .map(|b| input_cut(&b.request.input_version).map(|c| c.to_json()))
            .transpose()?;
        let tenant = tx.tenant_id().to_string();
        let next_cut = asset_cut.to_json();
        let identity_changed:bool=tx.with_connection(move|c|Box::pin(async move {
            sqlx::query_scalar("WITH asset_cut_2 AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($2)),asset_cut_3 AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($3)) SELECT EXISTS(SELECT FROM mdm.asset_changes WHERE tenant_id=$1::uuid AND kind IN('device','source','credential') AND coalesce((SELECT mdm.asset_context_contains(epoch,visibility,ancestors,source_epoch,writer_xid) FROM asset_cut_3),false) AND NOT coalesce((SELECT mdm.asset_context_contains(epoch,visibility,ancestors,source_epoch,writer_xid) FROM asset_cut_2),false))")
                .bind(tenant).bind(previous_cut).bind(next_cut).fetch_one(c).await
        })).await?;
        let old = group_checked(
            self.groups
                .capture_source_in(
                    tx,
                    checked_input(rss_mdm_group::GroupId::parse(&id.to_string()))?,
                )
                .await?,
        )?
        .coordinates
        .authority_version;
        let evidence_changed = if let Some(to) = object_snapshot(&build.request.input_version)? {
            if let Some(prior) = previous {
                let from = object_snapshot(&prior.request.input_version)?.ok_or(Error::Conflict)?;
                let tenant = tx.tenant_id();
                let reader = self.objects.clone();
                tx.with_connection(move |c| {
                    Box::pin(async move {
                        Ok(!reader
                            .changed_page(c, tenant, from.id, to.id, None, 1)
                            .await?
                            .is_empty())
                    })
                })
                .await?
            } else {
                true
            }
        } else {
            false
        };
        let authority = if evidence_changed || identity_changed {
            old.checked_add(1).ok_or(Error::Conflict)?
        } else {
            old
        };
        let receipt = checked(
            self.groups
                .publish_build_in(tx, operation, authority)
                .await?,
        )?;
        let changed = receipt.group.member_version > build.request.base_calculation
            || authority > old
            || definition_changed;
        if changed {
            rss_mdm_compliance_postgres::group_changed_in(tx, id, &self.reconcile_messaging)
                .await?;
        }
        dirty |= self.inputs_uncovered_in(tx, id, *covered_inputs).await?;
        if dirty {
            self.schedule_successor_in(tx, task, &receipt.group, candidate)
                .await?;
        }
        if !changed {
            self.finish_task_in(binding, tx, task, None).await?;
        }
        Ok(())
    }

    async fn propagate_group_in(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        tx: &mut PgTransaction<'_>,
        task: Uuid,
        group: Uuid,
        after: Option<Uuid>,
        candidate: &rss_mdm_inventory::AssetCut,
    ) -> Result<()> {
        let tenant = tx.tenant_id().to_string();
        let rows: Vec<Uuid> = tx.with_connection(move |c| Box::pin(async move {
            sqlx::query_scalar("SELECT g.id FROM mdm_group.groups g JOIN mdm_group.rules s ON(s.tenant_id,s.group_id,s.version)=(g.tenant_id,g.id,g.rule_version) WHERE g.tenant_id=$1::uuid AND NOT g.deleted AND s.group_ids @> ARRAY[$2::uuid] AND ($3::uuid IS NULL OR g.id>$3) ORDER BY g.id LIMIT 65")
                .bind(tenant).bind(group).bind(after).fetch_all(c).await
        })).await?;
        for id in rows.iter().take(64) {
            let gid = checked_input(rss_mdm_group::GroupId::parse(&id.to_string()))?;
            self.dispatch_group_in(tx, gid, candidate, false).await?;
        }
        if rows.len() <= 64 {
            self.ensure_group_followup_in(tx, task, candidate).await?;
            return self.finish_task_in(binding, tx, task, None).await;
        }
        let tenant = tx.tenant_id().to_string();
        let cursor = rows[63];
        tx.with_connection(move |c|Box::pin(async move {
            sqlx::query("UPDATE mdm_assets.group_tasks SET cursor=$3 WHERE tenant_id=$1::uuid AND id=$2::uuid")
                .bind(tenant).bind(task.to_string()).bind(cursor).execute(c).await?;Ok(())
        })).await?;
        Ok(())
    }
}

pub(crate) fn object_snapshot(
    version: &str,
) -> Result<Option<rss_mdm_inventory_service::objects::ObjectSnapshot>> {
    group_checked(rss_mdm_inventory_service::objects::ObjectSnapshot::from_group_input(version))
}

pub(crate) fn input_cut(version: &str) -> Result<rss_mdm_inventory::AssetCut> {
    if let Some(snapshot) = object_snapshot(version)? {
        return Ok(snapshot.asset_cut);
    }
    stored(rss_mdm_inventory::AssetCut::from_input_version(version))
}
