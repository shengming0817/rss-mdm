use super::*;
use rss_mdm_compliance::{
    Applicability, Decision, Explanation, FactReference, FieldEvidence, GroupEvidence, Outcome,
    SourceReference,
};
use rss_mdm_group_postgres as group;
use std::collections::BTreeMap;
impl Compliance {
    pub(crate) async fn capture(
        &self,
        tx: &mut PgTransaction<'_>,
        r: &Rule,
        candidate: &rss_mdm_inventory::AssetCut,
    ) -> Result<Input> {
        let definition = r.definition.clone();
        let ids = definition.groups();
        let captured = checked(self.groups.capture_references_in(tx, &ids).await?)?;
        let mut groups = Vec::with_capacity(captured.len());
        let mut expected = Vec::with_capacity(captured.len());
        for reference in captured {
            let group = reference.group;
            if group.asset_context != rss_mdm_group::AssetContext::Endpoint {
                return Err(Error::Malformed.into());
            }
            let id = stored(Uuid::parse_str(&group.id.to_string()))?;
            let mut input = GroupInput {
                id,
                revision: reference.revision,
                member_version: group.member_version,
                member_set: None,
                asset_cut: None,
                ready: group.kind == group::GroupKind::Static,
            };
            if let Some(build) = reference.build {
                let receipt = build
                    .receipt
                    .ok_or(Error::Unavailable(Failure::ComplianceStorage))?;
                if build.request.group != group.id
                    || receipt.group.id != group.id
                    || receipt.group.member_version != group.member_version
                {
                    return Err(Error::Unavailable(Failure::ComplianceStorage).into());
                }
                input.member_set = Some(stored(Uuid::parse_str(&build.request.id.to_string()))?);
                input.ready = build.request.rule_version == group.rule_version;
                if group.kind != group::GroupKind::Static {
                    input.asset_cut = Some(
                        rss_mdm_inventory::AssetCut::from_input_version(
                            &build.request.input_version,
                        )
                        .map_err(|_| Error::Unavailable(Failure::ComplianceStorage))?,
                    );
                }
            }
            expected.push(group::sources::CurrentMembership {
                id,
                revision: input.revision,
                member_version: input.member_version,
                member_set: input.member_set,
            });
            groups.push(input);
        }
        if !groups.is_empty() {
            let current = checked(self.groups.current_memberships_in(tx, &expected).await?)?;
            let dirty = self.dirty_group_inputs(tx, &groups).await?;
            for (g, coordinate) in groups.iter_mut().zip(expected) {
                g.ready &=
                    current.iter().any(|s| s.membership == coordinate) && !dirty.contains(&g.id);
            }
        }
        Ok(Input {
            rule: r.id,
            revision: r.revision,
            definition,
            asset_cut: candidate.clone(),
            evaluated_at: self
                .clock
                .unix_seconds()
                .ok_or(Error::Unavailable(Failure::Clock))?,
            groups,
        })
    }
    pub(crate) async fn enqueue(
        &self,
        tx: &mut PgTransaction<'_>,
        r: &Rule,
        candidate: &rss_mdm_inventory::AssetCut,
    ) -> Result<Uuid> {
        let input = self.capture(tx, r, candidate).await?;
        self.enqueue_captured(tx, &input).await
    }
    pub(super) async fn enqueue_captured(
        &self,
        tx: &mut PgTransaction<'_>,
        input: &Input,
    ) -> Result<Uuid> {
        let task = Uuid::new_v4();
        let t = tx.tenant_id();
        let id = input.rule;
        let revision = input.revision;
        self.enqueue_task_in(tx, task, input).await?;
        if !tx
            .with_connection(move |c| {
                Box::pin(async move { pg::desired(c, t, id, revision, task).await })
            })
            .await?
        {
            return Err(Error::Conflict.into());
        }
        Ok(task)
    }
    pub(crate) async fn fresh(
        &self,
        tx: &mut PgTransaction<'_>,
        r: &Rule,
        input: &Input,
    ) -> Result<bool> {
        if !r.enabled || r.id != input.rule || r.revision != input.revision {
            return Ok(false);
        }
        Ok(self
            .inputs_current(tx, std::slice::from_ref(input))
            .await?
            .contains(&r.id))
    }
    pub async fn advance(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        tx: &mut PgTransaction<'_>,
        task: Uuid,
        input: &Input,
        cursor: Option<rss_mdm_agent_wire::DeviceId>,
        candidate: &rss_mdm_inventory::AssetCut,
    ) -> Result<()> {
        let tenant = tx.tenant_id();
        let id = input.rule;
        self.lock_rule(tx, id).await?;
        let r = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    pg::retained_rule::<rss_mdm_inventory_service::assets::InventoryCondition>(
                        c, tenant, id,
                    )
                    .await
                })
            })
            .await?
            .ok_or(Error::NotFound)?;
        if r.desired != Some(task) || !self.fresh(tx, &r, input).await? {
            return self.supersede(binding, tx, task, &r, candidate).await;
        }
        let frozen = self
            .asset_reader
            .at_in(
                tx,
                &input.asset_cut,
                &rss_mdm_inventory_service::assets::ReadScope::all(),
            )
            .await?;
        let rule = rss_mdm_inventory_service::assets::rule(
            tx.tenant_id(),
            input.rule,
            &input.definition.criteria.criteria,
            frozen.catalog(),
        )?;
        let selection = input.definition.criteria.selection();
        let (cap, mut progress) = self.evaluation(tx, task).await?;
        let resumed = progress.is_some();
        let mut limit = if resumed {
            1
        } else {
            cap.unwrap_or(pg::RESULT_PAGE_SIZE)
        };
        let initial = limit;
        let id = task.to_string();
        let version = input.asset_cut.input_version();
        let after = cursor
            .as_ref()
            .map(|s| {
                stored(rss_mdm_group::ObjectKey::new(
                    tx.tenant_id(),
                    rss_mdm_agent_wire::ObjectRef::Endpoint(*s),
                ))
            })
            .transpose()?;
        let mut pages = frozen.pages(
            rss_mdm_inventory_service::assets::planning::PageSource::Endpoints,
            Some((&rule, selection)),
        )?;
        let (page, evaluated) = loop {
            let mut page = match pages
                .page_in(
                    tx,
                    cursor.map(rss_mdm_agent_wire::ObjectRef::Endpoint),
                    limit,
                )
                .await
            {
                Err(rss_mdm_inventory_service::transaction::Fault::Request(
                    rss_mdm_inventory_service::Error::Unavailable(
                        rss_mdm_inventory_service::Failure::AssetBytesLimit
                        | rss_mdm_inventory_service::Failure::AssetSourceLimit,
                    ),
                )) if limit > 1 => {
                    limit = (limit / 2).max(1);
                    continue;
                }
                result => result?,
            };
            let facts = match page
                .condition_inputs_in(tx, progress.take(), input.evaluated_at, selection, &rule)
                .await
            {
                Err(rss_mdm_inventory_service::transaction::Fault::Request(
                    rss_mdm_inventory_service::Error::Unavailable(
                        rss_mdm_inventory_service::Failure::AssetBytesLimit
                        | rss_mdm_inventory_service::Failure::AssetSourceLimit,
                    ),
                )) if limit > 1 => {
                    limit = (limit / 2).max(1);
                    continue;
                }
                result => result?,
            };
            let facts = match facts {
                rss_mdm_inventory_service::assets::evaluation::EvaluationStep::Pending(delta) => {
                    if limit < initial {
                        self.save_page_limit(tx, task, limit).await?;
                    }
                    self.save_evaluation(tx, task, &delta).await?;
                    return Ok(());
                }
                rss_mdm_inventory_service::assets::evaluation::EvaluationStep::Ready(facts) => {
                    facts
                }
            };
            let evaluated = match rule.evaluate_page(
                &rss_mdm_group::PageInput {
                    tenant: tx.tenant_id(),
                    id: &id,
                    version: &version,
                    dictionary_version: rss_mdm_inventory::DICTIONARY,
                    coverage: &facts.coverage,
                    objects: &facts.objects,
                    after: after.as_ref(),
                },
                stored(rss_contract::Timepoint::try_from(input.evaluated_at))?,
            ) {
                Err(rss_mdm_group::Error::LimitExceeded(_)) if limit > 1 => {
                    limit = (limit / 2).max(1);
                    continue;
                }
                Err(rss_mdm_group::Error::LimitExceeded(_)) => {
                    return Err(Error::Unavailable(Failure::AssetBytesLimit).into());
                }
                result => stored(result)?,
            };
            break (page, evaluated);
        };
        if limit < initial {
            self.save_page_limit(tx, task, limit).await?;
        }
        if resumed {
            self.clear_evaluation(tx, task).await?;
        }
        let targets = self.group_targets(tx, input, page.devices()).await?;
        let platforms = self.platforms(tx, input, page.devices()).await?;
        if page.devices().len() != evaluated.objects.len() {
            return Err(Error::Unavailable(Failure::ComplianceStorage).into());
        }
        let mut results = pg::ResultPage::default();
        for (device, e) in page.devices().iter().zip(evaluated.objects) {
            let document = assessment(
                input,
                |context| page.context_summary(context, device.scalars.device),
                e,
                targets
                    .get(&device.scalars.device)
                    .cloned()
                    .unwrap_or_default(),
                platforms
                    .get(&device.scalars.device)
                    .cloned()
                    .unwrap_or_default(),
            )?;
            if !results.push(device.scalars.device, &document)? {
                return Err(Error::Unavailable(Failure::AssetBytesLimit).into());
            }
        }
        let t = tx.tenant_id();
        if !tx
            .with_connection(move |c| Box::pin(results.insert(c, t, task)))
            .await?
        {
            return Err(Error::Unavailable(Failure::AssetBytesLimit).into());
        }
        if page.more {
            let next = page
                .devices()
                .last()
                .ok_or(Error::Unavailable(Failure::ComplianceStorage))?
                .scalars
                .device;
            self.task_cursor_in(tx, task, Some(next)).await?;
            return Ok(());
        }
        if !self.fresh(tx, &r, input).await? {
            return Err(Error::Conflict.into());
        }
        let t = tx.tenant_id();
        let id = r.id;
        let revision = r.revision;
        if !tx
            .with_connection(move |c| {
                Box::pin(async move { pg::publish(c, t, id, revision, task).await })
            })
            .await?
        {
            return Err(Error::Conflict.into());
        }
        let source = rss_mdm_webhook_service::events::CompliancePublication {
            id: rss_mdm_webhook_service::events::identity(task, "compliance-publication"),
            tenant: stored(uuid::Uuid::parse_str(&t.to_string()))?,
            run: task,
            previous: r.current_run,
            rule: id,
            rule_version: revision,
            occurred_at: input.evaluated_at,
        };
        rss_mdm_webhook_service::events::compliance_in(tx, source)
            .await
            .map_err(rss_transactional_messaging_postgres::PgError::from)?;
        self.finish_task_in(binding, tx, task, None).await
    }
}

impl Compliance {
    async fn platforms(
        &self,
        tx: &mut PgTransaction<'_>,
        input: &Input,
        devices: &[rss_mdm_inventory_service::assets::DeviceSummary],
    ) -> Result<BTreeMap<rss_mdm_agent_wire::DeviceId, Vec<SourceReference>>> {
        let t = tx.tenant_id();
        let ids: Vec<_> = devices.iter().map(|d| d.scalars.device).collect();
        let at = input.asset_cut.clone();
        let sources = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    crate::device::read::sources_at(
                        rss_mdm_install_support::StorageProfile::Mdm,
                        c,
                        t.to_string(),
                        ids,
                        &at,
                    )
                    .await
                })
            })
            .await?;
        let mut platforms: BTreeMap<rss_mdm_agent_wire::DeviceId, Vec<SourceReference>> =
            BTreeMap::new();
        for row in sources {
            platforms
                .entry(row.try_get::<uuid::Uuid, _>("device").and_then(|id| {
                    rss_mdm_agent_wire::DeviceId::try_from(id)
                        .map_err(|e| sqlx::Error::Decode(Box::new(e)))
                })?)
                .or_default()
                .push(SourceReference {
                    source: row.try_get("source")?,
                    device_id: row.try_get::<uuid::Uuid, _>("device").and_then(|id| {
                        rss_mdm_agent_wire::DeviceId::try_from(id)
                            .map_err(|e| sqlx::Error::Decode(Box::new(e)))
                    })?,
                    epoch: row.try_get("epoch")?,
                });
        }
        Ok(platforms)
    }
}

fn assessment<'a>(
    input: &Input,
    context_summary: impl Fn(&str) -> Option<&'a rss_mdm_inventory_service::assets::DeviceSummary>,
    e: rss_mdm_group::ObjectEvaluation,
    groups: Vec<GroupEvidence>,
    sources: Vec<SourceReference>,
) -> Result<Assessment> {
    let condition = match e.decision {
        rss_mdm_group::Decision::Match => Decision::Match,
        rss_mdm_group::Decision::NoMatch => Decision::NoMatch,
        rss_mdm_group::Decision::Unknown => Decision::Unknown,
    };
    let explanations = e
        .contexts
        .iter()
        .flat_map(|(context, value)| value.explanations.iter().map(move |e| (context, e)))
        .map(|(context, e)| Explanation {
            context: context.clone(),
            path: e.path.clone(),
            outcome: match e.outcome {
                rss_mdm_group::Outcome::Match => Outcome::Match,
                rss_mdm_group::Outcome::NoMatch => Outcome::NoMatch,
                rss_mdm_group::Outcome::Unknown(r) => match r {
                    rss_mdm_group::UnknownReason::Null => Outcome::Null,
                    rss_mdm_group::UnknownReason::Missing => Outcome::Missing,
                    rss_mdm_group::UnknownReason::Deleted => Outcome::Deleted,
                    rss_mdm_group::UnknownReason::Unsupported => Outcome::Unsupported,
                    rss_mdm_group::UnknownReason::Conflict => Outcome::Conflict,
                },
            },
        })
        .collect();
    let evidence = e
        .contexts
        .iter()
        .flat_map(|(context, value)| value.provenance.keys().map(move |field| (context, field)))
        .filter_map(|(context, field)| {
            let summary = context_summary(context)?;
            let evidence = summary
                .scalars
                .fields
                .iter()
                .find(|(k, _)| {
                    k.as_str() == field
                        || field
                            .strip_prefix(k.as_str())
                            .is_some_and(|r| r.starts_with('.'))
                })
                .map(|(_, v)| v.sources.iter().map(|s| &s.evidence).collect::<Vec<_>>())
                .or_else(|| {
                    summary
                        .arrays
                        .iter()
                        .find(|(k, _)| {
                            k.as_str() == field
                                || field
                                    .strip_prefix(k.as_str())
                                    .is_some_and(|r| r.starts_with('.'))
                        })
                        .map(|(_, v)| v.sources.iter().map(|s| &s.evidence).collect())
                })?;
            Some(FieldEvidence {
                context: context.clone(),
                field: field.clone(),
                sources: evidence
                    .into_iter()
                    .map(|e| FactReference {
                        source: e.source.as_str().into(),
                        dataset: e.dataset.clone(),
                        device_id: e.device_id,
                        epoch: e.epoch.clone(),
                        snapshot_id: e.snapshot_id.clone(),
                        observed_at: e.observed_at,
                        received_at: e.received_at,
                        actor: e.actor.clone(),
                    })
                    .collect(),
            })
        })
        .collect();
    let applicability = Applicability {
        platform: input.definition.platform,
        platform_decision: rss_mdm_compliance::platform_decision(
            input.definition.platform,
            &sources,
        ),
        sources,
        groups,
    };
    stored(Assessment::evaluate(
        input,
        rss_mdm_inventory::DICTIONARY,
        condition,
        applicability,
        explanations,
        evidence,
    ))
}

impl Compliance {
    async fn group_targets(
        &self,
        tx: &mut PgTransaction<'_>,
        input: &Input,
        devices: &[rss_mdm_inventory_service::assets::DeviceSummary],
    ) -> Result<BTreeMap<rss_mdm_agent_wire::DeviceId, Vec<GroupEvidence>>> {
        let mut targets: BTreeMap<rss_mdm_agent_wire::DeviceId, Vec<GroupEvidence>> = devices
            .iter()
            .map(|d| {
                (
                    d.scalars.device,
                    input
                        .groups
                        .iter()
                        .map(|g| GroupEvidence {
                            id: g.id,
                            member_set: g.member_set,
                            decision: Decision::NoMatch,
                        })
                        .collect(),
                )
            })
            .collect();
        let keys: Vec<_> = devices
            .iter()
            .map(|d| rss_mdm_agent_wire::ObjectRef::Endpoint(d.scalars.device))
            .collect();
        for (index, group) in input.groups.iter().enumerate() {
            let Some(set) = group.member_set else {
                continue;
            };
            let set = stored(rss_mdm_group::OperationId::parse(&set.to_string()))?;
            let mut remaining = keys.as_slice();
            let mut width = keys.len();
            while !remaining.is_empty() {
                let count = width.min(remaining.len());
                let result = self
                    .groups
                    .source_decisions_in(
                        tx,
                        set,
                        &remaining[..count],
                        rss_mdm_group::limits::BATCH_BYTES,
                    )
                    .await?;
                if matches!(result, Err(group::Rejection::PageBudgetExceeded)) && count > 1 {
                    width = count.div_ceil(2);
                    continue;
                }
                for (key, outcome) in checked(result)?.outcomes {
                    let evidence = targets
                        .get_mut(&endpoint(key)?)
                        .ok_or(Error::Unavailable(Failure::ComplianceStorage))?;
                    evidence[index].decision = match outcome {
                        rss_mdm_group::Outcome::Match => Decision::Match,
                        rss_mdm_group::Outcome::NoMatch => Decision::NoMatch,
                        rss_mdm_group::Outcome::Unknown(_) => Decision::Unknown,
                    };
                }
                remaining = &remaining[count..];
            }
        }
        Ok(targets)
    }
}

impl Compliance {
    async fn supersede(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        tx: &mut PgTransaction<'_>,
        task: Uuid,
        r: &Rule,
        candidate: &rss_mdm_inventory::AssetCut,
    ) -> Result<()> {
        // Do not create an unbounded succession of jobs while Group is still converging.
        if r.desired == Some(task) && r.enabled {
            let next = self.capture(tx, r, candidate).await?;
            if next.groups.iter().any(|g| !g.ready) {
                self.task_detail_in(tx, task, crate::TaskDiagnostic::GroupInputPending)
                    .await?;
                // This frozen input can never become publishable. Group mutation/publication
                // invalidates the rule and wakes the shared dispatcher to create a new run.
                return self
                    .finish_task_in(binding, tx, task, Some("superseded"))
                    .await;
            }
            self.enqueue_captured(tx, &next).await?;
        }
        return self
            .finish_task_in(binding, tx, task, Some("superseded"))
            .await;
    }
}

#[cfg(test)]
#[path = "../tests/evaluation.rs"]
mod tests;

fn endpoint(object: rss_mdm_agent_wire::ObjectRef) -> Result<rss_mdm_agent_wire::DeviceId> {
    match object {
        rss_mdm_agent_wire::ObjectRef::Endpoint(id) => Ok(id),
        rss_mdm_agent_wire::ObjectRef::Association(_) => {
            Err(Error::Unavailable(Failure::ComplianceStorage).into())
        }
    }
}
