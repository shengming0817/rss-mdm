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
        let t = tx.tenant_id();
        let definition: Definition = r.definition.clone();
        let mut groups = Vec::new();
        let mut ids = definition.groups();
        ids.sort();
        for id in ids {
            let gid = stored(rss_mdm_group::GroupId::parse(&id.to_string()))?;
            let g = checked(self.groups.lock_reference_target_in(tx, gid).await?)?;
            if g.asset_context != rss_mdm_group::AssetContext::Endpoint {
                return Err(Error::Malformed.into());
            }
            let source = checked(self.groups.capture_source_in(tx, gid).await?)?;
            let definition_revision = stored(i64::try_from(source.coordinates.definition_version))?;
            let set = checked(self.groups.current_member_set_in(tx, gid).await?)?;
            let mut ready = g.kind == group::GroupKind::Static;
            let mut asset_cut = None;
            if let Some(set) = set {
                let build = checked(self.groups.build_in(tx, set).await?)?;
                let receipt = build
                    .receipt
                    .ok_or(Error::Unavailable(Failure::ComplianceStorage))?;
                if receipt.group.id != gid || receipt.group.member_version != g.member_version {
                    return Err(Error::Unavailable(Failure::ComplianceStorage).into());
                }
                ready = build.request.rule_version == g.rule_version;
                if g.kind != group::GroupKind::Static {
                    let at = rss_mdm_inventory::AssetCut::from_input_version(
                        &build.request.input_version,
                    )
                    .map_err(|_| Error::Unavailable(Failure::ComplianceStorage))?;
                    asset_cut = Some(at.clone());
                    let tenant = t.to_string();
                    let dirty:bool=tx.with_connection(move|c|Box::pin(async move{
      sqlx::query_scalar("WITH asset_cut_2 AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($2)) SELECT EXISTS(SELECT 1 FROM mdm.asset_changes c WHERE c.tenant_id=$1::uuid AND NOT coalesce((SELECT mdm.asset_context_contains(epoch,visibility,ancestors,c.source_epoch,c.writer_xid) FROM asset_cut_2),false) AND (c.kind IN('device','source','credential') OR EXISTS(SELECT 1 FROM mdm_assets.group_fields f WHERE f.tenant_id=c.tenant_id AND f.group_id=$3::uuid AND f.field=ANY(c.fields))))")
      .bind(tenant).bind(at.to_json()).bind(id.to_string()).fetch_one(c).await
     })).await?;
                    ready &= !dirty;
                }
            }
            let expected = group::sources::CurrentMembership {
                id,
                revision: definition_revision,
                member_set: set
                    .map(|v| stored(Uuid::parse_str(&v.to_string())))
                    .transpose()?,
                member_version: g.member_version,
            };
            ready &= checked(
                self.groups
                    .current_memberships_in(tx, std::slice::from_ref(&expected))
                    .await?,
            )?
            .iter()
            .any(|current| current.membership == expected);
            groups.push(GroupInput {
                id,
                revision: definition_revision,
                member_version: g.member_version as i64,
                member_set: set
                    .map(|v| stored(Uuid::parse_str(&v.to_string())))
                    .transpose()?,
                asset_cut,
                ready,
            });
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
        let task = Uuid::new_v4();
        let t = tx.tenant_id();
        let id = r.id;
        let revision = r.revision;
        self.enqueue_task_in(tx, task, &input).await?;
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
        let mut limit = if resumed { 1 } else { cap.unwrap_or(32) };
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
        let (page, facts, evaluated) = loop {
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
            break (page, facts, evaluated);
        };
        if limit < initial {
            self.save_page_limit(tx, task, limit).await?;
        }
        if resumed {
            self.clear_evaluation(tx, task).await?;
        }
        let targets = self
            .group_targets(tx, input, page.devices(), cursor)
            .await?;
        let platforms = self.platforms(tx, input, page.devices()).await?;
        for (device, e) in page.devices().iter().zip(evaluated.objects) {
            let document = assessment(
                input,
                &device.scalars,
                &facts.contexts,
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
            let t = tx.tenant_id();
            let name = device.scalars.device;
            tx.with_connection(move |c| {
                Box::pin(async move { pg::result(c, t, task, &name, &document).await })
            })
            .await?;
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

fn assessment(
    input: &Input,
    device: &rss_mdm_inventory_service::assets::DeviceView,
    contexts: &BTreeMap<
        (rss_mdm_agent_wire::DeviceId, String),
        rss_mdm_inventory_service::assets::DeviceSummary,
    >,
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
            let summary = contexts.get(&(device.device, context.clone()))?;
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
        cursor: Option<rss_mdm_agent_wire::DeviceId>,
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
        for (index, g) in input.groups.iter().enumerate() {
            if let Some(set) = g.member_set {
                self.group_target_page(
                    tx,
                    set,
                    cursor,
                    devices.last().map(|d| &d.scalars.device),
                    index,
                    &mut targets,
                )
                .await?;
            }
        }
        Ok(targets)
    }
    async fn group_target_page(
        &self,
        tx: &mut PgTransaction<'_>,
        set: Uuid,
        mut after: Option<rss_mdm_agent_wire::DeviceId>,
        last_device: Option<&rss_mdm_agent_wire::DeviceId>,
        index: usize,
        targets: &mut BTreeMap<rss_mdm_agent_wire::DeviceId, Vec<GroupEvidence>>,
    ) -> Result<()> {
        loop {
            let records = checked(
                self.groups
                    .build_decisions_in(
                        tx,
                        stored(rss_mdm_group::OperationId::parse(&set.to_string()))?,
                        after.map(rss_mdm_agent_wire::ObjectRef::Endpoint),
                        1,
                        rss_mdm_group::limits::BATCH_BYTES,
                    )
                    .await?,
            )?;
            let records = records.items;
            let Some(last) = records.last().map(|r| endpoint(r.object)).transpose()? else {
                return Ok(());
            };
            if after.as_ref().is_some_and(|a| a >= &last) {
                return Err(Error::Unavailable(Failure::ComplianceStorage).into());
            }
            merge_targets(targets, index, records)?;
            if last_device.is_none_or(|d| last >= *d) {
                return Ok(());
            }
            after = Some(last);
        }
    }
}
fn merge_targets(
    targets: &mut BTreeMap<rss_mdm_agent_wire::DeviceId, Vec<GroupEvidence>>,
    index: usize,
    records: Vec<group::DecisionRecord>,
) -> Result<()> {
    for record in records {
        if let Some(target) = targets.get_mut(&endpoint(record.object)?) {
            target[index].decision = match record.decision {
                group::DecisionValue::Match => Decision::Match,
                group::DecisionValue::NoMatch => Decision::NoMatch,
                _ => Decision::Unknown,
            };
        }
    }
    Ok(())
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
            self.enqueue(tx, r, candidate).await?;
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
