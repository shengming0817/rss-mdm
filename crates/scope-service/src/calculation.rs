use crate::*;
use rss_mdm_scope::Reference;
use rss_mdm_scope_postgres::{Publication, Run, SourceMember};
use sources::{ScopeInput, SourceSet};

fn fingerprint(revision: u64, input: &ScopeInput) -> transaction::Result<Vec<u8>> {
    transaction::fingerprint(&(revision, &input.definition, &input.sources))
}
impl Scopes {
    async fn capture_in(
        &self,
        tx: &mut PgTransaction<'_>,
        id: Uuid,
        scope: Uuid,
        candidate: &rss_mdm_inventory::AssetCut,
    ) -> transaction::Result<()> {
        let head = self.store.head_in(tx, scope, true).await?;
        let asset_cut = candidate.clone();
        let input = self
            .capture_definition_in(tx, &head.definition, candidate)
            .await?;
        let digest = fingerprint(head.revision, &input)?;
        let covered_inputs = self.store.covered_inputs_in(tx, scope, &asset_cut).await?;
        self.store
            .create_run_in(
                tx,
                &Run {
                    covered_inputs,
                    id,
                    scope,
                    definition_revision: head.revision,
                    asset_cut,
                    input: checked_input(serde_json::to_value(input))?,
                    fingerprint: digest,
                    phase: "sources".into(),
                    source_index: 0,
                    source_cursor: None,
                    evaluation_cursor: None,
                    object_count: 0,
                    member_count: 0,
                },
            )
            .await?;
        Ok(())
    }
    pub(crate) async fn capture_definition_in(
        &self,
        tx: &mut PgTransaction<'_>,
        definition: &rss_mdm_scope::ScopeDefinition,
        candidate: &rss_mdm_inventory::AssetCut,
    ) -> transaction::Result<ScopeInput> {
        let asset_cut = candidate.clone();
        let mut sources = Vec::new();
        for reference in definition.references() {
            let mut source = SourceSet {
                reference: reference.clone(),
                coordinates: rss_mdm_group::SourceCoordinates {
                    member_set: None,
                    member_version: 0,
                    definition_version: 0,
                    authority_version: 0,
                    asset_context: rss_mdm_group::AssetContext::Endpoint,
                },
                snapshot: None,
            };
            match reference {
                Reference::Group(id) => {
                    let frozen = group_checked(
                        self.groups
                            .capture_source_in(
                                tx,
                                checked_input(rss_mdm_group::GroupId::parse(&id.to_string()))?,
                            )
                            .await?,
                    )?;
                    source.coordinates = frozen.coordinates;
                    if let Some(run) = source.coordinates.member_set {
                        let build = checked(self.groups.build_in(tx, run).await?)?;
                        source.snapshot = group_checked(
                            rss_mdm_inventory_service::objects::ObjectSnapshot::from_group_input(
                                &build.request.input_version,
                            ),
                        )?;
                    }
                }
                Reference::Device(device) => {
                    source.coordinates.authority_version =
                        self.device_authority_in(tx, &device, &asset_cut).await?;
                }
            }
            sources.push(source);
        }
        let input = ScopeInput {
            definition: definition.clone(),
            sources,
            as_of: self.clock.unix_seconds()?,
        };
        Ok(input)
    }
    pub async fn advance_in(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        tx: &mut PgTransaction<'_>,
        id: Uuid,
        candidate: &rss_mdm_inventory::AssetCut,
    ) -> transaction::Result<()> {
        let profile = self.profile();

        self.store.admit_in(tx).await?;
        let task = self.store.task_in(tx, id).await?;
        self.store.lock_scope_in(tx, task.scope).await?;
        let task = self.store.task_in(tx, id).await?;
        if task.completed {
            return Ok(());
        }
        let Some(run) = self.store.run_in(tx, id).await? else {
            return self.capture_in(tx, id, task.scope, candidate).await;
        };
        let input: ScopeInput = stored(serde_json::from_value(run.input.clone()))?;
        if run.scope != task.scope
            || fingerprint(run.definition_revision, &input)? != run.fingerprint
        {
            return Err(Error::Unavailable(Failure::Storage).into());
        }
        let head = self.store.head_in(tx, task.scope, true).await?;
        if head.revision != run.definition_revision {
            return Err(Error::Conflict.into());
        }
        for source in &input.sources {
            if let Reference::Group(id) = source.reference {
                let frozen = rss_mdm_group::GroupSource {
                    group: checked_input(rss_mdm_group::GroupId::parse(&id.to_string()))?,
                    coordinates: source.coordinates.clone(),
                };
                if !group_checked(self.groups.source_ready_in(tx, &frozen).await?)? {
                    return Ok(());
                }
            }
        }
        match run.phase.as_str() {
            "sources" => self.source_page_in(tx, &run, &input).await,
            "evaluate" => {
                let targets = input
                    .sources
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| input.definition.targets.contains(&s.reference))
                    .map(|(i, _)| i as i32)
                    .collect();
                self.store
                    .evaluate_page_in(tx, &run, targets, input.sources.len())
                    .await?;
                Ok(())
            }
            "project" => {
                let publication = Publication {
                    scope: run.scope,
                    run: id,
                    definition_revision: run.definition_revision,
                    previous_resolution: head.resolution,
                };
                if self.projection.advance_in(tx, &publication, &input).await? {
                    self.store.phase_in(tx, id, "ready").await?;
                }
                Ok(())
            }
            "ready" => {
                for source in &input.sources {
                    if let Reference::Group(id) = source.reference {
                        let frozen = rss_mdm_group::GroupSource {
                            group: checked_input(rss_mdm_group::GroupId::parse(&id.to_string()))?,
                            coordinates: source.coordinates.clone(),
                        };
                        if !group_checked(self.groups.source_current_in(tx, &frozen).await?)? {
                            return Err(Error::Conflict.into());
                        }
                    }
                }
                let publication = Publication {
                    scope: run.scope,
                    run: id,
                    definition_revision: run.definition_revision,
                    previous_resolution: head.resolution,
                };
                let changed = self.projection.publish_in(tx, &publication).await?;
                self.store.publish_in(tx, &publication, changed).await?;
                let owner = self.store.owner_in(tx, run.scope).await?;
                self.dependents
                    .publication_recorded_in(tx, owner, id)
                    .await?;
                self.finish_in(binding, tx, id, None).await?;
                let mut successor = self
                    .store
                    .inputs_uncovered_in(tx, run.scope, run.covered_inputs)
                    .await?;
                for source in &input.sources {
                    match &source.reference {
                        Reference::Group(id) => {
                            let current = group_checked(
                                self.groups
                                    .capture_source_in(
                                        tx,
                                        checked_input(rss_mdm_group::GroupId::parse(
                                            &id.to_string(),
                                        ))?,
                                    )
                                    .await?,
                            )?;
                            successor |= current.coordinates != source.coordinates;
                        }
                        Reference::Device(device) => {
                            let tenant = tx.tenant_id().to_string();
                            let device = *device;
                            let cut = run.asset_cut.to_json();
                            successor |= tx
                                .with_connection(move |c| {
                                    Box::pin(async move {
                                        sqlx::query_scalar::<_, bool>(
                                            crate::storage_profile::sql(profile)
                                                .calculation_advance_in_1,
                                        )
                                        .bind(tenant)
                                        .bind(device.into_uuid())
                                        .bind(cut)
                                        .fetch_one(c)
                                        .await
                                    })
                                })
                                .await?;
                        }
                    }
                }
                if successor {
                    self.enqueue_in(tx, Uuid::new_v4(), run.scope).await?;
                }
                Ok(())
            }
            "published" => self.finish_in(binding, tx, id, None).await,
            "superseded" => self.finish_in(binding, tx, id, Some("superseded")).await,
            _ => Err(Error::Unavailable(Failure::Storage).into()),
        }
    }
    async fn device_authority_in(
        &self,
        tx: &mut PgTransaction<'_>,
        device: &rss_mdm_agent_wire::DeviceId,
        cut: &rss_mdm_inventory::AssetCut,
    ) -> transaction::Result<u64> {
        let profile = self.profile();

        let tenant = tx.tenant_id();
        let device = device.to_owned();
        let cut = cut.clone();
        Ok(tx
            .with_connection(move |c| {
                Box::pin(async move {
                    rss_mdm_registration_service::device::coordinates::authority_at_on(
                        profile, c, tenant, &device, &cut,
                    )
                    .await
                })
            })
            .await?)
    }

    async fn source_page_in(
        &self,
        tx: &mut PgTransaction<'_>,
        run: &Run,
        input: &ScopeInput,
    ) -> transaction::Result<()> {
        let Some(source) = input.sources.get(run.source_index) else {
            self.store.phase_in(tx, run.id, "evaluate").await?;
            return Ok(());
        };
        let mut records = match &source.reference {
            Reference::Device(device) => {
                if run.source_cursor.is_none() {
                    vec![(
                        rss_mdm_agent_wire::ObjectRef::Endpoint(*device),
                        false,
                        true,
                    )]
                } else {
                    vec![]
                }
            }
            Reference::Group(_) => match source.coordinates.member_set {
                None => vec![],
                Some(set) => {
                    let build = checked(self.groups.build_in(tx, set).await?)?;
                    if build.receipt.is_none() {
                        return Err(Error::Unavailable(Failure::Storage).into());
                    }
                    checked(
                        self.groups
                            .build_decisions_in(
                                tx,
                                set,
                                run.source_cursor,
                                1000,
                                rss_mdm_group::limits::BATCH_BYTES,
                            )
                            .await?,
                    )?
                    .items
                    .into_iter()
                    .map(|d| {
                        (
                            d.object,
                            d.decision == rss_mdm_group_postgres::DecisionValue::Unknown,
                            d.decision != rss_mdm_group_postgres::DecisionValue::NoMatch,
                        )
                    })
                    .collect()
                }
            },
        };
        // Group can stop a nonempty page at its byte budget. Only an empty page proves completion.
        let more = !records.is_empty();
        let cursor = records.last().map(|r| r.0);
        let mut members = Vec::new();
        for (key, unknown, included) in records.drain(..) {
            if !included {
                continue;
            }
            let object = group_checked(rss_mdm_inventory_service::objects::checked_context(
                source.coordinates.asset_context,
                &key,
            ))?;
            let reader = self.objects.clone();
            let tenant = tx.tenant_id();
            let object_key = object;
            let input = if let Some(snapshot) = &source.snapshot {
                let snapshot = snapshot.id;
                tx.with_connection(move |c| {
                    Box::pin(async move {
                        reader
                            .lookup(
                                c,
                                tenant,
                                snapshot,
                                &object,
                                rss_mdm_group::limits::BATCH_BYTES,
                            )
                            .await
                    })
                })
                .await?
                .ok_or(Error::Unavailable(Failure::Capacity))?
                .0
            } else {
                let rss_mdm_agent_wire::ObjectRef::Endpoint(endpoint) = object else {
                    return Err(Error::Conflict.into());
                };
                let cut = run.asset_cut.clone();
                tx.with_connection(move |c| {
                    Box::pin(async move { reader.endpoint_at(c, tenant, &cut, &endpoint).await })
                })
                .await?
            };
            // An endpoint contributes only its own registrations. Association rows can
            // contribute other endpoint IDs, so the projection probes those separately.
            if input.object != object_key
                || matches!(object_key,rss_mdm_agent_wire::ObjectRef::Endpoint(id) if input.members.iter().any(|member| member.device != id))
            {
                return Err(Error::Unavailable(Failure::Storage).into());
            }
            members.push(SourceMember {
                object: object_key,
                unknown,
                input: checked_input(serde_json::to_value(input))?,
            });
        }
        self.store
            .stage_sources_in(tx, run.id, run.source_index, members, cursor, more)
            .await?;
        Ok(())
    }
}
