//! Asset queries are immutable asynchronous results, prepared under RSS claims.
use super::tasks::QueryInput;
use super::*;
use rss_mdm_group as g;
use rss_mdm_inventory::State;
impl AssetService {
    pub(super) fn validate_query(
        &self,
        tenant: rss_request_context::TenantId,
        q: &Query,
        catalog: &rss_mdm_inventory::Catalog,
    ) -> Result<()> {
        if q.fields.len() > 1024 || q.fields.iter().collect::<BTreeSet<_>>().len() != q.fields.len()
        {
            return Err(Error::Malformed.into());
        }
        for key in &q.fields {
            checked_input(catalog.definition(*key))?;
        }
        if q.sort.len() > 16
            || q.sort
                .iter()
                .map(|s| s.field)
                .collect::<BTreeSet<_>>()
                .len()
                != q.sort.len()
        {
            return Err(Error::Malformed.into());
        }
        for sort in &q.sort {
            let field = checked_input(catalog.definition(sort.field))?;
            if !field.searchable
                || matches!(
                    field.value_type.kind(),
                    rss_mdm_inventory::Kind::Array | rss_mdm_inventory::Kind::Object
                )
            {
                return Err(Error::Malformed.into());
            }
        }
        if let Some(criteria) = &q.criteria {
            criteria.validate()?;
            rule(tenant, Uuid::nil(), &criteria.criteria, catalog)?;
        }
        Ok(())
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "keep execution scope and existing operation inputs explicit"
    )]
    pub(super) async fn asset_query(
        &self,
        tx: &mut PgTransaction<'_>,
        task: Uuid,
        scope: &ReadScope,
        input: &rsql::QueryInput,
        at: Timepoint,
        cut: &AssetCut,
    ) -> Result<Response> {
        let catalog = catalog_at_in(tx, tx.tenant_id(), cut).await?;
        let q = &input.compile(&catalog)?;
        self.validate_query(tx.tenant_id(), q, &catalog)?;
        if let Some(criteria) = &q.criteria {
            filter::require_visible(&catalog, &criteria.criteria)?;
        }
        if !scope.permits_query(q) {
            return Err(Error::Forbidden.into());
        }
        for key in q.fields.iter().chain(q.sort.iter().map(|s| &s.field)) {
            if checked_input(catalog.definition(*key))?.sensitivity
                == rss_mdm_inventory::Sensitivity::Secret
            {
                return Err(Error::Forbidden.into());
            }
        }
        self.enqueue_query_in(
            tx,
            task,
            &QueryInput {
                query: q.clone(),
                scope: scope.clone(),
                asset_cut: cut.clone(),
                as_of: at.unix_seconds(),
                software: None,
            },
        )
        .await?;
        Ok(Response::Accepted {
            task,
            status_url: format!("/api/v1/tenants/{}/device-queries/{task}", tx.tenant_id()),
        })
    }
    pub(super) async fn advance_asset_query_in(
        &self,
        binding: rss_transactional_messaging::fence::ExecutionBinding,
        tx: &mut PgTransaction<'_>,
        task: Uuid,
        job: &QueryInput,
        after: Option<rss_mdm_agent_wire::ObjectRef>,
    ) -> Result<()> {
        let after = after
            .map(|o| match o {
                rss_mdm_agent_wire::ObjectRef::Endpoint(id) => Ok(id),
                _ => Err(Error::Unavailable(Failure::AssetsStorage)),
            })
            .transpose()?;
        let QueryInput {
            query: q,
            scope,
            asset_cut: cut,
            as_of,
            ..
        } = job;
        let at = stored(Timepoint::try_from(*as_of))?;
        let frozen = super::planning::SnapshotReader::bind(
            rss_mdm_install_support::StorageProfile::Mdm,
            self.runtime.clone(),
        )
        .at_in(tx, cut, scope)
        .await?;
        let catalog = frozen.catalog();
        let rule = q
            .criteria
            .as_ref()
            .map(|c| rule(tx.tenant_id(), task, &c.criteria, catalog))
            .transpose()?;
        let condition = rule
            .as_ref()
            .zip(q.criteria.as_ref().map(|c| c.selection()));
        let (cap, progress) = self.evaluation(tx, task).await?;
        let mut limit = if progress.is_some() {
            1
        } else {
            cap.unwrap_or(128)
        };
        let initial = limit;
        let (page, decisions) = loop {
            let page = match frozen
                .page_in(
                    tx,
                    super::planning::PageSource::Endpoints,
                    after.map(rss_mdm_agent_wire::ObjectRef::Endpoint),
                    limit,
                    condition,
                )
                .await
            {
                Err(crate::transaction::Fault::Request(Error::Unavailable(
                    Failure::AssetBytesLimit | Failure::AssetSourceLimit,
                ))) if limit > 1 => {
                    limit = (limit / 2).max(1);
                    continue;
                }
                result => result?,
            };
            let key = after
                .as_ref()
                .map(|s| {
                    stored(g::ObjectKey::new(
                        tx.tenant_id(),
                        rss_mdm_agent_wire::ObjectRef::Endpoint(*s),
                    ))
                })
                .transpose()?;
            let decisions = if let Some(rule) = &rule {
                let snapshot = page
                    .condition_inputs_in(
                        tx,
                        progress.clone(),
                        *as_of,
                        q.criteria.as_ref().expect("condition").selection(),
                        rule,
                    )
                    .await;
                let snapshot = match snapshot {
                    Err(crate::transaction::Fault::Request(Error::Unavailable(
                        Failure::AssetSourceLimit | Failure::AssetBytesLimit,
                    ))) if limit > 1 => {
                        limit = (limit / 2).max(1);
                        continue;
                    }
                    result => result?,
                };
                let snapshot = match snapshot {
                    crate::assets::evaluation::EvaluationStep::Pending(progress) => {
                        if limit < initial {
                            self.save_page_limit(tx, task, limit).await?;
                        }
                        self.save_evaluation(tx, task, &progress).await?;
                        return Ok(());
                    }
                    crate::assets::evaluation::EvaluationStep::Ready(facts) => {
                        if progress.is_some() {
                            self.clear_evaluation(tx, task).await?;
                        }
                        facts
                    }
                };
                match rule.evaluate_page(
                    &g::PageInput {
                        tenant: tx.tenant_id(),
                        id: "assets",
                        version: &cut.input_version(),
                        dictionary_version: rss_mdm_inventory::DICTIONARY,
                        coverage: &snapshot.coverage,
                        objects: &snapshot.objects,
                        after: key.as_ref(),
                    },
                    at,
                ) {
                    Ok(result) => result
                        .objects
                        .into_iter()
                        .map(|o| o.decision)
                        .collect::<Vec<_>>(),
                    Err(g::Error::LimitExceeded(_)) if limit > 1 => {
                        limit = (limit / 2).max(1);
                        continue;
                    }
                    Err(g::Error::LimitExceeded(_)) => {
                        return Err(Error::Unavailable(Failure::AssetBytesLimit).into());
                    }
                    Err(_) => return Err(Error::Unavailable(Failure::AssetsStorage).into()),
                }
            } else {
                vec![g::Decision::Match; page.devices().len()]
            };
            break (page, decisions);
        };
        if limit < initial {
            self.save_page_limit(tx, task, limit).await?;
        }
        let total = page.devices().len() as i64;
        let unknown = decisions
            .iter()
            .filter(|d| **d == g::Decision::Unknown)
            .count() as i64;
        let last = page.devices().last().map(|d| d.scalars.device).or(after);
        let done = !page.more;
        let mut ids = Vec::new();
        let projected = q
            .fields
            .iter()
            .chain(q.sort.iter().map(|s| &s.field))
            .copied()
            .filter(|key| rss_mdm_inventory::personnel::attribute(*key).is_some())
            .collect::<BTreeSet<_>>();
        if projected
            .iter()
            .any(|key| !scope.personnel.allows(*key, scope.devices.as_ref()))
        {
            return Err(Error::Forbidden.into());
        }
        let page_ids = page
            .devices()
            .iter()
            .map(|d| d.scalars.device)
            .collect::<Vec<_>>();
        let mut facts = personnel::load_in(
            tx,
            cut,
            *as_of,
            false,
            &page_ids,
            &projected.iter().copied().collect::<Vec<_>>(),
        )
        .await?;
        let mut keys = Vec::new();
        let mut documents = Vec::new();
        let mut digests = Vec::new();
        let mut facets = BTreeMap::<(&str, String), i64>::new();
        for (summary, decision) in page.into_devices().into_iter().zip(decisions) {
            if decision != g::Decision::Match {
                continue;
            }
            let mut device = self.summary_view(summary, catalog, scope, cut)?;
            let available = facts.remove(&device.device).unwrap_or_default();
            for key in &projected {
                let fact = available.get(key);
                if let Some(f) = fact {
                    device.revisions.insert(*key, f.revision);
                }
                device.fields.insert(
                    *key,
                    rss_mdm_inventory::ResolvedField {
                        field: *key,
                        state: fact
                            .and_then(|f| f.value.clone())
                            .map_or(State::Missing, State::Known),
                        sources: Vec::new(),
                    },
                );
            }
            for channel in &device.channels {
                *facets.entry(("channels", channel.clone())).or_default() += 1;
            }
            if let Some(State::Known(Scalar::String(os))) = device
                .fields
                .get(&rss_mdm_inventory::builtin::OS_VERSION)
                .map(|field| &field.state)
            {
                *facets.entry(("os_versions", os.clone())).or_default() += 1;
            }
            for field in device.fields.values() {
                *facets
                    .entry(("asset_states", state_name(&field.state).into()))
                    .or_default() += 1;
            }
            for list in device.lists.values() {
                use super::lists::ListState;
                let name = match list.state {
                    ListState::Known { .. } => "known",
                    ListState::Unknown { .. } => "unknown",
                    ListState::Missing => "missing",
                    ListState::Null => "null",
                    ListState::Deleted => "deleted",
                    ListState::Unsupported => "unsupported",
                    ListState::Conflict => "conflict",
                };
                *facets.entry(("asset_states", name.into())).or_default() += 1;
            }
            let mut key = Vec::new();
            for sort in &q.sort {
                key.extend(query_sort::key(
                    device.fields.get(&sort.field).map(|f| &f.state),
                    sort.descending,
                )?);
            }
            if !q.fields.is_empty() {
                device.fields.retain(|f, _| q.fields.contains(f));
                device.lists.retain(|f, _| q.fields.contains(f));
                device.revisions.retain(|f, _| q.fields.contains(f));
            }

            let bytes = stored(serde_json::to_vec(&device))?;
            if bytes.len() > 1024 * 1024 {
                return Err(Error::Unavailable(Failure::AssetBytesLimit).into());
            }
            ids.push(device.device);
            keys.push(key);
            digests.push(Sha256::digest(&bytes).to_vec());
            documents.push(bytes);
        }
        let tenant = tx.tenant_id().to_string();
        let matched = ids.len() as i64;
        let mut kinds = Vec::new();
        let mut labels = Vec::new();
        let mut counts = Vec::new();
        for ((kind, label), count) in facets {
            kinds.push(kind.to_owned());
            labels.push(label);
            counts.push(count);
        }
        let accepted=tx.with_connection(move |c|Box::pin(async move {
            let updated=sqlx::query("UPDATE mdm_assets.asset_query_runs SET total=total+$3,matched=matched+$4,unknown=unknown+$5 WHERE tenant_id=$1::uuid AND id=$2::uuid AND total+$3<=1000000")
                .bind(&tenant).bind(task.to_string()).bind(total).bind(matched).bind(unknown).execute(&mut *c).await?.rows_affected();
            if updated!=1 {return Ok(false);}
            sqlx::query("INSERT INTO mdm_assets.asset_query_results SELECT $1::uuid,$2::uuid,d,k,b,h FROM unnest($3::uuid[],$4::bytea[],$5::bytea[],$6::bytea[]) AS p(d,k,b,h)")
                .bind(&tenant).bind(task.to_string()).bind(ids.iter().map(|id|id.into_uuid()).collect::<Vec<_>>()).bind(keys).bind(documents).bind(digests).execute(&mut *c).await?;
            sqlx::query("INSERT INTO mdm_assets.asset_query_facets SELECT $1::uuid,$2::uuid,k,l,n FROM unnest($3::text[],$4::text[],$5::bigint[]) AS p(k,l,n) ON CONFLICT(tenant_id,run,kind,label) DO UPDATE SET total=mdm_assets.asset_query_facets.total+excluded.total")
                .bind(&tenant).bind(task.to_string()).bind(kinds).bind(labels).bind(counts).execute(&mut *c).await?;
            Ok(true)
        })).await?;
        if !accepted {
            return Err(Error::Unavailable(Failure::AssetObjectLimit).into());
        }
        self.query_cursor_in(tx, task, last.map(rss_mdm_agent_wire::ObjectRef::Endpoint))
            .await?;
        if done {
            self.finish_query_in(binding, tx, task, None).await?;
        }
        Ok(())
    }
}
fn state_name(state: &State) -> &'static str {
    match state {
        State::Known(_) => "known",
        State::Null => "null",
        State::Missing => "missing",
        State::Deleted => "deleted",
        State::Conflict => "conflict",
        State::Unsupported => "unsupported",
        State::Unknown { .. } => "unknown",
    }
}
