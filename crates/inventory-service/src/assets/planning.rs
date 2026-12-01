//! Transaction-borrowing, bounded asset snapshot projection consumed by target planning.
//! Fixed-cut enumeration. No transaction survives a returned page.
use super::*;
use sqlx::Row;

mod page;
pub use page::{AssetPage, FrozenPages, FrozenSnapshot, PageSource};
#[derive(Clone)]
pub struct SnapshotReader {
    pub(super) profile: rss_mdm_install_support::StorageProfile,
    runtime: Arc<rss_transactional_messaging_postgres::PgRuntime>,
}
impl SnapshotReader {
    pub fn profile(&self) -> rss_mdm_install_support::StorageProfile {
        self.profile
    }
    pub fn bind(
        profile: rss_mdm_install_support::StorageProfile,
        runtime: Arc<rss_transactional_messaging_postgres::PgRuntime>,
    ) -> Self {
        Self { profile, runtime }
    }
    fn check_in(&self, tx: &PgTransaction<'_>, cut: &rss_mdm_inventory::AssetCut) -> Result<()> {
        self.runtime.validate_transaction(tx)?;
        if cut.tenant() != Uuid::from_bytes(tx.tenant_id().octets()) {
            return Err(Error::Forbidden.into());
        }
        Ok(())
    }

    pub async fn live_devices_at_in(
        &self,
        tx: &mut PgTransaction<'_>,
        cut: &rss_mdm_inventory::AssetCut,
        devices: &[rss_mdm_agent_wire::DeviceId],
    ) -> Result<BTreeSet<rss_mdm_agent_wire::DeviceId>> {
        let profile = self.profile;

        self.check_in(tx, cut)?;
        if devices.len() > 1024 {
            return Err(Error::Unavailable(Failure::AssetsStorage).into());
        }
        let tenant = tx.tenant_id().to_string();
        let devices = devices.to_vec();
        let rows: Vec<rss_mdm_agent_wire::DeviceId> = tx
            .with_connection_context(&mut (cut,), move |(cut,), c| {
                Box::pin(async move {
                    crate::device::read::live_at(profile, c, tenant, devices, cut).await
                })
            })
            .await?;
        Ok(rows.into_iter().collect())
    }
    pub(super) async fn device_ids_in(
        &self,
        tx: &mut PgTransaction<'_>,
        cut: &rss_mdm_inventory::AssetCut,
        after: Option<rss_mdm_agent_wire::DeviceId>,
        limit: usize,
        scope: &ReadScope,
    ) -> Result<(Vec<rss_mdm_agent_wire::DeviceId>, bool)> {
        let profile = self.profile;

        self.check_in(tx, cut)?;
        if !(1..=1024).contains(&limit) {
            return Err(Error::Unavailable(Failure::AssetsStorage).into());
        }
        let tenant = tx.tenant_id().to_string();
        let all = scope.devices.is_none();
        let allowed: Vec<_> = scope
            .devices
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect();
        let mut ids: Vec<rss_mdm_agent_wire::DeviceId> = tx
            .with_connection_context(&mut (cut,), move |(cut,), c| {
                Box::pin(async move {
                    crate::device::read::page_at(
                        profile,
                        c,
                        tenant,
                        cut,
                        after,
                        all,
                        allowed,
                        (limit + 1) as i64,
                    )
                    .await
                })
            })
            .await?;
        let more = ids.len() > limit;
        ids.truncate(limit);
        Ok((ids, more))
    }
    pub(super) async fn summary_devices_at_in(
        &self,
        tx: &mut PgTransaction<'_>,
        cut: &rss_mdm_inventory::AssetCut,
        ids: &[rss_mdm_agent_wire::DeviceId],
        catalog: &rss_mdm_inventory::Catalog,
        collection_scope: &rss_mdm_inventory::CollectionScope,
    ) -> Result<Vec<DeviceSummary>> {
        self.check_in(tx, cut)?;
        let tenant = tx.tenant_id();
        tx.with_connection_context(
            &mut (self, cut, ids, catalog, collection_scope),
            move |(reader, cut, ids, catalog, scope), c| {
                Box::pin(async move {
                    Ok(reader
                        .scoped_summary_devices_on(tenant, c, cut, ids, catalog, scope)
                        .await)
                })
            },
        )
        .await?
    }

    pub async fn at_in(
        &self,
        tx: &mut PgTransaction<'_>,
        cut: &AssetCut,
        authorization: &ReadScope,
    ) -> Result<FrozenSnapshot> {
        self.check_in(tx, cut)?;
        Ok(FrozenSnapshot {
            reader: self.clone(),
            cut: cut.clone(),
            catalog: catalog_at_in(tx, tx.tenant_id(), cut).await?,
            authorization: authorization.clone(),
        })
    }
}

impl FrozenSnapshot {
    async fn scopes_in(
        &self,
        tx: &mut PgTransaction<'_>,
        ids: &[rss_mdm_agent_wire::DeviceId],
        rule: &rss_mdm_group::Rule,
        selection: ConditionSelection<'_>,
    ) -> Result<Vec<rss_mdm_inventory::CollectionScope>> {
        use rss_mdm_inventory::CollectionScope as S;
        self.reader.check_in(tx, &self.cut)?;
        let cut = &self.cut;
        let profile = self.reader.profile;
        let scopes = if rule.view().fields.is_empty() {
            vec![S::Device]
        } else {
            match selection.selector {
                ScopeSelector::Device => vec![S::Device],
                ScopeSelector::Exact { scope } => vec![scope.as_ref().clone()],
                ScopeSelector::LocalUser { .. } | ScopeSelector::AllAuthorized => {
                    let tenant = tx.tenant_id().to_string();
                    let selected = ids.to_vec();
                    let (identity, platform) = match selection.selector {
                        ScopeSelector::LocalUser { platform, identity } => (
                            Some(identity.clone()),
                            Some(match platform {
                                rss_mdm_inventory::Platform::Windows => "windows",
                                rss_mdm_inventory::Platform::Macos => "macos",
                            }),
                        ),
                        _ => (None, None),
                    };
                    let mut scopes = if identity.is_none() {
                        vec![S::Device]
                    } else {
                        Vec::new()
                    };
                    let raw: Vec<String> = tx
                        .with_connection_context(&mut (cut,), move |(cut,), c| {
                            Box::pin(async move {
                                let sources = crate::device::read::sources_at(
                                    profile,
                                    c,
                                    tenant.clone(),
                                    selected,
                                    cut,
                                )
                                .await?;
                                let registrations: Vec<Uuid> = sources
                                    .iter()
                                    .map(|r| r.try_get::<Uuid, _>("device"))
                                    .collect::<std::result::Result<_, sqlx::Error>>()?;
                                sqlx::query_scalar(
                                    crate::storage_profile::sql(profile)
                                        .assets_planning_condition_inputs_in_1,
                                )
                                .bind(tenant)
                                .bind(cut.to_json())
                                .bind(registrations)
                                .bind(identity)
                                .bind(platform)
                                .fetch_all(c)
                                .await
                            })
                        })
                        .await?;
                    if raw.len() > 128 {
                        return Err(Error::Unavailable(Failure::AssetSourceLimit).into());
                    }
                    for raw in raw {
                        let scope: S = stored(serde_json::from_str(&raw))?;
                        if !scopes.contains(&scope) {
                            scopes.push(scope);
                        }
                    }
                    scopes
                }
            }
        };
        Ok(scopes)
    }
}
impl AssetPage<'_> {
    /// Evaluate only the frozen identities and authority used to construct this page.
    pub async fn condition_inputs_in(
        &mut self,
        tx: &mut PgTransaction<'_>,
        progress: Option<evaluation::EvaluationProgress>,
        as_of: i64,
        selection: ConditionSelection<'_>,
        rule: &rss_mdm_group::Rule,
    ) -> Result<evaluation::EvaluationStep> {
        use rss_mdm_group as g;
        let snapshot = self.snapshot;
        let cut = &snapshot.cut;
        let catalog = snapshot.catalog();
        let authorization = &snapshot.authorization;
        let ids: Vec<_> = self.devices.iter().map(|d| d.scalars.device).collect();
        snapshot.validate_condition(rule, selection)?;
        let scopes = snapshot.scopes_in(tx, &ids, rule, selection).await?;
        for scope in &scopes {
            if scope != &self.base_scope && !self.other_scopes.contains_key(scope) {
                let rows = snapshot
                    .reader
                    .summary_devices_at_in(tx, cut, &ids, catalog, scope)
                    .await?;
                self.other_scopes.insert(scope.clone(), rows);
            }
        }
        let associated = self.associated.as_deref();
        let devices = self.devices();
        let quantifier = if rule.view().fields.is_empty() {
            g::Quantifier::One
        } else {
            match selection.quantifier {
                ScopeQuantifier::One => g::Quantifier::One,
                ScopeQuantifier::Any => g::Quantifier::Any,
                ScopeQuantifier::All => g::Quantifier::All,
            }
        };
        let keys: Vec<_> = associated.map_or_else(
            || {
                devices
                    .iter()
                    .map(|d| rss_mdm_agent_wire::ObjectRef::Endpoint(d.scalars.device))
                    .collect()
            },
            |inputs| inputs.iter().map(|i| i.object).collect(),
        );
        let mut objects = keys
            .iter()
            .map(|key| {
                Ok(g::ObjectSnapshot {
                    memberships: BTreeMap::new(),
                    key: checked_input(g::ObjectKey::new(tx.tenant_id(), *key))?,
                    quantifier,
                    complete: true,
                    contexts: BTreeMap::new(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let keys_to_read = rule
            .view()
            .fields
            .keys()
            .filter_map(|key| FieldKey::parse(key).ok())
            .filter(|key| rss_mdm_inventory::personnel::attribute(*key).is_some())
            .collect::<Vec<_>>();
        let server_fields = personnel::load_in(tx, cut, as_of, false, &ids, &keys_to_read).await?;
        let mut prepared = Vec::new();
        let mut versions = BTreeMap::new();
        for scope in &scopes {
            let mut scoped =
                std::borrow::Cow::Borrowed(self.scoped_devices(scope).expect("prepared scope"));
            if !server_fields.is_empty() {
                for device in scoped.to_mut() {
                    if let Some(fields) = server_fields.get(&device.scalars.device) {
                        device.personnel.clone_from(fields);
                    }
                }
            }
            for (v, value) in evaluation::versions(&scoped, catalog, rule)? {
                if versions.get(&v).is_some_and(|old| old != &value) {
                    return Err(Error::Conflict.into());
                }
                versions.insert(v, value);
            }
            prepared.push(scoped);
        }
        // Persist at most one unfinished object. Scalar-only pages retain normal batching;
        // callers narrow a page needing resumable payload work before any chunk is read.
        if !versions.is_empty() && objects.len() > 1 {
            return Err(Error::Conflict.into());
        }
        let progress =
            if versions.is_empty() && progress.is_none() {
                evaluation::EvaluationProgress::new(String::new())
            } else {
                let binding = digest(&(
                    "inventory-evaluation-v1",
                    tx.tenant_id().to_string(),
                    cut,
                    &ids,
                    selection,
                    rule.view().version,
                    as_of,
                    authorization,
                    &scopes,
                    associated,
                    &prepared,
                ))?;
                let progress = progress
                    .unwrap_or_else(|| evaluation::EvaluationProgress::new(binding.clone()));
                if progress.binding != binding {
                    return Err(Error::Conflict.into());
                }
                let wanted = evaluation::operands(rule)?;
                let tenant = tx.tenant_id();

                let step = tx
                    .with_connection_context(&mut (catalog,), move |(catalog,), c| {
                        Box::pin(async move {
                            Ok(evaluation::advance_on(
                                c, tenant, &versions, catalog, &wanted, progress,
                            )
                            .await)
                        })
                    })
                    .await??;
                match step {
                    std::ops::ControlFlow::Break(delta) => {
                        return Ok(evaluation::EvaluationStep::Pending(Box::new(delta)));
                    }
                    std::ops::ControlFlow::Continue(complete) => complete,
                }
            };
        let mut contexts = BTreeMap::new();
        for (scope, scoped) in scopes.into_iter().zip(prepared) {
            let scope_key = digest(&scope)?;
            tracing::trace!(target:"asset_evaluation", scope_digests=1u64, "scope context");
            let member_rows = associated
                .map(|inputs| filter::member_rows(inputs, &scoped))
                .transpose()?;
            let facts = if let Some((inputs, members)) = associated.zip(member_rows.as_deref()) {
                filter::associated_page(tx.tenant_id(), inputs, members, catalog, rule, &progress)?
            } else {
                filter::page(tx.tenant_id(), &scoped, catalog, rule, &progress)?
            };
            for (index, (object, input)) in objects.iter_mut().zip(facts.objects).enumerate() {
                let exists = member_rows.as_ref().map_or_else(
                    || scoped[index].observed(),
                    |rows| rows[index].iter().any(|d| d.observed()),
                );
                if quantifier != g::Quantifier::One && !exists {
                    continue;
                }
                if associated.is_none() {
                    contexts.insert(
                        (scoped[index].scalars.device, scope_key.clone()),
                        scoped[index].clone(),
                    );
                }
                object.contexts.insert(
                    scope_key.clone(),
                    input.contexts.into_values().next().expect("single context"),
                );
            }
        }
        Ok(evaluation::EvaluationStep::Ready(filter::FactPage {
            contexts,
            coverage: rule.view().fields.keys().cloned().collect(),
            objects,
        }))
    }
}

impl SnapshotReader {
    /// Read at most one page; both cuts are from this reader's tenant.
    pub async fn changes_page_in(
        &self,
        tx: &mut PgTransaction<'_>,
        from: Option<&AssetCut>,
        to: &AssetCut,
        after: i64,
        through: Option<i64>,
        limit: usize,
    ) -> Result<Vec<rss_mdm_inventory::AssetChanged>> {
        self.check_in(tx, to)?;
        if let Some(from) = from {
            self.check_in(tx, from)?;
        }
        if after < 0 || !(1..=1024).contains(&limit) || through.is_some_and(|v| v < after) {
            return Err(Error::Malformed.into());
        }
        let tenant = tx.tenant_id().to_string();
        let from = from.map(AssetCut::to_json);
        let to = to.to_json();
        let rows = tx.with_connection(move |c| Box::pin(async move {
            sqlx::query("WITH asset_cut_2 AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($2)),asset_cut_3 AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($3)) SELECT tenant_id,revision,source_epoch,kind,identity,fields,expected_epoch FROM mdm.asset_changes WHERE tenant_id=$1::uuid AND NOT coalesce((SELECT mdm.asset_context_contains(epoch,visibility,ancestors,source_epoch,writer_xid) FROM asset_cut_2),false) AND coalesce((SELECT mdm.asset_context_contains(epoch,visibility,ancestors,source_epoch,writer_xid) FROM asset_cut_3),false) AND revision>$4 AND ($5::bigint IS NULL OR revision<=$5) ORDER BY revision LIMIT $6")
                .bind(tenant).bind(from).bind(to).bind(after).bind(through).bind(limit as i64).fetch_all(c).await
        })).await?;
        rows.into_iter()
            .map(|r| {
                let event = rss_mdm_inventory::AssetChanged {
                    execution_epoch: r.try_get("expected_epoch")?,
                    v: 1,
                    tenant: r.try_get("tenant_id")?,
                    revision: r.try_get("revision")?,
                    history_epoch: r.try_get("source_epoch")?,
                    kind: stored(serde_json::from_value(Value::String(r.try_get("kind")?)))?,
                    identity: stored(serde_json::from_value(r.try_get("identity")?))?,
                    fields: r.try_get("fields")?,
                };
                stored(event.validate())?;
                Ok(event)
            })
            .collect()
    }
    /// Check committed facts after an optional cut, optionally within a fixed upper cut.
    pub async fn changes_exist_in(
        &self,
        tx: &mut PgTransaction<'_>,
        from: Option<&AssetCut>,
        to: Option<&AssetCut>,
    ) -> Result<bool> {
        self.runtime.validate_transaction(tx)?;
        for cut in [from, to].into_iter().flatten() {
            self.check_in(tx, cut)?;
        }
        let tenant = tx.tenant_id().to_string();
        let from = from.map(AssetCut::to_json);
        let to = to.map(AssetCut::to_json);
        Ok(tx.with_connection(move |c| Box::pin(async move {
            sqlx::query_scalar("WITH asset_cut_2 AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($2)),asset_cut_3 AS MATERIALIZED (SELECT * FROM mdm.asset_cut_context($3)) SELECT EXISTS(SELECT FROM mdm.asset_changes WHERE tenant_id=$1::uuid AND NOT coalesce((SELECT mdm.asset_context_contains(epoch,visibility,ancestors,source_epoch,writer_xid) FROM asset_cut_2),false) AND ($3::jsonb IS NULL OR coalesce((SELECT mdm.asset_context_contains(epoch,visibility,ancestors,source_epoch,writer_xid) FROM asset_cut_3),false)))")
                .bind(tenant).bind(from).bind(to).fetch_one(c).await
        })).await?)
    }
}
