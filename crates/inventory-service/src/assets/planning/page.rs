use super::*;
use crate::objects::{DeviceObject, ObjectReader, ObjectSnapshot};
use rss_mdm_agent_wire::{DeviceId, ObjectRef};
use rss_mdm_group::Rule;
use rss_mdm_inventory::{Catalog, CollectionScope, ValueType};

pub struct FrozenSnapshot {
    pub(super) reader: SnapshotReader,
    pub(super) cut: AssetCut,
    pub(super) catalog: Catalog,
    pub(super) authorization: ReadScope,
}

pub struct AssetPage<'a> {
    pub(super) snapshot: &'a FrozenSnapshot,
    pub(super) devices: Vec<DeviceSummary>,
    pub(super) other_scopes: BTreeMap<CollectionScope, Vec<DeviceSummary>>,
    pub(super) context_scopes: BTreeMap<String, CollectionScope>,
    pub(super) base_scope: CollectionScope,
    pub(super) associated: Option<Vec<DeviceObject>>,
    pub more: bool,
}
impl AssetPage<'_> {
    pub fn devices(&self) -> &[DeviceSummary] {
        &self.devices
    }
    pub(in crate::assets) fn scoped_devices(
        &self,
        scope: &CollectionScope,
    ) -> Option<&[DeviceSummary]> {
        if scope == &self.base_scope {
            Some(&self.devices)
        } else {
            self.other_scopes.get(scope).map(Vec::as_slice)
        }
    }

    /// Inventory evidence for an evaluated endpoint context, borrowed from the same frozen page.
    pub fn context_summary(&self, context: &str, device: DeviceId) -> Option<&DeviceSummary> {
        let rows = self.scoped_devices(self.context_scopes.get(context)?)?;
        let i = rows
            .binary_search_by_key(&device, |d| d.scalars.device)
            .ok()?;
        Some(&rows[i])
    }
    pub fn into_devices(self) -> Vec<DeviceSummary> {
        self.devices
    }
    pub fn count(&self) -> usize {
        self.associated
            .as_ref()
            .map_or(self.devices.len(), Vec::len)
    }
}

/// Ordered candidates from the registration cut or the Group owner's frozen object cut.
pub enum PageSource<'a> {
    Endpoints,
    /// Limit enumeration to these change keys; read authority remains bound to the snapshot.
    SelectedEndpoints(&'a [ObjectRef]),
    Associated {
        reader: &'a dyn ObjectReader,
        snapshot: &'a ObjectSnapshot,
        selected: Option<&'a [ObjectRef]>,
    },
}

#[derive(Clone)]
enum Candidate {
    Endpoint(DeviceId),
    Associated(DeviceObject),
}
impl Candidate {
    fn key(&self) -> ObjectRef {
        match self {
            Self::Endpoint(id) => ObjectRef::Endpoint(*id),
            Self::Associated(o) => o.object,
        }
    }
    fn devices(&self) -> impl Iterator<Item = DeviceId> + '_ {
        let (id, edges) = match self {
            Self::Endpoint(id) => (Some(*id), &[][..]),
            Self::Associated(o) => (None, o.members.as_slice()),
        };
        id.into_iter().chain(edges.iter().map(|m| m.device))
    }
}
fn device_ids(rows: &[Candidate]) -> Vec<DeviceId> {
    rows.iter()
        .flat_map(Candidate::devices)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

impl PageSource<'_> {
    async fn candidates(
        &self,
        frozen: &FrozenSnapshot,
        tx: &mut PgTransaction<'_>,
        after: Option<ObjectRef>,
        limit: usize,
    ) -> Result<(Vec<Candidate>, bool)> {
        frozen.reader.check_in(tx, &frozen.cut)?;
        match self {
            Self::Endpoints | Self::SelectedEndpoints(_) => {
                let after = after
                    .map(|o| match o {
                        ObjectRef::Endpoint(id) => Ok(id),
                        _ => Err(Error::Malformed),
                    })
                    .transpose()?;
                let selected_scope;
                let scope = if let Self::SelectedEndpoints(keys) = self {
                    if keys.len() > 1024 {
                        return Err(Error::Malformed.into());
                    }
                    let ids = keys
                        .iter()
                        .map(|k| match k {
                            ObjectRef::Endpoint(id) => Ok(*id),
                            _ => Err(Error::Malformed),
                        })
                        .collect::<std::result::Result<Vec<_>, _>>()?;
                    frozen.authorize(&ids)?;
                    selected_scope = ReadScope {
                        devices: Some(ids.into_iter().collect()),
                        ..frozen.authorization.clone()
                    };
                    &selected_scope
                } else {
                    &frozen.authorization
                };
                let (ids, more) = frozen
                    .reader
                    .device_ids_in(tx, &frozen.cut, after, limit, scope)
                    .await?;
                Ok((ids.into_iter().map(Candidate::Endpoint).collect(), more))
            }
            Self::Associated {
                reader,
                snapshot,
                selected,
            } => {
                if snapshot.asset_cut != frozen.cut {
                    return Err(Error::Conflict.into());
                }
                let id = snapshot.id;
                let selected = selected.map(<[_]>::to_vec);
                let tenant = tx.tenant_id();
                let objects = tx
                    .with_connection_context(&mut (*reader,), move |(reader,), c| {
                        Box::pin(
                            async move { reader.page(c, tenant, id, after, limit, selected).await },
                        )
                    })
                    .await?;
                let more = objects.len() == limit;
                Ok((
                    objects.into_iter().map(Candidate::Associated).collect(),
                    more,
                ))
            }
        }
    }
}

impl FrozenSnapshot {
    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    fn authorize(&self, ids: &[DeviceId]) -> Result<()> {
        if self
            .authorization
            .devices
            .as_ref()
            .is_some_and(|allowed| ids.iter().any(|d| !allowed.contains(d)))
        {
            return Err(Error::Forbidden.into());
        }
        if ids.len() > 1024 {
            return Err(Error::Unavailable(Failure::AssetSourceLimit).into());
        }
        Ok(())
    }

    pub(super) fn validate_condition(
        &self,
        rule: &Rule,
        selection: ConditionSelection<'_>,
    ) -> Result<()> {
        selection.validate()?;
        filter::require_visible_rule(&self.catalog, rule)?;
        for name in rule.view().fields.keys() {
            let key = checked_input(FieldKey::parse(name))?;
            if rss_mdm_inventory::personnel::attribute(key).is_some()
                && !self
                    .authorization
                    .personnel
                    .allows(key, self.authorization.devices.as_ref())
            {
                return Err(Error::Forbidden.into());
            }
        }
        Ok(())
    }

    async fn array_devices_in(
        &self,
        tx: &mut PgTransaction<'_>,
        ids: &[DeviceId],
        roots: &[String],
        rule: &Rule,
        selection: ConditionSelection<'_>,
    ) -> Result<BTreeSet<DeviceId>> {
        self.authorize(ids)?;
        let mut found = BTreeSet::new();
        let tenant = tx.tenant_id();
        let profile = self.reader.profile;
        for scope in self.scopes_in(tx, ids, rule, selection).await? {
            let raw = tx
                .with_connection_context(
                    &mut (&self.cut, ids, &self.catalog, &scope, roots),
                    move |(cut, ids, catalog, scope, roots), c| {
                        Box::pin(async move {
                            Ok(raw_snapshot::select_on(
                                profile,
                                c,
                                tenant,
                                cut,
                                ids,
                                catalog,
                                scope,
                                Some(roots),
                            )
                            .await)
                        })
                    },
                )
                .await??;
            let devices: Vec<DeviceId> = stored(serde_json::from_value(raw["devices"].clone()))?;
            found.extend(devices);
        }
        Ok(found)
    }

    fn array_roots(&self, rule: &Rule, selection: ConditionSelection<'_>) -> Result<Vec<String>> {
        self.validate_condition(rule, selection)?;
        let mut roots = BTreeSet::new();
        for name in rule.view().fields.keys() {
            let key = checked_input(FieldKey::parse(name))?;
            if rss_mdm_inventory::personnel::attribute(key).is_none() {
                let root = checked_input(self.catalog.path(key))?.root;
                if matches!(root.value_type, ValueType::Array { .. }) {
                    roots.insert(root.key.as_str().to_owned());
                }
            }
        }
        Ok(roots.into_iter().collect())
    }

    pub fn pages<'a>(
        &'a self,
        source: PageSource<'a>,
        condition: Option<(&'a Rule, ConditionSelection<'a>)>,
    ) -> Result<FrozenPages<'a>> {
        let arrays = condition
            .map(|(rule, selection)| {
                self.array_roots(rule, selection)
                    .map(|roots| (rule, selection, roots))
            })
            .transpose()?
            .filter(|(_, _, roots)| !roots.is_empty());
        Ok(FrozenPages {
            snapshot: self,
            source,
            arrays,
            candidates: Default::default(),
            after: None,
            more: true,
        })
    }

    async fn materialize_in(
        &self,
        tx: &mut PgTransaction<'_>,
        rows: Vec<Candidate>,
        more: bool,
        associated: bool,
    ) -> Result<AssetPage<'_>> {
        let ids = device_ids(&rows);
        let (scope, associated) = if associated {
            (
                CollectionScope::Device,
                Some(
                    rows.into_iter()
                        .map(|row| match row {
                            Candidate::Associated(o) => o,
                            Candidate::Endpoint(_) => unreachable!("association source"),
                        })
                        .collect(),
                ),
            )
        } else {
            (self.authorization.collection_scope.clone(), None)
        };
        self.read_in(tx, &ids, scope, associated, more).await
    }

    /// The software owner already selected this single frozen object.
    pub async fn object_in(
        &self,
        tx: &mut PgTransaction<'_>,
        object: DeviceObject,
        associated: bool,
    ) -> Result<AssetPage<'_>> {
        let ids: Vec<_> = object
            .members
            .iter()
            .map(|m| m.device)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        self.read_in(
            tx,
            &ids,
            CollectionScope::Device,
            associated.then(|| vec![object]),
            false,
        )
        .await
    }
    async fn read_in(
        &self,
        tx: &mut PgTransaction<'_>,
        ids: &[DeviceId],
        base_scope: CollectionScope,
        associated: Option<Vec<DeviceObject>>,
        more: bool,
    ) -> Result<AssetPage<'_>> {
        self.authorize(ids)?;
        let devices = self
            .reader
            .summary_devices_at_in(tx, &self.cut, ids, &self.catalog, &base_scope)
            .await?;
        Ok(AssetPage {
            snapshot: self,
            other_scopes: BTreeMap::new(),
            context_scopes: BTreeMap::new(),
            devices,
            base_scope,
            associated,
            more,
        })
    }
}

/// A request-local, bounded lookahead tied to one immutable source, rule and authority.
/// Repeating the cursor (retry or pending chunk) keeps its candidates and array flags.
pub struct FrozenPages<'a> {
    snapshot: &'a FrozenSnapshot,
    source: PageSource<'a>,
    arrays: Option<(&'a Rule, ConditionSelection<'a>, Vec<String>)>,
    candidates: std::collections::VecDeque<(Candidate, bool)>,
    after: Option<ObjectRef>,
    more: bool,
}
impl<'a> FrozenPages<'a> {
    pub async fn page_in(
        &mut self,
        tx: &mut PgTransaction<'_>,
        after: Option<ObjectRef>,
        limit: usize,
    ) -> Result<AssetPage<'a>> {
        self.snapshot.reader.check_in(tx, &self.snapshot.cut)?;
        if !(1..=1024).contains(&limit) {
            return Err(Error::Malformed.into());
        }
        if self.after != after {
            if let Some(i) = self
                .candidates
                .iter()
                .position(|(row, _)| Some(row.key()) == after)
            {
                self.candidates.drain(..=i);
            } else {
                self.candidates.clear();
                self.more = true;
            }
            self.after = after;
        }
        if self.candidates.is_empty() && self.more {
            self.fill_in(tx, limit).await?;
        }
        let prefix = self
            .candidates
            .iter()
            .take(limit)
            .take_while(|(_, array)| !array)
            .count();
        let count = prefix.max(1).min(self.candidates.len());
        let rows = self
            .candidates
            .iter()
            .take(count)
            .map(|(row, _)| row.clone())
            .collect();
        self.snapshot
            .materialize_in(
                tx,
                rows,
                self.more || self.candidates.len() > count,
                matches!(self.source, PageSource::Associated { .. }),
            )
            .await
    }

    async fn fill_in(&mut self, tx: &mut PgTransaction<'_>, limit: usize) -> Result<()> {
        let snapshot = self.snapshot;
        let plan = self.arrays.as_ref().filter(|_| limit > 1);
        let mut window = std::collections::VecDeque::new();
        let mut after = self.after;
        let mut width = if plan.is_some() { 1 } else { limit };
        // Grow only through array-free prefixes. A future owner transaction may
        // discard this window, so stop as soon as one segment reaches an array.
        let more = loop {
            let (rows, more) = self.source.candidates(snapshot, tx, after, width).await?;
            let refs = if let Some((rule, selection, roots)) = plan
                && !rows.is_empty()
            {
                snapshot
                    .array_devices_in(tx, &device_ids(&rows), roots, rule, *selection)
                    .await?
            } else {
                BTreeSet::new()
            };
            after = rows.last().map(Candidate::key);
            window.extend(rows.into_iter().map(|row| {
                let has_array = row.devices().any(|id| refs.contains(&id));
                (row, has_array)
            }));
            if !more || !refs.is_empty() || window.len() >= limit || after.is_none() {
                break more;
            }
            width = window.len().min(limit - window.len());
        };
        self.candidates = window;
        self.more = more;
        Ok(())
    }
}
