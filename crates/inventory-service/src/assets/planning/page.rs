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
    devices: Vec<DeviceSummary>,
    pub(super) base_scope: CollectionScope,
    pub(super) associated: Option<Vec<DeviceObject>>,
    pub more: bool,
    pub inspected: usize,
}
impl AssetPage<'_> {
    pub fn devices(&self) -> &[DeviceSummary] {
        &self.devices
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
    Associated {
        reader: &'a dyn ObjectReader,
        snapshot: &'a ObjectSnapshot,
        selected: Option<&'a [ObjectRef]>,
    },
}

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
            Self::Endpoints => {
                let after = after
                    .map(|o| match o {
                        ObjectRef::Endpoint(id) => Ok(id),
                        _ => Err(Error::Malformed),
                    })
                    .transpose()?;
                let (ids, more) = frozen
                    .reader
                    .device_ids_in(tx, &frozen.cut, after, limit, &frozen.authorization)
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

    pub async fn page_in(
        &self,
        tx: &mut PgTransaction<'_>,
        source: PageSource<'_>,
        after: Option<ObjectRef>,
        limit: usize,
        condition: Option<(&Rule, ConditionSelection<'_>)>,
    ) -> Result<AssetPage<'_>> {
        if !(1..=1024).contains(&limit) {
            return Err(Error::Malformed.into());
        }
        let plan = condition
            .map(|(rule, selection)| {
                self.array_roots(rule, selection)
                    .map(|roots| (rule, selection, roots))
            })
            .transpose()?
            .filter(|(_, _, roots)| limit > 1 && !roots.is_empty());
        let first_limit = if plan.is_some() { 1 } else { limit };
        let (mut rows, mut more) = source.candidates(self, tx, after, first_limit).await?;
        let mut inspected = rows.len();
        if let Some((rule, selection, roots)) = plan
            && more
            && let Some(head) = rows.first()
        {
            let ids = device_ids(&rows);
            if self
                .array_devices_in(tx, &ids, &roots, rule, selection)
                .await?
                .is_empty()
            {
                let (mut rest, following) = source
                    .candidates(self, tx, Some(head.key()), limit - 1)
                    .await?;
                inspected += rest.len();
                more = following;
                if !rest.is_empty() {
                    let refs = self
                        .array_devices_in(tx, &device_ids(&rest), &roots, rule, selection)
                        .await?;
                    if let Some(i) = rest
                        .iter()
                        .position(|row| row.devices().any(|id| refs.contains(&id)))
                    {
                        rest.truncate(i);
                        more = true;
                    }
                    rows.extend(rest);
                }
            }
        }
        let ids = device_ids(&rows);
        let (scope, associated) = match source {
            PageSource::Endpoints => (self.authorization.collection_scope.clone(), None),
            PageSource::Associated { .. } => (
                CollectionScope::Device,
                Some(
                    rows.into_iter()
                        .map(|row| match row {
                            Candidate::Associated(o) => o,
                            Candidate::Endpoint(_) => unreachable!("association source"),
                        })
                        .collect(),
                ),
            ),
        };
        self.read_in(tx, &ids, scope, associated, more, inspected)
            .await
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
            1,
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
        inspected: usize,
    ) -> Result<AssetPage<'_>> {
        self.authorize(ids)?;
        let devices = self
            .reader
            .summary_devices_at_in(tx, &self.cut, ids, &self.catalog, &base_scope)
            .await?;
        Ok(AssetPage {
            snapshot: self,
            devices,
            base_scope,
            associated,
            more,
            inspected,
        })
    }
}
