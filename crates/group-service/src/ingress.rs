//! Independent bounded consumption of committed Inventory inputs.
use super::*;
use sqlx::Row;
impl Groups {
    pub(crate) async fn dispatch_inputs_in(
        &self,
        tx: &mut PgTransaction<'_>,
        candidate: &rss_mdm_inventory::AssetCut,
    ) -> Result<bool> {
        self.check_task_transaction(tx)?;
        let tenant = tx.tenant_id().to_string();
        let row = tx.with_connection(move |c| Box::pin(async move {
            sqlx::query("SELECT from_cut,to_cut,event_after,page_through,cursor FROM mdm_assets.group_dispatch WHERE tenant_id=$1::uuid FOR UPDATE").bind(tenant).fetch_one(c).await
        })).await?;
        let from: Option<Value> = row.try_get("from_cut")?;
        let to = row
            .try_get::<Option<Value>, _>("to_cut")?
            .unwrap_or_else(|| candidate.to_json());
        let cut = stored(rss_mdm_inventory::AssetCut::from_json(to.clone()))?;
        let after: i64 = row.try_get("event_after")?;
        let mut through: Option<i64> = row.try_get("page_through")?;
        let cursor: Option<Uuid> = row.try_get("cursor")?;
        if through.is_none() {
            let from_cut = from
                .clone()
                .map(rss_mdm_inventory::AssetCut::from_json)
                .transpose()
                .map_err(|_| Error::Unavailable(Failure::GroupStorage))?;
            through = self
                .asset_reader()
                .changes_page_in(tx, from_cut.as_ref(), &cut, after, None, 1000)
                .await?
                .last()
                .map(|change| change.revision);
        }
        let Some(through) = through else {
            let tenant = tx.tenant_id().to_string();
            tx.with_connection(move |c|Box::pin(async move {
                sqlx::query("UPDATE mdm_assets.group_dispatch SET from_cut=$2,to_cut=NULL,event_after=0,page_through=NULL,cursor=NULL WHERE tenant_id=$1::uuid").bind(tenant).bind(to).execute(c).await?;Ok(())
            })).await?;
            return Ok(false);
        };
        let tenant = tx.tenant_id().to_string();
        let frozen = to.clone();
        tx.with_connection(move |c|Box::pin(async move {
            sqlx::query("UPDATE mdm_assets.group_dispatch SET to_cut=$2,page_through=$3 WHERE tenant_id=$1::uuid").bind(tenant).bind(frozen).bind(through).execute(c).await?;Ok(())
        })).await?;
        self.dispatch_groups_in(tx, from, &cut, after, through, cursor)
            .await?;
        Ok(true)
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "keep execution scope and existing operation inputs explicit"
    )]
    async fn dispatch_groups_in(
        &self,
        tx: &mut PgTransaction<'_>,
        from: Option<Value>,
        cut: &rss_mdm_inventory::AssetCut,
        after_event: i64,
        through: i64,
        cursor: Option<Uuid>,
    ) -> Result<()> {
        let from_cut = from
            .map(rss_mdm_inventory::AssetCut::from_json)
            .transpose()
            .map_err(|_| Error::Unavailable(Failure::GroupStorage))?;
        let changes = self
            .asset_reader()
            .changes_page_in(tx, from_cut.as_ref(), cut, after_event, Some(through), 1000)
            .await?;
        let mut devices = std::collections::BTreeSet::new();
        let mut fields = std::collections::BTreeSet::new();
        let mut authority = false;
        for change in changes {
            fields.extend(change.fields);
            if change.kind.changes_authority() {
                authority = true;
                devices.insert(
                    change
                        .identity
                        .device
                        .ok_or(Error::Unavailable(Failure::GroupStorage))?,
                );
            }
        }
        let after = cursor
            .map(|id| stored(rss_mdm_group::GroupId::parse(&id.to_string())))
            .transpose()?;
        let mut groups = checked(
            self.groups
                .affected_groups_in(
                    tx,
                    &devices.into_iter().collect::<Vec<_>>(),
                    authority,
                    after,
                    33,
                )
                .await?,
        )?;
        let tenant = tx.tenant_id().to_string();
        let fields: Vec<_> = fields.into_iter().collect();
        let affected: Vec<Uuid> = tx.with_connection(move |c| Box::pin(async move {
            sqlx::query_scalar("SELECT DISTINCT hit.group_id FROM unnest($2::text[]) changed(field) CROSS JOIN LATERAL (SELECT f.group_id FROM mdm_assets.group_fields f WHERE f.tenant_id=$1::uuid AND f.field=changed.field AND ($3::uuid IS NULL OR f.group_id>$3::uuid) ORDER BY f.group_id LIMIT 33) hit ORDER BY hit.group_id LIMIT 33")
                .bind(tenant).bind(fields).bind(cursor).fetch_all(c).await
        })).await?;
        for id in affected {
            groups.push(stored(rss_mdm_group::GroupId::parse(&id.to_string()))?);
        }
        groups.sort_unstable();
        groups.dedup();
        for group in groups.iter().take(32) {
            self.dispatch_group_in(tx, *group, cut, true).await?;
        }
        if groups.len() > 32 {
            self.dispatch_cursor_in(
                tx,
                after_event,
                Some(through),
                Some(stored(Uuid::parse_str(&groups[31].to_string()))?),
            )
            .await
        } else {
            self.dispatch_cursor_in(tx, through, None, None).await
        }
    }
    pub(crate) async fn dispatch_group_in(
        &self,
        tx: &mut PgTransaction<'_>,
        group: rss_mdm_group::GroupId,
        cut: &rss_mdm_inventory::AssetCut,
        asset_dispatch: bool,
    ) -> Result<()> {
        let current = match self.groups.lock_reference_target_in(tx, group).await? {
            Ok(current) => current,
            Err(
                rss_mdm_group_postgres::Rejection::NotFound
                | rss_mdm_group_postgres::Rejection::Deleted,
            ) => return Ok(()),
            Err(_) => return Err(Error::Conflict.into()),
        };
        if self.group_covers_in(tx, &current, cut).await? {
            return Ok(());
        }
        let id = stored(Uuid::parse_str(&group.to_string()))?;
        let tenant = tx.tenant_id().to_string();
        let revision = current.revision.get();
        let calculation = current.calculation_revision;
        let rule = current.rule_version.clone();
        let pending:bool=tx.with_connection(move|c|Box::pin(async move {
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mdm_assets.group_tasks j JOIN mdm_group.member_runs b ON(b.tenant_id,b.id)=(j.tenant_id,j.id) WHERE j.tenant_id=$1::uuid AND j.kind='group' AND b.group_id=$2::uuid AND NOT j.completed AND b.base_calculation=$3 AND b.rule_version IS NOT DISTINCT FROM $4)").bind(tenant).bind(id.to_string()).bind(calculation).bind(rule).fetch_one(c).await
        })).await?;
        if pending {
            let endpoint_input =
                asset_dispatch && current.asset_context == rss_mdm_group::AssetContext::Endpoint;
            self.request_followup_in(tx, id, endpoint_input.then_some(cut))
                .await?;
            return Ok(());
        }
        self.start_group_job_in(
            tx,
            GroupStart {
                authority: vec![],
                id,
                task: Uuid::new_v4(),
                expected: revision as u64,
                patch: (current.kind == rss_mdm_group_postgres::GroupKind::Static).then(|| {
                    rss_mdm_group_postgres::MemberPatch {
                        add: vec![],
                        remove: vec![],
                    }
                }),
                automatic: true,
                asset_cut: cut.clone(),
                at: stored(Timepoint::try_from(
                    self.clock
                        .unix_seconds()
                        .ok_or(Error::Unavailable(Failure::Clock))?,
                ))?,
            },
        )
        .await?;
        Ok(())
    }
    async fn dispatch_cursor_in(
        &self,
        tx: &mut PgTransaction<'_>,
        event_after: i64,
        page_through: Option<i64>,
        cursor: Option<Uuid>,
    ) -> Result<()> {
        let tenant = tx.tenant_id().to_string();
        tx.with_connection(move |c| Box::pin(async move {
            sqlx::query("UPDATE mdm_assets.group_dispatch SET event_after=$2,page_through=$3,cursor=$4 WHERE tenant_id=$1::uuid")
                .bind(tenant).bind(event_after).bind(page_through).bind(cursor).execute(c).await?;
            Ok(())
        })).await?;
        Ok(())
    }
}

impl Groups {
    pub(crate) async fn inputs_pending_in(&self, tx: &mut PgTransaction<'_>) -> Result<bool> {
        self.check_task_transaction(tx)?;
        if self.pending_key_cleanup_in(tx).await?.is_some() {
            return Ok(true);
        }
        let objects = self.objects.clone();
        let tenant = tx.tenant_id();
        let relation = tx
            .with_connection(move |c| Box::pin(async move { objects.change_head(c, tenant).await }))
            .await?;
        let (from, relation_revision): (Option<Value>, i64) = tx.with_connection(move |c| Box::pin(async move {
            sqlx::query_as("SELECT (SELECT from_cut FROM mdm_assets.group_dispatch WHERE tenant_id=$1::uuid),coalesce((SELECT relation_revision FROM mdm_assets.group_dispatch WHERE tenant_id=$1::uuid),0)")
                .bind(tenant.to_string()).fetch_one(c).await
        })).await?;
        let from = from
            .map(rss_mdm_inventory::AssetCut::from_json)
            .transpose()
            .map_err(|_| Error::Unavailable(Failure::GroupStorage))?;
        Ok(relation > relation_revision
            || self
                .asset_reader()
                .changes_exist_in(tx, from.as_ref(), None)
                .await?)
    }
    pub(crate) async fn advance_inputs_in(
        &self,
        tx: &mut PgTransaction<'_>,
        cut: &rss_mdm_inventory::AssetCut,
    ) -> Result<()> {
        if let Some(task) = self.pending_key_cleanup_in(tx).await? {
            self.discard_terminal_keys_in(tx, task).await?;
            return Ok(());
        }
        self.advance_relations_in(tx, cut).await?;
        self.dispatch_inputs_in(tx, cut).await?;
        Ok(())
    }
}
