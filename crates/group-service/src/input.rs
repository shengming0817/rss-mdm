//! Fixed condition inputs shared by published calculations and request-local previews.
use super::*;
use assets::evaluation::{EvaluationProgress, EvaluationStep};
use rss_mdm_inventory_service::objects::ObjectSnapshot;

pub(crate) struct ConditionPages<'a> {
    pages: assets::planning::FrozenPages<'a>,
    rule: &'a rss_mdm_group::Rule,
    selection: assets::ConditionSelection<'a>,
}

pub(crate) struct ConditionPage {
    pub evaluation: EvaluationStep,
    pub count: usize,
    pub more: bool,
}

impl Groups {
    pub(crate) fn condition_pages<'a>(
        &'a self,
        frozen: &'a assets::planning::FrozenSnapshot,
        snapshot: Option<&'a ObjectSnapshot>,
        selected: Option<&'a [rss_mdm_agent_wire::ObjectRef]>,
        condition: &'a criteria::Condition,
        rule: &'a rss_mdm_group::Rule,
    ) -> Result<ConditionPages<'a>> {
        let source = match snapshot {
            Some(snapshot) => assets::planning::PageSource::Associated {
                reader: self.objects.as_ref(),
                snapshot,
                selected,
            },
            None => selected.map_or(
                assets::planning::PageSource::Endpoints,
                assets::planning::PageSource::SelectedEndpoints,
            ),
        };
        let selection = condition.selection();
        Ok(ConditionPages {
            pages: frozen.pages(source, Some((rule, selection)))?,
            rule,
            selection,
        })
    }
}
impl ConditionPages<'_> {
    pub(crate) async fn read_in(
        &mut self,
        tx: &mut PgTransaction<'_>,
        after: Option<rss_mdm_agent_wire::ObjectRef>,
        limit: usize,
        as_of: i64,
        progress: Option<EvaluationProgress>,
    ) -> Result<ConditionPage> {
        let mut page = self.pages.page_in(tx, after, limit).await?;
        let count = page.count();
        let more = page.more;
        let evaluation = page
            .condition_inputs_in(tx, progress, as_of, self.selection, self.rule)
            .await?;
        Ok(ConditionPage {
            evaluation,
            count,
            more,
        })
    }
}

impl Groups {
    /// Record a demand which was merged into an already frozen calculation.
    pub(crate) async fn request_followup_in(
        &self,
        tx: &mut PgTransaction<'_>,
        group: Uuid,
        asset_cut: Option<&rss_mdm_inventory::AssetCut>,
    ) -> Result<()> {
        self.check_task_transaction(tx)?;
        let tenant = tx.tenant_id().to_string();
        let cut = asset_cut.map(rss_mdm_inventory::AssetCut::to_json);
        tx.with_connection(move |c| Box::pin(async move {
            sqlx::query("UPDATE mdm_group.groups SET input_revision=input_revision+1,input_cut=coalesce($3,input_cut) WHERE tenant_id=$1::uuid AND id=$2 AND NOT deleted")
                .bind(tenant).bind(group).bind(cut).execute(c).await?;
            Ok(())
        })).await?;
        Ok(())
    }
    pub(crate) async fn object_cut_current_in(
        &self,
        tx: &mut PgTransaction<'_>,
        id: Uuid,
    ) -> Result<bool> {
        let reader = self.objects.clone();
        let tenant = tx.tenant_id();
        Ok(tx
            .with_connection(move |c| {
                Box::pin(async move { Ok(reader.capture(c, tenant, Some(id)).await?.id == id) })
            })
            .await?)
    }

    /// Source groups and Device coordinates are captured under their owner locks.
    /// An Endpoint also has to cover the cut supplied by the Inventory dispatcher.
    pub(crate) async fn covered_inputs_in(
        &self,
        tx: &mut PgTransaction<'_>,
        group: Uuid,
        cut: &rss_mdm_inventory::AssetCut,
        object_cut: Option<Uuid>,
    ) -> Result<i64> {
        self.check_task_transaction(tx)?;
        let tenant = tx.tenant_id().to_string();
        let (revision, required): (i64, Option<Value>) = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    sqlx::query_as(include_str!("covered-inputs.sql"))
                        .bind(tenant)
                        .bind(group)
                        .fetch_one(c)
                        .await
                })
            })
            .await?;
        if revision != 0
            && let Some(id) = object_cut
            && !self.object_cut_current_in(tx, id).await?
        {
            return Ok(0);
        }
        if let Some(required) = required {
            let required = stored(rss_mdm_inventory::AssetCut::from_json(required))?;
            if !self
                .asset_reader()
                .covers_cut_in(tx, &required, cut)
                .await?
            {
                return Ok(0);
            }
        }
        Ok(revision)
    }
    pub(crate) async fn inputs_uncovered_in(
        &self,
        tx: &mut PgTransaction<'_>,
        group: Uuid,
        covered: i64,
    ) -> Result<bool> {
        self.check_task_transaction(tx)?;
        let tenant = tx.tenant_id().to_string();
        Ok(tx.with_connection(move |c| Box::pin(async move {
            sqlx::query_scalar("SELECT input_revision>$3 FROM mdm_group.groups WHERE tenant_id=$1::uuid AND id=$2 AND NOT deleted")
                .bind(tenant).bind(group).bind(covered).fetch_optional(c).await
        })).await?.unwrap_or(false))
    }
}

/// Endpoint-only catalog inputs reject associations instead of dropping the kind.
pub(crate) fn endpoint(
    object: rss_mdm_agent_wire::ObjectRef,
) -> Result<rss_mdm_agent_wire::DeviceId> {
    match object {
        rss_mdm_agent_wire::ObjectRef::Endpoint(id) => Ok(id),
        rss_mdm_agent_wire::ObjectRef::Association(_) => Err(Error::Conflict.into()),
    }
}
