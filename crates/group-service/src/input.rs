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
    ) -> Result<()> {
        self.check_task_transaction(tx)?;
        let tenant = tx.tenant_id().to_string();
        tx.with_connection(move |c| Box::pin(async move {
            sqlx::query("UPDATE mdm_group.groups SET input_revision=input_revision+1,input_epoch=(SELECT id FROM mdm.asset_epochs WHERE active),input_xid=pg_current_xact_id() WHERE tenant_id=$1::uuid AND id=$2 AND NOT deleted")
                .bind(tenant).bind(group).execute(c).await?;
            Ok(())
        })).await?;
        Ok(())
    }
    /// Cover only demands visible in the very same snapshot as the frozen AssetCut.
    /// A newer request conservatively leaves coverage at zero; no numeric event frontier is inferred.
    pub(crate) async fn covered_inputs_in(
        &self,
        tx: &mut PgTransaction<'_>,
        group: Uuid,
        cut: &rss_mdm_inventory::AssetCut,
    ) -> Result<i64> {
        self.check_task_transaction(tx)?;
        let tenant = tx.tenant_id().to_string();
        let cut = cut.to_json();
        Ok(tx.with_connection(move |c| Box::pin(async move {
            sqlx::query_scalar("SELECT CASE WHEN input_revision=0 OR mdm.asset_cut_contains($3,input_epoch,input_xid) THEN input_revision ELSE 0 END FROM mdm_group.groups WHERE tenant_id=$1::uuid AND id=$2")
                .bind(tenant).bind(group).bind(cut).fetch_one(c).await
        })).await?)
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
