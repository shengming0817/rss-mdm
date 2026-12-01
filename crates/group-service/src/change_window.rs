//! Task-local deduplication between the Inventory event cursor and the Group object cursor.
use super::*;
use rss_mdm_group_postgres as g;
impl Groups {
    pub(crate) async fn stage_endpoint_changes_in(
        &self,
        tx: &mut PgTransaction<'_>,
        task: Uuid,
        build: &g::MemberBuild,
    ) -> Result<bool> {
        let g::BuildSelection::Delta { baseline, roots } = &build.request.selection else {
            return Ok(true);
        };
        if crate::calculation::object_snapshot(&build.request.input_version)?.is_some() {
            return Ok(true);
        }
        let tenant = tx.tenant_id().to_string();
        let (complete,cursor,base,rule):(bool,Option<Value>,i64,Option<String>)=tx.with_connection(move |c|Box::pin(async move {
            sqlx::query_as("SELECT j.events_complete,j.event_cursor,g.calculation_revision,g.rule_version FROM mdm_assets.group_tasks j
                JOIN mdm_group.groups g ON(g.tenant_id,g.id)=(j.tenant_id,j.target) WHERE j.tenant_id=$1::uuid AND j.id=$2")
                .bind(tenant).bind(task).fetch_one(c).await
        })).await?;
        if base != build.request.base_calculation || rule != build.request.rule_version {
            return Err(Error::Conflict.into());
        }
        if complete {
            return Ok(true);
        }
        let old = group_checked(self.groups.build_in(tx, *baseline).await?)?;
        let page = self
            .asset_reader()
            .changed_devices_in(
                tx,
                &crate::calculation::input_cut(&old.request.input_version)?,
                &crate::calculation::input_cut(&build.request.input_version)?,
                roots,
                cursor
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|_| Error::Unavailable(Failure::GroupStorage))?,
                1000,
            )
            .await?;
        let keys: Vec<_> = page.devices.into_iter().map(|v| v.into_uuid()).collect();
        let complete = page.next.is_none();
        let cursor = checked_input(page.next.map(serde_json::to_value).transpose())?;
        let tenant = tx.tenant_id().to_string();
        tx.with_connection(move |c|Box::pin(async move {
            sqlx::query("INSERT INTO mdm_assets.group_changed_devices(tenant_id,task,device) SELECT $1::uuid,$2,d FROM unnest($3::uuid[]) d ON CONFLICT DO NOTHING")
                .bind(&tenant).bind(task).bind(keys).execute(&mut *c).await?;
            sqlx::query("UPDATE mdm_assets.group_tasks SET event_cursor=$3,events_complete=$4 WHERE tenant_id=$1::uuid AND id=$2")
                .bind(tenant).bind(task).bind(cursor).bind(complete).execute(c).await?;
            Ok(())
        })).await?;
        Ok(complete)
    }
    pub(crate) async fn discard_consumed_keys_in(
        &self,
        tx: &mut PgTransaction<'_>,
        task: Uuid,
    ) -> Result<()> {
        let tenant = tx.tenant_id().to_string();
        tx.with_connection(move|c|Box::pin(async move {
            sqlx::query("DELETE FROM mdm_assets.group_changed_devices k USING mdm_group.member_runs r
                WHERE k.tenant_id=$1::uuid AND k.task=$2 AND (r.tenant_id,r.id)=(k.tenant_id,k.task) AND k.device<=r.cursor")
                .bind(tenant).bind(task).execute(c).await?;
            Ok(())
        })).await?;
        Ok(())
    }
    pub(crate) async fn pending_key_cleanup_in(
        &self,
        tx: &mut PgTransaction<'_>,
    ) -> Result<Option<Uuid>> {
        let tenant = tx.tenant_id().to_string();
        Ok(tx.with_connection(move|c|Box::pin(async move {
            sqlx::query_scalar("SELECT id FROM mdm_assets.group_tasks WHERE tenant_id=$1::uuid AND cleanup_pending ORDER BY id LIMIT 1")
                .bind(tenant).fetch_optional(c).await
        })).await?)
    }

    /// Release one page of a terminal task's staging area, keeping its receipt and successor.
    /// The tenant inputs worker can resume even after the original RSS target was suspended.
    pub(crate) async fn discard_terminal_keys_in(
        &self,
        tx: &mut PgTransaction<'_>,
        task: Uuid,
    ) -> Result<bool> {
        let tenant = tx.tenant_id().to_string();
        Ok(tx.with_connection(move|c|Box::pin(async move {
            // A logical-key join can scan the entire remaining task under RLS.
            // Select and consume the physical row locations within the same statement.
            sqlx::query("DELETE FROM mdm_assets.group_changed_devices k
                WHERE k.tenant_id=$1::uuid AND k.task=$2 AND k.ctid=ANY(ARRAY(
                    SELECT page.ctid FROM mdm_assets.group_changed_devices page
                    WHERE page.tenant_id=$1::uuid AND page.task=$2
                    ORDER BY page.device LIMIT 1000))")
                .bind(&tenant).bind(task).execute(&mut *c).await?;
            sqlx::query_scalar("UPDATE mdm_assets.group_tasks j SET cleanup_pending=EXISTS(
                SELECT FROM mdm_assets.group_changed_devices k WHERE (k.tenant_id,k.task)=(j.tenant_id,j.id))
                WHERE j.tenant_id=$1::uuid AND j.id=$2 AND j.completed RETURNING cleanup_pending")
                .bind(tenant).bind(task).fetch_one(c).await
        })).await?)
    }
}
