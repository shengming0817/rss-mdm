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
        let (complete,cursor):(bool,Option<Value>)=tx.with_connection(move |c|Box::pin(async move {
            sqlx::query_as("SELECT events_complete,event_cursor FROM mdm_assets.group_tasks WHERE tenant_id=$1::uuid AND id=$2").bind(tenant).bind(task).fetch_one(c).await
        })).await?;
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
}
