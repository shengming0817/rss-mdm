use crate::{Error as InventoryError, Failure as InventoryFailure, tasks::Pending};
use rss_mdm_inventory_service::assets::evaluation::{
    EarlierRows, EvaluationDelta, EvaluationProgress,
};
use rss_request_context::TenantId;
use rss_transactional_messaging_postgres::PgTransaction;
use uuid::Uuid;

fn earlier(c: &mut sqlx::PgConnection, t: TenantId, task: Uuid, before: String) -> EarlierRows<'_> {
    Box::pin(async move {
        sqlx::query_as(
            "SELECT version,state::text FROM mdm_assets.group_evaluation_arrays
           WHERE tenant_id=$1::uuid AND task=$2 AND version<$3 ORDER BY version",
        )
        .bind(t.to_string())
        .bind(task)
        .bind(before)
        .fetch_all(c)
        .await
    })
}
impl super::Groups {
    pub(crate) async fn evaluation(
        &self,
        tx: &mut PgTransaction<'_>,
        task: Uuid,
    ) -> Result<(Option<usize>, Option<EvaluationProgress>), InventoryError> {
        self.runtime
            .validate_transaction(tx)
            .map_err(|_| InventoryError::Unavailable(InventoryFailure::Runtime))?;
        let t = tx.tenant_id().to_string();
        tx.with_connection(move |c| {
            Box::pin(async move {
                let (limit, binding, version, state): (
                    Option<i16>,
                    Option<String>,
                    Option<String>,
                    Option<String>,
                ) = sqlx::query_as(
                    "SELECT j.evaluation_page_limit,h.binding,a.version,a.state::text
           FROM mdm_assets.group_tasks j
           LEFT JOIN mdm_assets.group_evaluations h ON (h.tenant_id,h.task)=(j.tenant_id,j.id)
           LEFT JOIN LATERAL (SELECT version,state FROM mdm_assets.group_evaluation_arrays
               WHERE tenant_id=h.tenant_id AND task=h.task ORDER BY version DESC LIMIT 1) a ON true
           WHERE j.tenant_id=$1::uuid AND j.id=$2 AND NOT j.completed",
                )
                .bind(t)
                .bind(task)
                .fetch_one(c)
                .await?;
                let limit = limit
                    .map(usize::try_from)
                    .transpose()
                    .map_err(|_| sqlx::Error::Protocol("evaluation page limit".into()))?;
                Ok((
                    limit,
                    EvaluationProgress::restore(task, binding, version, state, earlier)?,
                ))
            })
        })
        .await
        .map_err(|_| InventoryError::Unavailable(InventoryFailure::GroupStorage))
    }
    pub(crate) async fn save_evaluation(
        &self,
        tx: &mut PgTransaction<'_>,
        task: Uuid,
        delta: &EvaluationDelta,
    ) -> Result<(), InventoryError> {
        self.runtime
            .validate_transaction(tx)
            .map_err(|_| InventoryError::Unavailable(InventoryFailure::Runtime))?;
        let t = tx.tenant_id().to_string();
        let (binding, version, state) = delta
            .encode()
            .map_err(|_| InventoryError::Unavailable(InventoryFailure::GroupStorage))?;
        let bound:bool=tx.with_connection(move |c| Box::pin(async move {
            sqlx::query_scalar("WITH bound AS (
             INSERT INTO mdm_assets.group_evaluations(tenant_id,task,binding)
             SELECT tenant_id,id,$3 FROM mdm_assets.group_tasks WHERE tenant_id=$1::uuid AND id=$2 AND NOT completed
             ON CONFLICT(tenant_id,task) DO UPDATE SET binding=EXCLUDED.binding WHERE group_evaluations.binding=EXCLUDED.binding
             RETURNING tenant_id,task
           ), saved AS (
             INSERT INTO mdm_assets.group_evaluation_arrays(tenant_id,task,version,state)
             SELECT tenant_id,task,$4,$5::text::jsonb FROM bound
             ON CONFLICT(tenant_id,task,version) DO UPDATE SET state=EXCLUDED.state
             WHERE group_evaluation_arrays.state IS DISTINCT FROM EXCLUDED.state
           ) SELECT EXISTS(SELECT FROM bound)").bind(t).bind(task).bind(binding).bind(version).bind(state).fetch_one(c).await
        })).await.map_err(|_|InventoryError::Unavailable(InventoryFailure::GroupStorage))?;
        if !bound {
            return Err(InventoryError::Conflict);
        }
        Ok(())
    }
    pub(crate) async fn save_page_limit(
        &self,
        tx: &mut PgTransaction<'_>,
        task: Uuid,
        limit: usize,
    ) -> Result<(), InventoryError> {
        self.runtime
            .validate_transaction(tx)
            .map_err(|_| InventoryError::Unavailable(InventoryFailure::Runtime))?;
        let t = tx.tenant_id().to_string();
        let limit = i16::try_from(limit).map_err(|_| InventoryError::Conflict)?;
        let rows=tx.with_connection(move |c| Box::pin(async move {
            sqlx::query("UPDATE mdm_assets.group_tasks SET evaluation_page_limit=$3 WHERE tenant_id=$1::uuid AND id=$2 AND NOT completed AND (evaluation_page_limit IS NULL OR evaluation_page_limit>=$3)").bind(t).bind(task).bind(limit).execute(c).await
        })).await.map_err(|_|InventoryError::Unavailable(InventoryFailure::GroupStorage))?;
        if rows.rows_affected() != 1 {
            return Err(InventoryError::Conflict);
        }
        Ok(())
    }
    pub(crate) fn clear_evaluation<'a, 'tx>(
        &'a self,
        tx: &'a mut PgTransaction<'tx>,
        task: Uuid,
    ) -> Pending<'a, ()> {
        Box::pin(async move {
            self.runtime
                .validate_transaction(tx)
                .map_err(|_| InventoryError::Unavailable(InventoryFailure::Runtime))?;

            let tenant = tx.tenant_id().to_string();
            tx.with_connection(move|c|Box::pin(async move {
                sqlx::query("DELETE FROM mdm_assets.group_evaluations WHERE tenant_id=$1::uuid AND task=$2").bind(tenant).bind(task).execute(c).await?;
                Ok(())
            })).await.map_err(|_|InventoryError::Unavailable(InventoryFailure::GroupStorage))
        })
    }
}
