use super::*;
use rss_mdm_inventory_service::assets::evaluation::{
    EarlierRows, EvaluationDelta, EvaluationProgress,
};
fn earlier(c: &mut sqlx::PgConnection, t: TenantId, task: Uuid, before: String) -> EarlierRows<'_> {
    Box::pin(pg::tasks::earlier(c, t, task, before))
}
impl Compliance {
    pub(crate) async fn evaluation(
        &self,
        tx: &mut PgTransaction<'_>,
        task: Uuid,
    ) -> Result<(Option<usize>, Option<EvaluationProgress>)> {
        self.runtime.validate_transaction(tx)?;
        let t = tx.tenant_id();
        let r = tx
            .with_connection(move |c| Box::pin(pg::tasks::evaluation(c, t, task)))
            .await?;
        Ok((
            r.limit
                .map(usize::try_from)
                .transpose()
                .map_err(|_| Error::Conflict)?,
            EvaluationProgress::restore(task, r.binding, r.version, r.state, earlier)?,
        ))
    }
    pub(crate) async fn save_evaluation(
        &self,
        tx: &mut PgTransaction<'_>,
        task: Uuid,
        delta: &EvaluationDelta,
    ) -> Result<()> {
        self.runtime.validate_transaction(tx)?;
        let t = tx.tenant_id();
        let (binding, version, state) = stored(delta.encode())?;
        let (header, child, bytes) = tx
            .with_connection(move |c| {
                Box::pin(pg::tasks::save_evaluation(
                    c, t, task, binding, version, state,
                ))
            })
            .await?;
        rss_mdm_inventory_service::assets::evaluation::record_checkpoint_write(
            header, child, bytes,
        );
        Ok(())
    }
    pub(crate) async fn save_page_limit(
        &self,
        tx: &mut PgTransaction<'_>,
        task: Uuid,
        limit: usize,
    ) -> Result<()> {
        self.runtime.validate_transaction(tx)?;
        let t = tx.tenant_id();
        let limit = stored(i16::try_from(limit))?;
        tx.with_connection(move |c| Box::pin(pg::tasks::save_page_limit(c, t, task, limit)))
            .await?;
        Ok(())
    }
    pub(crate) async fn clear_evaluation(
        &self,
        tx: &mut PgTransaction<'_>,
        id: Uuid,
    ) -> Result<()> {
        self.runtime.validate_transaction(tx)?;

        let t = tx.tenant_id();
        tx.with_connection(move |c| {
            Box::pin(async move { pg::tasks::clear_evaluation(c, t, id).await })
        })
        .await?;
        Ok(())
    }
}
