//! Resolve generation-bound scheduler input without acquiring new business authority.
use rss_reconcile::{Error, ErrorKind};
use rss_transactional_messaging::fence::{Epoch, ExecutionBinding};

pub fn input(entity: &str, name: &str) -> Option<Epoch> {
    let (kind, number) = entity.rsplit_once(':')?;
    if kind != name {
        return None;
    }
    let epoch = Epoch::new(number.parse().ok()?).ok()?;
    (number == epoch.get().to_string()).then_some(epoch)
}

/// A higher generation can settle a scheduler ticket only on its original storage lineage.
pub async fn superseded(pool: &sqlx::PgPool, binding: ExecutionBinding) -> Result<bool, Error> {
    Ok(successor(pool, binding).await?.is_some())
}

/// Resolve a higher authorized generation on the original storage lineage.
pub async fn successor(
    pool: &sqlx::PgPool,
    binding: ExecutionBinding,
) -> Result<Option<ExecutionBinding>, Error> {
    async fn inspect(pool: &sqlx::PgPool, binding: ExecutionBinding) -> Result<i64, sqlx::Error> {
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
            .bind(binding.tenant().to_string())
            .execute(&mut *tx)
            .await?;
        let current: i64 = sqlx::query_scalar("SELECT epoch FROM rss_transactional_messaging.tenant_epoch WHERE tenant_id=current_setting('rss.tenant_id')::uuid")
            .fetch_one(&mut *tx).await?;
        if current > binding.epoch().get() {
            sqlx::query("SELECT set_config('rss.execution_epoch',$1,true),set_config('rss.storage_target',encode($2,'hex'),true),set_config('rss.storage_lineage',encode($3,'hex'),true)")
                .bind(current.to_string()).bind(binding.storage().target().to_vec()).bind(binding.storage().lineage().to_vec())
                .execute(&mut *tx).await?;
            sqlx::query("SELECT rss_transactional_messaging.check_execution()")
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(current)
    }
    let current = inspect(pool, binding).await.map_err(|error| {
        let error = rss_transactional_messaging_postgres::PgError::from(error);
        Error::new(
            if error.kind() == rss_transactional_messaging::error::MessagingErrorKind::OwnershipLost
            {
                ErrorKind::Fenced
            } else {
                ErrorKind::Transient
            },
        )
    })?;
    if current <= binding.epoch().get() {
        return Ok(None);
    }
    let epoch = Epoch::new(current).map_err(|_| Error::new(ErrorKind::Invariant))?;
    Ok(Some(ExecutionBinding::new(
        binding.storage(),
        binding.tenant(),
        epoch,
    )))
}
