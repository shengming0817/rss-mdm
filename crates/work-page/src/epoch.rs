//! Resolve generation-bound scheduler input without acquiring new business authority.
//! ref: RSS transactional-messaging-postgres/src/fence.rs@f2044832f5722ecc8165fa562982da66706522b0
use rss_reconcile::{Error, ErrorKind};
use rss_transactional_messaging::fence::{Epoch, ExecutionBinding};

/// One canonical generation suffix for persisted owner targets.
pub fn key(identity: impl std::fmt::Display, epoch: Epoch) -> String {
    format!("{identity}:{}", epoch.get())
}

fn split(entity: &str) -> Option<(&str, Epoch)> {
    let (identity, number) = entity.rsplit_once(':')?;
    let epoch = Epoch::new(number.parse().ok()?).ok()?;
    (number == epoch.get().to_string()).then_some((identity, epoch))
}

pub fn input(entity: &str, name: &str) -> Option<Epoch> {
    let (identity, epoch) = split(entity)?;
    (identity == name).then_some(epoch)
}

pub fn digest<'a>(entity: &'a str, prefix: &str) -> Option<(&'a str, Epoch)> {
    let (identity, epoch) = split(entity)?;
    let digest = identity.strip_prefix(prefix)?;
    (digest.len() == 64
        && digest
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
    .then_some((digest, epoch))
}

pub fn uuid(entity: &str, prefix: &str) -> Option<(uuid::Uuid, Epoch)> {
    let (identity, epoch) = split(entity)?;
    let text = identity.strip_prefix(prefix)?;
    let id = uuid::Uuid::parse_str(text).ok()?;
    (text == id.to_string()).then_some((id, epoch))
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn persisted_targets_accept_only_the_canonical_identity_and_generation() {
        let epoch = Epoch::new(2).unwrap();
        let hash = "a".repeat(64);
        let command = key(format_args!("command:{hash}"), epoch);
        assert_eq!(digest(&command, "command:"), Some((hash.as_str(), epoch)));
        let id = uuid::Uuid::from_u128(0xabcdef);
        assert_eq!(
            uuid(&key(format_args!("policy.{id}"), epoch), "policy."),
            Some((id, epoch))
        );
        for bad in ["inputs", "inputs:0", "inputs:02", "inputs:+2", "inputs:2:2"] {
            assert!(input(bad, "inputs").is_none(), "{bad}");
        }
        assert!(
            digest(
                &key(format_args!("command:{}", hash.to_uppercase()), epoch),
                "command:"
            )
            .is_none()
        );
        assert!(uuid(&key(format_args!("policy.{{{id}}}"), epoch), "policy.").is_none());
    }
}
