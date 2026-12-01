//! Compare an owner's locked dispatch receipt with the immutable source in the same transaction.
use rss_transactional_messaging::message::{MessageEnvelope, MessageFingerprint, MessageId};
use rss_transactional_messaging_postgres::{PgError, PgTransaction};
use uuid::Uuid;

#[derive(Clone, Copy)]
pub enum Dispatch {
    Native(Uuid),
    Action(Uuid),
}
impl Dispatch {
    pub fn parse(id: &MessageId) -> Option<Self> {
        let (kind, value) = id.as_str().split_once('.')?;
        let uuid = Uuid::parse_str(value).ok()?;
        if uuid.to_string() != value {
            return None;
        }
        match kind {
            "dispatch" => Some(Self::Native(uuid)),
            "action" => Some(Self::Action(uuid)),
            _ => None,
        }
    }
    pub fn id(self) -> Uuid {
        match self {
            Self::Native(id) | Self::Action(id) => id,
        }
    }
    pub fn matches_route(self, envelope: &MessageEnvelope<Vec<u8>>) -> bool {
        let route = match self {
            Self::Native(_) => "device.command",
            Self::Action(_) => "agent.task",
        };
        envelope.metadata().route().as_str() == route
    }
}

pub struct Gate {
    pub lock: &'static str,
    pub update: &'static str,
    pub receipt: &'static str,
}
/// The owner selects a first-install table. Only bound values come from messages.
#[macro_export]
macro_rules! command_gate {
    (native $table:literal) => { $crate::command_gate!($table,
        " AND EXISTS (SELECT FROM rss_device_command.commands c JOIN mdm_access.command_authorities a ON a.tenant_id=c.tenant_id AND a.command_device=c.device_id JOIN rss_transactional_messaging.outbox o ON (o.tenant_id,o.message_id,o.domain)=(c.tenant_id,c.outbox_message_id,c.outbox_domain) WHERE (c.tenant_id,c.command_id)=(g.tenant_id,g.id::text) AND a.device=g.device AND c.outbox_message_id='dispatch.'||g.id::text AND c.outbox_fingerprint=g.dispatch_fingerprint AND c.dispatched_at IS NOT NULL)") };
    (action $table:literal) => { $crate::command_gate!($table, "") };
    ($table:literal, $extra:literal) => { $crate::projection::gate::Gate {
        lock: concat!("SELECT dispatch_fingerprint,expected_epoch,gateway_accepted FROM ", $table,
            " WHERE tenant_id=$1::uuid AND id=$2 FOR UPDATE"),
        update: concat!("UPDATE ", $table, " SET gateway_accepted=true WHERE tenant_id=$1::uuid AND id=$2 AND NOT gateway_accepted"),
        receipt: concat!("SELECT g.gateway_accepted FROM ", $table, " g WHERE g.tenant_id=$1::uuid AND g.id=$2 AND g.dispatch_fingerprint=$3 AND g.expected_epoch=$4", $extra),
    } };
}
pub enum Source {
    Pending,
    Accepted,
    FingerprintMismatch,
}
impl Gate {
    pub async fn source(
        &self,
        tx: &mut PgTransaction<'_>,
        id: Uuid,
        fingerprint: MessageFingerprint,
    ) -> Result<Source, PgError> {
        let sql = self.lock;
        let tenant = tx.tenant_id().to_string();
        let (original, epoch, accepted): (Vec<u8>, i64, bool) = tx
            .with_connection(move |c| {
                Box::pin(
                    async move { sqlx::query_as(sql).bind(tenant).bind(id).fetch_one(c).await },
                )
            })
            .await?;
        if epoch != tx.expected_epoch().get() {
            return Err(rss_transactional_messaging::error::MessagingError::new(
                rss_transactional_messaging::error::MessagingErrorKind::OwnershipLost,
                std::io::Error::other("owner epoch changed"),
            )
            .into());
        }
        Ok(
            if original.as_slice() != fingerprint.as_bytes().as_slice() {
                Source::FingerprintMismatch
            } else if accepted {
                Source::Accepted
            } else {
                Source::Pending
            },
        )
    }
    pub async fn accept(&self, tx: &mut PgTransaction<'_>, id: Uuid) -> Result<(), PgError> {
        let sql = self.update;
        let tenant = tx.tenant_id().to_string();
        tx.with_connection(move |c| {
            Box::pin(async move {
                if sqlx::query(sql)
                    .bind(tenant)
                    .bind(id)
                    .execute(c)
                    .await?
                    .rows_affected()
                    != 1
                {
                    return Err(sqlx::Error::RowNotFound);
                }
                Ok(())
            })
        })
        .await
    }
}
