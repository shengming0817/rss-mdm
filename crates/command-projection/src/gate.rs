//! Compare an owner's locked dispatch receipt with the immutable source in the same transaction.
use rss_transactional_messaging::message::{MessageEnvelope, MessageFingerprint, MessageId};
use rss_transactional_messaging_postgres::{PgError, PgTransaction};
use uuid::Uuid;

#[derive(Clone, Copy)]
pub enum Dispatch {
    Native(Uuid),
    Action(Uuid),
}
/// The enrolled producer's current wire protocol. Only its registered routes are accepted.
#[derive(Clone, Copy)]
pub enum Routes {
    Native,
    NativeAndAction,
    Run(RunRoute),
}
/// Frozen message and audit coordinates selected by a run producer.
#[derive(Clone, Copy)]
pub struct RunRoute {
    pub prefix: &'static str,
    pub route: &'static str,
    pub audit_prefix: &'static str,
}

impl RunRoute {
    pub fn message_id(self, id: Uuid) -> MessageId {
        MessageId::parse(&format!("{}.{id}", self.prefix)).expect("fixed run identity")
    }
}

impl Routes {
    pub fn parse(self, id: &MessageId) -> Option<Dispatch> {
        let (kind, value) = id.as_str().split_once('.')?;
        let uuid = Uuid::parse_str(value).ok()?;
        if uuid.to_string() != value {
            return None;
        }
        match (self, kind) {
            (Self::Native | Self::NativeAndAction, "dispatch") => Some(Dispatch::Native(uuid)),
            (Self::NativeAndAction, "action") => {
                Some(Dispatch::Action(uuid))
            }
            (Self::Run(run), prefix) if prefix == run.prefix => Some(Dispatch::Action(uuid)),
            _ => None,
        }
    }

    pub fn matches_route(self, dispatch: Dispatch, envelope: &MessageEnvelope<Vec<u8>>) -> bool {
        let route = match (self, dispatch) {
            (Self::Run(run), Dispatch::Action(_)) => run.route,
            (_, Dispatch::Native(_)) => "device.command",
            (_, Dispatch::Action(_)) => "agent.task",
        };
        envelope.metadata().route().as_str() == route
    }
}
impl Dispatch {
    pub fn id(self) -> Uuid {
        match self {
            Self::Native(id) | Self::Action(id) => id,
        }
    }
}

pub struct Gate {
    pub coordinate: &'static str,
    pub lock: &'static str,
    pub update: &'static str,
    pub receipt: &'static str,
}
/// The owner selects a first-install table. Only bound values come from messages.
#[macro_export]
macro_rules! command_gate {
    ($table:literal) => { $crate::command_gate!($table, "") };
    ($table:literal, $predicate:literal) => { $crate::gate::Gate {
        coordinate: concat!("SELECT device FROM ", $table, " WHERE tenant_id=$1::uuid AND id=$2", $predicate),
        lock: concat!("SELECT dispatch_fingerprint,expected_epoch,gateway_accepted,device FROM ", $table,
            " WHERE tenant_id=$1::uuid AND id=$2", $predicate, " FOR UPDATE"),
        update: concat!("UPDATE ", $table, " SET gateway_accepted=true WHERE tenant_id=$1::uuid AND id=$2 AND NOT gateway_accepted", $predicate),
        receipt: concat!("SELECT gateway_accepted FROM ", $table, " WHERE tenant_id=$1::uuid AND id=$2 AND dispatch_fingerprint=$3 AND expected_epoch=$4", $predicate),
    } };
}
pub enum Source {
    Pending,
    Accepted,
    FingerprintMismatch,
}
impl Gate {
    pub async fn device(&self, tx: &mut PgTransaction<'_>, id: Uuid) -> Result<Uuid, PgError> {
        let tenant = tx.tenant_id().to_string();
        let sql = self.coordinate;
        tx.with_connection(move |c| {
            Box::pin(async move {
                sqlx::query_scalar(sql)
                    .bind(tenant)
                    .bind(id)
                    .fetch_one(c)
                    .await
            })
        })
        .await
    }

    pub async fn source(
        &self,
        tx: &mut PgTransaction<'_>,
        id: Uuid,
        fingerprint: MessageFingerprint,
        device: Uuid,
    ) -> Result<Source, PgError> {
        let sql = self.lock;
        let tenant = tx.tenant_id().to_string();
        let (original, epoch, accepted, locked_device): (Vec<u8>, i64, bool, Uuid) = tx
            .with_connection(move |c| {
                Box::pin(
                    async move { sqlx::query_as(sql).bind(tenant).bind(id).fetch_one(c).await },
                )
            })
            .await?;
        if epoch != tx.expected_epoch().get() || device != locked_device {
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
