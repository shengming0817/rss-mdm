//! Read-only associations in the producer's identity space; parent links are search links.
use sqlx::PgConnection;
use uuid::Uuid;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Identity {
    Operation(Uuid),
    ActionRun(Uuid),
    ChangeRequest(Uuid),
}
/// Resolve a single fact's device and immutable operation links, never parent target sets.
pub async fn association_in(
    c: &mut PgConnection,
    tenant: &str,
    actor: &str,
    identity: Identity,
) -> Result<Option<(rss_mdm_agent_wire::DeviceId, Option<Uuid>)>, sqlx::Error> {
    let (statement, id) = match identity {
        Identity::Operation(id) => (
            "SELECT device,NULL::uuid FROM mdm_software_deployment.operations WHERE tenant_id=$1::uuid AND id=$2",
            id,
        ),
        Identity::ActionRun(id) => (
            "SELECT device,NULL::uuid FROM mdm_software_deployment.action_runs WHERE tenant_id=$1::uuid AND id=$2",
            id,
        ),
        Identity::ChangeRequest(id) => (
            "SELECT o.device,r.operation FROM mdm_software_deployment.requests r JOIN mdm_software_deployment.operations o ON o.tenant_id=r.tenant_id AND o.id=r.operation WHERE r.tenant_id=$1::uuid AND r.id=$2 AND r.actor=$3",
            id,
        ),
    };
    let query = sqlx::query_as(statement).bind(tenant).bind(id);
    if matches!(identity, Identity::ChangeRequest(_)) {
        query.bind(actor).fetch_optional(c).await.and_then(
            |row: Option<(uuid::Uuid, Option<uuid::Uuid>)>| {
                row.map(|(id, operation)| {
                    Ok((
                        rss_mdm_agent_wire::DeviceId::try_from(id)
                            .map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
                        operation,
                    ))
                })
                .transpose()
            },
        )
    } else {
        query
            .fetch_optional(c)
            .await
            .and_then(|row: Option<(uuid::Uuid, Option<uuid::Uuid>)>| {
                row.map(|(id, operation)| {
                    Ok((
                        rss_mdm_agent_wire::DeviceId::try_from(id)
                            .map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
                        operation,
                    ))
                })
                .transpose()
            })
    }
}

/// Record native progress and readback evidence in the receipt's original transaction.
pub(crate) async fn native_fact_in(
    service: &crate::deployment::SoftwareService,
    tx: &mut crate::deployment::PgTransaction<'_>,
    op: &crate::deployment::storage::Operation,
    status: crate::deployment::dc::Status,
    version: impl std::fmt::Display,
    audit: &crate::deployment::RequestAudit,
) -> crate::deployment::Result<()> {
    use crate::deployment::queries::records::NativeObservation as O;
    use rss_mdm_audit_integration::{Fact, activity::*};
    let mut activity = native_activity(
        op,
        status,
        if status == crate::deployment::dc::Status::Received {
            ActivityPhase::Received
        } else {
            ActivityPhase::Result
        },
    );
    let observation = crate::deployment::protocol::observation(
        tx,
        service.transactions.windows_results.clone(),
        service.transactions.apple_results.clone(),
        op,
        status,
        false,
    )
    .await?;
    activity.effect = Some(match observation {
        O::Windows { effect, .. } => match effect {
            rss_mdm_windows_mdm::native::verification::EffectState::Verified => {
                ActivityEffect::Verified
            }
            rss_mdm_windows_mdm::native::verification::EffectState::Diverged => {
                ActivityEffect::Diverged
            }
            rss_mdm_windows_mdm::native::verification::EffectState::Waiting => {
                ActivityEffect::Waiting
            }
            rss_mdm_windows_mdm::native::verification::EffectState::Unverifiable => {
                ActivityEffect::Unverifiable
            }
        },
        O::Apple {
            effect_confirmed: true,
            ..
        } => ActivityEffect::Verified,
        O::Apple {
            effect_confirmed: false,
            ..
        }
        | O::Declarations { .. } => ActivityEffect::Unknown,
    });
    let context = audit.transaction_copy();
    context.owned_operation(
        rss_mdm_audit_integration::operation::OperationOwner::SoftwareDeployment,
        op.id,
        "command_reconcile",
        rss_mdm_audit_integration::AuditIntent::Management,
    );
    context.target_device(&op.device);
    let fact = Fact::business(
        &context,
        rss_mdm_audit_integration::operation::OperationOwner::SoftwareDeployment,
        &format!("command:{}:receipt:{version}", op.id),
        200,
        "success",
        None,
    )?
    .with_activity(&activity)?;
    context.finalize(None);
    service
        .transactions
        .audit_store
        .append_in(tx, &fact)
        .await?;
    Ok(())
}

pub(crate) fn native_activity(
    op: &crate::deployment::storage::Operation,
    status: crate::deployment::dc::Status,
    phase: rss_mdm_audit_integration::activity::ActivityPhase,
) -> rss_mdm_audit_integration::activity::Activity {
    use crate::deployment::authority::Authority as A;
    use rss_mdm_audit_integration::activity::*;
    let kind = ActivityKind::Execution;
    let mut activity = Activity::new(kind, phase);
    activity.target = Some(ActivityTarget { device: op.device });
    activity.links.operation = Some(op.id);
    match &op.authority {
        A::AgentInstall {
            policy,
            version,
            origin,
            ..
        } => {
            activity.links.policy = Some(*policy);
            activity.links.version = Some(*version);
            activity.origin = *origin;
        }
        A::Software {
            version,
            origin,
            retirement,
            operation,
            ..
        } => {
            activity.links.version = Some(*version);
            activity.links.task = Some(*operation);
            activity.links.retirement = *retirement;
            activity.origin = *origin;
        }
    }
    activity.execution = Some(match status {
        crate::deployment::dc::Status::Queued => ActivityExecution::Queued,
        crate::deployment::dc::Status::Claimed => ActivityExecution::Unknown,
        crate::deployment::dc::Status::Published => ActivityExecution::Published,
        crate::deployment::dc::Status::Received => ActivityExecution::Received,
        crate::deployment::dc::Status::Applied => ActivityExecution::Applied,
        crate::deployment::dc::Status::Rejected => ActivityExecution::Rejected,
        crate::deployment::dc::Status::TimedOut => ActivityExecution::TimedOut,
        crate::deployment::dc::Status::Superseded => ActivityExecution::Superseded,
        crate::deployment::dc::Status::Cancelled => ActivityExecution::Cancelled,
    });
    activity.delivery = Some(match status {
        crate::deployment::dc::Status::Queued => ActivityDelivery::Queued,
        crate::deployment::dc::Status::Published => ActivityDelivery::Dispatched,
        crate::deployment::dc::Status::Received
        | crate::deployment::dc::Status::Applied
        | crate::deployment::dc::Status::Rejected => ActivityDelivery::Received,
        _ => ActivityDelivery::Unknown,
    });
    activity
}
