//! Software-specific admission and task material; shared Run owns delivery and recovery.
use super::effect::{Effect, lock_scope_in};
use super::{
    production::{RunInput, queue_run_in},
    storage as db,
};
use crate::deployment::Target;
use crate::deployment::{Error, Result};
use rss_mdm_policy::schedule::Trigger;
use rss_transactional_messaging_postgres::PgTransaction;
use uuid::Uuid;

pub(crate) async fn accept_for_device(
    execution: rss_transactional_messaging::fence::ExecutionBinding,
    service: &crate::deployment::transactions::Transactions,
    tx: &mut PgTransaction<'_>,
    policy: &crate::deployment::sources::software::SoftwareExecutionPolicy,
    target: &Target,
    now: i64,
    id: Uuid,
) -> Result<()> {
    if policy.assignment.intent() == rss_mdm_policy::SoftwareIntent::AvailableInstall {
        return Ok(());
    }
    let Preparation::Ready(slot) = slot_in(service, tx, policy, target, None, now, None).await?
    else {
        return Ok(());
    };
    queue_run_in(
        execution,
        service,
        tx,
        RunInput {
            effect: Some(slot.effect),
            association: slot.association,
            request: None,
            origin: rss_mdm_audit_integration::activity::ActivityOrigin::Policy,
            invocation: None,
            source: db::Source::Policy { version: policy.id },
            target,
            id,
            occurrence: slot.occurrence,
            available: slot.available,
            deadline: slot.deadline,
            now,
        },
    )
    .await?;

    Ok(())
}

#[derive(Clone, Copy)]
pub enum Invocation {
    SelfService(Uuid),
    Event(Uuid),
}

pub enum Preparation {
    Ready(Box<Slot>),
    Satisfied(Uuid),
    Waiting(std::time::Duration),
    NotEligible,
}

pub struct Slot {
    pub occurrence: String,
    pub available: i64,
    pub deadline: i64,
    pub effect: Effect,
    pub association: Option<crate::deployment::scope::EffectAssociation>,
    pub steps: Vec<rss_mdm_agent_wire::runtime::SoftwareTaskStep>,
}
async fn prepare_effect_in(
    service: &crate::deployment::transactions::Transactions,
    tx: &mut PgTransaction<'_>,
    policy: &crate::deployment::sources::software::SoftwareExecutionPolicy,
    target: &Target,
    request: Option<Invocation>,
) -> Result<Option<(Effect, Vec<rss_mdm_agent_wire::runtime::SoftwareTaskStep>)>> {
    let mut prepared = Vec::new();
    let effect = if policy.assignment.channel() == rss_mdm_inventory::Channel::Mdm {
        if !service.inputs.materials.software_distribution.mdm_enabled {
            return Ok(None);
        }
        let crate::deployment::native_software::TargetAdmission::Eligible(
            crate::deployment::native_software::NativeTarget {
                target: current,
                platform: p,
                architecture: a,
            },
        ) = crate::deployment::native_software::target_admission_in(
            service.inventory.clone(),
            tx,
            &target.device,
        )
        .await?
        else {
            return Ok(None);
        };
        if current.device != target.device
            || policy
                .assignment
                .admitted_in(&service.admission(), tx, p, a)
                .await?
                .is_none()
        {
            return Ok(None);
        }
        let package = policy
            .assignment
            .frozen
            .native
            .as_ref()
            .ok_or(Error::Unsupported)?
            .packages
            .get(&rss_mdm_policy::SoftwareTarget::new(p, a))
            .ok_or(Error::Unsupported)?;
        Effect::native(policy, package)
    } else {
        let Some(binding) = crate::deployment::agent_facts::agent_binding_in(
            tx,
            service.agent_store.clone(),
            target.device,
        )
        .await?
        else {
            return Ok(None);
        };
        if !matches!(request, Some(Invocation::SelfService(_)))
            && !policy
                .assignment
                .supported_in(&service.admission(), tx, &binding)
                .await?
        {
            return Ok(None);
        }
        let Some((platform, architecture)) =
            db::agent_profile_in(service, tx, target.device).await?
        else {
            return Ok(None);
        };
        if policy
            .assignment
            .admitted_in(&service.admission(), tx, platform, architecture)
            .await?
            .is_none()
        {
            return Ok(None);
        }
        let steps = policy
            .assignment
            .prepared_in(
                &service.admission(),
                tx,
                platform,
                architecture,
                &binding.execution_context,
            )
            .await?
            .ok_or(Error::Forbidden)?;
        let effect = Effect::agent(policy, &steps)?;
        prepared = steps;
        effect
    };
    Ok(Some((effect, prepared)))
}

pub(crate) async fn slot_in(
    service: &crate::deployment::transactions::Transactions,
    tx: &mut PgTransaction<'_>,
    policy: &crate::deployment::sources::software::SoftwareExecutionPolicy,
    target: &Target,
    request: Option<Invocation>,
    now: i64,
    existing: Option<Uuid>,
) -> Result<Preparation> {
    let stage = match policy
        .assignment
        .entry_in(&service.source, tx, &target.device, now)
        .await?
    {
        Some((stage, _)) => stage,
        None if matches!(request, Some(Invocation::SelfService(_))) => 0,
        None => return Ok(Preparation::NotEligible),
    };
    let Some((effect, prepared)) = prepare_effect_in(service, tx, policy, target, request).await?
    else {
        return Ok(Preparation::NotEligible);
    };
    let Some(scope) = lock_scope_in(service, tx, target.device).await? else {
        return Ok(Preparation::Waiting(std::time::Duration::from_secs(5)));
    };
    let tenant = tx.tenant_id().to_string();
    let device = target.device.into_uuid();
    let devices = scope.devices;
    let association = scope.association;

    let version = policy.id;
    let stage_scope = policy
        .assignment
        .stage_scope(stage)
        .ok_or(Error::Malformed)?;
    let prefix = format!("software:stage:{stage_scope}:%");
    let key = sqlx::types::Json(effect.clone());
    let (pending, last, satisfied, failures, attempts): (
        bool,
        Option<i64>,
        Option<Uuid>,
        i64,
        i64,
    ) = tx
        .with_connection(move |c| {
            Box::pin(async move {
                sqlx::query_as(include_str!("effect-admission.sql"))
                    .bind(tenant)
                    .bind(key)
                    .bind(devices.iter().map(|id| id.into_uuid()).collect::<Vec<_>>())
                    .bind(version)
                    .bind(now)
                    .bind(prefix)
                    .bind(existing)
                    .bind(device)
                    .bind(association.map(|a| a.id))
                    .bind(association.map(|a| a.version))
                    .fetch_one(c)
                    .await
            })
        })
        .await?;
    if !policy.assignment.stages().is_empty()
        && !matches!(request, Some(Invocation::SelfService(_)))
    {
        let proof = satisfied.filter(|_| !pending);
        let tenant = tx.tenant_id().to_string();
        let epoch = tx.expected_epoch().get();
        tx.with_connection(move |c| Box::pin(async move {
            if let Some(original) = proof {
                sqlx::query("INSERT INTO mdm_software_deployment.software_stage_evidence AS e (tenant_id,policy_version,stage,device,evidence_run,expected_epoch) VALUES ($1::uuid,$2,$3,$4,$5,$6) ON CONFLICT (tenant_id,policy_version,stage,device) DO UPDATE SET evidence_run=excluded.evidence_run,expected_epoch=excluded.expected_epoch WHERE (e.evidence_run,e.expected_epoch) IS DISTINCT FROM (excluded.evidence_run,excluded.expected_epoch)")
                    .bind(tenant).bind(version).bind(stage_scope).bind(device).bind(original).bind(epoch).execute(c).await?;
            } else {
                sqlx::query("DELETE FROM mdm_software_deployment.software_stage_evidence WHERE tenant_id=$1::uuid AND policy_version=$2 AND stage=$3 AND device=$4")
                    .bind(tenant).bind(version).bind(stage_scope).bind(device).execute(c).await?;
            }
            Ok(())
        })).await?;
    }
    if pending {
        return Ok(Preparation::Waiting(std::time::Duration::from_secs(5)));
    }
    if let Some(run) = satisfied {
        return Ok(Preparation::Satisfied(run));
    }
    if failures >= 3 {
        return Ok(Preparation::NotEligible);
    }
    let schedule = &policy.assignment.frozen.schedule;
    let coordinate = if matches!(request, Some(Invocation::Event(_))) {
        now
    } else {
        match &schedule.trigger {
            Trigger::Manual if request.is_some() => now,
            Trigger::Manual => return Ok(Preparation::NotEligible),
            Trigger::CheckIn { minimum_seconds } => {
                let delay =
                    i64::from(*minimum_seconds).saturating_mul(1_i64 << failures.clamp(0, 3));
                if let Some(at) = last
                    && now.saturating_sub(at) < delay
                {
                    return Ok(Preparation::Waiting(std::time::Duration::from_secs(
                        at.saturating_add(delay).saturating_sub(now) as u64,
                    )));
                }
                now
            }
            Trigger::Registration => now,
            Trigger::Once { .. } | Trigger::Interval { .. } | Trigger::Weekly { .. } => {
                let Some(due) = schedule.due(-1, now, target.device.to_string().as_bytes())? else {
                    return Ok(Preparation::NotEligible);
                };
                due.coordinate
            }
        }
    };
    let Some(slot) = schedule.occurrence(coordinate, target.device.to_string().as_bytes())? else {
        return Ok(Preparation::NotEligible);
    };
    let available = slot.available_at.max(now);
    let deadline = available
        .checked_add(i64::from(policy.assignment.frozen.run_lifetime_seconds))
        .ok_or(Error::Malformed)?
        .min(schedule.ends_at())
        .min(slot.window_end.unwrap_or(i64::MAX));
    if deadline <= available {
        return Ok(Preparation::NotEligible);
    }
    let occurrence = match request {
        Some(Invocation::SelfService(request)) => {
            format!("software:stage:{stage_scope}:self-service:{request}")
        }
        Some(Invocation::Event(request)) => format!("software:stage:{stage_scope}:event:{request}"),
        None => format!(
            "software:stage:{stage_scope}:desired:{}:{attempts}",
            target.device
        ),
    };
    let tenant = tx.tenant_id().to_string();
    let version = policy.id;
    let device = target.device;
    let key = occurrence.clone();
    let (exists, active): (bool, i64) = tx.with_connection(move |c| Box::pin(async move {
        sqlx::query_as("SELECT EXISTS(SELECT 1 FROM mdm_software_deployment.action_runs WHERE tenant_id=$1::uuid AND policy_version=$2::uuid AND device=$3 AND occurrence=$4 AND ($6::uuid IS NULL OR id<>$6)), (SELECT count(*) FROM mdm_software_deployment.action_runs WHERE tenant_id=$1::uuid AND device=$3 AND (result->'evidenceRun') IS NULL AND state->>'execution' IN ('not_started','running') AND state->>'cancellation'<>'confirmed' AND deadline>$5 AND ($6::uuid IS NULL OR id<>$6))")
            .bind(tenant).bind(version).bind(device.into_uuid()).bind(key).bind(now).bind(existing).fetch_one(c).await
    })).await?;
    if active >= 128 {
        return Ok(Preparation::Waiting(std::time::Duration::from_secs(5)));
    }
    if exists {
        return Ok(Preparation::NotEligible);
    }
    Ok(Preparation::Ready(Box::new(Slot {
        occurrence,
        available,
        deadline,
        effect,
        association,
        steps: prepared,
    })))
}
pub async fn persist_effect_in(
    tx: &mut PgTransaction<'_>,
    run: Uuid,
    effect: &Effect,
) -> Result<()> {
    let tenant = tx.tenant_id().to_string();
    let effect = sqlx::types::Json(effect.clone());
    tx.with_connection(move |c| Box::pin(async move {
        sqlx::query("UPDATE mdm_software_deployment.action_runs SET software_effect=$3 WHERE tenant_id=$1::uuid AND id=$2 AND software_effect IS NULL").bind(tenant).bind(run).bind(effect).execute(c).await?;
        Ok(())
    })).await?;
    Ok(())
}

/// Receipt ordering disambiguates observations whose device clock has only second precision.
pub(crate) async fn effect_received_at(tx: &mut PgTransaction<'_>) -> Result<i64> {
    Ok(tx
        .with_connection(|c| {
            Box::pin(async move {
                sqlx::query_scalar(
                    "SELECT floor(extract(epoch FROM clock_timestamp())*1000000)::bigint",
                )
                .fetch_one(c)
                .await
            })
        })
        .await?)
}
