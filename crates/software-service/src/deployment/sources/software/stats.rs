//! Bounded rollout reduction on the existing policy recovery worker.
//! ref: kube-rs kube-runtime/src/controller/mod.rs@1be7f0d96c3b211680b173c1fc83aa6ad4adba34
//! ref: PostgreSQL 18 docs, plpgsql-trigger.html, summary tables and change capture.
use super::*;
use sqlx::Row;
type Original = rss_mdm_registration_service::device::endpoints::PrimaryRegistration;
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Input {
    scopes: Vec<Uuid>,
    runs: Vec<Uuid>,
    revisions: Vec<i64>,
    objects: i64,
    results: i64,
    bindings: i64,
}
struct Build {
    input: Input,
    generation: Uuid,
    cursor: Option<rss_mdm_agent_wire::DeviceId>,
    complete: bool,
    counts: StageCounts,
}
impl SoftwareAssignment {
    fn stats_scopes(&self, index: usize) -> std::result::Result<Vec<Uuid>, Error> {
        let stage = self.stages().get(index).ok_or(Error::Malformed)?;
        let mut scopes = vec![self.scope, stage.scope];
        scopes.extend(self.stages()[..index].iter().map(|s| s.scope));
        Ok(scopes)
    }
    pub(super) async fn stats_input_in(
        &self,
        source: &std::sync::Arc<dyn crate::deployment::scope::Sources>,
        tx: &mut PgTransaction<'_>,
        index: usize,
    ) -> Result<Option<Input>> {
        let scopes = self.stats_scopes(index)?;
        let assignment = self.clone();
        let source = source.clone();
        let tenant = tx.tenant_id();
        Ok(tx
            .with_connection(move |c| {
                Box::pin(async move {
                    for scope in scopes {
                        rss_mdm_scope_postgres::admission_on(
                            rss_mdm_install_support::StorageProfile::Mdm,
                            c,
                            tenant,
                            scope,
                        )
                        .await?;
                    }
                    Ok(assignment
                        .stats_input_on(source.as_ref(), c, tenant, index)
                        .await)
                })
            })
            .await??)
    }
    pub(super) async fn stats_input_on(
        &self,
        source: &dyn crate::deployment::scope::Sources,
        c: &mut sqlx::PgConnection,
        tenant: rss_request_context::TenantId,
        index: usize,
    ) -> std::result::Result<Option<Input>, Error> {
        let scopes = self.stats_scopes(index)?;
        let Some(resolved) = source
            .rollout_input_on(c, tenant, &scopes, self.channel())
            .await?
        else {
            return Ok(None);
        };
        let objects = source.change_head(c, tenant).await?;
        let (results,bindings)=sqlx::query_as::<_,(i64,i64)>("SELECT coalesce((SELECT stats_revision FROM mdm_software_deployment.policy_recovery r JOIN mdm_policy.versions v ON(v.tenant_id,v.policy)=(r.tenant_id,r.policy) WHERE r.tenant_id=$1::uuid AND v.id=$2),0),coalesce((SELECT revision FROM mdm_software_deployment.software_binding_revisions WHERE tenant_id=$1::uuid),0)").bind(tenant.to_string()).bind(self.version).fetch_one(c).await.map_err(crate::deployment::database::db)?;
        Ok(Some(Input {
            scopes,
            objects,
            runs: resolved.iter().map(|r| r.run).collect(),
            revisions: resolved.iter().map(|r| r.revision).collect(),
            results,
            bindings,
        }))
    }
    #[expect(
        clippy::cognitive_complexity,
        reason = "stage checkpoint, scope revision and result revision advance atomically"
    )]
    pub(crate) async fn advance_stats_in(
        &self,
        service: &crate::deployment::queries::Admission,
        tx: &mut PgTransaction<'_>,
        policy: Uuid,
    ) -> Result<()> {
        let Some(version) = self.version else {
            return Ok(());
        };
        let now = crate::deployment::storage::now(tx).await?;
        for index in 0..self.stages().len() {
            let Some(current) = self.stats_input_in(&service.source, tx, index).await? else {
                return Ok(());
            };
            let tenant = tx.tenant_id().to_string();
            let row=tx.with_connection(move|c|Box::pin(async move {sqlx::query("SELECT input,cursor,generation,membership_complete,counts FROM mdm_software_deployment.software_stage_stats WHERE tenant_id=$1::uuid AND version=$2 AND stage=$3 FOR UPDATE").bind(tenant).bind(version).bind(index as i32).fetch_optional(c).await})).await?;
            let old = if let Some(row) = row {
                let input: Input =
                    crate::deployment::stored(serde_json::from_value(row.try_get("input")?))?;
                if input.scopes == current.scopes
                    && input.revisions == current.revisions
                    && input.objects == current.objects
                {
                    Some(Build {
                        input,
                        generation: row.try_get("generation")?,
                        cursor: row
                            .try_get::<Option<Uuid>, _>("cursor")?
                            .map(crate::deployment::database::device_id)
                            .transpose()?,
                        complete: row.try_get("membership_complete")?,
                        counts: crate::deployment::stored(serde_json::from_value(
                            row.try_get("counts")?,
                        ))?,
                    })
                } else {
                    None
                }
            } else {
                None
            };
            let mut build = old.unwrap_or_else(|| Build {
                input: Input {
                    scopes: current.scopes.clone(),
                    objects: current.objects,
                    runs: current.runs.clone(),
                    revisions: current.revisions.clone(),
                    results: current.results,
                    bindings: current.bindings,
                },
                generation: Uuid::new_v4(),
                cursor: None,
                complete: false,
                counts: StageCounts::default(),
            });
            build.counts.ready = false;
            // The parent exists before its per-target contributions, in this same transaction.
            save(tx, version, index, &build).await?;
            let mut processed = false;
            if !build.complete {
                let reader = service.source.clone();
                let tenant = tx.tenant_id();
                let runs = build.input.runs.clone();
                let cursor = build.cursor;
                let channel = self.channel();
                let page = tx
                    .with_connection(move |c| {
                        Box::pin(async move {
                            Ok(reader
                                .rollout_devices_on(c, tenant, &runs, channel, cursor)
                                .await)
                        })
                    })
                    .await??;
                build.counts.scanned += page.scanned;
                if build.counts.scanned > 1_000_000 {
                    return Err(Error::Malformed.into());
                }
                for target in page.targets {
                    self.reduce_in(service, tx, index, &target, &mut build, now)
                        .await?;
                }
                build.cursor = page.after;
                build.complete = !page.has_more;
                processed = true;
            } else if build.input.results < current.results
                || build.input.bindings < current.bindings
            {
                let results = build.input.results < current.results;
                let after = if results {
                    build.input.results
                } else {
                    build.input.bindings
                };
                let through = if results {
                    current.results
                } else {
                    current.bindings
                };
                let tenant = tx.tenant_id().to_string();
                let mut changes=tx.with_connection(move|c|Box::pin(async move {
                    let query=if results{"SELECT device,revision FROM mdm_software_deployment.software_result_changes WHERE tenant_id=$1::uuid AND policy=$4 AND revision>$2 AND revision<=$3 ORDER BY revision LIMIT 17"}else{"SELECT device,revision FROM mdm_software_deployment.software_binding_changes WHERE tenant_id=$1::uuid AND revision>$2 AND revision<=$3 AND $4::uuid IS NOT NULL ORDER BY revision LIMIT 17"};
                    sqlx::query_as::<_,(Uuid,i64)>(query).bind(tenant).bind(after).bind(through).bind(policy).fetch_all(c).await
                })).await?;
                let more = changes.len() > 16;
                changes.truncate(16);
                let next = if more {
                    changes.last().map(|r| r.1).unwrap_or(after)
                } else {
                    through
                };
                for (device, _) in changes {
                    if let Some(target) = member_in(
                        tx,
                        version,
                        index,
                        build.generation,
                        &crate::deployment::database::device_id(device)?,
                    )
                    .await?
                    {
                        self.reduce_in(service, tx, index, &target, &mut build, now)
                            .await?;
                    }
                }
                if results {
                    build.input.results = next
                } else {
                    build.input.bindings = next
                };
                processed = true;
            }
            if build.complete
                && build.input.results == current.results
                && build.input.bindings == current.bindings
            {
                let tenant = tx.tenant_id().to_string();
                let generation = build.generation;
                let mut expired=tx.with_connection(move|c|Box::pin(async move {sqlx::query_scalar::<_,serde_json::Value>("SELECT target FROM mdm_software_deployment.software_stats_members WHERE tenant_id=$1::uuid AND version=$2 AND stage=$3 AND generation=$4 AND waiting_until<=$5 ORDER BY waiting_until,device LIMIT 17").bind(tenant).bind(version).bind(index as i32).bind(generation).bind(now).fetch_all(c).await})).await?;
                let more = expired.len() > 16;
                expired.truncate(16);
                processed |= !expired.is_empty();
                for target in expired {
                    self.reduce_in(
                        service,
                        tx,
                        index,
                        &crate::deployment::stored(serde_json::from_value(target))?,
                        &mut build,
                        now,
                    )
                    .await?;
                }
                build.counts.ready = !more;
                if build.counts.ready {
                    build.counts.as_of = Some(now);
                }
            }
            save(tx, version, index, &build).await?;
            if processed {
                return Ok(());
            }; // One membership/change/expiry page per transaction.
        }
        Ok(())
    }
    #[expect(
        clippy::cognitive_complexity,
        reason = "one ordered result reduction preserves effect identities and bounded snapshot accounting"
    )]
    async fn reduce_in(
        &self,
        service: &crate::deployment::queries::Admission,
        tx: &mut PgTransaction<'_>,
        index: usize,
        target: &Original,
        build: &mut Build,
        now: i64,
    ) -> Result<()> {
        let version = self.version.ok_or(Error::Malformed)?;
        let tenant = tx.tenant_id().to_string();
        let device = target.device;
        let generation = build.generation;
        let old:Option<serde_json::Value>=tx.with_connection(move|c|Box::pin(async move {sqlx::query_scalar("SELECT counts FROM mdm_software_deployment.software_stats_members WHERE tenant_id=$1::uuid AND version=$2 AND stage=$3 AND device=$4 AND generation=$5").bind(tenant).bind(version).bind(index as i32).bind(device.into_uuid()).bind(generation).fetch_optional(c).await})).await?;
        let old: StageCounts = match old {
            Some(v) => crate::deployment::stored(serde_json::from_value(v))?,
            None => StageCounts::default(),
        };
        let mut count = StageCounts {
            total: 1,
            ..Default::default()
        };
        let tenant = tx.tenant_id().to_string();
        let device = target.device;
        let prefix = format!("software:stage:{}:%", self.stages()[index].scope);
        let stage = self.stages()[index].scope;
        use crate::deployment::actions::effect::{Effect, EffectQuery, lock_scope_in};
        let proof_input: Option<sqlx::types::Json<Effect>> = tx.with_connection({
            let tenant=tenant.clone();
            move |c| Box::pin(async move {
                sqlx::query_scalar("SELECT wanted FROM mdm_software_deployment.software_stage_evidence WHERE tenant_id=$1::uuid AND policy_version=$2 AND stage=$3 AND device=$4")
                .bind(tenant).bind(version).bind(stage).bind(device.into_uuid()).fetch_optional(c).await
            })
        }).await?;
        let verified = if let Some(wanted) = proof_input {
            let scope = lock_scope_in(&service.source, tx, device)
                .await?
                .ok_or(Error::Conflict)?;
            let proof = EffectQuery {
                version,
                stage,
                device,
                now,
                existing: None,
            }
            .assess(tx, &scope, wanted.0)
            .await?
            .proof();
            let peer = scope
                .devices
                .iter()
                .find(|id| **id != device)
                .map(|id| id.into_uuid());
            let tenant = tenant.clone();
            tx.with_connection(move |c| Box::pin(async move {
                sqlx::query("UPDATE mdm_software_deployment.software_stage_evidence SET evidence_run=$5,peer=$6 WHERE tenant_id=$1::uuid AND policy_version=$2 AND stage=$3 AND device=$4 AND (evidence_run,peer) IS DISTINCT FROM ($5,$6)")
                   .bind(tenant).bind(version).bind(stage).bind(device.into_uuid()).bind(proof).bind(peer).execute(c).await?;
                Ok(())
            })).await?;
            Some(proof.is_some())
        } else {
            None
        };
        let result=tx.with_connection(move|c|Box::pin(async move {sqlx::query_as::<_,(serde_json::Value,Option<serde_json::Value>)>("SELECT state,result FROM mdm_software_deployment.action_runs WHERE tenant_id=$1::uuid AND policy_version=$2 AND device=$3 AND occurrence LIKE $4 ORDER BY created_at DESC,id DESC LIMIT 1").bind(tenant).bind(version).bind(device.into_uuid()).bind(prefix).fetch_optional(c).await})).await?;
        let mut waiting_until = None;
        if let Some((state, result)) = result {
            count.reported = u64::from(result.is_some());
            let effect = result.as_ref().and_then(|r| r["effect"].as_str());
            count.unknown = u64::from(effect == Some("unknown") || state["execution"] == "unknown");
            count.waiting_reboot = u64::from(effect == Some("waiting_reboot"));
            count.failed = u64::from(effect == Some("failed"));
            count.verified = u64::from(effect == Some("verified"));
            let lease = state["delivery"]["leaseUntil"].as_i64();
            if matches!(self.intent(), SoftwareIntent::AvailableInstall)
                && state["execution"] == "not_started"
                && state["cancellation"] == "none"
                && matches!(
                    state["delivery"]["kind"].as_str(),
                    Some("claimed" | "received")
                )
                && lease.is_some_and(|at| at > now)
            {
                count.waiting_user = 1;
                waiting_until = lease;
            }
        }
        if let Some(verified) = verified {
            count.verified = u64::from(verified);
            count.reported = count.reported.max(count.verified);
        }
        count.unsupported_capability = 1;
        if self.channel() == rss_mdm_inventory::Channel::Mdm {
            if let crate::deployment::native_software::TargetAdmission::Eligible(
                crate::deployment::native_software::NativeTarget {
                    target: current,
                    platform,
                    architecture,
                },
            ) = crate::deployment::native_software::target_admission_in(
                service.inventory.clone(),
                tx,
                &target.device,
            )
            .await?
                && current.device == target.device
                && self.variant(platform, architecture).is_some()
                && self
                    .admitted_in(service, tx, platform, architecture)
                    .await?
                    .is_some()
            {
                count.unsupported_capability = 0;
            }
        } else {
            for binding in crate::deployment::agent_facts::agent_targets_in(
                tx,
                service.agent_store.clone(),
                vec![target.device],
            )
            .await?
            {
                if binding.device == target.device
                    && self.supported_in(service, tx, &binding.binding).await?
                {
                    count.unsupported_capability = 0;
                }
            }
        }
        macro_rules! replace {($($field:ident),*)=>{$(build.counts.$field=build.counts.$field.checked_sub(old.$field).and_then(|v|v.checked_add(count.$field)).ok_or(Error::Malformed)?;)*};}
        replace!(
            total,
            reported,
            waiting_user,
            unknown,
            waiting_reboot,
            failed,
            verified,
            unsupported_capability
        );
        let tenant = tx.tenant_id().to_string();
        let device = target.device;
        let target = crate::deployment::checked_input(serde_json::to_value(target))?;
        let counts = crate::deployment::checked_input(serde_json::to_value(count))?;
        tx.with_connection(move|c|Box::pin(async move {sqlx::query("INSERT INTO mdm_software_deployment.software_stats_members(tenant_id,version,stage,device,generation,target,counts,waiting_until) VALUES($1::uuid,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(tenant_id,version,stage,device) DO UPDATE SET generation=EXCLUDED.generation,target=EXCLUDED.target,counts=EXCLUDED.counts,waiting_until=EXCLUDED.waiting_until").bind(tenant).bind(version).bind(index as i32).bind(device.into_uuid()).bind(generation).bind(target).bind(counts).bind(waiting_until).execute(c).await?;Ok(())})).await?;
        Ok(())
    }
}
async fn member_in(
    tx: &mut PgTransaction<'_>,
    version: Uuid,
    index: usize,
    generation: Uuid,
    device: &rss_mdm_agent_wire::DeviceId,
) -> Result<Option<Original>> {
    let tenant = tx.tenant_id().to_string();
    let device = device.to_owned();
    let target:Option<serde_json::Value>=tx.with_connection(move|c|Box::pin(async move {sqlx::query_scalar("SELECT target FROM mdm_software_deployment.software_stats_members WHERE tenant_id=$1::uuid AND version=$2 AND stage=$3 AND generation=$4 AND device=$5").bind(tenant).bind(version).bind(index as i32).bind(generation).bind(device.into_uuid()).fetch_optional(c).await})).await?;
    target
        .map(|v| crate::deployment::stored(serde_json::from_value(v)))
        .transpose()
}
async fn save(
    tx: &mut PgTransaction<'_>,
    version: Uuid,
    index: usize,
    build: &Build,
) -> Result<()> {
    let tenant = tx.tenant_id().to_string();
    let input = crate::deployment::checked_input(serde_json::to_value(&build.input))?;
    let cursor = build.cursor;
    let generation = build.generation;
    let complete = build.complete;
    let ready = build.counts.ready;
    let counts = crate::deployment::checked_input(serde_json::to_value(&build.counts))?;
    tx.with_connection(move|c|Box::pin(async move {sqlx::query("INSERT INTO mdm_software_deployment.software_stage_stats(tenant_id,version,stage,input,cursor,generation,membership_complete,ready,counts) VALUES($1::uuid,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(tenant_id,version,stage) DO UPDATE SET input=EXCLUDED.input,cursor=EXCLUDED.cursor,generation=EXCLUDED.generation,membership_complete=EXCLUDED.membership_complete,ready=EXCLUDED.ready,counts=EXCLUDED.counts").bind(tenant).bind(version).bind(index as i32).bind(input).bind(cursor.map(|id| id.into_uuid())).bind(generation).bind(complete).bind(ready).bind(counts).execute(c).await?;Ok(())})).await?;
    Ok(())
}

impl SoftwareAssignment {
    /// A stage transition wakes discovery once; closed stages need no per-device polling.
    pub(crate) async fn release_gates_in(
        &self,
        source: &std::sync::Arc<dyn crate::deployment::scope::Sources>,
        tx: &mut PgTransaction<'_>,
    ) -> Result<bool> {
        let Some(version) = self.version else {
            return Ok(false);
        };
        let now = crate::deployment::storage::now(tx).await?;
        let mut counts = std::collections::BTreeMap::new();
        for index in 0..self.stages().len() {
            counts.insert(index, self.counts_in(source, tx, index).await?);
        }
        let mut released = false;
        for (index, stage) in self.stages().iter().enumerate() {
            let previous = index.checked_sub(1).and_then(|i| counts.get(&i));
            let known =
                stage.minimum_verified_percent.is_none() || previous.is_some_and(|v| v.ready);
            let open = known
                && stage.open(
                    now,
                    previous.map_or(0, |v| v.total),
                    previous.map_or(0, |v| v.verified),
                );
            let tenant = tx.tenant_id().to_string();
            let changed:Option<bool>=tx.with_connection(move|c|Box::pin(async move {sqlx::query_scalar("UPDATE mdm_software_deployment.software_stage_stats SET gate_open=$4 WHERE tenant_id=$1::uuid AND version=$2 AND stage=$3 AND gate_open IS DISTINCT FROM $4 RETURNING gate_open").bind(tenant).bind(version).bind(index as i32).bind(open).fetch_optional(c).await})).await?;
            released |= changed == Some(true);
        }
        if released {
            let tenant = tx.tenant_id().to_string();
            tx.with_connection(move |c| Box::pin(async move {
                sqlx::query("UPDATE mdm_software_deployment.policy_recovery r SET dispatch_revision=r.dispatch_revision+1 FROM mdm_policy.versions v WHERE r.tenant_id=$1::uuid AND v.tenant_id=r.tenant_id AND v.id=$2 AND r.policy=v.policy").bind(tenant).bind(version).execute(c).await?; Ok(())
            })).await?;
        }
        Ok(released)
    }
}
