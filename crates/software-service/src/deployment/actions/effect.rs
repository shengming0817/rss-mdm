//! Software execution evidence and the endpoint fence used for both delivery channels.
use crate::deployment::scope::Sources;
use crate::deployment::sources::software::SoftwareExecutionPolicy;
use crate::deployment::{Error, Result, scope::EffectAssociation};
use rss_mdm_agent_wire::{DeviceId, runtime as wire};
use rss_transactional_messaging_postgres::PgTransaction;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use uuid::Uuid;

pub(crate) struct EffectScope {
    pub devices: Vec<DeviceId>,
    pub association: Option<EffectAssociation>,
}

// Registration and Device association writers use the same endpoint fences.
// A participant can already hold its own endpoint lock, so never wait for its peer.
pub(crate) async fn lock_scope_in(
    source: &Arc<dyn Sources>,
    tx: &mut PgTransaction<'_>,
    device: DeviceId,
) -> Result<Option<EffectScope>> {
    let source = source.clone();
    let tenant = tx.tenant_id();
    tx.with_connection(move |c| {
        Box::pin(async move {
            let scope: Result<Option<EffectScope>> = async {
                let devices = source.effect_devices(c, tenant, &device).await?;
                let acquired = rss_mdm_registration_service::lifecycle::try_lock_devices_in(
                    rss_mdm_install_support::StorageProfile::Mdm,
                    c,
                    &tenant.to_string(),
                    &devices,
                )
                .await?;
                if !acquired || devices != source.effect_devices(c, tenant, &device).await? {
                    return Ok(None);
                }
                let association = if devices.len() == 2 {
                    source
                        .confirmed_effect_association(c, tenant, &device)
                        .await?
                } else {
                    None
                };
                Ok(Some(EffectScope {
                    devices,
                    association,
                }))
            }
            .await;
            Ok(scope)
        })
    })
    .await?
}

/// Both rollout and dispatch use the same reduction and registration coordinates.
pub(crate) struct EffectQuery {
    pub version: Uuid,
    pub stage: Uuid,
    pub device: DeviceId,
    pub now: i64,
    pub existing: Option<Uuid>,
}
#[derive(sqlx::FromRow)]
pub(crate) struct Assessment {
    pub pending: bool,
    pub last: Option<i64>,
    pub satisfied: Option<Uuid>,
    pub failures: i64,
    pub attempts: i64,
}
impl Assessment {
    pub fn proof(&self) -> Option<Uuid> {
        self.satisfied.filter(|_| !self.pending)
    }
}
impl EffectQuery {
    pub async fn assess(
        self,
        tx: &mut PgTransaction<'_>,
        scope: &EffectScope,
        effect: Effect,
    ) -> Result<Assessment> {
        let tenant = tx.tenant_id().to_string();
        let devices = scope
            .devices
            .iter()
            .map(|id| id.into_uuid())
            .collect::<Vec<_>>();
        let association = scope.association;
        Ok(tx
            .with_connection(move |c| {
                Box::pin(async move {
                    sqlx::query_as(include_str!("effect-admission.sql"))
                        .bind(tenant)
                        .bind(sqlx::types::Json(effect))
                        .bind(devices)
                        .bind(self.version)
                        .bind(self.now)
                        .bind(format!("software:stage:{}:%", self.stage))
                        .bind(self.existing)
                        .bind(self.device.into_uuid())
                        .bind(association.map(|a| a.id))
                        .bind(association.map(|a| a.version))
                        .fetch_one(c)
                        .await
                })
            })
            .await?)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Target {
    Device,
    User { identity: String },
}
impl From<&wire::SoftwareExecutionTarget> for Target {
    fn from(value: &wire::SoftwareExecutionTarget) -> Self {
        match value {
            wire::SoftwareExecutionTarget::Device => Self::Device,
            wire::SoftwareExecutionTarget::User { identity, .. } => Self::User {
                identity: identity.clone(),
            },
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Intent {
    Install,
    Uninstall,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageEffect {
    identity: String,
    msix: Option<wire::SoftwareTaskMsixIdentity>,
    proven: bool,
    version: String,
    target: Target,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Effect {
    channel: rss_mdm_policy::SoftwareChannel,
    resource: String,
    version: String,
    digest: [u8; 32],
    intent: Intent,
    target: Target,
    pub(super) plan: [u8; 32],
    packages: Vec<PackageEffect>,
    complete: bool,
}

impl Effect {
    pub(crate) fn is_removal(&self) -> bool {
        self.intent == Intent::Uninstall
    }

    pub(crate) fn native(
        policy: &SoftwareExecutionPolicy,
        package: &crate::deployment::native::Package,
    ) -> Self {
        let frozen = &policy.assignment.frozen;
        Self {
            channel: frozen.channel,
            resource: frozen.resource.clone(),
            version: frozen.version.clone(),
            digest: frozen.resource_digest,
            intent: Intent::Install,
            target: Target::Device,
            plan: package.artifact.sha256,
            packages: vec![PackageEffect {
                identity: package.effect_identity(),
                msix: match &package.identity {
                    crate::deployment::native::Identity::Msix { identity, .. } => {
                        Some(crate::preparation::map_msix_identity(identity))
                    }
                    _ => None,
                },
                proven: true,
                version: package.effect_version(),
                target: Target::Device,
            }],
            complete: true,
        }
    }

    pub(crate) fn agent(
        policy: &SoftwareExecutionPolicy,
        steps: &[wire::SoftwareTaskStep],
    ) -> Result<Self> {
        let root = steps.last().ok_or(Error::Malformed)?;
        let target = Target::from(&root.target);
        let mut packages = Vec::<PackageEffect>::new();
        let mut plan = Sha256::new();
        let mut complete = true;
        for step in steps {
            let step_target = Target::from(&step.target);
            // The step ID binds the immutable variant. Installation identity survives logout.
            plan.update(step.step_id);
            plan.update(Sha256::digest(crate::deployment::checked_input(
                serde_json::to_vec(&step_target),
            )?));
            let version = crate::preparation::evidence::detected_version(&step.action);
            if let Some(package) = package_effect(&step.action.behavior, version, step_target) {
                complete &= package.proven
                    && !packages.iter().any(|known| {
                        known.identity == package.identity
                            && known.target == package.target
                            && known != &package
                    });
                packages.push(package);
            } else {
                complete = false;
            }
        }
        let frozen = &policy.assignment.frozen;
        Ok(Self {
            channel: frozen.channel,
            resource: frozen.resource.clone(),
            version: frozen.version.clone(),
            digest: frozen.resource_digest,
            intent: if policy.assignment.intent()
                == rss_mdm_policy::SoftwareIntent::ExplicitUninstall
            {
                Intent::Uninstall
            } else {
                Intent::Install
            },
            target,
            plan: plan.finalize().into(),
            packages,
            complete,
        })
    }
}

fn package_effect(
    behavior: &wire::SoftwareTaskBehavior,
    version: String,
    target: Target,
) -> Option<PackageEffect> {
    use wire::{SoftwareTaskBehavior as B, SoftwareTaskDetection as D};
    let (identity, msix, proven) = match behavior {
        B::Msi(v) => match &v.detect {
            D::MsiProduct { product_code, .. } => {
                let id = Uuid::parse_str(product_code.trim_matches(['{', '}'])).ok()?;
                (format!("msi:{id}"), None, true)
            }
            _ => return None,
        },
        B::Pkg(v) => match &v.detect {
            D::PkgReceipt { receipt, .. } => (format!("pkg:{receipt}"), None, true),
            _ => return None,
        },
        B::Msix(v) => (
            format!(
                "msix:{}",
                crate::deployment::identity::family(&v.identity.name, &v.identity.publisher)
            ),
            Some(v.identity.clone()),
            matches!(v.container, wire::SoftwareTaskMsixContainer::Package { .. })
                && v.dependencies.is_empty(),
        ),
        _ => return None,
    };
    Some(PackageEffect {
        identity,
        msix,
        proven,
        version,
        target,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn msix_family_matches_conflicts_but_only_a_single_package_proves_the_whole_step() {
        let identity = json!({"name":"Acme.Editor","publisher":"CN=Acme","version":[1,0,0,0],"architecture":"x86_64","resourceId":""});
        let package = json!({"kind":"package","installer":"installer"});
        let mut resource = identity.clone();
        resource["resourceId"] = json!("en");
        let bundle = json!({"kind":"bundle","installer":"installer","members":[
            {"path":"app.msix","identity":identity,"length":3,"sha256":vec![1;32]},
            {"path":"resources.msix","identity":resource,"length":3,"sha256":vec![2;32]}]});
        let family = crate::deployment::identity::family("Acme.Editor", "CN=Acme");
        for (container, dependencies, complete) in [
            (package.clone(), json!([]), true),
            (bundle, json!([]), false),
            (package, json!([identity]), false),
        ] {
            let behavior=serde_json::from_value(json!({"kind":"msix","container":container,"identity":identity,
                "dependencies":dependencies,"deployment":{"kind":"device_provisioning"},"minimumOs":[10,0,19041,0],
                "requireSideload":true,"allowUnsigned":false,"uninstall":true,"upgrade":"in_place",
                "invocation":{"runAs":"system","arguments":[],"environment":{},"timeoutSeconds":60,"outputBytes":4096,
                "exitCodes":{"success":[0],"reboot":[]}}})).unwrap();
            let package = package_effect(&behavior, "1.0.0.0".into(), Target::Device).unwrap();
            assert_eq!(
                (package.identity.as_str(), package.proven),
                (format!("msix:{family}").as_str(), complete)
            );
            let wire::SoftwareTaskBehavior::Msix(mut other) = behavior else {
                unreachable!()
            };
            other.identity.architecture = wire::SoftwareTaskMsixArchitecture::Neutral;
            let neutral = package_effect(
                &wire::SoftwareTaskBehavior::Msix(other),
                "1.0.0.0".into(),
                Target::Device,
            )
            .unwrap();
            assert_eq!(package.identity, neutral.identity);
            assert_ne!(
                serde_json::to_value(package).unwrap(),
                serde_json::to_value(neutral).unwrap()
            );
        }
    }
}
