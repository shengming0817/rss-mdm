//! Software execution evidence and the endpoint fence used for both delivery channels.
use crate::deployment::sources::software::SoftwareExecutionPolicy;
use crate::deployment::transactions::Transactions;
use crate::deployment::{Error, Failure, Result, scope::EffectAssociation};
use rss_mdm_agent_wire::{DeviceId, runtime as wire};
use rss_transactional_messaging_postgres::PgTransaction;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub(crate) struct EffectScope {
    pub devices: Vec<DeviceId>,
    pub association: Option<EffectAssociation>,
}

// Registration and Device association writers use the same endpoint fences.
// A participant can already hold its own endpoint lock, so never wait for its peer.
pub(crate) async fn lock_scope_in(
    service: &Transactions,
    tx: &mut PgTransaction<'_>,
    device: DeviceId,
) -> Result<EffectScope> {
    let source = service.source.clone();
    let tenant = tx.tenant_id();
    tx.with_connection(move |c| {
        Box::pin(async move {
            let scope: Result<EffectScope> = async {
                let devices = source.effect_devices(c, tenant, &device).await?;
                let acquired = rss_mdm_registration_service::lifecycle::try_lock_devices_in(
                    rss_mdm_install_support::StorageProfile::Mdm,
                    c,
                    &tenant.to_string(),
                    &devices,
                )
                .await?;
                if !acquired || devices != source.effect_devices(c, tenant, &device).await? {
                    return Err(Error::Unavailable(Failure::CommandStorage).into());
                }
                let association = if devices.len() == 2 {
                    source
                        .confirmed_effect_association(c, tenant, &device)
                        .await?
                } else {
                    None
                };
                Ok(EffectScope {
                    devices,
                    association,
                })
            }
            .await;
            Ok(scope)
        })
    })
    .await?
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

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageEffect {
    identity: String,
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
    plan: [u8; 32],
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
            if let Some(id) = package_identity(&step.action) {
                let version = crate::preparation::evidence::detected_version(&step.action);
                complete &= step_target == target
                    && !packages.iter().any(|known| {
                        known.identity == id
                            && known.target == step_target
                            && known.version != version
                    });
                if let wire::SoftwareTaskBehavior::Msix(msix) = &step.action.behavior {
                    complete &= matches!(
                        msix.container,
                        wire::SoftwareTaskMsixContainer::Package { .. }
                    ) && msix.dependencies.is_empty();
                }
                packages.push(PackageEffect {
                    identity: id,
                    version,
                    target: step_target,
                });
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

fn package_identity(action: &wire::SoftwareTaskAction) -> Option<String> {
    use wire::{SoftwareTaskBehavior as B, SoftwareTaskDetection as D};
    match &action.behavior {
        B::Msi(v) => match &v.detect {
            D::MsiProduct { product_code, .. } => {
                Uuid::parse_str(product_code.trim_matches(['{', '}']))
                    .ok()
                    .map(|id| format!("msi:{id}"))
            }
            _ => None,
        },
        B::Pkg(v) => match &v.detect {
            D::PkgReceipt { receipt, .. } => Some(format!("pkg:{receipt}")),
            _ => None,
        },
        B::Msix(v) => Some(format!(
            "msix:{}",
            crate::deployment::identity::family(&v.identity.name, &v.identity.publisher)
        )),
        _ => None,
    }
}
