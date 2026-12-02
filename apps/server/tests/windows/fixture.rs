//! Concrete participants needed by this consumer's existing cases.
use crate::{assembly, authority_t2_support::Context, command_runtime_t2_support::Prepared};
use anyhow::Result;
use std::sync::Arc;
pub(super) struct Fixture {
    pub(super) resources: Prepared,
    pub(super) service: Arc<rss_mdm_device_service::control::Service>,
    pub(super) software: crate::assembly::software::Assembly,
    pub(super) registration: crate::assembly::registration::Assembly,
    pub(super) collections:
        Arc<rss_mdm_inventory_service::collection::execution::CollectionService>,
    pub(super) configuration: Arc<rss_mdm_policy_service::configuration::Transactions>,
}
impl Fixture {
    pub(super) async fn open(c: &Context) -> Result<Self> {
        Self::open_with(c, |_| {}).await
    }
    pub(super) async fn open_with(
        c: &Context,
        configure: fn(&mut serde_json::Value),
    ) -> Result<Self> {
        let resources = Prepared::open(c, configure).await?;
        let result: Result<_> = async {
            let config = &resources.config;
            let storage = &resources.storage;
            let protection = &resources.protection;
            let source = &resources.source;

            let authority = Arc::new(
                rss_mdm_software_service::deployment::managed_registration::AuthorityReader {
                    instance: config.identity.instance_id.clone(),
                    source: Arc::new(assembly::software_sources::Source(source.clone())),
                    inventory: Arc::new(assembly::software_sources::Inventory),
                    lifecycle: Arc::new(assembly::software_sources::Lifecycle),
                    protection: protection.clone(),
                    software_distribution: config.software_distribution,
                },
            );
            let registration = assembly::registration::assemble(
                storage.discovery_pool.clone(),
                config,
                &resources.background,
                storage.runtime.clone(),
                c.execution(),
                storage.audit.clone(),
                protection.clone(),
                source.clone(),
                authority.clone(),
                None,
                resources.sessions.clone(),
                storage.reconcile.clone(),
                storage.worker_budget.clone(),
            )
            .await?;
            let software = assembly::software::assemble(
                storage.discovery_pool.clone(),
                config,
                &resources.background,
                storage.runtime.clone(),
                c.execution(),
                storage.audit.clone(),
                protection.clone(),
                Arc::new(assembly::software_sources::Source(source.clone())),
                Arc::new(assembly::software_sources::Inventory),
                Arc::new(assembly::software_sources::Lifecycle),
                Arc::new(rss_mdm_software_service::preparation::Preparation::new(
                    rss_mdm_software_service::catalog::Reader::new(),
                    Default::default(),
                )),
                authority,
                registration.native_materials.clone(),
                resources.channels.clone(),
                resources.sessions.clone(),
                storage.read_pool.clone(),
                storage.reconcile.clone(),
                storage.worker_budget.clone(),
            )
            .await?;

            let configuration = assembly::policy::configuration(
                &resources.background,
                storage.runtime.clone(),
                storage.audit.clone(),
                c.execution(),
                protection.clone(),
                None,
            )
            .await?;
            let (service, _) = assembly::device_control::assemble(
                config,
                storage,
                protection.clone(),
                None,
                software.transactions.clone(),
                configuration.clone(),
                rss_device_command_postgres::CommandClock::Postgres,
            )
            .await?;
            let (collections, _) = assembly::collection::assemble(
                c.execution(),
                storage,
                source.clone(),
                protection.clone(),
            )
            .await?;
            Ok((service, software, registration, collections, configuration))
        }
        .await;
        let (resources, (service, software, registration, collections, configuration)) =
            resources.finish(result).await?;
        Ok(Self {
            resources,
            service,
            software,
            registration,
            collections,
            configuration,
        })
    }
    pub(super) async fn close(self) -> Result<()> {
        self.resources.close().await
    }
}

/// A minimally published native collection, consumed by the real Windows business participant.
pub(super) async fn native_collection(
    c: &Context,
    n: &crate::native_identity_t2_support::Native,
) -> Result<uuid::Uuid> {
    use rss_mdm_inventory::*;
    use rss_mdm_inventory_service::collection::{execution as owner, native};
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use uuid::Uuid;
    let object = rss_mdm_inventory_service::objects::DeviceObject {
        object: rss_mdm_agent_wire::ObjectRef::Endpoint(n.device),
        association_version: None,
        verified: true,
        members: vec![
            rss_mdm_registration_service::device::endpoints::PrimaryRegistration {
                device: n.device,
                channel: Channel::Mdm,
            },
        ],
    };
    let scope = crate::planning_t2_support::published(c, &object)
        .await?
        .scope;
    let rss_mdm_resource::blueprints::Definition::NativeCollection { template } =
        rss_mdm_resource::blueprints::get("windows.identity", "1")
            .unwrap()
            .definition
    else {
        unreachable!()
    };
    let mut spec = template.spec().clone();
    spec.mappings.retain(|key, _| key == "device.name");
    let template = rss_mdm_resource::NativeCollectionDefinition::new(spec)?;
    let field = builtin::fields()
        .into_iter()
        .find(|field| field.key.as_str() == "device.name")
        .unwrap();
    let definition = CollectionDefinition::new(
        "epoch-template",
        1,
        Source::MdmWindows,
        vec![CollectionField {
            definition: field.clone(),
            scope: CollectionScope::Device,
        }],
    )?;
    let policy_definition: rss_mdm_policy::Definition = serde_json::from_value(json!({
        "scope":scope,"action":{"kind":"native_collection","resource":{"id":"windows.identity","version":"1","variant":"default","platform":"windows","architecture":"x86_64"},"runLifetimeSeconds":300}
    }))?;
    policy_definition.validate()?;
    let rss_mdm_policy::Action::NativeCollection { schedule, .. } = &policy_definition.action
    else {
        unreachable!()
    };
    let frozen = owner::frozen::Published::NativeCollection {
        action: Box::new(owner::frozen::FrozenNative {
            input: owner::frozen::CollectionInput {
                platform: rss_mdm_policy::Platform::Windows,
                architecture: rss_mdm_policy::Architecture::X86_64,
                schedule: schedule.clone(),
                run_lifetime_seconds: 300,
            },
            definition: template.clone(),
            collection: definition.clone(),
            resource_digest: [7; 32],
            permissions: rss_mdm_windows_channel::collection_plan::permissions(&template)?,
        }),
        frequency: rss_mdm_policy::Frequency::EveryTrigger,
    };
    let (id, policy, version) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let at = time::OffsetDateTime::now_utc().unix_timestamp();
    let actor = rss_mdm_authorization_service::Actor::Account {
        user: c.user(Uuid::new_v4()),
    };
    let mut tx = crate::command_runtime_t2_support::seed_transaction(c).await?;
    if rss_mdm_inventory_postgres::catalog_in(&mut tx, c.tenant)
        .await?
        .definition(field.key)
        .is_err()
    {
        assert!(rss_mdm_inventory_postgres::publish_field_in(&mut tx, c.tenant, 0, &field).await?);
    }
    let frozen = serde_json::to_value(frozen)?;
    sqlx::query("INSERT INTO mdm_policy.policies(tenant_id,id,revision,current_version,version_number,state,definition,author,updated_at) VALUES($1::uuid,$2,1,$3,1,'enabled',$4,$5,$6)")
        .bind(c.tenant.to_string()).bind(policy).bind(version).bind(serde_json::to_value(policy_definition)?).bind(serde_json::to_value(actor)?).bind(at).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_policy.versions(tenant_id,id,policy,number,action_kind,frozen,fingerprint,resource,resource_version) VALUES($1::uuid,$2,$3,1,'native_collection',$4,$5,'windows.identity','1')")
        .bind(c.tenant.to_string()).bind(version).bind(policy).bind(&frozen).bind(Sha256::digest(serde_json::to_vec(&frozen)?).to_vec()).execute(&mut *tx).await?;
    native::start(
        &mut tx,
        &native::Target {
            tenant: c.tenant,
            device: n.device,
        },
        id,
        definition,
        template,
        at + 300,
    )
    .await?;
    sqlx::query("INSERT INTO mdm_inventory.collection_tasks(expected_epoch,tenant_id,id,policy_version,channel,origin,source_objects,device,occurrence,created_at,available_at,deadline,native_delivery,collection_run,dispatch_fingerprint,gateway_accepted) VALUES(current_setting('rss.execution_epoch')::bigint,$1::uuid,$2,$3,'mdm','\"policy\"',$4,$5,$2::uuid::text,$6,$6,$6+300,'prepared',$2,$7,TRUE)")
        .bind(c.tenant.to_string()).bind(id).bind(version).bind(json!([object])).bind(n.device.into_uuid()).bind(at).bind(vec![7u8;32]).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(id)
}
