//! Apple-owned legal material, dispatch and publication rows for real protocol consumers.
use crate::{
    authority_t2_support::Context,
    native_identity_t2_support::{self as identity, Native},
};
use anyhow::Result;
use rss_mdm_device_service::control::{Create, authority::Authority};
use rss_mdm_native_protection::{ProtectionContext, Protector};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use uuid::Uuid;
pub fn context(user: bool) -> rss_mdm_apple_mdm::applicability::Context {
    use rss_mdm_apple_mdm::applicability::*;
    Context {
        version: Some(Version::parse("26.0").unwrap()),
        channel: if user { Channel::User } else { Channel::Device },
        enrollment: Enrollment::Device,
        supervised: Some(true),
        automated_enrollment: Some(true),
        user_approved: Some(true),
        apple_silicon: Some(true),
    }
}
pub async fn apple(
    c: &Context,
    n: &Native,
    key: Arc<Protector>,
    users: &[String],
) -> Result<(
    Arc<rss_mdm_apple_channel::Apple>,
    rss_mdm_registration_service::DevicePrincipal,
)> {
    apple_with_providers(
        c,
        n,
        key,
        users,
        Arc::new(rss_mdm_pki_service::providers::Providers::new(vec![])?),
    )
    .await
}
#[allow(
    clippy::cognitive_complexity,
    reason = "one legal material fixture prepares the existing native protocol proof"
)]
pub async fn apple_with_providers(
    c: &Context,
    n: &Native,
    key: Arc<Protector>,
    users: &[String],
    providers: Arc<rss_mdm_pki_service::providers::Providers>,
) -> Result<(
    Arc<rss_mdm_apple_channel::Apple>,
    rss_mdm_registration_service::DevicePrincipal,
)> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let cert = std::fs::read_to_string(n.directory.join("runtime.pem"))?;
    let private = std::fs::read(n.directory.join("runtime.pk8"))?;
    let der = identity::der("x509", &n.directory.join("runtime.pem")).await?;
    let public = openssl::pkey::PKey::private_key_from_pkcs8(&private)?.public_key_to_der()?;
    use x509_cert::der::{Decode, EncodePem};
    let expires = i64::try_from(
        x509_cert::Certificate::from_der(&der)?
            .tbs_certificate
            .validity
            .not_after
            .to_unix_duration()
            .as_secs(),
    )?;
    let mut hash = Sha256::new();
    hash.update((der.len() as u64).to_be_bytes());
    hash.update(&der);
    let digest = format!("{:x}", hash.finalize());
    let mut tx = crate::command_runtime_t2_support::seed_transaction(c).await?;
    for purpose in ["apns", "profile"] {
        let id = Uuid::new_v4();
        let aad = ProtectionContext::new(
            c.tenant,
            &format!("{purpose}:1:{id}"),
            "apple.runtime.private-key",
            1,
        )?
        .derive();
        let sealed = key.seal_bytes(&private, &aad)?;
        sqlx::query("INSERT INTO mdm_apple_runtime.heads(tenant_id,purpose,revision,desired_revision) VALUES($1::uuid,$2,1,1)").bind(c.tenant.to_string()).bind(purpose).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO mdm_apple_runtime.versions(tenant_id,purpose,revision,key_id,public_digest,private_key,csr,certificate,certificate_digest,expires_at,selected,topic) VALUES($1::uuid,$2,1,$3,$4,$5,$6,$7,$8,$9,true,$10)").bind(c.tenant.to_string()).bind(purpose).bind(id).bind(format!("{:x}",Sha256::digest(&public))).bind(sealed).bind(std::fs::read_to_string(n.directory.join("runtime.csr"))?).bind(&cert).bind(&digest).bind(expires).bind(if purpose=="apns"{Some("com.apple.mgmt.rss-t2")}else{None}).execute(&mut *tx).await?;
    }
    sqlx::query("INSERT INTO mdm_apple_runtime.identity(tenant_id,challenge_id,notify_id) VALUES($1::uuid,'challenge','notify') ON CONFLICT DO NOTHING").bind(c.tenant.to_string()).execute(&mut *tx).await?;
    tx.commit().await?;
    let root_pem = x509_cert::Certificate::from_der(&n.root)?
        .to_pem(x509_cert::der::pem::LineEnding::LF)?
        .into_bytes();
    let loaded = rss_mdm_apple_channel::runtime_materials::runtime::load(
        &c.database.apple_store(),
        c.tenant,
        &key,
        std::slice::from_ref(&root_pem),
        now,
    )
    .await?;
    let authority = rss_mdm_device_trust::apple::AppleDeviceTrust::from_trust(
        rss_mdm_device_trust::DeviceTrust::new(
            n.trust.clone(),
            rss_mdm_agent_wire::pki::Purpose::Apple,
            now,
        )?,
    )?;
    let checked = authority.verify(
        &[tokio_rustls::rustls::pki_types::CertificateDer::from(
            n.certificate.clone(),
        )],
        now,
    )?;
    let credential = rss_mdm_registration_service::device::ChannelMount::new(
        rss_mdm_install_support::StorageProfile::Mdm,
        rss_mdm_inventory::ReportSource::MdmApple,
        rss_mdm_registration_service::Purpose::Primary,
    )
    .credential(c.execution(), checked.fingerprint())?;
    let p = crate::device::DeviceService::new(c.database.registration(), c.audit.clone())
        .management_principal(&credential)
        .await?;
    seed_channels(c, n, &key, users).await?;
    let push = rss_mdm_apple_channel::push::Push::from_bytes(
        loaded.apns_topic.clone(),
        &loaded.apns_certificate,
        &loaded.apns_private_key,
        Arc::new(identity::Clock),
    )?;

    let apple = Arc::new(rss_mdm_apple_channel::Apple::new(
        key,
        rss_mdm_apple_channel::Config {
            management: rss_mdm_apple_channel::Origin {
                origin: "https://localhost".into(),
            },
            apns_topic: loaded.apns_topic,
            identity_seed: rss_mdm_apple_channel::IdentitySeed {
                challenge_id: "challenge".into(),
                notify_id: "notify".into(),
            },
        },
        authority,
        loaded.profile,
        Arc::new(push),
        loaded.binding,
        providers,
    ));
    Ok((apple, p))
}
pub(super) async fn seed_channels(
    c: &Context,
    n: &Native,
    key: &Protector,
    users: &[String],
) -> Result<()> {
    let mut tx = crate::command_runtime_t2_support::seed_transaction(c).await?;
    sqlx::query("INSERT INTO mdm_apple.devices (tenant_id, device, udid, state, access_rights) VALUES (CAST($1 AS uuid), $2, $3, 'active', 8191)").bind(c.tenant.to_string()).bind(n.device.into_uuid()).bind(n.device.to_string()).execute(&mut *tx).await?;
    for user in std::iter::once("").chain(users.iter().map(String::as_str)) {
        let aad = ProtectionContext::new(
            c.tenant,
            &serde_json::to_string(&(n.device, user, 1i64))?,
            "apple.push.material",
            1,
        )?
        .derive();
        let compare = ProtectionContext::new(
            c.tenant,
            &serde_json::to_string(&(n.device, user, 0i64))?,
            "apple.push.compare",
            1,
        )?
        .derive();
        let bytes = serde_json::to_vec(&json!({"token":[1,2,3],"magic":"native-t2"}))?;
        sqlx::query("INSERT INTO mdm_apple.channels (tenant_id, device, user_key, state, material, material_digest, token_revision) VALUES (CAST($1 AS uuid), $2, $3, 'active', $4, $5, 1)").bind(c.tenant.to_string()).bind(n.device.into_uuid()).bind(user).bind(key.seal_bytes(&bytes,&aad)?).bind(key.mac(&bytes,&compare)?.to_vec()).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}
/// Seed a genuinely published command with its immutable protected input and exact authority.
pub async fn operation(
    c: &Context,
    n: &Native,
    key: &Protector,
    input: &Create,
    authority: Authority,
    policy: Option<Uuid>,
) -> Result<()> {
    seed_operation(
        c,
        n,
        key,
        OperationSeed {
            id: input.operation_id,
            input: serde_json::to_value(input)?,
            digest: input.digest(key, c.tenant, &n.device)?.as_bytes().to_vec(),
            authority: serde_json::to_value(authority)?,
            policy,
            configuration: false,
        },
    )
    .await
}
struct OperationSeed {
    id: Uuid,
    input: serde_json::Value,
    digest: Vec<u8>,
    authority: serde_json::Value,
    policy: Option<Uuid>,
    configuration: bool,
}
async fn seed_operation(
    c: &Context,
    n: &Native,
    key: &Protector,
    seed: OperationSeed,
) -> Result<()> {
    let OperationSeed {
        id,
        input,
        digest,
        authority,
        policy,
        configuration,
    } = seed;
    #[derive(serde::Serialize)]
    struct Identity<'a> {
        operation: Uuid,
        device: &'a rss_mdm_agent_wire::DeviceId,
    }
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Metadata<'a> {
        platform: &'a str,
        purpose: rss_mdm_registration_service::Purpose,
        deadline: i64,
        input_version: &'a str,
        target: &'a serde_json::Value,
    }
    let meta = Metadata {
        platform: "macos",
        purpose: rss_mdm_registration_service::Purpose::Primary,
        deadline: input["deadline"].as_i64().unwrap(),
        input_version: input["inputVersion"].as_str().unwrap(),
        target: &input["target"],
    };
    let owner = serde_json::to_string(&Identity {
        operation: id,
        device: &n.device,
    })?;
    let field = serde_json::to_string(&("native.operation.input/v1", &meta))?;
    let sealed = key.seal_bytes(
        &serde_json::to_vec(&input)?,
        &ProtectionContext::new(c.tenant, &owner, &field, 1)?.derive(),
    )?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let command_device = Uuid::new_v4();
    let mut tx = crate::command_runtime_t2_support::seed_transaction(c).await?;
    let device:Uuid=sqlx::query_scalar("INSERT INTO mdm_access.command_authorities (tenant_id, device, command_device, generation, epoch) VALUES (CAST($1 AS uuid), $2, $3, 1, 1) ON CONFLICT (tenant_id, device) DO UPDATE SET device = excluded.device RETURNING command_device").bind(c.tenant.to_string()).bind(n.device.into_uuid()).bind(command_device).fetch_one(&mut *tx).await?;
    sqlx::query("INSERT INTO rss_device_command.authorities(tenant_id,device_id,generation,authority_epoch) VALUES($1::uuid,$2,1,1) ON CONFLICT DO NOTHING").bind(c.tenant.to_string()).bind(device).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO rss_device_command.commands(tenant_id,command_id,device_id,generation,authority_epoch,expected_digest,deadline,queued_at,outbox_domain,outbox_message_id,outbox_fingerprint,status,dispatched_at,version) VALUES($1::uuid,$2,$3,1,1,$4,$5,$6,'mdm.commands.v1',$2,$4,'published',$6,2)").bind(c.tenant.to_string()).bind(id.to_string()).bind(device).bind(digest).bind(input["deadline"].as_i64().unwrap()*1_000_000).bind(now*1_000_000).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_apple.native_commands (tenant_id, id, device) VALUES (CAST($1 AS uuid), $2, $3)").bind(c.tenant.to_string()).bind(id).bind(n.device.into_uuid()).execute(&mut *tx).await?;
    if configuration {
        sqlx::query("INSERT INTO mdm_planning.configuration_operations (expected_epoch,tenant_id, id, device, request, input_context, fingerprint, generation, epoch, authority, dispatch_fingerprint, gateway_accepted, policy_version) VALUES (current_setting('rss.execution_epoch')::bigint,CAST($1 AS uuid), $2, $3, $4, $5, $6, 1, 1, $7, $6, TRUE, $8)").bind(c.tenant.to_string()).bind(id).bind(n.device.into_uuid()).bind(sealed).bind(serde_json::to_value(meta)?).bind(vec![1u8;32]).bind(authority).bind(policy).execute(&mut *tx).await?;
    } else {
        sqlx::query("INSERT INTO mdm_devices.control_operations (expected_epoch,tenant_id, id, device, request, input_context, fingerprint, generation, epoch, authority, dispatch_fingerprint, gateway_accepted, source_kind, policy_version) VALUES (current_setting('rss.execution_epoch')::bigint,CAST($1 AS uuid), $2, $3, $4, $5, $6, 1, 1, $7, $6, TRUE, $8, $9)").bind(c.tenant.to_string()).bind(id).bind(n.device.into_uuid()).bind(sealed).bind(serde_json::to_value(meta)?).bind(vec![1u8;32]).bind(authority).bind(if policy.is_some(){"policy"}else{"direct"}).bind(policy).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}
/// Existing authenticated platform reports used by management admission.
pub(crate) async fn applicability_evidence(
    tx: &mut sqlx::PgConnection,
    c: &Context,
    n: &Native,
    protection: &Protector,
    operation: Uuid,
    silicon: Option<bool>,
    version: Option<&str>,
) -> Result<()> {
    let mut facts = plist::Dictionary::new();
    if let Some(v) = version {
        facts.insert("OSVersion".into(), plist::Value::String(v.into()));
    }
    if let Some(v) = silicon {
        facts.insert("IsAppleSilicon".into(), plist::Value::Boolean(v));
    }
    for (phase, key, facts) in [
        ("resolve_device", "QueryResponses", facts),
        ("resolve_security", "SecurityInfo", plist::Dictionary::new()),
    ] {
        let id = Uuid::new_v4();
        let body = plist::Value::Dictionary(plist::Dictionary::from_iter([(
            key.to_owned(),
            plist::Value::Dictionary(facts),
        )]));
        let mut bytes = Vec::new();
        body.to_writer_xml(&mut bytes)?;
        let owner = serde_json::to_string(&(n.device, id))?;
        let response = protection.seal_bytes(
            &bytes,
            &ProtectionContext::new(c.tenant, &owner, "apple.attempt.response", 1)?.derive(),
        )?;
        let request = protection.seal_bytes(
            &bytes,
            &ProtectionContext::new(c.tenant, &owner, "apple.attempt.request", 1)?.derive(),
        )?;
        sqlx::query("INSERT INTO mdm_apple.attempts (tenant_id, id, device, operation, phase, request, state, response, response_digest, received_at, accepted, deadline) VALUES (CAST($1 AS uuid), $2, $3, $4, $5, $6, 'acknowledged', $7, $8, CAST(EXTRACT(EPOCH FROM clock_timestamp()) AS bigint), TRUE, clock_timestamp() + CAST('5 minutes' AS interval))")
            .bind(c.tenant.to_string()).bind(id).bind(n.device.into_uuid()).bind(operation).bind(phase).bind(request).bind(response).bind(Sha256::digest(&bytes).to_vec()).execute(&mut *tx).await?;
    }
    Ok(())
}
pub async fn publication(
    c: &Context,
    n: &Native,
    key: &Protector,
    user: &str,
) -> Result<(Uuid, String, String)> {
    use rss_mdm_apple_mdm::native::{
        ddm::DeclarationInput,
        input::{FieldValue as F, Fields},
    };
    use rss_mdm_policy_service::configuration::{
        Configuration, NativeTarget, Owner, Protected, Task, frozen::Frozen,
    };
    use std::collections::BTreeMap;
    let id = Uuid::new_v4();
    let policy = Uuid::new_v4();
    let version = Uuid::new_v4();
    let declaration = DeclarationInput {
        identifier: "subscriptions".into(),
        declaration_type: "com.apple.configuration.management.status-subscriptions".into(),
        payload: Fields(BTreeMap::from([(
            "StatusItems".into(),
            F::Array(vec![F::Dictionary(Fields(BTreeMap::from([(
                "Name".into(),
                F::String("management.declarations".into()),
            )])))]),
        )])),
    };
    let native = Configuration {
        target: NativeTarget::User {
            user_id: user.into(),
        },
        apply: Task::Macos {
            request: rss_mdm_apple_mdm::native::request::Request::Declarations {
                declarations: vec![declaration.clone()],
                assets: vec![],
            },
        },
        remove: None,
    };
    native.validate()?;
    let unit = native.unit_key(key, c.tenant, &n.device)?;
    let owner = format!("configuration:{unit}");
    let frozen = Frozen::Configuration {
        native: Protected::seal(key, c.tenant, Owner::Policy { policy, version }, &native)?,
        platform: rss_mdm_policy::Platform::Macos,
        exit: rss_mdm_policy::Exit::Retain,
        resource_digest: [1; 32],
    };
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let definition: rss_mdm_policy::Definition = serde_json::from_value(
        json!({"scope":Uuid::new_v4(),"action":{"resource":{"id":"ddm-native-fixture","version":"v1","platform":"macos","architecture":"aarch64","variant":"default"},"kind":"configuration"}}),
    )?;
    definition.validate()?;
    let actor = rss_mdm_authorization_service::Actor::Account {
        user: c.user(Uuid::new_v4()),
    };
    let frozen = serde_json::to_value(frozen)?;
    let mut tx = crate::command_runtime_t2_support::seed_transaction(c).await?;
    sqlx::query("INSERT INTO mdm_policy.policies(tenant_id,id,revision,current_version,version_number,state,definition,author,updated_at) VALUES($1::uuid,$2,1,$3,1,'enabled',$4,$5,$6)").bind(c.tenant.to_string()).bind(policy).bind(version).bind(serde_json::to_value(definition)?).bind(serde_json::to_value(actor)?).bind(now).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_policy.versions(tenant_id,id,policy,number,action_kind,resource,resource_version,frozen,fingerprint) VALUES($1::uuid,$2,$3,1,'configuration','ddm-native-fixture','v1',$4,$5)").bind(c.tenant.to_string()).bind(version).bind(policy).bind(&frozen).bind(Sha256::digest(serde_json::to_vec(&frozen)?).to_vec()).execute(&mut *tx).await?;
    tx.commit().await?;
    let input = native.request(id, version.to_string(), now + 300, false)?;
    let authority = json!({"kind":"policy","origin":"policy","source_objects":[],"unit":unit,"required":input.task.permissions()?,"tenant":c.tenant.to_string(),"policy":policy,"version":version,"device":n.device,"remove":false});
    seed_operation(
        c,
        n,
        key,
        OperationSeed {
            id,
            input: serde_json::to_value(&input)?,
            digest: input.digest(key, c.tenant, &n.device)?.as_bytes().to_vec(),
            authority,
            policy: Some(version),
            configuration: true,
        },
    )
    .await?;
    let publication = json!({"input_version":version.to_string(),"version":id.to_string(),"owner":owner,"inputs":[declaration],"assets":[],"context":context(true),"legacy":[]});
    let aad = ProtectionContext::new(
        c.tenant,
        &serde_json::to_string(&(n.device, user, id))?,
        "apple.ddm.publication",
        1,
    )?
    .derive();
    let mut tx = crate::command_runtime_t2_support::seed_transaction(c).await?;
    sqlx::query("INSERT INTO mdm_apple.declarations (tenant_id, operation, device, user_key, owner, snapshot) VALUES (CAST($1 AS uuid), $2, $3, $4, $5, $6)").bind(c.tenant.to_string()).bind(id).bind(n.device.into_uuid()).bind(user).bind(owner).bind(key.seal_bytes(&serde_json::to_vec(&publication)?,&aad)?).execute(&mut *tx).await?;
    tx.commit().await?;
    let token = declaration
        .compile(
            &id.to_string(),
            &rss_mdm_apple_mdm::native::Target {
                context: &context(true),
                access_rights: &[],
            },
        )?
        .server_token()
        .to_string();
    Ok((id, version.to_string(), token))
}
