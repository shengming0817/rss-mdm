//! RSS custody consumes the DA binding while authenticated Agent coordinates bind wire encryption.
use super::*;
use anyhow::Context as _;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use rss_mdm_agent_wire::runtime as w;
use rss_mdm_device_access_postgres::device_access::participants::AccessRecovery;
use rss_mdm_device_access_postgres::{self as pg, device_access as access};
use rss_mdm_install_support::StorageProfile;
use rss_mdm_recovery_credentials::tasks::product::Product;
use rss_mdm_registration_service::{DevicePrincipal, device::endpoints::DaRegistration};

const SID: &str = "S-1-5-21-1-2-3-1001";

async fn transaction(
    pool: &sqlx::PgPool,
    tenant: Uuid,
) -> Result<sqlx::Transaction<'_, sqlx::Postgres>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(tenant.to_string())
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

fn envelope(
    task: &w::AccessTaskSpec,
    subject: &w::CredentialSubject,
    recipient: &recovery::Recipient,
) -> Result<w::CredentialEscrow> {
    let aad = task.material_aad(subject, 0)?;
    let mut key = [0; 32];
    let mut nonce = [0; 12];
    openssl::rand::rand_bytes(&mut key)?;
    openssl::rand::rand_bytes(&mut nonce)?;
    let cipher = ring::aead::LessSafeKey::new(
        ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &key)
            .map_err(|_| anyhow::anyhow!("escrow test AES key"))?,
    );
    let mut ciphertext = URL_SAFE_NO_PAD.encode([83; 32]).into_bytes();
    cipher
        .seal_in_place_append_tag(
            ring::aead::Nonce::assume_unique_for_key(nonce),
            ring::aead::Aad::from(aad),
            &mut ciphertext,
        )
        .map_err(|_| anyhow::anyhow!("escrow test encryption"))?;
    let public = openssl::pkey::PKey::public_key_from_der(&recipient.public_key_der()?)?;
    let mut encrypt = openssl::encrypt::Encrypter::new(&public)?;
    encrypt.set_rsa_padding(openssl::rsa::Padding::PKCS1_OAEP)?;
    encrypt.set_rsa_oaep_md(openssl::hash::MessageDigest::sha256())?;
    encrypt.set_rsa_mgf1_md(openssl::hash::MessageDigest::sha256())?;
    let mut wrapped = vec![0; encrypt.encrypt_len(&key)?];
    let len = encrypt.encrypt(&key, &mut wrapped)?;
    wrapped.truncate(len);
    Ok(w::CredentialEscrow {
        definition_digest: task.definition_digest,
        materials: vec![w::CredentialEnvelope {
            subject: subject.clone(),
            expected_revision: 0,
            wrapped_key: STANDARD.encode(wrapped),
            nonce,
            ciphertext: STANDARD.encode(ciphertext),
        }],
    })
}

async fn material_count(c: &Context, tenant: Uuid) -> Result<(i64, i64)> {
    Ok(sqlx::query_as("SELECT (SELECT count(*) FROM rss_da.recovery_entries WHERE tenant_id=$1),(SELECT count(*) FROM rss_da.recovery_versions WHERE tenant_id=$1)")
        .bind(tenant).fetch_one(&c.operator).await?)
}

pub(super) async fn seed_windows_binding(
    tx: &mut sqlx::PgConnection,
    tenant: Uuid,
    installation: Uuid,
    da: &DaRegistration,
    person: Uuid,
    target: access::account_delivery::Target,
) -> Result<access::Binding> {
    let account = w::AccessAccount::Windows {
        sid: SID.into(),
        authority: w::AccessWindowsAuthority::Local,
    };
    let configuration = w::AccessConfiguration {
        mac: None,
        windows: w::AccessWindowsConfiguration::RssFactor {
            accounts: vec![w::AccessWindowsKind::Local],
        },
        self_enrollment: false,
        enabled: true,
        role: None,
    };
    seed_binding(
        tx,
        tenant,
        da.device,
        rss_mdm_device_access::Person {
            instance: installation,
            principal: person,
        },
        account,
        configuration,
        Some(target),
    )
    .await
}

pub(super) async fn seed_binding(
    tx: &mut sqlx::PgConnection,
    tenant: Uuid,
    device: rss_mdm_agent_wire::DeviceId,
    person: rss_mdm_device_access::Person,
    account: w::AccessAccount,
    configuration: w::AccessConfiguration,
    target: Option<access::account_delivery::Target>,
) -> Result<access::Binding> {
    let publication = rss_mdm_agent_wire::da::Publication {
        managed_fields: vec![],
        id: Uuid::new_v4(),
        revision: 1,
        version: Uuid::new_v4(),
        target: rss_mdm_agent_wire::da::Target::Device { device },
        enabled: true,
        configuration: configuration.clone(),
    };
    let binding = access::Binding {
        operation_id: Uuid::new_v4(),
        account_disposition: w::AccessAccountDisposition::Keep,
        id: Uuid::new_v4(),
        tenant,
        device,

        person,
        origin: access::Origin::SelfEnrollment,
        generation: 3,
        factor_generation: 4,
        revision: 1,
        state: rss_mdm_device_access::State::Pending,
        intent: rss_mdm_device_access::AccountIntent::Existing {
            account: account.clone(),
        },
        account: Some(account.clone()),
        policy: publication.id,
        policy_version: publication.version,
        configuration,
        received_revision: None,
        applied_revision: None,
        account_delivery: target,
        deployment_application: None,
        effect: None,
        applied_windows: None,
        created_by_rss: false,
    };
    rss_mdm_policy_postgres::device_access::publish_on(
        tx,
        tenant,
        &publication,
        0,
        serde_json::json!({"kind":"system"}),
        now(),
    )
    .await?;
    access::storage::insert_in(tx, &binding).await?;
    Ok(binding)
}

#[expect(
    clippy::cognitive_complexity,
    reason = "one RSS material lifecycle proves wire AAD, DA custody, settlement and resolver behavior against the same committed and revoked delivery"
)]
pub(super) async fn verify(
    c: &Arc<Context>,
    agent: &DevicePrincipal,
    da: &DaRegistration,
    person: Uuid,
    management: &pg::Service,
) -> Result<()> {
    let tenant = Uuid::parse_str(&c.tenant.to_string())?;
    let mut tx = seed(c).await?;
    let mut binding = seed_windows_binding(
        &mut tx,
        tenant,
        agent.installation(),
        da,
        person,
        access::account_delivery::Target::Agent {
            agent: pg::delivery::Agent {
                installation: agent.installation(),
                device: *agent.device(),
            },
            epoch: agent.epoch(),
            revision: 1,
        },
    )
    .await?;
    let account = binding.account.clone().context("fixture account")?;
    tx.commit().await?;
    let context: serde_json::Value = sqlx::query_scalar(
        "SELECT execution_context FROM mdm_agent.bindings WHERE tenant_id=$1 AND device=$2",
    )
    .bind(tenant)
    .bind(agent.device().into_uuid())
    .fetch_one(&c.operator)
    .await?;
    let access_run = Box::pin(admit_pending_access(
        c,
        agent,
        &binding,
        serde_json::from_value(context)?,
    ))
    .await?;
    let protection = protection(c, "old")?;
    let eligibility = Arc::new(pg::recovery::eligibility::AccessEligibility { admission: None });
    let materials = pg::recovery::AccessMaterials::new(protection.clone(), eligibility.clone());
    let pool = c.inputs.pool(&c.profile, "mdm_command_runtime").await?;
    let mut tx = transaction(&pool, tenant).await?;
    let plan = materials.plan(&mut tx, &binding, now()).await?;
    tx.rollback().await?;
    let task = w::AccessTaskSpec {
        wire_version: w::WIRE_VERSION,
        tenant_id: tenant,
        device_id: *agent.device(),

        platform: w::TaskPlatform::Windows,
        architecture: w::TaskArchitecture::X86_64,
        task_id: Uuid::new_v4(),
        attempt_id: Uuid::new_v4(),
        permit: w::TaskPermit::Start,
        expires_at: now() + 300,
        deadline: now() + 600,
        binding_id: binding.id,
        instance_id: binding.person.instance,
        principal_id: binding.person.principal,
        binding_generation: binding.generation,
        factor_generation: binding.factor_generation,
        revision: binding.revision,
        definition_digest: binding.definition_digest()?,
        action: w::AccessAction::Apply {
            account: account.clone(),
            configuration: binding.configuration.clone(),
        },
        windows: Some(plan),
        authorization: w::TaskAuthorization::Policy {
            policy_id: binding.policy,
            policy_version: binding.policy_version,
        },
    };
    task.validate().context("validate the RSS access task")?;
    let subject = w::CredentialSubject::RssLogin {
        binding: binding.id,
        binding_generation: binding.generation,
        sid: SID.into(),
    };
    let escrow = envelope(&task, &subject, &recipient(c)?)?;
    let before = material_count(c, tenant).await?;
    let mut wrong_generation = task.clone();
    wrong_generation.device_id = rss_mdm_agent_wire::DeviceId::new_v4();
    let wrong_envelope = envelope(&wrong_generation, &subject, &recipient(c)?)?;
    let mut tx = transaction(&pool, tenant).await?;
    let stale = materials
        .escrow(&mut tx, &wrong_generation, &wrong_envelope)
        .await;
    assert!(
        matches!(stale, Err(pg::Error::Conflict)),
        "valid ciphertext for a different Agent device must not acquire DA custody: {stale:?}"
    );
    tx.rollback().await?;
    let mut da_wire = task.clone();
    da_wire.device_id = da.device;
    let mut tx = transaction(&pool, tenant).await?;
    assert!(
        materials.escrow(&mut tx, &da_wire, &escrow).await.is_err(),
        "DA coordinates cannot substitute the Agent wire AAD"
    );
    tx.rollback().await?;
    assert_eq!(material_count(c, tenant).await?, before);
    let mut tx = transaction(&pool, tenant).await?;
    let receipts = materials.escrow(&mut tx, &task, &escrow).await?;
    assert_eq!(receipts.len(), 1);
    let facts = w::AccessRssFacts {
        factor_generation: binding.factor_generation,
        recovery: receipts[0].clone(),
    };
    materials.settle(&mut tx, &task, &facts).await?;
    let coordinates = recovery::storage::coordinates_in(
        materials.custody(),
        &mut tx,
        tenant,
        &da.device,
        facts.recovery.material,
        facts.recovery.version,
    )
    .await
    .context("load the escrowed DA material coordinates")?;
    assert_eq!(coordinates.profile, StorageProfile::Da);
    assert_eq!(coordinates.binding.device, da.device);
    assert_ne!(coordinates.binding.device, task.device_id);
    assert_eq!(
        recovery::storage::secret_in(materials.custody(), &mut tx, &protection.keys, &coordinates)
            .await?
            .expose(),
        URL_SAFE_NO_PAD.encode([83; 32]).as_bytes()
    );
    let current =
        recovery::storage::current_in(materials.custody(), &mut tx, tenant, &coordinates.binding)
            .await?
            .unwrap();
    assert_eq!(current.validity, recovery::Validity::Verified);
    assert!(current.escrowed);
    binding.state = rss_mdm_device_access::State::Active;
    binding.received_revision = Some(binding.revision);
    binding.applied_revision = Some(binding.revision);
    binding.applied_windows = Some(w::AccessWindowsFacts::RssFactor(facts.clone()));
    binding.effect = Some(w::AccessEffect::Applied {
        account,
        role: w::AccessRole::Standard,
        mac: None,
        windows: binding.applied_windows.clone(),
    });
    access::storage::save_in(&mut tx, &binding, binding.revision).await?;
    let target = recovery::tasks::Target {
        device: *agent.device(),
    };
    let rotate = rss_mdm_policy::CredentialOperation::RotateRssLogin {
        binding: binding.id,
        binding_generation: binding.generation,
        sid: SID.into(),
    };
    assert_eq!(
        eligibility
            .resolve(&mut tx, tenant, &rotate, &target)
            .await?,
        coordinates.binding
    );
    let mut stale_target = target.clone();
    stale_target.device = rss_mdm_agent_wire::DeviceId::new_v4();
    assert!(matches!(
        eligibility
            .resolve(&mut tx, tenant, &rotate, &stale_target)
            .await,
        Err(recovery::Error::Forbidden)
    ));
    tx.commit().await?;
    assert_eq!(
        material_count(c, tenant).await?,
        (before.0 + 1, before.1 + 1)
    );
    Box::pin(verify_access_recovery(
        c,
        access_run,
        agent,
        &binding,
        protection.clone(),
        &task,
        &escrow,
    ))
    .await
    .context("recover access and credential runs using their actual owners")?;
    let accepted = material_count(c, tenant).await?;
    let prior_revision: i64 = sqlx::query_scalar(
        "SELECT revision FROM rss_da.agent_delivery WHERE tenant_id=$1 AND da_device=$2",
    )
    .bind(tenant)
    .bind(da.device.into_uuid())
    .fetch_one(&c.operator)
    .await?;
    Box::pin(super::da_authorization::set_delivery(
        c,
        management,
        agent,
        da,
        prior_revision,
        false,
    ))
    .await?;
    let mut tx = transaction(&pool, tenant).await?;
    assert!(matches!(
        materials.escrow(&mut tx, &task, &escrow).await,
        Err(pg::Error::Forbidden)
    ));
    assert!(matches!(
        materials.settle(&mut tx, &task, &facts).await,
        Err(pg::Error::Forbidden)
    ));
    assert!(matches!(
        eligibility.resolve(&mut tx, tenant, &rotate, &target).await,
        Err(recovery::Error::Forbidden)
    ));
    tx.rollback().await?;
    assert_eq!(material_count(c, tenant).await?, accepted);
    Box::pin(super::da_authorization::set_delivery(
        c,
        management,
        agent,
        da,
        prior_revision + 1,
        true,
    ))
    .await?;
    let mut tx = transaction(&pool, tenant).await?;
    assert!(matches!(
        materials.escrow(&mut tx, &task, &escrow).await,
        Err(pg::Error::Forbidden)
    ));
    tx.rollback().await?;
    let fresh = Box::pin(super::da_authorization::unbind(c, management, &binding)).await?;
    assert!(
        matches!(fresh.account_delivery,Some(access::account_delivery::Target::Agent{agent:target,epoch,revision})
        if revision==prior_revision+2 && target.device==*agent.device() && target.installation==agent.installation() && epoch==agent.epoch())
    );
    pool.close().await;
    Ok(())
}

/// A DA-targeted run belongs to the standalone DA path. The same UUID on a visible
/// credential run remains unambiguous under the MDM command read role and its RLS.
async fn directory_da_target_isolation(
    c: &Context,
    binding: &access::Binding,
    agent: &DevicePrincipal,
    id: Uuid,
) -> Result<()> {
    use crate::assembly::operation_reads::sources::Scope;
    use rss_mdm_management_http::operation_reads::SCHEMA;
    let mut tx = seed(c).await?;
    let epoch: Uuid =
        sqlx::query_scalar("SELECT epoch FROM rss_da.devices WHERE tenant_id=$1 AND id=$2")
            .bind(binding.tenant)
            .bind(binding.device.into_uuid())
            .fetch_one(&mut *tx)
            .await?;
    let mut targeted = binding.clone();
    targeted.account_delivery = Some(access::account_delivery::Target::Da {
        installation: agent.installation(),
        epoch,
    });
    let at = now();
    sqlx::query("INSERT INTO rss_da.access_runs(expected_epoch,tenant_id,id,policy_version,origin,access_binding,device,occurrence,created_at,available_at,deadline,state,da_target)
        VALUES(current_setting('rss.execution_epoch')::bigint,$1,$2,$3,'\"human\"',$4,$5,$6,$7,$7,$8,$9,$10)")
        .bind(binding.tenant).bind(id).bind(binding.policy_version).bind(serde_json::to_value(&targeted)?)
        .bind(binding.device.into_uuid()).bind(id.to_string()).bind(at).bind(at+300)
        .bind(serde_json::to_value(rss_mdm_task_state::RunState::new(at+300,at)?)?)
        .bind(serde_json::json!({"installation":agent.installation(),"epoch":epoch,"authority":null}))
        .execute(&mut *tx).await?;
    sqlx::query("SET LOCAL ROLE da_service")
        .execute(&mut *tx)
        .await?;
    let q = SCHEMA.parse(&format!("filter=id=={id}"))?;
    let scope = Scope::new(
        c.tenant.to_string(),
        Some(vec![agent.device().into_uuid()]),
        &q,
    );
    let mut sql = sqlx::QueryBuilder::new("");
    scope.page(&mut sql, None, 2)?;
    let rows: Vec<(serde_json::Value, bool)> = sql.build_query_as().fetch_all(&mut *tx).await?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0["id"], serde_json::json!(id));
    assert!(
        !rows[0].1,
        "the MDM read role excludes the standalone DA target"
    );
    credential_visibility(&mut tx, binding.tenant, id).await?;
    tx.rollback().await?;
    Ok(())
}

async fn credential_visibility(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    id: Uuid,
) -> Result<()> {
    sqlx::query("RESET ROLE").execute(&mut **tx).await?;
    let targeted: Uuid = sqlx::query_scalar("SELECT id FROM rss_da.credential_runs WHERE tenant_id=$1 AND da_execution IS NOT NULL ORDER BY id LIMIT 1")
        .bind(tenant).fetch_one(&mut **tx).await?;
    sqlx::query("CREATE ROLE da_timeline_reader IN ROLE mdm_identity_runtime,mdm_access")
        .execute(&mut **tx)
        .await?;
    for (role, expected) in [
        ("SET LOCAL ROLE mdm_identity_runtime", (false, true)),
        ("SET LOCAL ROLE mdm_command_runtime", (true, false)),
        ("SET LOCAL ROLE mdm_access", (true, true)),
        ("SET LOCAL ROLE da_timeline_reader", (true, true)),
        ("SET LOCAL ROLE da_service", (true, true)),
    ] {
        sqlx::raw_sql(role).execute(&mut **tx).await?;
        let visible: (bool,bool) = sqlx::query_as("SELECT EXISTS(SELECT FROM rss_da.credential_runs WHERE tenant_id=$1 AND id=$2), EXISTS(SELECT FROM rss_da.credential_runs WHERE tenant_id=$1 AND id=$3)")
            .bind(tenant).bind(id).bind(targeted).fetch_one(&mut **tx).await?;
        assert_eq!(visible, expected, "{role}");
        sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
            .bind(Uuid::new_v4().to_string())
            .execute(&mut **tx)
            .await?;
        let cross_tenant: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM rss_da.access_runs WHERE tenant_id=$1) OR EXISTS(SELECT FROM rss_da.credential_runs WHERE tenant_id=$1)")
            .bind(tenant).fetch_one(&mut **tx).await?;
        assert!(!cross_tenant, "{role} could see another tenant's task");
        sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
            .bind(tenant.to_string())
            .execute(&mut **tx)
            .await?;
        sqlx::query("RESET ROLE").execute(&mut **tx).await?;
    }
    Ok(())
}

async fn check_remapped_projection(c: &Context, run: Uuid) -> Result<()> {
    crate::assembly::execution_owners_t2::with_registered(c, None, async {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let retry: bool = sqlx::query_scalar("SELECT o.status='pending' AND o.settlement_disposition IS NOT DISTINCT FROM 'retry'
                    AND NOT r.gateway_accepted AND NOT EXISTS (SELECT FROM rss_transactional_messaging.inbox i
                      WHERE (i.tenant_id,i.message_id)=(o.tenant_id,o.message_id) AND i.consumer_group='mdm.registration.access.dispatch' AND i.disposition IS NOT NULL)
                    FROM rss_da.access_runs r JOIN rss_transactional_messaging.outbox o
                      ON o.tenant_id=r.tenant_id AND o.message_id='access.'||r.id::text
                    WHERE r.tenant_id=$1::uuid AND r.id=$2")
                    .bind(c.tenant.to_string()).bind(run).fetch_one(&c.operator).await?;
                if retry {
                    return Ok::<_, anyhow::Error>(());
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }).await.context("the original DA source did not yield to a changed recipient")??;
        Ok(())
    }).await
}

/// Recovery must read Agent liveness from its owner even though the run and binding live in DA.
#[expect(
    clippy::cognitive_complexity,
    reason = "the same frozen DA and Agent runs must survive recovery while live and lose execution after either registration is revoked"
)]
async fn verify_access_recovery(
    c: &Arc<Context>,
    id: Uuid,
    agent: &DevicePrincipal,
    binding: &access::Binding,
    protection: Arc<recovery::Protection>,
    task: &w::AccessTaskSpec,
    escrow: &w::CredentialEscrow,
) -> Result<()> {
    use access::execution;
    use rss_mdm_task_state::{Cancellation, Execution, RunState};
    let (pg, execution_binding) = crate::identity::runtime_inputs(
        &c.inputs.database(&c.profile, "mdm_command_runtime"),
        &c.inputs.installation.target,
        &c.inputs.installation.lineage,
    )
    .context("prepare the command worker runtime inputs")?;
    let runtime = Arc::new(
        rss_transactional_messaging_postgres::PgRuntime::connect(
            pg.with_pool_limits(0, 2),
            crate::lifecycle::RuntimeTimer,
            execution_binding,
        )
        .await
        .context("connect the command worker runtime")?,
    );
    let budget =
        rss_mdm_audit_integration::budget::AuditBudget::new(std::time::Duration::from_secs(10));
    let audit = Arc::new(
        c.audit
            .on_runtime(runtime.clone(), c.execution(), &budget.control())
            .await
            .context("bind Audit to the command worker runtime")?,
    );
    let service = execution::Service::new(
        execution::Transactions::bind(
            runtime.clone(),
            c.execution(),
            audit.clone(),
            Arc::new(execution::Materials {
                accepting: true,
                agent_store: Arc::new(
                    rss_mdm_agent_channel::enrollment_facts::EnrollmentFacts::new(
                        StorageProfile::Mdm,
                    ),
                ),
                capacity: Arc::new(crate::assembly::capacity::Capacity),
                recovery: Some(Arc::new(pg::recovery::AccessMaterials::new(
                    protection.clone(),
                    Arc::new(pg::recovery::eligibility::AccessEligibility { admission: None }),
                ))),
                platform: Arc::new(pg::platform_sso::Observation),
            }),
        )
        .await
        .context("bind the DA access execution owner")?,
    );
    let at = now();
    let state = RunState::new(at + 600, at)?;
    let original = serde_json::to_value(&state)?;
    let (
        credential,
        [
            credential_id,
            revoked_da_credential_id,
            retirement_credential_id,
        ],
    ) = credential_runs::<3>(
        c,
        agent,
        binding,
        protection.clone(),
        &runtime,
        &audit,
        &original,
        at,
        true,
    )
    .await
    .context("prepare the RSS credential execution owner and frozen run")?;
    directory_da_target_isolation(c, binding, agent, credential_id)
        .await
        .context("verify DA task directory before dispatch")?;
    // Poll the registered host on its own task, outside the nested device recovery future.
    let host = c.clone();
    tokio::task::spawn_local(async move { check_agent_projection(&host, id, credential_id).await })
        .await?
        .context("check the registered DA projections")?;
    // Diagnostic lookup uses the actual DA authority and the original frozen registration.
    let account = c
        .account(&[rss_mdm_authorization_service::Permission::OperationRead])
        .await?;
    let proof = rss_mdm_authorization_service::session::SessionAuthority::new(c.authority.clone())
        .authenticate(
            c.execution(),
            &c.access().for_product(StorageProfile::Da),
            account.credential()?,
            rss_request_context::Deadline::from_timeout(
                &rss_mdm_audit_integration::budget::RuntimeTimer,
                std::time::Duration::from_secs(8),
            )
            .expect("bounded fixture deadline"),
        )
        .await?;
    let mut locator = rss_mdm_audit_integration::operation::OperationLocator {
        product: StorageProfile::Da,
        owner: rss_mdm_audit_integration::operation::OperationOwner::CredentialTask,
        operation_id: credential_id,
        actor: None,
        instance: None,
        target: None,
        device: Some(*agent.device()),
    };
    let read_pool = c.inputs.pool(&c.profile, "da_access").await?;
    let mut read = read_pool.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(c.tenant.to_string())
        .execute(&mut *read)
        .await?;
    let value = recovery::tasks::queries::diagnostic_on(
        &mut read,
        &proof,
        proof.authorization()?,
        &locator,
    )
    .await?
    .expect("retained DA credential task");
    assert_eq!(value.task_id, credential_id);
    assert_eq!(value.device, *agent.device());
    locator.device = Some(rss_mdm_agent_wire::DeviceId::new_v4());
    assert!(
        recovery::tasks::queries::diagnostic_on(
            &mut read,
            &proof,
            proof.authorization()?,
            &locator
        )
        .await?
        .is_none()
    );
    locator.product = StorageProfile::Mdm;
    assert!(
        recovery::tasks::queries::diagnostic_on(
            &mut read,
            &proof,
            proof.authorization()?,
            &locator
        )
        .await
        .is_err()
    );
    read.rollback().await?;
    read_pool.close().await;
    async fn recover(
        c: &Context,
        runtime: &rss_transactional_messaging_postgres::PgRuntime,
        audit: &rss_mdm_audit_integration::AuditStore,
        service: &execution::Service,
        id: Uuid,
    ) -> Result<RunState, execution::Error> {
        let request = rss_mdm_audit_integration::RequestAudit::new(
            rss_mdm_audit_integration::Origin::Request,
            StorageProfile::Da,
            c.execution(),
            "da-recovery-proof",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        execution::transaction::run(
            audit,
            runtime,
            c.execution(),
            &request,
            (service, id, c.execution()),
            |ctx, tx| {
                Box::pin(async move {
                    execution::recovery::recover_one(ctx.2, ctx.0, tx, ctx.1).await?;
                    Ok(execution::storage::read_run(tx, ctx.1).await?.state)
                })
            },
        )
        .await
    }
    // Keep the original frozen binding and a live task, then withdraw its selected Policy
    // before the registered consumer sees this source. Recovery must cancel the same run.
    let withdrawn = Uuid::new_v4();
    let remapped = Uuid::new_v4();
    let mut setup = seed(c).await?;
    sqlx::query("INSERT INTO rss_da.access_runs(expected_epoch,tenant_id,id,policy_version,origin,access_binding,device,occurrence,created_at,available_at,deadline,state,dispatch_fingerprint)
        SELECT expected_epoch,tenant_id,new_id,policy_version,origin,access_binding,device,new_id::text,created_at,available_at,deadline,state,dispatch_fingerprint FROM rss_da.access_runs CROSS JOIN unnest($3::uuid[]) AS new_id WHERE tenant_id=$1::uuid AND id=$2")
        .bind(c.tenant.to_string()).bind(id).bind([withdrawn, remapped].as_slice()).execute(&mut *setup).await?;
    setup.commit().await?;
    // The current recipient is busy after a management rebind. The frozen run must be
    // evaluated while that fence is still held, without waiting for the replacement Agent.
    let replacement = rss_mdm_agent_wire::DeviceId::try_from(Uuid::new_v4())?;
    let mut setup = seed(c).await?;
    let previous: (Uuid, i64) = sqlx::query_as("SELECT agent_device,revision FROM rss_da.agent_delivery WHERE tenant_id=$1 AND da_device=$2 AND enabled")
        .bind(binding.tenant).bind(binding.device.into_uuid()).fetch_one(&mut *setup).await?;
    sqlx::query("UPDATE rss_da.agent_delivery SET agent_device=$3,revision=revision+1 WHERE tenant_id=$1 AND da_device=$2")
        .bind(binding.tenant).bind(binding.device.into_uuid()).bind(replacement.into_uuid()).execute(&mut *setup).await?;
    setup.commit().await?;
    let mut replacement_lock = seed(c).await?;
    assert!(
        rss_mdm_registration_service::lifecycle::try_lock_devices_in(
            StorageProfile::Mdm,
            &mut replacement_lock,
            &c.tenant.to_string(),
            &[replacement]
        )
        .await?
    );
    crate::command_runtime_t2_support::queue_run_source(c, "rss_da.access_runs", withdrawn).await?;
    let host = c.clone();
    tokio::task::spawn_local(async move { check_remapped_projection(&host, withdrawn).await })
        .await??;
    let cancelled = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        recover(c, &runtime, &audit, &service, remapped),
    )
    .await
    .context("stale DA run waited for replacement Agent")??;
    assert_eq!(cancelled.cancellation, Cancellation::Confirmed);
    replacement_lock.rollback().await?;
    let mut setup = seed(c).await?;
    sqlx::query("UPDATE rss_da.agent_delivery SET agent_device=$3,revision=$4 WHERE tenant_id=$1 AND da_device=$2")
        .bind(binding.tenant).bind(binding.device.into_uuid()).bind(previous.0).bind(previous.1).execute(&mut *setup).await?;
    let change = sqlx::query("UPDATE rss_da.policies SET state='disabled' WHERE tenant_id=$1 AND id=$2 AND state='enabled'")
        .bind(binding.tenant).bind(binding.policy).execute(&mut *setup).await?;
    assert_eq!(change.rows_affected(), 1);
    setup.commit().await?;
    let host = c.clone();
    tokio::task::spawn_local(async move {
        use crate::command_runtime_t2_support as command;
        let table = "rss_da.access_runs";
        let group = "mdm.registration.access.dispatch";
        crate::assembly::execution_owners_t2::with_registered(&host, None, async {
            command::wait_for_run_projection(&host, table, withdrawn, "access", group, false)
                .await?;
            command::check_owner_projection(&host, table, withdrawn, group, false, 0).await
        })
        .await
    })
    .await??;
    assert_eq!(
        recover(c, &runtime, &audit, &service, withdrawn)
            .await?
            .cancellation,
        Cancellation::Confirmed
    );
    let mut setup = seed(c).await?;
    sqlx::query("UPDATE rss_da.policies SET state='enabled' WHERE tenant_id=$1 AND id=$2")
        .bind(binding.tenant)
        .bind(binding.policy)
        .execute(&mut *setup)
        .await?;
    setup.commit().await?;
    let current = recover(c, &runtime, &audit, &service, id)
        .await
        .context("recover the live DA access run")?;
    assert_eq!(current.execution, Execution::NotStarted);
    assert_eq!(
        current.cancellation,
        Cancellation::None,
        "DA-owned recovery must not classify the real Agent registration as missing from rss_da"
    );
    let current_credential = recover_credential(c, &runtime, &audit, &credential, credential_id)
        .await
        .context("recover the live RSS credential run")?;
    assert_eq!(current_credential.execution, Execution::NotStarted);
    assert_eq!(
        current_credential.cancellation,
        Cancellation::None,
        "RSS credential recovery also reads transport registration from the Agent owner"
    );
    let mut setup = seed(c).await?;
    sqlx::query("UPDATE mdm_access.devices SET state = 'revoked' WHERE tenant_id = $1 AND id = $2")
        .bind(binding.tenant)
        .bind(agent.device().into_uuid())
        .execute(&mut *setup)
        .await?;
    setup
        .commit()
        .await
        .context("revoke the Agent registration in its tenant")?;
    let retired_agent = recover(c, &runtime, &audit, &service, id)
        .await
        .context("recover the DA access run after Agent revocation")?;
    assert_eq!(retired_agent.cancellation, Cancellation::Confirmed);
    assert_eq!(
        recover_credential(c, &runtime, &audit, &credential, credential_id)
            .await
            .context("recover the RSS credential run after Agent revocation")?
            .cancellation,
        Cancellation::Confirmed
    );
    let mut setup = seed(c).await?;
    sqlx::query("UPDATE mdm_access.devices SET state = 'active' WHERE tenant_id = $1 AND id = $2")
        .bind(binding.tenant)
        .bind(agent.device().into_uuid())
        .execute(&mut *setup)
        .await?;
    sqlx::query("UPDATE rss_da.devices SET state = 'revoked' WHERE tenant_id = $1 AND id = $2")
        .bind(binding.tenant)
        .bind(binding.device.into_uuid())
        .execute(&mut *setup)
        .await?;
    setup
        .commit()
        .await
        .context("restore the Agent and revoke the DA registration in their tenant")?;
    assert!(
        matches!(
            recover(c, &runtime, &audit, &service, id).await,
            Err(execution::Error::Forbidden | execution::Error::Conflict)
        ),
        "a retired DA anchor must reject access recovery even for a previously cancelled run"
    );
    assert_eq!(
        recover_credential(c, &runtime, &audit, &credential, revoked_da_credential_id)
            .await
            .context("recover the RSS credential run after DA revocation")?
            .cancellation,
        Cancellation::Confirmed,
        "retired DA material authority withdraws an otherwise live Agent credential run"
    );
    let mut setup = seed(c).await?;
    sqlx::query("UPDATE rss_da.devices SET state = 'active' WHERE tenant_id = $1 AND id = $2")
        .bind(binding.tenant)
        .bind(binding.device.into_uuid())
        .execute(&mut *setup)
        .await?;
    setup.commit().await?;
    // Independent disabled-host state leaves the enabled revocation proofs above meaningful.
    let (disabled_credential, [disabled_id]) = credential_runs::<1>(
        c, agent, binding, protection, &runtime, &audit, &original, at, false,
    )
    .await?;
    crate::command_runtime_t2_support::queue_run_source(c, "rss_da.credential_runs", disabled_id)
        .await?;
    let disabled_credential = Arc::new(disabled_credential.settlement_only());
    let prepared = crate::command_runtime_t2_support::Prepared::open(c, |_| {}).await?;
    let paused_credentials = recovery::tasks::worker::Worker::new(
        c.database.archive_pool(),
        c.execution().storage(),
        prepared.protection.clone(),
        disabled_credential.clone(),
        prepared.storage.reconcile.clone(),
        prepared.storage.worker_budget.clone(),
    )
    .await?;
    assert!(paused_credentials.relay_page(None).await?.is_empty());
    assert_eq!(paused_credentials.health().relay, None);
    // This original pending run still exists, and its old coordinates settle below.
    let pending: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rss_transactional_messaging.outbox WHERE tenant_id=$1 AND message_id=$2 AND status='pending'",
    )
    .bind(binding.tenant)
    .bind(format!("credential.{disabled_id}"))
    .fetch_one(&c.operator)
    .await?;
    assert_eq!(pending, 1);
    assert_eq!(
        recover_credential(c, &runtime, &audit, &disabled_credential, disabled_id)
            .await?
            .cancellation,
        Cancellation::Confirmed
    );
    let mut started = RunState::new(task.deadline, at)?;
    started.claim(task.attempt_id, at)?;
    started.received(task.attempt_id, at)?;
    started.start(task.attempt_id, at)?;
    let payload = w::TaskPayload::DeviceAccess(Box::new(task.clone()));
    let signing = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[91; 32])
        .map_err(|_| anyhow::anyhow!("test signing key"))?;
    let signature = signing.sign(&payload.signing_bytes("disabled-host-proof")?);
    let signed = w::SignedTask {
        payload,
        key_id: "disabled-host-proof".into(),
        signature: URL_SAFE_NO_PAD.encode(signature.as_ref()),
    };
    let mut setup = seed(c).await?;
    sqlx::query("INSERT INTO rss_da.access_runs (expected_epoch,tenant_id, id, policy_version, origin, access_binding, device, occurrence, created_at, available_at, deadline, state, dispatch_fingerprint) VALUES (current_setting('rss.execution_epoch')::bigint,$1, $2, $3, '\"policy\"', $4, $5, $6, $7, $7, $8, $9, $10)")
        .bind(binding.tenant).bind(task.task_id).bind(binding.policy_version).bind(serde_json::to_value(binding)?)
        .bind(agent.device().into_uuid()).bind("disabled-started-proof")
        .bind(at).bind(task.deadline).bind(serde_json::to_value(started)?).bind(vec![17_u8;32]).execute(&mut *setup).await?;
    sqlx::query("INSERT INTO mdm_agent.task_attempts (tenant_id, id, run, device, claimed_at, offer, permit, deadline) VALUES ($1, $2, $3, $4, $5, $6, $6, $7)")
        .bind(binding.tenant).bind(task.attempt_id).bind(task.task_id).bind(agent.device().into_uuid()).bind(at)
        .bind(serde_json::to_value(signed)?).bind(task.deadline).execute(&mut *setup).await?;
    let context: serde_json::Value = sqlx::query_scalar(
        "SELECT execution_context FROM mdm_agent.bindings WHERE tenant_id = $1 AND device = $2",
    )
    .bind(binding.tenant)
    .bind(agent.device().into_uuid())
    .fetch_one(&mut *setup)
    .await?;
    setup.commit().await?;
    let context: w::SoftwareExecutionContext = serde_json::from_value(context)?;
    let service = Arc::new(service.settlement_only());
    let paused_access = execution::worker::Worker::new(
        c.database.archive_pool(),
        c.execution().storage(),
        prepared.protection.clone(),
        service.clone(),
        prepared.storage.reconcile.clone(),
        prepared.storage.worker_budget.clone(),
    )
    .await?;
    assert!(paused_access.relay_page(None).await?.is_empty());
    assert_eq!(paused_access.health().relay, None);
    let disabled = recover(c, &runtime, &audit, &service, task.task_id).await?;
    assert_eq!(disabled.execution, Execution::Running);
    assert_eq!(disabled.cancellation, Cancellation::Requested);
    let count = material_count(c, binding.tenant).await?;
    for event in [
        w::TaskEvent::Start,
        w::TaskEvent::CredentialEscrow(escrow.clone()),
        w::TaskEvent::DeviceAccessResult(w::AccessResult {
            binding_id: binding.id,
            binding_generation: binding.generation,
            revision: binding.revision,
            definition_digest: task.definition_digest,
            effect: binding.effect.clone().unwrap(),
        }),
    ] {
        let start = matches!(event, w::TaskEvent::Start);
        let escrow = matches!(event, w::TaskEvent::CredentialEscrow(_));
        let input =
            w::TaskEventRequest::new(Uuid::new_v4(), task.attempt_id, event, context.clone())?;
        let request = rss_mdm_audit_integration::RequestAudit::new(
            rss_mdm_audit_integration::Origin::Request,
            StorageProfile::Da,
            c.execution(),
            "disabled-host-settlement",
            rss_mdm_audit_integration::AuditIntent::Management,
        );
        let result = execution::transaction::run(
            &audit,
            &runtime,
            c.execution(),
            &request,
            (&service, agent, task.task_id, &input, &request, &audit),
            |(service, agent, id, input, request, audit), tx| {
                Box::pin(async move {
                    let effects = service
                        .agent_event_in(tx, agent, *id, input, request)
                        .await?;
                    audit.append_in(tx, &effects.fact).await?;
                    Ok(effects.credentials)
                })
            },
        )
        .await;
        if start {
            assert!(matches!(result, Err(execution::Error::Forbidden)));
        } else if escrow {
            assert_eq!(
                result?,
                vec![
                    binding
                        .applied_windows
                        .as_ref()
                        .and_then(|v| match v {
                            w::AccessWindowsFacts::RssFactor(f) => Some(f.recovery.clone()),
                            _ => None,
                        })
                        .unwrap()
                ]
            );
        } else {
            result?;
        }
    }
    let state: serde_json::Value =
        sqlx::query_scalar("SELECT state FROM rss_da.access_runs WHERE tenant_id=$1 AND id=$2")
            .bind(binding.tenant)
            .bind(task.task_id)
            .fetch_one(&c.operator)
            .await?;
    assert_eq!(
        serde_json::from_value::<RunState>(state)?.execution,
        Execution::Succeeded
    );
    assert_eq!(material_count(c, binding.tenant).await?, count);
    Box::pin(verify_credential_retirement(
        c,
        agent,
        binding,
        &runtime,
        &audit,
        retirement_credential_id,
        &original,
    ))
    .await
    .context("retire the RSS credential run using its frozen DA authority")?;
    drop(paused_access);
    drop(paused_credentials);
    prepared.close().await?;
    drop(disabled_credential);
    drop(service);
    drop(credential);
    runtime.close().await;
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "reuse one real Agent, DA binding and original worker transaction resources"
)]
async fn credential_runs<const N: usize>(
    c: &Context,
    agent: &DevicePrincipal,
    binding: &access::Binding,
    protection: Arc<recovery::Protection>,
    runtime: &Arc<rss_transactional_messaging_postgres::PgRuntime>,
    audit: &Arc<rss_mdm_audit_integration::AuditStore>,
    state: &serde_json::Value,
    at: i64,
    admit_first: bool,
) -> Result<(recovery::tasks::Service, [Uuid; N])> {
    use recovery::tasks;
    let product = Arc::new(pg::recovery::eligibility::AccessEligibility { admission: None });
    let transactions = tasks::Transactions::bind(
        StorageProfile::Da,
        runtime.clone(),
        c.execution(),
        audit.clone(),
        Arc::new(tasks::Materials {
            accepting: true,
            product: Some(product),
            agent_store: Arc::new(
                rss_mdm_agent_channel::enrollment_facts::EnrollmentFacts::new(StorageProfile::Mdm),
            ),
            source: Arc::new(rss_mdm_scope_service::registration::EnrollmentSources(
                Arc::new(rss_mdm_scope_service::channels::ChannelTargets::new(
                    StorageProfile::Mdm,
                    Some(Arc::new(rss_mdm_device_service::planning::PlanningObjects)),
                )),
            )),
            capacity: Arc::new(crate::assembly::capacity::Capacity),
            recovery_credentials: protection,
        }),
    )
    .await
    .context("bind the RSS credential execution owner")?;
    let operation = rss_mdm_policy::CredentialOperation::RotateRssLogin {
        binding: binding.id,
        binding_generation: binding.generation,
        sid: SID.into(),
    };
    let schedule = rss_mdm_policy::schedule::Schedule {
        trigger: rss_mdm_policy::schedule::Trigger::Manual,
        misfire: Default::default(),
        not_before: at - 1,
        until: None,
        jitter_seconds: 0,
        window: None,
    };
    // Recovery reads the frozen policy and current material authority; it does not recreate Scope admission.
    let scope = if admit_first {
        let object = serde_json::from_value(
            serde_json::json!({"object":{"kind":"endpoint","id":agent.device()},"associationVersion":null,"verified":true,"members":[{"device":agent.device(),"channel":"agent"}]}),
        )?;
        crate::planning_t2_support::published(c, &object)
            .await?
            .scope
    } else {
        Uuid::new_v4()
    };
    let definition = rss_mdm_policy::Definition {
        custom_event: None,
        alias: None,
        scope,
        self_service: None,
        action: rss_mdm_policy::Action::Credential {
            operation: operation.clone(),
            architecture: rss_mdm_policy::Architecture::X86_64,
            schedule: schedule.clone(),
            frequency: rss_mdm_policy::Frequency::OncePerVersion,
            run_lifetime_seconds: 600,
        },
    };
    definition.validate()?;
    let frozen = tasks::policy::Frozen::Credential {
        action: Box::new(tasks::credential_tasks::FrozenCredential {
            operation,
            input: tasks::policy::ExecutionInput {
                platform: rss_mdm_policy::Platform::Windows,
                architecture: rss_mdm_policy::Architecture::X86_64,
                schedule,
                run_lifetime_seconds: 600,
            },
        }),
        frequency: rss_mdm_policy::Frequency::OncePerVersion,
    };
    // Independent policies keep each revocation/retirement proof on a fresh run. A committed
    // cancellation and its deterministic Audit receipt must never be reset for another scenario.
    let ids = std::array::from_fn(|_| Uuid::new_v4());
    let definition = serde_json::to_value(definition)?;
    let frozen = serde_json::to_value(frozen)?;
    let anchor = recovery::Binding {
        device: binding.device,

        subject: recovery::Subject::RssLogin {
            binding: binding.id,
            binding_generation: binding.generation,
            sid: SID.into(),
        },
    };
    let mut tx = seed(c).await?;
    let mut admitted = None;
    for (index, id) in ids.iter().copied().enumerate() {
        let policy = Uuid::new_v4();
        let version = Uuid::new_v4();
        sqlx::query("INSERT INTO mdm_policy.policies(tenant_id,id,revision,current_version,version_number,state,definition,author,updated_at) VALUES($1,$2,1,$3,1,'enabled',$4,$5,$6)")
        .bind(binding.tenant).bind(policy).bind(version).bind(&definition)
        .bind(serde_json::to_value(rss_mdm_authorization_service::Actor::Account { user: c.user(binding.person.principal) })?).bind(at).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO mdm_policy.versions(tenant_id,id,policy,number,action_kind,frozen,fingerprint) VALUES($1,$2,$3,1,'credential',$4,$5)")
        .bind(binding.tenant).bind(version).bind(policy).bind(&frozen).bind(vec![11_u8;32]).execute(&mut *tx).await?;
        if admit_first && index == 0 {
            admitted = Some((version, id));
            continue;
        }
        sqlx::query("INSERT INTO rss_da.credential_runs(expected_epoch,tenant_id,id,policy_version,device,occurrence,available_at,deadline,state,dispatch_fingerprint,created_at,source_objects,origin,material_binding) VALUES(current_setting('rss.execution_epoch')::bigint,$1,$2,$3,$4,'rss-recovery-proof',$5,$6,$7,$8,$5,'[]','\"policy\"',$9)")
        .bind(binding.tenant).bind(id).bind(version).bind(agent.device().into_uuid())
        .bind(at).bind(at+600).bind(state).bind(vec![13_u8;32]).bind(serde_json::to_value(&anchor)?).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    if let Some((version, id)) = admitted {
        crate::command_runtime_t2_support::admit_credential(
            c,
            runtime,
            audit,
            &transactions,
            version,
            *agent.device(),
            id,
        )
        .await?;
    }
    Ok((tasks::Service::new(transactions), ids))
}

async fn recover_credential(
    c: &Context,
    runtime: &rss_transactional_messaging_postgres::PgRuntime,
    audit: &rss_mdm_audit_integration::AuditStore,
    service: &recovery::tasks::Service,
    id: Uuid,
) -> Result<rss_mdm_task_state::RunState, recovery::tasks::Error> {
    let request = rss_mdm_audit_integration::RequestAudit::new(
        rss_mdm_audit_integration::Origin::Request,
        StorageProfile::Da,
        c.execution(),
        "rss-credential-recovery-proof",
        rss_mdm_audit_integration::AuditIntent::Management,
    );
    recovery::tasks::transaction::run(
        audit,
        runtime,
        c.execution(),
        &request,
        (service, id, c.execution()),
        |ctx, tx| {
            Box::pin(async move {
                recovery::tasks::actions::recovery::recover_one(
                    ctx.2,
                    StorageProfile::Da,
                    ctx.0,
                    tx,
                    ctx.1,
                )
                .await?;
                Ok(
                    recovery::tasks::storage::read_run(StorageProfile::Da, tx, ctx.1)
                        .await?
                        .state,
                )
            })
        },
    )
    .await
}

/// Retirement joins the real Agent transport to its frozen DA material anchor, then audits once.
#[expect(
    clippy::cognitive_complexity,
    reason = "one retirement transaction sequence compares rejected anchors and Agent identities with the successful terminal state and exactly one audit"
)]
async fn verify_credential_retirement(
    c: &Context,
    agent: &DevicePrincipal,
    binding: &access::Binding,
    runtime: &rss_transactional_messaging_postgres::PgRuntime,
    audit: &rss_mdm_audit_integration::AuditStore,
    id: Uuid,
    original: &serde_json::Value,
) -> Result<()> {
    assert_ne!(*agent.device(), binding.device);
    assert_ne!(*agent.device(), binding.device.clone());
    let anchor: serde_json::Value = sqlx::query_scalar(
        "SELECT material_binding FROM rss_da.credential_runs WHERE tenant_id=$1 AND id=$2",
    )
    .bind(binding.tenant)
    .bind(id)
    .fetch_one(&c.operator)
    .await?;
    let mut missing_da = anchor.clone();
    missing_da["device"] = serde_json::to_value(agent.device())?;
    let before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rss_audit.records WHERE tenant_id=$1 AND source_id='da.business'",
    )
    .bind(binding.tenant)
    .fetch_one(&c.operator)
    .await?;
    let mut cancelled: rss_mdm_task_state::RunState = serde_json::from_value(original.clone())?;
    cancelled.cancel();
    let cancelled = serde_json::to_value(cancelled)?;
    let pool = c.inputs.pool(&c.profile, "mdm_command_runtime").await?;
    for (enabled, material, target) in [
        (true, Some(anchor.clone()), agent.device()),
        (false, None, agent.device()),
        (false, Some(missing_da), agent.device()),
        (
            false,
            Some(anchor.clone()),
            &rss_mdm_agent_wire::DeviceId::new_v4(),
        ),
    ] {
        let mut setup = seed(c).await?;
        sqlx::query("UPDATE rss_da.agent_delivery SET enabled=$3,revision=revision+1 WHERE tenant_id=$1 AND da_device=$2")
            .bind(binding.tenant).bind(binding.device.into_uuid()).bind(enabled).execute(&mut *setup).await?;
        sqlx::query("UPDATE rss_da.credential_runs SET material_binding=$3,device=$4,state=$5 WHERE tenant_id=$1 AND id=$2")
            .bind(binding.tenant).bind(id).bind(material).bind(target.into_uuid()).bind(original).execute(&mut *setup).await?;
        setup.commit().await?;
        // The privileged write gate must reject independently of the candidate selector.
        let mut tx = transaction(&pool, binding.tenant).await?;
        let changed: bool =
            sqlx::query_scalar("SELECT rss_da.credential_save_retired_run($1,$2,$3,$4)")
                .bind(agent.device().into_uuid())
                .bind(id)
                .bind(original)
                .bind(&cancelled)
                .fetch_one(&mut *tx)
                .await?;
        tx.rollback().await?;
        assert!(
            !changed,
            "a current or mismatched delivery cannot retire this run"
        );
        assert!(
            retire_credential(c, runtime, audit, agent.device(), false)
                .await?
                .is_empty(),
            "candidate selection must enforce the same delivery authority"
        );
    }
    let mut setup = seed(c).await?;
    sqlx::query("UPDATE rss_da.credential_runs SET material_binding=$3,device=$4 WHERE tenant_id=$1 AND id=$2")
        .bind(binding.tenant).bind(id).bind(anchor).bind(agent.device().into_uuid()).execute(&mut *setup).await?;
    setup.commit().await?;
    // Abort after both the owner state mutation and the real Audit append have executed.
    assert!(matches!(
        retire_credential(c, runtime, audit, agent.device(), true).await,
        Err(recovery::tasks::Error::Conflict)
    ));
    let (unchanged, audit_count): (serde_json::Value, i64) = sqlx::query_as(
        "SELECT state,(SELECT count(*) FROM rss_audit.records WHERE tenant_id=$1 AND source_id='da.business') FROM rss_da.credential_runs WHERE tenant_id=$1 AND id=$2",
    )
    .bind(binding.tenant)
    .bind(id)
    .fetch_one(&c.operator)
    .await?;
    assert_eq!(unchanged, *original);
    assert_eq!(
        audit_count, before,
        "retirement and Audit must both roll back"
    );
    let events = retire_credential(c, runtime, audit, agent.device(), false).await?;
    assert_eq!(events.len(), 1);
    let (state, same_transaction): (serde_json::Value, bool) = sqlx::query_as(
        "SELECT r.state,r.xmin::text=a.xmin::text FROM rss_da.credential_runs r JOIN rss_audit.records a ON a.tenant_id=r.tenant_id AND a.source_id='da.business' AND a.event_id=$3 WHERE r.tenant_id=$1 AND r.id=$2",
    )
    .bind(binding.tenant)
    .bind(id)
    .bind(&events[0])
    .fetch_one(&c.operator)
    .await?;
    assert_eq!(state, cancelled);
    assert!(
        same_transaction,
        "retirement and DA Audit must share the PostgreSQL transaction"
    );
    assert!(
        retire_credential(c, runtime, audit, agent.device(), false)
            .await?
            .is_empty(),
        "a retired run cannot emit another retirement fact"
    );
    let mut setup = seed(c).await?;
    sqlx::query("UPDATE rss_da.agent_delivery SET enabled=true,revision=revision+1 WHERE tenant_id=$1 AND da_device=$2")
        .bind(binding.tenant).bind(binding.device.into_uuid()).execute(&mut *setup).await?;
    setup.commit().await?;
    pool.close().await;
    Ok(())
}

async fn retire_credential(
    c: &Context,
    runtime: &rss_transactional_messaging_postgres::PgRuntime,
    audit: &rss_mdm_audit_integration::AuditStore,
    registration: &rss_mdm_agent_wire::DeviceId,
    abort: bool,
) -> Result<Vec<String>, recovery::tasks::Error> {
    let request = rss_mdm_audit_integration::RequestAudit::new(
        rss_mdm_audit_integration::Origin::Request,
        StorageProfile::Da,
        c.execution(),
        "rss-credential-retirement-proof",
        rss_mdm_audit_integration::AuditIntent::Management,
    );
    recovery::tasks::transaction::run(
        audit,
        runtime,
        c.execution(),
        &request,
        (
            audit,
            c.tenant.to_string(),
            registration.to_owned(),
            abort,
            c.execution(),
        ),
        |(audit, tenant, registration, abort, execution), tx| {
            Box::pin(async move {
                let tenant = tenant.clone();
                let registration = *registration;
                let execution = *execution;
                let (outcome, facts) = tx
                    .with_connection(|c| {
                        Box::pin(async move {
                            let mut facts = Vec::new();
                            let outcome = recovery::tasks::retirement::retire_in(
                                execution,
                                StorageProfile::Da,
                                c,
                                &mut facts,
                                &tenant,
                                registration,
                            )
                            .await;
                            Ok((outcome, facts))
                        })
                    })
                    .await?;
                outcome?;
                audit.append_batch_in(tx, &facts).await?;
                if *abort {
                    assert_eq!(
                        facts.len(),
                        1,
                        "rollback proof must reach the real Audit append"
                    );
                    return Err(recovery::tasks::Error::Conflict.into());
                }
                Ok(facts
                    .iter()
                    .map(|fact| fact.identity().event_id().as_str().to_owned())
                    .collect())
            })
        },
    )
    .await
}

/// Poll while the binding still awaits application. A subsequent poll of its applied revision
/// must not create another access run.
async fn admit_pending_access(
    c: &Context,
    agent: &DevicePrincipal,
    binding: &access::Binding,
    context: w::SoftwareExecutionContext,
) -> Result<Uuid> {
    use access::execution;
    let r = Box::pin(crate::command_runtime_t2_support::Prepared::open(c, |_| {})).await?;
    let app = Box::pin(crate::assembly::access_execution::assemble(
        r.storage.discovery_pool.clone(),
        r.storage.runtime.clone(),
        c.execution(),
        r.storage.audit.clone(),
        r.protection.clone(),
        Some(protection(c, "old")?),
        r.storage.reconcile.clone(),
        r.storage.worker_budget.clone(),
        true,
    ))
    .await?;
    let request = rss_mdm_audit_integration::RequestAudit::new(
        rss_mdm_audit_integration::Origin::Request,
        StorageProfile::Da,
        c.execution(),
        "agent_claim",
        rss_mdm_audit_integration::AuditIntent::Management,
    );
    let input = w::TaskClaimRequest::new(Uuid::new_v4(), vec![], context)?;
    execution::transaction::run(
        &r.storage.audit,
        &r.storage.runtime,
        c.execution(),
        &request,
        (&app.service, agent, input, &request),
        |(owner, agent, input, request), tx| {
            Box::pin(async move {
                owner.agent_prepare_in(tx, agent).await?;
                owner.agent_admit_in(tx, agent, input, request).await
            })
        },
    )
    .await?;
    let id:Uuid=sqlx::query_scalar("SELECT id FROM rss_da.access_runs WHERE tenant_id=$1 AND device=$2 AND access_binding->>'id'=$3 AND da_target IS NULL")
        .bind(binding.tenant).bind(agent.device().into_uuid()).bind(binding.id.to_string()).fetch_one(&c.operator).await.context("poll must enqueue access run for pending binding revision")?;
    r.close().await?;
    Ok(id)
}

async fn check_agent_projection(c: &Context, access: Uuid, credential: Uuid) -> Result<()> {
    use crate::command_runtime_t2_support as command;
    let mut cases = Vec::new();
    for (table, prefix, group, id) in [
        (
            "rss_da.access_runs",
            "access",
            "mdm.registration.access.dispatch",
            access,
        ),
        (
            "rss_da.credential_runs",
            "credential",
            "da.recovery.credentials.dispatch",
            credential,
        ),
    ] {
        let mut tx = seed(c).await?;
        let rejected = Uuid::new_v4();
        let sql = if prefix == "access" {
            "INSERT INTO rss_da.access_runs(expected_epoch,tenant_id,id,policy_version,origin,access_binding,device,occurrence,created_at,available_at,deadline,state,dispatch_fingerprint)
           SELECT expected_epoch,tenant_id,$3,policy_version,origin,access_binding,device,$3::uuid::text,created_at,available_at,deadline,jsonb_set(state,'{cancellation}','\"confirmed\"'),dispatch_fingerprint FROM rss_da.access_runs WHERE tenant_id=$1::uuid AND id=$2"
        } else {
            "INSERT INTO rss_da.credential_runs(expected_epoch,tenant_id,id,policy_version,origin,material_binding,source_objects,device,occurrence,created_at,available_at,deadline,state,dispatch_fingerprint)
           SELECT expected_epoch,tenant_id,$3,policy_version,origin,material_binding,source_objects,device,$3::uuid::text,created_at,available_at,deadline,jsonb_set(state,'{cancellation}','\"confirmed\"'),dispatch_fingerprint FROM rss_da.credential_runs WHERE tenant_id=$1::uuid AND id=$2"
        };
        sqlx::query(sql)
            .bind(c.tenant.to_string())
            .bind(id)
            .bind(rejected)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        command::queue_run_source(c, table, rejected).await?;
        for (id, accepted) in [(id, true), (rejected, false)] {
            cases.push((
                table,
                prefix,
                group,
                id,
                accepted,
                c.audit_count("da.business", &id.to_string()).await?,
            ));
        }
    }
    crate::assembly::execution_owners_t2::with_registered(c, None, async {
        for (table, prefix, group, id, accepted, audit) in cases {
            command::wait_for_run_projection(c, table, id, prefix, group, accepted).await?;
            command::check_owner_projection(c, table, id, group, accepted, audit).await?;
        }
        Ok(())
    })
    .await
}
