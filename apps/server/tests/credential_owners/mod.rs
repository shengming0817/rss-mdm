//! Each owner is bound directly to the real host transaction, without the Execution factory.
use crate::{authority_t2_support::Context, device_material_support as material};
use anyhow::Result;
use rss_mdm_recovery_credentials as recovery;
use std::sync::Arc;
use uuid::Uuid;
mod credentials;
mod da_authorization;
mod da_materials;
mod registration;
fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
pub(in crate::assembly) async fn seed(
    c: &Context,
) -> Result<sqlx::Transaction<'_, sqlx::Postgres>> {
    let mut tx = c.operator.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true),set_config('rss.execution_epoch',$2,true),set_config('rss.storage_target',$3,true),set_config('rss.storage_lineage',$4,true)")
        .bind(c.tenant.to_string()).bind(c.execution().epoch().get().to_string()).bind(c.execution().storage().target().iter().map(|b|format!("{b:02x}")).collect::<String>()).bind(c.execution().storage().lineage().iter().map(|b|format!("{b:02x}")).collect::<String>())
        .execute(&mut *tx)
        .await?;
    let id = recipient(c)?.id().to_owned();
    for table in [
        "mdm_recovery.recipient_selection",
        "rss_da.recovery_recipient_selection",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO {table}(tenant_id,recipient) VALUES($1::uuid,$2) ON CONFLICT DO NOTHING"
        )))
        .bind(c.tenant.to_string())
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    }
    Ok(tx)
}
fn keys(active: &str) -> Result<recovery::KeyRing> {
    Ok(recovery::KeyRing::new(
        active.into(),
        vec![
            ("old".into(), zeroize::Zeroizing::new(vec![31; 32])),
            ("new".into(), zeroize::Zeroizing::new(vec![47; 32])),
        ],
    )?)
}
fn recipient(c: &Context) -> Result<recovery::Recipient> {
    let dir = c.inputs.directory.join("task-trust-ca");
    Ok(recovery::Recipient::from_pem(
        &std::fs::read(dir.join("ca.pem"))?,
        &std::fs::read(dir.join("ca.key"))?,
    )?)
}
pub(super) fn protection(c: &Context, active: &str) -> Result<Arc<recovery::Protection>> {
    Ok(Arc::new(recovery::Protection::new(
        keys(active)?,
        vec![recipient(c)?],
    )?))
}
struct Owners {
    runtime: Arc<rss_transactional_messaging_postgres::PgRuntime>,
    maintenance: Arc<recovery::maintenance::Maintenance>,
}
impl Owners {
    async fn open(
        c: &Context,
        profile: &str,
        credentials: Arc<recovery::Protection>,
    ) -> Result<Self> {
        let (pg, binding) = crate::identity::runtime_inputs(
            &c.inputs.database(profile, "mdm_command_runtime"),
            &c.inputs.installation.target,
            &c.inputs.installation.lineage,
        )?;
        let runtime = Arc::new(
            rss_transactional_messaging_postgres::PgRuntime::connect(
                pg.with_pool_limits(0, 4),
                crate::lifecycle::RuntimeTimer,
                binding,
            )
            .await?,
        );
        let budget =
            rss_mdm_audit_integration::budget::AuditBudget::new(std::time::Duration::from_secs(6));
        let audit = Arc::new(
            c.audit
                .on_runtime(runtime.clone(), c.execution(), &budget.control())
                .await?,
        );
        let native = material::protection(c)?;
        let copies = recovery::native::inputs::Copies::bind(
            runtime.clone(),
            c.execution(),
            crate::authority_t2_support::background()?.command_supersede_batch,
            native.clone(),
            Arc::new(rss_mdm_apple_channel::flow_store::Store { protection: native }),
        )
        .await?;
        let maintenance = recovery::maintenance::Maintenance::new(
            rss_mdm_install_support::StorageProfile::Mdm,
            runtime.clone(),
            c.database.archive_pool(),
            c.execution().storage(),
            c.execution().epoch(),
            audit.clone(),
            credentials,
            Some(Arc::new(copies)),
            rss_mdm_work_page::capacity::Capacity::new(std::num::NonZeroUsize::new(2).unwrap()),
            None,
        );
        Ok(Self {
            runtime,
            maintenance: Arc::new(maintenance),
        })
    }
    async fn close(self) {
        self.runtime.close().await;
    }
}
async fn candidate(c: &Context, keys: &recovery::KeyRing) -> Result<(recovery::Coordinates, Uuid)> {
    let (device, _) = material::seed_registration(c).await?;
    let binding = recovery::Binding {
        device,

        subject: recovery::Subject::LocalAdministrator {
            sid: "S-1-5-21-1-2-3-500".into(),
        },
    };
    let operation = Uuid::new_v4();
    let mut tx = seed(c).await?;
    let coordinate = recovery::storage::reserve_in(
        rss_mdm_recovery_credentials::Custody::new(
            rss_mdm_install_support::StorageProfile::Mdm,
            None,
        ),
        &mut tx,
        Uuid::parse_str(&c.tenant.to_string())?,
        &binding,
        operation,
        0,
    )
    .await?;
    recovery::storage::ingest_in(
        rss_mdm_recovery_credentials::Custody::new(
            rss_mdm_install_support::StorageProfile::Mdm,
            None,
        ),
        &mut tx,
        keys,
        &coordinate,
        operation,
        b"Owner-test-Password!42",
    )
    .await?;
    tx.commit().await?;
    Ok((coordinate, operation))
}

async fn native_candidate(
    c: &Context,
    keys: &recovery::KeyRing,
) -> Result<(recovery::Coordinates, Uuid)> {
    let n = crate::native_identity_t2_support::seed(c, "apple").await?;
    let binding = recovery::Binding {
        device: n.device,

        subject: recovery::Subject::RecoveryLock,
    };
    let operation = Uuid::new_v4();
    let mut tx = seed(c).await?;
    let coordinate = recovery::storage::reserve_in(
        rss_mdm_recovery_credentials::Custody::new(
            rss_mdm_install_support::StorageProfile::Mdm,
            None,
        ),
        &mut tx,
        Uuid::parse_str(&c.tenant.to_string())?,
        &binding,
        operation,
        0,
    )
    .await?;
    recovery::storage::ingest_in(
        rss_mdm_recovery_credentials::Custody::new(
            rss_mdm_install_support::StorageProfile::Mdm,
            None,
        ),
        &mut tx,
        keys,
        &coordinate,
        operation,
        b"Owner-test-Password!42",
    )
    .await?;
    tx.commit().await?;
    Ok((coordinate, operation))
}
// Minimal persisted delivery input and channel copy. The real copy owners decrypt and scrub both.
async fn input_copy(
    c: &Context,
    coordinate: &recovery::Coordinates,
    operation: Uuid,
) -> Result<Uuid> {
    use rss_mdm_native_protection::ProtectionContext;
    use serde_json::json;
    let key = material::protection(c)?;
    let account = c
        .account(&[rss_mdm_authorization_service::Permission::SecurityOperate])
        .await?;
    let proof = c.authenticate(&account).await?;
    let binding = &coordinate.binding;
    let authority = recovery::native::authority::Authority::admitted(
        proof.authorization()?,
        &proof,
        &binding.device,
        operation,
        vec![rss_mdm_authorization_service::Permission::SecurityOperate],
    )?;
    let input: recovery::native::Create = serde_json::from_value(
        json!({"operationId":operation,"inputVersion":"credential-v1","deadline":now()+300,"target":{"kind":"device"},"task":{"platform":"macos","request":{"kind":"command","command":{"requestType":"SetRecoveryLock","fields":{"NewPassword":{"type":"string","value":"Owner-test-Password!42"}}}}}}),
    )?;
    #[derive(serde::Serialize)]
    struct Identity<'a> {
        operation: Uuid,
        device: &'a rss_mdm_agent_wire::DeviceId,
    }
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Metadata<'a> {
        platform: &'a str,
        deadline: i64,
        input_version: &'a str,
        target: &'a recovery::native::NativeTarget,
    }
    let meta = Metadata {
        platform: "macos",
        deadline: input.deadline,
        input_version: &input.input_version,
        target: &input.target,
    };
    let owner = serde_json::to_string(&Identity {
        operation,
        device: &binding.device,
    })?;
    let field = serde_json::to_string(&("native.operation.input/v1", &meta))?;
    let sealed = key.seal_bytes(
        &serde_json::to_vec(&input)?,
        &ProtectionContext::new(c.tenant, &owner, &field, 1)?.derive(),
    )?;
    let command_device = Uuid::new_v4();
    let attempt = Uuid::new_v4();
    let mut tx = seed(c).await?;
    sqlx::query("INSERT INTO mdm_access.command_authorities (tenant_id, device, command_device, generation, epoch) VALUES ($1, $2, $3, 1, 1)").bind(coordinate.tenant).bind(binding.device.into_uuid()).bind(command_device).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO rss_device_command.authorities(tenant_id,device_id,generation,authority_epoch) VALUES($1,$2,1,1)").bind(coordinate.tenant).bind(command_device).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO rss_device_command.commands(tenant_id,command_id,device_id,generation,authority_epoch,expected_digest,deadline,queued_at,outbox_domain,outbox_message_id,outbox_fingerprint,status,dispatched_at,version) VALUES($1,$2,$3,1,1,$4,$5,$6,'mdm.recovery.native.v1',$2,$4,'published',$6,2)").bind(coordinate.tenant).bind(operation.to_string()).bind(command_device).bind(vec![1u8;32]).bind(input.deadline*1_000_000).bind(now()*1_000_000).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO mdm_recovery_tasks.operations (expected_epoch,tenant_id, id, device, request, input_context, fingerprint, generation, epoch, authority, dispatch_fingerprint, gateway_accepted) VALUES (current_setting('rss.execution_epoch')::bigint,$1, $2, $3, $4, $5, $6, 1, 1, $7, $6, TRUE)").bind(coordinate.tenant).bind(operation).bind(binding.device.into_uuid()).bind(sealed).bind(serde_json::to_value(meta)?).bind(vec![1u8;32]).bind(serde_json::to_value(authority)?).execute(&mut *tx).await?;
    sqlx::query(
        "INSERT INTO mdm_apple.native_commands (tenant_id, id, device) VALUES ($1, $2, $3)",
    )
    .bind(coordinate.tenant)
    .bind(operation)
    .bind(binding.device.into_uuid())
    .execute(&mut *tx)
    .await?;
    let mut command = plist::Dictionary::new();
    command.insert("RequestType".into(), "SetRecoveryLock".into());
    command.insert("NewPassword".into(), "Owner-test-Password!42".into());
    let mut plist = plist::Dictionary::new();
    plist.insert("Command".into(), plist::Value::Dictionary(command));
    plist.insert("CommandUUID".into(), attempt.to_string().into());
    let mut bytes = Vec::new();
    plist::to_writer_xml(&mut bytes, &plist)?;
    let aad = ProtectionContext::new(
        c.tenant,
        &serde_json::to_string(&(binding.device, attempt))?,
        "apple.attempt.request",
        1,
    )?
    .derive();
    sqlx::query("INSERT INTO mdm_apple.attempts (tenant_id, id, device, operation, phase, ordinal, request, state, deadline) VALUES ($1, $2, $3, $4, 'execute', 0, $5, 'sent', clock_timestamp() + CAST('5 minutes' AS interval))").bind(coordinate.tenant).bind(attempt).bind(binding.device.into_uuid()).bind(operation).bind(key.seal_bytes(&bytes,&aad)?).execute(&mut *tx).await?;
    recovery::storage::link_native_in(
        rss_mdm_recovery_credentials::Custody::new(
            rss_mdm_install_support::StorageProfile::Mdm,
            None,
        ),
        &mut tx,
        coordinate.tenant,
        operation,
        binding,
        &recovery::storage::NativeAction {
            reconciles: None,
            action: "set_recovery_lock".into(),
            coordinates: Some(coordinate.clone()),
            recipient: String::new(),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(attempt)
}
