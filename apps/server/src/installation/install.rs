//! Bounded first-installation preparation with stable, durable identities and separate credentials.
use super::{Error, Result, local::Journal};
use crate::migration::{AuditMode, Installation};
use base64::Engine;
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use sqlx::Connection;
use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};
use uuid::Uuid;

const FIXED_LOGINS: &[&str] = &[
    "da_owner",
    "da_access",
    "mdm_owner",
    "mdm_identity_maintenance",
    "mdm_runtime",
    "mdm_policy_runtime",
    "mdm_software_runtime",
    "mdm_telemetry_runtime",
    "mdm_scheduler_runtime",
    "mdm_wns_runtime",
    "mdm_webhook_operator",
    "mdm_tenant_registry",
    "mdm_identity_provisioning",
];
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    pub user: String,
    pub password_file: Option<PathBuf>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseInput {
    /// Cluster bootstrap login is confined to the deployment operator.
    pub administrator: crate::config::Database,
    pub name: String,
    pub identity: Login,
    pub access: Login,
    pub inventory: Login,
    pub scope: Login,
    pub resource: Login,
    pub publication: Login,
    pub content: Login,
    pub command: Login,
    pub scope_group: Login,
    pub asset_input: Login,
}
impl DatabaseInput {
    // Installation grants only. Messaging domains and consumer groups are bound by the product.
    pub(super) fn grants(&self) -> [(&str, &Login); 10] {
        [
            ("mdm_identity_runtime", &self.identity),
            ("mdm_access", &self.access),
            ("mdm_inventory_runtime", &self.inventory),
            ("mdm_scope_runtime", &self.scope),
            ("mdm_resource_runtime", &self.resource),
            ("mdm_software_driver", &self.publication),
            ("mdm_content_runtime", &self.content),
            ("mdm_command_runtime", &self.command),
            ("mdm_scope_group_consumer", &self.scope_group),
            ("mdm_asset_ingress_consumer", &self.asset_input),
        ]
    }

    pub(super) fn password_inputs(
        &self,
    ) -> Result<std::collections::BTreeMap<&str, Option<&Path>>> {
        let mut inputs = std::collections::BTreeMap::from_iter(
            FIXED_LOGINS.iter().map(|&role| (role, None::<&Path>)),
        );
        // The Access reader excludes request payload columns used by Command.
        if self.command.user == self.access.user {
            return Err(Error::Input);
        }
        for (_, login) in self.grants() {
            let user = login.user.as_str();
            if user.trim().is_empty()
                || user.len() > 63
                || user.contains('\0')
                || FIXED_LOGINS.contains(&user)
                || user == self.administrator.user
                || user.starts_with("pg_")
                || user == "public"
                || user == "none"
                || super::postgres::reserved_role(user)
            {
                return Err(Error::Input);
            }
            let source = inputs.entry(user).or_default();
            if let Some(path) = login.password_file.as_deref() {
                if let Some(previous) = *source
                    && path != previous
                    && crate::config::secret(path).map_err(invalid)?.as_str()
                        != crate::config::secret(previous).map_err(invalid)?.as_str()
                {
                    return Err(Error::Conflict);
                }
                *source = Some(path);
            }
        }
        Ok(inputs)
    }
}

fn database_password_name(user: &str) -> String {
    if FIXED_LOGINS.contains(&user) {
        format!("database-{user}.password")
    } else {
        let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(user);
        format!("database-login-{key}.password")
    }
}
#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentStorage {
    #[default]
    Volume,
    /// Qualify a tenant connection before the first content-store admission.
    S3,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub directory: PathBuf,
    pub deployment: super::runtime_files::Config,
    #[serde(default)]
    pub storage_profiles: Vec<super::providers::storage::Profile>,
    #[serde(default)]
    pub mail_profiles: Vec<super::providers::mail::Profile>,
    #[serde(default)]
    pub content_storage: ContentStorage,
    pub database: DatabaseInput,
    #[serde(default)]
    pub audit_mode: AuditMode,
    pub request_slots: usize,
    pub buffered_body_bytes: usize,
    #[serde(deserialize_with = "installation_external_calls")]
    pub external_calls: crate::background::ExternalCalls,
    pub planning_concurrency: usize,
    pub device_concurrency: usize,
    pub organization_name: String,
    pub platform_login: String,
    pub administrator_login: String,
    pub platform_password_file: Option<PathBuf>,
    pub administrator_password_file: Option<PathBuf>,
    pub origin: String,
    pub listen: SocketAddr,
    pub trusted_gateway: IpAddr,
}
// Only the first-install input may omit a sublimit. Serialize the effective
// configuration into the installation fingerprint and the exported host revision.
fn installation_external_calls<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<crate::background::ExternalCalls, D::Error> {
    use crate::background::{ExternalCalls, PublicationCapacity, PushCapacity};
    use std::num::NonZeroUsize;
    // Missing fields use Default; explicit values (including null) use the
    // same positive-integer deserializer as the complete host configuration.
    fn sublimit<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Option<NonZeroUsize>, D::Error> {
        NonZeroUsize::deserialize(d).map(Some)
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Push {
        total: NonZeroUsize,
        #[serde(default, deserialize_with = "sublimit")]
        per_credential: Option<NonZeroUsize>,
    }
    impl From<Push> for PushCapacity {
        fn from(p: Push) -> Self {
            Self {
                total: p.total,
                per_credential: p.per_credential.unwrap_or(p.total),
            }
        }
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Publication {
        total: NonZeroUsize,
        #[serde(default, deserialize_with = "sublimit")]
        per_source: Option<NonZeroUsize>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        apns: Push,
        wns: Push,
        ade: NonZeroUsize,
        publication: Publication,
    }
    let settings = Settings::deserialize(deserializer)?;
    let publication = settings.publication;
    Ok(ExternalCalls {
        apns: settings.apns.into(),
        wns: settings.wns.into(),
        ade: settings.ade,
        publication: PublicationCapacity {
            total: publication.total,
            per_source: publication.per_source.unwrap_or(publication.total),
        },
    })
}
#[cfg(test)]
#[test]
fn install_sublimits_default_only_when_absent() {
    #[derive(Deserialize)]
    struct Example(
        #[serde(deserialize_with = "installation_external_calls")] crate::background::ExternalCalls,
    );
    for apns in [
        r#"{"total":1,"total":8}"#,
        r#"{"total":8,"per_credential":null}"#,
    ] {
        let json =
            format!(r#"{{"apns":{apns},"wns":{{"total":2}},"ade":1,"publication":{{"total":2}}}}"#);
        assert!(serde_json::from_str::<Example>(&json).is_err());
    }
    let input: Example = serde_json::from_str(r#"{"apns":{"total":8},"wns":{"total":8,"per_credential":3},"ade":1,"publication":{"total":2}}"#).unwrap();
    assert_eq!(input.0.apns.per_credential.get(), 8);
    assert_eq!(input.0.wns.per_credential.get(), 3);
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Prepared,
    Database,
    Platform,
    Business,
    Initialized,
}
/// An installation receipt is deliberately not a deployment-success declaration.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub operation_id: Uuid,
    pub instance_id: Uuid,
    pub tenant_id: Uuid,
    pub platform_principal_id: Uuid,
    pub administrator_id: Uuid,
    pub host_id: Uuid,
    pub stage: Stage,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    version: u8,
    fingerprint: String,
    receipt: Receipt,
    target: [u8; 16],
    lineage: [u8; 16],
    tenant_operation: Uuid,
    platform_authorization: Uuid,
    business_authorization: Uuid,
}
fn invalid<T>(_: T) -> Error {
    Error::Input
}
impl Input {
    fn background(&self, budget: u32) -> crate::background::BackgroundConfig {
        crate::background::BackgroundConfig::installation(
            self.external_calls,
            self.planning_concurrency,
            self.device_concurrency,
            budget,
        )
    }
    fn validate(&self) -> Result<()> {
        crate::config::http::Http::installation(self.request_slots, self.buffered_body_bytes)
            .compile(&crate::identity::policy::RuntimePolicy::installation())
            .map_err(invalid)?;
        self.external_calls
            .compile()
            .map_err(super::capacity_error)?;
        let u = url::Url::parse(&self.origin).map_err(invalid)?;
        if u.scheme() != "https"
            || u.host_str().is_none()
            || !u.username().is_empty()
            || u.password().is_some()
            || u.origin().ascii_serialization() != self.origin
            || self.listen.ip().is_unspecified()
            || self.trusted_gateway.is_unspecified()
            || self.listen.port() == 0
            || self.database.name.is_empty()
            || [self.planning_concurrency, self.device_concurrency]
                .into_iter()
                .any(|v| v == 0 || v > tokio::sync::Semaphore::MAX_PERMITS)
            || self.organization_name.trim().is_empty()
            || self.organization_name.chars().count() > 128
            || self.organization_name.contains('\0')
            || self.database.name.len() > 63
            || !self
                .database
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            || !self
                .database
                .name
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_lowercase)
        {
            return Err(Error::Input);
        }
        rss_identity_core::account::LoginKey::parse(&self.platform_login).map_err(invalid)?;
        rss_identity_core::account::LoginKey::parse(&self.administrator_login).map_err(invalid)?;
        self.database.administrator.options().map_err(invalid)?;
        Ok(())
    }
    pub(super) fn database(&self, role: &str) -> Result<crate::config::Database> {
        if !FIXED_LOGINS.contains(&role)
            && !self
                .database
                .grants()
                .iter()
                .any(|(_, login)| login.user == role)
        {
            return Err(Error::Input);
        }
        Ok(crate::config::Database {
            host: self.database.administrator.host.clone(),
            port: self.database.administrator.port,
            name: self.database.name.clone(),
            user: role.into(),
            password_file: self.directory.join(database_password_name(role)),
            ca_file: self.database.administrator.ca_file.clone(),
        })
    }

    fn audit(&self, journal: &Journal) -> Result<crate::config::AuditConfig> {
        Ok(match self.audit_mode {
            AuditMode::Plain => crate::config::AuditConfig::Plain,
            AuditMode::Ledger => crate::config::AuditConfig::Ledger {
                key_id: "installation-ledger".into(),
                key_file: journal.path("ledger.key")?,
            },
        })
    }
}
fn random(length: usize) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut bytes = zeroize::Zeroizing::new(vec![0; length]);
    SystemRandom::new()
        .fill(bytes.as_mut())
        .map_err(|_| Error::Storage)?;
    Ok(bytes)
}
fn protected(
    journal: &Journal,
    name: &str,
    length: usize,
    first: bool,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let path = journal.path(name)?;
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {
            let value =
                crate::config::read(&path, length as u64, true).map_err(|_| Error::Corrupt)?;
            if value.len() != length {
                return Err(Error::Corrupt);
            }
            Ok(value)
        }
        Err(e) if first && e.kind() == std::io::ErrorKind::NotFound => {
            let bytes = random(length)?;
            journal.secret(name, &bytes)?;
            Ok(bytes)
        }
        Err(_) => Err(Error::Corrupt),
    }
}
fn supplied_password(path: Option<&Path>) -> Result<Option<zeroize::Zeroizing<String>>> {
    let value = path
        .map(crate::config::secret)
        .transpose()
        .map_err(invalid)?;
    if let Some(value) = &value {
        rss_identity_core::account::Password::new(value.to_string()).map_err(invalid)?;
    }
    Ok(value)
}

fn database_password(path: Option<&Path>) -> Result<Option<zeroize::Zeroizing<String>>> {
    let value = supplied_password(path)?;
    if let Some(value) = &value
        && (value.starts_with("SCRAM-SHA-256$")
            || value.strip_prefix("md5").is_some_and(|hash| {
                hash.len() == 32 && hash.bytes().all(|c| c.is_ascii_hexdigit())
            }))
    {
        return Err(Error::Input);
    }
    Ok(value)
}

fn password(
    journal: &Journal,
    name: &str,
    supplied: Option<zeroize::Zeroizing<String>>,
    first: bool,
) -> Result<zeroize::Zeroizing<String>> {
    let path = journal.path(name)?;
    let value = match std::fs::symlink_metadata(&path) {
        Ok(_) => crate::config::secret(&path).map_err(|_| Error::Corrupt)?,
        Err(e) if first && e.kind() == std::io::ErrorKind::NotFound => {
            let value = match &supplied {
                Some(value) => zeroize::Zeroizing::new(value.to_string()),
                None => zeroize::Zeroizing::new(
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random(32)?.as_slice()),
                ),
            };
            journal.secret(name, value.as_bytes())?;
            value
        }
        Err(_) => return Err(Error::Corrupt),
    };
    if supplied
        .as_ref()
        .is_some_and(|expected| expected.as_str() != value.as_str())
    {
        return Err(Error::Conflict);
    }
    rss_identity_core::account::Password::new(value.to_string()).map_err(invalid)?;
    Ok(value)
}
fn coordinates(input: &Input, saved: &Saved) -> Installation {
    Installation {
        audit_mode: input.audit_mode,
        instance_id: saved.receipt.instance_id.to_string(),
        target: saved.target,
        lineage: saved.lineage,
    }
}
/// Resume the original installation. Host activation is separately observed by the deployment owner.
/// Passwords are delivered through owner-only journal files, never the serialized receipt or logs.
pub async fn install(input: Input) -> Result<Receipt> {
    let credentials = input
        .database
        .password_inputs()?
        .into_iter()
        .map(|(user, path)| Ok((user, database_password(path)?)))
        .collect::<Result<Vec<_>>>()?;
    let platform_input = supplied_password(input.platform_password_file.as_deref())?;
    let administrator_input = supplied_password(input.administrator_password_file.as_deref())?;
    let journal = admit_installation(&input)?;
    if journal
        .load::<Option<Uuid>>("backup-operation.json")?
        .flatten()
        .is_some()
    {
        return Err(Error::Busy);
    }
    let previous = journal.load::<Saved>("installation.json")?;
    let first = previous.is_none();
    if first {
        let budget = super::postgres::available_connections(&input).await?;
        input
            .background(budget)
            .compile_pools(
                false,
                matches!(input.content_storage, ContentStorage::Volume),
                false,
                true,
                [super::default_telemetry::CONNECTIONS],
            )
            .map_err(|_| {
                tracing::error!(
                    planning_concurrency = input.planning_concurrency,
                    device_concurrency = input.device_concurrency,
                    available_connections = budget,
                    "installation worker capacity exceeds the database budget"
                );
                Error::Input
            })?;
    }
    let fingerprint_key = protected(&journal, "operation.key", 32, first)?;
    let platform = password(&journal, "platform-password", platform_input, first)?;
    let administrator = password(
        &journal,
        "administrator-password",
        administrator_input,
        first,
    )?;
    let mut database_passwords = Vec::new();
    for (user, source) in credentials {
        database_passwords.push(password(
            &journal,
            &database_password_name(user),
            source,
            first,
        )?);
    }
    let native_key = protected(&journal, "native.key", 32, first)?;
    let native_fingerprint = protected(&journal, "native-fingerprint.key", 32, first)?;
    let ledger_key = if input.audit_mode == AuditMode::Ledger {
        Some(protected(&journal, "ledger.key", 32, first)?)
    } else {
        None
    };
    let canonical = zeroize::Zeroizing::new(
        serde_json::to_vec(&(
            &input,
            platform.as_str(),
            administrator.as_str(),
            &database_passwords,
            native_key.as_slice(),
            native_fingerprint.as_slice(),
            ledger_key.as_deref(),
        ))
        .map_err(invalid)?,
    );
    let fingerprint = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, &fingerprint_key),
            &canonical,
        )
        .as_ref(),
    );
    let saved = if let Some(saved) = previous {
        if saved.version != 1 || saved.fingerprint != fingerprint {
            return Err(Error::Conflict);
        }
        saved
    } else {
        let saved = Saved {
            version: 1,
            fingerprint,
            receipt: Receipt {
                operation_id: Uuid::new_v4(),
                instance_id: Uuid::new_v4(),
                tenant_id: Uuid::new_v4(),
                platform_principal_id: Uuid::new_v4(),
                administrator_id: Uuid::new_v4(),
                host_id: Uuid::new_v4(),
                stage: Stage::Prepared,
            },
            target: Uuid::new_v4().into_bytes(),
            lineage: Uuid::new_v4().into_bytes(),
            tenant_operation: Uuid::new_v4(),
            platform_authorization: Uuid::new_v4(),
            business_authorization: Uuid::new_v4(),
        };
        journal.save("installation.json", &saved)?;
        saved
    };
    resume(&input, &journal, saved).await
}
fn admit_installation(input: &Input) -> Result<Journal> {
    input.validate()?;
    let journal = Journal::open(&input.directory)?;
    Ok(journal)
}
async fn resume(input: &Input, journal: &Journal, mut saved: Saved) -> Result<Receipt> {
    let management = initialize_platform(input, journal, &mut saved).await?;
    crate::administration::tenants::create(crate::administration::tenants::Create {
        database: input.database("mdm_owner")?,
        installation: coordinates(input, &saved),
        tenant_id: saved.receipt.tenant_id.to_string(),
        initial_epoch: 1,
        operation_id: saved.tenant_operation,
        name: Some(input.organization_name.clone()),
        notes: None,
    })
    .await
    .map_err(|_| Error::Storage)?;
    publish_progress(input, &saved, false, None).await?;
    if saved.receipt.stage == Stage::Platform {
        initialize_account(
            input,
            journal,
            &saved,
            &saved.receipt.tenant_id.to_string(),
            saved.receipt.administrator_id,
            &input.administrator_login,
            "administrator-password",
            saved.business_authorization,
        )
        .await?;
        saved.receipt.stage = Stage::Business;
        journal.save("installation.json", &saved)?;
    }
    let mut database =
        sqlx::PgConnection::connect_with(&input.database("mdm_owner")?.options().map_err(invalid)?)
            .await
            .map_err(|_| Error::Storage)?;
    super::postgres::verify_logins(&mut database, &input.database).await?;
    let connection_budget = super::postgres::connection_budget(&mut database).await?;
    database.close().await.map_err(|_| Error::Storage)?;
    if saved.receipt.stage == Stage::Initialized {
        let config = journal.load("runtime.json")?.ok_or(Error::Corrupt)?;
        verify_database_access(&config).await?;
        return Ok(saved.receipt);
    }
    let mut runtime = runtime(input, journal, &saved, connection_budget, management)?;
    let telemetry =
        super::default_telemetry::prepare(input, journal, saved.receipt.instance_id).await?;
    runtime["telemetry"] = serde_json::to_value(vec![telemetry]).map_err(invalid)?;
    runtime["content"] = match input.content_storage {
        ContentStorage::Volume => {
            let content = input.deployment.prepare_content_storage()?;
            serde_json::json!({"storage":content,"imports":{},"max_artifact_bytes":1073741824u64,"max_temporary_bytes":2147483648u64,"max_uploads":8,"transfer_seconds":60,"retention_seconds":86400,"max_bundle_entries":4096,"max_expansion_ratio":100})
        }
        ContentStorage::S3 => serde_json::Value::Null,
    };
    publish_runtime(input, journal, &saved, &runtime).await?;
    saved.receipt.stage = Stage::Initialized;
    journal.save("installation.json", &saved)?;
    Ok(saved.receipt)
}
async fn publish_runtime(
    input: &Input,
    journal: &Journal,
    saved: &Saved,
    runtime: &serde_json::Value,
) -> Result<()> {
    let config: crate::config::Config = serde_json::from_value(runtime.clone()).map_err(invalid)?;
    verify_database_access(&config).await?;
    config.compile().map_err(invalid)?;
    journal.save("runtime.json", runtime)?;
    super::runtime_files::prepare(&input.directory, &input.deployment, runtime).await?;
    publish_progress(input, saved, true, None).await?;
    Ok(())
}

fn initial_progress(
    saved: &Saved,
    account: bool,
) -> crate::administration::tenants::provisioning::Progress {
    crate::administration::tenants::provisioning::Progress::pending(
        saved.receipt.tenant_id,
        account.then_some(saved.receipt.administrator_id),
    )
}
async fn publish_progress(
    input: &Input,
    saved: &Saved,
    account: bool,
    progress: Option<crate::administration::tenants::provisioning::Progress>,
) -> Result<()> {
    let mut c =
        sqlx::PgConnection::connect_with(&input.database("mdm_owner")?.options().map_err(invalid)?)
            .await
            .map_err(|_| Error::Storage)?;
    crate::migration::verify_identity(&mut c, &coordinates(input, saved))
        .await
        .map_err(|_| Error::Conflict)?;
    let mut tx = c.begin().await.map_err(|_| Error::Storage)?;
    sqlx::query("SELECT pg_advisory_xact_lock(2346)")
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Storage)?;
    let existing: Option<(serde_json::Value,serde_json::Value)> = sqlx::query_as("SELECT request,receipt FROM public.mdm_tenant_operations WHERE operation_id=$1 AND action='provision'")
        .bind(saved.receipt.operation_id).fetch_optional(&mut *tx).await.map_err(|_|Error::Storage)?;
    let mut value = progress.unwrap_or_else(|| initial_progress(saved, account));
    if let Some((request, receipt)) = &existing {
        if request["fingerprint"].as_str() != Some(saved.fingerprint.as_str()) {
            return Err(Error::Conflict);
        }
        let previous: crate::administration::tenants::Receipt =
            serde_json::from_value(receipt.clone()).map_err(|_| Error::Corrupt)?;
        let crate::administration::tenants::ReceiptResult::Provisioning(previous) = previous.result
        else {
            return Err(Error::Corrupt);
        };
        if !account {
            tx.rollback().await.map_err(|_| Error::Storage)?;
            return Ok(());
        }
        if previous.phase == crate::administration::baseline::Phase::Configured {
            value = previous;
        }
    }
    let receipt = crate::administration::tenants::Receipt {
        operation_id: saved.receipt.operation_id,
        action: crate::administration::tenants::Action::Provision,
        result: crate::administration::tenants::ReceiptResult::Provisioning(value),
    };
    let public = serde_json::to_value(receipt).map_err(|_| Error::Corrupt)?;
    if existing.is_some() {
        sqlx::query("UPDATE public.mdm_tenant_operations SET receipt=$2 WHERE operation_id=$1 AND action='provision'")
            .bind(saved.receipt.operation_id).bind(public).execute(&mut *tx).await.map_err(|_|Error::Storage)?;
    } else {
        sqlx::query("INSERT INTO public.mdm_tenant_operations(operation_id,tenant_id,action,request,receipt,operator) VALUES($1,$2,'provision',$3,$4,$5)")
            .bind(saved.receipt.operation_id).bind(saved.receipt.tenant_id)
            .bind(serde_json::json!({"fingerprint":saved.fingerprint,"administratorOperationId":saved.business_authorization}))
            .bind(public).bind(serde_json::json!({"kind":"installation","instanceId":saved.receipt.instance_id})).execute(&mut *tx).await.map_err(|_|Error::Storage)?;
    }
    tx.commit().await.map_err(|_| Error::Storage)?;
    c.close().await.map_err(|_| Error::Storage)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn initialize_account(
    input: &Input,
    journal: &Journal,
    saved: &Saved,
    tenant: &str,
    principal: Uuid,
    login: &str,
    password_name: &str,
    operation: Uuid,
) -> Result<()> {
    let password_file = journal.path(password_name)?;
    // A rejected/unknown repeated initialize is never accepted as proof. The next call performs
    // a real login, verifies the exact expected subject and revokes the temporary session.
    let initialized = crate::maintenance::run(
        crate::maintenance::Config {
            runtime: crate::identity::policy::RuntimePolicy::installation(),
            audit: input.audit(journal)?,
            database: input.database("mdm_identity_maintenance")?,
            installation: coordinates(input, saved),
            tenant_id: tenant.into(),
            expected_epoch: 1,
            principal_id: principal.to_string(),
            login: Some(login.into()),
            password_file: password_file.clone(),
        },
        true,
    )
    .await;
    crate::authorization_bootstrap::initialize(crate::authorization_bootstrap::Initialize {
        runtime: crate::identity::policy::RuntimePolicy::installation(),
        profile: rss_mdm_install_support::StorageProfile::Mdm,
        database: input.database(&input.database.access.user)?,
        audit: input.audit(journal)?,
        identity_database: input.database(&input.database.identity.user)?,
        installation: coordinates(input, saved),
        expected_epoch: 1,
        login: login.into(),
        password_file,
        operation_id: operation,
        user: rss_mdm_authorization_service::User {
            instance_id: saved.receipt.instance_id.to_string(),
            tenant_id: tenant.into(),
            principal_id: principal.to_string(),
        },
    })
    .await
    .map_err(|_| Error::Storage)?;
    let _ = initialized;
    Ok(())
}
fn runtime(
    input: &Input,
    journal: &Journal,
    saved: &Saved,
    connection_budget: u32,
    management: rss_request_context::TenantId,
) -> Result<serde_json::Value> {
    let audit = match input.audit_mode {
        AuditMode::Plain => serde_json::json!({"mode":"plain"}),
        AuditMode::Ledger => {
            serde_json::json!({"mode":"ledger","key_id":"installation-ledger","key_file":journal.path("ledger.key")?})
        }
    };
    Ok(serde_json::json!({
        "http": crate::config::http::Http::installation(input.request_slots, input.buffered_body_bytes),
        "inventory_runtime":crate::config::InventoryRuntimeConfig::installation(),
        "background":input.background(connection_budget),
        "runtime_binding":{"host_id":saved.receipt.host_id,"operation_id":saved.receipt.operation_id,"revision":1,"material_digest":saved.fingerprint_digest()},
        "device_access":{"database":input.database("da_access")?,"deployment_authorities":[],"platform_sso":null,"registration":null},
        "agent_pki":{"mode":"disabled"},"device_pki":[],"native_protocols":{},"native_protection":{"active_file":journal.path("native.key")?,"historical_files":[],"fingerprint_file":journal.path("native-fingerprint.key")?},
        "audit":audit,"audit_query":{"max_rows":1024,"max_bytes":8388608,"recovery_rows":64,"recovery_bytes":4194304,"recovery_seconds":10},"listen":input.listen,"product_origin":input.origin,"trusted_gateway":input.trusted_gateway,
        "identity":{"runtime":crate::identity::policy::RuntimePolicy::installation(),"instance_id":saved.receipt.instance_id,"management_tenant":management.to_string(),"database":input.database(&input.database.identity.user)?,"oidc":null},
        "access_database":input.database(&input.database.access.user)?,"runtime_database":input.database("mdm_runtime")?,"command_database":input.database(&input.database.command.user)?,
        "storage_binding":{"target":saved.target,"lineage":saved.lineage,"epoch":1},
        "telemetry":[],
        "business_databases":{"inventory":input.database(&input.database.inventory.user)?,"scope":input.database(&input.database.scope.user)?,"policy":input.database("mdm_policy_runtime")?,"resource":input.database(&input.database.resource.user)?,"software":input.database("mdm_software_runtime")?,"content":input.database(&input.database.content.user)?,"telemetry":input.database("mdm_telemetry_runtime")?,"scheduler":input.database("mdm_scheduler_runtime")?,"wns":input.database("mdm_wns_runtime")?},
        "publication":{"database":input.database(&input.database.publication.user)?,"sources":[]},
        "tenant_administration":{"registry_database":input.database("mdm_tenant_registry")?,"provisioning_database":input.database("mdm_identity_provisioning")?,"fingerprint_key_file":journal.path("operation.key")?},
        "scope_group_database":input.database(&input.database.scope_group.user)?,"asset_input_database":input.database(&input.database.asset_input.user)?,"webhooks":{"networks":[],"recovery_database":input.database("mdm_webhook_operator")?},"content":null,"recovery_credentials":null
    }))
}

impl Saved {
    fn fingerprint_digest(&self) -> String {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(self.fingerprint.as_bytes()))
    }
}

async fn initialize_platform(
    input: &Input,
    journal: &Journal,
    saved: &mut Saved,
) -> Result<rss_request_context::TenantId> {
    if saved.receipt.stage == Stage::Prepared {
        super::postgres::prepare(input, saved.receipt.instance_id).await?;
    }
    crate::migration::migrate(
        &input.database("mdm_owner")?.options().map_err(invalid)?,
        &coordinates(input, saved),
    )
    .await
    .map_err(|error| {
        tracing::error!(target: "rss_mdm_app::storage_diagnostic", %error, "MDM database installation failed");
        Error::Storage
    })?;
    crate::migration::device_access::install(
        &input.database("da_owner")?.options().map_err(invalid)?,
        &coordinates(input, saved),
    )
    .await
    .map_err(|_| Error::Storage)?;
    if saved.receipt.stage == Stage::Prepared {
        saved.receipt.stage = Stage::Database;
        journal.save("installation.json", saved)?;
    }
    let tenants = crate::administration::tenants::list(crate::administration::tenants::List {
        database: input.database("mdm_owner")?,
        installation: coordinates(input, saved),
    })
    .await
    .map_err(|_| Error::Storage)?;
    let management = tenants
        .iter()
        .find(|t| t.management)
        .ok_or(Error::Corrupt)?
        .tenant_id
        .clone();
    if saved.receipt.stage == Stage::Database {
        initialize_account(
            input,
            journal,
            saved,
            &management,
            saved.receipt.platform_principal_id,
            &input.platform_login,
            "platform-password",
            saved.platform_authorization,
        )
        .await?;
    }
    if saved.receipt.stage == Stage::Database {
        saved.receipt.stage = Stage::Platform;
        journal.save("installation.json", saved)?;
    }
    rss_request_context::TenantId::parse(&management).map_err(invalid)
}

fn deployment_error(stage: &'static str) -> impl Fn(sqlx::Error) -> Error {
    move |error| {
        let code = error.as_database_error().and_then(|db| db.code());
        tracing::error!(target: "rss_mdm_app::storage_diagnostic", stage, sqlstate=code.as_deref(),
            "deployment database verification failed");
        Error::DatabaseAccess(stage)
    }
}

async fn verify_da_ingress(
    config: &crate::config::Config,
    da_config: &crate::assembly::device_access::config::Config,
) -> Result<()> {
    use rss_mdm_device_access_runtime::installation::{TaskAccess, verify_task_access};
    let mut da = deployment_connection(&da_config.database, "DA device login").await?;
    crate::migration::device_access::verify_access(&mut da, &config.audit)
        .await
        .map_err(deployment_error("DA device configuration"))?;
    verify_task_access(&mut da, TaskAccess::Device)
        .await
        .map_err(deployment_error("DA device task grants"))?;
    da.close()
        .await
        .map_err(deployment_error("DA device close"))?;
    let mut identity = deployment_connection(&config.identity.database, "management login").await?;
    verify_task_access(&mut identity, TaskAccess::Management)
        .await
        .map_err(deployment_error("management task grants"))?;
    rss_mdm_device_access_postgres::platform_sso::verify_runtime(&mut identity)
        .await
        .map_err(deployment_error("management Platform SSO"))?;
    identity
        .close()
        .await
        .map_err(deployment_error("management close"))?;
    Ok(())
}

async fn deployment_connection(
    database: &crate::config::Database,
    stage: &'static str,
) -> Result<sqlx::PgConnection> {
    let options = database
        .options()
        .map_err(|_| Error::DatabaseAccess(stage))?;
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        sqlx::PgConnection::connect_with(&options),
    )
    .await
    .map_err(|_| Error::DatabaseAccess(stage))?
    .map_err(deployment_error(stage))
}

async fn verify_scope_writers(config: &crate::config::Config) -> Result<()> {
    use rss_mdm_install_support::StorageProfile::Mdm;
    use rss_mdm_scope_postgres::DeploymentAccess;

    for (database, access, login, group_reads, stage) in [
        (
            &config.business_databases.scope,
            DeploymentAccess::Calculation,
            "Scope login",
            "Scope Group sources",
            "Scope calculation",
        ),
        (
            &config.business_databases.policy,
            DeploymentAccess::Configuration,
            "Policy login",
            "Policy Group sources",
            "Policy Scope configuration",
        ),
    ] {
        let mut connection = deployment_connection(database, login).await?;
        rss_mdm_group_postgres::verify_deployment(&mut connection, false)
            .await
            .map_err(deployment_error(group_reads))?;
        rss_mdm_scope_postgres::verify_deployment(Mdm, &mut connection, access)
            .await
            .map_err(deployment_error(stage))?;
    }

    Ok(())
}

async fn verify_inventory_access(config: &crate::config::Config) -> Result<()> {
    use rss_mdm_install_support::StorageProfile::Mdm;
    let mut inventory =
        deployment_connection(&config.business_databases.inventory, "Inventory login").await?;
    rss_identity_postgres::verify_personnel_connection(&mut inventory)
        .await
        .map_err(|_| {
            deployment_error("Inventory personnel reads")(sqlx::Error::Protocol("personnel".into()))
        })?;
    rss_mdm_inventory_service::verify_deployment(
        Mdm,
        &mut inventory,
        config.business_databases.inventory.user == config.business_databases.resource.user,
    )
    .await
    .map_err(deployment_error("Inventory facts"))?;
    rss_mdm_group_postgres::verify_deployment(&mut inventory, true)
        .await
        .map_err(deployment_error("Inventory Group facts"))?;
    let groups: bool = sqlx::query_scalar(rss_mdm_group_service::DEPLOYMENT_SQL)
        .fetch_one(&mut inventory)
        .await
        .map_err(deployment_error("Group writes"))?;
    if !groups {
        return Err(deployment_error("Group writes")(sqlx::Error::Protocol(
            "Group storage contract".into(),
        )));
    }
    inventory
        .close()
        .await
        .map_err(deployment_error("Inventory close"))?;

    Ok(())
}

async fn verify_resource_access(config: &crate::config::Config) -> Result<()> {
    let mut resource =
        deployment_connection(&config.business_databases.resource, "Resource login").await?;
    rss_mdm_inventory_postgres::verify_asset_history(&mut resource)
        .await
        .map_err(deployment_error("Resource asset history"))?;
    rss_mdm_resource_postgres::verify_field_reference_access(&mut resource, true)
        .await
        .map_err(deployment_error("Resource field references"))?;
    rss_mdm_install_support::access_admission::verify_task_tables(
        &mut resource,
        &[
            "mdm_resource.field_refs",
            "mdm_resource.aggregates",
            "mdm_resource.immutable",
            "mdm_resource.requests",
            "mdm_resource.profile_refs",
            "mdm_resource.artifact_refs",
        ],
    )
    .await
    .map_err(deployment_error("Resource tenant policies"))?;
    let writable: bool = sqlx::query_scalar(rss_mdm_resource_postgres::APPLICATION_ADMISSION_SQL)
        .fetch_one(&mut resource)
        .await
        .map_err(deployment_error("Resource writes"))?;
    if !writable {
        return Err(deployment_error("Resource writes")(sqlx::Error::Protocol(
            "Resource storage contract".into(),
        )));
    }
    Ok(())
}

/// Inspect the installed grants using the same ordinary logins as the configured consumers.
pub(crate) async fn verify_database_access(config: &crate::config::Config) -> Result<()> {
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        verify_connections(config),
    )
    .await
    .map_err(|_| Error::DatabaseAccess("database access verification deadline"))?
}

async fn verify_connections(config: &crate::config::Config) -> Result<()> {
    config
        .validate_database_topology()
        .map_err(|_| Error::DatabaseAccess("database topology"))?;
    verify_scope_writers(config).await?;
    verify_inventory_access(config).await?;
    verify_resource_access(config).await?;
    if let Some(da) = &config.device_access {
        verify_da_ingress(config, da).await?;
    }
    verify_command_access(config).await?;
    verify_reader_access(config).await
}

async fn verify_command_access(config: &crate::config::Config) -> Result<()> {
    use rss_mdm_device_access_runtime::installation::{TaskAccess, verify_task_access};
    use rss_mdm_install_support::StorageProfile;
    let mut command = deployment_connection(&config.command_database, "command login").await?;
    rss_mdm_scope_postgres::verify_authority(StorageProfile::Mdm, &mut command)
        .await
        .map_err(deployment_error("command Scope authority"))?;
    rss_mdm_inventory_service::verify_authority(StorageProfile::Mdm, &mut command)
        .await
        .map_err(deployment_error("command Inventory authority"))?;
    verify_task_access(&mut command, TaskAccess::Agent)
        .await
        .map_err(deployment_error("command DA task grants"))?;
    rss_mdm_device_access_postgres::device_access::execution::verify_storage(&mut command)
        .await
        .map_err(deployment_error("command registration retirement"))?;
    for profile in [StorageProfile::Mdm, StorageProfile::Da] {
        rss_mdm_recovery_credentials::verify_agent_authority(profile, &mut command)
            .await
            .map_err(deployment_error("command credential retirement"))?;
    }
    command
        .close()
        .await
        .map_err(deployment_error("command close"))?;
    Ok(())
}

async fn verify_reader_access(config: &crate::config::Config) -> Result<()> {
    use rss_mdm_device_access_runtime::installation::{TaskAccess, verify_task_access};
    use rss_mdm_install_support::StorageProfile;
    let mut reader = deployment_connection(&config.access_database, "timeline login").await?;
    rss_mdm_scope_postgres::verify_deployment(
        StorageProfile::Mdm,
        &mut reader,
        rss_mdm_scope_postgres::DeploymentAccess::Reader {
            shared_writer: config.access_database.user == config.business_databases.scope.user,
        },
    )
    .await
    .map_err(deployment_error("Access Scope facts"))?;
    rss_mdm_inventory_service::verify_authority(StorageProfile::Mdm, &mut reader)
        .await
        .map_err(deployment_error("Access Inventory authority"))?;
    rss_mdm_inventory_postgres::verify_asset_history(&mut reader)
        .await
        .map_err(deployment_error("Access asset history"))?;
    verify_task_access(&mut reader, TaskAccess::Timeline)
        .await
        .map_err(deployment_error("timeline DA task grants"))?;
    let admitted: bool = sqlx::query_scalar(rss_mdm_timeline_service::ACCESS_ADMISSION_SQL)
        .fetch_one(&mut reader)
        .await
        .map_err(deployment_error("timeline grants"))?;
    reader
        .close()
        .await
        .map_err(deployment_error("timeline close"))?;
    if !admitted {
        return Err(deployment_error("timeline grants")(sqlx::Error::Protocol(
            "timeline".into(),
        )));
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/setup/installation.rs"]
mod tests;
