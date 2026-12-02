//! Authored configuration freezes and protects its content under the Policy version identity.
use super::*;
use rss_mdm_authorization_service::{Snapshot, context::AuthorizedPrincipal};
use rss_mdm_policy::{Architecture, ExactResourceBinding, Exit, Platform};
use rss_mdm_resource as resource;
pub(crate) struct Publication<'a> {
    pub policy: Uuid,
    pub version: Uuid,
    pub binding: &'a ExactResourceBinding,
    pub exit: Exit,
}
pub struct Publications {
    pub runtime: Arc<PgRuntime>,
    pub content: Option<Arc<rss_mdm_content_service::Store>>,
    pub protection: Arc<rss_mdm_native_protection::Protector>,
}
async fn active_in(
    tx: &mut PgTransaction<'_>,
    binding: &ExactResourceBinding,
) -> Result<resource::Version> {
    let (version, state) = checked(
        rss_mdm_resource_postgres::lock_reference_in(
            tx,
            &checked_input(resource::Id::new(&binding.id))?,
            &checked_input(resource::Id::new(&binding.version))?,
        )
        .await?,
    )?;
    if state != resource::State::Active {
        return Err(Error::Conflict.into());
    }
    Ok(version)
}
fn variant<'a>(
    version: &'a resource::Version,
    binding: &ExactResourceBinding,
) -> Result<&'a resource::Variant> {
    checked_input(version.resolve(
        match binding.platform {
            Platform::Windows => resource::Platform::Windows,
            Platform::Macos => resource::Platform::MacOS,
        },
        match binding.architecture {
            Architecture::X86_64 => resource::Architecture::X86_64,
            Architecture::Aarch64 => resource::Architecture::Aarch64,
        },
        &checked_input(resource::Id::new(&binding.variant))?,
    ))
}
impl Publications {
    pub async fn prepare(
        &self,
        execution: rss_transactional_messaging::fence::ExecutionBinding,
        binding: &ExactResourceBinding,
    ) -> std::result::Result<rss_mdm_content_service::Verified, Error> {
        let artifact =
            crate::transaction::inspect(&self.runtime, execution, binding, |binding, tx| {
                Box::pin(async move {
                    let version = active_in(tx, binding).await?;
                    let resource::Declaration::Configuration { artifact } =
                        variant(&version, binding)?.declaration()
                    else {
                        return Err(Error::Malformed.into());
                    };
                    Ok(artifact.clone())
                })
            })
            .await?;
        let content = self.content.as_ref().ok_or(Error::Unsupported)?;
        Ok(content
            .verify_class(
                execution,
                &artifact,
                rss_mdm_content_service::StorageClass::NativeConfiguration,
                content.upload_budget()?.operation_deadline(),
            )
            .await?)
    }
    pub(crate) async fn freeze_in(
        &self,
        tx: &mut PgTransaction<'_>,
        input: Publication<'_>,
        verified: Option<&rss_mdm_content_service::Verified>,
        proof: &AuthorizedPrincipal,
        snapshot: &Snapshot,
    ) -> Result<frozen::Frozen> {
        self.runtime.validate_transaction(tx)?;
        if tx.tenant_id() != proof.binding().tenant() {
            return Err(Error::Forbidden.into());
        }
        let (native, version) = self
            .validate_in(tx, input.binding, input.exit, verified, proof, snapshot)
            .await?;
        let tenant = tx.tenant_id();
        let policy = input.policy;
        tx.with_connection_context(&mut (&native,), move |ctx, c| {
            Box::pin(async move { Ok(ctx.0.bind_profile_identifier_on(c, tenant, policy).await) })
        })
        .await??;
        Ok(frozen::Frozen::Configuration {
            native: Protected::seal(
                &self.protection,
                tx.tenant_id(),
                Owner::Policy {
                    policy: input.policy,
                    version: input.version,
                },
                &native,
            )?,
            platform: input.binding.platform,
            exit: input.exit,
            resource_digest: version.digest().bytes(),
        })
    }
    pub(crate) async fn validate_in(
        &self,
        tx: &mut PgTransaction<'_>,
        binding: &ExactResourceBinding,
        exit: Exit,
        verified: Option<&rss_mdm_content_service::Verified>,
        proof: &AuthorizedPrincipal,
        snapshot: &Snapshot,
    ) -> Result<(Configuration, resource::Version)> {
        self.runtime.validate_transaction(tx)?;
        if tx.tenant_id() != proof.binding().tenant() {
            return Err(Error::Forbidden.into());
        }
        let version = active_in(tx, binding).await?;
        let resource::Declaration::Configuration { artifact } =
            variant(&version, binding)?.declaration()
        else {
            return Err(Error::Malformed.into());
        };
        let native = Configuration::read(
            verified
                .filter(|v| v.matches(artifact))
                .ok_or(Error::Conflict)?,
        )?;
        if matches!(exit, Exit::Remove) && native.remove.is_none() {
            return Err(Error::Unsupported.into());
        }
        let expected = match binding.platform {
            Platform::Windows => rss_mdm_inventory::ReportSource::MdmWindows,
            Platform::Macos => rss_mdm_inventory::ReportSource::MdmApple,
        };
        if native.apply.source() != expected {
            return Err(Error::Malformed.into());
        }
        let mut permissions = native.apply.permissions()?;
        if let Some(remove) = &native.remove {
            permissions.extend(remove.permissions()?);
        }
        permissions.sort();
        permissions.dedup();
        for permission in permissions {
            if permission.device() {
                snapshot.require_all_devices(proof, permission)?;
            } else {
                snapshot.require(proof, permission, None)?;
            }
        }
        Ok((native, version))
    }
}

impl Configuration {
    /// Reserve this authored identifier in the same transaction that writes the Policy version.
    pub async fn bind_profile_identifier_on(
        &self,
        c: &mut sqlx::PgConnection,
        tenant: TenantId,
        policy: Uuid,
    ) -> std::result::Result<(), Error> {
        let Task::Macos {
            request: rss_mdm_apple_mdm::native::request::Request::InstallProfile { profile },
        } = &self.apply
        else {
            return Ok(());
        };
        let tenant = tenant.to_string();
        let user = self.target.user_key();
        let inserted = sqlx::query("INSERT INTO mdm_planning.policy_profile_identifiers (tenant_id,policy,user_key,identifier)
            VALUES($1::uuid,$2,$3,$4) ON CONFLICT DO NOTHING")
            .bind(&tenant).bind(policy).bind(user).bind(&profile.identifier).execute(&mut *c).await.map_err(db)?;
        if inserted.rows_affected() == 0 {
            let same: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT FROM mdm_planning.policy_profile_identifiers
                WHERE tenant_id=$1::uuid AND policy=$2 AND user_key=$3 AND identifier=$4)",
            )
            .bind(tenant)
            .bind(policy)
            .bind(user)
            .bind(&profile.identifier)
            .fetch_one(c)
            .await
            .map_err(db)?;
            if !same {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }
}
