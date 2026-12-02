//! Real signed IdP login facts enter MDM grants and durable business authority.
use crate::authority_t2_support::{Context, identity_cutoff};
use crate::device_oidc_test_support as keycloak;
use anyhow::{Context as _, Result, ensure};
use rss_identity_core::{federation::*, session::SessionSecret};
use rss_identity_postgres::{FederatedOutcome, Federation};
use rss_mdm_authorization_service::{self as access, Change, Permission, Rule, Scope, Subject};
use serde_json::json;
use std::{collections::BTreeMap, sync::Arc};
use uuid::Uuid;
const ORIGIN: &str = "https://mdm.example.test";
const BROWSER: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

async fn login(
    c: &Context,
    service: &Federation,
    idp: &keycloak::Keycloak,
    provider: ProviderId,
) -> Result<SessionSecret> {
    let begun = service
        .begin_login(
            rss_identity_postgres::LoginRequest {
                binding: c.execution(),
                provider,
                browser: BROWSER.into(),
                target: "portal".into(),
                replacement: None,
                source: rss_identity_postgres::AttemptSource::parse("federation-authorization-t2")?,
            },
            identity_cutoff(),
        )
        .await?;
    let callback = idp.authorize(&begun.url).await?;
    let query: BTreeMap<_, _> = callback.query_pairs().into_owned().collect();
    ensure!(
        !query.contains_key("error"),
        "IdP returned an authorization error"
    );
    let required = |field: &str| {
        query
            .get(field)
            .cloned()
            .context("IdP callback omitted a required parameter")
    };
    let outcome = service
        .complete(
            required("state")?,
            BROWSER.into(),
            zeroize::Zeroizing::new(required("code")?),
            required("iss")?,
            None,
            identity_cutoff(),
        )
        .await?;
    let FederatedOutcome::Session {
        issued, return_url, ..
    } = outcome
    else {
        anyhow::bail!("login did not create a session")
    };
    ensure!(return_url == format!("{ORIGIN}/portal"));
    Ok(SessionSecret::parse(issued.secret().expose().into())?)
}
async fn proof(
    c: &Context,
    secret: &SessionSecret,
) -> Result<access::context::AuthorizedPrincipal> {
    Ok(access::session::SessionAuthority::new(c.authority.clone())
        .authenticate(
            c.execution(),
            &c.access(),
            access::credential::RequestCredential::Cookie(SessionSecret::parse(
                secret.expose().into(),
            )?),
            identity_cutoff(),
        )
        .await?)
}
#[allow(
    clippy::cognitive_complexity,
    reason = "one real IdP login journey covers fact admission, retained sessions and rule revocation"
)]
pub(super) async fn exercise(c: &mut Context) -> Result<()> {
    let idp = keycloak::Keycloak::start(&c.inputs.directory, ORIGIN).await?;
    let result = async {
        let mut settings = json!({});
        idp.configure(&mut settings, &c.tenant.to_string());
        let policy = crate::identity::policy::RuntimePolicy::installation();
        let transport = rss_mdm_device_access_runtime::oidc::transport(
            &serde_json::from_value::<Vec<_>>(settings["assurance_profiles"].clone())?,
            &serde_json::from_value::<Vec<_>>(settings["private_providers"].clone())?,
            policy.transport.build()?,
        )?;
        let config = policy
            .compile(
                rss_identity_core::InstanceId::parse(&c.inputs.installation.instance_id)?,
                c.audit.integrity().clone(),
            )?
            .authority
            .with_oidc(Arc::new(transport));
        c.authority = c.authority_with_config(config).await?;
        let service = Federation::new(
            c.authority.clone(),
            rss_identity_postgres::StateSigner::new([11; 32], "mdm-federation-test")?,
            rss_identity_postgres::FederationConfig {
                callback: format!("{ORIGIN}/api/v1/identity/oidc/callback"),
                credential_keys: Arc::new(rss_identity_postgres::CredentialKeys::new(
                    "fixture".into(),
                    vec![("fixture".into(), [12; 32])],
                )?),
                targets: BTreeMap::from([("portal".into(), format!("{ORIGIN}/portal"))]),
            },
        )?;
        let manager_account = c
            .account(&[
                Permission::IdentityProvidersManage,
                Permission::AuthorizationWrite,
            ])
            .await?;
        let actor = || async {
            c.authority
                .inspect_session(
                    c.execution(),
                    manager_account.cookie_session()?,
                    identity_cutoff(),
                )
                .await
                .map_err(anyhow::Error::from)
        };
        let settings: ProviderSettings = ProviderSettingsInput {
            issuer: idp.info["issuer"].as_str().context("issuer")?.into(),
            client_id: "host".into(),
            redirect_uri: format!("{ORIGIN}/api/v1/identity/oidc/callback"),
            scopes: vec!["openid".into()],
            claims: ClaimMapping {
                subject: rss_identity_core::entra::SubjectMapping::Oidc,
                profile: Default::default(),
                groups: Some("groups".into()),
                department_snapshot: Some(
                    rss_identity_core::department::DepartmentSnapshotClaim::new(
                        "organization".into(),
                    )?,
                ),
            },
            jit: true,
        }
        .try_into()?;
        let created = service
            .create_provider(
                actor().await?,
                settings,
                ProviderCredentials::new(
                    idp.info["clientSecret"]
                        .as_str()
                        .context("client secret")?
                        .into(),
                    Some(std::fs::read_to_string(idp.directory.join("tls.crt"))?),
                )?,
                identity_cutoff(),
            )
            .await?;
        let provider = service
            .enable_provider(
                actor().await?,
                created.id,
                created.version,
                true,
                identity_cutoff(),
            )
            .await?;
        let source = access::Source {
            provider_id: Uuid::parse_str(&provider.id.to_string())?,
            issuer: provider.settings.issuer().as_str().into(),
            configuration_version: provider.version,
        };
        let manager = c.authenticate(&manager_account).await?;
        let mut rules = vec![];
        for (subject, permission) in [
            (
                Subject::IdpGroup {
                    source: source.clone(),
                    id: "operators".into(),
                },
                Permission::ResourceRead,
            ),
            (
                Subject::Department {
                    source,
                    id: "engineering".into(),
                    matching: access::DepartmentMatch::Subtree,
                },
                Permission::DepartmentRead,
            ),
        ] {
            let id = Uuid::new_v4();
            access::store::change_rule(
                &c.audit,
                &manager,
                id,
                Change {
                    operation_id: Uuid::new_v4(),
                    expected_revision: 0,
                    value: Some(Rule {
                        subject,
                        grants: vec![access::Grant {
                            operation: permission,
                            scope: Scope::Tenant,
                        }],
                    }),
                },
                &c.request(&manager)?,
            )
            .await?;
            rules.push((id, permission));
        }
        let first = login(c, &service, &idp, provider.id).await?;
        let initial = proof(c, &first).await?;
        let mut accepted = vec![];
        for (_, permission) in &rules {
            initial.require(*permission, None)?;
            let authority = access::OperationAuthority::tenant(
                initial.authorization()?,
                &initial,
                *permission,
            )?;
            let mut tx = c.database.archive_pool().begin().await?;
            sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
                .bind(c.tenant.to_string())
                .execute(&mut *tx)
                .await?;
            ensure!(
                authority
                    .valid(
                        rss_mdm_install_support::StorageProfile::Mdm,
                        &mut tx,
                        *permission,
                        4_000_000_000
                    )
                    .await?
            );
            tx.rollback().await?;
            accepted.push(authority);
        }
        idp.clear_facts().await?;
        let second = login(c, &service, &idp, provider.id).await?;
        let fresh = proof(c, &second).await?;
        let rss_identity_postgres::VerifiedGroups::Available(groups) = fresh.session()?.groups()?
        else {
            anyhow::bail!("empty groups became unavailable")
        };
        ensure!(groups.values()?.is_empty());
        let rss_identity_postgres::VerifiedDepartmentSnapshot::Available(department) =
            fresh.session()?.department_snapshot()?
        else {
            anyhow::bail!("empty department became unavailable")
        };
        ensure!(department.snapshot()?.memberships().is_empty());

        let retained = proof(c, &first).await?;
        ensure!(fresh.user()? == retained.user()?, "relogin changed account");
        for (index, (id, permission)) in rules.iter().enumerate() {
            ensure!(
                matches!(
                    fresh.require(*permission, None),
                    Err(access::Error::Forbidden)
                ),
                "new empty facts kept a grant"
            );
            retained.require(*permission, None)?;
            ensure!(c.authority_valid(&accepted[index], *permission).await?);
            let manager = c.authenticate(&manager_account).await?;
            access::store::change_rule(
                &c.audit,
                &manager,
                *id,
                Change::<Rule> {
                    operation_id: Uuid::new_v4(),
                    expected_revision: 1,
                    value: None,
                },
                &c.request(&manager)?,
            )
            .await?;
            ensure!(!c.authority_valid(&accepted[index], *permission).await?);
        }
        Ok(())
    }
    .await;
    idp.finish(result).await
}
