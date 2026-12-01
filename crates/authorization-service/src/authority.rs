//! Durable evidence rechecks the actual authorization rule and revision.
use crate::{Error, context::AuthorizedPrincipal, database::db, *};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OperationAuthority {
    profile: rss_mdm_install_support::StorageProfile,
    source: rss_mdm_install_support::StorageProfile,
    permission: Permission,
    actor: crate::Actor,
    scope: Scope,
    basis: AuthorityBasis,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum AuthorityBasis {
    Account { rules: Vec<Basis> },
    ApiKey { authority_revision: u64 },
}
#[derive(Clone, Debug, Deserialize, Serialize)]
struct Basis {
    id: uuid::Uuid,
    revision: u64,
    expires_at: Option<i64>,
}
impl OperationAuthority {
    /// Stable actor identity for native ownership; this conveys no current authority.
    pub fn actor(&self) -> &crate::Actor {
        &self.actor
    }

    /// Match a device-specific frozen grant to the action that is being dispatched.
    pub fn belongs_to_device(
        &self,
        actor: &crate::Actor,
        device: rss_mdm_agent_wire::DeviceId,
    ) -> bool {
        &self.actor == actor && self.scope == (Scope::Device { id: device })
    }

    pub fn from_proof(
        snapshot: &Snapshot,
        proof: &AuthorizedPrincipal,
        device: &rss_mdm_agent_wire::DeviceId,
        permission: Permission,
    ) -> Result<Self, Error> {
        snapshot.require(proof, permission, Some(device))?;
        let scope = Scope::Device { id: *device };
        let basis = if let Some(key) = snapshot.key(proof)? {
            AuthorityBasis::ApiKey {
                authority_revision: key.authority_revision,
            }
        } else {
            AuthorityBasis::Account {
                rules: snapshot.authorization_bases(proof, &scope, permission)?,
            }
        };
        Ok(Self {
            profile: proof.profile(),
            source: proof.authority_profile(),
            permission,
            actor: proof.actor(),
            scope,
            basis,
        })
    }
    /// Freeze a real tenant permission independently of any device assignment.
    pub fn tenant(
        snapshot: &Snapshot,
        proof: &AuthorizedPrincipal,
        permission: Permission,
    ) -> Result<Self, Error> {
        if permission.device() {
            return Err(Error::Malformed);
        }
        snapshot.require(proof, permission, None)?;
        let scope = Scope::Tenant;
        let basis = if let Some(key) = snapshot.key(proof)? {
            AuthorityBasis::ApiKey {
                authority_revision: key.authority_revision,
            }
        } else {
            AuthorityBasis::Account {
                rules: snapshot.authorization_bases(proof, &scope, permission)?,
            }
        };
        Ok(Self {
            profile: proof.profile(),
            source: proof.authority_profile(),
            permission,
            actor: proof.actor(),
            scope,
            basis,
        })
    }
    /// Freeze only actual all-device rule evidence; future Scope members need no browser session.
    pub fn all_devices(
        snapshot: &Snapshot,
        proof: &AuthorizedPrincipal,
        permission: Permission,
    ) -> Result<Self, Error> {
        snapshot.require_all_devices(proof, permission)?;
        let scope = Scope::AllDevices;
        let basis = if let Some(key) = snapshot.key(proof)? {
            AuthorityBasis::ApiKey {
                authority_revision: key.authority_revision,
            }
        } else {
            AuthorityBasis::Account {
                rules: snapshot.authorization_bases(proof, &scope, permission)?,
            }
        };
        Ok(Self {
            profile: proof.profile(),
            source: proof.authority_profile(),
            permission,
            actor: proof.actor(),
            scope,
            basis,
        })
    }
    /// Fence the frozen source before acquiring a product registration or operation lock.
    pub async fn lock_source(&self, conn: &mut PgConnection) -> Result<(), Error> {
        super::store::lock_shared(
            self.source,
            conn,
            self.actor.tenant_id(),
            self.actor.instance_id(),
        )
        .await
    }
    /// Match the consuming business product, then recheck the frozen authority source.
    pub async fn valid(
        &self,
        profile: rss_mdm_install_support::StorageProfile,
        conn: &mut PgConnection,
        permission: Permission,
        now: i64,
    ) -> Result<bool, Error> {
        if self.profile != profile || self.permission != permission {
            return Ok(false);
        }
        self.lock_source(conn).await?;
        // Typed deserialization still rejects damaged persisted documents. The SQL
        // owner is the single current-authority predicate, also used by bounded queries.
        match (&self.actor, &self.basis) {
            (
                crate::Actor::ApiKey {
                    instance,
                    tenant,
                    id,
                },
                AuthorityBasis::ApiKey { authority_revision },
            ) => {
                if !permission.api_key_allowed() {
                    return Ok(false);
                }
                let raw = sqlx::query_scalar::<_, serde_json::Value>(
                    crate::storage_profile::sql(self.source).authority_valid_1,
                )
                .bind(tenant)
                .bind(instance)
                .bind(id)
                .bind(i64::try_from(*authority_revision).map_err(|_| Error::Corrupt)?)
                .bind(now)
                .fetch_optional(&mut *conn)
                .await
                .map_err(db)?;
                if let Some(raw) = raw {
                    serde_json::from_value::<crate::api_key::KeyMetadata>(raw)
                        .map_err(|_| Error::Corrupt)?
                        .validate()?;
                }
            }
            (crate::Actor::Account { user }, AuthorityBasis::Account { rules }) => {
                for basis in rules {
                    if basis.expires_at.is_some_and(|until| now >= until) {
                        continue;
                    }
                    let raw = sqlx::query_scalar::<_, Option<serde_json::Value>>(
                        crate::storage_profile::sql(self.source).authority_valid_2,
                    )
                    .bind(&user.tenant_id)
                    .bind(&user.instance_id)
                    .bind(basis.id)
                    .bind(i64::try_from(basis.revision).map_err(|_| Error::Corrupt)?)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(db)?
                    .flatten();
                    if let Some(raw) = raw {
                        let rule: Rule =
                            serde_json::from_value(raw).map_err(|_| Error::Forbidden)?;
                        if let Subject::UserGroup { id } = rule.subject {
                            let group = sqlx::query_scalar::<_, Option<serde_json::Value>>(
                                crate::storage_profile::sql(self.source).authority_valid_3,
                            )
                            .bind(&user.tenant_id)
                            .bind(&user.instance_id)
                            .bind(id)
                            .fetch_optional(&mut *conn)
                            .await
                            .map_err(db)?
                            .flatten();
                            if let Some(raw) = group {
                                let _: UserGroup =
                                    serde_json::from_value(raw).map_err(|_| Error::Forbidden)?;
                            }
                        }
                    }
                }
            }
            _ => return Err(Error::Corrupt),
        }
        let requested = serde_json::to_value(permission).map_err(|_| Error::Corrupt)?;
        sqlx::query_scalar(crate::storage_profile::sql(self.source).authority_valid_4)
            .bind(serde_json::to_value(self).map_err(|_| Error::Corrupt)?)
            .bind(profile.name())
            .bind(requested.as_str().ok_or(Error::Corrupt)?)
            .bind(now)
            .fetch_one(conn)
            .await
            .map_err(db)
    }
}
impl Snapshot {
    fn authorization_bases(
        &self,
        proof: &AuthorizedPrincipal,
        scope: &Scope,
        permission: Permission,
    ) -> Result<Vec<Basis>, Error> {
        self.effective(proof).map_err(Error::from).map(|grants| {
            grants
                .into_iter()
                .filter(|g| covers_scope(&g.grant, permission, scope))
                .map(|g| Basis {
                    id: g.rule_id,
                    revision: g.rule_revision,
                    expires_at: g.observation.map(|o| o.expires_at),
                })
                .collect()
        })
    }
}

fn covers_scope(grant: &Grant, permission: Permission, scope: &Scope) -> bool {
    match scope {
        Scope::AllDevices => grant.operation == permission && grant.scope == Scope::AllDevices,
        Scope::Device { id } => grant.covers(permission, Some(id)),
        Scope::Tenant => grant.covers(permission, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn future_device_authority_cannot_be_derived_from_one_device() {
        let device = Scope::Device {
            id: rss_mdm_agent_wire::DeviceId::try_from(uuid::Uuid::from_u128(1)).unwrap(),
        };
        let scoped = Grant {
            operation: Permission::Enrollment,
            scope: device.clone(),
        };
        assert!(!covers_scope(
            &scoped,
            Permission::Enrollment,
            &Scope::AllDevices
        ));
        assert!(covers_scope(&scoped, Permission::Enrollment, &device));
        let all = Grant {
            operation: Permission::Enrollment,
            scope: Scope::AllDevices,
        };
        assert!(covers_scope(
            &all,
            Permission::Enrollment,
            &Scope::AllDevices
        ));
        assert!(covers_scope(&all, Permission::Enrollment, &device));
        assert!(!covers_scope(
            &all,
            Permission::SoftwareDeploy,
            &Scope::AllDevices
        ));
    }
}
