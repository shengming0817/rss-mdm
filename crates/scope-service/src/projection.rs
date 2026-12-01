mod page;
use crate::{
    Error, Failure,
    sources::{Pending, ResultDetail, ResultDevices, ResultPage, ScopeInput},
    transaction::{Fault, Result, stored},
};
use rss_mdm_scope_postgres::{Publication, ScopeBinding};
use rss_transactional_messaging_postgres::{PgRuntime, PgTransaction};
use sqlx::Row;
use std::sync::Arc;
use uuid::Uuid;
#[derive(Clone, Copy)]
struct SourcePosition {
    source: i32,
    object: rss_mdm_agent_wire::ObjectRef,
}
pub struct ScopeProjection {
    runtime: Arc<PgRuntime>,
    scope: ScopeBinding,
}
impl ScopeProjection {
    pub fn profile(&self) -> rss_mdm_install_support::StorageProfile {
        self.scope.profile()
    }
    pub fn new(profile: rss_mdm_install_support::StorageProfile, runtime: Arc<PgRuntime>) -> Self {
        Self {
            scope: ScopeBinding::new(profile, runtime.clone()),
            runtime,
        }
    }
    fn validate(&self, tx: &PgTransaction<'_>) -> Result<()> {
        self.runtime.validate_transaction(tx)?;
        Ok(())
    }
    async fn admit(&self, tx: &mut PgTransaction<'_>) -> Result<()> {
        let profile = self.profile();

        self.validate(tx)?;
        tx.with_connection(move |c| {
            Box::pin(async move {
                rss_mdm_scope_postgres::verify_authority(profile, c).await?;
                let valid: bool =
                    sqlx::query_scalar(rss_mdm_scope_postgres::projection_admission_sql(profile))
                        .bind(true)
                        .fetch_one(c)
                        .await?;
                if !valid {
                    return Err(sqlx::Error::Protocol(
                        "Scope projection admission rejected".into(),
                    ));
                }
                Ok(())
            })
        })
        .await?;
        Ok(())
    }
    async fn advance(
        &self,
        tx: &mut PgTransaction<'_>,
        p: &Publication,
        frozen: &ScopeInput,
    ) -> Result<bool> {
        let profile = self.profile();

        self.admit(tx).await?;
        let head = self.scope.head_in(tx, p.scope, true).await?;
        if head.revision != p.definition_revision || head.resolution != p.previous_resolution {
            return Err(Error::Conflict.into());
        }
        let tenant = tx.tenant_id().to_string();
        let id = p.run;
        let scope = p.scope;
        let previous = head.resolution;
        let epoch = i64::try_from(head.calculation_revision)
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or(Error::Conflict)?;
        let row = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    sqlx::query(crate::storage_profile::sql(profile).projection_advance_1)
                        .bind(&tenant)
                        .bind(id)
                        .bind(scope)
                        .bind(previous)
                        .bind(epoch)
                        .execute(&mut *c)
                        .await?;
                    sqlx::query(crate::storage_profile::sql(profile).projection_advance_2)
                        .bind(tenant)
                        .bind(id)
                        .fetch_one(c)
                        .await
                })
            })
            .await?;
        if row.try_get::<Option<Uuid>, _>("previous_resolution")? != previous
            || row.try_get::<Uuid, _>("scope")? != scope
        {
            return Err(Error::Conflict.into());
        }
        match row.try_get::<&str, _>("phase")? {
            "sources" => {
                let after = match (
                    row.try_get::<Option<i32>, _>("source_cursor_source")?,
                    row.try_get::<Option<i16>, _>("source_cursor_kind")?,
                    row.try_get::<Option<Uuid>, _>("source_cursor")?,
                ) {
                    (None, None, None) => None,
                    (Some(source), Some(kind), Some(id)) => Some(SourcePosition {
                        source,
                        object: stored(rss_mdm_agent_wire::ObjectRef::from_parts(kind, id))?,
                    }),
                    _ => return Err(Error::Conflict.into()),
                };
                self.stage(tx, id, after).await?;
                Ok(false)
            }
            "project" => {
                self.project(tx, id, frozen, &row).await?;
                Ok(false)
            }
            "ready" => Ok(true),
            _ => Err(Error::Conflict.into()),
        }
    }
    async fn stage(
        &self,
        tx: &mut PgTransaction<'_>,
        id: Uuid,
        after: Option<SourcePosition>,
    ) -> Result<()> {
        let profile = self.profile();
        let tenant = tx.tenant_id().to_string();
        tx.with_connection(move |c| {
            Box::pin(async move {
                let rows = sqlx::query_as::<_, (i32, i16, Uuid, serde_json::Value)>(
                    crate::storage_profile::sql(profile).projection_stage_1,
                )
                .bind(&tenant)
                .bind(id)
                .bind(after.map(|p| p.source))
                .bind(after.map(|p| p.object.kind()))
                .bind(after.map(|p| p.object.uuid()))
                .fetch_all(&mut *c)
                .await?;
                let more = rows.len() > 1000;
                let last = rows.iter().take(1000).next_back().map(|r| (r.0, r.1, r.2));
                let inputs = rows.into_iter().take(1000).map(|r| r.3).collect::<Vec<_>>();
                sqlx::query(crate::storage_profile::sql(profile).projection_stage_2)
                    .bind(&tenant)
                    .bind(id)
                    .bind(inputs)
                    .execute(&mut *c)
                    .await?;
                sqlx::query(crate::storage_profile::sql(profile).projection_stage_3)
                    .bind(tenant)
                    .bind(id)
                    .bind(last.map(|r| r.0))
                    .bind(last.map(|r| r.1))
                    .bind(last.map(|r| r.2))
                    .bind(if more { "sources" } else { "project" })
                    .execute(c)
                    .await?;
                Ok(())
            })
        })
        .await?;
        Ok(())
    }
    async fn publish(&self, tx: &mut PgTransaction<'_>, p: &Publication) -> Result<bool> {
        let profile = self.profile();

        self.admit(tx).await?;
        let head = self.scope.head_in(tx, p.scope, true).await?;
        if head.revision != p.definition_revision || head.resolution != p.previous_resolution {
            return Err(Error::Conflict.into());
        }
        let tenant = tx.tenant_id().to_string();
        let id = p.run;
        let previous = p.previous_resolution;
        let changed = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    let row = sqlx::query_as::<_, (bool, bool, i64, i64)>(
                        crate::storage_profile::sql(profile).projection_publish_1,
                    )
                    .bind(&tenant)
                    .bind(id)
                    .bind(previous)
                    .fetch_optional(&mut *c)
                    .await?;
                    let Some((agent, mdm, a, m)) = row else {
                        return Ok(None);
                    };
                    let a = a.checked_add(i64::from(agent)).ok_or_else(|| {
                        sqlx::Error::Protocol("projection revision overflow".into())
                    })?;
                    let m = m.checked_add(i64::from(mdm)).ok_or_else(|| {
                        sqlx::Error::Protocol("projection revision overflow".into())
                    })?;
                    sqlx::query(crate::storage_profile::sql(profile).projection_publish_2)
                        .bind(tenant)
                        .bind(id)
                        .bind(a)
                        .bind(m)
                        .execute(c)
                        .await?;
                    Ok(Some(agent || mdm))
                })
            })
            .await?;
        changed.ok_or(Error::Conflict.into())
    }
}
pub(crate) fn source_error(e: crate::channels::SourceError) -> Fault {
    use crate::channels::SourceError as E;
    match e {
        E::Unsupported => Error::Unsupported.into(),
        E::Storage(e) => Fault::Sql(e),
        E::Missing => Error::NotFound.into(),
        E::Conflict => Error::Conflict.into(),
        E::Capacity => Error::Unavailable(Failure::Capacity).into(),
        E::Invariant => Error::Unavailable(Failure::Storage).into(),
    }
}
impl ScopeProjection {
    pub(crate) fn advance_in<'a>(
        &'a self,
        tx: &'a mut PgTransaction<'_>,
        p: &'a Publication,
        frozen: &'a ScopeInput,
    ) -> Pending<'a, bool, Fault> {
        Box::pin(self.advance(tx, p, frozen))
    }
    pub(crate) fn publish_in<'a>(
        &'a self,
        tx: &'a mut PgTransaction<'_>,
        p: &'a Publication,
    ) -> Pending<'a, bool, Fault> {
        Box::pin(self.publish(tx, p))
    }
    pub(crate) fn result_devices_on<'a>(
        &'a self,
        c: &'a mut sqlx::PgConnection,
        page: ResultPage<'a>,
    ) -> Pending<'a, ResultDevices, Fault> {
        let profile = self.profile();

        Box::pin(async move {
            let ResultPage {
                tenant,
                scope,
                run,
                channel,
                after,
                limit,
            } = page;
            let page = crate::channels::targets::result_devices_on(
                profile, c, tenant, scope, run, channel, after, limit,
            )
            .await
            .map_err(source_error)?;
            let current = sqlx::query_scalar::<_, bool>(
                crate::storage_profile::sql(profile).projection_result_devices_on_1,
            )
            .bind(tenant.to_string())
            .bind(scope)
            .bind(run)
            .fetch_one(c)
            .await?;
            Ok(ResultDevices {
                result: page.result,
                devices: page.devices,
                current,
            })
        })
    }
    pub(crate) fn result_detail_on<'a>(
        &'a self,
        c: &'a mut sqlx::PgConnection,
        member: crate::sources::ResultMember<'a>,
    ) -> Pending<'a, ResultDetail, Fault> {
        let profile = self.profile();

        Box::pin(async move {
            let crate::sources::ResultMember {
                tenant,
                scope,
                run,
                channel,
                device,
                objects,
            } = member;
            let status = crate::channels::targets::result_admission_on(
                profile, c, tenant, scope, run, channel, device,
            )
            .await
            .map_err(source_error)?;
            let explanation = crate::channels::targets::result_explanation_on(
                profile, c, tenant, scope, run, channel, device,
            )
            .await
            .map_err(source_error)?;
            use crate::channels::ScopeAdmission as A;
            let available = matches!(status, A::Eligible { .. })
                && crate::channels::targets::result_available_on(
                    profile,
                    c,
                    tenant,
                    scope,
                    run,
                    channel,
                    device,
                    Some(objects),
                )
                .await
                .map_err(source_error)?;
            Ok(ResultDetail {
                available,
                matched: matches!(status, A::Eligible { .. }),
                pending: status == A::Pending,
                entry: if let A::Eligible { entry } = status {
                    entry
                } else {
                    0
                },
                explanation,
            })
        })
    }
}
