//! Ordered reference locks and frozen membership builds in the caller's transaction.
use crate::{
    Group, GroupStore, InTransaction, MemberBuild, Rejection,
    source_reader::decode_build,
    storage::{data, decode_group, stored_shape},
    store::{active, input},
};
use rss_mdm_group::{GroupId, OperationId};
use rss_transactional_messaging_postgres::PgTransaction;
use sqlx::Row;
use uuid::Uuid;

/// An active reference target and the exact build selected by its locked head.
pub struct CapturedReference {
    /// Active head protected by the reference lock.
    pub group: Group,
    /// Definition revision from the source coordinate.
    pub revision: i64,
    /// Authenticated build selected by the current membership pointer.
    pub build: Option<MemberBuild>,
}

impl GroupStore {
    /// Take the writer-compatible reference locks in UUID order in the original transaction.
    pub async fn lock_reference_targets_in(
        &self,
        tx: &mut PgTransaction<'_>,
        ids: &[Uuid],
    ) -> InTransaction<Vec<Group>> {
        input!(self.check_transaction(tx)?);
        if ids.len() > 16 {
            return Ok(Err(Rejection::CapacityExceeded));
        }
        if ids.is_empty() {
            return Ok(Ok(Vec::new()));
        }
        let count = ids.len();
        let keys = ids.to_vec();
        let rows = tx
            .with_connection(move |c| {
                Box::pin(async move {
                    // The set-returning target expression runs after the ORDER BY. Materializing
                    // the composite prevents its expansion from invoking the lock once per column.
                    sqlx::query(
                        "WITH locked AS MATERIALIZED (
                SELECT mdm_group.lock_reference_target(id) AS g
                FROM unnest($1::uuid[]) k(id) GROUP BY id ORDER BY id
            ) SELECT (g).* FROM locked ORDER BY (g).id",
                    )
                    .bind(keys)
                    .fetch_all(c)
                    .await
                })
            })
            .await?;
        if rows.len() != count {
            return Ok(Err(Rejection::NotFound));
        }
        let mut groups = Vec::with_capacity(count);
        for row in rows {
            let id = data(GroupId::parse(&row.try_get::<Uuid, _>("id")?.to_string()))?;
            let group = decode_group(id, row)?;
            input!(active(&group));
            groups.push(group);
        }
        Ok(Ok(groups))
    }

    /// Capture the source revision and authenticated member build under the same locks.
    pub async fn capture_references_in(
        &self,
        tx: &mut PgTransaction<'_>,
        ids: &[Uuid],
    ) -> InTransaction<Vec<CapturedReference>> {
        let groups = input!(self.lock_reference_targets_in(tx, ids).await?);
        if groups.is_empty() {
            return Ok(Ok(Vec::new()));
        }
        let keys = ids.to_vec();
        let tenant = tx.tenant_id().to_string();
        let rows = tx.with_connection(move |c| Box::pin(async move {
            sqlx::query("SELECT g.id AS group_id, g.member_set, s.definition_version, s.authority_version AS source_authority,
                    r.id AS build_id, r.input,r.fingerprint,r.phase,r.cursor_kind,r.cursor,r.diff_cursor_kind,r.diff_cursor,
                    r.object_count,r.processed_count,r.member_count,r.receipt,r.authority_version
                FROM mdm_group.groups g
                LEFT JOIN mdm_group.source_state s ON (s.tenant_id,s.group_id)=(g.tenant_id,g.id)
                LEFT JOIN mdm_group.member_runs r ON (r.tenant_id,r.id)=(g.tenant_id,g.member_set)
                WHERE g.tenant_id=$1::uuid AND g.id=ANY($2) ORDER BY g.id")
                .bind(tenant).bind(keys).fetch_all(c).await
        })).await?;
        if groups.len() != rows.len() {
            return Err(stored_shape());
        }
        let mut captured = Vec::with_capacity(groups.len());
        for (group, row) in groups.into_iter().zip(rows) {
            if group.id.to_string() != row.try_get::<Uuid, _>("group_id")?.to_string() {
                return Err(stored_shape());
            }
            let revision = input!(
                row.try_get::<Option<i64>, _>("definition_version")?
                    .ok_or(Rejection::IncompleteSnapshot)
            );
            data(u64::try_from(row.try_get::<i64, _>("source_authority")?))?;
            let build = if let Some(set) = row.try_get::<Option<Uuid>, _>("member_set")? {
                if row.try_get::<Option<Uuid>, _>("build_id")? != Some(set) {
                    return Ok(Err(Rejection::NotFound));
                }
                Some(input!(decode_build(
                    data(OperationId::parse(&set.to_string()))?,
                    row
                )?))
            } else {
                None
            };
            captured.push(CapturedReference {
                group,
                revision,
                build,
            });
        }
        Ok(Ok(captured))
    }
}
