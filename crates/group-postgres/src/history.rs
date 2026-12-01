//! Sparse calculation history. A full result resets the baseline; deltas share prior rows.
use crate::storage::stored_shape;
use rss_mdm_agent_wire::ObjectRef;
use rss_mdm_group::OperationId;
use rss_transactional_messaging_postgres::{PgError, PgTransaction};
use sqlx::Row;

pub(crate) async fn metadata(
    tx: &mut PgTransaction<'_>,
    id: OperationId,
    after: Option<ObjectRef>,
    selected: Option<Vec<ObjectRef>>,
    limit: usize,
    matched_only: bool,
) -> Result<Vec<sqlx::postgres::PgRow>, PgError> {
    let tenant = tx.tenant_id().to_string();
    if let Some(keys) = selected {
        let kinds = keys.iter().map(|o| o.kind()).collect::<Vec<_>>();
        let ids = keys.iter().map(|o| o.uuid()).collect::<Vec<_>>();
        return tx.with_connection(move |c| Box::pin(async move {
            sqlx::query(r#"SELECT k.object_kind,k.object_id,r.run_id,r.decision,r.decision='match' AS matched,r.bytes
            FROM (SELECT DISTINCT * FROM unnest($3::smallint[],$4::uuid[]) AS keys(object_kind,object_id)) k
            CROSS JOIN LATERAL (
                SELECT h.* FROM mdm_group.decision_history($1::uuid,$2::uuid) h
                WHERE (h.object_kind,h.object_id)=(k.object_kind,k.object_id) ORDER BY h.base_calculation DESC LIMIT 1
            ) r WHERE r.decision IS NOT NULL AND (NOT $6 OR r.decision='match')
            AND ($7::smallint IS NULL OR (k.object_kind,k.object_id)>($7,$8::uuid))
            ORDER BY k.object_kind,k.object_id LIMIT $5"#)
            .bind(tenant).bind(id.to_string()).bind(kinds).bind(ids).bind(limit as i64).bind(matched_only)
            .bind(after.map(ObjectRef::kind)).bind(after.map(ObjectRef::uuid)).fetch_all(c).await
        })).await;
    }
    tx.with_connection(move |c| Box::pin(async move {
        sqlx::query(r#"WITH latest AS (
          SELECT DISTINCT ON(object_kind,object_id) object_kind,object_id,run_id,decision,bytes
          FROM mdm_group.decision_history($1::uuid,$2::uuid)
          WHERE ($3::smallint IS NULL OR (object_kind,object_id)>($3,$4::uuid))
          ORDER BY object_kind,object_id,base_calculation DESC
        ) SELECT *,decision='match' AS matched FROM latest WHERE decision IS NOT NULL AND (NOT $6 OR decision='match') ORDER BY object_kind,object_id LIMIT $5"#)
            .bind(tenant).bind(id.to_string()).bind(after.map(ObjectRef::kind)).bind(after.map(ObjectRef::uuid))
            .bind(limit as i64).bind(matched_only).fetch_all(c).await
    })).await
}
pub(crate) async fn selected_rows(
    tx: &mut PgTransaction<'_>,
    id: OperationId,
    after: Option<ObjectRef>,
    selected: Option<Vec<ObjectRef>>,
    limit: usize,
    max_bytes: usize,
) -> Result<(Vec<sqlx::postgres::PgRow>, usize), PgError> {
    let metadata = metadata(tx, id, after, selected, limit, false).await?;
    let mut kinds = Vec::new();
    let mut ids = Vec::new();
    let mut runs = Vec::new();
    let mut bytes = 0usize;
    for row in metadata {
        let size = row.try_get::<i32, _>("bytes")? as usize + 1024;
        if bytes + size > max_bytes.min(16 * 1024 * 1024) {
            if ids.is_empty() {
                return Ok((Vec::new(), size));
            }
            break;
        }
        bytes += size;
        kinds.push(row.try_get::<i16, _>("object_kind")?);
        ids.push(row.try_get::<uuid::Uuid, _>("object_id")?);
        runs.push(row.try_get::<uuid::Uuid, _>("run_id")?);
    }
    let tenant = tx.tenant_id().to_string();
    let rows=tx.with_connection(move|c|Box::pin(async move {
        sqlx::query("SELECT r.object_kind,r.object_id,r.decision='match' AS matched,r.evidence,r.evidence_digest FROM unnest($2::smallint[],$3::uuid[],$4::uuid[]) s(kind,id,run) JOIN mdm_group.member_rows r ON(r.object_kind,r.object_id,r.run_id)=(s.kind,s.id,s.run) WHERE r.tenant_id=$1::uuid ORDER BY r.object_kind,r.object_id")
            .bind(tenant).bind(kinds).bind(ids).bind(runs).fetch_all(c).await
    })).await?;
    if rows.len() > limit {
        return Err(stored_shape());
    }
    Ok((rows, bytes))
}
