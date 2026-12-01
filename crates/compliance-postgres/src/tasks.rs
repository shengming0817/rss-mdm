//! Compliance run facts; all writes borrow the caller's connection.
use super::*;

pub struct Task<I> {
    pub input: I,
    pub completed: bool,
    pub failure: Option<String>,
    pub cursor: Option<rss_mdm_agent_wire::DeviceId>,
    pub started: bool,
    pub detail: Option<Value>,
}
pub async fn read<I: DeserializeOwned>(
    c: &mut PgConnection,
    t: TenantId,
    id: Uuid,
) -> Result<Option<Task<I>>> {
    tenant(c, t).await?;
    let row = sqlx::query("SELECT input,completed,failure,cursor,started,detail FROM mdm_compliance.runs WHERE tenant_id=$1::uuid AND id=$2")
        .bind(t.to_string()).bind(id).fetch_optional(c).await?;
    row.map(|r| {
        Ok(Task {
            input: serde_json::from_value(r.try_get("input")?).map_err(|_| corrupt())?,
            completed: r.try_get("completed")?,
            failure: r.try_get("failure")?,
            cursor: r
                .try_get::<Option<Uuid>, _>("cursor")?
                .map(|id| rss_mdm_agent_wire::DeviceId::try_from(id).map_err(|_| corrupt()))
                .transpose()?,
            started: r.try_get("started")?,
            detail: r.try_get("detail")?,
        })
    })
    .transpose()
}
pub async fn enqueue<I: Serialize>(
    c: &mut PgConnection,
    expected_epoch: i64,
    t: TenantId,
    id: Uuid,
    rule: Uuid,
    revision: i64,
    input: &I,
) -> Result<()> {
    tenant(c, t).await?;
    if id.is_nil() || rule.is_nil() || revision < 1 || expected_epoch < 1 {
        return Err(corrupt());
    }
    let input = serde_json::to_string(input).map_err(|_| corrupt())?;
    if input.len() > 1_048_576 {
        return Err(corrupt());
    }
    sqlx::query("INSERT INTO mdm_compliance.runs(tenant_id,id,rule_id,rule_revision,input,expected_epoch) VALUES($1::uuid,$2,$3,$4,$5::jsonb,$6)")
        .bind(t.to_string()).bind(id).bind(rule).bind(revision).bind(input).bind(expected_epoch).execute(c).await?;
    Ok(())
}
pub async fn finish(
    c: &mut PgConnection,
    t: TenantId,
    id: Uuid,
    reason: Option<&str>,
) -> Result<bool> {
    tenant(c, t).await?;
    Ok(sqlx::query("UPDATE mdm_compliance.runs SET completed=true,failure=$3 WHERE tenant_id=$1::uuid AND id=$2 AND NOT completed")
        .bind(t.to_string()).bind(id).bind(reason).execute(c).await?.rows_affected()==1)
}
pub async fn cursor(
    c: &mut PgConnection,
    t: TenantId,
    id: Uuid,
    cursor: Option<rss_mdm_agent_wire::DeviceId>,
) -> Result<()> {
    tenant(c, t).await?;
    if sqlx::query("UPDATE mdm_compliance.runs SET started=true,cursor=$3 WHERE tenant_id=$1::uuid AND id=$2 AND NOT completed")
        .bind(t.to_string()).bind(id).bind(cursor.map(|id| id.into_uuid())).execute(c).await?.rows_affected()!=1 { return Err(corrupt()); }
    Ok(())
}
pub async fn detail(c: &mut PgConnection, t: TenantId, id: Uuid, detail: Value) -> Result<()> {
    tenant(c, t).await?;
    if sqlx::query("UPDATE mdm_compliance.runs SET detail=$3 WHERE tenant_id=$1::uuid AND id=$2 AND NOT completed")
        .bind(t.to_string()).bind(id).bind(detail).execute(c).await?.rows_affected()!=1 { return Err(corrupt()); }
    Ok(())
}
pub struct HistoryRow {
    pub task: Uuid,
    pub evaluated_at: i64,
    pub document: String,
    pub failure: Option<String>,
}
pub async fn history(
    c: &mut PgConnection,
    t: TenantId,
    device: &rss_mdm_agent_wire::DeviceId,
    bounds: (Option<i64>, Option<i64>),
    after: Option<(i64, Uuid)>,
    limit: usize,
) -> Result<Vec<HistoryRow>> {
    tenant(c, t).await?;
    if !(1..=1024).contains(&limit) {
        return Err(corrupt());
    }
    sqlx::query("SELECT r.task,r.evaluated_at,r.document::text,j.failure FROM mdm_compliance.results r JOIN mdm_compliance.runs j ON (j.tenant_id,j.id)=(r.tenant_id,r.task) WHERE r.tenant_id=$1::uuid AND r.device=$2 AND j.completed AND ($3::bigint IS NULL OR r.evaluated_at>=$3) AND ($4::bigint IS NULL OR r.evaluated_at<=$4) AND ($5::bigint IS NULL OR (r.evaluated_at,r.task)<($5,$6::uuid)) ORDER BY r.evaluated_at DESC,r.task DESC LIMIT $7")
        .bind(t.to_string()).bind(device.into_uuid()).bind(bounds.0).bind(bounds.1).bind(after.map(|a|a.0)).bind(after.map(|a|a.1)).bind((limit+1) as i64).fetch_all(c).await?
        .into_iter().map(|r|Ok(HistoryRow {task:r.try_get("task")?,evaluated_at:r.try_get("evaluated_at")?,document:r.try_get("document")?,failure:r.try_get("failure")?})).collect()
}

/// One fixed difference window with bounded event and rule fanout pages.
pub struct Dispatch {
    pub from_cut: Option<Value>,
    pub to_cut: Value,
    pub event_after: i64,
    pub through: Option<i64>,
    pub cursor: Option<Uuid>,
}
pub async fn lock_dispatch(
    c: &mut PgConnection,
    t: TenantId,
    candidate: Value,
) -> Result<Dispatch> {
    tenant(c, t).await?;
    let (from_cut, to_cut, event_after, through, cursor): (Option<Value>, Option<Value>, i64, Option<i64>, Option<Uuid>) =
        sqlx::query_as("SELECT from_cut,to_cut,event_after,page_through,cursor FROM mdm_compliance.dispatch WHERE tenant_id=$1::uuid FOR UPDATE")
        .bind(t.to_string()).fetch_one(&mut *c).await?;
    let to_cut = to_cut.unwrap_or(candidate);
    Ok(Dispatch {
        from_cut,
        to_cut,
        event_after,
        through,
        cursor,
    })
}
/// Store the owner-selected page or complete the frozen change window.
pub async fn open_dispatch_page(c: &mut PgConnection, t: TenantId, page: &Dispatch) -> Result<()> {
    tenant(c, t).await?;
    if let Some(through) = page.through {
        sqlx::query(
            "UPDATE mdm_compliance.dispatch SET to_cut=$2,page_through=$3 WHERE tenant_id=$1::uuid",
        )
        .bind(t.to_string())
        .bind(&page.to_cut)
        .bind(through)
        .execute(c)
        .await?;
    } else {
        sqlx::query("UPDATE mdm_compliance.dispatch SET from_cut=$2,to_cut=NULL,event_after=0,page_through=NULL,cursor=NULL WHERE tenant_id=$1::uuid")
            .bind(t.to_string()).bind(&page.to_cut).execute(c).await?;
    }
    Ok(())
}

pub async fn save_dispatch(
    c: &mut PgConnection,
    t: TenantId,
    page: &Dispatch,
    cursor: Option<Uuid>,
) -> Result<()> {
    tenant(c, t).await?;
    let through = page.through.ok_or_else(corrupt)?;
    sqlx::query("UPDATE mdm_compliance.dispatch SET event_after=$2,page_through=$3,cursor=$4 WHERE tenant_id=$1::uuid")
        .bind(t.to_string()).bind(if cursor.is_none() { through } else { page.event_after })
        .bind(cursor.map(|_| through)).bind(cursor).execute(c).await?;
    Ok(())
}

/// Frozen input binding and version-specific scan state, owned by one unfinished run.
pub struct EvaluationRow {
    pub limit: Option<i16>,
    pub binding: Option<String>,
    pub version: Option<String>,
    pub state: Option<String>,
}
pub async fn evaluation(c: &mut PgConnection, t: TenantId, id: Uuid) -> Result<EvaluationRow> {
    tenant(c, t).await?;
    let (limit, binding, version, state) = sqlx::query_as(
        "SELECT j.evaluation_page_limit,h.binding,a.version,a.state::text
           FROM mdm_compliance.runs j
           LEFT JOIN mdm_compliance.evaluations h ON (h.tenant_id,h.task)=(j.tenant_id,j.id)
           LEFT JOIN LATERAL (SELECT version,state FROM mdm_compliance.evaluation_arrays
               WHERE tenant_id=h.tenant_id AND task=h.task ORDER BY version DESC LIMIT 1) a ON true
           WHERE j.tenant_id=$1::uuid AND j.id=$2 AND NOT j.completed",
    )
    .bind(t.to_string())
    .bind(id)
    .fetch_one(c)
    .await?;
    Ok(EvaluationRow {
        limit,
        binding,
        version,
        state,
    })
}
pub async fn earlier(
    c: &mut PgConnection,
    t: TenantId,
    id: Uuid,
    before: String,
) -> Result<Vec<(String, String)>> {
    tenant(c, t).await?;
    sqlx::query_as(
        "SELECT version,state::text FROM mdm_compliance.evaluation_arrays
           WHERE tenant_id=$1::uuid AND task=$2 AND version<$3 ORDER BY version",
    )
    .bind(t.to_string())
    .bind(id)
    .bind(before)
    .fetch_all(c)
    .await
}
pub async fn save_evaluation(
    c: &mut PgConnection,
    t: TenantId,
    id: Uuid,
    binding: String,
    version: String,
    state: String,
) -> Result<()> {
    tenant(c, t).await?;
    let bound:bool=sqlx::query_scalar("WITH bound AS (
             INSERT INTO mdm_compliance.evaluations(tenant_id,task,binding)
             SELECT tenant_id,id,$3 FROM mdm_compliance.runs WHERE tenant_id=$1::uuid AND id=$2 AND NOT completed
             ON CONFLICT(tenant_id,task) DO UPDATE SET binding=EXCLUDED.binding WHERE evaluations.binding=EXCLUDED.binding
             RETURNING tenant_id,task
           ), saved AS (
             INSERT INTO mdm_compliance.evaluation_arrays(tenant_id,task,version,state)
             SELECT tenant_id,task,$4,$5::text::jsonb FROM bound
             ON CONFLICT(tenant_id,task,version) DO UPDATE SET state=EXCLUDED.state
             WHERE evaluation_arrays.state IS DISTINCT FROM EXCLUDED.state
           ) SELECT EXISTS(SELECT FROM bound)").bind(t.to_string()).bind(id).bind(binding).bind(version).bind(state).fetch_one(c).await?;
    if !bound {
        return Err(corrupt());
    }
    Ok(())
}
pub async fn save_page_limit(
    c: &mut PgConnection,
    t: TenantId,
    id: Uuid,
    limit: i16,
) -> Result<()> {
    tenant(c, t).await?;
    if sqlx::query("UPDATE mdm_compliance.runs SET evaluation_page_limit=$3 WHERE tenant_id=$1::uuid AND id=$2 AND NOT completed AND (evaluation_page_limit IS NULL OR evaluation_page_limit>=$3)").bind(t.to_string()).bind(id).bind(limit).execute(c).await?.rows_affected()!=1 {return Err(corrupt())}
    Ok(())
}
pub async fn clear_evaluation(c: &mut PgConnection, t: TenantId, id: Uuid) -> Result<()> {
    tenant(c, t).await?;
    sqlx::query("DELETE FROM mdm_compliance.evaluations WHERE tenant_id=$1::uuid AND task=$2")
        .bind(t.to_string())
        .bind(id)
        .execute(c)
        .await?;
    Ok(())
}

/// Compliance-owned durable position and explicit invalidation queue.
pub struct InputState {
    pub from_cut: Option<Value>,
    pub invalidated: bool,
}
pub async fn input_state(c: &mut PgConnection, t: TenantId) -> Result<InputState> {
    tenant(c, t).await?;
    let (from_cut, invalidated) = sqlx::query_as("SELECT (SELECT from_cut FROM mdm_compliance.dispatch WHERE tenant_id=$1::uuid),EXISTS(SELECT FROM mdm_compliance.rules WHERE tenant_id=$1::uuid AND enabled AND desired IS NULL)")
  .bind(t.to_string()).fetch_one(c).await?;
    Ok(InputState {
        from_cut,
        invalidated,
    })
}

/// Retained input failure, independent from scheduler wake or process lifetime.
pub async fn input_failed(c: &mut PgConnection, t: TenantId) -> Result<bool> {
    tenant(c, t).await?;
    sqlx::query_scalar("SELECT coalesce((SELECT input_failed FROM mdm_compliance.dispatch WHERE tenant_id=$1::uuid),false)").bind(t.to_string()).fetch_one(c).await
}
/// Caller must hold the RSS input claim fence.
pub async fn set_input_failed(c: &mut PgConnection, t: TenantId, failed: bool) -> Result<()> {
    tenant(c, t).await?;
    sqlx::query("UPDATE mdm_compliance.dispatch SET input_failed=$2 WHERE tenant_id=$1::uuid")
        .bind(t.to_string())
        .bind(failed)
        .execute(c)
        .await?;
    Ok(())
}
