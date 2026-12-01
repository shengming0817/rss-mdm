WITH task_row AS (
    SELECT tenant_id, id AS task FROM mdm_assets.asset_query_runs
    WHERE tenant_id=$1::uuid AND id=$2 AND NOT completed
      AND tenant_id=nullif(current_setting('rss.tenant_id',true),'')::uuid
), prior AS (
    SELECT h.tenant_id,h.task,h.binding FROM mdm_assets.query_evaluations h JOIN task_row USING(tenant_id,task)
), created AS (
    INSERT INTO mdm_assets.query_evaluations(tenant_id,task,binding)
    SELECT tenant_id,task,$3 FROM task_row WHERE NOT EXISTS (SELECT FROM prior)
    ON CONFLICT(tenant_id,task) DO NOTHING RETURNING tenant_id,task
), bound AS (
    SELECT tenant_id,task FROM prior WHERE binding=$3
    UNION ALL SELECT tenant_id,task FROM created
), saved AS (
    INSERT INTO mdm_assets.query_evaluation_arrays(tenant_id,task,version,state)
    SELECT tenant_id,task,$4,$5::text::jsonb FROM bound
    ON CONFLICT(tenant_id,task,version) DO UPDATE SET state=EXCLUDED.state
    WHERE query_evaluation_arrays.state IS DISTINCT FROM EXCLUDED.state RETURNING 1
)
SELECT EXISTS(SELECT FROM bound), EXISTS(SELECT FROM created), EXISTS(SELECT FROM saved),
       octet_length($1::text)+16+octet_length($3::text)+octet_length($4::text)+octet_length($5::text)
