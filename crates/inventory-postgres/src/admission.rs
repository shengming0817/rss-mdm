//! Product-owned Inventory deployment contract, checked before accepting runtime work.
use anyhow::{Result, ensure};
use sqlx::{PgPool, Row};

/// Check the projection writer's Inventory RLS, policy, role/ACL, DML and primary-key contract.
/// Uses its own transaction with a 5s statement timeout, reads PostgreSQL catalogs
/// and commits on success; applies no migrations or business writes. Rejected checks
/// or SQL/commit failures return an error. The host must reject admission on failure;
/// success does not verify product resource authorization or future configuration drift.
pub async fn verify(pool: &PgPool) -> Result<()> {
    verify_profile(pool, false).await
}
pub(super) async fn verify_reader(pool: &PgPool) -> Result<()> {
    verify_profile(pool, true).await
}
async fn verify_profile(pool: &PgPool, reader: bool) -> Result<()> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SET LOCAL statement_timeout='5s'")
        .execute(&mut *transaction)
        .await?;
    let row = sqlx::query(r#"
WITH target AS (SELECT * FROM pg_class WHERE oid='mdm.inventory'::regclass)
SELECT
 t.relrowsecurity AND t.relforcerowsecurity AS rls,
 (SELECT count(*)=1 AND bool_and(polname='tenant' AND polcmd='*' AND polpermissive AND polroles=ARRAY[0::oid]
  AND lower(replace(regexp_replace(pg_get_expr(polqual,polrelid),'[[:space:]()]','','g'),'::text','')) = 'tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid'
  AND lower(replace(regexp_replace(pg_get_expr(polwithcheck,polrelid),'[[:space:]()]','','g'),'::text','')) = 'tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid') FROM pg_policy WHERE polrelid=t.oid) AS policy,
 EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid=t.oid AND contype='p' AND pg_get_constraintdef(oid)='PRIMARY KEY (tenant_id, journal, generation, scope, field, field_scope)') AS identity,
 (SELECT jsonb_agg(jsonb_build_array(attname,format_type(atttypid,atttypmod),attnotnull) ORDER BY attnum)
 FROM pg_attribute WHERE attrelid=t.oid AND attnum>0 AND NOT attisdropped) @>
 '[ ["tenant_id","uuid",true],["journal","text",true],["generation","text",true],["scope","text",true],["coverage","text",true],["field","text",true],["value","text",false],["batch_id","text",true],["observed_at","bigint",true],["received_at","bigint",true],["state","text",true],["last_known","text",false],["last_known_batch","text",false],["last_known_observed","bigint",false],["last_known_received","bigint",false],["registration","uuid",true],["source","text",true],["epoch","text",true],["collection_sequence","bigint",true],["field_scope","text",true],["value_version","text",false],["last_known_version","text",false] ]'::jsonb
 AND EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid=t.oid AND conname='inventory_value_state' AND convalidated
 AND pg_get_constraintdef(oid)='CHECK (((state = ''known''::text) = ((value IS NOT NULL) OR (value_version IS NOT NULL))))')
 AND EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid=t.oid AND conname='inventory_state_check' AND convalidated
 AND pg_get_constraintdef(oid)='CHECK ((state = ANY (ARRAY[''known''::text, ''null''::text, ''deleted''::text, ''unsupported''::text, ''unknown_conflict''::text, ''unknown_incomplete''::text, ''unknown_native''::text, ''unknown_limit''::text])))')
 AS assets
FROM target t
"#).fetch_one(&mut *transaction).await?;
    for field in ["rls", "policy", "identity", "assets"] {
        ensure!(
            row.try_get::<bool, _>(field)?,
            "Inventory admission rejected: {field}"
        );
    }
    verify_collections(&mut transaction).await?;
    if reader {
        crate::cut::verify_asset_reader(&mut transaction).await?;
    } else {
        crate::verify_asset_history(&mut transaction).await?;
    }
    transaction.commit().await?;
    Ok(())
}

/// Check collection table shape, primary keys and tenant policies.
pub async fn verify_collections(c: &mut sqlx::PgConnection) -> Result<()> {
    for (table, identity, columns) in [
        (
            "retention_policies",
            "PRIMARY KEY (tenant_id, key, revision)",
            serde_json::json!([
                ["tenant_id", "uuid", true],
                ["key", "text", true],
                ["revision", "bigint", true],
                ["definition", "jsonb", true]
            ]),
        ),
        (
            "field_versions",
            "PRIMARY KEY (tenant_id, field, version)",
            serde_json::json!([
                ["tenant_id", "uuid", true],
                ["field", "text", true],
                ["version", "bigint", true],
                ["revision", "bigint", true],
                ["definition", "jsonb", false]
            ]),
        ),
        (
            "collection_definitions",
            "PRIMARY KEY (tenant_id, dataset, source, version)",
            serde_json::json!([
                ["tenant_id", "uuid", true],
                ["dataset", "text", true],
                ["version", "text", true],
                ["source", "text", true],
                ["fingerprint", "text", true],
                ["coverage", "text", true],
                ["definition", "jsonb", true]
            ]),
        ),
        (
            "array_versions",
            "PRIMARY KEY (tenant_id, version)",
            serde_json::json!([
                ["tenant_id", "uuid", true],
                ["version", "text", true],
                ["format", "integer", true],
                ["field", "text", true],
                ["definition_digest", "text", true],
                ["item_count", "bigint", true],
                ["canonical_bytes", "bigint", true],
                ["digest", "text", true],
                ["definition", "bytea", true]
            ]),
        ),
        (
            "array_items",
            "PRIMARY KEY (tenant_id, version, ordinal)",
            serde_json::json!([
                ["tenant_id", "uuid", true],
                ["version", "text", true],
                ["ordinal", "bigint", true],
                ["payload", "bytea", true],
                ["digest", "bytea", true],
                ["item_bytes", "integer", false],
                ["prefix_bytes", "bigint", true]
            ]),
        ),
        (
            "device_hardware_evidence",
            "PRIMARY KEY (tenant_id, scope, run)",
            serde_json::json!([
                ["tenant_id", "uuid", true],
                ["scope", "text", true],
                ["run", "text", true],
                ["device", "uuid", true],
                ["source", "text", true],
                ["epoch", "text", true],
                ["coverage", "text", true],
                ["sequence", "bigint", true],
                ["result_digest", "text", true],
                ["observed_at", "bigint", true],
                ["serial_number", "text", false],
                ["hardware_uuid", "text", false]
            ]),
        ),
        (
            "collection_results",
            "PRIMARY KEY (tenant_id, scope, run)",
            serde_json::json!([
                ["tenant_id", "uuid", true],
                ["run", "text", true],
                ["scope", "text", true],
                ["coverage", "text", true],
                ["sequence", "bigint", true],
                ["observed_at", "bigint", true],
                ["digest", "text", true],
                ["document", "bytea", true],
                ["trusted", "boolean", true]
            ]),
        ),
    ] {
        let valid:bool=sqlx::query_scalar(r#"
        SELECT c.relrowsecurity AND c.relforcerowsecurity AND c.relkind='r'
         AND (SELECT count(*)=1 AND bool_and(polcmd='*' AND polname='tenant' AND polpermissive AND polroles=ARRAY[0::oid]
           AND lower(replace(regexp_replace(pg_get_expr(polqual,polrelid),'[[:space:]()]','','g'),'::text',''))='tenant_id=nullifcurrent_setting''rss.tenant_id'',true,''''::uuid'
           AND pg_get_expr(polqual,polrelid)=pg_get_expr(polwithcheck,polrelid)) FROM pg_policy WHERE polrelid=c.oid)
         AND EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid=c.oid AND contype='p' AND convalidated AND pg_get_constraintdef(oid)=$2)
         AND (SELECT jsonb_agg(jsonb_build_array(attname,format_type(atttypid,atttypmod),attnotnull) ORDER BY attnum) FROM pg_attribute WHERE attrelid=c.oid AND attnum>0 AND NOT attisdropped) @> $3::jsonb
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='mdm' AND c.relname=$1
        "#).bind(table).bind(identity).bind(columns.to_string()).fetch_one(&mut *c).await?;
        ensure!(valid, "collection table admission rejected: mdm.{table}");
    }
    Ok(())
}
