//! Recovery reservation/asset incarnation only; no full backup/restore claim.
use super::{advance_asset_history, reserve_restore};
use crate::authority_t2_support::Inputs;
use anyhow::Result;
use sqlx::Connection;
use uuid::Uuid;

#[tokio::test]
#[ignore = "T2: empty target and actual persistent restore incarnation"]
async fn restore_reservation_and_asset_epoch_survive_reentry_without_second_rotation() -> Result<()>
{
    let inputs = Inputs::load()?;
    let mut connection =
        sqlx::PgConnection::connect_with(&inputs.database("recovery", "postgres").options()?)
            .await?;
    let operation = Uuid::new_v4();
    let manifest = "foundation-current-backup-manifest";
    reserve_restore(&mut connection, operation, manifest).await?;
    reserve_restore(&mut connection, operation, manifest).await?;
    assert!(
        reserve_restore(&mut connection, Uuid::new_v4(), manifest)
            .await
            .is_err()
    );
    assert!(
        reserve_restore(&mut connection, operation, "other-manifest")
            .await
            .is_err()
    );
    // Use the one production installer for the current schema. The recovery marker
    // is established on the empty target, never fabricated on an installed database.
    crate::migration::migrate(
        &inputs.database("recovery", "mdm_owner").options()?,
        &inputs.installation(),
    )
    .await?;
    let before: Uuid = sqlx::query_scalar("SELECT id FROM mdm.asset_epochs WHERE active")
        .fetch_one(&mut connection)
        .await?;
    let pool = inputs.pool("recovery", "postgres").await?;
    let tenant = rss_request_context::TenantId::parse(&Uuid::new_v4().to_string())?;
    crate::authority_t2_support::seed_tenant(&pool, tenant).await?;
    let mut field = rss_mdm_inventory::builtin::fields()
        .into_iter()
        .find(|f| f.key.as_str() == "device.os.name")
        .expect("builtin field");
    let before_device = Uuid::new_v4();
    let restored_device = Uuid::new_v4();
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(tenant.to_string())
        .execute(&mut *tx)
        .await?;
    rss_mdm_inventory_postgres::publish_field_in(&mut tx, tenant, 0, &field).await?;
    device_event(&mut tx, tenant, before_device).await?;
    tx.commit().await?;
    let frozen = rss_mdm_inventory_postgres::capture_asset_cut(&pool, tenant).await?;
    let operation_id = Uuid::new_v4();
    sqlx::query("INSERT INTO mdm_telemetry.stream_checks VALUES($1::uuid,$2,sha256('binding'),$3,'agent.script',$4,1,512,$5,$6,true,clock_timestamp()+interval '1 hour')")
        .bind(tenant.to_string()).bind(operation_id).bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(Uuid::new_v4()).execute(&pool).await?;
    sqlx::query(
        "INSERT INTO mdm_telemetry.maintenance VALUES($1::uuid,$2,sha256('binding'),'{}',NULL)",
    )
    .bind(tenant.to_string())
    .bind(operation_id)
    .execute(&pool)
    .await?;
    let epoch = advance_asset_history(&mut connection, operation).await?;
    let restored:(bool,bool)=sqlx::query_as("SELECT EXISTS(SELECT FROM mdm_telemetry.stream_checks WHERE id=$1),EXISTS(SELECT FROM mdm_telemetry.maintenance WHERE id=$1)")
        .bind(operation_id).fetch_one(&pool).await?;
    assert_eq!(restored, (false, true));
    field.version += 1;
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(tenant.to_string())
        .execute(&mut *tx)
        .await?;
    rss_mdm_inventory_postgres::publish_field_in(&mut tx, tenant, 1, &field).await?;
    device_event(&mut tx, tenant, restored_device).await?;
    tx.commit().await?;
    let current = rss_mdm_inventory_postgres::capture_asset_cut(&pool, tenant).await?;
    let reader = inputs.pool("recovery", "mdm_inventory_runtime").await?;
    let mut check = reader.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(tenant.to_string())
        .execute(&mut *check)
        .await?;
    for (lower, upper, expected) in [
        (None, &frozen, true),
        (Some(&frozen), &current, true),
        (Some(&current), &frozen, false),
        (Some(&current), &current, false),
    ] {
        let changed: bool = sqlx::query_scalar(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../crates/group-service/src/identity-changed.sql"
        )))
        .bind(tenant.to_string())
        .bind(lower.map(|c| c.to_json()))
        .bind(upper.to_json())
        .fetch_one(&mut *check)
        .await?;
        assert_eq!(
            changed, expected,
            "first publication and restored identity window"
        );
    }
    check.rollback().await?;
    reader.close().await;
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(tenant.to_string())
        .execute(&mut *tx)
        .await?;
    let counts:(i64,i64)=sqlx::query_as("WITH old AS MATERIALIZED(SELECT * FROM mdm.asset_cut_context($2)),new AS MATERIALIZED(SELECT * FROM mdm.asset_cut_context($3)) SELECT count(*) FILTER(WHERE mdm.asset_visible($2,e.revision)),count(*) FILTER(WHERE coalesce((SELECT CASE WHEN e.source_epoch=epoch THEN pg_visible_in_snapshot(e.writer_xid,visibility) ELSE e.source_epoch=ANY(ancestors) END FROM new),false) AND NOT coalesce((SELECT CASE WHEN e.source_epoch=epoch THEN pg_visible_in_snapshot(e.writer_xid,visibility) ELSE e.source_epoch=ANY(ancestors) END FROM old),false)) FROM mdm.asset_changes e WHERE e.tenant_id=$1::uuid").bind(tenant.to_string()).bind(frozen.to_json()).bind(current.to_json()).fetch_one(&mut *tx).await?;
    assert_eq!(
        counts,
        (2, 2),
        "old fixed inputs stay immutable while the successor cut includes the restored baseline and new facts"
    );
    tx.rollback().await?;
    // Group's production window reader must interpret the previous incarnation in
    // precisely the same way as the fixed-cut asset owner above.
    let runtime = crate::identity::open_runtime(
        &inputs.database("recovery", "mdm_inventory_runtime"),
        &inputs.installation.target,
        &inputs.installation.lineage,
        2,
    )
    .await?;
    let reader = rss_mdm_inventory_service::assets::planning::SnapshotReader::bind(
        rss_mdm_install_support::StorageProfile::Mdm,
        runtime.clone(),
    );
    rss_mdm_group_service::transaction::inspect(
        &runtime,
        inputs.installation.execution(tenant, 1)?,
        (reader, frozen, current),
        move |(reader, old, new), tx| {
            Box::pin(async move {
                assert!(reader.covers_cut_in(tx, old, new).await?);
                assert!(!reader.covers_cut_in(tx, new, old).await?);
                let roots = ["device.os.name".to_owned()];
                assert!(reader.catalog_changed_in(tx, old, new, &roots).await?);
                assert!(!reader.catalog_changed_in(tx, old, old, &roots).await?);
                let keys =
                    crate::authority_t2_support::window_devices(reader, tx, old, new).await?;
                assert_eq!(
                    keys.iter().map(|k| k.into_uuid()).collect::<Vec<_>>(),
                    vec![restored_device]
                );
                Ok(())
            })
        },
    )
    .await?;
    verify_history_admission(&inputs, &pool).await?;
    runtime.close().await;
    pool.close().await;
    assert_ne!(epoch, before);
    assert_eq!(
        advance_asset_history(&mut connection, operation).await?,
        epoch
    );
    assert!(
        advance_asset_history(&mut connection, Uuid::new_v4())
            .await
            .is_err()
    );
    let state: (Uuid, Uuid, i64) = sqlx::query_as("SELECT (SELECT id FROM mdm.asset_epochs WHERE active),(SELECT asset_epoch FROM public.mdm_restore_operation WHERE singleton),(SELECT count(*) FROM mdm.asset_epochs WHERE restore_operation=$1)")
        .bind(operation).fetch_one(&mut connection).await?;
    assert_eq!(state, (epoch, epoch, 1));
    connection.close().await?;
    Ok(())
}

async fn device_event(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: rss_request_context::TenantId,
    device: Uuid,
) -> Result<()> {
    sqlx::query("INSERT INTO mdm.asset_changes(tenant_id,revision,source_epoch,writer_xid,kind,identity,fields,expected_epoch)
        SELECT $1::uuid,nextval('mdm.asset_event_ids'),id,pg_current_xact_id(),'device',jsonb_build_object('device',$2::uuid),'{}'::text[],1
        FROM mdm.asset_epochs WHERE active").bind(tenant.to_string()).bind(device).execute(&mut **tx).await?;
    Ok(())
}

async fn verify_history_admission(inputs: &Inputs, operator: &sqlx::PgPool) -> Result<()> {
    let pool = inputs.pool("recovery", "mdm_inventory_runtime").await?;
    let mut connection = pool.acquire().await?;
    rss_mdm_group_postgres::verify_deployment(&mut connection, true).await?;
    sqlx::query("REVOKE UPDATE(revision) ON mdm_group.graph_clock FROM mdm_group_runtime")
        .execute(operator)
        .await?;
    let missing_write = rss_mdm_group_postgres::verify_deployment(&mut connection, true).await;
    sqlx::query("GRANT UPDATE(revision) ON mdm_group.graph_clock TO mdm_group_runtime")
        .execute(operator)
        .await?;
    assert!(missing_write.is_err());
    sqlx::query(
        "REVOKE EXECUTE ON FUNCTION mdm_group.decision_history(uuid,uuid) FROM mdm_scope_runtime",
    )
    .execute(operator)
    .await?;
    assert!(
        rss_mdm_group_postgres::verify_deployment(&mut connection, true)
            .await
            .is_err()
    );
    sqlx::query(
        "GRANT EXECUTE ON FUNCTION mdm_group.decision_history(uuid,uuid) TO mdm_scope_runtime",
    )
    .execute(operator)
    .await?;
    rss_mdm_group_postgres::verify_deployment(&mut connection, true).await?;
    sqlx::query("ALTER FUNCTION mdm_group.decision_history(uuid,uuid) STRICT")
        .execute(operator)
        .await?;
    assert!(
        rss_mdm_group_postgres::verify_deployment(&mut connection, true)
            .await
            .is_err()
    );
    sqlx::query("ALTER FUNCTION mdm_group.decision_history(uuid,uuid) CALLED ON NULL INPUT")
        .execute(operator)
        .await?;
    rss_mdm_group_postgres::verify_deployment(&mut connection, true).await?;
    drop(connection);
    pool.close().await;
    verify_range_admission(inputs, operator).await
}

async fn verify_range_admission(inputs: &Inputs, operator: &sqlx::PgPool) -> Result<()> {
    let inventory = inputs.pool("recovery", "mdm_inventory_runtime").await?;
    let mut check = inventory.acquire().await?;
    rss_mdm_inventory_postgres::verify_asset_history(&mut check).await?;
    sqlx::query("ALTER FUNCTION mdm.asset_change_ranges(uuid,pg_snapshot,uuid[]) STRICT")
        .execute(operator)
        .await?;
    assert!(
        rss_mdm_inventory_postgres::verify_asset_history(&mut check)
            .await
            .is_err()
    );
    sqlx::query(
        "ALTER FUNCTION mdm.asset_change_ranges(uuid,pg_snapshot,uuid[]) CALLED ON NULL INPUT",
    )
    .execute(operator)
    .await?;
    rss_mdm_inventory_postgres::verify_asset_history(&mut check).await?;
    // Keep owner, source, ACL and named output columns identical. A scalar
    // record would silently discard all but the first writer range.
    let mut drift = operator.begin().await?;
    sqlx::raw_sql("SET LOCAL ROLE mdm_owner;
        DO $test$ DECLARE original text; BEGIN
          SELECT prosrc INTO STRICT original FROM pg_proc WHERE oid='mdm.asset_change_ranges(uuid,pg_snapshot,uuid[])'::regprocedure;
          DROP FUNCTION mdm.asset_change_ranges(uuid,pg_snapshot,uuid[]);
          EXECUTE format('CREATE FUNCTION mdm.asset_change_ranges(cut_epoch uuid,visibility pg_snapshot,ancestors uuid[],
            OUT event_epoch uuid,OUT lo xid8,OUT hi xid8) RETURNS record
            LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,mdm AS %L',original);
        END $test$;
        REVOKE ALL ON FUNCTION mdm.asset_change_ranges(uuid,pg_snapshot,uuid[]) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION mdm.asset_change_ranges(uuid,pg_snapshot,uuid[]) TO mdm_inventory_runtime,mdm_access;
        SET LOCAL ROLE mdm_inventory_runtime").execute(&mut *drift).await?;
    assert!(
        rss_mdm_inventory_postgres::verify_asset_history(&mut drift)
            .await
            .is_err()
    );
    drift.rollback().await?;
    Ok(())
}
