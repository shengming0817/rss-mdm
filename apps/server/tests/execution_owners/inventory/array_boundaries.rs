use crate::authority_t2_support::{Inputs, seed_tenant};
use anyhow::{Result, ensure};
use rss_mdm_inventory::{CollectionScope, Evidence, FieldDefinition, Scalar, Source, State};
use rss_mdm_inventory_postgres::{arrays, assign_in, publish_field_in};
use rss_request_context::TenantId;
use serde_json::json;
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

const MIB: usize = 1024 * 1024;

// Escaping exercises the encoded-byte boundary while staying within the scalar text budget.
fn item(bytes: usize) -> Result<Scalar> {
    let mut parts = vec![Scalar::String(String::new()); 48];
    let mut remaining = bytes - serde_json::to_vec(&Scalar::Array(parts.clone()))?.len();
    for part in &mut parts {
        let escaped = (remaining / 6).min(65_536);
        let plain = (remaining - escaped * 6).min(65_536 - escaped);
        *part = Scalar::String("\u{1}".repeat(escaped) + &"x".repeat(plain));
        remaining -= escaped * 6 + plain;
    }
    ensure!(remaining == 0);
    Ok(Scalar::Array(parts))
}

async fn write_boundary_array(conn: &mut PgConnection, tenant: TenantId) -> Result<String> {
    let device = rss_mdm_agent_wire::DeviceId::new_v4();
    let small = Scalar::Array(vec![]);
    let small_len = serde_json::to_vec(&small)?.len();
    let mut items = vec![
        small.clone(),
        item(MIB - 180 - 2 * 28 - small_len)?,
        item(MIB - 180 - 28 + 1)?,
        item(16 * MIB)?,
        item(16 * MIB + 1)?,
    ];
    items.extend(std::iter::repeat_n(small, 1025));
    let field: FieldDefinition = serde_json::from_value(json!({
        "key":"custom.load.manual_items", "version":1,
        "valueType":{"kind":"array","maxItems":1030,"items":{"kind":"array","maxItems":48,
            "items":{"kind":"string","maxLength":65536,"allowEmpty":true}}},
        "nullable":false,"manual":true,"sources":{"manual":0},"platforms":["windows"],
        "sensitivity":"standard","unit":null,"searchable":false,"itemKey":null
    }))?;
    let evidence = Evidence {
        scope: CollectionScope::Device,
        source: Source::Manual,
        dataset: None,
        device_id: None,
        epoch: None,
        snapshot_id: "boundary".into(),
        observed_at: 1,
        received_at: 1,
        actor: Some("operator".into()),
    };
    let mut tx = conn.begin().await?;
    // Only this transaction can see the observer; rollback also removes it on error.
    sqlx::raw_sql(include_str!("array-batches.sql"))
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL ROLE mdm_inventory_runtime")
        .execute(&mut *tx)
        .await?;
    ensure!(publish_field_in(&mut tx, tenant, 0, &field).await?);
    let state = State::Known(Scalar::Array(items));
    ensure!(assign_in(&mut tx, tenant, &device, field.key, 0, &state, &evidence).await? == Some(1));
    let version: String = sqlx::query_scalar("SELECT value_version FROM mdm.manual_assignments WHERE tenant_id=$1::uuid AND device=$2 AND field=$3")
        .bind(tenant.to_string()).bind(device.into_uuid()).bind(field.key.as_str()).fetch_one(&mut *tx).await?;
    sqlx::query("RESET ROLE").execute(&mut *tx).await?;
    let batches: Vec<(i64,i64,i64)> = sqlx::query_as("SELECT first_ordinal,items,bind_bytes FROM public.trial_arrays WHERE tenant=$1::uuid AND version=$2 ORDER BY first_ordinal")
        .bind(tenant.to_string()).bind(&version).fetch_all(&mut *tx).await?;
    ensure!(batches.starts_with(&[(0, 2, MIB as i64), (2, 1, MIB as i64 + 1)]));
    ensure!(batches.get(4).is_some_and(|batch| batch.1 == 128));
    sqlx::raw_sql("DROP TRIGGER observe_array ON mdm.array_items; DROP FUNCTION public.observe_array_bind(); DROP TABLE public.trial_arrays").execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(version)
}

#[tokio::test]
#[ignore = "T2: actual item Bind limits, strict page bytes and resumable oversized scan items"]
async fn write_page_and_resume() -> Result<()> {
    let inputs = Inputs::load()?;
    let pool = inputs.pool("inventory_capacity", "postgres").await?;
    let tenant = TenantId::parse(&Uuid::new_v4().to_string())?;
    seed_tenant(&pool, tenant).await?;
    let mut conn = pool.acquire().await?;
    sqlx::query("SELECT set_config('rss.tenant_id',$1,false)")
        .bind(tenant.to_string())
        .execute(&mut *conn)
        .await?;
    let version = write_boundary_array(&mut conn, tenant).await?;
    sqlx::query("SET ROLE mdm_inventory_runtime")
        .execute(&mut *conn)
        .await?;
    let mut tx = conn.begin().await?;
    for (offset, count, bytes) in [
        (3, 1, 16 * MIB - 1),
        (4, 1, 16 * MIB),
        (5, 1025, 16 * MIB),
        (5, 1, 16 * MIB + 1),
    ] {
        ensure!(
            arrays::page(&mut tx, tenant, &version, offset, count, bytes)
                .await
                .is_err()
        );
    }
    for (offset, expected, next) in [
        (3, 1, Some(4)),
        (5, 1024, Some(1029)),
        (1029, 1, None),
        (1030, 0, None),
    ] {
        let page = arrays::page(&mut tx, tenant, &version, offset, 1024, 16 * MIB).await?;
        ensure!(page.items.len() == expected && page.next == next);
    }
    let mut scan = arrays::start_scan(&mut tx, tenant, &version).await?;
    tx.commit().await?;
    for expected in [2, 1, 1, 1, 1000, 25] {
        let mut tx = conn.begin().await?;
        let chunk = arrays::advance_scan(&mut tx, tenant, scan).await?;
        ensure!(chunk.items.len() == expected);
        scan = serde_json::from_slice(&serde_json::to_vec(&chunk.state)?)?;
        tx.commit().await?;
    }
    ensure!(scan.next_ordinal() == 1030 && scan.verified());
    Ok(())
}
