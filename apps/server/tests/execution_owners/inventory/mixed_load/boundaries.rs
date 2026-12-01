use super::*;
use rss_mdm_inventory_postgres::{arrays, assign_in, publish_field_in};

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

async fn write_boundary_array(h: &Harness) -> Result<String> {
    let tenant = h.c.tenant;
    let device = h.p.device();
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
    let mut field = fields()?[1].clone();
    field.key = FieldKey::parse("custom.load.manual_items")?;
    field.sources = [(Source::Manual, 0)].into();
    field.manual = true;
    field.value_type = ValueType::Array {
        max_items: 1030,
        items: Box::new(ValueType::Array {
            max_items: 48,
            items: Box::new(ValueType::String {
                max_length: 65536,
                allow_empty: true,
            }),
        }),
    };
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
    let mut tx = command::seed_transaction(&h.c).await?;
    ensure!(publish_field_in(&mut tx, tenant, 0, &field).await?);
    let state = State::Known(Scalar::Array(items));
    ensure!(assign_in(&mut tx, tenant, device, field.key, 0, &state, &evidence).await? == Some(1));
    let version: String = sqlx::query_scalar("SELECT value_version FROM mdm.manual_assignments WHERE tenant_id=$1::uuid AND device=$2 AND field=$3")
        .bind(tenant.to_string()).bind(device.into_uuid()).bind(field.key.as_str()).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok(version)
}

pub(super) async fn write_page_and_resume(h: &Harness) -> Result<()> {
    let tenant = h.c.tenant;
    let version = write_boundary_array(h).await?;
    let batches: Vec<(i64,i64,i64)> = sqlx::query_as("SELECT first_ordinal,items,bind_bytes FROM public.trial_arrays WHERE tenant=$1::uuid AND version=$2 ORDER BY first_ordinal")
        .bind(tenant.to_string()).bind(&version).fetch_all(&h.c.operator).await?;
    ensure!(batches.starts_with(&[(0, 2, MIB as i64), (2, 1, MIB as i64 + 1)]));
    ensure!(batches[4].1 == 128);
    let mut tx = command::seed_transaction(&h.c).await?;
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
        let mut tx = command::seed_transaction(&h.c).await?;
        let chunk = arrays::advance_scan(&mut tx, tenant, scan).await?;
        ensure!(chunk.items.len() == expected);
        scan = serde_json::from_slice(&serde_json::to_vec(&chunk.state)?)?;
        tx.commit().await?;
    }
    ensure!(scan.next_ordinal() == 1030 && scan.verified());
    Ok(())
}
