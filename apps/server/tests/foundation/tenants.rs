//! The installation-owned first-use claim is permanent and binding-specific.
use crate::administration::tenants::{self, Delete, Get, Query, Reason, Update};
use crate::authority_t2_support::*;
use anyhow::Result;
use rss_request_context::TenantId;
use uuid::Uuid;

#[tokio::test]
#[ignore = "T2: actual registry transaction and SECURITY DEFINER use claim"]
async fn tenant_use_fence_blocks_delete_and_wrong_binding_does_not_claim() -> Result<()> {
    let inputs = Inputs::load()?;
    let operator = inputs.pool("shared", "postgres").await?;
    let used = TenantId::parse(&Uuid::new_v4().to_string())?;
    let unused = TenantId::parse(&Uuid::new_v4().to_string())?;
    seed_tenant(&operator, used).await?;
    seed_tenant(&operator, unused).await?;
    let operation = Uuid::new_v4();
    let update = || Update {
        database: inputs.database("shared", "mdm_owner"),
        installation: inputs.installation(),
        tenant_id: used.to_string(),
        expected_revision: 1,
        operation_id: operation,
        name: Some("Updated foundation tenant".into()),
        notes: None,
    };
    let receipt = tenants::update(update()).await?;
    let replay = tenants::update(update()).await?;
    assert_eq!(receipt, replay);
    let stored = tenants::query_operation(Query {
        database: inputs.database("shared", "mdm_owner"),
        installation: inputs.installation(),
        operation_id: operation,
    })
    .await?;
    assert_eq!(stored, Some(receipt));
    let mut conflict = update();
    conflict.notes = Some("different body".into());
    assert!(tenants::update(conflict).await.is_err());
    let pool = inputs.pool("shared", "mdm_access").await?;
    let mut connection = pool.acquire().await?;
    let mut wrong = inputs.installation();
    wrong.lineage = [9; 16];
    assert!(
        tenants::claim_use(&mut connection, &wrong, &unused.to_string(), 1)
            .await
            .is_err()
    );
    let unused_state = tenants::get(Get {
        database: inputs.database("shared", "mdm_owner"),
        installation: inputs.installation(),
        tenant_id: unused.to_string(),
    })
    .await?;
    assert!(
        unused_state.deletable,
        "failed claim must not mark the tenant used"
    );
    tenants::delete(Delete {
        database: inputs.database("shared", "mdm_owner"),
        installation: inputs.installation(),
        tenant_id: unused.to_string(),
        expected_revision: 1,
        operation_id: Uuid::new_v4(),
    })
    .await?;
    let deleted = tenants::get(Get {
        database: inputs.database("shared", "mdm_owner"),
        installation: inputs.installation(),
        tenant_id: unused.to_string(),
    })
    .await
    .unwrap_err();
    assert_eq!(
        deleted.reason,
        Reason::NotFound,
        "the unused control tenant must actually be deleted"
    );
    tenants::claim_use(
        &mut connection,
        &inputs.installation(),
        &used.to_string(),
        1,
    )
    .await?;
    let error = tenants::delete(Delete {
        database: inputs.database("shared", "mdm_owner"),
        installation: inputs.installation(),
        tenant_id: used.to_string(),
        expected_revision: 2,
        operation_id: Uuid::new_v4(),
    })
    .await
    .unwrap_err();
    assert_eq!(error.reason, Reason::InUse);
    let remaining = tenants::get(Get {
        database: inputs.database("shared", "mdm_owner"),
        installation: inputs.installation(),
        tenant_id: used.to_string(),
    })
    .await?;
    assert_eq!(remaining.name.as_deref(), Some("Updated foundation tenant"));
    assert!(!remaining.deletable);
    operator.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "T2: deployment discovers only the current tenant connection before limiting its work page"]
async fn historical_connections_do_not_starve_another_tenants_first_binding() -> Result<()> {
    use crate::installation::providers::reconcile::pending_storage_operations;
    let inputs = Inputs::load()?;
    let operator = inputs.pool("shared", "postgres").await?;
    let owner = inputs.pool("shared", "mdm_owner").await?;
    let past = Uuid::new_v4();
    let pending = Uuid::new_v4();
    for id in [past, pending] {
        seed_tenant(&operator, TenantId::parse(&id.to_string())?).await?;
    }
    let mut tx = owner.begin().await?;
    for (id, head) in [(past, 9_i64), (pending, 1)] {
        sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO mdm_content_connections.heads(tenant_id,revision) VALUES($1,$2)")
            .bind(id)
            .bind(head)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO mdm_content_connections.versions(tenant_id,revision,operation_id,target,storage_target,storage_lineage,execution_epoch,credentials,fingerprint_key,fingerprint,state,failure_reason,private_ca,qualified_at,expires_at,attempted_at)
            SELECT $1,n,gen_random_uuid(),jsonb_build_object('endpoint','https://storage.example.test','region','us-east-1','bucket','content','prefix','managed'),
                repeat('01',16),repeat('02',16),1,'credentials','key',decode(repeat('00',32),'hex'),
                CASE WHEN $2::bigint=1 THEN 'pending' ELSE 'qualified' END,
                CASE WHEN n<$2 THEN 'migration_required' END,'ca'::bytea,CASE WHEN $2::bigint>1 THEN 1 END,CASE WHEN n<$2 THEN 2 END,
                CASE WHEN n<$2 THEN 'epoch'::timestamptz ELSE now() END
            FROM generate_series(1,$2::bigint) AS n")
            .bind(id).bind(head).execute(&mut *tx).await?;
    }
    sqlx::query("SELECT set_config('rss.tenant_id','',true)")
        .execute(&mut *tx)
        .await?;
    let page = pending_storage_operations(&mut tx).await?;
    assert!(
        page.iter().any(|(tenant, _)| *tenant == pending),
        "queued first binding must fit in the maintenance page"
    );
    assert!(
        !page.iter().any(|(tenant, _)| *tenant == past),
        "historical candidates cannot consume a work slot"
    );
    tx.rollback().await?;
    owner.close().await;
    operator.close().await;
    Ok(())
}
