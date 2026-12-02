use super::*;

pub async fn read_in(
    reader: &rss_mdm_policy_postgres::PolicyReader,
    tx: &mut PgTransaction<'_>,
    id: Uuid,
) -> Result<Option<Policy>> {
    checked(reader.locked_in(tx, id).await?)
}
pub(super) async fn write_in(
    service: &Policies,
    tx: &mut PgTransaction<'_>,
    p: &Policy,
    change: &rss_mdm_policy::Change,
    frozen: Option<Value>,
    proof: &AuthorizedPrincipal,
    now: i64,
) -> Result<()> {
    if !matches!(change, rss_mdm_policy::Change::Archive)
        && let Some(config) = &p.definition.self_service
    {
        super::authorization::validate_access(config, proof.tenant_id(), proof.instance_id())?;
    }
    let publication = rss_mdm_policy_postgres::Publication {
        change: change.clone(),
        policy: p.clone(),
        frozen,
        author: checked_input(serde_json::to_value(proof.actor()))?,
        at: now,
    };
    checked(service.policy_store.publish_in(tx, &publication).await?)?;
    Ok(())
}
pub(super) async fn enqueue_change_in(
    service: &Policies,
    tx: &mut PgTransaction<'_>,
    policy: &Policy,
) -> Result<()> {
    let profile = service.profile();
    let reconcile = &service.reconcile_messaging;
    if policy.state.is_enabled()
        && matches!(
            policy.definition.action,
            rss_mdm_policy::Action::UnmanageDevice { .. }
        )
    {
        crate::worker::jobs::wake_calendar_in(profile, reconcile, tx).await?;
    }
    crate::worker::jobs::enqueue_job_in(
        profile,
        reconcile,
        tx,
        Uuid::new_v4(),
        &crate::worker::Work::PolicyReconcile { policy: policy.id },
    )
    .await?;
    let kinds = checked(
        service
            .policy_store
            .reader()
            .action_kinds_in(tx, policy.id)
            .await?,
    )?;
    service
        .changes
        .policy_changed_in(tx, policy.id, &kinds)
        .await?;
    Ok(())
}
