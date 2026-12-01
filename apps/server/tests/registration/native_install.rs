//! Exercise the policy coordinator, frozen native request and bootstrap as one committed command.
use super::super::software_t2::{Fixture, support as software};
use super::*;
use connections::PRIMARY;

pub(super) async fn cold_command(cancelled: bool) -> Result<()> {
    let c = Context::open(
        if cancelled {
            "shared"
        } else {
            "installation_projection"
        },
        &[],
    )
    .await?;
    let n = identity::seed(&c, "windows").await?;
    let materials = support::materials(&c, &n, Uuid::new_v4(), Uuid::new_v4()).await?;
    let pki = support::pki(&c, &n, &materials, PRIMARY, &[]).await?;
    let endpoints = BTreeMap::from([(
        format!("{:x}", Sha256::digest(&n.root)),
        "https://localhost/scep".to_string(),
    )]);
    let host = command::Prepared::open(&c, |config| {
        config["agent_pki"] = json!({"mode":"step_ca","endpoint":{"origin":PRIMARY}});
    })
    .await?;
    let fixture = Fixture::with_endpoints(&c, host, Some(endpoints)).await?;
    let id = admit_installation(&c, &n, &fixture, pki).await?;
    project_bootstrap(&c, &fixture, id, cancelled).await?;
    fixture.close().await?;
    let changed_pki = support::pki(&c, &n, &materials, connections::REMAINING, &[]).await?;
    assert_frozen_after_restart(&c, changed_pki, id).await?;
    c.close().await;
    Ok(())
}

async fn admit_installation(
    c: &Context,
    n: &identity::Native,
    fixture: &Fixture,
    pki: Arc<crate::agent_pki::AgentPki>,
) -> Result<Uuid> {
    let (package, policy, _, _) = support::install_policy(c, n).await?;
    software::native_observation(c, n.device, vec![package.detection_identity()]).await?;
    let target = owner::Target { device: n.device };
    let deferred = software::accept(c, fixture, policy, &target, Uuid::new_v4()).await?;
    anyhow::ensure!(
        !matches!(deferred, w::PolicyEventDecision::Accepted { .. }),
        "unexpected command without an available origin"
    );
    fixture.resources.channels.installation(pki)?;
    let decision = software::accept(c, fixture, policy, &target, Uuid::new_v4()).await?;
    let w::PolicyEventDecision::Accepted { operations } = decision else {
        anyhow::bail!("cold installation decision {decision:?}")
    };
    let [w::PolicyEventOperation::Native { id }] = operations.as_slice() else {
        anyhow::bail!("expected one native installation")
    };
    Ok(*id)
}

async fn project_bootstrap(
    c: &Context,
    fixture: &Fixture,
    id: Uuid,
    cancelled: bool,
) -> Result<()> {
    let bootstrap: Uuid = sqlx::query_scalar("SELECT delivery FROM mdm_access.agent_bootstraps WHERE tenant_id=$1::uuid AND installation=$2")
        .bind(c.tenant.to_string()).bind(id).fetch_one(&c.operator).await?;
    let before = c
        .audit_count("mdm.business", &bootstrap.to_string())
        .await?;
    if cancelled {
        command::cancel_queued(c, bootstrap).await?;
        assert_eq!(
            fixture
                .installation
                .project_batch(c.execution(), vec![()])
                .await?
                .completed,
            1
        );
    } else {
        crate::assembly::execution_owners_t2::settle_registered(
            c,
            bootstrap,
            "mdm.registration.installation.dispatch",
            Some(fixture.installation.clone()),
        )
        .await?;
    }
    command::check_owner_projection(
        c,
        "mdm_registration_tasks.operations",
        bootstrap,
        "mdm.registration.installation.dispatch",
        !cancelled,
        before,
    )
    .await?;
    assert_eq!(
        fixture
            .installation
            .project_batch(c.execution(), vec![()])
            .await?
            .completed,
        0
    );
    Ok(())
}

async fn assert_frozen_after_restart(
    c: &Context,
    pki: Arc<crate::agent_pki::AgentPki>,
    id: Uuid,
) -> Result<()> {
    let host = command::Prepared::open(c, |config| {
        config["agent_pki"] =
            json!({"mode":"step_ca","endpoint":{"origin":connections::REMAINING}});
    })
    .await?;
    host.channels.installation(pki)?;
    let op = owner::Transaction::inspect(
        &host.storage.runtime,
        c.execution(),
        (host.protection.clone(), id),
        |args, tx| Box::pin(async move { owner::storage::load(tx, &args.0, args.1).await }),
    )
    .await?;
    let owner::authority::Authority::AgentInstall {
        download_origin,
        package,
        ..
    } = op.authority
    else {
        anyhow::bail!("expected frozen installation")
    };
    assert_eq!(download_origin, PRIMARY);
    assert_eq!(
        serde_json::to_value(op.request.task)?,
        serde_json::to_value(package.native_task(id, PRIMARY)?)?
    );
    let origin:String=sqlx::query_scalar("SELECT download_origin FROM mdm_access.agent_bootstraps WHERE tenant_id=$1::uuid AND installation=$2").bind(c.tenant.to_string()).bind(id).fetch_one(&c.operator).await?;
    assert_eq!(origin, PRIMARY);
    host.close().await
}
