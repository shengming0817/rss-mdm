//! Exercise the policy coordinator, frozen native request and bootstrap as one committed command.
use super::super::software_t2::{Fixture, support as software};
use super::*;
use connections::PRIMARY;

const GROUP: &str = "mdm.registration.installation.dispatch";
const OPERATIONS: &str = "mdm_registration_tasks.operations";

struct Bootstrap {
    fixture: Fixture,
    native: identity::Native,
    materials: support::Materials,
    id: Uuid,
    delivery: Uuid,
    audit_before: i64,
}
impl Bootstrap {
    async fn open(c: &Context) -> Result<Self> {
        let n = identity::seed(c, "windows").await?;
        let materials = support::materials(c, &n, Uuid::new_v4(), Uuid::new_v4()).await?;
        let pki = support::pki(c, &n, &materials, PRIMARY, &[]).await?;
        let endpoints = BTreeMap::from([(
            format!("{:x}", Sha256::digest(&n.root)),
            "https://localhost/scep".to_string(),
        )]);
        let host = command::Prepared::open(c, |config| {
            config["agent_pki"] = json!({"mode":"step_ca","endpoint":{"origin":PRIMARY}});
        })
        .await?;
        let fixture = Fixture::with_endpoints(c, host, Some(endpoints)).await?;
        let id = admit_installation(c, &n, &fixture, pki).await?;
        let delivery: Uuid = sqlx::query_scalar("SELECT delivery FROM mdm_access.agent_bootstraps WHERE tenant_id=$1::uuid AND installation=$2")
            .bind(c.tenant.to_string()).bind(id).fetch_one(&c.operator).await?;
        let audit_before = c.audit_count("mdm.business", &delivery.to_string()).await?;
        Ok(Self {
            fixture,
            native: n,
            materials,
            id,
            delivery,
            audit_before,
        })
    }
    async fn close(self, c: &Context) -> Result<()> {
        self.fixture.close().await?;
        let changed_pki = support::pki(
            c,
            &self.native,
            &self.materials,
            connections::REMAINING,
            &[],
        )
        .await?;
        assert_frozen_after_restart(c, changed_pki, self.id).await
    }
}

#[tokio::test]
#[ignore = "T2: registered Installation relay isolates cancelled and missing commands while publishing a healthy bootstrap"]
async fn registered_bootstraps_project_healthy_and_rejected_originals() -> Result<()> {
    use crate::assembly::execution_owners_t2::{RelayOwner, with_registered};
    let c = Context::open("installation_projection", &[]).await?;
    let peer = Context::open("installation_projection", &[]).await?;
    let absent = Context::open("installation_projection", &[]).await?;
    let healthy = Bootstrap::open(&c).await?;
    let cancelled = Bootstrap::open(&peer).await?;
    let missing = Bootstrap::open(&absent).await?;
    command::cancel_queued(&peer, cancelled.delivery).await?;
    command::remove_queued_command(&absent, missing.delivery).await?;
    let owner = healthy.fixture.installation.clone();
    with_registered(&c, RelayOwner::Installation(owner.clone()), async {
        for (context, id) in [
            (&c, healthy.delivery),
            (&peer, cancelled.delivery),
            (&absent, missing.delivery),
        ] {
            command::await_projection(context, id, GROUP).await?;
        }
        Ok(())
    })
    .await?;
    command::check_owner_projection(
        &c,
        OPERATIONS,
        healthy.delivery,
        GROUP,
        true,
        healthy.audit_before,
    )
    .await?;
    command::check_owner_projection(
        &peer,
        OPERATIONS,
        cancelled.delivery,
        GROUP,
        false,
        cancelled.audit_before,
    )
    .await?;
    command::check_invariant_projection(
        &absent,
        OPERATIONS,
        missing.delivery,
        GROUP,
        missing.audit_before,
    )
    .await?;
    for context in [&c, &peer, &absent] {
        assert_eq!(
            owner
                .project_batch(context.execution(), vec![()])
                .await?
                .completed,
            0
        );
    }
    drop(owner);
    healthy.close(&c).await?;
    cancelled.close(&peer).await?;
    missing.close(&absent).await?;
    c.close().await;
    peer.close().await;
    absent.close().await;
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
