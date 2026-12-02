//! Same-device authority promotion through the actual Device Control command entrance.
use super::*;
use rss_mdm_device_service::control as owner;

#[tokio::test]
#[ignore = "T2: native controls retain original effects and receipts while current-authority commands progress on the same device"]
async fn same_device_native_control_survives_tenant_promotion() -> Result<()> {
    use command::NativeCut;
    for cut in [NativeCut::Queued, NativeCut::Sent, NativeCut::Applied] {
        with_harness(async |h| {
            let native = super::super::retirement::native_controls(h,1).await?;
            let old = Uuid::from_u128(1);
            let original = h.c.execution();
            let old_target = owner::target(h.c.tenant,&native.device,original.epoch());
            if cut != NativeCut::Queued {
                assert_eq!(h.a.service.project_batch(original,vec![()]).await?.completed,1);
                command::native_sent(&h.c,native.device,old).await?;
            }
            if cut == NativeCut::Applied {
                command::native_applied(&h.c,&h.a.resources.storage.runtime,old).await?;
                control_page(h,&native.device).await?;
            }
            let before=command::native_facts(&h.c,false,old).await?;
            assert!(!before["receipt"].is_null());
            h.c.promote_tenant().await?;
            let replacement=Fixture::open(&h.c).await?;
            Fixture::close(std::mem::replace(&mut h.a,replacement)).await?;
            command::retire_native_owner(&h.c,&h.a.service.recovery_store(),h.a.service.as_ref(),old_target.scope()).await?;
            command::native_ticket_released(&h.c,&old_target).await?;
            // A new explicit management authorization has a new operation identity.
            let account=h.c.account(&[rss_mdm_authorization_service::Permission::DeviceWipe]).await?;
            let proof=h.c.authenticate(&account).await?;
            let id=Uuid::new_v4();
            let input=owner::device_control::Input{operation_id:id,deadline:now()+300,action:owner::device_control::Action::Wipe{confirmed:true}};
            let accepted=h.a.service.create_control(&proof,&native.device,&input,&h.c.request(&proof)?).await?;
            assert_eq!(accepted.command_id,id);
            assert_eq!(h.a.service.project_batch(h.c.execution(),vec![()]).await?.completed,1);
            command::check_projection_receipt(&h.c,&format!("dispatch.{id}"),"mdm.device-control.dispatch",true).await?;
            command::native_applied(&h.c,&h.a.resources.storage.runtime,id).await?;
            control_page(h,&native.device).await?;
            let current=command::native_facts(&h.c,false,id).await?;
            assert_eq!(current["operation"]["expected_epoch"],2);
            assert_eq!(current["source"]["source_epoch"],2);
            assert_eq!(current["command"]["status"],"applied");
            assert_eq!(current["operation"]["dispatch_fingerprint"],current["source"]["fingerprint"]);
            assert_eq!(current["command"]["outbox_fingerprint"],current["source"]["fingerprint"]);
            assert_eq!(command::native_facts(&h.c,false,old).await?,before,"old facts changed at {cut:?}");
            let cursors:i64=sqlx::query_scalar("SELECT count(*) FROM mdm_devices.control_recovery WHERE tenant_id=$1::uuid AND device=$2").bind(h.c.tenant.to_string()).bind(native.device.into_uuid()).fetch_one(&h.c.operator).await?;
            assert_eq!(cursors,2);
            Ok(())
        }).await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "T2: an older published Software Run cannot block the actual Agent claim of a current independent effect"]
async fn agent_claim_skips_the_prior_epoch_run() -> Result<()> {
    use crate::assembly::software_t2::support::queued_agent_for_epoch;
    let mut h = Harness::with_capabilities("shared", &[w::Capability::SoftwareMsiSystemV1]).await?;
    let device = *h.p.device();
    let old = queued_agent_for_epoch(
        &h.c,
        device,
        h.scope,
        "epoch-agent-old",
        "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
    )
    .await?;
    let before:Value=sqlx::query_scalar("SELECT to_jsonb(r) FROM mdm_software_deployment.action_runs r WHERE tenant_id=$1::uuid AND id=$2").bind(h.c.tenant.to_string()).bind(old).fetch_one(&h.c.operator).await?;
    h.c.promote_tenant().await?;
    h.p = material::reauthenticate_agent(&h.c, &device).await?;
    let replacement = Fixture::open(&h.c).await?;
    let old_fixture = std::mem::replace(&mut h.a, replacement);
    let (audit, delivery) = super::super::delivery(&h.c, &h.a).await?;
    h.audit = audit;
    h.delivery = delivery;
    Fixture::close(old_fixture).await?;
    let current = queued_agent_for_epoch(
        &h.c,
        device,
        h.scope,
        "epoch-agent-current",
        "{BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF}",
    )
    .await?;
    // Keep the historical row first in the same available_at/id ordering used by the production picker.
    let old_first:bool=sqlx::query_scalar("SELECT a.available_at<=b.available_at FROM mdm_software_deployment.action_runs a JOIN mdm_software_deployment.action_runs b USING(tenant_id) WHERE a.tenant_id=$1::uuid AND a.id=$2 AND b.id=$3").bind(h.c.tenant.to_string()).bind(old).bind(current).fetch_one(&h.c.operator).await?;
    assert!(old_first);
    let offer = h.claim().await?;
    assert_eq!(offer.payload.task_id(), current);
    let after:Value=sqlx::query_scalar("SELECT to_jsonb(r) FROM mdm_software_deployment.action_runs r WHERE tenant_id=$1::uuid AND id=$2").bind(h.c.tenant.to_string()).bind(old).fetch_one(&h.c.operator).await?;
    assert_eq!(after, before);
    h.close().await
}
