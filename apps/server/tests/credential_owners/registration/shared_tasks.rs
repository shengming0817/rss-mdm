//! Shared LOGIN consumed by the live Agent HTTP claim and event handlers.
use super::*;
use rss_mdm_agent_wire::{DeviceId, ObjectRef, da};
use rss_mdm_device_access_postgres::device_access as access;
use serde_json::json;

pub(super) struct Agents {
    pub device: DeviceId,
    peer: reqwest::Client,
    other: reqwest::Client,
    context: w::SoftwareExecutionContext,
}

async fn client(c: &Context, device: DeviceId) -> Result<reqwest::Client> {
    let der: String = sqlx::query_scalar("SELECT i.certificate_chain->>0 FROM mdm_access.certificate_issuances i JOIN mdm_access.credentials k ON (k.tenant_id,k.id)=(i.tenant_id,i.credential) WHERE i.tenant_id=$1::uuid AND k.device=$2 AND i.state='issued'")
        .bind(c.tenant.to_string()).bind(device.into_uuid()).fetch_one(&c.operator).await?;
    let pem = format!("-----BEGIN CERTIFICATE-----\n{der}\n-----END CERTIFICATE-----\n");
    let cert = url::form_urlencoded::byte_serialize(pem.as_bytes())
        .collect::<String>()
        .replace('+', "%20");
    let mut headers = reqwest::header::HeaderMap::new();
    for (name, value) in [
        ("host", "mdm.example.test"),
        ("x-rss-public-origin", "https://mdm.example.test"),
        ("x-forwarded-for", "127.0.0.1"),
        ("x-rss-client-cert", cert.as_str()),
    ] {
        headers.insert(name, value.parse()?);
    }
    Ok(reqwest::Client::builder()
        .no_proxy()
        .default_headers(headers)
        .timeout(std::time::Duration::from_secs(10))
        .build()?)
}

impl Agents {
    pub(super) async fn configure(
        c: &Context,
        device: DeviceId,
        config: &mut serde_json::Value,
        provider: &provider::Provider,
    ) -> Result<Self> {
        let tenant = Uuid::parse_str(&c.tenant.to_string())?;
        let mut tx = seed(c).await?;
        let profile = rss_mdm_agent_wire::enroll::RuntimeProfile {
            capabilities: vec![
                w::Capability::InventoryCollectionV1,
                w::Capability::CredentialsWindowsV1,
                w::Capability::DeviceAccessV1,
                w::Capability::DeviceAccessWhfbV1,
            ],
            platform: w::TaskPlatform::Windows,
            architecture: w::TaskArchitecture::X86_64,
            execution_context: w::SoftwareExecutionContext {
                revision: 1,
                msix_sideload: false,
                msix_unsigned: false,
                os_version: [10, 0, 26100, 0],
                system_broker: true,
                user_helper: true,
                interactive_user: Some(w::SoftwareInteractiveUser {
                    identity: "S-1-5-21-1-2-3-1001".into(),
                    windows_authority: Some(w::AccessWindowsAuthority::Local),
                    generated_uid: None,
                    session_id: Uuid::new_v4(),
                    administrator: false,
                }),
                source_credentials: vec![],
            },
        };
        profile
            .validate()
            .context("validate the persisted Agent runtime profile")?;
        sqlx::query("INSERT INTO mdm_agent.bindings (tenant_id, device, wire_version, capabilities, platform, architecture, execution_context) VALUES ($1, $2, 1, $3, 'windows', 'x86_64', $4)")
        .bind(tenant).bind(device.into_uuid()).bind(serde_json::to_string(&profile.capabilities)?)
        .bind(serde_json::to_value(&profile.execution_context)?)
        .execute(&mut *tx).await?;

        tx.commit().await?;
        let (other, grant) = material::seed_registration(c).await?;
        let _ =
            material::authenticated_agent(c, grant, &other, profile.capabilities.clone()).await?;
        let mut tx = seed(c).await?;
        sqlx::query("INSERT INTO mdm_agent.bindings(tenant_id,device,wire_version,capabilities,platform,architecture,execution_context) SELECT tenant_id,$3,wire_version,capabilities,platform,architecture,execution_context FROM mdm_agent.bindings WHERE tenant_id=$1 AND device=$2")
            .bind(tenant).bind(device.into_uuid()).bind(other.into_uuid()).execute(&mut *tx).await?;
        tx.commit().await?;
        let issuer:String=sqlx::query_scalar("SELECT digest FROM mdm_pki.issuers WHERE tenant_id=$1 AND purpose='agent' AND state='active'")
            .bind(tenant).fetch_one(&c.operator).await?;
        config["agent_pki"] = json!({"mode":"step_ca","endpoint":{"origin":"https://mdm.example.test"},"lifetime":{"mode":"development","days":1}});
        config["device_pki"] = json!([{"purpose":"agent","issuer":issuer,"origin":"https://localhost","tls_root_file":c.inputs.directory.join("task-trust-ca/ca.pem"),"provisioner":"rss-agent","kid":"task-trust","provisioner_key_file":provider.directory.join("provider.pk8")}]);
        let typed: crate::config::Config = serde_json::from_value(config.clone())?;
        let protection = typed.native_protection.load()?;
        let trust = material::seed_trust(
            c,
            &protection,
            &[rss_mdm_agent_wire::task_trust::KeyState::Active],
        )
        .await?;
        material::seed_ack(c, &trust, &device).await?;
        material::seed_ack(c, &trust, &other).await?;
        Ok(Self {
            device,
            peer: client(c, device).await?,
            other: client(c, other).await?,
            context: profile.execution_context,
        })
    }

    async fn claim(&self, base: &str) -> Result<w::TaskClaimResponse> {
        let input = w::TaskClaimRequest::new(Uuid::new_v4(), vec![], self.context.clone())?;
        read_response(
            self.peer
                .post(format!("{base}/api/v1/agent/runtime/tasks/claim"))
                .json(&input)
                .send()
                .await?,
        )
        .await
    }

    pub(super) async fn exercise(
        &self,
        c: &Context,
        base: &str,
        binding: &access::Binding,
        r: &da::Registration,
    ) -> Result<()> {
        let (pending, version) = self
            .prepare_tasks(c, binding, r)
            .await
            .context("prepare distinct Agent task inputs")?;
        let first = self
            .claim(base)
            .await
            .context("authenticated Agent task admission")?;
        let (account,credential):(Uuid,Uuid)=sqlx::query_as("SELECT a.id,c.id FROM rss_da.access_runs a JOIN rss_da.credential_runs c USING(tenant_id,device) WHERE a.tenant_id=$1 AND a.device=$2 AND a.binding_id=$3 AND c.policy_version=$4 AND a.da_target IS NULL AND c.da_execution IS NULL")
            .bind(r.tenant).bind(self.device.into_uuid()).bind(pending).bind(version).fetch_one(&c.operator).await?;
        use crate::command_runtime_t2_support::wait_for_run_projection;
        tokio::try_join!(
            wait_for_run_projection(
                c,
                "rss_da.access_runs",
                account,
                "access",
                "mdm.registration.access.dispatch",
                true
            ),
            wait_for_run_projection(
                c,
                "rss_da.credential_runs",
                credential,
                "credential",
                "da.recovery.credentials.dispatch",
                true
            ),
        )?;
        let mut remaining = std::collections::BTreeSet::from([account, credential]);
        let mut offered = first.into_task();
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            while !remaining.is_empty() {
                if let Some(task) = offered.take() {
                    let id = task.payload.task_id();
                    anyhow::ensure!(remaining.remove(&id), "unexpected Agent task {id}");
                    self.receive(c, base, r.tenant, task).await?;
                } else {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    offered = self.claim(base).await?.into_task();
                }
            }
            Ok(())
        })
        .await
        .with_context(|| format!("Agent did not receive tasks {remaining:?}"))?
    }

    async fn receive(
        &self,
        c: &Context,
        base: &str,
        tenant: Uuid,
        signed: w::SignedTask,
    ) -> Result<()> {
        let id = signed.payload.task_id();
        let input = w::TaskEventRequest::new(
            Uuid::new_v4(),
            signed.payload.attempt_id(),
            w::TaskEvent::Received,
            self.context.clone(),
        )?;
        let endpoint = format!("{base}/api/v1/agent/runtime/tasks/{id}/events");
        let state = || {
            sqlx::query_scalar::<_,serde_json::Value>("SELECT state FROM rss_da.access_runs WHERE tenant_id=$1 AND id=$2 UNION ALL SELECT state FROM rss_da.credential_runs WHERE tenant_id=$1 AND id=$2")
            .bind(tenant).bind(id).fetch_one(&c.operator)
        };
        let before = state().await?;
        assert_eq!(before["delivery"]["kind"], "claimed");
        let denied = self.other.post(&endpoint).json(&input).send().await?;
        anyhow::ensure!(
            matches!(denied.status().as_u16(), 401 | 403 | 404),
            "wrong device status {}",
            denied.status()
        );
        assert_eq!(state().await?, before);
        let _: w::TaskEventAck =
            read_response(self.peer.post(endpoint).json(&input).send().await?).await?;
        let after = state().await?;
        assert_eq!(after["delivery"]["kind"], "received");
        assert_eq!(
            after["delivery"]["attempt"],
            json!(signed.payload.attempt_id())
        );
        Ok(())
    }

    async fn prepare_tasks(
        &self,
        c: &Context,
        binding: &access::Binding,
        r: &da::Registration,
    ) -> Result<(Uuid, Uuid)> {
        // Install a pending binding and an eligible credential policy before this device's first poll.
        let epoch: Uuid =
            sqlx::query_scalar("SELECT epoch FROM mdm_access.devices WHERE tenant_id=$1 AND id=$2")
                .bind(r.tenant)
                .bind(self.device.into_uuid())
                .fetch_one(&c.operator)
                .await?;
        let person = c
            .account(&[rss_mdm_authorization_service::Permission::OperationRead])
            .await?;
        let mut tx = seed(c).await?;
        // A device has one selected policy and each live binding owns a distinct local SID.
        let account = w::AccessAccount::Windows {
            sid: "S-1-5-21-1-2-3-1002".into(),
            authority: w::AccessWindowsAuthority::Local,
        };
        let pending = access::Binding {
            id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            person: rss_mdm_device_access::Person {
                instance: r.service_id,
                principal: Uuid::parse_str(&person.user.principal_id)?,
            },
            intent: rss_mdm_device_access::AccountIntent::Existing {
                account: account.clone(),
            },
            account: Some(account),
            state: rss_mdm_device_access::State::Pending,
            received_revision: None,
            applied_revision: None,
            applied_windows: None,
            effect: None,
            account_delivery: Some(access::account_delivery::Target::Agent {
                agent: rss_mdm_device_access_postgres::delivery::Agent {
                    installation: r.service_id,
                    device: self.device,
                },
                epoch,
                revision: 1,
            }),
            ..binding.clone()
        };
        access::storage::insert_in(&mut tx, &pending)
            .await
            .context("seed pending binding on selected device policy")?;
        tx.commit().await?;
        let object = serde_json::from_value(
            json!({"object":ObjectRef::Endpoint(self.device),"associationVersion":null,"verified":true,"members":[{"device":self.device,"channel":"agent"}]}),
        )?;
        let scope = crate::planning_t2_support::published(c, &object)
            .await
            .context("publish Agent scope")?;
        let version = Uuid::new_v4();
        let schedule = rss_mdm_policy::schedule::Schedule {
            trigger: rss_mdm_policy::schedule::Trigger::CheckIn {
                minimum_seconds: 60,
            },
            misfire: Default::default(),
            not_before: now() - 1,
            until: None,
            jitter_seconds: 0,
            window: None,
        };
        let operation = rss_mdm_policy::CredentialOperation::VerifyRssLogin {
            binding: binding.id,
            binding_generation: binding.generation,
            sid: da_recovery::SID.into(),
        };
        let definition = rss_mdm_policy::Definition {
            custom_event: None,
            alias: None,
            scope: scope.scope,
            self_service: None,
            action: rss_mdm_policy::Action::Credential {
                operation: operation.clone(),
                architecture: rss_mdm_policy::Architecture::X86_64,
                schedule: schedule.clone(),
                frequency: rss_mdm_policy::Frequency::OncePerVersion,
                run_lifetime_seconds: 600,
            },
        };
        definition.validate()?;
        let frozen = recovery::tasks::policy::Frozen::Credential {
            action: Box::new(recovery::tasks::credential_tasks::FrozenCredential {
                operation,
                input: recovery::tasks::policy::ExecutionInput {
                    platform: rss_mdm_policy::Platform::Windows,
                    architecture: rss_mdm_policy::Architecture::X86_64,
                    schedule,
                    run_lifetime_seconds: 600,
                },
            }),
            frequency: rss_mdm_policy::Frequency::OncePerVersion,
        };
        let mut tx = seed(c).await?;
        sqlx::query("INSERT INTO mdm_policy.policies(tenant_id,id,revision,current_version,version_number,state,definition,author,updated_at) VALUES($1,$2,1,$3,1,'enabled',$4,$5,$6)")
            .bind(r.tenant).bind(scope.policy).bind(version).bind(serde_json::to_value(definition)?).bind(serde_json::to_value(rss_mdm_authorization_service::Actor::Account{user:c.user(binding.person.principal)})?).bind(now()).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO mdm_policy.versions(tenant_id,id,policy,number,action_kind,frozen,fingerprint) VALUES($1,$2,$3,1,'credential',$4,$5)")
            .bind(r.tenant).bind(version).bind(scope.policy).bind(serde_json::to_value(frozen)?).bind(vec![11u8;32]).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok((pending.id, version))
    }
}
