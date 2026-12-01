//! Cold restore on the existing isolated DA database; original files intentionally remain.
use super::*;
use anyhow::Context as _;
use rss_da_app::{backup, config};
use rss_mdm_install_support::maintenance::journal::Journal;
use sqlx::Connection;
use std::os::unix::fs::PermissionsExt;

pub struct Expected {
    pub active: rss_mdm_agent_wire::da::Registration,
    pub active_peer: reqwest::Client,
    pub revoked: rss_mdm_agent_wire::da::Registration,
    pub revocation: da::RevocationReceipt,
    pub revoked_peer: reqwest::Client,
    pub superseded_peer: reqwest::Client,
    pub pending: credentials::Pending,
    pub device_base: String,
    pub management_origin: String,
}

async fn inventory_snapshot(c: &mut sqlx::PgConnection, tenant: Uuid) -> Result<serde_json::Value> {
    let result:serde_json::Value=sqlx::query_scalar("SELECT jsonb_build_object('assets',(SELECT jsonb_agg(to_jsonb(a) ORDER BY device,registration_epoch,kind) FROM rss_da.inventory_assets a WHERE tenant_id=$1),'receipts',(SELECT jsonb_agg(to_jsonb(r) ORDER BY event_id) FROM rss_projection.receipts r WHERE tenant_id=$1 AND projection_id='da-inventory'),'position',(SELECT position FROM rss_projection.checkpoints WHERE tenant_id=$1 AND projection_id='da-inventory'))").bind(tenant).fetch_one(c).await?;
    anyhow::ensure!(
        result["assets"].as_array().is_some_and(|s| !s.is_empty())
            && result["receipts"].as_array().is_some_and(|s| !s.is_empty())
            && result["position"].as_i64().is_some_and(|p| p > 0)
    );
    Ok(result)
}

pub async fn verify(
    inputs: &Inputs,
    material: &material::Material,
    installed: host::InstalledHost,
    expected: Expected,
) -> Result<()> {
    let administrator: config::Database =
        serde_json::from_value(serde_json::to_value(inputs.database("postgres"))?)?;
    let runtime: config::Config = config::load(&installed.runtime_file)?;
    let operation = Uuid::new_v4();
    let directory = inputs.directory.join(format!("da-backup-{operation}"));
    let offline = inputs.directory.join(format!("da-offline-{operation}"));
    std::fs::create_dir(&offline)?;
    std::fs::set_permissions(&offline, std::fs::Permissions::from_mode(0o700))?;
    std::fs::set_permissions(&material.directory, std::fs::Permissions::from_mode(0o700))?;
    let online = material.directory.join("task-trust-ca");
    let key = openssl::pkey::PKey::private_key_from_pem(&std::fs::read(online.join("ca.key"))?)?;
    host::private(
        &offline.join("root-password"),
        b"original-test-root-password",
    )?;
    host::private(
        &offline.join("root.pem"),
        &key.private_key_to_pem_pkcs8_passphrase(
            openssl::symm::Cipher::aes_256_cbc(),
            b"original-test-root-password",
        )?,
    )?;
    let configuration_file = online.join("backup-ca.json");
    host::private(
        &configuration_file,
        &serde_json::to_vec(&serde_json::json!({
            "crt":online.join("ca.pem"),"root":online.join("ca.pem")
        }))?,
    )?;
    let request = serde_json::to_value(backup::Request {
        operation_id: operation,
        directory: directory.clone(),
        installation_directory: material.directory.clone(),
        runtime_file: installed.runtime_file.clone(),
        administrator: administrator.clone(),
        authorities: vec![rss_mdm_pki_service::backup::Authority {
            purpose: rss_mdm_agent_wire::pki::Purpose::DaDevice,
            issuer: runtime.registration.providers[0].issuer.clone(),
            configuration_file,
            online_directory: online,
            offline_directory: offline.clone(),
            root_private_key_file: offline.join("root.pem"),
            root_password_file: offline.join("root-password"),
        }],
    })?;
    let mut connection = sqlx::PgConnection::connect_with(&administrator.options()?).await?;
    let original_snapshot =
        inventory_snapshot(&mut connection, runtime.installation.tenant).await?;
    let history = credential_history(&mut connection, &expected).await?;
    assert!(history.iter().any(
        |(d, k, state, _, _)| *d == expected.active.device.into_uuid()
            && *k == expected.active.credential
            && state == "active"
    ));
    assert!(history.iter().any(
        |(d, k, state, _, _)| *d == expected.revoked.device.into_uuid()
            && *k == expected.revoked.credential
            && state != "active"
    ));
    let old_vault_epoch = Uuid::new_v4();
    sqlx::query("INSERT INTO rss_da.vault_epochs(tenant_id,incarnation) VALUES($1,$2) ON CONFLICT(tenant_id) DO UPDATE SET incarnation=excluded.incarnation").bind(runtime.installation.tenant).bind(old_vault_epoch).execute(&mut connection).await?;
    // A missing member anywhere in the tenant prefix invalidates the entire capture.
    let missing:serde_json::Value=sqlx::query_scalar(
        "DELETE FROM rss_projection.receipts AS r WHERE (tenant_id,source_id,projection_id,generation,event_id)=
          (SELECT tenant_id,source_id,projection_id,generation,event_id FROM rss_projection.receipts
           WHERE tenant_id=$1 AND projection_id='da-inventory' ORDER BY event_id LIMIT 1) RETURNING to_jsonb(r)")
        .bind(runtime.installation.tenant).fetch_one(&mut connection).await?;
    connection.close().await?;
    anyhow::ensure!(matches!(
        Box::pin(backup::capture(serde_json::from_value(request.clone())?)).await,
        Err(rss_da_app::Error::Admission)
    ));
    let mut connection = sqlx::PgConnection::connect_with(&administrator.options()?).await?;
    sqlx::query("INSERT INTO rss_projection.receipts SELECT * FROM jsonb_populate_record(null::rss_projection.receipts,$1)")
        .bind(&missing).execute(&mut connection).await?;
    sqlx::query("UPDATE rss_projection.receipts SET fingerprint=set_byte(fingerprint,0,get_byte(fingerprint,0)#1) WHERE tenant_id=$1 AND event_id=$2")
        .bind(runtime.installation.tenant).bind(missing["event_id"].as_str().unwrap()).execute(&mut connection).await?;
    connection.close().await?;
    anyhow::ensure!(matches!(
        Box::pin(backup::capture(serde_json::from_value(request.clone())?)).await,
        Err(rss_da_app::Error::Admission)
    ));
    let mut connection = sqlx::PgConnection::connect_with(&administrator.options()?).await?;
    sqlx::query("UPDATE rss_projection.receipts SET fingerprint=(jsonb_populate_record(null::rss_projection.receipts,$3)).fingerprint WHERE tenant_id=$1 AND event_id=$2")
        .bind(runtime.installation.tenant).bind(missing["event_id"].as_str().unwrap()).bind(&missing).execute(&mut connection).await?;
    connection.close().await?;
    Box::pin(backup::capture(serde_json::from_value(request.clone())?))
        .await
        .context("capture cold baseline")?;
    // Reconstruct a crash after Complete, before the final local cleanup.
    Journal::open(&material.directory)?.save("backup-operation.json", &Some(operation))?;
    Box::pin(backup::capture(serde_json::from_value(request.clone())?))
        .await
        .context("reenter completed capture")?;
    assert_eq!(
        Journal::open(&material.directory)?.load::<Option<Uuid>>("backup-operation.json")?,
        Some(None)
    );
    let progress: serde_json::Value = Journal::open(&directory)?
        .load("backup-progress.json")?
        .unwrap();
    let manifest = progress["digest"].as_str().unwrap().to_owned();

    let resume_page = Box::pin(super::retention::verify(
        inputs,
        &administrator,
        &runtime,
        &expected,
        operation,
        &manifest,
    ))
    .await?;
    let mut connection = sqlx::PgConnection::connect_with(&administrator.options()?).await?;
    let snapshot = inventory_snapshot(&mut connection, runtime.installation.tenant).await?;
    anyhow::ensure!(snapshot == original_snapshot);
    let journal_sql = "SELECT expired_through,(SELECT count(*) FROM rss_observation.batches b WHERE b.tenant_id=j.tenant_id AND raw IS NULL) FROM rss_observation.journals j WHERE tenant_id=$1";
    let journal: (i64, i64) = sqlx::query_as(journal_sql)
        .bind(runtime.installation.tenant)
        .fetch_one(&mut connection)
        .await?;
    anyhow::ensure!(journal.0 > 0 && journal.1 > 0);
    connection.close().await?;
    // Restore the post-release archive, including the journal floor and the full dedup set.
    let operation = Uuid::new_v4();
    let directory = inputs.directory.join(format!("da-backup-{operation}"));
    let mut post_release = request;
    post_release["operation_id"] = serde_json::json!(operation);
    post_release["directory"] = serde_json::json!(&directory);
    Box::pin(backup::capture(serde_json::from_value(post_release)?))
        .await
        .context("capture post-release baseline")?;
    let progress: serde_json::Value = Journal::open(&directory)?
        .load("backup-progress.json")?
        .unwrap();
    let manifest = progress["digest"].as_str().unwrap().to_owned();

    // This database is the runner-owned, isolated fixture. Preserve all original material.
    let mut cluster =
        sqlx::PgConnection::connect_with(&administrator.options()?.database("postgres")).await?;
    for statement in [
        "SELECT format('DROP DATABASE %I', $1::text)",
        "SELECT format('CREATE DATABASE %I', $1::text)",
    ] {
        let sql: String = sqlx::query_scalar(statement)
            .bind(&administrator.name)
            .fetch_one(&mut cluster)
            .await?;
        // PostgreSQL format %I quotes the isolated database identifier.
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&mut cluster)
            .await?;
    }
    cluster.close().await?;
    let password = std::fs::read(&installed.accounts[0].password_file)?;
    let verification_password = inputs
        .directory
        .join(format!("da-restore-password-{operation}"));
    host::private(&verification_password, b"wrong-original-test-password")?;
    let mut accounts = installed.accounts;
    for account in &mut accounts {
        account.password_file = verification_password.clone();
    }
    let restore = serde_json::to_value(backup::Restore {
        operation_id: Uuid::new_v4(),
        directory,
        backup_manifest_sha256: manifest,
        administrator: administrator.clone(),
        accounts,
    })?;
    assert!(
        Box::pin(backup::restore(serde_json::from_value(restore.clone())?))
            .await
            .is_err()
    );
    let mut connection = sqlx::PgConnection::connect_with(&administrator.options()?).await?;
    let stage: (bool, bool) =
        sqlx::query_as("SELECT baseline_verified,complete FROM public.da_restore_operation")
            .fetch_one(&mut connection)
            .await?;
    assert_eq!(
        stage,
        (true, false),
        "failure occurs after the restored baseline was verified"
    );
    let carried: i64 = sqlx::query_scalar("SELECT count(*) FROM rss_da.report_reclaim_approvals")
        .fetch_one(&mut connection)
        .await?;
    assert_eq!(
        carried, 0,
        "writer approvals belong only to the source installation's live transactions"
    );
    let grant: String = sqlx::query_scalar(
        "SELECT format('GRANT CONNECT ON DATABASE %I TO %I,da_observation_maintenance',current_database(),$1::text)",
    )
    .bind(&runtime.database.user).fetch_one(&mut connection)
    .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(grant))
        .execute(&mut connection)
        .await?;
    connection.close().await?;
    assert!(
        matches!(
            rss_da_app::maintenance::diagnose(config::load(&installed.runtime_file)?).await,
            Err(rss_da_app::Error::Admission)
        ),
        "even an open CONNECT cannot admit an incomplete restore"
    );
    anyhow::ensure!(matches!(
        rss_da_app::reclaim::page(serde_json::from_value(resume_page.clone())?).await,
        Err(rss_da_app::Error::Admission)
    ));
    let mut other = restore.clone();
    other["operation_id"] = serde_json::json!(Uuid::new_v4());
    assert!(
        Box::pin(backup::restore(serde_json::from_value(other)?))
            .await
            .is_err()
    );
    host::private(&verification_password, &password)?;
    let mut operator = sqlx::PgConnection::connect_with(&administrator.options()?).await?;
    sqlx::query(
        "REVOKE UPDATE(delivery_pending) ON rss_da.report_history FROM da_report_projection",
    )
    .execute(&mut operator)
    .await?;
    operator.close().await?;
    assert!(
        Box::pin(backup::restore(serde_json::from_value(restore.clone())?))
            .await
            .is_err()
    );
    let mut operator = sqlx::PgConnection::connect_with(&administrator.options()?).await?;
    let fenced:bool=sqlx::query_scalar("SELECT NOT has_database_privilege($1::text,current_database(),'CONNECT') AND NOT has_database_privilege($2::text,current_database(),'CONNECT')").bind(&runtime.inventory_database.user).bind(&runtime.database.user).fetch_one(&mut operator).await?;
    assert!(
        fenced,
        "restore must reapply CONNECT fencing after Inventory fails admission"
    );
    sqlx::query("GRANT UPDATE(delivery_pending) ON rss_da.report_history TO da_report_projection")
        .execute(&mut operator)
        .await?;
    sqlx::query("REVOKE SELECT ON rss_da.inventory_assets FROM da_identity_runtime")
        .execute(&mut operator)
        .await?;
    operator.close().await?;
    anyhow::ensure!(matches!(
        Box::pin(backup::restore(serde_json::from_value(restore.clone())?)).await,
        Err(rss_da_app::Error::AdmissionAt(
            "Identity runtime permissions"
        ))
    ));
    let mut operator = sqlx::PgConnection::connect_with(&administrator.options()?).await?;
    let fenced:bool=sqlx::query_scalar("SELECT NOT complete AND NOT has_database_privilege($1::text,current_database(),'CONNECT') FROM public.da_restore_operation")
        .bind(&runtime.identity_database.user).fetch_one(&mut operator).await?;
    assert!(fenced);
    sqlx::query("GRANT SELECT ON rss_da.inventory_assets TO da_identity_runtime")
        .execute(&mut operator)
        .await?;
    operator.close().await?;
    let held = Journal::open(&material.directory)?;
    anyhow::ensure!(matches!(
        Box::pin(backup::restore(serde_json::from_value(restore.clone())?)).await,
        Err(rss_da_app::Error::Storage)
    ));
    let mut operator = sqlx::PgConnection::connect_with(&administrator.options()?).await?;
    let closed: bool = sqlx::query_scalar("SELECT NOT complete AND NOT EXISTS(
        SELECT FROM unnest($1::text[]) login WHERE has_database_privilege(login,current_database(),'CONNECT'))
        FROM public.da_restore_operation")
        .bind([&runtime.database.user,&runtime.identity_database.user,&runtime.inventory_database.user].map(String::as_str).as_slice())
        .fetch_one(&mut operator).await?;
    assert!(
        closed,
        "a busy installation journal must keep the restore incomplete and fenced"
    );
    operator.close().await?;
    drop(held);
    Box::pin(backup::restore(serde_json::from_value(restore.clone())?))
        .await
        .context("resume verified restore")?;
    Box::pin(backup::restore(serde_json::from_value(restore)?))
        .await
        .context("reenter completed restore")?;
    let mut connection = sqlx::PgConnection::connect_with(&administrator.options()?).await?;
    assert_eq!(
        inventory_snapshot(&mut connection, runtime.installation.tenant).await?,
        snapshot
    );
    assert_eq!(
        sqlx::query_as::<_, (i64, i64)>(journal_sql)
            .bind(runtime.installation.tenant)
            .fetch_one(&mut connection)
            .await?,
        journal
    );
    let resumed = rss_da_app::reclaim::page(serde_json::from_value(resume_page.clone())?).await?;
    assert_eq!(resumed["page"], 2);
    assert_eq!(
        rss_da_app::reclaim::page(serde_json::from_value(resume_page)?).await?,
        resumed
    );
    let new_epoch: Uuid =
        sqlx::query_scalar("SELECT incarnation FROM rss_da.vault_epochs WHERE tenant_id=$1")
            .bind(runtime.installation.tenant)
            .fetch_one(&mut connection)
            .await?;
    assert_ne!(
        old_vault_epoch, new_epoch,
        "cold restore must not resurrect the backup's sync authority"
    );
    assert_eq!(
        credential_history(&mut connection, &expected).await?,
        history
    );
    connection.close().await?;
    Box::pin(rss_da_app::maintenance::diagnose(config::load(
        &installed.runtime_file,
    )?))
    .await?;
    let config = config::load(&installed.runtime_file)?;
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let running = tokio::spawn(rss_da_app::host::serve(config, async move {
        stopped.await.map_err(std::io::Error::other)
    }));
    let result = restored_http(material, &expected, &administrator).await;
    let _ = stop.send(());
    tokio::time::timeout(Duration::from_secs(50), running).await???;
    result
}
async fn credential_history(
    c: &mut sqlx::PgConnection,
    expected: &Expected,
) -> Result<Vec<(Uuid, Uuid, String, Uuid, String)>> {
    Ok(sqlx::query_as("SELECT c.device,c.id,c.state,d.epoch,d.state FROM rss_da.credentials c JOIN rss_da.devices d ON (d.tenant_id,d.id)=(c.tenant_id,c.device) WHERE c.tenant_id=$1 AND c.device=ANY($2) ORDER BY c.device,c.id")
        .bind(expected.active.tenant).bind(vec![expected.active.device.into_uuid(),expected.revoked.device.into_uuid()]).fetch_all(c).await?)
}
async fn restored_http(
    m: &material::Material,
    e: &Expected,
    administrator: &config::Database,
) -> Result<()> {
    let client = m.client(None)?;
    let tenant = e.active.tenant;
    let url = format!(
        "{}/api/v1/identity/tenants/{tenant}/login",
        e.management_origin
    );
    let response=tokio::time::timeout(Duration::from_secs(30),async {
        loop {
            match client.post(&url).header("origin",&e.management_origin).header("x-identity-request","1")
                .json(&serde_json::json!({"login":format!("da-{}",e.pending.principal),"password":"foundation-only-valid-password"})).send().await {
                Ok(response)=>break response.error_for_status(),
                Err(error) if error.is_connect()=>tokio::time::sleep(Duration::from_millis(100)).await,
                Err(error)=>break Err(error),
            }
        }
    }).await??;
    let cookie = response.headers()["set-cookie"]
        .to_str()?
        .split(';')
        .next()
        .unwrap();
    let status: rss_mdm_recovery_credentials::tasks::device::Status = material::success(
        client
            .get(format!(
                "{}/api/v1/tenants/{tenant}/devices/{}/device-access/credential-operations/{}",
                e.management_origin, e.active.device, e.pending.request.operation_id
            ))
            .header("cookie", cookie)
            .send()
            .await?,
    )
    .await?;
    assert_eq!(
        status.state,
        rss_mdm_recovery_credentials::tasks::device::State::PendingApplication
    );
    assert_eq!(status.request, e.pending.request);
    assert_eq!(status.receipt.as_ref(), Some(&e.pending.receipt));
    // The original device was offline throughout revocation. Its first read uses a
    // fresh TLS connection after the host and database have both restarted.
    let url = format!("{}/registrations/revocation", e.device_base);
    for _ in 0..2 {
        let receipt: da::RevocationReceipt =
            material::success(e.revoked_peer.get(&url).send().await?).await?;
        assert_eq!(receipt, e.revocation);
    }
    let path = format!("{}/credential-operations/next", e.device_base);
    assert_eq!(e.revoked_peer.post(&path).send().await?.status(), 401);
    assert_eq!(e.superseded_peer.post(&path).send().await?.status(), 401);
    let current: rss_mdm_agent_wire::runtime::CredentialTaskSpec =
        material::success(e.active_peer.post(&path).send().await?).await?;
    assert_eq!(current.task_id, e.pending.request.operation_id);
    // The same leaf and durable receipt cannot authorize delivery from a stale host.
    let mut operator = sqlx::PgConnection::connect_with(&administrator.options()?).await?;
    let mut report:da::StatusReport=serde_json::from_value(sqlx::query_scalar::<_,serde_json::Value>(
        "SELECT document FROM rss_da.report_heads WHERE tenant_id=$1 AND device=$2 AND kind='status'").bind(tenant).bind(e.revoked.device.into_uuid()).fetch_one(&mut operator).await?)?;
    report.identity.device_id = e.active.device;
    report.sequence=sqlx::query_scalar("SELECT coalesce(max((receipt->>'sequence')::bigint),0)+1 FROM rss_da.report_heads WHERE tenant_id=$1 AND device=$2 AND kind='status'")
        .bind(tenant).bind(e.active.device.into_uuid()).fetch_one(&mut operator).await?;
    sqlx::query("DELETE FROM rss_da.report_budget WHERE tenant_id=$1")
        .bind(tenant)
        .execute(&mut operator)
        .await?;
    let _: serde_json::Value = material::success(
        e.active_peer
            .post(format!("{}/status-reports", e.device_base))
            .json(&report)
            .send()
            .await?,
    )
    .await?;
    tokio::time::timeout(Duration::from_secs(25),async {
        loop {
            let projected:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM rss_da.inventory_assets WHERE tenant_id=$1 AND device=$2 AND kind='status' AND sequence=$3)")
                .bind(tenant).bind(e.active.device.into_uuid()).bind(report.sequence).fetch_one(&mut operator).await?;
            if projected {return Ok::<_,sqlx::Error>(())}
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await??;
    assert_eq!(sqlx::query("UPDATE rss_transactional_messaging.tenant_epoch SET epoch=epoch+1 WHERE tenant_id=$1 AND epoch=1")
        .bind(tenant).execute(&mut operator).await?.rows_affected(), 1);
    assert_eq!(e.revoked_peer.get(&url).send().await?.status(), 409);
    Ok(())
}
