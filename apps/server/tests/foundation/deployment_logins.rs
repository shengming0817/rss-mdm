//! First-install credentials are exercised through the running host and its two local consumers.
use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "T2: ordinary installation and live local delivery with shared and partially shared credentials"]
async fn shared_and_partially_shared_logins() -> Result<()> {
    use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
    let diagnostics = tempfile::NamedTempFile::new()?;
    tracing_subscriber::registry()
        .with(tracing_subscriber::filter::filter_fn(|meta| {
            meta.target() == "rss_mdm_app::storage_diagnostic"
        }))
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(std::sync::Mutex::new(diagnostics.as_file().try_clone()?)),
        )
        .try_init()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    for (profile, logins) in [
        ("installation_shared", ["deployment_writer"; 4]),
        (
            "installation_partial",
            [
                "deployment_writer",
                "deployment_command",
                "deployment_receiver",
                "deployment_receiver",
            ],
        ),
    ] {
        let mut admin = Inputs::load()?.database(profile, "postgres");
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let installed = Box::pin(fresh(&root, &admin, logins))
            .await
            .context(profile)?;
        admin.name = "mdm_installation_proof".into();
        let operator = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect_with(admin.options()?)
            .await?;
        sqlx::raw_sql("CREATE SCHEMA deployment_reports; CREATE TABLE deployment_reports.totals(day date, total bigint);
            GRANT USAGE ON SCHEMA deployment_reports TO deployment_writer;
            GRANT SELECT,INSERT ON deployment_reports.totals TO deployment_writer").execute(&operator).await?;
        let runtime = maintenance::desired(&root, installed.first.host_id)?;
        let partial = profile == "installation_partial";
        if partial {
            sqlx::query("ALTER ROLE deployment_receiver BYPASSRLS")
                .execute(&operator)
                .await?;
            let rejected = Box::pin(maintenance::Running::open(&runtime))
                .await
                .err()
                .context("projection accepted inactive tenant RLS")?;
            ensure!(
                format!("{rejected:#}").contains("startup.scope_group_delivery"),
                "{rejected:#}"
            );
            sqlx::query("ALTER ROLE deployment_receiver NOBYPASSRLS")
                .execute(&operator)
                .await?;
        }
        let running = Box::pin(maintenance::Running::open(&runtime))
            .await
            .context(profile)?;
        let tenant = installed.first.tenant_id;
        let mut business = Browser::new(installed.address)?;
        business
            .login(&tenant.to_string(), "administrator", FIRST_PASSWORD)
            .await?;
        exercise(
            &mut business,
            tenant,
            &operator,
            partial.then_some(diagnostics.path()),
        )
        .await
        .context(profile)?;
        let config = serde_json::from_value(runtime)?;
        verify_command(&config, tenant).await?;
        if !partial {
            assert_deployment_function_grants(&operator).await?;
            sqlx::query("GRANT mdm_access TO deployment_writer")
                .execute(&operator)
                .await?;
            assert_browser_grant(&config.command_database, tenant, true).await?;
            sqlx::query("REVOKE mdm_access FROM deployment_writer")
                .execute(&operator)
                .await?;
        }
        running.close().await?;
        operator.close().await;
    }
    Ok(())
}

pub(super) async fn supply_shared_password(
    root: &Path,
    installation_input: &mut Value,
) -> Result<()> {
    use crate::installation::install::install;
    let scope_password = root.join("scope-input");
    let asset_password = root.join("asset-input");
    installation_input["database"]["scope_group"]["password_file"] = json!(scope_password);
    installation_input["database"]["asset_input"]["password_file"] = json!(asset_password);
    for bad in [
        "short",
        "md50123456789abcdef0123456789abcdef",
        "SCRAM-SHA-256$4096:YWJj$YWJj:YWJj",
    ] {
        private(&scope_password, bad)?;
        private(&asset_password, bad)?;
        ensure!(matches!(
            Box::pin(install(serde_json::from_value(installation_input.clone())?)).await,
            Err(crate::installation::Error::Input)
        ));
        ensure!(!root.join("installation/installation.json").exists());
    }
    private(&scope_password, "Valid-terminal-role-password")?;
    private(&asset_password, "Conflicting-terminal-role-password")?;
    ensure!(matches!(
        Box::pin(install(serde_json::from_value(installation_input.clone())?)).await,
        Err(crate::installation::Error::Conflict)
    ));
    private(&asset_password, "Valid-terminal-role-password")?;
    Ok(())
}

pub(super) async fn verify_credentials(runtime: &Value, logins: [&str; 4]) -> Result<()> {
    use sqlx::Connection;
    let config: crate::config::Config = serde_json::from_value(runtime.clone())?;
    let resources = [
        &config.business_databases.inventory,
        &config.command_database,
        &config.scope_group_database,
        &config.asset_input_database,
    ];
    let grants = [
        "mdm_inventory_runtime",
        "mdm_command_runtime",
        "mdm_scope_group_consumer",
        "mdm_asset_ingress_consumer",
    ];
    for (slot, db) in resources.iter().enumerate() {
        ensure!(
            db.user == logins[slot],
            "installed login for {}",
            grants[slot]
        );
        let mut c = sqlx::PgConnection::connect_with(&db.options()?).await?;
        let (user, isolation, capabilities): (String, String, Vec<bool>) = sqlx::query_as(
            "SELECT session_user::text, current_setting('transaction_isolation'), ARRAY(SELECT pg_has_role(current_user, role, 'USAGE') FROM unnest($1::text[]) role)")
            .bind(grants.as_slice()).fetch_one(&mut c).await?;
        ensure!(user == db.user && isolation == "read committed");
        let private_connect: bool = sqlx::query_scalar(
            "SELECT coalesce(bool_or(a.grantee=r.oid),false) AND NOT bool_or(a.grantee=0)
             FROM pg_database d CROSS JOIN LATERAL aclexplode(d.datacl) a
             JOIN pg_roles r ON r.rolname=current_user
             WHERE d.datname=current_database() AND a.privilege_type='CONNECT'",
        )
        .fetch_one(&mut c)
        .await?;
        ensure!(private_connect, "database CONNECT grant for {}", db.user);
        for (other, login) in logins.iter().enumerate() {
            ensure!(
                capabilities[other] == (*login == db.user),
                "default grants for {}",
                grants[slot]
            );
            ensure!(
                (db.password_file == resources[other].password_file) == (*login == db.user),
                "credential location for {}",
                grants[slot]
            );
        }
        c.close().await?;
    }
    Ok(())
}

pub(super) async fn verify_command(config: &crate::config::Config, tenant: Uuid) -> Result<()> {
    use rss_device_command::{BatchLimit, Coordinate, DeviceId, Scope, Store};
    use rss_transactional_messaging::policy::OperationDeadline;
    let db = &config.command_database;
    let open = || {
        crate::identity::open_runtime(
            db,
            &config.storage_binding.target,
            &config.storage_binding.lineage,
            1,
        )
    };
    let runtime = open().await?;
    let other = open().await?;
    let tenant_id = rss_request_context::TenantId::parse(&tenant.to_string())?;
    let scope = Scope::new(tenant_id, DeviceId::parse(&Uuid::new_v4().to_string())?);
    let coordinate = Coordinate::new(1, 1)?;
    let binding = config.storage_binding.execution(tenant_id)?;
    let same = runtime.clone();
    let distinct = other.clone();
    runtime
        .local_tx(
            binding,
            OperationDeadline::from_remaining(Duration::from_secs(8)),
            move |tx| {
                Box::pin(async move {
                    assert!(
                        distinct.validate_transaction(tx).is_err(),
                        "another pool using the same login accepted this transaction"
                    );
                    let store = crate::assembly::host_storage::bind_command_in(
                        same,
                        tx,
                        rss_device_command_postgres::CommandClock::Postgres,
                        BatchLimit::default(),
                        rss_mdm_device_service::control::messaging_domain(),
                    )
                    .await?;
                    store.initialize(tx, scope, coordinate).await?;
                    store.initialize(tx, scope, coordinate).await
                })
            },
        )
        .await
        .fold(Ok, Err, Err, Err, Err, Err)?;
    runtime.close().await;
    other.close().await;
    assert_browser_grant(db, tenant, false).await
}

async fn assert_deployment_function_grants(operator: &sqlx::PgPool) -> Result<()> {
    for statement in [
        "GRANT EXECUTE ON FUNCTION mdm_planning.configuration_windows_pending_operations(uuid,uuid) TO mdm_resource_runtime",
        "GRANT EXECUTE ON FUNCTION mdm_recovery_tasks.native_status(uuid) TO PUBLIC",
        "GRANT EXECUTE ON FUNCTION mdm_registration_tasks.save_retired_run(uuid,uuid,jsonb,jsonb) TO mdm_access WITH GRANT OPTION",
        "REVOKE EXECUTE ON FUNCTION mdm_planning.configuration_device_key(uuid) FROM mdm_policy_runtime",
    ] {
        let mut tx = operator.begin().await?;
        sqlx::query(statement).execute(&mut *tx).await?;
        let rejected = crate::migration::verify_projection_grants(&mut tx)
            .await
            .unwrap_err();
        ensure!(
            matches!(rejected, sqlx::Error::Protocol(_)),
            "unexpected deployment error {rejected}"
        );
        tx.rollback().await?;
    }
    let mut tx = operator.begin().await?;
    sqlx::raw_sql("GRANT mdm_policy_runtime TO deployment_writer;
        GRANT EXECUTE ON FUNCTION mdm_planning.configuration_windows_pending_operations(uuid,uuid) TO deployment_writer")
        .execute(&mut *tx).await?;
    crate::migration::verify_projection_grants(&mut tx).await?;
    tx.rollback().await?;
    Ok(())
}

async fn assert_browser_grant(
    db: &crate::config::Database,
    tenant: Uuid,
    allowed: bool,
) -> Result<()> {
    use sqlx::Connection;
    let mut c = sqlx::PgConnection::connect_with(&db.options()?).await?;
    let mut tx = c.begin().await?;
    sqlx::query(
        "SELECT set_config('rss.tenant_id',$1,true),set_config('rss.execution_epoch','1',true)",
    )
    .bind(tenant.to_string())
    .execute(&mut *tx)
    .await?;
    let inserted = sqlx::query("INSERT INTO mdm_access.certificate_grants(tenant_id,id,operation_id,source,device,platform,spki,secret_digest,request_digest,state,expires_at)
        VALUES ($1,$2,$3,'browser',$4,'windows',repeat('a',64),repeat('b',64),repeat('c',64),'pending',now()+interval '1 day')")
        .bind(tenant).bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(Uuid::new_v4()).execute(&mut *tx).await;
    if allowed {
        ensure!(
            inserted?.rows_affected() == 1,
            "shared login with Registration INSERT"
        );
    } else {
        let error = inserted.expect_err("command-only login selected a non-native grant source");
        ensure!(
            error.as_database_error().and_then(|e| e.code()).as_deref() == Some("42501"),
            "{error}"
        );
    }
    tx.rollback().await?;
    Ok(())
}

pub(super) async fn exercise(
    business: &mut Browser,
    tenant: Uuid,
    operator: &sqlx::PgPool,
    denied_log: Option<&Path>,
) -> Result<()> {
    use rss_mdm_inventory::{FieldDefinition, FieldKey, Platform, Sensitivity, Source, ValueType};
    let group = Uuid::new_v4();
    let operation = Uuid::new_v4();
    let path = format!("/api/v1/tenants/{tenant}/groups/{group}");
    let change = json!({"operationId":operation,"expectedRevision":0,"input":{"action":"create",
        "presentation":{"name":"Installed group","description":""},"criteria":null,"assetContext":"endpoint"}});
    if denied_log.is_some() {
        sqlx::query("REVOKE INSERT ON mdm_scope.group_changes FROM mdm_scope_group_consumer")
            .execute(operator)
            .await?;
    }
    for _ in 0..2 {
        // Fresh-tenant initialization can still hold the group graph lock after readiness.
        let (status, receipt) = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let response = business
                    .call(Method::POST, &path, Some(change.clone()), Some(operation))
                    .await?;
                if response.0 != 503 {
                    return Ok::<_, anyhow::Error>(response);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .context("group mutation remained unavailable")??;
        ensure!(
            (200..300).contains(&status),
            "group mutation: {status} {receipt}"
        );
    }
    if let Some(log) = denied_log {
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let logged = std::fs::read_to_string(log)?
                    .lines()
                    .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                    .any(|event| {
                        let f = &event["fields"];
                        f["worker"] == "scope-group-delivery"
                            && f["stage"] == "effect"
                            && f["reason"] == "permission_denied"
                            && f["tenant"] == tenant.to_string()
                    });
                if logged {
                    return Ok::<_, anyhow::Error>(());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .context("classified scope effect permission denial")??;
        let pending: bool = sqlx::query_scalar("SELECT o.status <> 'published' AND NOT EXISTS (
            SELECT FROM rss_transactional_messaging.inbox i WHERE i.tenant_id=o.tenant_id
            AND i.message_id=o.message_id AND i.consumer_group='mdm-scope-group-changes' AND i.disposition='succeeded')
            FROM rss_transactional_messaging.outbox o WHERE o.tenant_id=$1 AND o.domain='mdm-group' AND o.message_id=$2")
            .bind(tenant).bind(format!("group.changed.v1:{operation}")).fetch_one(operator).await?;
        ensure!(pending, "denied effect settled the group change");
        sqlx::query("GRANT INSERT ON mdm_scope.group_changes TO mdm_scope_group_consumer")
            .execute(operator)
            .await?;
    }
    let key = "custom.installation.ready";
    let field = FieldDefinition {
        key: FieldKey::parse(key)?,
        version: 1,
        value_type: ValueType::Boolean,
        nullable: false,
        manual: false,
        sources: [(Source::MdmWindows, 0)].into(),
        platforms: [Platform::Windows].into(),
        sensitivity: Sensitivity::Standard,
        unit: None,
        searchable: true,
        item_key: None,
        time_series: None,
    };
    let id = Uuid::new_v4();
    let (status, receipt) = business.call(Method::PUT, &format!("/api/v1/tenants/{tenant}/asset-fields/{key}"),
        Some(json!({"operationId":id,"expectedRevision":0,"input":{"action":"put","definition":field}})),Some(id)).await?;
    ensure!(
        (200..300).contains(&status),
        "field mutation: {status} {receipt}"
    );
    tokio::time::timeout(Duration::from_secs(60),async {
        loop {
            let confirmed: (i64,i64)=sqlx::query_as("SELECT count(*) FILTER (WHERE i.consumer_group='mdm-scope-group-changes'
                AND o.domain='mdm-group' AND o.message_id=$2 AND EXISTS(SELECT FROM mdm_scope.group_changes g WHERE g.tenant_id=o.tenant_id AND g.event_id=o.message_id AND g.group_id=$3)),
                count(*) FILTER (WHERE i.consumer_group='mdm-asset-inputs' AND o.domain='mdm-assets'
                AND EXISTS(SELECT FROM mdm.asset_changes a WHERE a.tenant_id=o.tenant_id AND a.kind='catalog' AND a.identity->>'fact'=$4
                AND o.message_id='asset.changed.v1:'||a.source_epoch::text||':'||a.revision::text))
                FROM rss_transactional_messaging.outbox o JOIN rss_transactional_messaging.inbox i USING(tenant_id,message_id)
                WHERE o.tenant_id=$1 AND o.status='published' AND i.disposition='succeeded' AND o.fingerprint=i.fingerprint")
                .bind(tenant).bind(format!("group.changed.v1:{operation}")).bind(group).bind(key).fetch_one(operator).await?;
            if confirmed == (1,1) { return Ok::<_,anyhow::Error>(()) }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }).await.context("matching group and asset delivery receipts")??;
    account_directory(business, tenant).await
}

async fn account_directory(business: &mut Browser, tenant: Uuid) -> Result<()> {
    let accounts = format!("/api/v1/identity/tenants/{tenant}/accounts");
    let (status, created) = business
        .call(
            Method::POST,
            &accounts,
            Some(json!({"login":"directory-reader","password":FIRST_PASSWORD})),
            None,
        )
        .await?;
    ensure!(status == 201, "create directory account: {created}");
    let (status, first) = business
        .call(Method::GET, &format!("{accounts}?limit=1"), None, None)
        .await?;
    ensure!(
        status == 200
            && first["accounts"]
                .as_array()
                .is_some_and(|rows| rows.len() == 1),
        "first page: {first}"
    );
    let cursor = first["nextCursor"].as_str().context("first page cursor")?;
    let (status, next) = business
        .call(
            Method::GET,
            &format!("{accounts}?limit=1&cursor={cursor}"),
            None,
            None,
        )
        .await?;
    ensure!(
        status == 200
            && next["accounts"]
                .as_array()
                .is_some_and(|rows| rows.len() == 1)
            && first["accounts"] != next["accounts"],
        "next page: {next}"
    );
    // An unlinked provider has no department snapshot for these local accounts.
    let provider = Uuid::new_v4();
    let projection = format!(
        "{accounts}?source={provider}&fields=principalId,departmentStatus,departmentSnapshot&limit=1"
    );
    let (status, department) = business.call(Method::GET, &projection, None, None).await?;
    let account = &department["accounts"][0];
    ensure!(
        status == 200
            && account["departmentStatus"] == "missing"
            && account.get("departmentSnapshot") == Some(&Value::Null),
        "department projection: {status} {department}"
    );
    let (status, available) = business
        .call(
            Method::GET,
            &format!("{projection}&filter=departmentStatus%3D%3Davailable"),
            None,
            None,
        )
        .await?;
    ensure!(
        status == 200 && available["accounts"] == json!([]),
        "department filter: {status} {available}"
    );
    let mut restricted = Browser::new(business.address)?;
    restricted
        .login(&tenant.to_string(), "directory-reader", FIRST_PASSWORD)
        .await?;
    let (status, denied) = restricted
        .call(Method::GET, &format!("{accounts}?limit=1"), None, None)
        .await?;
    ensure!(status == 403, "directory authorization: {status} {denied}");
    Ok(())
}
