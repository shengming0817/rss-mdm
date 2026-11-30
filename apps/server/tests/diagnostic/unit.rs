use super::*;
#[test]
fn operator_unknown_commit_preserves_safe_recovery_class() {
    assert!(
        ProcessError::at(
            "authorization.initialize",
            Error::Policy(rss_mdm_policy_service::Error::RollbackFailed)
        )
        .to_string()
        .contains("rollback_unconfirmed; retry_same_operation")
    );
    assert!(
        ProcessError::at(
            "authorization.initialize",
            Error::Policy(rss_mdm_policy_service::Error::CommitUnknown)
        )
        .to_string()
        .contains("retry_same_operation")
    );
    assert_eq!(
        ProcessError::at(
            "authorization.initialize",
            Error::Policy(rss_mdm_policy_service::Error::Conflict)
        )
        .to_string(),
        "authorization.initialize: owner=policy Conflict"
    );
    assert_eq!(
        ProcessError::at(
            "authorization.initialize",
            Error::Policy(rss_mdm_policy_service::Error::Malformed)
        )
        .to_string(),
        "authorization.initialize: owner=policy Malformed"
    );
}

#[test]
fn actual_owner_diagnostics_retain_closed_failure_categories() {
    for (error, expected) in [
        (
            Error::Webhook(rss_mdm_webhook_service::Error::Storage),
            "Database",
        ),
        (
            Error::Webhook(rss_mdm_webhook_service::Error::Invalid),
            "malformed_input",
        ),
        (
            Error::Webhook(rss_mdm_webhook_service::Error::CommitUnknown),
            "commit_unknown; retry_same_operation",
        ),
        (
            Error::Webhook(rss_mdm_webhook_service::Error::RollbackFailed),
            "rollback_unconfirmed; retry_same_operation",
        ),
        (
            Error::Webhook(rss_mdm_webhook_service::Error::Audit(
                rss_mdm_audit_integration::ErrorClass::AuditIntegrity,
            )),
            "AuditIntegrity",
        ),
        (
            Error::Webhook(rss_mdm_webhook_service::Error::Audit(
                rss_mdm_audit_integration::ErrorClass::RequestDeadline,
            )),
            "RequestDeadline",
        ),
        (
            Error::Policy(rss_mdm_policy_service::Error::CommitUnknown),
            "commit_unknown; retry_same_operation",
        ),
        (
            Error::Policy(rss_mdm_policy_service::Error::RollbackFailed),
            "rollback_unconfirmed; retry_same_operation",
        ),
        (
            Error::Policy(rss_mdm_policy_service::Error::Unavailable(
                rss_mdm_policy_service::Failure::PolicyAdmission,
            )),
            "Policy(PolicyAdmission)",
        ),
        (
            Error::Resource(rss_mdm_resource_service::Error::Unavailable(
                rss_mdm_resource_service::Failure::ResourceAdmission,
            )),
            "Resource(ResourceAdmission)",
        ),
        (
            Error::Content(rss_mdm_content_service::Error::Configuration),
            "Content(Configuration)",
        ),
        (
            Error::Content(rss_mdm_content_service::Error::Storage),
            "Content(Storage)",
        ),
        (
            Error::Content(rss_mdm_content_service::Error::Invariant),
            "Content(Invariant)",
        ),
        (
            Error::Authorization(rss_mdm_authorization_service::Error::Conflict),
            "Conflict",
        ),
        (
            Error::Authorization(rss_mdm_authorization_service::Error::Unauthorized),
            "Unauthorized",
        ),
        (
            Error::Authorization(rss_mdm_authorization_service::Error::Deadline),
            "Deadline",
        ),
        (
            Error::Execution(rss_mdm_device_service::control::Error::Unavailable(
                rss_mdm_device_service::control::Failure::NativeInputIntegrity,
            )),
            "ExecutionDependency(NativeInputIntegrity)",
        ),
    ] {
        assert!(
            ProcessError::at("owner.test", error)
                .to_string()
                .contains(expected)
        );
    }
}

#[test]
fn production_sink_admits_closed_relay_events_with_distinct_message_coordinates() {
    use rss_mdm_recovery_observation::{Observations, RelayAttempt};
    use rss_reconcile::{ErrorKind, Scope};
    use rss_transactional_messaging::{
        fence::*, message::*, outbox::*, transaction::LocalTxAttempt as A,
    };
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::layer::SubscriberExt;
    #[derive(Clone)]
    struct Writer(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let output = Writer(Arc::default());
    let sink = output.clone();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_subscriber::filter::filter_fn(product_event))
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .without_time()
                .with_current_span(false)
                .with_span_list(false)
                .with_writer(move || sink.clone()),
        );
    tracing::subscriber::with_default(subscriber, || {
        let tenant =
            rss_request_context::TenantId::parse("00000000-0000-0000-0000-000000000001").unwrap();
        let binding = ExecutionBinding::new(
            StorageIdentity::new([1; 16], [2; 16]).unwrap(),
            tenant,
            Epoch::new(1).unwrap(),
        );
        let scope = Scope::new(tenant, "diagnostic-owner").unwrap();
        let mut state = Observations::<()>::default();
        for byte in [7, 9] {
            let message = OutboxMessage {
                binding,
                domain: MessagingDomain::parse("jobs").unwrap(),
                id: MessageId::parse(&format!("job-{byte}")).unwrap(),
                fingerprint: MessageFingerprint::from_bytes([byte; 32]),
                partition: Some(PartitionIdentity::new(
                    tenant,
                    MessagingDomain::parse("jobs").unwrap(),
                    PartitionKey::parse("private-partition-value").unwrap(),
                )),
            };
            let mark = state.relay_mark();
            state.relay_attempt(
                &scope,
                &message,
                mark,
                RelayAttempt {
                    business: A::commit_unknown(ErrorKind::Transient),
                    settlement: None,
                    recovery: None,
                },
                None,
            );
        }
        rss_mdm_recovery_observation::discovery_failed("webhook", true);
        let mark = state.relay_mark();
        state.relay_runtime(
            &scope,
            binding,
            mark,
            rss_transactional_messaging::error::MessagingError::new(
                rss_transactional_messaging::error::MessagingErrorKind::Transient,
                std::io::Error::other("secret-provider-detail"),
            )
            .into(),
        );
        tracing::error!(target: "sqlx::query", "secret query payload");
    });
    let text = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    assert!(!text.contains("secret") && !text.contains("private-partition-value"));
    let events: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events.len(), 4);
    for (event, byte) in events[..2].iter().zip(["07", "09"]) {
        assert_eq!(event["fields"]["status"], "commit_unknown");
        assert_eq!(event["fields"]["cause"], "Transient");
        assert_eq!(event["fields"]["fingerprint"], byte.repeat(32));
    }
    assert_eq!(events[2]["fields"]["cause"], "permission_denied");
    assert_eq!(events[3]["fields"]["event"], "mdm_relay_failure");
}
