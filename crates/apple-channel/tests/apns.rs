use super::*;
use crate::protocol_types::PushOutcome;

#[test]
fn apns_accepts_leaf_and_issuer_pem_chain() {
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        pkey::PKey,
        x509::{X509, X509NameBuilder},
    };
    use std::sync::Arc;

    const NOW: i64 = 1_800_000_000;
    const TOPIC: &str = "com.apple.mgmt.External.apns-test";
    struct Clock;
    impl rss_mdm_inventory_service::clock::Clock for Clock {
        fn unix_seconds(&self) -> Option<i64> {
            Some(NOW)
        }
    }
    let root_key =
        PKey::private_key_from_pem(include_bytes!("fixtures/runtime-root-key.pem")).unwrap();
    let leaf_key =
        PKey::private_key_from_pem(include_bytes!("fixtures/runtime-leaf-key.pem")).unwrap();
    let mut issuer = X509NameBuilder::new().unwrap();
    issuer
        .append_entry_by_text("CN", "APNs test issuer")
        .unwrap();
    let issuer = issuer.build();
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_text("UID", TOPIC).unwrap();
    let subject = subject.build();
    let certificate = |serial, name, public_key, expires| {
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        cert.set_subject_name(name).unwrap();
        cert.set_issuer_name(&issuer).unwrap();
        cert.set_pubkey(public_key).unwrap();
        cert.set_not_before(&Asn1Time::from_unix(NOW - 3600).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::from_unix(expires).unwrap())
            .unwrap();
        cert.sign(&root_key, MessageDigest::sha256()).unwrap();
        cert.build().to_pem().unwrap()
    };
    let mut chain = certificate(1, &subject, &leaf_key, NOW + 3600);
    chain.extend(certificate(2, &issuer, &root_key, NOW + 1800));
    let key = leaf_key.private_key_to_pem_pkcs8().unwrap();
    let push =
        Push::from_bytes(TOPIC.into(), &chain, &key, Arc::new(Clock)).expect("APNs TLS client");
    assert_eq!(push.expires, (NOW + 1800) as u64);
    // The verified path can include a trust anchor that is not in the PEM.
    let verified_until = (NOW + 900) as u64;
    let verified = Push::with_client(
        TOPIC.into(),
        &chain,
        &key,
        Arc::new(Clock),
        reqwest::Client::builder(),
        Some(verified_until),
    )
    .unwrap();
    assert_eq!(verified.expires, verified_until);
    assert!(Push::from_bytes("other-topic".into(), &chain, &key, Arc::new(Clock)).is_err());
}

#[test]
fn provider_reasons_choose_recovery_without_logging_arbitrary_text() {
    let id = Uuid::nil();
    let accepted = classify(id, 200, b"");
    assert_eq!(
        (
            accepted.id,
            accepted.status,
            accepted.outcome,
            accepted.reason
        ),
        (id, 200, PushOutcome::Accepted, None)
    );
    for (status, body, outcome, reason) in [
        (
            410,
            r#"{"reason":"Unregistered"}"#,
            PushOutcome::Unregistered,
            Reason::TokenInvalid,
        ),
        (
            429,
            r#"{"reason":"TooManyRequests"}"#,
            PushOutcome::Retryable,
            Reason::Throttled,
        ),
        (
            503,
            r#"{"reason":"ServiceUnavailable"}"#,
            PushOutcome::Retryable,
            Reason::Server,
        ),
        (
            400,
            r#"{"reason":"BadDeviceToken"}"#,
            PushOutcome::Unregistered,
            Reason::TokenInvalid,
        ),
        (
            400,
            r#"{"reason":"DeviceTokenNotForTopic"}"#,
            PushOutcome::Unregistered,
            Reason::TokenInvalid,
        ),
        (
            400,
            r#"{"reason":"IdleTimeout"}"#,
            PushOutcome::Retryable,
            Reason::IdleTimeout,
        ),
        (
            403,
            r#"{"reason":"BadCertificateEnvironment"}"#,
            PushOutcome::Rejected,
            Reason::Certificate,
        ),
        (
            400,
            r#"{"reason":"BadTopic"}"#,
            PushOutcome::Rejected,
            Reason::Topic,
        ),
        (
            413,
            r#"{"reason":"PayloadTooLarge"}"#,
            PushOutcome::Rejected,
            Reason::Payload,
        ),
        (
            400,
            r#"{"reason":"secret-provider-text"}"#,
            PushOutcome::Retryable,
            Reason::InvalidResponse,
        ),
        (
            400,
            "not json",
            PushOutcome::Retryable,
            Reason::InvalidResponse,
        ),
    ] {
        let receipt = classify(id, status, body.as_bytes());
        assert_eq!((receipt.outcome, receipt.reason), (outcome, Some(reason)));
    }
}
