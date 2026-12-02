use super::*;

#[test]
fn report_version_is_classified_after_json_and_before_v1_fields() {
    use wire::ErrorCode::{MalformedRequest, UnsupportedWire};
    let cases: &[(&[u8], wire::ErrorCode)] = &[
        (
            br#"{"reportId":"00000000-0000-0000-0000-000000000001"}"#,
            MalformedRequest,
        ),
        (br#"{"wireVersion":"1"}"#, MalformedRequest),
        (br#"{"wireVersion":1,"invalid":true}"#, MalformedRequest),
        (br#"{"wireVersion":256,"invalid":true}"#, UnsupportedWire),
        (b"{\"wireVersion\":256,\"body\":\"\xff\"}", MalformedRequest),
    ];
    for &(body, expected) in cases {
        assert!(matches!(parse_report(body), Err(AgentError::Wire(actual)) if actual == expected));
    }
}
