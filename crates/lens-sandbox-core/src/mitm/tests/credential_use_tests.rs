use super::*;

fn header(credential_id: &str, placeholder: Option<&str>) -> CredentialInjection {
    CredentialInjection {
        credential_id: credential_id.into(),
        placeholder: placeholder.map(str::to_string),
        header: "Authorization".into(),
        value: format!("Bearer secret-of-{credential_id}"),
        body: None,
        rules: vec![],
    }
}

fn sent(event: &serde_json::Value) -> &serde_json::Value {
    &event["metadata"]["credential_ids"]
}

#[tokio::test]
async fn a_request_names_each_credential_it_carries_and_no_value() {
    let (headers, _, audits) = run_mitm_harness_with_placeholders(
        vec![
            header("GH_TOKEN", Some("LNSPLACE-gh")),
            header("UNUSED", Some("LNSPLACE-unused")),
        ],
        vec![uri_placeholder("__lens_cred:tg__", "123:ABC")],
        b"GET /bot__lens_cred:tg__/x HTTP/1.1\r\nHost: test.example.com\r\nAuthorization: Bearer LNSPLACE-gh\r\n\r\n",
        false,
    )
    .await;

    assert!(headers.contains("Bearer secret-of-GH_TOKEN"), "{headers}");
    assert_eq!(audits.len(), 1, "{audits:?}");
    assert_eq!(audits[0]["result"], "success");
    assert_eq!(sent(&audits[0]), &serde_json::json!(["GH_TOKEN", "uri"]));
    let line = audits[0].to_string();
    assert!(
        !line.contains("secret-of") && !line.contains("123:ABC"),
        "{line}"
    );
}

#[tokio::test]
async fn a_request_that_carries_no_placeholder_names_no_credential() {
    let (_, _, audits) = run_mitm_harness(
        vec![header("GH_TOKEN", Some("LNSPLACE-gh"))],
        b"GET / HTTP/1.1\r\nHost: test.example.com\r\nAuthorization: Bearer own-token\r\n\r\n",
        false,
    )
    .await;

    assert!(sent(&audits[0]).is_null(), "{audits:?}");
}

#[test]
fn a_header_set_without_a_placeholder_counts_as_sent_only_where_its_rules_cover_the_request() {
    let mut ruled = header("HUB", None);
    ruled.rules = serde_json::from_value(serde_json::json!([{"path": "/v2/**"}])).unwrap();
    let ids = |path: &str| {
        let head = format!("GET {path} HTTP/1.1\r\nHost: x");
        Vec::from_iter(credentials_sent(&head, std::slice::from_ref(&ruled), &[]))
    };

    assert_eq!(ids("/v2/a"), ["HUB"]);
    assert!(ids("/other").is_empty());
}

#[test]
fn a_fill_that_another_credential_replaces_is_not_named_unless_its_body_field_was_filled() {
    let mut filled = header("FILLED", Some("LNSPLACE-gh"));
    let set = header("SET", None);
    let ids = |filled: &CredentialInjection, content_type: &str| {
        let head = format!(
            "POST / HTTP/1.1\r\nHost: x\r\nContent-Type: {content_type}\r\n\
             Authorization: Bearer LNSPLACE-gh"
        );
        Vec::from_iter(credentials_sent(&head, &[filled.clone(), set.clone()], &[]))
    };
    let form = "application/x-www-form-urlencoded";

    assert_eq!(ids(&filled, form), ["SET"]);
    filled.body = Some(crate::body_field::BodyField {
        field: "token".into(),
        value: "secret".into(),
    });
    assert_eq!(ids(&filled, form), ["FILLED", "SET"]);
    assert_eq!(ids(&filled, "application/json"), ["SET"]);
}
