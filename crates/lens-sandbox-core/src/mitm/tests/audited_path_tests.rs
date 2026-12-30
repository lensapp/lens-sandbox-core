//! What the audit events of an intercepted request keep of its address.

use super::*;

const SLACK: &str = "hooks.slack.com";
const TELEGRAM: &str = "api.telegram.org";

/// Send `target` to `host` through the MITM under `http_rules`; the request
/// line the origin received, and the audit events.
async fn sent(
    host: &'static str,
    http_rules: Vec<HttpRule>,
    target: &str,
) -> (String, Vec<serde_json::Value>) {
    let (state, audit_rx) = crate::proxy::tests::test_state();
    let policy = HarnessPolicy {
        http_rules,
        ..HarnessPolicy::default()
    };
    let request = format!("POST {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes();
    let (upstream, _, events) =
        run_mitm_harness_in(state, audit_rx, host, policy, request, false).await;
    let line = upstream.lines().next().unwrap_or_default().to_string();
    (line, events)
}

fn only_get() -> Vec<HttpRule> {
    vec![HttpRule {
        method: Some("GET".to_string()),
        ..HttpRule::default()
    }]
}

#[tokio::test]
async fn a_webhook_s_secret_is_redacted_in_the_audit_and_sent_as_it_is() {
    let (line, events) = sent(SLACK, vec![], "/services/T0001/B0001/some-secret").await;

    assert_eq!(line, "POST /services/T0001/B0001/some-secret HTTP/1.1");
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["path"], "/services/T0001/B0001/REDACTED");
    assert_eq!(
        events[0]["action"],
        "POST hooks.slack.com/services/T0001/B0001/REDACTED"
    );
}

#[tokio::test]
async fn a_refused_request_s_secret_is_redacted_in_the_audit() {
    let (_, events) = sent(SLACK, only_get(), "/services/T0001/B0001/some-secret").await;

    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["result"], "failure");
    assert_eq!(events[0]["path"], "/services/T0001/B0001/REDACTED");
    assert!(!events[0].to_string().contains("some-secret"), "{events:?}");
}

#[tokio::test]
async fn a_bot_s_token_is_redacted_and_the_bot_and_its_method_are_kept() {
    let (_, events) = sent(
        TELEGRAM,
        vec![],
        "/bot123456:some-secret/sendMessage?chat=1",
    )
    .await;

    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["path"], "/bot123456:REDACTED/sendMessage");
}

#[tokio::test]
async fn an_absolute_target_s_name_and_password_are_not_audited() {
    let (_, events) = sent(
        "api.example.test",
        vec![],
        "https://some-user:some-secret@api.example.test/v1/x",
    )
    .await;

    assert_eq!(events.len(), 1, "{events:?}");
    let event = events[0].to_string();
    assert!(
        !event.contains("some-user") && !event.contains("some-secret"),
        "{event}"
    );
    assert_eq!(events[0]["path"], "/https:/api.example.test/v1/x");
}

#[tokio::test]
async fn a_credential_question_shows_no_secret_of_the_path() {
    let (state, audit_rx) = crate::proxy::tests::test_state();
    let placeholder = "some_LNSPLACEHOLDER0000000000000000";
    state
        .placeholder_index
        .write()
        .unwrap()
        .insert(placeholder.to_string(), "some-credential".to_string());
    state.granted_placeholders.write().unwrap().grant(
        placeholder,
        "some-credential",
        &[SLACK.to_string()],
    );
    state.decision_timeout_override(std::time::Duration::from_millis(50));

    let (_, _, events) = run_mitm_harness_in(
        state,
        audit_rx,
        SLACK,
        HarnessPolicy::default(),
        format!(
            "POST /services/T0001/B0001/some-secret HTTP/1.1\r\nHost: {SLACK}\r\nX-Key: {placeholder}\r\n\r\n"
        )
        .into_bytes(),
        false,
    )
    .await;

    let actions: Vec<_> = events.iter().map(|event| &event["action"]).collect();
    assert_eq!(
        actions, ["POST hooks.slack.com/services/T0001/B0001/REDACTED"; 2],
        "{events:?}"
    );
}

#[tokio::test]
async fn a_refused_graphql_get_leaves_only_its_type_and_root_fields_in_an_event_or_a_log_line() {
    let (_guard, log) = crate::proxy::tests::captured_log();
    let request: &'static [u8] = b"GET /graphql?query=query%20madeUpName%7Bviewer%20madeUpAlias:repository(madeUpArgument:%22madeUpValue%22)%7D HTTP/1.1\r\nHost: test.example.com\r\n\r\n";

    let (_, _, events) =
        run_mitm_harness_with_rules(vec![], graphql_get_rule(), request, true).await;

    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["path"], "/graphql");
    assert_eq!(
        events[0]["metadata"]["reason"],
        "no rule permits GraphQL query selecting repository, viewer (operation name and arguments left out)"
    );
    let log = String::from_utf8(log.lock().unwrap().clone()).unwrap();
    assert!(
        log.contains("GraphQL query selecting repository, viewer"),
        "{log}"
    );
    assert!(!log.contains("madeUp"), "{log}");
    assert!(!events[0].to_string().contains("madeUp"), "{events:?}");
}

#[tokio::test]
async fn a_known_value_among_the_root_fields_of_a_refused_graphql_get_is_redacted() {
    let (state, audit_rx) = crate::proxy::tests::test_state();
    let file = crate::protocol::TempFile::text("/run/secrets/key", "some_secret_value");
    state.known_values.write().unwrap().set_files(&[file]);
    let policy = HarnessPolicy {
        http_rules: graphql_get_rule(),
        ..HarnessPolicy::default()
    };
    let request =
        b"GET /graphql?query=%7Bsome_secret_value%7D HTTP/1.1\r\nHost: test.example.com\r\n\r\n"
            .to_vec();

    let (_, _, events) =
        run_mitm_harness_in(state, audit_rx, "test.example.com", policy, request, false).await;

    assert_eq!(
        events[0]["metadata"]["reason"],
        "no rule permits GraphQL query selecting REDACTED (operation name and arguments left out)"
    );
}

#[test]
fn a_request_seen_inside_a_refused_tunnel_is_redacted_before_it_is_cut() {
    let (state, mut rx) = crate::proxy::tests::test_state();
    state
        .known_values
        .write()
        .unwrap()
        .set_files(&[crate::protocol::TempFile {
            mode: Some(0o400),
            ..crate::protocol::TempFile::text("/run/secrets/some-key", "some-long-secret")
        }]);
    // The cut falls inside the secret.
    let target = format!("/{}/some-long-secret", "a".repeat(244));
    crate::proxy::emit_refused_https(
        &state,
        "api.example.test:443",
        &crate::blocked::BlockReason::PolicyDeny,
        Some(&crate::blocked::SeenRequest::new("POST", &target)),
        &crate::peer_process::ActorContext::unattributed(),
    );
    let event: serde_json::Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
    assert_eq!(
        event["path"],
        format!("/{}/REDACTED", "a".repeat(244)),
        "{event}"
    );
}
