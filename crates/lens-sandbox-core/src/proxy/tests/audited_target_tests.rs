//! What the audit events of the plain HTTP door keep of a request's address.

use super::*;

const SECRET: &str = "some-secret-value";

/// Answer `requests` in turn on the explicit door under `state`, and return
/// every audit line they left.
async fn audited(
    state: &Arc<ProxyState>,
    rx: &mut mpsc::UnboundedReceiver<String>,
    requests: &[&str],
) -> Vec<serde_json::Value> {
    for request in requests {
        let (mut client, server) = socket_pair().await;
        client
            .write_all(format!("{request}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let _ = serve_explicit(server, test_actor(), state.clone()).await;
    }
    drain_audit(rx)
}

fn denying() -> (Arc<ProxyState>, mpsc::UnboundedReceiver<String>) {
    let (state, rx) = test_state();
    state.policy.write().unwrap().default_verdict = Verdict::Deny;
    (state, rx)
}

async fn grant(state: &Arc<ProxyState>, credentials: serde_json::Value, files: serde_json::Value) {
    let frame = serde_json::json!({
        "type": "policy",
        "network": { "defaultVerdict": "deny", "egress": { "http": [] } },
        "credentials": credentials,
        "files": files,
    });
    crate::client::apply_policy_frame(&frame.to_string(), state)
        .await
        .unwrap();
}

fn header_credential(value: &str) -> serde_json::Value {
    serde_json::json!([{
        "id": "some-credential",
        "placeholder": "some_LNSPLACEHOLDER0000000000000000",
        "injections": [{
            "injectionType": "header",
            "domain": "api.example.test",
            "header": "Authorization",
            "value": value,
        }],
    }])
}

#[tokio::test]
async fn a_refused_plain_http_request_is_audited_without_its_query() {
    let (state, mut rx) = denying();

    let events = audited(
        &state,
        &mut rx,
        &[&format!(
            "GET http://api.example.test/v1/x?api_key={SECRET} HTTP/1.1"
        )],
    )
    .await;

    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["action"], "GET http://api.example.test:80/v1/x");
    assert_eq!(events[0]["method"], "GET");
    assert_eq!(events[0]["host"], "api.example.test");
    assert_eq!(events[0]["path"], "/v1/x");
}

#[tokio::test]
async fn a_forwarded_plain_http_request_is_audited_without_its_query_and_sent_with_it() {
    let (state, mut rx) = test_state();

    let (received, _) = forward_http_via_upstream(
        &state,
        UpstreamPlainHttp::Tunnel,
        "GET http://10.0.0.5/v1/x?api_key=some-secret-value HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n",
    )
    .await;

    assert!(
        received[1].starts_with("GET /v1/x?api_key=some-secret-value HTTP/1.1\r\n"),
        "{received:?}"
    );
    let events = drain_audit(&mut rx);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["result"], "success");
    assert_eq!(events[0]["action"], "GET http://10.0.0.5:80/v1/x");
    assert_eq!(events[0]["path"], "/v1/x");
}

#[tokio::test]
async fn a_failed_plain_http_dial_is_audited_without_its_query() {
    let (state, mut rx) = test_state();
    {
        let mut policy = state.policy.write().unwrap();
        policy.default_verdict = Verdict::Allow;
        policy.default_transport = Transport::Direct;
    }

    let events = audited(
        &state,
        &mut rx,
        &[&format!(
            "GET http://api.example.test/v1/x?api_key={SECRET} HTTP/1.1"
        )],
    )
    .await;

    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["result"], "error");
    assert_eq!(events[0]["path"], "/v1/x");
    assert!(!events[0].to_string().contains(SECRET), "{events:?}");
}

#[tokio::test]
async fn a_question_about_a_plain_http_request_shows_no_query_and_each_query_is_asked_apart() {
    let (state, mut rx) = test_state();
    install_ask_route(&state, "api.example.test");
    let ask = |query: &str| {
        let head = format!(
            "GET http://api.example.test/v1/x?{query} HTTP/1.1\r\nHost: api.example.test\r\n\r\n"
        );
        let state = state.clone();
        tokio::spawn(async move {
            let (client, server) = socket_pair().await;
            let served = handle_http_forward(
                server,
                "api.example.test:80",
                head.into_bytes(),
                &state,
                &test_actor(),
            )
            .await;
            drop(client);
            served.unwrap();
        })
    };

    let asked = [ask("api_key=some-secret-value"), ask("op=delete")];
    let mut frames = Vec::new();
    for _ in 0..2 {
        let frame = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("each request is asked about on its own")
            .unwrap();
        frames.push(serde_json::from_str::<serde_json::Value>(&frame).unwrap());
    }
    for frame in &frames {
        assert_eq!(frame["type"], "request_pending");
        assert_eq!(frame["action"], "GET http://api.example.test:80/v1/x");
        assert!(crate::gate::resolve_pending(
            &state,
            frame["id"].as_str().unwrap(),
            crate::protocol::Decision::DenyOnce,
        ));
    }
    for request in asked {
        request.await.unwrap();
    }

    let events = drain_audit(&mut rx);
    assert_eq!(events.len(), 2, "{events:?}");
    for event in events {
        assert_eq!(event["action"], "GET http://api.example.test:80/v1/x");
    }
}

#[tokio::test]
async fn an_address_with_a_name_and_password_is_refused_and_audited_without_them() {
    let (state, mut rx) = test_state();
    state.policy.write().unwrap().default_verdict = Verdict::Allow;

    let events = audited(
        &state,
        &mut rx,
        &[
            "GET http://some-user:some-password@api.example.test/v1/x HTTP/1.1",
            "GET http://some-user@api.example.test:8080/v1/x HTTP/1.1",
            "CONNECT some-user:some-password@api.example.test:443 HTTP/1.1",
            "GET http://some-user:some-pass/word@h/x HTTP/1.1",
        ],
    )
    .await;

    let named: Vec<_> = events
        .iter()
        .map(|event| (&event["action"], &event["host"]))
        .map(|(action, host)| (action.as_str().unwrap(), host.as_str().unwrap()))
        .collect();
    assert_eq!(
        named,
        [
            ("CONNECT api.example.test", "api.example.test"),
            ("CONNECT api.example.test:8080", "api.example.test"),
            ("CONNECT api.example.test:443", "api.example.test"),
            // The name ends where the client's `/` ended the authority.
            ("CONNECT some-user", "some-user"),
        ]
    );
    for event in &events {
        assert_eq!(event["result"], "failure");
        assert_eq!(event["metadata"]["reason"], "blocked-destination");
    }
}

#[tokio::test]
async fn a_target_whose_port_is_none_is_refused() {
    let (state, mut rx) = test_state();
    state.policy.write().unwrap().default_verdict = Verdict::Allow;

    let events = audited(
        &state,
        &mut rx,
        &[
            "CONNECT a.example.test:99999 HTTP/1.1",
            "CONNECT b.example.test: HTTP/1.1",
            "CONNECT c.example.test:+443 HTTP/1.1",
            "GET http://d.example.test:99999/ HTTP/1.1",
            "GET https://e.example.test:99999/ HTTP/1.1",
        ],
    )
    .await;

    let refused: Vec<_> = events
        .iter()
        .map(|event| (&event["action"], &event["metadata"]["reason"]))
        .map(|(action, reason)| (action.as_str().unwrap(), reason.as_str()))
        .collect();
    assert_eq!(
        refused,
        ["a", "b", "c", "d", "e"]
            .map(|name| format!("CONNECT {name}.example.test"))
            .each_ref()
            .map(|action| (action.as_str(), Some("blocked-destination")))
    );
}

#[tokio::test]
async fn a_refused_plain_http_graphql_get_leaves_only_its_type_and_root_fields_in_a_log_line() {
    let (_guard, log) = captured_log();
    let (state, mut rx) = test_state();
    install_graphql_read_allow(&state);
    state.policy.write().unwrap().routes[0].http_rules[0].method = Some("GET".to_string());

    let events = audited(
        &state,
        &mut rx,
        &["GET http://api.example.test/graphql?query=mutation%20madeUpName%7BmadeUpAlias:deleteRepo(madeUpArgument:%22madeUpValue%22)%7D HTTP/1.1"],
    )
    .await;

    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["metadata"]["reason"], "policy-deny");
    let log = String::from_utf8(log.lock().unwrap().clone()).unwrap();
    assert!(
        log.contains("no rule permits GraphQL mutation selecting deleteRepo"),
        "{log}"
    );
    assert!(!log.contains("madeUp"), "{log}");
    assert!(!events[0].to_string().contains("madeUp"), "{events:?}");
}

#[tokio::test]
async fn the_transparent_door_refuses_a_host_header_that_is_no_host_and_port() {
    for (host, kept_out) in [
        ("api.example.test:99999", "99999"),
        ("some-user:some-secret-value@api.example.test", SECRET),
    ] {
        let (state, mut rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Allow;
        let (mut client, server) = socket_pair().await;
        client
            .write_all(format!("GET /v1/x HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let dialled: SocketAddr = "203.0.113.9:80".parse().unwrap();
        serve_egress(server, dialled, test_actor(), state.clone())
            .await
            .unwrap();

        let answer = read_response(&mut client).await;
        assert!(answer.starts_with("HTTP/1.1 400 "), "{host}: {answer}");
        let events = drain_audit(&mut rx);
        assert_eq!(events.len(), 1, "{host}: {events:?}");
        assert_eq!(events[0]["action"], "TRANSPARENT 203.0.113.9:80");
        assert_eq!(
            events[0]["metadata"]["reason"],
            "blocked-target: CONNECT target is not a host and a port"
        );
        assert!(!events[0].to_string().contains(kept_out), "{events:?}");
    }
}

#[tokio::test]
async fn a_request_the_proxy_cannot_read_fails_without_repeating_its_address() {
    let (state, _rx) = test_state();
    for request in [
        "GET ftp://api.example.test/x?api_key=some-secret-value HTTP/1.1",
        "GET /x?api_key=some-secret-value HTTP/1.1",
        "GET http://api.example.test/x?api_key=some-secret-value",
        "GET https://some-user:some-secret-value@api.example.test/x HTTP/1.1",
    ] {
        let (mut client, server) = socket_pair().await;
        client
            .write_all(format!("{request}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let failed = serve_explicit(server, test_actor(), state.clone())
            .await
            .unwrap_err()
            .to_string();
        assert!(!failed.contains(SECRET), "{request}: {failed}");
    }
}

#[tokio::test]
async fn a_credential_in_a_path_is_audited_as_redacted() {
    let (state, mut rx) = test_state();
    grant(
        &state,
        header_credential("Bearer some/secret-value"),
        serde_json::json!([]),
    )
    .await;

    let events = audited(
        &state,
        &mut rx,
        &[
            "GET http://a.example.test/t/some/secret-value/x HTTP/1.1",
            "GET http://b.example.test/t/some%2Fsecret-%76alue/x HTTP/1.1",
            "GET http://c.example.test/t/some_LNSPLACEHOLDER0000000000000000/x HTTP/1.1",
        ],
    )
    .await;

    let paths: Vec<_> = events.iter().map(|event| &event["path"]).collect();
    assert_eq!(
        paths,
        [
            "/t/REDACTED/REDACTED/x",
            "/t/REDACTED/REDACTED/x",
            "/t/REDACTED/x"
        ],
        "{events:?}"
    );
}

#[tokio::test]
async fn a_secret_file_s_value_in_a_path_is_audited_as_redacted_also_once_it_is_replaced() {
    use base64::Engine as _;
    let (state, mut rx) = test_state();
    let secret = |value: &str| {
        serde_json::json!([{
            "path": "/run/secrets/api-key",
            "contentB64": base64::engine::general_purpose::STANDARD.encode(value),
            "mode": 0o400,
        }])
    };
    grant(&state, serde_json::json!([]), secret("first-secret\n")).await;
    grant(&state, serde_json::json!([]), secret("second-secret")).await;

    let events = audited(
        &state,
        &mut rx,
        &[
            "GET http://a.example.test/first-secret/x HTTP/1.1",
            "GET http://b.example.test/second-secret/x HTTP/1.1",
        ],
    )
    .await;

    let paths: Vec<_> = events.iter().map(|event| &event["path"]).collect();
    assert_eq!(paths, ["/REDACTED/x"; 2], "{events:?}");
}
