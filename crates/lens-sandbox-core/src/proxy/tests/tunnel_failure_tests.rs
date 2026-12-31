//! What a client is told, and what is audited, when a request that goes through
//! the Lens Sandbox upstream cannot reach its origin: the tunnel does not open,
//! or the TLS session inside it fails.

use super::*;

const TARGET: &str = "api.example.test:443";
const GET: &str = "GET /v1/x HTTP/1.1\r\nHost: api.example.test\r\n\r\n";

/// The doors that read a request inside an intercepted TLS session.
#[derive(Clone, Copy, Debug)]
enum Door {
    Connect,
    TransparentTls,
}

const DOORS: [Door; 2] = [Door::Connect, Door::TransparentTls];

/// A state whose requests to `api.example.test` are intercepted and go through
/// `upstream`.
async fn intercepting_state(
    upstream: SandboxUpstream,
) -> (Arc<ProxyState>, mpsc::UnboundedReceiver<String>) {
    let (state, rx) = test_state();
    get_or_init_ca(&state).unwrap();
    install_v1_route(&state, Verdict::Allow, Transport::Upstream);
    *state.upstream.lock().await = Some(upstream);
    (state, rx)
}

/// An upstream that reads a `CONNECT`, answers it with `answer`, and closes.
async fn upstream_answering(answer: &'static [u8]) -> SandboxUpstream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let _ = read_until_double_crlf(&mut conn).await;
            let _ = conn.write_all(answer).await;
        }
    });
    SandboxUpstream {
        host: "127.0.0.1".to_string(),
        port,
        auth_header: None,
        tls: false,
        plain_http: UpstreamPlainHttp::Tunnel,
    }
}

async fn send(state: &Arc<ProxyState>, door: Door) -> String {
    let (response, handled) = match door {
        Door::Connect => connect_sending(state, TARGET, GET).await,
        Door::TransparentTls => transparent_tls_sending(state, GET).await,
    };
    handled.expect_err("the request reached no origin");
    response
}

/// The one audit event says the request failed to reach its origin.
fn assert_audited_once_as_a_failed_dial(
    rx: &mut mpsc::UnboundedReceiver<String>,
    context: &str,
) -> serde_json::Value {
    let mut events = drain_audit_lines(rx);
    assert_eq!(events.len(), 1, "{context}: {events:?}");
    let event = events.remove(0);
    assert_eq!(event["result"], "error", "{context}: {event}");
    assert_eq!(event["status_code"], 502, "{context}: {event}");
    assert_eq!(
        event["metadata"]["reason"], "dial-failed",
        "{context}: {event}"
    );
    event
}

#[tokio::test]
async fn an_origin_whose_certificate_is_not_trusted_is_answered_502() {
    for door in DOORS {
        let (upstream, _untrusted_ca, _origin) =
            tls_origin_behind_a_tunnel("api.example.test", "unreachable").await;
        let (state, mut rx) = intercepting_state(upstream).await;
        let response = send(&state, door).await;
        assert!(
            response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "{door:?}: {response:?}"
        );
        let event = assert_audited_once_as_a_failed_dial(&mut rx, &format!("{door:?}"));
        assert_eq!(event["method"], "GET", "{door:?}: {event}");
        assert_eq!(event["path"], "/v1/x", "{door:?}: {event}");
    }
}

#[tokio::test]
async fn an_origin_that_closes_during_the_tls_handshake_is_answered_502() {
    for door in DOORS {
        let upstream = upstream_answering(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
        let (state, mut rx) = intercepting_state(upstream).await;
        let response = send(&state, door).await;
        assert!(
            response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "{door:?}: {response:?}"
        );
        assert_audited_once_as_a_failed_dial(&mut rx, &format!("{door:?}"));
    }
}

#[tokio::test]
async fn a_tunnel_that_does_not_open_is_answered_502_inside_a_transparent_tls_session() {
    for answer in [&b"HTTP/1.1 502 Bad Gateway\r\n\r\n"[..], b""] {
        let (state, mut rx) = intercepting_state(upstream_answering(answer).await).await;
        let response = send(&state, Door::TransparentTls).await;
        let context = String::from_utf8_lossy(answer);
        assert!(
            response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "{context:?}: {response:?}"
        );
        assert_audited_once_as_a_failed_dial(&mut rx, &context);
    }
}

#[tokio::test]
async fn a_tunnel_that_does_not_open_is_answered_502_on_the_connect_door() {
    for answer in [&b"HTTP/1.1 502 Bad Gateway\r\n\r\n"[..], b""] {
        let (state, mut rx) = intercepting_state(upstream_answering(answer).await).await;
        let (mut client, server) = socket_pair().await;
        let handler_state = state.clone();
        let handler = tokio::spawn(async move {
            handle_connect(server, TARGET, &test_actor(), &handler_state).await
        });
        let response = read_response(&mut client).await;
        handler.await.unwrap().expect_err("the tunnel did not open");
        let context = String::from_utf8_lossy(answer);
        assert!(
            response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "{context:?}: {response:?}"
        );
        assert_audited_once_as_a_failed_dial(&mut rx, &context);
    }
}

#[tokio::test]
async fn a_connect_with_no_upstream_is_answered_503() {
    let (state, mut rx) = test_state();
    install_v1_route(&state, Verdict::Allow, Transport::Upstream);
    let (mut client, server) = socket_pair().await;
    let handler_state = state.clone();
    let handler =
        tokio::spawn(
            async move { handle_connect(server, TARGET, &test_actor(), &handler_state).await },
        );
    let response = read_response(&mut client).await;
    handler.await.unwrap().expect_err("there is no upstream");
    assert!(
        response.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
        "{response:?}"
    );
    let events = drain_audit_lines(&mut rx);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["result"], "error", "{events:?}");
    assert_eq!(events[0]["status_code"], 503, "{events:?}");
}

#[tokio::test]
async fn an_absolute_https_request_to_an_untrusted_origin_is_answered_502_once() {
    let (upstream, _untrusted_ca, _origin) =
        tls_origin_behind_a_tunnel("api.example.test", "unreachable").await;
    let (state, mut rx) = intercepting_state(upstream).await;
    let (mut client, server) = socket_pair().await;
    let handler = https_forward(
        &state,
        server,
        b"GET https://api.example.test/v1/x HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
    );
    let response = read_response(&mut client).await;
    handler
        .await
        .unwrap()
        .expect_err("the request reached no origin");
    assert!(
        response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
        "{response:?}"
    );
    assert_audited_once_as_a_failed_dial(&mut rx, "absolute form");
}
