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

fn assert_untrusted_certificate(event: &serde_json::Value) {
    let error = event["metadata"]["error"].as_str().unwrap_or_default();
    assert!(error.contains("UnknownIssuer"), "{event}");
}

/// Everything `client` is told until the connection closes.
async fn read_to_close(client: &mut TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response))
        .await
        .expect("the connection closes")
        .unwrap();
    String::from_utf8(response).unwrap()
}

#[tokio::test]
async fn an_origin_whose_certificate_is_not_trusted_is_answered_502() {
    for door in DOORS {
        let (upstream, _untrusted_ca, origin) =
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
        assert_untrusted_certificate(&event);
        origin.await.expect_err("the proxy ended the handshake");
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
    let (upstream, _untrusted_ca, origin) =
        tls_origin_behind_a_tunnel("api.example.test", "unreachable").await;
    let (state, mut rx) = intercepting_state(upstream).await;
    let (mut client, server) = socket_pair().await;
    let handler = https_forward(&state, server, GET_HTTPS);
    let response = read_to_close(&mut client).await;
    handler
        .await
        .unwrap()
        .expect_err("the request reached no origin");
    assert_eq!(response.as_bytes(), BAD_GATEWAY_RESPONSE);
    let event = assert_audited_once_as_a_failed_dial(&mut rx, "absolute form");
    assert_untrusted_certificate(&event);
    origin.await.expect_err("the proxy ended the handshake");
}

const GET_HTTPS: &[u8] =
    b"GET https://api.example.test/v1/x HTTP/1.1\r\nHost: api.example.test\r\n\r\n";

/// An upstream that resets the connection once it has read the `CONNECT`.
async fn resetting_upstream() -> SandboxUpstream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        read_until_double_crlf(&mut conn).await.unwrap();
        conn.set_zero_linger().unwrap();
    });
    SandboxUpstream {
        host: "127.0.0.1".to_string(),
        port,
        auth_header: None,
        tls: false,
        plain_http: UpstreamPlainHttp::Tunnel,
    }
}

#[tokio::test]
async fn an_absolute_https_request_whose_upstream_resets_is_told_why() {
    let (state, mut rx) = intercepting_state(resetting_upstream().await).await;
    let (mut client, server) = socket_pair().await;
    let handler = https_forward(&state, server, GET_HTTPS);
    let response = read_to_close(&mut client).await;
    handler.await.unwrap().expect_err("the tunnel did not open");
    assert!(
        response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
        "{response:?}"
    );
    assert!(
        response.contains("\r\nProxy-Status: sandbox; error=destination_unavailable\r\n"),
        "{response:?}"
    );
    let event = assert_audited_once_as_a_failed_dial(&mut rx, "reset");
    assert_eq!(
        event["metadata"]["proxy_status"], "destination_unavailable",
        "{event}"
    );
}

#[tokio::test]
async fn a_plain_http_request_whose_tunnel_does_not_open_is_answered_502() {
    for answer in [&b"HTTP/1.1 502 Bad Gateway\r\n\r\n"[..], b""] {
        let (state, mut rx) = intercepting_state(upstream_answering(answer).await).await;
        let response = plain_http_answer(&state).await;
        let context = String::from_utf8_lossy(answer);
        assert_eq!(response.as_bytes(), BAD_GATEWAY_RESPONSE, "{context:?}");
        let event = assert_audited_once_as_a_failed_dial(&mut rx, &context);
        assert_eq!(event["method"], "GET", "{event}");
        assert_eq!(event["path"], "/v1/x", "{event}");
    }
}

#[tokio::test]
async fn a_plain_http_request_with_no_upstream_is_answered_503() {
    let (state, mut rx) = test_state();
    install_v1_route(&state, Verdict::Allow, Transport::Upstream);
    let response = plain_http_answer(&state).await;
    assert!(response.starts_with("HTTP/1.1 503 "), "{response:?}");
    let events = drain_audit_lines(&mut rx);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["status_code"], 503, "{events:?}");
}

#[tokio::test]
async fn the_text_of_the_upstreams_answer_is_not_audited() {
    let upstream = upstream_answering(b"HTTP/1.1 502 token=SECRET\r\n\r\n").await;
    let (state, mut rx) = intercepting_state(upstream).await;
    send(&state, Door::TransparentTls).await;
    let event = assert_audited_once_as_a_failed_dial(&mut rx, "answer text");
    assert_eq!(
        event["metadata"]["error"], "Lens Sandbox upstream answered CONNECT with 502",
        "{event}"
    );
}

#[tokio::test]
async fn a_refusal_of_a_tunnel_opened_on_demand_is_audited_only_as_a_refusal() {
    let upstream = upstream_answering(UPSTREAM_POLICY_REFUSAL).await;
    let (state, mut rx) = intercepting_state(upstream).await;
    answer_token_requests_for(&state, "api.example.test");
    send(&state, Door::Connect).await;
    let events = drain_audit_lines(&mut rx);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["result"], "failure", "{events:?}");
}

/// A client that takes no answer: every write to it fails.
struct Gone;

impl AsyncRead for Gone {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Gone {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn an_answer_to_a_client_that_has_gone_is_not_tried_again() {
    let mut client = Answered::new(Gone);
    client.write_all(b"HTTP/1.1 502").await.unwrap_err();
    assert!(client.answered);
}

#[tokio::test]
async fn a_client_whose_upstream_resets_is_told_the_reason_that_is_audited() {
    for door in ["plain http", "transparent TLS", "on demand"] {
        let (state, mut rx) = intercepting_state(resetting_upstream().await).await;
        let response = match door {
            "plain http" => plain_http_answer(&state).await,
            "transparent TLS" => send(&state, Door::TransparentTls).await,
            _ => {
                answer_token_requests_for(&state, "api.example.test");
                send(&state, Door::Connect).await
            }
        };
        let event = assert_audited_once_as_a_failed_dial(&mut rx, door);
        let audited = event["metadata"]["proxy_status"].as_str().unwrap();
        assert!(
            response.contains(&format!("\r\nProxy-Status: sandbox; error={audited}\r\n")),
            "{door}: {response:?}"
        );
    }
}

#[tokio::test]
async fn only_a_status_of_exactly_200_opens_a_tunnel() {
    for answer in [
        &b"HTTP/1.1 2000 Invalid\r\n\r\n"[..],
        b"HTTP/1.1 0200 Invalid\r\n\r\n",
        b"HTTP/1.1 +200 Invalid\r\n\r\n",
    ] {
        let (state, mut rx) = intercepting_state(upstream_answering(answer).await).await;
        let response = plain_http_answer(&state).await;
        let context = String::from_utf8_lossy(answer);
        assert_eq!(response.as_bytes(), BAD_GATEWAY_RESPONSE, "{context:?}");
        assert_audited_once_as_a_failed_dial(&mut rx, &context);
    }
}

fn install_bearer(state: &ProxyState, value: &str) {
    state.credential_injections.write().unwrap().insert(
        "api.example.test".to_string(),
        vec![CredentialInjection {
            credential_id: "some-credential".into(),
            placeholder: None,
            header: "Authorization".to_string(),
            value: format!("Bearer {value}"),
            body: None,
            rules: vec![],
        }],
    );
}

/// A request in a tunnel opened on demand, whose origin answers `401` after the
/// credential was renewed, so that a second tunnel is asked for. The upstream
/// answers that second `CONNECT` with `second_answer`, and closes.
async fn resent_through(second_answer: &'static [u8]) -> (String, mpsc::UnboundedReceiver<String>) {
    resent_as_the_host(second_answer, false).await
}

/// [`resent_through`], with the audit channel of the host connected again before
/// the first answer when `reconnects`: the receiver is then the new one.
async fn resent_as_the_host(
    second_answer: &'static [u8],
    reconnects: bool,
) -> (String, mpsc::UnboundedReceiver<String>) {
    use rustls::pki_types::pem::PemObject;
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let origin_ca = crate::ca::EphemeralCa::new().unwrap();
    let trusted =
        rustls::pki_types::CertificateDer::pem_slice_iter(origin_ca.ca_cert_pem().as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(
        crate::mitm::build_ephemeral_server_config(&origin_ca, "api.example.test").unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (state, mut rx) = intercepting_state(SandboxUpstream {
        host: "127.0.0.1".to_string(),
        port,
        auth_header: None,
        tls: false,
        plain_http: UpstreamPlainHttp::Tunnel,
    })
    .await;
    *state.extra_ca_certs.write().unwrap() = trusted;
    answer_token_requests_for(&state, "api.example.test");
    install_bearer(&state, "old-key");

    let renewed = state.clone();
    let (again, reconnected) = mpsc::unbounded_channel();
    let (connected, was_connected) = tokio::sync::oneshot::channel::<()>();
    let upstream = tokio::spawn(async move {
        let (mut first, _) = listener.accept().await.unwrap();
        read_until_double_crlf(&mut first).await.unwrap();
        first
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let mut tls = acceptor.accept(first).await.unwrap();
        read_until_double_crlf(&mut tls).await.unwrap();
        install_bearer(&renewed, "new-key");
        if reconnects {
            *renewed.audit_tx.lock().unwrap() = Some(again);
        }
        connected.send(()).unwrap();
        tokio::task::yield_now().await;
        tls.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        tls.shutdown().await.ok();
        let (mut second, _) = listener.accept().await.unwrap();
        read_until_double_crlf(&mut second).await.unwrap();
        second.write_all(second_answer).await.unwrap();
    });
    let sending = send(&state, Door::Connect);
    let reconnecting = async {
        was_connected.await.unwrap();
        if reconnects {
            rx = reconnected;
        }
    };
    let (response, ()) = tokio::join!(sending, reconnecting);
    upstream.await.unwrap();
    (response, rx)
}

#[tokio::test]
async fn a_refusal_of_the_tunnel_a_request_is_sent_again_in_is_audited_only_as_a_refusal() {
    let (response, mut rx) = resent_through(UPSTREAM_POLICY_REFUSAL).await;
    assert_eq!(
        crate::blocked::tests::parse(&response).1,
        Some("upstream-policy"),
        "{response}"
    );
    let events = drain_audit_lines(&mut rx);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["result"], "failure", "{events:?}");
    assert_eq!(
        events[0]["metadata"]["credential_ids"],
        serde_json::json!(["some-credential"]),
        "the first send carried it: {events:?}"
    );
}

#[tokio::test]
async fn a_request_that_cannot_be_sent_again_is_audited_on_the_channel_of_now() {
    for (second_answer, result) in [
        (UPSTREAM_POLICY_REFUSAL, "failure"),
        (&b"HTTP/1.1 502 Bad Gateway\r\n\r\n"[..], "error"),
    ] {
        let (_, mut rx) = resent_as_the_host(second_answer, true).await;
        let events = drain_audit_lines(&mut rx);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["result"], result, "{events:?}");
        assert_eq!(
            events[0]["metadata"]["credential_ids"],
            serde_json::json!(["some-credential"]),
            "{events:?}"
        );
    }
}

#[tokio::test]
async fn a_request_that_cannot_be_sent_again_is_answered_502() {
    for second_answer in [
        &b"HTTP/1.1 502 Bad Gateway\r\n\r\n"[..],
        b"HTTP/1.1 200 Connection Established\r\n\r\n",
    ] {
        let (response, mut rx) = resent_through(second_answer).await;
        let context = String::from_utf8_lossy(second_answer);
        assert!(
            response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "{context:?}: {response:?}"
        );
        let event = assert_audited_once_as_a_failed_dial(&mut rx, &context);
        assert_eq!(event["method"], "GET", "{event}");
        assert_eq!(event["path"], "/v1/x", "{event}");
        assert_eq!(event["metadata"]["resent_after_renewal"], true, "{event}");
    }
}
