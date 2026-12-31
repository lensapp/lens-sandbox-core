//! A `deny` rule's refused calls, on every door that reads a request: each
//! request is checked against them before any other rule, whatever their
//! order, and a host a refused call covers is read even where the rule that
//! admits it does not terminate TLS.

use super::*;
use rustls::pki_types::pem::PemObject;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HOST: &str = "api.example.test";
const TARGET: &str = "api.example.test:443";
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
const REFUSED_LINE: &str = "Blocked by sandbox egress policy: POST api.example.test/v1/keys \
     (reason: refused-call). Refused by connector acme: calls that mint a key. \
     This is not a response from api.example.test.";

/// An allow for every host that terminates nothing, written before the
/// refused calls of `HOST`, so a first-match reading would let them through.
fn refusing_policy(extra_tcp: Vec<RouteRule>) -> NetworkPolicy {
    let routes = crate::routing::parse_proxy_routes(&serde_json::json!([
        { "match": "*", "verdict": "allow", "transport": "direct" },
        {
            "match": HOST,
            "verdict": "deny",
            "transport": "direct",
            "refusal": { "reason": "refused-call", "note": "Refused by connector acme: calls that mint a key" },
            "rules": [
                { "method": "POST", "path": "/v1/keys" },
                { "headers": { "X-Op": "mint*" } },
            ]
        }
    ]))
    .unwrap();
    NetworkPolicy {
        routes,
        default_verdict: Verdict::Deny,
        default_transport: Transport::Direct,
        tcp_egress: extra_tcp,
        ..Default::default()
    }
}

/// A proxy under [`refusing_policy`] whose dials to `HOST` reach an origin
/// that answers one request with `OK`, over TLS when `tls`. The handle gives
/// the head the origin was sent.
async fn refusing_proxy(
    tls: bool,
) -> (
    Arc<ProxyState>,
    mpsc::UnboundedReceiver<String>,
    tokio::task::JoinHandle<String>,
) {
    proxy_under(tls, refusing_policy(Vec::new())).await
}

/// A proxy under `policy`, as [`refusing_proxy`] sets one up.
async fn proxy_under(
    tls: bool,
    policy: NetworkPolicy,
) -> (
    Arc<ProxyState>,
    mpsc::UnboundedReceiver<String>,
    tokio::task::JoinHandle<String>,
) {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .ok();
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = if tls { 443 } else { 80 };
    let (state, audits) = test_state_on(TestNetwork::Serving {
        name: HOST,
        target: SocketAddr::new("203.0.113.9".parse().unwrap(), port),
        origin: origin.local_addr().unwrap(),
    });
    apply_network_policy(&state, policy);
    let ca = get_or_init_ca(&state).unwrap();
    *state.extra_ca_certs.write().unwrap() =
        rustls::pki_types::CertificateDer::pem_slice_iter(ca.ca_cert_pem().as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
    let origin_tls = crate::mitm::build_ephemeral_server_config(ca, HOST).unwrap();
    let served = tokio::spawn(async move {
        let (tcp, _) = origin.accept().await.unwrap();
        if tls {
            let mut stream = tokio_rustls::TlsAcceptor::from(origin_tls)
                .accept(tcp)
                .await
                .unwrap();
            answer_one(&mut stream).await
        } else {
            let mut stream = tcp;
            answer_one(&mut stream).await
        }
    });
    (state, audits, served)
}

async fn answer_one<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    let mut seen = String::from_utf8(head).unwrap();
    let length = seen.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().ok())?
    });
    let mut body = vec![0; length.unwrap_or_default()];
    stream.read_exact(&mut body).await.unwrap();
    seen.push_str(&String::from_utf8(body).unwrap());
    stream.write_all(OK).await.unwrap();
    stream.shutdown().await.ok();
    seen
}

/// Send `request` through a `CONNECT` to `TARGET` and read the answer.
async fn through_connect(state: &Arc<ProxyState>, request: &str) -> String {
    let (mut client, server) = socket_pair().await;
    let handler_state = state.clone();
    tokio::spawn(
        async move { handle_connect(server, TARGET, &test_actor(), &handler_state).await },
    );
    let established = read_response(&mut client).await;
    assert!(established.starts_with("HTTP/1.1 200"), "{established}");
    let mut tls = sandbox_tls_client(state, client, HOST).await;
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = tls.read_to_end(&mut answer).await;
    String::from_utf8(answer).unwrap()
}

fn refusal_audits(audits: &mut mpsc::UnboundedReceiver<String>) -> Vec<serde_json::Value> {
    let mut events = Vec::new();
    while let Ok(event) = audits.try_recv() {
        let event: serde_json::Value = serde_json::from_str(&event).unwrap();
        if event["metadata"]["reason"] == "refused-call" {
            events.push(event);
        }
    }
    events
}

async fn assert_not_served(served: tokio::task::JoinHandle<String>) {
    assert!(
        tokio::time::timeout(Duration::from_millis(200), served)
            .await
            .is_err(),
        "a refused call must never reach the origin"
    );
}

#[tokio::test]
async fn a_refused_call_is_refused_on_a_host_whose_allow_terminates_nothing() {
    let (state, mut audits, served) = refusing_proxy(true).await;
    let answer = through_connect(
        &state,
        &format!("POST /v1/keys?name=x HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 0\r\n\r\n"),
    )
    .await;

    crate::blocked::tests::assert_blocked(
        &answer,
        crate::blocked::BlockReason::RefusedCall {
            note: None,
            unchecked: None,
            by: None,
            call: crate::blocked::CallNames::default(),
        },
        REFUSED_LINE,
    );
    assert!(
        answer.contains(
            "Proxy-Status: sandbox; error=http_request_denied; details=\"refused-call\"\r\n"
        ),
        "{answer}"
    );
    let events = refusal_audits(&mut audits);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["path"], "/v1/keys");
    assert_eq!(events[0]["status_code"], 403);
    assert_not_served(served).await;
}

#[tokio::test]
async fn a_refused_call_by_a_header_is_refused_after_normalizing_its_path() {
    let (state, _audits, served) = refusing_proxy(true).await;
    let answer = through_connect(
        &state,
        &format!("GET /v1/./other HTTP/1.1\r\nHost: {HOST}\r\nx-op: minting\r\n\r\n"),
    )
    .await;
    assert_eq!(
        crate::blocked::tests::parse(&answer).1,
        Some("refused-call"),
        "{answer}"
    );
    assert_not_served(served).await;

    let (state, _audits, served) = refusing_proxy(true).await;
    let answer = through_connect(
        &state,
        &format!("POST /v1/x/..//%6Beys HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 0\r\n\r\n"),
    )
    .await;
    assert_eq!(
        crate::blocked::tests::parse(&answer).1,
        Some("refused-call")
    );
    assert_not_served(served).await;
}

#[tokio::test]
async fn a_request_no_refused_call_covers_goes_on_to_the_allow() {
    let (state, mut audits, served) = refusing_proxy(true).await;
    let answer = through_connect(
        &state,
        &format!("GET /v1/keys HTTP/1.1\r\nHost: {HOST}\r\nX-Op: list\r\n\r\n"),
    )
    .await;
    assert!(answer.ends_with("ok"), "{answer}");
    let head = served.await.unwrap();
    assert!(head.starts_with("GET /v1/keys HTTP/1.1\r\n"), "{head}");
    assert!(refusal_audits(&mut audits).is_empty());
}

#[tokio::test]
async fn a_refused_call_is_refused_on_the_transparent_door() {
    let (state, mut audits, served) = refusing_proxy(true).await;
    let (stream, _handler) = transparent_tls_connection(&state).await;
    let mut tls = sandbox_tls_client(&state, stream, HOST).await;
    tls.write_all(
        format!("POST /v1/keys HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut answer = Vec::new();
    let _ = tls.read_to_end(&mut answer).await;
    let answer = String::from_utf8(answer).unwrap();
    assert_eq!(crate::blocked::tests::parse(&answer).2, REFUSED_LINE);
    assert_eq!(refusal_audits(&mut audits).len(), 1);
    assert_not_served(served).await;
}

#[tokio::test]
async fn a_refused_call_is_refused_on_an_absolute_https_request() {
    let (state, mut audits, served) = refusing_proxy(true).await;
    let (mut client, server) = socket_pair().await;
    let head = format!("POST https://{HOST}/v1/keys HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
    tokio::spawn(async move {
        handle_https_forward(server, TARGET, head.into_bytes(), &state, &test_actor()).await
    });
    let mut answer = Vec::new();
    let _ = client.read_to_end(&mut answer).await;
    let answer = String::from_utf8(answer).unwrap();
    assert_eq!(crate::blocked::tests::parse(&answer).2, REFUSED_LINE);
    assert_eq!(refusal_audits(&mut audits).len(), 1);
    assert_not_served(served).await;
}

#[tokio::test]
async fn a_refused_call_is_refused_on_a_plain_http_request() {
    let (state, mut audits, served) = refusing_proxy(false).await;
    let (mut client, server) = socket_pair().await;
    let head = format!("POST http://{HOST}/v1/keys HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
    let handler_state = state.clone();
    tokio::spawn(async move {
        handle_http_forward(
            server,
            &format!("{HOST}:80"),
            head.into_bytes(),
            &handler_state,
            &test_actor(),
        )
        .await
    });
    let mut answer = Vec::new();
    let _ = client.read_to_end(&mut answer).await;
    let answer = String::from_utf8(answer).unwrap();
    assert_eq!(crate::blocked::tests::parse(&answer).2, REFUSED_LINE);
    let events = refusal_audits(&mut audits);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_not_served(served).await;
}

#[tokio::test]
async fn a_plain_http_request_no_refused_call_covers_is_sent_alone() {
    let (state, _audits, served) = refusing_proxy(false).await;
    let (mut client, server) = socket_pair().await;
    let head = format!(
        "GET http://{HOST}/v1/keys HTTP/1.1\r\nHost: {HOST}\r\nConnection: keep-alive\r\n\r\n"
    );
    let handler_state = state.clone();
    tokio::spawn(async move {
        handle_http_forward(
            server,
            &format!("{HOST}:80"),
            head.into_bytes(),
            &handler_state,
            &test_actor(),
        )
        .await
    });
    let mut answer = Vec::new();
    let _ = client.read_to_end(&mut answer).await;
    assert!(String::from_utf8_lossy(&answer).ends_with("ok"));
    let head = served.await.unwrap();
    // The connection carries no second request that nothing would check.
    assert!(head.contains("Connection: close\r\n"), "{head}");
    assert!(!head.contains("keep-alive"), "{head}");
}

#[tokio::test]
async fn a_plain_http_upgrade_to_a_host_a_refused_call_covers_is_refused() {
    let (state, _audits, served) = refusing_proxy(false).await;
    let (mut client, server) = socket_pair().await;
    let head = format!(
        "GET http://{HOST}/socket HTTP/1.1\r\nHost: {HOST}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
    );
    let handler_state = state.clone();
    tokio::spawn(async move {
        handle_http_forward(
            server,
            &format!("{HOST}:80"),
            head.into_bytes(),
            &handler_state,
            &test_actor(),
        )
        .await
    });
    let mut answer = Vec::new();
    let _ = client.read_to_end(&mut answer).await;
    let answer = String::from_utf8(answer).unwrap();
    // The stream after a 101 would carry requests no refused call reads.
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert_not_served(served).await;
}

#[tokio::test]
async fn a_tcp_allow_never_splices_a_host_a_refused_call_covers() {
    let (state, mut audits, served) = refusing_proxy(true).await;
    let tcp = crate::routing::parse_tcp_egress(&serde_json::json!([
        { "match": TARGET, "verdict": "allow" }
    ]))
    .unwrap();
    let mut policy = refusing_policy(tcp);
    policy.routes = state.policy.read().unwrap().routes.clone();
    apply_network_policy(&state, policy);

    let (mut client, server) = socket_pair().await;
    let handler_state = state.clone();
    tokio::spawn(
        async move { handle_connect(server, TARGET, &test_actor(), &handler_state).await },
    );
    let answer = read_response(&mut client).await;
    assert_eq!(
        crate::blocked::tests::parse(&answer).1,
        Some("refused-call"),
        "{answer}"
    );
    let mut reasons = Vec::new();
    while let Ok(event) = audits.try_recv() {
        let event: serde_json::Value = serde_json::from_str(&event).unwrap();
        reasons.push(event["metadata"]["reason"].clone());
    }
    assert!(
        reasons.contains(&serde_json::json!("tcp_lifts_refused_call")),
        "{reasons:?}"
    );
    assert_not_served(served).await;
}

/// A policy whose refused calls on `HOST` read the body: a token minted from a
/// form, and a secret of one type created from JSON.
fn body_policy() -> NetworkPolicy {
    let routes = crate::routing::parse_proxy_routes(&serde_json::json!([
        { "match": "*", "verdict": "allow", "transport": "direct" },
        {
            "match": HOST,
            "verdict": "deny",
            "transport": "direct",
            "refusal": { "reason": "refused-call", "note": "Refused by connector acme: calls that mint a key" },
            "rules": [
                { "method": "POST", "path": "/oauth/token", "form": { "grant_type": "client_credentials" } },
                { "method": "POST", "path": "/v1/secrets", "json": { "type": "service-account-token" } },
            ]
        }
    ]))
    .unwrap();
    NetworkPolicy {
        routes,
        default_verdict: Verdict::Deny,
        default_transport: Transport::Direct,
        ..Default::default()
    }
}

/// Send `head`, then `body` on the socket after it, to the plain `http://`
/// door, and read the answer.
async fn through_plain_http(state: &Arc<ProxyState>, head: String, body: &[u8]) -> String {
    let (mut client, server) = socket_pair().await;
    let handler_state = state.clone();
    tokio::spawn(async move {
        handle_http_forward(
            server,
            &format!("{HOST}:80"),
            head.into_bytes(),
            &handler_state,
            &test_actor(),
        )
        .await
    });
    client.write_all(body).await.unwrap();
    let mut answer = Vec::new();
    let _ = client.read_to_end(&mut answer).await;
    String::from_utf8(answer).unwrap()
}

#[tokio::test]
async fn a_refused_call_by_a_form_field_is_refused_on_terminated_https() {
    let (state, mut audits, served) = proxy_under(true, body_policy()).await;
    let body = "scope=all&grant_type=client_credentials";
    let answer = through_connect(
        &state,
        &format!(
            "POST /oauth/token HTTP/1.1\r\nHost: {HOST}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )
    .await;
    assert_eq!(
        crate::blocked::tests::parse(&answer).2,
        "Blocked by sandbox egress policy: POST api.example.test/oauth/token \
         (reason: refused-call). Refused by connector acme: calls that mint a key. \
         This is not a response from api.example.test."
    );
    let events = refusal_audits(&mut audits);
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(
        events[0]["metadata"].get("unchecked").is_none(),
        "{events:?}"
    );
    assert_not_served(served).await;
}

#[tokio::test]
async fn a_refused_call_by_a_json_member_is_refused_on_plain_http_with_a_chunked_body() {
    let (state, mut audits, served) = proxy_under(false, body_policy()).await;
    let head = format!(
        "POST http://{HOST}/v1/secrets HTTP/1.1\r\nHost: {HOST}\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    let answer = through_plain_http(
        &state,
        head,
        b"9\r\n{\"type\":\"\r\n17\r\nservice-account-token\"}\r\n0\r\n\r\n",
    )
    .await;
    assert_eq!(
        crate::blocked::tests::parse(&answer).1,
        Some("refused-call"),
        "{answer}"
    );
    assert_eq!(refusal_audits(&mut audits).len(), 1);
    assert_not_served(served).await;
}

#[tokio::test]
async fn a_compressed_body_a_refused_call_needs_is_refused_and_says_why() {
    let (state, mut audits, served) = proxy_under(true, body_policy()).await;
    let answer = through_connect(
        &state,
        &format!(
            "POST /v1/secrets HTTP/1.1\r\nHost: {HOST}\r\nContent-Encoding: gzip\r\n\
             Content-Length: 4\r\n\r\nabcd"
        ),
    )
    .await;
    assert_eq!(
        crate::blocked::tests::parse(&answer).2,
        "Blocked by sandbox egress policy: POST api.example.test/v1/secrets \
         (reason: refused-call). Could not check it: the body is compressed. \
         Refused by connector acme: calls that mint a key. \
         This is not a response from api.example.test."
    );
    let events = refusal_audits(&mut audits);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["metadata"]["unchecked"], "body_compressed");
    assert_not_served(served).await;
}

#[tokio::test]
async fn a_body_no_refused_call_covers_goes_upstream_byte_for_byte() {
    let (state, mut audits, served) = proxy_under(true, body_policy()).await;
    let body = r#"{"type":"Opaque","type":"Opaque","data":{"k":"vA"}}"#;
    let answer = through_connect(
        &state,
        &format!(
            "POST /v1/secrets HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )
    .await;
    assert!(answer.ends_with("ok"), "{answer}");
    let seen = served.await.unwrap();
    assert!(seen.starts_with("POST /v1/secrets HTTP/1.1\r\n"), "{seen}");
    assert!(seen.ends_with(&format!("\r\n\r\n{body}")), "{seen}");
    assert!(refusal_audits(&mut audits).is_empty());
}

#[tokio::test]
async fn a_chunked_body_no_refused_call_covers_goes_upstream_whole() {
    let (state, _audits, served) = proxy_under(false, body_policy()).await;
    let head = format!(
        "POST http://{HOST}/v1/secrets HTTP/1.1\r\nHost: {HOST}\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    let answer = through_plain_http(
        &state,
        head,
        b"5\r\n{\"typ\r\n8\r\ne\":\"Opaq\r\n4\r\nue\"}\r\n0\r\n\r\n",
    )
    .await;
    assert!(answer.ends_with("ok"), "{answer}");
    let seen = served.await.unwrap();
    assert!(seen.contains("Content-Length: 17\r\n"), "{seen}");
    assert!(
        !seen.to_ascii_lowercase().contains("transfer-encoding"),
        "{seen}"
    );
    assert!(seen.ends_with("\r\n\r\n{\"type\":\"Opaque\"}"), "{seen}");
}

#[tokio::test]
async fn a_bodiless_request_to_a_host_with_a_body_refused_call_goes_on() {
    let routes = crate::routing::parse_proxy_routes(&serde_json::json!([
        { "match": "*", "verdict": "allow", "transport": "direct" },
        {
            "match": HOST,
            "verdict": "deny",
            "transport": "direct",
            "rules": [{ "json": { "type": "service-account-token" } }]
        }
    ]))
    .unwrap();
    let policy = NetworkPolicy {
        routes,
        default_verdict: Verdict::Deny,
        default_transport: Transport::Direct,
        ..Default::default()
    };
    let (state, mut audits, served) = proxy_under(true, policy).await;
    let answer = through_connect(
        &state,
        &format!("GET /v1/secrets HTTP/1.1\r\nHost: {HOST}\r\n\r\n"),
    )
    .await;
    assert!(answer.ends_with("ok"), "{answer}");
    let seen = served.await.unwrap();
    assert!(seen.starts_with("GET /v1/secrets HTTP/1.1\r\n"), "{seen}");
    assert!(!seen.contains("Content-Length"), "{seen}");
    assert!(refusal_audits(&mut audits).is_empty());
}

#[tokio::test]
async fn a_bodiless_request_with_a_content_encoding_goes_on() {
    let routes = crate::routing::parse_proxy_routes(&serde_json::json!([
        { "match": "*", "verdict": "allow", "transport": "direct" },
        {
            "match": HOST,
            "verdict": "deny",
            "transport": "direct",
            "rules": [{ "json": { "role": "admin" } }]
        }
    ]))
    .unwrap();
    let policy = NetworkPolicy {
        routes,
        default_verdict: Verdict::Deny,
        default_transport: Transport::Direct,
        ..Default::default()
    };
    let (state, mut audits, served) = proxy_under(true, policy).await;
    let answer = through_connect(
        &state,
        &format!("GET /v1/items HTTP/1.1\r\nHost: {HOST}\r\nContent-Encoding: gzip\r\n\r\n"),
    )
    .await;
    assert!(answer.ends_with("ok"), "{answer}");
    let seen = served.await.unwrap();
    assert!(seen.starts_with("GET /v1/items HTTP/1.1\r\n"), "{seen}");
    assert!(refusal_audits(&mut audits).is_empty());
}

/// The audit metadata of the refused call `head` under one refused-calls rule
/// of `HOST` with `id`, through the door's check and its audit.
fn refused_call_audit(id: Option<&str>, head: &str) -> serde_json::Value {
    let (state, mut audits) = test_state();
    let mut rule = serde_json::json!({
        "match": HOST,
        "verdict": "deny",
        "transport": "direct",
        "rules": [
            { "method": "POST", "path": "/v1/keys" },
            { "headers": { "X-Op": "mint*" } },
        ]
    });
    if let Some(id) = id {
        rule["id"] = serde_json::json!(id);
    }
    let routes = crate::routing::parse_proxy_routes(&serde_json::json!([rule])).unwrap();
    apply_network_policy(
        &state,
        NetworkPolicy {
            routes,
            ..Default::default()
        },
    );
    let (_, RefusedCall::Refuse(block)) = refused_call(
        &state,
        TARGET,
        Scheme::Https,
        head,
        crate::refused_call::Body::NotRead,
    ) else {
        panic!("{head} is a refused call");
    };
    let seen = crate::blocked::SeenRequest {
        method: "GET".to_string(),
        path: "/v1/other".to_string(),
    };
    emit_refused_https(
        &state,
        TARGET,
        &block,
        Some(&seen),
        &crate::peer_process::ActorContext::unattributed(),
    );
    let events = refusal_audits(&mut audits);
    assert_eq!(events.len(), 1, "{events:?}");
    events[0]["metadata"].clone()
}

const MINT_BY_HEADER: &str =
    "GET /v1/other HTTP/1.1\r\nHost: api.example.test\r\nX-Op: minting\r\n\r\n";

#[test]
fn a_refused_call_audit_names_the_id_and_the_line_of_the_rule_that_refused_it() {
    assert_eq!(
        refused_call_audit(Some("acme-mint-keys"), MINT_BY_HEADER),
        serde_json::json!({ "reason": "refused-call", "rule": "acme-mint-keys", "line": 1 })
    );
}

#[test]
fn a_refused_call_audit_of_a_rule_without_an_id_names_only_its_line() {
    assert_eq!(
        refused_call_audit(None, MINT_BY_HEADER),
        serde_json::json!({ "reason": "refused-call", "line": 1 })
    );
}

const AWS_AUTH: &str = "Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261216/us-east-1/sts/aws4_request, SignedHeaders=host, Signature=abc";
const AWS_FORM: &str = "Content-Type: application/x-www-form-urlencoded";

/// The AWS classifier on `HOST`, an allow for every host, and a refused
/// `sts:AssumeRole*` by name.
fn named_policy() -> NetworkPolicy {
    let routes = crate::routing::parse_proxy_routes(&serde_json::json!([
        { "match": "*", "verdict": "allow", "transport": "direct" },
        {
            "match": HOST,
            "verdict": "deny",
            "transport": "direct",
            "refusal": { "reason": "refused-call", "note": "Refused by mixin aws-cli: calls that return real credentials" },
            "rules": [{ "call": "sts:AssumeRole*" }]
        }
    ]))
    .unwrap();
    let classifiers: Vec<crate::policy_schema::CallClassifier> =
        serde_json::from_value(serde_json::json!([{
            "source": "mixin aws-cli",
            "steps": crate::calls::fixtures::aws_steps(HOST),
        }]))
        .unwrap();
    NetworkPolicy {
        routes,
        default_verdict: Verdict::Deny,
        default_transport: Transport::Direct,
        calls: crate::calls::Classifiers::parse(&classifiers).unwrap(),
        ..Default::default()
    }
}

fn audits_of(audits: &mut mpsc::UnboundedReceiver<String>) -> Vec<serde_json::Value> {
    let mut events = Vec::new();
    while let Ok(event) = audits.try_recv() {
        events.push(serde_json::from_str(&event).unwrap());
    }
    events
}

fn form_post(extra: &str, body: &str) -> String {
    format!(
        "POST / HTTP/1.1\r\nHost: {HOST}\r\n{AWS_AUTH}\r\n{AWS_FORM}\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test]
async fn a_call_refused_by_name_is_shown_by_the_name_that_matched_whatever_the_header_says() {
    let (state, mut audits, served) = proxy_under(true, named_policy()).await;
    let answer = through_connect(
        &state,
        &form_post(
            "X-Amz-Target: AWSSecurityTokenServiceV20110615.GetCallerIdentity\r\n",
            "Action=AssumeRole&Version=2011-06-15",
        ),
    )
    .await;
    assert_eq!(
        crate::blocked::tests::parse(&answer).2,
        "Blocked by sandbox egress policy: sts:AssumeRole to api.example.test \
         (reason: refused-call). Refused by mixin aws-cli: calls that return real credentials. \
         This is not a response from api.example.test."
    );
    let events = refusal_audits(&mut audits);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["metadata"]["call"], "sts:AssumeRole");
    assert_eq!(
        events[0]["metadata"]["calls"],
        serde_json::json!(["sts:GetCallerIdentity", "sts:AssumeRole"])
    );
    assert_not_served(served).await;
}

#[tokio::test]
async fn a_compressed_body_a_name_needs_is_refused_by_its_method_and_path_and_says_why() {
    let (state, mut audits, served) = proxy_under(true, named_policy()).await;
    let answer = through_connect(
        &state,
        &format!(
            "POST / HTTP/1.1\r\nHost: {HOST}\r\n{AWS_AUTH}\r\n{AWS_FORM}\r\n\
             Content-Encoding: gzip\r\nContent-Length: 4\r\n\r\nabcd"
        ),
    )
    .await;
    assert_eq!(
        crate::blocked::tests::parse(&answer).2,
        "Blocked by sandbox egress policy: POST api.example.test/ (reason: refused-call). \
         Could not check it: the body is compressed. \
         Refused by mixin aws-cli: calls that return real credentials. \
         This is not a response from api.example.test."
    );
    let events = refusal_audits(&mut audits);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["metadata"]["unchecked"], "body_compressed");
    assert!(events[0]["metadata"].get("call").is_none(), "{events:?}");
    assert_not_served(served).await;
}

#[tokio::test]
async fn a_name_padded_past_the_limit_is_refused_as_not_a_call_name() {
    let (state, mut audits, served) = proxy_under(true, named_policy()).await;
    let padded = "A".repeat(crate::calls::MAX_CALL_NAME_BYTES);
    let answer = through_connect(
        &state,
        &format!(
            "GET /?Action={padded} HTTP/1.1\r\nHost: {HOST}\r\n{AWS_AUTH}\r\nContent-Length: 0\r\n\r\n"
        ),
    )
    .await;
    assert!(
        answer.contains("Could not check it: the name is not a call name."),
        "{answer}"
    );
    assert_eq!(
        refusal_audits(&mut audits)[0]["metadata"]["unchecked"],
        "name_not_call_name"
    );
    assert_not_served(served).await;
}

#[tokio::test]
async fn a_call_no_refused_call_names_goes_upstream_whole_and_its_audit_names_it() {
    let (state, mut audits, served) = proxy_under(true, named_policy()).await;
    let body = "Action=GetCallerIdentity&Version=2011-06-15";
    let answer = through_connect(&state, &form_post("", body)).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(served.await.unwrap().ends_with(body));
    let events = audits_of(&mut audits);
    let success = events
        .iter()
        .find(|event| event["result"] == "success")
        .unwrap_or_else(|| panic!("{events:?}"));
    assert_eq!(success["metadata"]["call"], "sts:GetCallerIdentity");
    assert_eq!(
        success["metadata"]["calls"],
        serde_json::json!(["sts:GetCallerIdentity"])
    );
}

#[tokio::test]
async fn a_call_is_named_before_injection_so_its_name_never_holds_a_credential() {
    let (state, mut audits, served) = proxy_under(true, named_policy()).await;
    state.credential_injections.write().unwrap().insert(
        HOST.to_string(),
        vec![CredentialInjection {
            credential_id: "some-credential".into(),
            header: "X-Amz-Target".to_string(),
            value: "S.RealSecretValue".to_string(),
            body: None,
            rules: Vec::new(),
            placeholder: None,
        }],
    );
    let answer = through_connect(
        &state,
        &format!(
            "POST / HTTP/1.1\r\nHost: {HOST}\r\n{AWS_AUTH}\r\n\
             X-Amz-Target: S.GetCallerIdentity\r\nContent-Length: 0\r\n\r\n"
        ),
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(served.await.unwrap().contains("S.RealSecretValue"));
    let events = audits_of(&mut audits);
    let text = serde_json::to_string(&events).unwrap();
    assert!(!text.contains("RealSecretValue"), "{text}");
    let success = events
        .iter()
        .find(|event| event["result"] == "success")
        .unwrap_or_else(|| panic!("{events:?}"));
    assert_eq!(success["metadata"]["call"], "sts:GetCallerIdentity");
}

#[tokio::test]
async fn a_call_refused_by_name_is_refused_on_a_plain_http_request() {
    let (state, mut audits, served) = proxy_under(false, named_policy()).await;
    let head = format!(
        "GET http://{HOST}/?Action=AssumeRole HTTP/1.1\r\nHost: {HOST}\r\n{AWS_AUTH}\r\n\r\n"
    );
    let answer = through_plain_http(&state, head, b"").await;
    assert!(
        answer.contains("sts:AssumeRole to api.example.test (reason: refused-call)"),
        "{answer}"
    );
    assert_eq!(
        refusal_audits(&mut audits)[0]["metadata"]["call"],
        "sts:AssumeRole"
    );
    assert_not_served(served).await;
}

#[tokio::test]
async fn a_plain_http_call_no_refused_call_names_is_audited_by_its_name() {
    let (state, mut audits, served) = proxy_under(false, named_policy()).await;
    let head = format!(
        "GET http://{HOST}/?Action=GetCallerIdentity HTTP/1.1\r\nHost: {HOST}\r\n{AWS_AUTH}\r\n\r\n"
    );
    let answer = through_plain_http(&state, head, b"").await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    served.await.unwrap();
    let events = audits_of(&mut audits);
    let success = events
        .iter()
        .find(|event| event["result"] == "success")
        .unwrap_or_else(|| panic!("{events:?}"));
    assert_eq!(success["metadata"]["call"], "sts:GetCallerIdentity");
}

/// The AWS classifier on `HOST`, and an allow for `HOST` only for calls
/// named `sts:Get*`.
fn allow_by_name_policy() -> NetworkPolicy {
    NetworkPolicy {
        routes: crate::routing::parse_proxy_routes(&serde_json::json!([{
            "match": HOST,
            "verdict": "allow",
            "transport": "direct",
            "tlsTerminate": true,
            "rules": [{ "call": "sts:Get*" }],
        }]))
        .unwrap(),
        ..named_policy()
    }
}

#[tokio::test]
async fn an_allow_by_name_reads_the_body_its_name_needs_and_sends_it_on_whole() {
    let (state, _audits, served) = proxy_under(true, allow_by_name_policy()).await;
    let body = "Action=GetCallerIdentity&Version=2011-06-15";
    let answer = through_connect(&state, &form_post("", body)).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(served.await.unwrap().ends_with(body));
}

#[tokio::test]
async fn a_body_read_for_a_name_that_could_not_be_read_whole_is_refused_whatever_else_allows_it() {
    let mut policy = allow_by_name_policy();
    policy.routes = crate::routing::parse_proxy_routes(&serde_json::json!([{
        "match": HOST,
        "verdict": "allow",
        "transport": "direct",
        "tlsTerminate": true,
        "rules": [{ "call": "sts:Get*" }, { "method": "POST" }],
    }]))
    .unwrap();
    let (state, _audits, served) = proxy_under(true, policy).await;
    let answer = through_connect(
        &state,
        &format!(
            "POST / HTTP/1.1\r\nHost: {HOST}\r\n{AWS_AUTH}\r\n{AWS_FORM}\r\n\
             Transfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n4\r\nabcd\r\n0\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(
        crate::blocked::tests::parse(&answer).2,
        "Blocked by sandbox egress policy: POST api.example.test/ (reason: refused-call). \
         Could not check it: the body is compressed. \
         This is not a response from api.example.test."
    );
    assert_not_served(served).await;
}
