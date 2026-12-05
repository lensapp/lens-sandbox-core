//! The package gate on the doors the MITM tests do not reach: the plain
//! `http://` door, and an `egress.tcp` splice of a registry host.

use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HOST: &str = "npm.example.test";
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

fn gated_policy(tcp_egress: Vec<RouteRule>) -> NetworkPolicy {
    use crate::policy_schema::{PackageEcosystem, PackageGatePolicy, PackageRegistry};
    let routes = crate::routing::parse_proxy_routes(&serde_json::json!([
        { "match": "*", "verdict": "allow", "transport": "direct" }
    ]))
    .unwrap()
    .into_iter()
    .map(|parsed| parsed.rule)
    .collect();
    let gate = crate::package_gate::PackageGate::from_policy(&PackageGatePolicy {
        registries: vec![PackageRegistry {
            host: HOST.to_string(),
            ecosystem: PackageEcosystem::Npm,
            path_prefix: None,
            exclude: Vec::new(),
        }],
    })
    .unwrap();
    NetworkPolicy {
        routes,
        default_verdict: Verdict::Deny,
        default_transport: Transport::Direct,
        tcp_egress,
        package_gate: Arc::new(gate),
        ..Default::default()
    }
}

/// A proxy under `policy` whose plain-HTTP dials to `HOST` reach an origin that
/// answers one request; the handle gives the head the origin was sent.
async fn gated_proxy(
    policy: NetworkPolicy,
    port: u16,
) -> (
    Arc<ProxyState>,
    mpsc::UnboundedReceiver<String>,
    tokio::task::JoinHandle<String>,
) {
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (state, audits) = test_state_on(TestNetwork::Serving {
        name: HOST,
        target: SocketAddr::new("203.0.113.9".parse().unwrap(), port),
        origin: origin.local_addr().unwrap(),
    });
    apply_network_policy(&state, policy);
    state.set_package_blocklist(
        crate::package_gate::VersionedBlocklist::new(
            "v1".to_string(),
            crate::package_gate::PackageBlocklist::from_keys(
                vec![crate::package_gate::package_key(
                    crate::policy_schema::PackageEcosystem::Npm,
                    "evil-pkg",
                    None,
                )],
                Vec::new(),
            ),
        )
        .unwrap(),
    );
    let served = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        stream.write_all(OK).await.unwrap();
        stream.shutdown().await.ok();
        String::from_utf8(head).unwrap()
    });
    (state, audits, served)
}

async fn plain_http(state: &Arc<ProxyState>, path: &str) -> String {
    let (mut client, server) = socket_pair().await;
    let head = format!(
        "GET http://{HOST}{path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: keep-alive\r\n\r\n"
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
    String::from_utf8(answer).unwrap()
}

#[tokio::test]
async fn a_plain_http_registry_request_is_sent_alone_so_the_next_is_checked() {
    let (state, _audits, served) = gated_proxy(gated_policy(Vec::new()), 80).await;
    let answer = plain_http(&state, "/evil-pkg").await;
    assert!(answer.ends_with("ok"), "{answer}");
    let head = served.await.unwrap();
    assert!(head.contains("Connection: close\r\n"), "{head}");
    assert!(!head.contains("keep-alive"), "{head}");
}

#[tokio::test]
async fn a_malicious_download_on_the_plain_http_door_is_refused_and_audited() {
    let (state, mut audits, served) = gated_proxy(gated_policy(Vec::new()), 80).await;
    let answer = plain_http(&state, "/evil-pkg/-/evil-pkg-1.0.0.tgz").await;
    assert_eq!(
        crate::blocked::tests::parse(&answer).1,
        Some("malicious-package"),
        "{answer}"
    );
    let mut refused = Vec::new();
    while let Ok(event) = audits.try_recv() {
        let event: serde_json::Value = serde_json::from_str(&event).unwrap();
        if event["metadata"]["reason"] == "malicious-package" {
            refused.push(event);
        }
    }
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert_eq!(refused[0]["metadata"]["package"], "evil-pkg");
    assert!(
        tokio::time::timeout(Duration::from_millis(200), served)
            .await
            .is_err(),
        "a refused download must never reach the origin"
    );
}

#[tokio::test]
async fn a_tcp_allow_never_splices_a_registry_the_gate_checks() {
    let target = format!("{HOST}:443");
    let tcp = crate::routing::parse_tcp_egress(&serde_json::json!([
        { "match": target, "verdict": "allow" }
    ]))
    .unwrap();
    let (state, mut audits, _served) = gated_proxy(gated_policy(tcp), 443).await;
    let (mut client, server) = socket_pair().await;
    let handler_state = state.clone();
    tokio::spawn(async move {
        handle_connect(
            server,
            &format!("{HOST}:443"),
            &test_actor(),
            &handler_state,
        )
        .await
    });
    let answer = read_response(&mut client).await;
    assert!(!answer.starts_with("HTTP/1.1 200"), "{answer}");
    let mut reasons = Vec::new();
    while let Ok(event) = audits.try_recv() {
        let event: serde_json::Value = serde_json::from_str(&event).unwrap();
        reasons.push(event["metadata"]["reason"].clone());
    }
    assert!(
        reasons.contains(&serde_json::json!("tcp_lifts_package_gate")),
        "{reasons:?}"
    );
}
