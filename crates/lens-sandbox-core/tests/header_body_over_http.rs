//! The real plaintext proxy must fill a path-scoped header and body together.

use std::net::SocketAddr;
use std::sync::Arc;

use lens_sandbox_core::ca::EphemeralCa;
use lens_sandbox_core::egress::Egress;
use lens_sandbox_core::peer_process::ActorContext;
use lens_sandbox_core::proxy::{ProxyState, serve_explicit};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

struct TestEndpoint(SocketAddr);

#[async_trait::async_trait]
impl Egress for TestEndpoint {
    async fn resolve(&self, _: &str, _: u16) -> std::io::Result<SocketAddr> {
        Ok("192.0.2.10:80".parse().unwrap())
    }

    async fn connect(&self, _: SocketAddr) -> std::io::Result<TcpStream> {
        TcpStream::connect(self.0).await
    }

    async fn bind_udp(&self, local: SocketAddr) -> std::io::Result<UdpSocket> {
        UdpSocket::bind(local).await
    }
}

async fn request_with_body(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(stream.read_u8().await.unwrap());
    }
    let head = String::from_utf8(bytes.clone()).unwrap();
    let length: usize = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().unwrap())
        })
        .unwrap();
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.unwrap();
    bytes.extend(body);
    String::from_utf8(bytes).unwrap()
}

#[tokio::test]
async fn a_plain_http_path_scoped_injection_fills_both_header_and_body() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let endpoint = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let state = ProxyState::for_host_with_egress(
            Arc::new(EphemeralCa::new().unwrap()), vec![],
            Arc::new(TestEndpoint(endpoint.local_addr().unwrap())),
        );
        let policy = serde_json::json!({
            "type": "policy",
            "network": {"allowedRoutes": [{"match": "api.example.com", "verdict": "allow", "transport": "direct"}], "defaultVerdict": "deny", "defaultTransport": "direct"},
            "credentials": [{"id": "api", "placeholder": "P", "injections": [{
                "injectionType": "header", "domain": "api.example.com", "header": "Authorization", "value": "Bearer real-header",
                "bodyField": "token", "bodyValue": "real-body", "rules": [{"path": "/api/send"}]
            }]}]
        });
        lens_sandbox_core::client::apply_policy_frame(&policy.to_string(), &state).await.unwrap();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = endpoint.accept().await.unwrap();
            let request = request_with_body(&mut stream).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            request
        });
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(proxy.local_addr().unwrap()).await.unwrap();
        let (server, _) = proxy.accept().await.unwrap();
        let serving = tokio::spawn(serve_explicit(server, ActorContext::unattributed(), state));
        client.write_all(b"POST http://api.example.com/api/send HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer P\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\nConnection: close\r\n\r\ntoken=P").await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        serving.await.unwrap().unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&response));
        let observed = upstream.await.unwrap();
        assert!(observed.starts_with("POST /api/send HTTP/1.1"), "{observed}");
        assert!(observed.contains("Authorization: Bearer real-header"), "{observed}");
        assert!(observed.ends_with("token=real-body"), "{observed}");
    }).await.expect("the local HTTP exchange completes");
}
