use std::collections::HashMap;
use std::io;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_tungstenite::tungstenite::Utf8Bytes;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{HeaderValue, Uri};
use tokio_tungstenite::tungstenite::protocol::Message;

use crate::activity::ActivityStream;
use crate::config::{CoreConfig, SandboxMode};
use crate::connector;
use crate::gate;
use crate::protocol::{CredentialDecision, MessagePeek, RequestDecision};
use crate::proxy::ProxyState;
use crate::routing::parse_routes_with;

const DEFAULT_WATCH_WAIT_MS: u64 = 5_000;

/// Factory that creates per-session handlers.
pub trait SandboxDispatcher: Send + Sync + 'static {
    fn new_session(&self) -> Box<dyn SessionHandler>;
}

/// Handles messages for a single WebSocket session.
#[async_trait]
pub trait SessionHandler: Send + Sync {
    /// Returns the session's activity stream for watch mode support.
    fn activity(&self) -> &ActivityStream;

    /// Dispatch a message the core client didn't handle (not policy, not watch).
    /// raw_text is the original JSON. tx sends serialized JSON string responses.
    async fn dispatch(&self, raw_text: &str, tx: &mpsc::UnboundedSender<String>);

    /// Called after a policy message is applied (proxy upstream, routes, CA cert).
    /// `env` contains project-level environment variables from Lens Sandbox.
    /// Default is a no-op.
    async fn on_policy(&self, _env: HashMap<String, String>) {}

    /// Called before [`Self::on_policy`] when the policy frame carried `files`,
    /// with what became of each, as the host is told. Default is a no-op.
    async fn on_policy_files(&self, _report: &crate::protocol::PolicyFilesReport) {}

    /// Cleanup on session end (kill processes, abort tasks).
    async fn shutdown(&self);
}

pub async fn run(
    config: &CoreConfig,
    proxy_state: &Option<Arc<ProxyState>>,
    placed: &PlacedFiles,
    dispatcher: &dyn SandboxDispatcher,
) {
    let (ws_url, token) = match &config.mode {
        SandboxMode::Server { ws_url, token } => (ws_url.as_str(), token.as_str()),
        SandboxMode::Standalone { .. } => panic!("client::run() requires server mode"),
    };

    let mut reconnect_delay = Duration::from_secs(5);
    let max_delay = Duration::from_secs(60);
    let last_activity = Arc::new(Mutex::new(Instant::now()));

    // Idle timeout checker — only spawned when the caller explicitly enabled
    // the timer via IDLE_TIMEOUT_MS. The library default is "stay running" so
    // managed-lifecycle sandboxes (agent) don't self-terminate; the
    // shell-sandbox provisioner opts in by setting the env var.
    if let Some(idle_timeout) = config.idle_timeout {
        let last_activity_idle = last_activity.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                let last = *last_activity_idle.lock().await;
                if last.elapsed() >= idle_timeout {
                    tracing::info!("Idle for {}s, shutting down", idle_timeout.as_secs());
                    std::process::exit(0);
                }
            }
        });
    }

    loop {
        let session = dispatcher.new_session();
        match connect_and_run(ws_url, token, &last_activity, proxy_state, placed, session).await {
            ConnectionResult::Rejected => {
                tracing::error!("Connection rejected before handshake, exiting");
                std::process::exit(1);
            }
            ConnectionResult::VersionMismatch => {
                // Detailed mismatch already logged by handle_policy
                std::process::exit(1);
            }
            ConnectionResult::Disconnected(code) => {
                tracing::info!(code = ?code, "Disconnected");
                let jitter = rand::random_range(0u64..1000);
                let delay = reconnect_delay.min(max_delay) + Duration::from_millis(jitter);
                tracing::info!("Reconnecting in {}ms...", delay.as_millis());
                tokio::time::sleep(delay).await;
                reconnect_delay = (reconnect_delay * 2).min(max_delay);
            }
            ConnectionResult::Connected => {
                reconnect_delay = Duration::from_secs(5);
            }
        }
    }
}

#[allow(dead_code)]
pub enum ConnectionResult {
    Connected,
    Rejected,
    Disconnected(Option<u16>),
    VersionMismatch,
}

async fn connect_and_run(
    ws_url: &str,
    token: &str,
    last_activity: &Arc<Mutex<Instant>>,
    proxy_state: &Option<Arc<ProxyState>>,
    placed: &PlacedFiles,
    session: Box<dyn SessionHandler>,
) -> ConnectionResult {
    tracing::info!("Connecting to Lens Sandbox: {}", ws_url);

    // Parse the URL up front so we can dispatch on scheme. `http::Uri`
    // accepts any scheme; the scheme check below is ours and is more
    // useful than tungstenite's "ws/wss only" rejection because it
    // covers vsock:// too.
    let uri = match Uri::from_str(ws_url) {
        Ok(u) => u,
        Err(e) => {
            tracing::error!("Invalid URL: {e}");
            return ConnectionResult::Rejected;
        }
    };
    // RFC 3986 §3.1: scheme is case-insensitive. Normalise once here so
    // every downstream comparison (the `vsock` branch below, `for_scheme`,
    // `bootstrap_dns_hosts`) sees the same lower-cased value.
    let scheme = uri.scheme_str().unwrap_or("").to_ascii_lowercase();
    let connector = match connector::for_scheme(&scheme) {
        Some(c) => c,
        None => {
            tracing::error!("Unsupported URL scheme: {scheme:?}");
            return ConnectionResult::Rejected;
        }
    };

    // Tungstenite's `IntoClientRequest` only accepts ws:// / wss:// — for
    // vsock we hand it a ws:// stand-in with the same authority + path.
    // The actual bytes travel over whatever stream the connector returns;
    // the URL just populates the handshake's Host + Request-URI lines.
    // A missing authority is a configuration bug, not a transient I/O
    // failure — reject up front so the reconnect loop doesn't spin.
    let handshake_url = if scheme == "vsock" {
        let Some(auth) = uri.authority().map(|a| a.as_str()) else {
            tracing::error!("vsock URL missing CID:PORT authority: {ws_url}");
            return ConnectionResult::Rejected;
        };
        let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        format!("ws://{auth}{pq}")
    } else {
        ws_url.to_string()
    };
    let mut request = match handshake_url.into_client_request() {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("Invalid WebSocket URL: {e}");
            return ConnectionResult::Rejected;
        }
    };

    let auth_value = match HeaderValue::from_str(&format!("Bearer {token}")) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("Invalid token for header: {e}");
            return ConnectionResult::Rejected;
        }
    };
    request.headers_mut().insert("Authorization", auth_value);
    request.headers_mut().insert(
        crate::protocol::PACKAGE_BLOCKLIST_VERSION_HEADER,
        held_blocklist_version(proxy_state),
    );

    // Open the byte transport. For ws:// / wss:// this is a DNS-resolved,
    // SO_MARK'd TCP socket (same iptables-bypass dance as before the seam
    // existed); for vsock:// it's a direct AF_VSOCK connection.
    // `InvalidInput` means the URL itself is malformed (no host, missing
    // vsock port, unknown CID alias) — Reject instead of retrying.
    let stream = match connector.connect(&uri).await {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
            tracing::error!("Transport rejected URL: {e}");
            return ConnectionResult::Rejected;
        }
        Err(e) => {
            tracing::warn!("Transport connect failed (will retry): {e}");
            return ConnectionResult::Disconnected(None);
        }
    };

    // `client_async_tls_with_config` is TLS-on-demand: it only wraps the
    // stream in TLS when the request URI is wss://. ws:// and our
    // ws://-rewritten vsock URLs go through it as plain MaybeTlsStream,
    // so the wss production path is bit-for-bit identical to pre-seam.
    let tls = match hub_tls(&scheme, rustls_native_certs::load_native_certs) {
        Ok(tls) => tls,
        Err(e @ HubTlsError::NoRoots(_)) => {
            tracing::warn!("WebSocket connection failed (will retry): {e}");
            return ConnectionResult::Disconnected(None);
        }
        Err(e @ HubTlsError::Config(_)) => {
            tracing::error!("{e}");
            return ConnectionResult::Rejected;
        }
    };
    let ws_stream =
        match tokio_tungstenite::client_async_tls_with_config(request, stream, None, tls).await {
            Ok((stream, _response)) => stream,
            Err(e) => {
                let is_auth_rejection = matches!(
                    &e,
                    tokio_tungstenite::tungstenite::Error::Http(response)
                        if response.status() == 401 || response.status() == 403
                );
                if is_auth_rejection {
                    tracing::error!("WebSocket connection rejected (auth): {e}");
                    return ConnectionResult::Rejected;
                }
                tracing::warn!("WebSocket connection failed (will retry): {e}");
                return ConnectionResult::Disconnected(None);
            }
        };

    tracing::info!("Connected to Lens Sandbox");

    let (write, mut read) = ws_stream.split();
    let (tx, rx) = mpsc::unbounded_channel::<String>();

    // Wire audit sender so the proxy can emit audit events back to Lens Sandbox
    if let Some(state) = proxy_state {
        state.connect_audit(tx.clone());
    }

    let (stop_writer, stop) = oneshot::channel();
    let writer_task = tokio::spawn(write_messages(write, rx, stop, proxy_state.clone()));

    let mut close_code = None;

    while let Some(msg_result) = read.next().await {
        match msg_result {
            Ok(Message::Text(text)) => {
                // Peek at the type field to decide core vs delegate
                let msg_type = match serde_json::from_str::<MessagePeek>(&text) {
                    Ok(peek) => peek.msg_type,
                    Err(e) => {
                        tracing::error!("Failed to parse message: {e}");
                        tracing::debug!("Raw message: {text}");
                        continue;
                    }
                };

                match msg_type.as_str() {
                    "policy" => match handle_policy(&text, proxy_state, placed).await {
                        // Policy messages (initial policy on connect + periodic
                        // credential refresh) are deliberately NOT counted as activity
                        // so idle sandboxes still hit the shutdown timer.
                        PolicyResult::Ok(applied) => {
                            if let Some(report) = &applied.files {
                                send_policy_files(&tx, report);
                                session.on_policy_files(report).await;
                            }
                            session.on_policy(applied.env).await;
                        }
                        PolicyResult::VersionMismatch { server_min, client } => {
                            tracing::error!(
                                %server_min, %client,
                                "sandbox protocol too old — exiting for recycle"
                            );
                            session.shutdown().await;
                            drop(tx);
                            let _ = stop_writer.send(());
                            let _ = writer_task.await;
                            clear_audit_tx(proxy_state);
                            return ConnectionResult::VersionMismatch;
                        }
                    },
                    "watch" => {
                        *last_activity.lock().await = Instant::now();
                        let activity = session.activity().clone();
                        let tx = tx.clone();
                        tokio::spawn(async move {
                            handle_watch(&tx, &activity, &text).await;
                        });
                    }
                    "request_decision" => {
                        if let Some(state) = proxy_state {
                            handle_request_decision(state, &text);
                        } else {
                            tracing::warn!("request_decision received without proxy state");
                        }
                    }
                    "credential_decision" => {
                        if let Some(state) = proxy_state {
                            handle_credential_decision(state, &text);
                        } else {
                            tracing::warn!("credential_decision received without proxy state");
                        }
                    }
                    "package_blocklist" => {
                        if let Some(state) = proxy_state {
                            handle_package_blocklist(state, &text);
                        } else {
                            tracing::warn!("package_blocklist received without proxy state");
                        }
                    }
                    "package_blocklist_delta" => {
                        if let Some(state) = proxy_state {
                            handle_package_blocklist_delta(state, &text, &tx);
                        } else {
                            tracing::warn!("package_blocklist_delta received without proxy state");
                        }
                    }
                    _ => {
                        *last_activity.lock().await = Instant::now();
                        session.dispatch(&text, &tx).await;
                    }
                }
            }
            Ok(Message::Close(frame)) => {
                close_code = frame.map(|f| f.code.into());
                break;
            }
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {}
            Ok(_) => {}
            Err(e) => {
                tracing::error!("WebSocket error: {e}");
                break;
            }
        }
    }

    session.shutdown().await;
    drop(tx);
    let _ = stop_writer.send(());
    let _ = writer_task.await;
    clear_audit_tx(proxy_state);

    ConnectionResult::Disconnected(close_code)
}

/// Why the hub WebSocket has no TLS config.
#[derive(Debug)]
enum HubTlsError {
    NoRoots(Vec<rustls_native_certs::Error>),
    Config(rustls::Error),
}

impl std::fmt::Display for HubTlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoRoots(errors) => {
                write!(
                    f,
                    "no native root CA certificates found (errors: {errors:?})"
                )
            }
            Self::Config(e) => write!(f, "TLS config for the WebSocket failed: {e}"),
        }
    }
}

impl From<rustls::Error> for HubTlsError {
    fn from(e: rustls::Error) -> Self {
        Self::Config(e)
    }
}

/// The TLS of a wss:// hub WebSocket over [`crate::tls::provider`], with the roots that `load` reads, as tungstenite trusted them; other schemes read no roots.
fn hub_tls(
    scheme: &str,
    load: impl FnOnce() -> rustls_native_certs::CertificateResult,
) -> Result<Option<tokio_tungstenite::Connector>, HubTlsError> {
    if scheme != "wss" {
        return Ok(None);
    }
    let loaded = load();
    for error in &loaded.errors {
        tracing::warn!("native root CA certificate loading error: {error}");
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(loaded.certs);
    if roots.is_empty() {
        return Err(HubTlsError::NoRoots(loaded.errors));
    }
    Ok(Some(tokio_tungstenite::Connector::Rustls(Arc::new(
        crate::tls::client_config_trusting(roots)?,
    ))))
}

/// Writes the messages `rx` carries to the connection until `stop` fires, or
/// its sender drops, or a write fails. The failure events it did not write,
/// the one being written and those still queued, are then held for the next
/// connection ([`ProxyState::hold_unwritten`]): a connection lost with a
/// refusal still queued must not lose its count. Anything else unwritten is
/// let go.
async fn write_messages<S: futures_util::Sink<Message>>(
    write: S,
    mut rx: mpsc::UnboundedReceiver<String>,
    mut stop: oneshot::Receiver<()>,
    proxy_state: Option<Arc<ProxyState>>,
) {
    let mut write = std::pin::pin!(write);
    let mut unwritten = Vec::new();
    loop {
        let text = tokio::select! {
            biased;
            _ = &mut stop => break,
            text = rx.recv() => match text {
                Some(text) => Utf8Bytes::from(text),
                None => break,
            },
        };
        let written = tokio::select! {
            biased;
            _ = &mut stop => false,
            sent = write.send(Message::Text(text.clone())) => sent.is_ok(),
        };
        if !written {
            unwritten.push(text);
            break;
        }
        if let Some(state) = &proxy_state {
            state.audit_written(text.as_str());
        }
    }
    rx.close();
    while let Ok(text) = rx.try_recv() {
        unwritten.push(text.into());
    }
    if let Some(state) = proxy_state {
        state.hold_unwritten(unwritten.iter().map(Utf8Bytes::as_str));
    }
}

/// Drop the audit-channel sender clone held in `ProxyState` so the next
/// gate call sees an unwired channel and fails closed immediately. The
/// sender clone outlives the writer task (which owned the matching
/// receiver), and without this clear it would keep `audit_tx.is_some()`
/// while every `send()` errors silently — parking gate requests for the
/// full `DECISION_TIMEOUT` until the next reconnect overwrites it.
fn clear_audit_tx(proxy_state: &Option<Arc<ProxyState>>) {
    if let Some(state) = proxy_state {
        *state.audit_tx.lock().unwrap() = None;
    }
}

/// Rewrite proxy env vars in incoming messages to point at the local proxy.
/// Ensure proxy env vars point at the local proxy in every message.
/// If the message has no env map, create one. Always sets HTTPS_PROXY/HTTP_PROXY
/// so child processes route through the local proxy regardless of what Lens Sandbox sent.
pub fn rewrite_proxy_env(env: &mut Option<HashMap<String, String>>, proxy_addr: &str) {
    let env_map = env.get_or_insert_with(HashMap::new);

    // Set both HTTPS_PROXY and HTTP_PROXY — the sandbox proxy handles both
    // CONNECT tunnels (HTTPS) and HTTP forward proxy requests (plain HTTP).
    let local_proxy = format!("http://{proxy_addr}");
    for key in &["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
        env_map.insert(key.to_string(), local_proxy.clone());
    }
    env_map.remove("NO_PROXY");
    env_map.remove("no_proxy");
}

/// Bridge a typed message channel to the core's `String` WebSocket sender.
/// Spawns a task that serializes each outgoing message to JSON.
pub fn bridge_tx<T: serde::Serialize + Send + 'static>(
    core_tx: &mpsc::UnboundedSender<String>,
) -> mpsc::UnboundedSender<T> {
    let (msg_tx, mut msg_rx) = mpsc::unbounded_channel::<T>();
    let core_tx = core_tx.clone();
    tokio::spawn(async move {
        while let Some(msg) = msg_rx.recv().await {
            match serde_json::to_string(&msg) {
                Ok(text) => {
                    if core_tx.send(text).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    tracing::error!("Failed to serialize outgoing message: {e}");
                }
            }
        }
    });
    msg_tx
}

/// Parse a `request_decision` frame and resolve the matching gate entry.
/// No reply is sent back: the held request waits on the gate's watch
/// channel and resumes itself once the decision lands.
fn handle_request_decision(state: &Arc<ProxyState>, raw_text: &str) {
    let parsed: RequestDecision = match serde_json::from_str(raw_text) {
        Ok(d) => d,
        Err(e) => {
            tracing::error!("failed to parse request_decision: {e}");
            return;
        }
    };
    if !gate::resolve_pending(state, &parsed.id, parsed.decision) {
        tracing::warn!(id = %parsed.id, "request_decision had no matching pending entry");
    }
}

/// Parse a `credential_decision` frame and resolve the matching credential
/// gate entry. Mirror of [`handle_request_decision`] — on `Allow`, the held
/// request waits for the follow-up `policy` frame that arms
/// `Credential.injections` for the credential before forwarding; on
/// `Deny` / `Timeout` the held request fails closed.
fn handle_credential_decision(state: &Arc<ProxyState>, raw_text: &str) {
    let parsed: CredentialDecision = match serde_json::from_str(raw_text) {
        Ok(d) => d,
        Err(e) => {
            tracing::error!("failed to parse credential_decision: {e}");
            return;
        }
    };
    if !gate::resolve_credential_pending(state, &parsed.id, parsed.decision) {
        tracing::warn!(
            id = %parsed.id,
            "credential_decision had no matching pending entry"
        );
    }
}

/// The version a sandbox reports on connect, or none.
fn held_blocklist_version(proxy_state: &Option<Arc<ProxyState>>) -> HeaderValue {
    proxy_state
        .as_ref()
        .and_then(|state| state.package_blocklist_version())
        .and_then(|version| HeaderValue::from_str(&version).ok())
        .unwrap_or(HeaderValue::from_static(
            crate::protocol::NO_PACKAGE_BLOCKLIST,
        ))
}

fn decode_blocklist(list_b64: &str) -> Result<crate::package_gate::PackageBlocklist, String> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(list_b64)
        .map_err(|e| e.to_string())?;
    crate::package_gate::PackageBlocklist::from_bytes(&bytes)
}

/// A list the proxy cannot read leaves the previous one in place.
fn handle_package_blocklist(state: &ProxyState, raw_text: &str) {
    let list = serde_json::from_str::<crate::protocol::PackageBlocklistFrame>(raw_text)
        .map_err(|e| e.to_string())
        .and_then(|frame| {
            let list = decode_blocklist(&frame.list_b64)?;
            crate::package_gate::VersionedBlocklist::new(frame.version, list)
        });
    match list {
        Ok(held) => {
            tracing::info!(version = %held.version(), entries = held.list().len(), "package blocklist updated");
            state.set_package_blocklist(held);
        }
        Err(e) => {
            tracing::error!("package_blocklist frame refused, keeping the previous list: {e}")
        }
    }
}

/// A delta that does not apply to the held list leaves it in place and asks
/// the host for the full list.
fn handle_package_blocklist_delta(
    state: &ProxyState,
    raw_text: &str,
    tx: &mpsc::UnboundedSender<String>,
) {
    let delta = serde_json::from_str::<crate::protocol::PackageBlocklistDeltaFrame>(raw_text)
        .map_err(|e| e.to_string())
        .and_then(|frame| {
            let add = decode_blocklist(&frame.add_b64)?;
            let remove = decode_blocklist(&frame.remove_b64)?;
            Ok((frame, add, remove))
        });
    let held = match delta {
        Err(e) => {
            tracing::error!(
                "package_blocklist_delta frame refused, keeping the previous list: {e}"
            );
            state.package_blocklist_version()
        }
        Ok((frame, add, remove)) => {
            match state.change_package_blocklist(&frame.base, frame.version, &add, &remove) {
                Ok(()) => return,
                Err(held) => {
                    tracing::warn!(base = %frame.base, ?held, "package_blocklist_delta not applied, asking for the full list");
                    held
                }
            }
        }
    };
    send_blocklist_stale(tx, held);
}

fn send_blocklist_stale(tx: &mpsc::UnboundedSender<String>, version: Option<String>) {
    match serde_json::to_string(&crate::protocol::PackageBlocklistStale { version }) {
        Ok(text) => {
            let _ = tx.send(text);
        }
        Err(e) => tracing::warn!(error = %e, "could not encode package_blocklist_stale"),
    }
}

/// Handle a watch request: subscribe to the activity stream, collect events until
/// the deadline, and send back a watch_result with the accumulated output.
async fn handle_watch(
    tx: &mpsc::UnboundedSender<String>,
    activity: &ActivityStream,
    raw_text: &str,
) {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct WatchMessage {
        id: String,
        #[serde(default)]
        wait_ms: Option<u64>,
    }

    let msg: WatchMessage = match serde_json::from_str(raw_text) {
        Ok(m) => m,
        Err(e) => {
            tracing::error!("Failed to parse watch message: {e}");
            return;
        }
    };

    let mut rx = activity.subscribe();
    let deadline = tokio::time::Instant::now()
        + Duration::from_millis(msg.wait_ms.unwrap_or(DEFAULT_WATCH_WAIT_MS));
    let mut output = String::new();
    const MAX_WATCH_OUTPUT: usize = 256 * 1024; // 256 KB cap

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        if output.len() >= MAX_WATCH_OUTPUT {
            output.push_str("\x1b[90m[...output truncated...]\x1b[0m\n");
            break;
        }
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Ok(event)) => {
                output.push_str(&event.summary);
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(n))) => {
                output.push_str(&format!("\x1b[90m[...{n} events skipped...]\x1b[0m\n"));
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }

    let result = serde_json::json!({
        "type": "watch_result",
        "id": msg.id,
        "output": output,
    });
    let _ = tx.send(result.to_string());
}

enum PolicyResult {
    Ok(GuestPolicy),
    VersionMismatch { server_min: String, client: String },
}

/// What a policy frame left for the session: its env, and what became of its files when it carried any.
#[derive(Default)]
struct GuestPolicy {
    env: HashMap<String, String>,
    files: Option<crate::protocol::PolicyFilesReport>,
}

/// A policy frame judged into the proxy, with what it leaves for whoever owns the workload's filesystem.
enum JudgedPolicy {
    Ok {
        env: HashMap<String, String>,
        files: Option<Vec<crate::protocol::TempFile>>,
        files_id: Option<String>,
        upstream_ca: Option<String>,
    },
    VersionMismatch {
        server_min: String,
        client: String,
    },
    /// A frame this crate cannot read; nothing was applied and the files on disk stay.
    Malformed(String),
}

/// The placeholders this credential's token answers hand out or match, once
/// each, other than its own: another credential may own one of them, and then
/// that credential gates it.
/// The domain an injection serves, armed or not.
fn injection_domain(inj: &crate::policy_schema::CredentialInjection) -> &str {
    use crate::policy_schema::CredentialInjection;
    match inj {
        CredentialInjection::Header { domain, .. }
        | CredentialInjection::UriPlaceholder { domain, .. }
        | CredentialInjection::AuthorizationPlaceholder { domain, .. }
        | CredentialInjection::AwsSigv4 { domain, .. }
        | CredentialInjection::OauthTokenAnswer { domain, .. }
        | CredentialInjection::OauthRefreshAnswer { domain, .. } => domain,
    }
}

fn answered_placeholders(
    cred: &crate::policy_schema::Credential,
) -> std::collections::BTreeSet<&str> {
    let answered = cred.injections.iter().flat_map(|inj| match inj {
        crate::policy_schema::CredentialInjection::OauthTokenAnswer { access_token, .. } => {
            vec![access_token.as_str()]
        }
        crate::policy_schema::CredentialInjection::OauthRefreshAnswer {
            refresh_token,
            access_token,
            ..
        } => vec![access_token.as_str(), refresh_token.as_str()],
        crate::policy_schema::CredentialInjection::Header { .. }
        | crate::policy_schema::CredentialInjection::UriPlaceholder { .. }
        | crate::policy_schema::CredentialInjection::AuthorizationPlaceholder { .. }
        | crate::policy_schema::CredentialInjection::AwsSigv4 { .. } => vec![],
    });
    // An unarmed answer has no access token yet, and an empty string is no
    // placeholder.
    answered
        .filter(|placeholder| {
            !placeholder.is_empty() && Some(*placeholder) != cred.placeholder.as_deref()
        })
        .collect()
}

/// Per-credential state that injections mutate. Keeps `apply_injection`
/// free of the orchestration noise and makes testing individual injection
/// kinds easier.
struct CredentialApply<'a> {
    injection_map: &'a mut HashMap<String, Vec<crate::proxy::CredentialInjection>>,
    uri_placeholder_map: &'a mut HashMap<String, Vec<(String, String)>>,
    token_answer_map: &'a mut HashMap<String, Vec<crate::token_answer::TokenAnswer>>,
    aws_config_map: &'a mut HashMap<String, crate::aws_sigv4::AwsSigv4Config>,
    aws_domains: &'a mut Vec<String>,
    header_count: &'a mut usize,
}

/// Route a single [`CredentialInjection`] variant to the matching runtime
/// state map. The compiler enforces that every variant is handled — adding
/// a new `InjectionType` will surface here as a missing match arm.
fn apply_injection(
    cred_id: &str,
    cred_placeholder: Option<&str>,
    inj: &crate::policy_schema::CredentialInjection,
    state: &mut CredentialApply<'_>,
) {
    match inj {
        crate::policy_schema::CredentialInjection::Header {
            domain,
            header,
            value,
            body_field,
            body_value,
            rules,
        } => {
            let body = match (body_field, body_value) {
                (None, None) => None,
                (Some(field), Some(value)) => Some(crate::body_field::BodyField {
                    field: field.clone(),
                    value: value.clone(),
                }),
                _ => {
                    tracing::error!(
                        cred_id,
                        domain = %domain,
                        "dropping header injection: bodyField and bodyValue must be set together"
                    );
                    return;
                }
            };
            state
                .injection_map
                .entry(domain.to_lowercase())
                .or_default()
                .push(crate::proxy::CredentialInjection {
                    fills: None,
                    header: header.clone(),
                    value: value.clone(),
                    body,
                    rules: rules.clone(),
                });
            *state.header_count += 1;
        }
        crate::policy_schema::CredentialInjection::UriPlaceholder { domain, value, .. } => {
            let domain = domain.to_lowercase();
            let Some(placeholder) = cred_placeholder else {
                tracing::error!(
                    cred_id,
                    domain = %domain,
                    "dropping uriPlaceholder injection: parent credential has no placeholder"
                );
                return;
            };
            if value.is_empty() {
                tracing::error!(
                    cred_id,
                    domain = %domain,
                    "dropping uriPlaceholder injection: value is empty"
                );
                return;
            }
            state
                .uri_placeholder_map
                .entry(domain)
                .or_default()
                .push((placeholder.to_string(), value.clone()));
        }
        crate::policy_schema::CredentialInjection::AuthorizationPlaceholder {
            domain,
            username,
            value,
        } => {
            let Some(placeholder) = cred_placeholder.filter(|p| !p.is_empty()) else {
                tracing::error!(
                    cred_id,
                    domain = %domain,
                    "dropping authorizationPlaceholder injection: parent credential has no placeholder"
                );
                return;
            };
            state
                .injection_map
                .entry(domain.to_lowercase())
                .or_default()
                .push(crate::proxy::CredentialInjection {
                    header: "Authorization".to_string(),
                    value: value.clone(),
                    body: None,
                    rules: Vec::new(),
                    fills: Some(crate::proxy::AuthorizationFill {
                        placeholder: placeholder.to_string(),
                        username: username.clone(),
                    }),
                });
            *state.header_count += 1;
        }
        crate::policy_schema::CredentialInjection::OauthTokenAnswer {
            domain,
            path,
            client_id,
            scope,
            access_token,
            expires_in,
        } => {
            match crate::token_answer::TokenAnswer::client_credentials(
                cred_id,
                path,
                client_id,
                scope,
                access_token,
                *expires_in,
            ) {
                Ok(answer) => state
                    .token_answer_map
                    .entry(domain.to_lowercase())
                    .or_default()
                    .push(answer),
                Err(reason) => tracing::error!(
                    cred_id,
                    domain = %domain,
                    reason,
                    "dropping oauthTokenAnswer injection"
                ),
            }
        }
        crate::policy_schema::CredentialInjection::OauthRefreshAnswer {
            domain,
            path,
            refresh_token,
            access_token,
            expires_in,
        } => {
            match crate::token_answer::TokenAnswer::refresh_token(
                cred_id,
                path,
                refresh_token,
                access_token,
                *expires_in,
            ) {
                Ok(answer) => state
                    .token_answer_map
                    .entry(domain.to_lowercase())
                    .or_default()
                    .push(answer),
                Err(reason) => tracing::error!(
                    cred_id,
                    domain = %domain,
                    reason,
                    "dropping oauthRefreshAnswer injection"
                ),
            }
        }
        crate::policy_schema::CredentialInjection::AwsSigv4 {
            domain,
            access_key_id,
            secret_access_key,
            session_token,
            ..
        } => {
            let domain = domain.to_lowercase();
            let Some(placeholder) = cred_placeholder else {
                tracing::error!(
                    cred_id,
                    domain = %domain,
                    "dropping awsSigv4 injection: parent credential has no placeholder \
                     (sandbox needs it as the fake access key ID)"
                );
                return;
            };
            if access_key_id.is_empty() || secret_access_key.is_empty() {
                tracing::error!(
                    cred_id,
                    domain = %domain,
                    "dropping awsSigv4 injection: AWS credentials are empty"
                );
                return;
            }
            // Placeholders are derived deterministically from connectionId,
            // so collisions shouldn't happen. Surface the misbehavior if the
            // derivation ever regresses and collapses two connections onto
            // the same key — silent overwrite would be harder to diagnose.
            if state.aws_config_map.contains_key(placeholder) {
                tracing::warn!(
                    cred_id,
                    placeholder,
                    "awsSigv4 injection overwrites existing config for placeholder — connectionId derivation may have collided"
                );
            }
            state.aws_config_map.insert(
                placeholder.to_string(),
                crate::aws_sigv4::AwsSigv4Config {
                    access_key_id: access_key_id.clone(),
                    secret_access_key: secret_access_key.clone(),
                    session_token: session_token.clone(),
                },
            );
            if !state.aws_domains.contains(&domain) {
                state.aws_domains.push(domain);
            }
        }
    }
}

/// Map a policy's `network.defaultVerdict` string to a [`Verdict`].
///
/// Deserializing through `Verdict`'s own serde impl keeps this parser pinned to
/// the published policy schema (the same `Verdict` type generates that schema),
/// so the parser and the schema cannot silently drift apart. Unknown or missing
/// input is fail-closed to `Deny`.
fn parse_default_verdict(raw: Option<&str>) -> crate::routing::Verdict {
    let Some(raw) = raw else {
        tracing::warn!("network.defaultVerdict missing; defaulting to deny");
        return crate::routing::Verdict::Deny;
    };
    match serde_json::from_value::<crate::routing::Verdict>(serde_json::Value::String(
        raw.to_string(),
    )) {
        Ok(verdict) => verdict,
        Err(_) => {
            tracing::error!(
                verdict = raw,
                "unknown network.defaultVerdict in policy; defaulting to deny"
            );
            crate::routing::Verdict::Deny
        }
    }
}

/// Resolve the effective default verdict + transport from the raw policy
/// strings. Transport is required per schema: a missing or malformed transport
/// paired with a non-deny verdict is a fail-closed downgrade to `Deny`, so we
/// never silently pick a transport the operator didn't choose. Returns the pair
/// ready to publish; only called on the success path (a malformed policy shape
/// forces deny before reaching here).
fn resolve_default_verdict_transport(
    default_verdict: Option<&str>,
    default_transport: Option<&str>,
) -> (crate::routing::Verdict, crate::routing::Transport) {
    let verdict = parse_default_verdict(default_verdict);
    let (transport, transport_valid) = match default_transport {
        Some("upstream") => (crate::routing::Transport::Upstream, true),
        Some("direct") => (crate::routing::Transport::Direct, true),
        Some(other) => {
            if matches!(verdict, crate::routing::Verdict::Deny) {
                tracing::warn!(
                    transport = other,
                    "unknown network.defaultTransport in policy; ignored (deny verdict)"
                );
            } else {
                tracing::error!(
                    transport = other,
                    "unknown network.defaultTransport in policy; forcing deny"
                );
            }
            (crate::routing::Transport::Upstream, false)
        }
        None => {
            if !matches!(verdict, crate::routing::Verdict::Deny) {
                tracing::error!(
                    "network.defaultTransport missing with non-deny verdict; forcing deny"
                );
            }
            (crate::routing::Transport::Upstream, false)
        }
    };
    let effective_verdict = if matches!(
        verdict,
        crate::routing::Verdict::Allow | crate::routing::Verdict::Ask
    ) && !transport_valid
    {
        crate::routing::Verdict::Deny
    } else {
        verdict
    };
    (effective_verdict, transport)
}

/// Read the policy's `llm` block into the table the proxy enforces.
///
/// An absent block is the ordinary case and yields an empty table. Every other
/// failure is the caller's cue to fail the policy closed.
fn llm_routing(
    section: Option<&crate::protocol::LlmSection>,
) -> Result<crate::llm::LlmRouting, String> {
    match section.map(|section| &section.0) {
        None => Ok(crate::llm::LlmRouting::default()),
        Some(crate::protocol::Section::Received(value)) => parse_llm_routing(value),
        Some(crate::protocol::Section::Typed(policy)) => {
            crate::llm::LlmRouting::from_policy(policy)
        }
    }
}

fn package_gate(
    section: Option<&crate::protocol::PackageGateSection>,
) -> Result<crate::package_gate::PackageGate, String> {
    let policy = match section.map(|section| &section.0) {
        None => return Ok(crate::package_gate::PackageGate::default()),
        Some(crate::protocol::Section::Received(value)) if value.is_null() => {
            return Ok(crate::package_gate::PackageGate::default());
        }
        Some(crate::protocol::Section::Received(value)) => {
            serde_json::from_value(value.clone()).map_err(|e| format!("packageGate: {e}"))?
        }
        Some(crate::protocol::Section::Typed(policy)) => policy.clone(),
    };
    crate::package_gate::PackageGate::from_policy(&policy)
}

fn parse_llm_routing(value: &serde_json::Value) -> Result<crate::llm::LlmRouting, String> {
    if value.is_null() {
        return Ok(crate::llm::LlmRouting::default());
    }
    let policy: crate::policy_schema::LlmPolicy =
        serde_json::from_value(value.clone()).map_err(|e| format!("llm: {e}"))?;
    crate::llm::LlmRouting::from_policy(&policy)
}

/// Read `proxyUpstreamPlainHttp`; an absent or unknown value means tunnel.
fn parse_upstream_plain_http_mode(value: &serde_json::Value) -> crate::proxy::UpstreamPlainHttp {
    if value.is_null() {
        return crate::proxy::UpstreamPlainHttp::default();
    }
    match value
        .as_str()
        .and_then(crate::proxy::UpstreamPlainHttp::from_policy)
    {
        Some(form) => form,
        None => {
            tracing::warn!(value = %value, "unknown proxyUpstreamPlainHttp in policy; using tunnel");
            crate::proxy::UpstreamPlainHttp::default()
        }
    }
}

/// Places a policy frame's files for an embedder whose workload does not share this process's filesystem, such as a guest that a host process boots.
///
/// Each call is the whole set: the frame's `files` replace what the last call placed, so a path the frame no longer names is removed, and `None` or an empty list removes everything. The client makes the calls in frame order, one at a time, never for a frame it could not read, and reports the results to the host as it does for the files it writes itself.
#[async_trait]
pub trait PlacePolicyFiles: Send + Sync {
    /// One result per requested file, in the frame's order; empty when the frame named no files.
    async fn refresh(
        &self,
        files: Option<&[crate::protocol::TempFile]>,
    ) -> Vec<crate::protocol::PolicyFileResult>;
}

/// The files the last policy placed on this process's filesystem, and whose they are; the next policy replaces them, with or without a proxy in this process.
#[derive(Default)]
pub struct PlacedFiles {
    paths: std::sync::RwLock<Vec<String>>,
    creds: Option<crate::privilege::SandboxCredentials>,
    mounts: Option<Arc<crate::mount_points::MountPoints>>,
    placer: Option<Arc<dyn PlacePolicyFiles>>,
}

impl PlacedFiles {
    /// The files are owned by the sandbox user, and `~/…` paths resolve in its home.
    pub fn for_sandbox(creds: Option<crate::privilege::SandboxCredentials>) -> Self {
        Self {
            paths: std::sync::RwLock::new(Vec::new()),
            creds,
            mounts: None,
            placer: None,
        }
    }

    /// The files are placed by `placer` instead, where the workload runs, and nothing lands on this process's filesystem; [`Self::paths`] stays empty, as the placer tracks its own set.
    pub fn placed_by(mut self, placer: Arc<dyn PlacePolicyFiles>) -> Self {
        self.placer = Some(placer);
        self
    }

    /// Files land only on these mounts, so a mount made or moved later cannot redirect them.
    pub fn only_on(mut self, mounts: crate::mount_points::MountPoints) -> Self {
        self.mounts = Some(Arc::new(mounts));
        self
    }

    pub fn paths(&self) -> Vec<String> {
        self.paths.read().unwrap().clone()
    }
}

/// The workload owner's policy step: judge the frame, then place its files on the filesystem this process shares with the workload.
async fn handle_policy(
    raw_text: &str,
    proxy_state: &Option<Arc<ProxyState>>,
    placed: &PlacedFiles,
) -> PolicyResult {
    match judge_policy(raw_text, proxy_state).await {
        JudgedPolicy::VersionMismatch { server_min, client } => {
            PolicyResult::VersionMismatch { server_min, client }
        }
        JudgedPolicy::Malformed(_) => PolicyResult::Ok(GuestPolicy::default()),
        JudgedPolicy::Ok {
            env,
            files,
            files_id,
            upstream_ca,
        } => {
            if let (Some(pem), Some(state)) = (upstream_ca, proxy_state) {
                state.trust_store.install(&pem);
            }
            let results = write_policy_files(placed, files.as_deref()).await;
            PolicyResult::Ok(GuestPolicy {
                env,
                files: files.map(|_| crate::protocol::PolicyFilesReport { files_id, results }),
            })
        }
    }
}

/// Tell the host what became of the files a policy frame carried; the channel being gone is the disconnect the read loop handles.
fn send_policy_files(
    tx: &mpsc::UnboundedSender<String>,
    report: &crate::protocol::PolicyFilesReport,
) {
    match serde_json::to_string(report) {
        Ok(text) => {
            let _ = tx.send(text);
        }
        Err(e) => tracing::warn!(error = %e, "could not encode the policy file results"),
    }
}

// Write persistent files from policy (e.g. AWS credential files, synthetic
// kubeconfig). The ordering — prepare, then place each file, then remove the
// paths the frame dropped — and the bookkeeping for each outcome live in
// `temp_files` where a fake can drive them; see `refresh_policy_files_with`.
async fn write_policy_files(
    placed: &PlacedFiles,
    files: Option<&[crate::protocol::TempFile]>,
) -> Vec<crate::protocol::PolicyFileResult> {
    if let Some(placer) = &placed.placer {
        return placer.refresh(files).await;
    }
    let old_paths = placed.paths();
    // The roots — `/tmp`, `/run/secrets`, and the sandbox user's home, so a
    // `~/…` policy path resolves without opening the rest of the filesystem —
    // come from these same credentials, inside the call.
    let refresh = crate::temp_files::refresh_policy_files(
        &old_paths,
        files,
        placed.creds.as_ref(),
        placed.mounts.clone(),
    )
    .await;
    if let Some(tracked) = refresh.tracked {
        *placed.paths.write().unwrap() = tracked;
    }
    refresh.results
}

async fn judge_policy(raw_text: &str, proxy_state: &Option<Arc<ProxyState>>) -> JudgedPolicy {
    use crate::protocol::{NetworkPolicyRaw, NetworkSection};

    // `deny_unknown_fields` because an absent `http` is a legitimate tcp-only
    // policy: a misspelled key would otherwise read as one, publishing zero
    // routes and handing the whole table to `defaultVerdict`. A relay that
    // grows a new egress kind bumps `minProtocolDate`, so the version gate
    // above — not this parse — is what an old sandbox trips on.
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct EgressRaw {
        #[serde(default)]
        http: serde_json::Value,
        #[serde(default)]
        tcp: serde_json::Value,
        #[serde(default)]
        udp: serde_json::Value,
    }

    /// The egress tables a policy publishes, or `Ok(None)` when it names
    /// no policy at all. Every shape that must fail closed comes back as
    /// `Err`, so the caller force-denies from one place and this function is
    /// the single answer to "which policies are we willing to install".
    ///
    /// An `egress` block is authoritative: it supersedes `allowedRoutes`
    /// entirely, so an absent `egress.http` is the legitimate tcp-only case
    /// and yields no http rules rather than quietly reviving the deprecated
    /// list. `allowedRoutes` is read only when there is no `egress` block at
    /// all. Anything else is an operator typo, and silently dropping every
    /// rule is the most permissive reading of one available.
    /// Named rather than a tuple: `tcp` and `udp` are the same type, and a
    /// transposed pair would hand each protocol the other's rules silently.
    struct EgressTables {
        http: Vec<crate::routing::ParsedRoute>,
        tcp: Vec<crate::routing::RouteRule>,
        udp: Vec<crate::routing::RouteRule>,
    }
    fn parse_egress_tables(
        network: &NetworkPolicyRaw,
        deny_is_whole_host: bool,
    ) -> Result<Option<EgressTables>, String> {
        let parse_http = |v| parse_routes_with(v, deny_is_whole_host);
        let egress: EgressRaw = match &network.egress {
            serde_json::Value::Object(_) => serde_json::from_value(network.egress.clone())
                .map_err(|e| format!("egress: {e}"))?,
            serde_json::Value::Null => {
                if !network.allowed_routes.is_array() {
                    return Ok(None);
                }
                let routes = parse_http(&network.allowed_routes)
                    .map_err(|e| format!("allowedRoutes: {e}"))?;
                return Ok(Some(EgressTables {
                    http: routes,
                    tcp: Vec::new(),
                    udp: Vec::new(),
                }));
            }
            _ => return Err("network.egress must be an object".to_string()),
        };

        let http = match &egress.http {
            v if v.is_array() => parse_http(v).map_err(|e| format!("egress.http: {e}"))?,
            v if v.is_null() => Vec::new(),
            _ => return Err("egress.http must be an array".to_string()),
        };
        let tcp = match &egress.tcp {
            v if v.is_array() => {
                crate::routing::parse_tcp_egress(v).map_err(|e| format!("egress.tcp: {e}"))?
            }
            v if v.is_null() => Vec::new(),
            _ => return Err("egress.tcp must be an array".to_string()),
        };
        let udp = match &egress.udp {
            v if v.is_array() => {
                crate::routing::parse_udp_egress(v).map_err(|e| format!("egress.udp: {e}"))?
            }
            v if v.is_null() => Vec::new(),
            _ => return Err("egress.udp must be an array".to_string()),
        };
        Ok(Some(EgressTables { http, tcp, udp }))
    }

    // Parsed first, alone — the version gate must fire before the full typed
    // parse so a future shape that serde can't decode surfaces
    // `VersionMismatch`, not a silent drop.
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct VersionHeader {
        #[serde(default)]
        min_protocol_date: Option<String>,
    }

    let header: VersionHeader = match serde_json::from_str(raw_text) {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("Failed to parse policy version header: {e}");
            return JudgedPolicy::Malformed(e.to_string());
        }
    };

    // Check protocol version compatibility (YYYY-MM-DD lexicographic comparison)
    let client_date = crate::protocol::SANDBOX_PROTOCOL_DATE;
    match &header.min_protocol_date {
        Some(server_min) if !crate::protocol::is_valid_protocol_date(server_min) => {
            tracing::warn!(
                server_min = %server_min,
                "invalid minProtocolDate format — assuming compatible"
            );
        }
        Some(server_min) if client_date < server_min.as_str() => {
            tracing::error!(
                server_min = %server_min,
                client = %client_date,
                "sandbox protocol date too old"
            );
            return JudgedPolicy::VersionMismatch {
                server_min: server_min.clone(),
                client: client_date.to_string(),
            };
        }
        Some(server_min) => {
            tracing::debug!(
                server_min = %server_min,
                client = %client_date,
                "protocol date compatible"
            );
        }
        None => {
            tracing::warn!(
                "Lens Sandbox did not send minProtocolDate in policy — assuming compatible"
            );
        }
    }

    let msg: crate::protocol::PolicyFrame = match serde_json::from_str(raw_text) {
        Ok(m) => m,
        Err(e) => {
            tracing::error!("Failed to parse policy message: {e}");
            return JudgedPolicy::Malformed(e.to_string());
        }
    };
    let network = match msg.network.map(NetworkSection::into_received).transpose() {
        Ok(network) => network,
        Err(e) => {
            tracing::error!("Failed to parse policy message: {e}");
            return JudgedPolicy::Malformed(e.to_string());
        }
    };

    let mut policy_env: HashMap<String, String> = msg
        .env
        .map(|env| env.into_iter().collect())
        .unwrap_or_default();

    let Some(state) = proxy_state else {
        tracing::debug!("proxy not enabled — skipping proxy config from policy");
        return JudgedPolicy::Ok {
            env: policy_env,
            files: msg.files,
            files_id: msg.files_id,
            upstream_ca: None,
        };
    };

    // Update upstream
    if let Some(url) = msg.proxy_upstream {
        match crate::proxy::parse_upstream_url(&url) {
            Some(mut upstream) => {
                upstream.plain_http =
                    parse_upstream_plain_http_mode(&msg.proxy_upstream_plain_http);
                tracing::info!(
                    host = %upstream.host,
                    port = upstream.port,
                    has_auth = upstream.auth_header.is_some(),
                    plain_http = ?upstream.plain_http,
                    "proxy upstream configured from policy"
                );
                *state.upstream.lock().await = Some(upstream);
            }
            None => {
                // Redact credentials from the URL before logging.
                let redacted = url.find('@').map_or(url.as_str(), |at| &url[at..]);
                tracing::error!("invalid proxyUpstream URL in policy: ...{redacted}");
            }
        }
    }

    // Update routes, default verdict/transport, and forward configs from nested
    // network policy. Routes with a `forward` field carry mTLS config inline —
    // we parse PEM from the forward config and populate state.client_certs. If
    // PEM parsing fails, the route verdict is overridden to Deny (fail-closed).
    // Clear all network policy and fail closed (deny via upstream). Shared by
    // every invalid-policy branch so they can't drift.
    let force_deny = || {
        crate::proxy::apply_network_policy(
            state,
            crate::proxy::NetworkPolicy {
                default_verdict: crate::routing::Verdict::Deny,
                default_transport: crate::routing::Transport::Upstream,
                ..Default::default()
            },
        );
        state.client_certs.write().unwrap().clear();
    };

    // An llm block the proxy cannot enforce fails the whole policy closed. A
    // route it ignored instead would let the sandbox reach the API the policy
    // meant to redirect, carrying the credential the policy meant to withhold.
    // A gate the proxy cannot enforce fails the policy closed, as an llm block
    // does: a gate it ignored would let every download through unchecked.
    let enforceable = llm_routing(msg.llm.as_ref())
        .map_err(|e| format!("invalid llm policy: {e}"))
        .and_then(|llm| {
            package_gate(msg.package_gate.as_ref())
                .map(|gate| (Arc::new(llm), Arc::new(gate)))
                .map_err(|e| format!("invalid package gate: {e}"))
        });
    match (enforceable, network) {
        (Err(e), _) => {
            tracing::error!("{e}; clearing routes and forcing deny");
            force_deny();
        }
        (Ok((llm, package_gate)), Some(network)) => {
            match parse_egress_tables(&network, state.deny_is_whole_host()) {
                Ok(Some(EgressTables {
                    http: parsed_routes,
                    tcp: tcp_egress_rules,
                    udp: udp_egress_rules,
                })) => {
                    let mut route_rules = Vec::with_capacity(parsed_routes.len());
                    let mut cert_map: HashMap<String, crate::proxy::ClientCertConfig> =
                        HashMap::new();

                    for mut parsed in parsed_routes {
                        if let Some(fwd) = parsed.forward.take() {
                            let key = match &parsed.rule.matcher {
                                crate::routing::RouteMatcher::HostPort(h, p) => {
                                    format!("{h}:{p}")
                                }
                                other => {
                                    tracing::error!(
                                        matcher = ?other,
                                        "forward config on non-HostPort route; denying route"
                                    );
                                    parsed.rule.verdict = crate::routing::Verdict::Deny;
                                    route_rules.push(parsed.rule);
                                    continue;
                                }
                            };

                            match parse_forward_certs(&fwd) {
                                Ok(cc) => {
                                    tracing::info!(
                                        domain_port = %key,
                                        dial_addr = %fwd.dial_addr,
                                        tls_server_name = %fwd.tls_server_name,
                                        "forward cert config parsed from route"
                                    );
                                    cert_map.insert(key, cc);
                                }
                                Err(e) => {
                                    tracing::error!(
                                        domain_port = %key,
                                        "forward cert parse failed: {e}; denying route"
                                    );
                                    parsed.rule.verdict = crate::routing::Verdict::Deny;
                                }
                            }
                        }
                        route_rules.push(parsed.rule);
                    }

                    // Resolve the default verdict/transport here so the whole
                    // policy — routes, defaults, and tcp rules — publishes in
                    // one atomic swap below.
                    let (default_verdict, default_transport) = resolve_default_verdict_transport(
                        network.default_verdict.as_deref(),
                        network.default_transport.as_deref(),
                    );
                    tracing::info!(
                        route_count = route_rules.len(),
                        tcp_egress_count = tcp_egress_rules.len(),
                        udp_egress_count = udp_egress_rules.len(),
                        client_cert_count = cert_map.len(),
                        client_cert_keys = ?cert_map.keys().collect::<Vec<_>>(),
                        verdict = ?default_verdict,
                        transport = ?default_transport,
                        "proxy routes, raw egress, defaults, and forward certs updated from policy"
                    );
                    *state.client_certs.write().unwrap() = cert_map;
                    // Publish routes, defaults, and the ordered raw egress
                    // rules, clear the previous policy's pins, and bump the
                    // generation in one atomic swap, so no connection, datagram,
                    // or DNS lookup can combine these with a superseded policy's
                    // fields.
                    crate::proxy::apply_network_policy(
                        state,
                        crate::proxy::NetworkPolicy {
                            routes: route_rules,
                            default_verdict,
                            default_transport,
                            tcp_egress: tcp_egress_rules,
                            udp_egress: udp_egress_rules,
                            llm,
                            package_gate,
                            ..Default::default()
                        },
                    );
                }
                Ok(None) => {
                    tracing::info!(
                        "network policy has neither egress nor a valid allowedRoutes; clearing routes and forcing deny"
                    );
                    force_deny();
                }
                Err(e) => {
                    tracing::error!(
                        "invalid network policy: {e}; clearing routes and forcing deny"
                    );
                    force_deny();
                }
            }
        }
        (Ok((llm, package_gate)), None) => {
            // No network field means no domain restrictions — reset to allow-all via Lens Sandbox.
            tracing::info!("network policy absent; resetting to allow-all via lens");
            crate::proxy::apply_network_policy(
                state,
                crate::proxy::NetworkPolicy {
                    default_verdict: crate::routing::Verdict::Allow,
                    default_transport: crate::routing::Transport::Upstream,
                    llm,
                    package_gate,
                    ..Default::default()
                },
            );
            state.client_certs.write().unwrap().clear();
        }
    }

    if let Some(pem) = &msg.proxy_ca_cert
        && let Ok(certs) =
            CertificateDer::pem_slice_iter(pem.as_bytes()).collect::<Result<Vec<_>, _>>()
    {
        tracing::info!(
            count = certs.len(),
            "parsed extra CA certs from proxy CA PEM"
        );
        if !certs.is_empty() {
            *state.extra_ca_certs.write().unwrap() = certs;
            // Drop the cached Lens Sandbox TlsConnector so the next CONNECT
            // rebuilds it against the new upstream CA.
            *state.sandbox_tls_connector.write().unwrap() = None;
        }
    }

    // Initialize ephemeral CA on first policy. Needed for:
    // - MITM credential injection on proxied connections
    // - TLS termination on Lens Sandbox-routed tunnels (upstream K8s services speak HTTP)
    // - Client certificate forwarding
    state
        .ephemeral_ca
        .get_or_init(|| match crate::ca::EphemeralCa::new() {
            Ok(ca) => {
                state.trust_store.install(ca.ca_cert_pem());
                tracing::info!("ephemeral CA generated and installed");
                Arc::new(ca)
            }
            Err(e) => {
                panic!("ephemeral CA generation failed: {e}");
            }
        });

    // Process credentials: each injection carries its own `injectionType`
    // discriminator. The match inside `apply_injection` is exhaustive — when
    // a new injection type is added, the compiler forces us to handle it.
    if let Some(credentials) = msg.credentials {
        let mut injection_map: HashMap<String, Vec<crate::proxy::CredentialInjection>> =
            HashMap::new();
        let mut uri_placeholder_map: HashMap<String, Vec<(String, String)>> = HashMap::new();
        let mut token_answer_map: HashMap<String, Vec<crate::token_answer::TokenAnswer>> =
            HashMap::new();
        let mut aws_config_map: HashMap<String, crate::aws_sigv4::AwsSigv4Config> = HashMap::new();
        let mut aws_domains: Vec<String> = Vec::new();
        let mut placeholder_index: HashMap<String, String> = HashMap::new();
        let mut granted = crate::placeholder_guard::Granted::default();
        let mut answered: Vec<(String, String)> = Vec::new();
        let mut unarmed_domains: Vec<String> = Vec::new();
        let mut header_count = 0;

        for cred in &credentials {
            let mut apply = CredentialApply {
                injection_map: &mut injection_map,
                uri_placeholder_map: &mut uri_placeholder_map,
                token_answer_map: &mut token_answer_map,
                aws_config_map: &mut aws_config_map,
                aws_domains: &mut aws_domains,
                header_count: &mut header_count,
            };
            for inj in &cred.injections {
                // An injection with an empty `value` is unarmed: register its
                // domain so the proxy MITMs that host to gate the placeholder's
                // first use, but don't add it to the substitution maps (there's
                // no secret to inject yet, and the placeholder must survive so
                // the gate scan trips). Arming = a follow-up policy resends the
                // same injection with the real value. See
                // `ProxyState::unarmed_credential_domains`.
                if let Some(domain) = inj.unarmed_domain() {
                    unarmed_domains.push(domain.to_lowercase());
                    continue;
                }
                apply_injection(&cred.id, cred.placeholder.as_deref(), inj, &mut apply);
            }

            if let (Some(env_var), Some(placeholder)) = (&cred.env_var, &cred.placeholder) {
                policy_env.insert(env_var.clone(), placeholder.clone());
            }

            // Index every known placeholder so the MITM scan can map a
            // surviving placeholder back to its credential, even while the
            // credential is unarmed. Indexed regardless of `env_var`: future
            // credential types may surface placeholders through means other
            // than env (config files, MCP, etc). Last-write-wins on duplicates.
            //
            if let Some(placeholder) = cred.placeholder.as_deref().filter(|p| !p.is_empty())
                && let Some(prior) =
                    placeholder_index.insert(placeholder.to_string(), cred.id.clone())
            {
                tracing::warn!(
                    placeholder,
                    prior_credential = prior,
                    next_credential = cred.id,
                    "duplicate placeholder across credentials; later credential wins"
                );
            }
            let hosts: Vec<String> = cred
                .injections
                .iter()
                .map(|inj| injection_domain(inj).to_lowercase())
                .collect();
            for placeholder in cred
                .placeholder
                .iter()
                .map(String::as_str)
                .chain(answered_placeholders(cred))
            {
                granted.grant(placeholder, &cred.id, &hosts);
            }
            answered.extend(
                answered_placeholders(cred)
                    .into_iter()
                    .map(|placeholder| (placeholder.to_string(), cred.id.clone())),
            );
        }
        // A placeholder an answer hands out belongs to the credential that owns it, when one does.
        for (placeholder, id) in answered {
            placeholder_index.entry(placeholder).or_insert(id);
        }

        *state.credential_injections.write().unwrap() = injection_map;
        *state.placeholder_index.write().unwrap() = placeholder_index;
        *state.granted_placeholders.write().unwrap() = granted;
        *state.unarmed_credential_domains.write().unwrap() = unarmed_domains;
        tracing::info!(
            count = header_count,
            "credential injections updated from policy"
        );

        if !uri_placeholder_map.is_empty() {
            tracing::info!(
                count = uri_placeholder_map.values().map(|v| v.len()).sum::<usize>(),
                domains = uri_placeholder_map.len(),
                "URI placeholder injections updated from policy"
            );
        }
        *state.uri_placeholder_injections.write().unwrap() = uri_placeholder_map;

        if !token_answer_map.is_empty() {
            tracing::info!(
                count = token_answer_map.values().map(|v| v.len()).sum::<usize>(),
                domains = token_answer_map.len(),
                "OAuth token answers updated from policy"
            );
        }
        *state.token_answers.write().unwrap() = token_answer_map;

        tracing::info!(
            count = aws_config_map.len(),
            domains = aws_domains.len(),
            "aws_sigv4 configs updated from policy"
        );
        state.aws_signer.update(aws_config_map, aws_domains);
    }

    if !policy_env.is_empty() {
        tracing::info!(
            count = policy_env.len(),
            "received project env vars from policy"
        );
    }
    JudgedPolicy::Ok {
        env: policy_env,
        files: msg.files,
        files_id: msg.files_id,
        upstream_ca: msg.proxy_ca_cert,
    }
}

/// Applies one `policy` frame, as the server sends it, to a proxy an embedder runs in its own process. The embedder wires the audit channel with [`ProxyState::connect_audit`] and answers the `*_pending` frames on it with [`crate::gate::resolve_pending`]; nothing here touches the audit channel, the trust store, the process or the filesystem — the frame's files come back for the embedder to place where the workload runs.
pub async fn apply_policy_frame(
    raw_frame: &str,
    state: &Arc<ProxyState>,
) -> Result<AppliedPolicy, PolicyFrameError> {
    match judge_policy(raw_frame, &Some(state.clone())).await {
        JudgedPolicy::Ok { env, files, .. } => Ok(AppliedPolicy {
            env,
            files: files.unwrap_or_default(),
        }),
        JudgedPolicy::VersionMismatch { server_min, client } => {
            Err(PolicyFrameError::VersionMismatch { server_min, client })
        }
        JudgedPolicy::Malformed(reason) => Err(PolicyFrameError::Malformed(reason)),
    }
}

/// What a policy frame leaves for the embedder: the workload's env, and the files the workload expects on its filesystem.
#[derive(Debug, Default)]
pub struct AppliedPolicy {
    pub env: HashMap<String, String>,
    pub files: Vec<crate::protocol::TempFile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyFrameError {
    /// The frame's `minProtocolDate` is newer than this crate's protocol date.
    VersionMismatch { server_min: String, client: String },
    /// The frame is not a policy this crate can read; nothing was applied.
    Malformed(String),
}

impl std::fmt::Display for PolicyFrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::VersionMismatch { server_min, client } => write!(
                f,
                "the policy needs protocol {server_min}, and this proxy speaks {client}"
            ),
            Self::Malformed(reason) => write!(f, "the policy frame is malformed: {reason}"),
        }
    }
}

impl std::error::Error for PolicyFrameError {}

/// Run in standalone mode: apply policy JSON to proxy, return env vars.
/// The policy JSON is read from a Docker volume by the config loader and passed here.
pub async fn apply_local_policy(
    policy_json: &str,
    proxy_state: &Option<Arc<ProxyState>>,
    placed: &PlacedFiles,
) -> HashMap<String, String> {
    // Parse, add type field, re-serialize (safe regardless of whitespace)
    let mut policy: serde_json::Value =
        serde_json::from_str(policy_json).unwrap_or_else(|e| panic!("Invalid policy JSON: {e}"));
    policy
        .as_object_mut()
        .expect("policy must be a JSON object")
        .insert("type".into(), serde_json::Value::String("policy".into()));
    let msg = serde_json::to_string(&policy).unwrap();

    // Wire audit to tracing instead of WebSocket.
    // In standalone mode, audit events go to tracing (visible when RUST_LOG is set).
    // The proxy already logs DENIED events via tracing::info!, but this captures
    // the structured JSON audit events for all connection types.
    if let Some(state) = proxy_state {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        *state.audit_tx.lock().unwrap() = Some(tx);
        tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                tracing::debug!(target: "lens::audit", "{}", event);
            }
        });
    }

    match handle_policy(&msg, proxy_state, placed).await {
        PolicyResult::Ok(applied) => applied.env,
        PolicyResult::VersionMismatch { server_min, client } => {
            // Standalone mode — version mismatch shouldn't happen (no server),
            // but if the policy JSON somehow includes minProtocolDate, log and continue.
            tracing::warn!(%server_min, %client, "standalone policy has minProtocolDate; ignoring");
            HashMap::new()
        }
    }
}

/// Parse PEM-encoded certs and key from a raw forward config into a `ClientCertConfig`.
fn parse_forward_certs(
    fwd: &crate::policy_schema::ForwardConfig,
) -> Result<crate::proxy::ClientCertConfig, String> {
    // Parse client cert chain
    let cert_chain: Vec<rustls::pki_types::CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(fwd.cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("failed to parse cert_pem: {e}"))?;
    if cert_chain.is_empty() {
        return Err("no certificates found in cert_pem".to_string());
    }

    // Parse private key
    let private_key = PrivateKeyDer::from_pem_slice(fwd.key_pem.as_bytes())
        .map_err(|e| format!("failed to parse key_pem: {e}"))?;

    // Parse CA certs (optional)
    let ca_certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        if let Some(ca_pem) = &fwd.ca_pem {
            CertificateDer::pem_slice_iter(ca_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("failed to parse ca_pem: {e}"))?
        } else {
            Vec::new()
        };

    Ok(crate::proxy::ClientCertConfig {
        cert_chain,
        private_key,
        ca_certs,
        dial_addr: fwd.dial_addr.clone(),
        tls_server_name: fwd.tls_server_name.clone(),
        upstream_host_header: fwd.upstream_host_header.clone(),
    })
}

#[cfg(test)]
#[allow(clippy::result_large_err)]
mod tests {
    use super::*;

    #[test]
    fn given_a_ws_or_vsock_hub_when_its_tls_is_built_then_no_root_store_is_read() {
        for scheme in ["ws", "vsock"] {
            let tls = hub_tls(scheme, || panic!("{scheme} read the root store")).unwrap();

            assert!(tls.is_none(), "{scheme} got a TLS connector");
        }
    }

    #[test]
    fn given_a_wss_hub_and_no_root_certificates_when_its_tls_is_built_then_the_error_says_so() {
        let error = hub_tls("wss", rustls_native_certs::CertificateResult::default)
            .err()
            .unwrap();

        assert_eq!(
            error.to_string(),
            "no native root CA certificates found (errors: [])"
        );
    }
    use std::net::SocketAddr;
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
    use tokio_tungstenite::tungstenite::http;

    fn test_host_state() -> Arc<crate::proxy::ProxyState> {
        let ca = Arc::new(crate::ca::EphemeralCa::new().unwrap());
        crate::proxy::ProxyState::for_host(ca, Vec::new())
    }

    #[tokio::test]
    async fn apply_policy_frame_applies_the_network_policy_and_returns_its_env() {
        let state = test_host_state();
        let frame = serde_json::json!({
            "type": "policy",
            "network": {"allowedRoutes": [], "defaultVerdict": "allow", "defaultTransport": "direct"},
            "env": {"PROJECT": "demo"}
        });
        let applied = apply_policy_frame(&frame.to_string(), &state)
            .await
            .unwrap();
        assert_eq!(applied.env.get("PROJECT").map(String::as_str), Some("demo"));
        assert!(applied.files.is_empty());
        assert_eq!(
            state.policy.read().unwrap().default_verdict,
            crate::routing::Verdict::Allow
        );
    }

    /// With `deny_is_whole_host`, the rule lines and their refusal are not read, so they may be ones an older server wrote.
    fn deny_with_rules_policy(deny_is_whole_host: bool) -> serde_json::Value {
        let mut policy = serde_json::json!({
            "network": {
                "egress": {"http": [{
                    "match": "api.example", "verdict": "deny", "transport": "direct",
                    "rules": [{"method": "POST", "path": "/v1/keys"}]
                }]},
                "defaultVerdict": "allow",
                "defaultTransport": "direct"
            }
        });
        if deny_is_whole_host {
            let route = &mut policy["network"]["egress"]["http"][0];
            route["rules"][0]["unknownField"] = true.into();
            route["refusal"] = serde_json::json!({"reason": "refused-call"});
        }
        policy
    }

    fn get_is_denied(state: &Arc<crate::proxy::ProxyState>, host: &str) -> bool {
        let destination = format!("{host}:443");
        let head = format!("GET /v1/repos HTTP/1.1\r\nHost: {host}");
        let request = crate::decision::Request {
            destination: &destination,
            scheme: crate::routing::Scheme::Https,
            caller: None,
            head: &head,
            body: b"",
        };
        matches!(
            crate::decision::decide(&state.policy.read().unwrap(), &request),
            crate::decision::Decision::Deny { .. }
        )
    }

    async fn received_deny_with_rules(deny_is_whole_host: bool) -> Arc<crate::proxy::ProxyState> {
        let state = test_host_state();
        state.set_deny_is_whole_host(deny_is_whole_host);
        let mut frame = deny_with_rules_policy(deny_is_whole_host);
        frame["type"] = "policy".into();
        handle_policy(
            &frame.to_string(),
            &Some(state.clone()),
            &PlacedFiles::default(),
        )
        .await;
        state
    }

    async fn local_deny_with_rules(deny_is_whole_host: bool) -> Arc<crate::proxy::ProxyState> {
        let state = test_host_state();
        state.set_deny_is_whole_host(deny_is_whole_host);
        apply_local_policy(
            &deny_with_rules_policy(deny_is_whole_host).to_string(),
            &Some(state.clone()),
            &PlacedFiles::default(),
        )
        .await;
        state
    }

    #[tokio::test]
    async fn given_deny_is_whole_host_when_a_received_deny_carries_rules_then_its_whole_host_is_denied()
     {
        let state = received_deny_with_rules(true).await;
        assert!(get_is_denied(&state, "api.example"));
        assert!(!get_is_denied(&state, "other.example"));
    }

    #[tokio::test]
    async fn given_deny_is_not_whole_host_when_a_received_deny_carries_rules_then_only_its_calls_are_refused()
     {
        assert!(!get_is_denied(
            &received_deny_with_rules(false).await,
            "api.example"
        ));
    }

    #[tokio::test]
    async fn given_deny_is_whole_host_when_a_local_deny_carries_rules_then_its_whole_host_is_denied()
     {
        let state = local_deny_with_rules(true).await;
        assert!(get_is_denied(&state, "api.example"));
        assert!(!get_is_denied(&state, "other.example"));
    }

    #[tokio::test]
    async fn given_deny_is_not_whole_host_when_a_local_deny_carries_rules_then_only_its_calls_are_refused()
     {
        assert!(!get_is_denied(
            &local_deny_with_rules(false).await,
            "api.example"
        ));
    }

    fn hub_fill_frame(placeholder: Option<&str>, value: &str) -> serde_json::Value {
        serde_json::json!({
            "type": "policy",
            "credentials": [{
                "id": "hub",
                "envVar": "SOME_HUB_TOKEN",
                "placeholder": placeholder,
                "injections": [{
                    "injectionType": "authorizationPlaceholder",
                    "domain": "Hub.Some-Hub.example",
                    "username": "some-fleet/some-sub",
                    "value": value
                }]
            }]
        })
    }

    #[tokio::test]
    async fn given_an_authorization_placeholder_when_the_policy_applies_then_the_host_fills_that_placeholder()
     {
        let state = test_host_state();
        let frame = hub_fill_frame(Some("some_PLACEHOLDER"), "some-login");

        apply_policy_frame(&frame.to_string(), &state)
            .await
            .unwrap();

        let injections = crate::proxy::collect_header_injections(&state, "hub.some-hub.example");
        assert_eq!(injections.len(), 1);
        assert_eq!(injections[0].value, "some-login");
        assert_eq!(
            injections[0].fills,
            Some(crate::proxy::AuthorizationFill {
                placeholder: "some_PLACEHOLDER".to_string(),
                username: "some-fleet/some-sub".to_string(),
            })
        );
    }

    #[tokio::test]
    async fn given_an_authorization_placeholder_whose_credential_has_no_placeholder_when_the_policy_applies_then_nothing_is_filled()
     {
        let state = test_host_state();
        let frame = hub_fill_frame(None, "some-login");

        apply_policy_frame(&frame.to_string(), &state)
            .await
            .unwrap();

        assert!(crate::proxy::collect_header_injections(&state, "hub.some-hub.example").is_empty());
    }

    #[tokio::test]
    async fn given_an_authorization_placeholder_with_no_value_when_the_policy_applies_then_its_domain_is_gated()
     {
        let state = test_host_state();
        let frame = hub_fill_frame(Some("some_PLACEHOLDER"), "");

        apply_policy_frame(&frame.to_string(), &state)
            .await
            .unwrap();

        assert!(state.intercept_for_unarmed("hub.some-hub.example"));
        assert!(crate::proxy::collect_header_injections(&state, "hub.some-hub.example").is_empty());
    }

    /// The embedder's proxy shares no filesystem with the workload, so a file
    /// the frame carries must come back to the embedder, and nothing may land
    /// on the embedder's own disk.
    #[tokio::test]
    async fn apply_policy_frame_hands_the_files_back_instead_of_writing_them() {
        let state = test_host_state();
        let path = format!(
            "/tmp/lens-sandbox-core-{}-{}",
            std::process::id(),
            "apply_policy_frame_hands_the_files_back"
        );
        let frame = serde_json::json!({
            "type": "policy",
            "files": [{"path": path, "content": "kubeconfig"}]
        });
        let applied = apply_policy_frame(&frame.to_string(), &state)
            .await
            .unwrap();
        assert_eq!(applied.files.len(), 1);
        assert_eq!(applied.files[0].path, path);
        assert_eq!(applied.files[0].content.as_deref(), Some("kubeconfig"));
        assert!(!std::path::Path::new(&path).exists());
    }

    #[tokio::test]
    async fn apply_policy_frame_trusts_the_upstream_ca_inside_the_proxy() {
        let state = test_host_state();
        let upstream_ca = crate::ca::EphemeralCa::new().unwrap();
        let frame = serde_json::json!({
            "type": "policy",
            "proxyCaCert": upstream_ca.ca_cert_pem()
        });
        apply_policy_frame(&frame.to_string(), &state)
            .await
            .unwrap();
        assert_eq!(state.extra_ca_certs.read().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn judging_a_policy_hands_the_upstream_ca_back_to_the_caller() {
        let upstream_ca = crate::ca::EphemeralCa::new().unwrap();
        let frame = serde_json::json!({
            "type": "policy",
            "proxyCaCert": upstream_ca.ca_cert_pem()
        });
        let JudgedPolicy::Ok {
            upstream_ca: handed_back,
            ..
        } = judge_policy(&frame.to_string(), &Some(test_host_state())).await
        else {
            panic!("the frame is a valid policy");
        };
        assert_eq!(handed_back.as_deref(), Some(upstream_ca.ca_cert_pem()));
    }

    /// A frame that does not parse is an error to the embedder, not an empty
    /// policy: an empty policy would remove every file the last frame placed.
    #[tokio::test]
    async fn apply_policy_frame_refuses_a_frame_it_cannot_read() {
        let state = test_host_state();
        let err = apply_policy_frame("{\"type\": \"policy\", \"network\": 7", &state)
            .await
            .unwrap_err();
        assert!(matches!(err, PolicyFrameError::Malformed(_)), "{err:?}");
    }

    #[tokio::test]
    async fn a_network_section_that_is_not_an_object_is_a_frame_it_cannot_read() {
        let state = test_host_state();
        let frame = serde_json::json!({"type": "policy", "network": "deny"});
        let err = apply_policy_frame(&frame.to_string(), &state)
            .await
            .unwrap_err();
        assert!(matches!(err, PolicyFrameError::Malformed(_)), "{err:?}");
    }

    #[tokio::test]
    async fn a_default_verdict_that_is_not_text_is_a_frame_it_cannot_read() {
        let state = test_host_state();
        let frame = serde_json::json!({"type": "policy", "network": {"defaultVerdict": 5}});
        let err = apply_policy_frame(&frame.to_string(), &state)
            .await
            .unwrap_err();
        assert!(matches!(err, PolicyFrameError::Malformed(_)), "{err:?}");
    }

    #[tokio::test]
    async fn an_llm_block_the_proxy_cannot_enforce_fails_the_policy_closed() {
        let state = test_host_state();
        let frame = serde_json::json!({
            "type": "policy",
            "network": {"egress": {"http": []}, "defaultVerdict": "allow", "defaultTransport": "direct"},
            "llm": {"routes": 5}
        });
        apply_policy_frame(&frame.to_string(), &state)
            .await
            .unwrap();
        assert_eq!(
            state.policy.read().unwrap().default_verdict,
            crate::routing::Verdict::Deny
        );
    }

    #[tokio::test]
    async fn a_package_gate_the_proxy_cannot_enforce_fails_the_policy_closed() {
        let state = test_host_state();
        let frame = serde_json::json!({
            "type": "policy",
            "network": {"egress": {"http": []}, "defaultVerdict": "allow", "defaultTransport": "direct"},
            "packageGate": {"registries": [{"host": "registry.npmjs.org", "ecosystem": "cobol"}]}
        });
        apply_policy_frame(&frame.to_string(), &state)
            .await
            .unwrap();
        assert_eq!(
            state.policy.read().unwrap().default_verdict,
            crate::routing::Verdict::Deny
        );
    }

    #[tokio::test]
    async fn a_package_gate_in_the_frame_gates_its_registries() {
        let state = test_host_state();
        let frame = serde_json::json!({
            "type": "policy",
            "packageGate": {"registries": [{"host": "registry.npmjs.org", "ecosystem": "npm"}]}
        });
        apply_policy_frame(&frame.to_string(), &state)
            .await
            .unwrap();
        assert!(state.intercept_for_package_gate("registry.npmjs.org:443"));
        assert!(!state.intercept_for_package_gate("example.com:443"));
    }

    #[tokio::test]
    async fn a_frame_a_sender_built_from_core_s_types_applies() {
        use crate::policy_schema::{
            Credential, CredentialInjection, Egress, NetworkPolicy, RouteRule, Transport, Verdict,
        };
        let state = test_host_state();
        let frame = crate::protocol::PolicyFrame {
            network: Some(
                NetworkPolicy {
                    allowed_routes: None,
                    egress: Some(Egress {
                        http: vec![RouteRule {
                            match_pattern: "api.some-provider.example".into(),
                            verdict: Verdict::Allow,
                            transport: Transport::Direct,
                            scheme: None,
                            description: None,
                            tls_terminate: false,
                            forward: None,
                            rules: Vec::new(),
                            binaries: None,
                            refusal: None,
                        }],
                        tcp: Vec::new(),
                        udp: Vec::new(),
                    }),
                    default_verdict: Verdict::Deny,
                    default_transport: Transport::Direct,
                }
                .into(),
            ),
            credentials: Some(vec![Credential {
                id: "some-provider".into(),
                env_var: Some("SOME_TOKEN".into()),
                placeholder: Some("ph-1".into()),
                injections: vec![CredentialInjection::UriPlaceholder {
                    domain: "api.some-provider.example".into(),
                    value: String::new(),
                    rules: Vec::new(),
                }],
            }]),
            env: Some(std::collections::BTreeMap::from([(
                "PROJECT".to_string(),
                "demo".to_string(),
            )])),
            ..Default::default()
        };

        let applied = apply_policy_frame(&serde_json::to_string(&frame).unwrap(), &state)
            .await
            .unwrap();

        assert_eq!(applied.env.get("PROJECT").map(String::as_str), Some("demo"));
        assert_eq!(
            applied.env.get("SOME_TOKEN").map(String::as_str),
            Some("ph-1")
        );
        let policy = state.policy.read().unwrap();
        assert_eq!(policy.routes.len(), 1);
        assert_eq!(policy.default_verdict, crate::routing::Verdict::Deny);
    }

    /// The guest path keeps the files of the last good frame when a frame
    /// does not parse, as it did before the files step was split out.
    #[tokio::test]
    async fn a_malformed_frame_keeps_the_files_the_last_frame_placed() {
        let state = test_host_state();
        let placed = PlacedFiles::default();
        *placed.paths.write().unwrap() = vec!["/tmp/kept".into()];
        let result = handle_policy("not json", &Some(state.clone()), &placed).await;
        assert!(
            matches!(result, PolicyResult::Ok(applied) if applied.env.is_empty() && applied.files.is_none())
        );
        assert_eq!(placed.paths(), vec!["/tmp/kept".to_string()]);
    }

    /// With the judge outside this process there is no proxy here, but the workload's files are still this process's to place.
    #[tokio::test]
    async fn a_policy_places_its_files_without_a_proxy_in_this_process() {
        let creds = crate::privilege::SandboxCredentials::resolve_by_uid(
            nix::unistd::getuid().as_raw(),
            nix::unistd::getgid().as_raw(),
        )
        .unwrap();
        let name = format!(
            "lens-sandbox-core-{}-placed-without-a-proxy",
            std::process::id()
        );
        let on_disk = std::path::Path::new(creds.home()).join(&name);
        let _ = std::fs::remove_file(&on_disk);
        let frame = serde_json::json!({
            "type": "policy",
            "files": [{"path": format!("~/{name}"), "content": "kubeconfig"}]
        });
        let placed = PlacedFiles::for_sandbox(Some(creds));
        let result = handle_policy(&frame.to_string(), &None, &placed).await;
        assert!(matches!(result, PolicyResult::Ok(_)));
        assert_eq!(std::fs::read_to_string(&on_disk).unwrap(), "kubeconfig");
        assert_eq!(placed.paths().len(), 1);
        let empty = serde_json::json!({"type": "policy", "files": []});
        handle_policy(&empty.to_string(), &None, &placed).await;
        assert!(!on_disk.exists());
        assert!(placed.paths().is_empty());
    }

    /// Records each set it is asked to place, and answers with a result of its own choosing.
    struct RecordingPlacer {
        calls: std::sync::Mutex<Vec<Option<Vec<String>>>>,
    }

    #[async_trait]
    impl PlacePolicyFiles for RecordingPlacer {
        async fn refresh(
            &self,
            files: Option<&[crate::protocol::TempFile]>,
        ) -> Vec<crate::protocol::PolicyFileResult> {
            let paths = files.map(|files| files.iter().map(|f| f.path.clone()).collect::<Vec<_>>());
            self.calls.lock().unwrap().push(paths.clone());
            paths
                .unwrap_or_default()
                .into_iter()
                .map(|path| crate::protocol::PolicyFileResult::failed(path, "the guest is full"))
                .collect()
        }
    }

    /// A placer takes the frame's files instead of this process's filesystem, and its results are what the host is told.
    #[tokio::test]
    async fn a_placer_places_the_files_and_its_results_are_reported() {
        let name = format!(
            "/tmp/lens-sandbox-core-{}-placed-elsewhere",
            std::process::id()
        );
        let _ = std::fs::remove_file(&name);
        let placer = Arc::new(RecordingPlacer {
            calls: std::sync::Mutex::new(Vec::new()),
        });
        let placed = PlacedFiles::default().placed_by(placer.clone());
        let frame = serde_json::json!({
            "type": "policy",
            "filesId": "f1",
            "files": [{"path": &name, "content": "kubeconfig"}]
        });

        let result = handle_policy(&frame.to_string(), &None, &placed).await;

        let PolicyResult::Ok(applied) = result else {
            panic!("the frame is a valid policy");
        };
        assert_eq!(
            applied.files,
            Some(crate::protocol::PolicyFilesReport {
                files_id: Some("f1".into()),
                results: vec![crate::protocol::PolicyFileResult::failed(
                    &name,
                    "the guest is full"
                )],
            })
        );
        assert_eq!(
            *placer.calls.lock().unwrap(),
            vec![Some(vec![name.clone()])]
        );
        assert!(
            !std::path::Path::new(&name).exists(),
            "nothing lands on this process's filesystem"
        );
        assert!(placed.paths().is_empty());
    }

    /// A frame without files reaches the placer too, as the set that removes everything; a frame that cannot be read does not.
    #[tokio::test]
    async fn a_placer_is_told_to_remove_everything_but_never_about_a_malformed_frame() {
        let placer = Arc::new(RecordingPlacer {
            calls: std::sync::Mutex::new(Vec::new()),
        });
        let placed = PlacedFiles::default().placed_by(placer.clone());

        handle_policy("not json", &None, &placed).await;
        handle_policy(
            &serde_json::json!({"type": "policy"}).to_string(),
            &None,
            &placed,
        )
        .await;

        assert_eq!(*placer.calls.lock().unwrap(), vec![None]);
    }

    #[tokio::test]
    async fn apply_policy_frame_refuses_a_policy_for_a_newer_protocol() {
        let state = test_host_state();
        let frame = serde_json::json!({"type": "policy", "minProtocolDate": "2999-01-01"});
        let err = apply_policy_frame(&frame.to_string(), &state)
            .await
            .unwrap_err();
        assert!(
            matches!(err, PolicyFrameError::VersionMismatch { ref server_min, .. } if server_min == "2999-01-01")
        );
        assert!(err.to_string().contains("2999-01-01"));
    }

    #[test]
    fn runtime_default_verdict_parser_matches_the_schema_enum() {
        use crate::policy_schema::Verdict;
        // parse_default_verdict deserializes through Verdict's own serde impl —
        // the same impl that generates the published policy schema — so the
        // parser cannot diverge from the schema by construction. This exhaustive
        // match is a tripwire: adding a Verdict variant fails to compile here
        // until it is listed, prompting a review of the round-trip below.
        fn schema_string(v: Verdict) -> &'static str {
            match v {
                Verdict::Allow => "allow",
                Verdict::Deny => "deny",
                Verdict::Ask => "ask",
            }
        }
        for v in [Verdict::Allow, Verdict::Deny, Verdict::Ask] {
            let s = schema_string(v);
            // The schema string equals serde's serialization...
            assert_eq!(
                serde_json::to_value(v).unwrap(),
                serde_json::json!(s),
                "schema_string must equal serde's serialization for {v:?}"
            );
            // ...and the runtime parser maps it back to the same variant.
            assert_eq!(
                parse_default_verdict(Some(s)),
                v,
                "the runtime parser must map the schema string back to {v:?}"
            );
        }
        // Unknown, wrong-case, and missing input all stay fail-closed (deny).
        assert_eq!(parse_default_verdict(Some("nonsense")), Verdict::Deny);
        assert_eq!(parse_default_verdict(Some("Allow")), Verdict::Deny);
        assert_eq!(parse_default_verdict(None), Verdict::Deny);
    }

    struct TestDispatcher;

    impl SandboxDispatcher for TestDispatcher {
        fn new_session(&self) -> Box<dyn SessionHandler> {
            Box::new(TestSession {
                activity: ActivityStream::new(),
            })
        }
    }

    struct TestSession {
        activity: ActivityStream,
    }

    #[async_trait]
    impl SessionHandler for TestSession {
        fn activity(&self) -> &ActivityStream {
            &self.activity
        }

        async fn dispatch(&self, raw_text: &str, tx: &mpsc::UnboundedSender<String>) {
            // Parse exec messages and respond — spawn so dispatch returns immediately
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw_text)
                && v["type"] == "exec"
            {
                let id = v["id"].as_str().unwrap_or("").to_string();
                let command = v["command"].as_str().unwrap_or("").to_string();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let output = tokio::process::Command::new("/bin/bash")
                        .arg("-c")
                        .arg(&command)
                        .output()
                        .await;
                    let (stdout, stderr, exit_code) = match output {
                        Ok(o) => (
                            String::from_utf8_lossy(&o.stdout).to_string(),
                            String::from_utf8_lossy(&o.stderr).to_string(),
                            o.status.code().unwrap_or(1),
                        ),
                        Err(e) => (String::new(), e.to_string(), 1),
                    };
                    let resp = serde_json::json!({
                        "type": "exec_result",
                        "id": id,
                        "stdout": stdout,
                        "stderr": stderr,
                        "exitCode": exit_code,
                    });
                    let _ = tx.send(resp.to_string());
                });
            }
        }

        async fn shutdown(&self) {}
    }

    /// Records the policy callbacks in the order they arrive.
    struct RecordingSession {
        activity: ActivityStream,
        calls: Arc<std::sync::Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl SessionHandler for RecordingSession {
        fn activity(&self) -> &ActivityStream {
            &self.activity
        }

        async fn dispatch(&self, _raw_text: &str, _tx: &mpsc::UnboundedSender<String>) {}

        async fn on_policy_files(&self, report: &crate::protocol::PolicyFilesReport) {
            self.calls
                .lock()
                .unwrap()
                .push(serde_json::to_string(report).unwrap());
        }

        async fn on_policy(&self, _env: HashMap<String, String>) {
            self.calls.lock().unwrap().push("on_policy".to_string());
        }

        async fn shutdown(&self) {}
    }

    /// Serves `frames` to one client, then returns the first text message the client sends back.
    async fn first_reply_to(frames: Vec<serde_json::Value>) -> (serde_json::Value, Vec<String>) {
        let (listener, addr) = bind_server().await;
        let server = tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            for frame in frames {
                ws.send(Message::Text(frame.to_string().into()))
                    .await
                    .unwrap();
            }
            let first = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    match ws.next().await.unwrap().unwrap() {
                        Message::Text(text) => break text.to_string(),
                        _ => continue,
                    }
                }
            })
            .await;
            ws.send(Message::Close(None)).await.ok();
            first.expect("the client answers a frame that carried files")
        });

        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (ws_url, token) = make_config(addr);
        connect_and_run(
            &ws_url,
            &token,
            &Arc::new(Mutex::new(Instant::now())),
            &None,
            &PlacedFiles::default(),
            Box::new(RecordingSession {
                activity: ActivityStream::new(),
                calls: calls.clone(),
            }),
        )
        .await;

        let first = serde_json::from_str(&server.await.unwrap()).unwrap();
        let calls = calls.lock().unwrap().clone();
        (first, calls)
    }

    #[tokio::test]
    async fn a_policy_frame_with_files_is_answered_with_what_became_of_each() {
        let (reply, _) = first_reply_to(vec![serde_json::json!({
            "type": "policy",
            "filesId": "f-1",
            "files": [{"path": "/etc/not-a-root", "content": "hunter2"}],
        })])
        .await;

        assert_eq!(reply["type"], "policy_files");
        assert_eq!(reply["filesId"], "f-1");
        assert_eq!(reply["results"][0]["path"], "/etc/not-a-root");
        assert!(
            reply["results"][0]["error"]
                .as_str()
                .unwrap()
                .contains("outside the allowed roots"),
            "{reply}"
        );
        assert!(!reply.to_string().contains("hunter2"), "{reply}");
    }

    #[tokio::test]
    async fn only_a_frame_that_carried_files_is_answered() {
        let (reply, _) = first_reply_to(vec![
            serde_json::json!({"type": "policy", "env": {"A": "1"}}),
            serde_json::json!({"type": "policy", "filesId": "second", "files": []}),
        ])
        .await;

        assert_eq!(
            reply,
            serde_json::json!({"type": "policy_files", "filesId": "second", "results": []})
        );
    }

    #[tokio::test]
    async fn the_session_hears_the_file_results_before_the_policy_env() {
        let (_, calls) = first_reply_to(vec![serde_json::json!({
            "type": "policy",
            "files": [{"path": "/etc/not-a-root", "content": "x"}],
        })])
        .await;

        assert_eq!(calls.len(), 2, "{calls:?}");
        assert!(calls[0].contains("/etc/not-a-root"), "{calls:?}");
        assert_eq!(calls[1], "on_policy");
    }

    async fn bind_server() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        (listener, addr)
    }

    fn make_config(addr: SocketAddr) -> (String, String) {
        (format!("ws://{addr}/v1/sandbox"), "test-token".into())
    }

    // Invalid WebSocket URL → Rejected immediately, no connection attempted
    #[tokio::test]
    async fn rejected_on_invalid_url() {
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();

        let result = connect_and_run(
            "not a url %%",
            "test-token",
            &last_activity,
            &None,
            &PlacedFiles::default(),
            session,
        )
        .await;

        assert!(matches!(result, ConnectionResult::Rejected));
    }

    // Unknown scheme → Rejected (no connector matches, no retry).
    #[tokio::test]
    async fn rejected_on_unknown_scheme() {
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();

        let result = connect_and_run(
            "ftp://lens.example.com/v1/sandbox",
            "test-token",
            &last_activity,
            &None,
            &PlacedFiles::default(),
            session,
        )
        .await;

        assert!(matches!(result, ConnectionResult::Rejected));
    }

    // `vsock://` without a CID:PORT authority is a configuration bug, not a
    // transient I/O failure. It must Reject cleanly so the reconnect loop
    // doesn't spin forever; the prior code forged a placeholder host that
    // got past `into_client_request` and then failed later as InvalidInput.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn rejected_on_vsock_url_missing_authority() {
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();

        // `Uri::from_str` accepts this — the authority is None, port is None.
        let result = connect_and_run(
            "vsock:///v1/sandbox",
            "test-token",
            &last_activity,
            &None,
            &PlacedFiles::default(),
            session,
        )
        .await;

        assert!(matches!(result, ConnectionResult::Rejected));
    }

    // `vsock://2/v1/sandbox` parses but lacks a port; the connector returns
    // InvalidInput. That must surface as Rejected, not Disconnected — a
    // retry can't supply a missing port.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn rejected_when_connector_returns_invalid_input() {
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();

        let result = connect_and_run(
            "vsock://2/v1/sandbox",
            "test-token",
            &last_activity,
            &None,
            &PlacedFiles::default(),
            session,
        )
        .await;

        assert!(matches!(result, ConnectionResult::Rejected));
    }

    // 401 → Rejected (auth failure, no retry)
    #[tokio::test]
    async fn rejected_on_401() {
        let (listener, addr) = bind_server().await;

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let reject = |_req: &Request, _resp: Response| -> Result<Response, ErrorResponse> {
                Err(http::Response::builder()
                    .status(401)
                    .body(Some("Unauthorized".into()))
                    .unwrap())
            };
            let _ = tokio_tungstenite::accept_hdr_async(stream, reject).await;
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();

        let result = connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &None,
            &PlacedFiles::default(),
            session,
        )
        .await;

        assert!(matches!(result, ConnectionResult::Rejected));
    }

    // 403 → Rejected (auth failure, no retry)
    #[tokio::test]
    async fn rejected_on_403() {
        let (listener, addr) = bind_server().await;

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let reject = |_req: &Request, _resp: Response| -> Result<Response, ErrorResponse> {
                Err(http::Response::builder()
                    .status(403)
                    .body(Some("Forbidden".into()))
                    .unwrap())
            };
            let _ = tokio_tungstenite::accept_hdr_async(stream, reject).await;
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();

        let result = connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &None,
            &PlacedFiles::default(),
            session,
        )
        .await;

        assert!(matches!(result, ConnectionResult::Rejected));
    }

    // Non-auth HTTP errors (e.g. 503) → Disconnected(None) (retryable)
    #[tokio::test]
    async fn disconnected_when_server_returns_503() {
        let (listener, addr) = bind_server().await;

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let reject = |_req: &Request, _resp: Response| -> Result<Response, ErrorResponse> {
                Err(http::Response::builder()
                    .status(503)
                    .body(Some("Service Unavailable".into()))
                    .unwrap())
            };
            let _ = tokio_tungstenite::accept_hdr_async(stream, reject).await;
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();

        let result = connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &None,
            &PlacedFiles::default(),
            session,
        )
        .await;

        assert!(matches!(result, ConnectionResult::Disconnected(None)));
    }

    // Server sends a close frame → Disconnected carries the close code
    #[tokio::test]
    async fn disconnected_with_close_code_when_server_closes() {
        use tokio_tungstenite::tungstenite::protocol::CloseFrame;
        use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

        let (listener, addr) = bind_server().await;

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();
            write
                .send(Message::Close(Some(CloseFrame {
                    code: CloseCode::Normal,
                    reason: "bye".into(),
                })))
                .await
                .unwrap();
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();

        let result = connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &None,
            &PlacedFiles::default(),
            session,
        )
        .await;

        // CloseCode::Normal = 1000
        assert!(matches!(result, ConnectionResult::Disconnected(Some(1000))));
    }

    // TCP drop before WS handshake → Disconnected(None), not Rejected
    #[tokio::test]
    async fn disconnected_when_tcp_drops_before_handshake() {
        let (listener, addr) = bind_server().await;

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            drop(stream);
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();

        let result = connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &None,
            &PlacedFiles::default(),
            session,
        )
        .await;

        assert!(matches!(result, ConnectionResult::Disconnected(None)));
    }

    // exec message → exec_result with captured stdout
    #[tokio::test]
    async fn exec_message_returns_exec_result() {
        use serde_json::Value;

        let (listener, addr) = bind_server().await;

        let server = tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, mut read) = ws.split();

            let exec_msg = serde_json::json!({
                "type": "exec",
                "id": "req-1",
                "command": "echo hello"
            });
            write
                .send(Message::Text(exec_msg.to_string().into()))
                .await
                .unwrap();

            let reply = loop {
                match read.next().await.unwrap().unwrap() {
                    Message::Text(t) => break serde_json::from_str::<Value>(&t).unwrap(),
                    _ => continue,
                }
            };

            write.send(Message::Close(None)).await.ok();
            reply
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &None,
            &PlacedFiles::default(),
            session,
        )
        .await;

        let reply = server.await.unwrap();
        assert_eq!(reply["type"], "exec_result");
        assert_eq!(reply["id"], "req-1");
        assert_eq!(reply["stdout"].as_str().unwrap().trim(), "hello");
        assert_eq!(reply["exitCode"], 0);
    }

    // Mid-session connection drop → Disconnected(None)
    #[tokio::test]
    async fn disconnected_when_connection_drops_mid_session() {
        let (listener, addr) = bind_server().await;

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            // Drop the WebSocket after handshake without sending a close frame.
            drop(ws);
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();

        let result = connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &None,
            &PlacedFiles::default(),
            session,
        )
        .await;

        assert!(matches!(result, ConnectionResult::Disconnected(None)));
    }

    // Disconnect must clear `state.audit_tx` so the next gate call sees an
    // unwired channel and fails closed. The sender clone in state outlives
    // the writer task that owned the matching receiver; without an
    // explicit clear, `audit_tx.is_some()` stays true while every send
    // errors silently — parking gated requests for DECISION_TIMEOUT.
    #[tokio::test]
    async fn audit_tx_is_cleared_on_disconnect() {
        let (listener, addr) = bind_server().await;
        let state = test_proxy_state();

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            drop(ws);
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();
        let proxy_state = Some(state.clone());

        let result = connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &proxy_state,
            &PlacedFiles::default(),
            session,
        )
        .await;

        assert!(matches!(result, ConnectionResult::Disconnected(_)));
        assert!(
            state.audit_tx.lock().unwrap().is_none(),
            "audit_tx must be cleared after disconnect so the next gate call fails closed",
        );
    }

    #[tokio::test]
    async fn a_reconnect_sends_the_refusal_summaries_held_while_disconnected() {
        let (listener, addr) = bind_server().await;
        let state = test_proxy_state();
        let refused = serde_json::json!({"type": "audit_event", "result": "failure"});
        let tally = crate::audit_dedup::Tally::refused(&refused, std::time::SystemTime::now());
        let summary = tally.summary();
        state.deny_dedup.lock().unwrap().hold(tally);

        let server = tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let first = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    match ws.next().await.unwrap().unwrap() {
                        Message::Text(text) => break text.to_string(),
                        _ => continue,
                    }
                }
            })
            .await;
            ws.send(Message::Close(None)).await.ok();
            first.expect("the held summary is the first message sent")
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();
        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &Some(state),
            &PlacedFiles::default(),
            session,
        )
        .await;

        let first: serde_json::Value = serde_json::from_str(&server.await.unwrap()).unwrap();
        assert_eq!(first, summary);
    }

    fn refusal(host: &str) -> serde_json::Value {
        serde_json::json!({
            "type": "audit_event",
            "source": "sandbox-proxy",
            "action": format!("CONNECT {host}:443"),
            "host": host,
            "result": "failure",
            "metadata": {"reason": "policy-deny"},
        })
    }

    /// Holds `count` refusals of each host in `refusals` in `state`.
    fn hold_refusals(state: &ProxyState, refusals: &[(&str, u64)]) {
        let mut deny_dedup = state.deny_dedup.lock().unwrap();
        for &(host, count) in refusals {
            for _ in 0..count {
                let refused = refusal(host);
                deny_dedup.hold(crate::audit_dedup::Tally::refused(
                    &refused,
                    std::time::SystemTime::now(),
                ));
            }
        }
    }

    /// The refusals `messages` count, per host: a summary's `suppressed`, one
    /// for any other refusal.
    fn refusals_per_host<'a>(
        messages: impl IntoIterator<Item = &'a str>,
    ) -> std::collections::BTreeMap<String, u64> {
        let mut counts = std::collections::BTreeMap::new();
        for message in messages {
            let event: serde_json::Value = serde_json::from_str(message).unwrap();
            if event["result"] != "failure" {
                continue;
            }
            let count = match event["metadata"]["summary"] == true {
                true => event["metadata"]["suppressed"].as_u64().unwrap(),
                false => 1,
            };
            *counts
                .entry(event["host"].as_str().unwrap().to_string())
                .or_default() += count;
        }
        counts
    }

    fn held_per_host(state: &ProxyState) -> std::collections::BTreeMap<String, u64> {
        let held: Vec<String> = state
            .deny_dedup
            .lock()
            .unwrap()
            .take_held()
            .iter()
            .map(|tally| tally.summary().to_string())
            .collect();
        refusals_per_host(held.iter().map(String::as_str))
    }

    /// A connection every write to fails, as one the peer has closed.
    fn failing_sink() -> impl futures_util::Sink<Message, Error = io::Error> {
        futures_util::sink::unfold((), |(), _: Message| async {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        })
    }

    /// A connection that takes `writes` messages into `written`, then fails.
    fn sink_failing_after(
        writes: usize,
        written: mpsc::UnboundedSender<String>,
    ) -> impl futures_util::Sink<Message, Error = io::Error> {
        futures_util::sink::unfold(writes, move |left, message: Message| {
            let written = written.clone();
            async move {
                if left == 0 {
                    return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                }
                if let Message::Text(text) = message {
                    written.send(text.to_string()).unwrap();
                }
                Ok(left - 1)
            }
        })
    }

    /// Connects `state`'s audit channel, so the refusals it holds are queued
    /// on it, and writes the queue to `sink`, returning once the writer stops.
    async fn write_held_to(
        state: &Arc<ProxyState>,
        sink: impl futures_util::Sink<Message>,
        queued: &[&str],
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        state.connect_audit(tx.clone());
        for message in queued {
            tx.send(message.to_string()).unwrap();
        }
        // With no sender left the writer stops once it has written the queue.
        drop(tx);
        *state.audit_tx.lock().unwrap() = None;
        let (_stop_writer, stop) = oneshot::channel();
        write_messages(sink, rx, stop, Some(state.clone())).await;
    }

    #[tokio::test]
    async fn refusals_a_failed_connection_did_not_write_are_sent_on_the_next() {
        let state = test_proxy_state();
        hold_refusals(&state, &[("a.com", 2), ("b.com", 1), ("c.com", 3)]);
        let queued_refusal = refusal("d.com").to_string();
        let queued = [queued_refusal.as_str(), r#"{"type": "exec_result"}"#];

        write_held_to(&state, failing_sink(), &queued).await;
        let (written_tx, mut written) = mpsc::unbounded_channel();
        write_held_to(&state, sink_failing_after(usize::MAX, written_tx), &[]).await;

        let written: Vec<String> = std::iter::from_fn(|| written.try_recv().ok()).collect();
        assert_eq!(
            refusals_per_host(written.iter().map(String::as_str)),
            [("a.com", 2), ("b.com", 1), ("c.com", 3), ("d.com", 1)]
                .map(|(host, count)| (host.to_string(), count))
                .into(),
        );
        assert!(
            !written
                .iter()
                .any(|message| message.contains("exec_result")),
            "only a refusal is held for the next connection"
        );
        assert!(held_per_host(&state).is_empty());
    }

    #[tokio::test]
    async fn a_refusal_a_failed_connection_wrote_is_not_held_again() {
        let state = test_proxy_state();
        hold_refusals(&state, &[("a.com", 2), ("b.com", 1), ("c.com", 3)]);
        let (written_tx, mut written) = mpsc::unbounded_channel();

        write_held_to(&state, sink_failing_after(1, written_tx), &[]).await;

        let written: Vec<String> = std::iter::from_fn(|| written.try_recv().ok()).collect();
        assert_eq!(
            refusals_per_host(written.iter().map(String::as_str)),
            [("a.com".to_string(), 2)].into(),
        );
        assert_eq!(
            held_per_host(&state),
            [("b.com", 1), ("c.com", 3)]
                .map(|(host, count)| (host.to_string(), count))
                .into(),
        );
    }

    fn last_refused_at(tally: &crate::audit_dedup::Tally) -> std::time::SystemTime {
        summary_refused_at(&tally.summary())
    }

    fn summary_refused_at(summary: &serde_json::Value) -> std::time::SystemTime {
        let at = summary["metadata"]["last_suppressed_at"].as_str().unwrap();
        time::OffsetDateTime::parse(at, &time::format_description::well_known::Rfc3339)
            .unwrap()
            .into()
    }

    #[tokio::test]
    async fn a_refusal_a_failed_connection_did_not_write_is_held_as_refused_when_it_was_sent() {
        // A refusal written, then a refusal and a summary of a later refusal
        // queued behind a write that fails. Held as refused when it was found
        // unwritten, the earlier refusal would read as later than the summary.
        let state = test_proxy_state();
        let (tx, rx) = mpsc::unbounded_channel();
        state.connect_audit(tx.clone());
        let actor = crate::peer_process::ActorContext::resolve("10.0.0.5:54321".parse().unwrap());
        crate::proxy::emit_policy_deny_connect(&state, "a.com:443", "policy-deny", &actor);
        let refused = crate::proxy::tests::refuse_times(1, || {
            crate::proxy::emit_policy_deny_connect(&state, "api.example:443", "policy-deny", &actor)
        });
        std::thread::sleep(Duration::from_millis(2));
        let later =
            crate::audit_dedup::Tally::refused(&refusal("b.com"), std::time::SystemTime::now());
        tx.send(later.summary().to_string()).unwrap();
        drop(tx);
        *state.audit_tx.lock().unwrap() = None;
        std::thread::sleep(Duration::from_millis(2));
        let (written_tx, mut written) = mpsc::unbounded_channel();
        let (_stop_writer, stop) = oneshot::channel();
        write_messages(
            sink_failing_after(1, written_tx),
            rx,
            stop,
            Some(state.clone()),
        )
        .await;

        let written: Vec<String> = std::iter::from_fn(|| written.try_recv().ok()).collect();
        assert_eq!(
            refusals_per_host(written.iter().map(String::as_str)),
            [("a.com".to_string(), 1)].into(),
        );
        let held = state.deny_dedup.lock().unwrap().take_held();
        let [earlier, summary] = held.as_slice() else {
            panic!("expected the refusal and the summary held, got {held:?}");
        };
        assert_eq!(earlier.summary()["host"], "api.example");
        let earlier_at = last_refused_at(earlier);
        assert!(refused.0 <= earlier_at && earlier_at <= refused.1);
        assert_eq!(summary, &later);
        assert!(earlier_at < last_refused_at(summary));
    }

    #[tokio::test(start_paused = true)]
    async fn a_gate_refusal_a_failed_connection_did_not_write_is_held_as_refused_when_it_was_denied()
     {
        // A DNS refusal written, then a Deny Once and the summary of a later
        // DNS repeat queued behind a write that fails, and sent on the next
        // connection. Held as refused when it was found unwritten, the Deny
        // Once would read as the latest cause of the refusals of api.example.
        let state = test_proxy_state();
        let (tx, rx) = mpsc::unbounded_channel();
        state.connect_audit(tx.clone());
        let refuse_lookup = || {
            crate::proxy::emit_deny_event(
                &state,
                "DNS api.example".to_string(),
                serde_json::json!({"dns": true, "reason": "dns-denied", "qname": "api.example"}),
                None,
            )
        };
        refuse_lookup();
        let denied = crate::proxy::tests::refuse_times(1, || {
            crate::proxy::emit_gate_denied(
                &state,
                "CONNECT api.example:443",
                crate::protocol::Decision::DenyOnce,
            )
        });
        let repeated = crate::proxy::tests::refuse_times(1, refuse_lookup);
        tokio::time::sleep(Duration::from_secs(
            crate::audit_dedup::AUDIT_DEDUP_SECS + 1,
        ))
        .await;
        drop(tx);
        *state.audit_tx.lock().unwrap() = None;
        std::thread::sleep(Duration::from_millis(2));
        let (written_tx, mut written) = mpsc::unbounded_channel();
        let (_stop_writer, stop) = oneshot::channel();
        write_messages(
            sink_failing_after(1, written_tx),
            rx,
            stop,
            Some(state.clone()),
        )
        .await;
        let written: Vec<String> = std::iter::from_fn(|| written.try_recv().ok()).collect();
        let [lookup] = written.as_slice() else {
            panic!("expected the first lookup written, got {written:?}");
        };
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(lookup).unwrap()["metadata"]["reason"],
            "dns-denied"
        );
        std::thread::sleep(Duration::from_millis(2));
        let recovered_from = std::time::SystemTime::now();
        let (written_tx, mut written) = mpsc::unbounded_channel();
        write_held_to(&state, sink_failing_after(usize::MAX, written_tx), &[]).await;

        let recovered: Vec<serde_json::Value> = std::iter::from_fn(|| written.try_recv().ok())
            .map(|message| serde_json::from_str(&message).unwrap())
            .collect();
        let [deny_once, repeat] = recovered.as_slice() else {
            panic!("expected the Deny Once and the repeat sent, got {recovered:?}");
        };
        assert_eq!(deny_once["metadata"]["reason"], "user-denied-once");
        assert_eq!(repeat["metadata"]["reason"], "dns-denied");
        let denied_at = summary_refused_at(deny_once);
        assert!(denied.0 <= denied_at && denied_at <= denied.1);
        assert!(denied_at < recovered_from);
        let repeated_at = summary_refused_at(repeat);
        assert!(repeated.0 <= repeated_at && repeated_at <= repeated.1);
        let latest = recovered
            .iter()
            .max_by_key(|event| summary_refused_at(event));
        assert_eq!(
            latest.map(|event| &event["metadata"]["reason"]),
            Some(&"dns-denied".into()),
            "the repeat after the Deny Once is the latest cause"
        );
    }

    #[tokio::test]
    async fn stopping_the_writer_mid_write_holds_the_refusals_it_was_carrying() {
        // A connection that closes while a write is stuck, the peer no longer
        // reading: the refusal being written and those queued are held.
        let state = test_proxy_state();
        hold_refusals(&state, &[("a.com", 2), ("b.com", 1)]);
        let stuck = futures_util::sink::unfold((), |(), _: Message| {
            std::future::pending::<io::Result<()>>()
        });
        let (tx, rx) = mpsc::unbounded_channel();
        state.connect_audit(tx);
        let (stop_writer, stop) = oneshot::channel();
        let writer = tokio::spawn(write_messages(stuck, rx, stop, Some(state.clone())));
        tokio::task::yield_now().await;

        stop_writer.send(()).unwrap();
        writer.await.unwrap();

        assert_eq!(
            held_per_host(&state),
            [("a.com", 2), ("b.com", 1)]
                .map(|(host, count)| (host.to_string(), count))
                .into(),
        );
    }

    // Unparseable message → loop continues, connection stays alive
    #[tokio::test]
    async fn unparseable_message_does_not_break_connection() {
        use serde_json::Value;

        let (listener, addr) = bind_server().await;

        let server = tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, mut read) = ws.split();

            // Send garbage first.
            write
                .send(Message::Text("this is not valid json {{{{".into()))
                .await
                .unwrap();

            // Then send a valid exec — if the loop survived, we get a result.
            let exec_msg = serde_json::json!({
                "type": "exec",
                "id": "req-2",
                "command": "echo still alive"
            });
            write
                .send(Message::Text(exec_msg.to_string().into()))
                .await
                .unwrap();

            let reply = loop {
                match read.next().await.unwrap().unwrap() {
                    Message::Text(t) => break serde_json::from_str::<Value>(&t).unwrap(),
                    _ => continue,
                }
            };

            write.send(Message::Close(None)).await.ok();
            reply
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &None,
            &PlacedFiles::default(),
            session,
        )
        .await;

        let reply = server.await.unwrap();
        assert_eq!(reply["type"], "exec_result");
        assert_eq!(reply["id"], "req-2");
        assert_eq!(reply["stdout"].as_str().unwrap().trim(), "still alive");
    }

    // Policy message with credentials populates ProxyState credential_injections
    #[tokio::test]
    async fn policy_credentials_populate_proxy_state() {
        let (listener, addr) = bind_server().await;
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();

            let policy = serde_json::json!({
                "type": "policy",
                "credentials": [
                    {
                        "id": "cred-1",
                        "envVar": "GH_TOKEN",
                        "placeholder": "__lens_cred:cred-1__",
                        "injections": [
                            {
                                "injectionType": "header",
                                "domain": "api.github.com",
                                "header": "Authorization",
                                "value": "token ghp_real"
                            }
                        ]
                    }
                ]
            });
            write
                .send(Message::Text(policy.to_string().into()))
                .await
                .unwrap();

            write.send(Message::Close(None)).await.ok();
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();
        let proxy_state = Some(state.clone());

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &proxy_state,
            &PlacedFiles::default(),
            session,
        )
        .await;

        let injections = state.credential_injections.read().unwrap();
        assert!(injections.contains_key("api.github.com"));
        let entries = &injections["api.github.com"];
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].header, "Authorization");
        assert_eq!(entries[0].value, "token ghp_real");
        // An armed credential registers no unarmed domains, so MITM stays
        // narrowed to hosts that actually carry an injection.
        assert!(!state.intercept_for_unarmed("api.github.com"));
    }

    // An injection with an empty `value` is unarmed — only its declared
    // domain is MITM'd to gate the first (pre-arm) use; unrelated hosts stay
    // passthrough, and nothing is added to the substitution map.
    #[tokio::test]
    async fn policy_unarmed_injection_scopes_mitm_to_its_domain() {
        let (listener, addr) = bind_server().await;
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();

            let policy = serde_json::json!({
                "type": "policy",
                "credentials": [
                    {
                        "id": "cred-unarmed",
                        "envVar": "GH_TOKEN",
                        "placeholder": "__lens_cred:cred-unarmed__",
                        "injections": [
                            {
                                "injectionType": "header",
                                "domain": "api.github.com",
                                "header": "Authorization",
                                "value": ""
                            }
                        ]
                    }
                ]
            });
            write
                .send(Message::Text(policy.to_string().into()))
                .await
                .unwrap();

            write.send(Message::Close(None)).await.ok();
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();
        let proxy_state = Some(state.clone());

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &proxy_state,
            &PlacedFiles::default(),
            session,
        )
        .await;

        // The declared domain is intercepted; an unrelated host is not.
        assert!(state.intercept_for_unarmed("api.github.com"));
        assert!(!state.intercept_for_unarmed("example.com"));
        // The unarmed injection must NOT enter the substitution map — there's
        // no secret to inject, and the placeholder must survive to trip the gate.
        assert!(
            !state
                .credential_injections
                .read()
                .unwrap()
                .contains_key("api.github.com")
        );
        // The placeholder is still indexed so the MITM scan can match it.
        assert!(
            state
                .placeholder_index
                .read()
                .unwrap()
                .contains_key("__lens_cred:cred-unarmed__")
        );
    }

    // The token a token answer hands out stands in for the credential's real
    // token, so an unarmed API domain gates it like the credential's own
    // placeholder rather than forwarding it.
    #[tokio::test]
    async fn policy_indexes_an_answered_token_under_its_credential() {
        let (listener, addr) = bind_server().await;
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();

            let policy = serde_json::json!({
                "type": "policy",
                "credentials": [
                    {
                        "id": "api-client",
                        "envVar": "CLIENT_SECRET",
                        "placeholder": "__lens_cred:api-client__",
                        "injections": [
                            {
                                "injectionType": "header",
                                "domain": "api.example.com",
                                "header": "Authorization",
                                "value": ""
                            },
                            {
                                "injectionType": "oauthTokenAnswer",
                                "domain": "login.example.com",
                                "path": "/oauth2/token",
                                "clientId": "client-1",
                                "scope": "api.default",
                                "accessToken": "placeholder-token",
                                "expiresIn": 3600
                            }
                        ]
                    }
                ]
            });
            write
                .send(Message::Text(policy.to_string().into()))
                .await
                .unwrap();

            write.send(Message::Close(None)).await.ok();
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();
        let proxy_state = Some(state.clone());

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &proxy_state,
            &PlacedFiles::default(),
            session,
        )
        .await;

        let head = "POST /v3/conversations HTTP/1.1\r\nHost: api.example.com\r\n\
                    Authorization: Bearer placeholder-token\r\n\r\n";
        let matches = crate::mitm::scan_for_unarmed_placeholders(&state, head);
        assert_eq!(
            matches
                .iter()
                .map(|m| m.credential_id.as_str())
                .collect::<Vec<_>>(),
            vec!["api-client"]
        );

        let granted = state.granted_placeholders.read().unwrap();
        for placeholder in ["__lens_cred:api-client__", "placeholder-token"] {
            let carrying = format!("GET / HTTP/1.1\r\nX-Token: {placeholder}");
            for own in ["api.example.com:443", "login.example.com:443"] {
                assert_eq!(granted.judge(&carrying, own), None, "{placeholder} {own}");
            }
            assert_eq!(
                granted.judge(&carrying, "evil.example:443"),
                Some(crate::placeholder_guard::Refusal::OffHost {
                    credential: "api-client".to_string()
                }),
                "{placeholder}"
            );
        }
    }

    // A credential with no injections at all declares no domain, so there is
    // nothing to gate — the proxy registers no unarmed domain and must not
    // fall back to broadly intercepting all egress.
    #[tokio::test]
    async fn policy_credential_with_no_injections_intercepts_nothing() {
        let (listener, addr) = bind_server().await;
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();

            let policy = serde_json::json!({
                "type": "policy",
                "credentials": [
                    {
                        "id": "cred-unarmed",
                        "envVar": "GH_TOKEN",
                        "placeholder": "__lens_cred:cred-unarmed__",
                        "injections": []
                    }
                ]
            });
            write
                .send(Message::Text(policy.to_string().into()))
                .await
                .unwrap();

            write.send(Message::Close(None)).await.ok();
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();
        let proxy_state = Some(state.clone());

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &proxy_state,
            &PlacedFiles::default(),
            session,
        )
        .await;

        assert!(!state.intercept_for_unarmed("api.github.com"));
        assert!(state.unarmed_credential_domains.read().unwrap().is_empty());
    }

    // Arming a credential on a refresh policy drops its domain from the
    // unarmed set, so interception narrows back to armed hosts.
    #[tokio::test]
    async fn policy_arming_credential_clears_unarmed_domains() {
        let (listener, addr) = bind_server().await;
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();

            let unarmed = serde_json::json!({
                "type": "policy",
                "credentials": [
                    {
                        "id": "cred-1",
                        "envVar": "GH_TOKEN",
                        "placeholder": "__lens_cred:cred-1__",
                        "injections": [
                            {
                                "injectionType": "header",
                                "domain": "api.github.com",
                                "header": "Authorization",
                                "value": ""
                            }
                        ]
                    }
                ]
            });
            write
                .send(Message::Text(unarmed.to_string().into()))
                .await
                .unwrap();

            let armed = serde_json::json!({
                "type": "policy",
                "credentials": [
                    {
                        "id": "cred-1",
                        "envVar": "GH_TOKEN",
                        "placeholder": "__lens_cred:cred-1__",
                        "injections": [
                            {
                                "injectionType": "header",
                                "domain": "api.github.com",
                                "header": "Authorization",
                                "value": "token ghp_real"
                            }
                        ]
                    }
                ]
            });
            write
                .send(Message::Text(armed.to_string().into()))
                .await
                .unwrap();

            write.send(Message::Close(None)).await.ok();
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();
        let proxy_state = Some(state.clone());

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &proxy_state,
            &PlacedFiles::default(),
            session,
        )
        .await;

        assert!(!state.intercept_for_unarmed("api.github.com"));
    }

    #[tokio::test]
    async fn policy_rotation_replaces_credentials() {
        let (listener, addr) = bind_server().await;
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();

            let policy_v1 = serde_json::json!({
                "type": "policy",
                "credentials": [{
                    "id": "cluster-c1",
                    "placeholder": "__lens_cred:cluster-c1__",
                    "injections": [{
                        "injectionType": "header",
                        "domain": "lens.example.com",
                        "header": "Authorization",
                        "value": "Bearer lnsc_old",
                        "rules": [{ "path": "/v1/clusters/c1/proxy/**" }]
                    }]
                }]
            });
            let policy_v2 = serde_json::json!({
                "type": "policy",
                "credentials": [{
                    "id": "cluster-c1",
                    "placeholder": "__lens_cred:cluster-c1__",
                    "injections": [{
                        "injectionType": "header",
                        "domain": "lens.example.com",
                        "header": "Authorization",
                        "value": "Bearer lnsc_new",
                        "rules": [{ "path": "/v1/clusters/c1/proxy/**" }]
                    }]
                }]
            });

            write
                .send(Message::Text(policy_v1.to_string().into()))
                .await
                .unwrap();
            write
                .send(Message::Text(policy_v2.to_string().into()))
                .await
                .unwrap();
            write.send(Message::Close(None)).await.ok();
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();
        let proxy_state = Some(state.clone());

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &proxy_state,
            &PlacedFiles::default(),
            session,
        )
        .await;

        let injections = state.credential_injections.read().unwrap();
        let entries = &injections["lens.example.com"];
        assert_eq!(entries.len(), 1, "rotation must overwrite, not append");
        assert_eq!(entries[0].value, "Bearer lnsc_new");
    }

    #[tokio::test]
    async fn policy_rotation_replaces_aws_sigv4_configs() {
        let (listener, addr) = bind_server().await;
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();

            let policy_v1 = serde_json::json!({
                "type": "policy",
                "credentials": [{
                    "id": "aws-prod",
                    "placeholder": "LENSFAKE00AABB0000CC",
                    "injections": [{
                        "injectionType": "awsSigv4",
                        "domain": "s3.us-east-1.amazonaws.com",
                        "accessKeyId": "ASIAOLD",
                        "secretAccessKey": "old-secret",
                        "sessionToken": "old-token",
                        "region": "us-east-1"
                    }]
                }]
            });
            let policy_v2 = serde_json::json!({
                "type": "policy",
                "credentials": [{
                    "id": "aws-prod",
                    "placeholder": "LENSFAKE00AABB0000CC",
                    "injections": [{
                        "injectionType": "awsSigv4",
                        "domain": "s3.us-east-1.amazonaws.com",
                        "accessKeyId": "ASIANEW",
                        "secretAccessKey": "new-secret",
                        "sessionToken": "new-token",
                        "region": "us-east-1"
                    }]
                }]
            });

            write
                .send(Message::Text(policy_v1.to_string().into()))
                .await
                .unwrap();
            write
                .send(Message::Text(policy_v2.to_string().into()))
                .await
                .unwrap();
            write.send(Message::Close(None)).await.ok();
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();
        let proxy_state = Some(state.clone());

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &proxy_state,
            &PlacedFiles::default(),
            session,
        )
        .await;

        let configs = state.aws_signer.configs_snapshot();
        assert_eq!(configs.len(), 1, "rotation must overwrite, not append");
        let cfg = configs
            .get("LENSFAKE00AABB0000CC")
            .expect("config keyed by placeholder access key id");
        assert_eq!(cfg.access_key_id, "ASIANEW");
        assert_eq!(cfg.secret_access_key, "new-secret");
        assert_eq!(cfg.session_token, "new-token");
    }

    // Policy message without credentials leaves ProxyState credential_injections empty
    #[tokio::test]
    async fn policy_without_credentials_leaves_injections_empty() {
        let (listener, addr) = bind_server().await;
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();

            let policy = serde_json::json!({
                "type": "policy",
                "env": { "FOO": "bar" }
            });
            write
                .send(Message::Text(policy.to_string().into()))
                .await
                .unwrap();

            write.send(Message::Close(None)).await.ok();
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();
        let proxy_state = Some(state.clone());

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &proxy_state,
            &PlacedFiles::default(),
            session,
        )
        .await;

        let injections = state.credential_injections.read().unwrap();
        assert!(injections.is_empty());
    }

    // Credentials with multiple domains populate the map for each domain
    #[tokio::test]
    async fn policy_credentials_multiple_domains() {
        let (listener, addr) = bind_server().await;
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();

            let policy = serde_json::json!({
                "type": "policy",
                "credentials": [
                    {
                        "id": "cred-1",
                        "envVar": "GH_TOKEN",
                        "placeholder": "__lens_cred:cred-1__",
                        "injections": [
                            {
                                "injectionType": "header",
                                "domain": "api.github.com",
                                "header": "Authorization",
                                "value": "token ghp_real"
                            },
                            {
                                "injectionType": "header",
                                "domain": "github.com",
                                "header": "Authorization",
                                "value": "token ghp_real"
                            }
                        ]
                    }
                ]
            });
            write
                .send(Message::Text(policy.to_string().into()))
                .await
                .unwrap();

            write.send(Message::Close(None)).await.ok();
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();
        let proxy_state = Some(state.clone());

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &proxy_state,
            &PlacedFiles::default(),
            session,
        )
        .await;

        let injections = state.credential_injections.read().unwrap();
        assert!(injections.contains_key("api.github.com"));
        assert!(injections.contains_key("github.com"));

        let api_entries = &injections["api.github.com"];
        assert_eq!(api_entries.len(), 1);
        assert_eq!(api_entries[0].header, "Authorization");
        assert_eq!(api_entries[0].value, "token ghp_real");

        let gh_entries = &injections["github.com"];
        assert_eq!(gh_entries.len(), 1);
        assert_eq!(gh_entries[0].header, "Authorization");
        assert_eq!(gh_entries[0].value, "token ghp_real");
    }

    // Policy with allow + direct sets proxy default to allow-direct
    #[tokio::test]
    async fn policy_default_allow_direct() {
        let (listener, addr) = bind_server().await;
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();

            let policy = serde_json::json!({
                "type": "policy",
                "network": {
                    "allowedRoutes": [],
                    "defaultVerdict": "allow",
                    "defaultTransport": "direct"
                }
            });
            write
                .send(Message::Text(policy.to_string().into()))
                .await
                .unwrap();

            write.send(Message::Close(None)).await.ok();
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();
        let proxy_state = Some(state.clone());

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &proxy_state,
            &PlacedFiles::default(),
            session,
        )
        .await;

        assert_eq!(
            state.policy.read().unwrap().default_verdict,
            crate::routing::Verdict::Allow
        );
        assert_eq!(
            state.policy.read().unwrap().default_transport,
            crate::routing::Transport::Direct
        );
    }

    // Policy with unknown defaultVerdict falls back to Deny (fail-closed)
    #[tokio::test]
    async fn policy_unknown_default_verdict_falls_back_to_deny() {
        let (listener, addr) = bind_server().await;
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();

            let policy = serde_json::json!({
                "type": "policy",
                "network": {
                    "allowedRoutes": [],
                    "defaultVerdict": "bogus",
                    "defaultTransport": "upstream"
                }
            });
            write
                .send(Message::Text(policy.to_string().into()))
                .await
                .unwrap();

            write.send(Message::Close(None)).await.ok();
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();
        let proxy_state = Some(state.clone());

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &proxy_state,
            &PlacedFiles::default(),
            session,
        )
        .await;

        assert_eq!(
            state.policy.read().unwrap().default_verdict,
            crate::routing::Verdict::Deny
        );
    }

    // Policy with network block but missing defaultVerdict falls back to Deny
    #[tokio::test]
    async fn policy_missing_default_verdict_falls_back_to_deny() {
        let (listener, addr) = bind_server().await;
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();

            let policy = serde_json::json!({
                "type": "policy",
                "network": {
                    "allowedRoutes": []
                }
            });
            write
                .send(Message::Text(policy.to_string().into()))
                .await
                .unwrap();

            write.send(Message::Close(None)).await.ok();
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();
        let proxy_state = Some(state.clone());

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &proxy_state,
            &PlacedFiles::default(),
            session,
        )
        .await;

        assert_eq!(
            state.policy.read().unwrap().default_verdict,
            crate::routing::Verdict::Deny
        );
    }

    // Policy with valid forward cert config populates client_certs and ephemeral CA
    #[tokio::test]
    async fn policy_valid_forward_cert_populates_state() {
        let (listener, addr) = bind_server().await;
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );

        // Generate test cert/key PEM using rcgen
        let cert = rcgen::generate_simple_self_signed(vec!["test".to_string()]).unwrap();
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();

            let policy = serde_json::json!({
                "type": "policy",
                "network": {
                    "allowedRoutes": [
                        {
                            "match": "host.docker.internal:6443",
                            "verdict": "allow",
                            "transport": "direct",
                            "forward": {
                                "dialAddr": "host.docker.internal:6443",
                                "tlsServerName": "127.0.0.1",
                                "upstreamHostHeader": "127.0.0.1:6443",
                                "certPem": cert_pem,
                                "keyPem": key_pem
                            }
                        }
                    ],
                    "defaultVerdict": "deny",
                    "defaultTransport": "upstream"
                }
            });
            write
                .send(Message::Text(policy.to_string().into()))
                .await
                .unwrap();

            write.send(Message::Close(None)).await.ok();
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();
        let proxy_state = Some(state.clone());

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &proxy_state,
            &PlacedFiles::default(),
            session,
        )
        .await;

        // Client certs should be populated
        let certs = state.client_certs.read().unwrap();
        assert_eq!(certs.len(), 1, "expected 1 client cert entry");
        assert!(
            certs.contains_key("host.docker.internal:6443"),
            "expected cert keyed by host.docker.internal:6443, got keys: {:?}",
            certs.keys().collect::<Vec<_>>()
        );

        // Ephemeral CA should be initialized
        assert!(
            state.ephemeral_ca.get().is_some(),
            "ephemeral CA should be initialized when forward certs exist"
        );

        // Route should still be allow-via-direct (not Deny)
        let policy = state.policy.read().unwrap();
        let routes = &policy.routes;
        assert_eq!(
            crate::routing::match_route(
                routes,
                "host.docker.internal:6443",
                crate::routing::Scheme::Https,
                crate::routing::Verdict::Deny,
                crate::routing::Transport::Upstream,
            ),
            crate::routing::MatchedRoute {
                verdict: crate::routing::Verdict::Allow,
                transport: crate::routing::Transport::Direct,
                tls_terminate: false,
            },
            "route should remain allow-via-direct for valid forward cert"
        );
    }

    // apply_local_policy with forward config populates client_certs (standalone path)
    #[tokio::test]
    async fn apply_local_policy_forward_cert_populates_state() {
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );
        let proxy_state = Some(state.clone());

        let cert = rcgen::generate_simple_self_signed(vec!["test".to_string()]).unwrap();
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();

        let policy_json = serde_json::json!({
            "network": {
                "allowedRoutes": [
                    {
                        "match": "host.docker.internal:6443",
                        "verdict": "allow",
                        "transport": "direct",
                        "forward": {
                            "dialAddr": "host.docker.internal:6443",
                            "tlsServerName": "127.0.0.1",
                            "certPem": cert_pem,
                            "keyPem": key_pem
                        }
                    }
                ],
                "defaultVerdict": "deny",
                "defaultTransport": "upstream"
            }
        });

        apply_local_policy(
            &policy_json.to_string(),
            &proxy_state,
            &PlacedFiles::default(),
        )
        .await;

        let certs = state.client_certs.read().unwrap();
        assert_eq!(
            certs.len(),
            1,
            "expected 1 client cert entry from apply_local_policy"
        );
        assert!(
            certs.contains_key("host.docker.internal:6443"),
            "expected cert keyed by host.docker.internal:6443, got keys: {:?}",
            certs.keys().collect::<Vec<_>>()
        );
        assert!(
            state.ephemeral_ca.get().is_some(),
            "ephemeral CA should be initialized"
        );
    }

    #[tokio::test]
    async fn egress_tcp_populates_tcp_egress_list() {
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );
        let proxy_state = Some(state.clone());

        let policy_json = serde_json::json!({
            "network": {
                "egress": {
                    "http": [
                        {"match": "api.github.com", "verdict": "allow", "transport": "upstream"}
                    ],
                    "tcp": [
                        {"match": "10.20.0.0/24:5432", "verdict": "allow"}
                    ]
                },
                "defaultVerdict": "deny",
                "defaultTransport": "upstream"
            }
        });

        apply_local_policy(
            &policy_json.to_string(),
            &proxy_state,
            &PlacedFiles::default(),
        )
        .await;

        // http rule landed in routes; tcp rule landed in the tcp policy.
        assert_eq!(state.policy.read().unwrap().routes.len(), 1);
        let policy = state.policy.read().unwrap();
        let tcp = &policy.tcp_egress;
        assert_eq!(tcp.len(), 1);
        assert!(matches!(
            &tcp[0].matcher,
            crate::routing::RouteMatcher::CidrPort(net, 5432) if net.to_string() == "10.20.0.0/24"
        ));
    }

    #[tokio::test]
    async fn egress_udp_populates_its_own_list_and_leaves_the_others_alone() {
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );
        let proxy_state = Some(state.clone());

        // The same host and port in both raw tables: they govern different
        // protocols, so each keeps its own verdict and neither is consulted for
        // the other's traffic.
        let policy_json = serde_json::json!({
            "network": {
                "egress": {
                    "tcp": [{"match": "10.20.0.0/24:443", "verdict": "deny"}],
                    "udp": [{"match": "10.20.0.0/24:443", "verdict": "allow"}]
                },
                "defaultVerdict": "deny",
                "defaultTransport": "upstream"
            }
        });

        apply_local_policy(
            &policy_json.to_string(),
            &proxy_state,
            &PlacedFiles::default(),
        )
        .await;

        let policy = state.policy.read().unwrap();
        assert_eq!(policy.tcp_egress.len(), 1);
        assert_eq!(policy.tcp_egress[0].verdict, crate::routing::Verdict::Deny);
        assert_eq!(policy.udp_egress.len(), 1);
        assert_eq!(policy.udp_egress[0].verdict, crate::routing::Verdict::Allow);
    }

    #[tokio::test]
    async fn invalid_egress_udp_fails_the_whole_policy_closed() {
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );
        let proxy_state = Some(state.clone());

        // A dead udp rule takes the working http rule down with it, exactly as a
        // dead tcp rule does: a policy the sandbox cannot enforce as written is
        // not partially applied.
        let policy_json = serde_json::json!({
            "network": {
                "egress": {
                    "http": [
                        {"match": "api.github.com", "verdict": "allow", "transport": "upstream"}
                    ],
                    "udp": [{"match": "8.8.8.8:53", "verdict": "allow"}]
                },
                "defaultVerdict": "allow",
                "defaultTransport": "upstream"
            }
        });

        apply_local_policy(
            &policy_json.to_string(),
            &proxy_state,
            &PlacedFiles::default(),
        )
        .await;

        let policy = state.policy.read().unwrap();
        assert!(policy.routes.is_empty());
        assert!(policy.udp_egress.is_empty());
        assert_eq!(
            policy.default_verdict,
            crate::routing::Verdict::Deny,
            "an unenforceable egress.udp must force the default verdict to deny"
        );
    }

    #[tokio::test]
    async fn tcp_only_policy_keeps_tcp_rules_and_applies_defaults() {
        // A pure IP-based DB policy (egress.tcp, no http) must stay live — this is
        // the first-class "connect by IP, no DNS" case the schema advertises.
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );
        let proxy_state = Some(state.clone());

        let policy_json = serde_json::json!({
            "network": {
                "egress": {
                    "tcp": [
                        {"match": "10.20.0.0/24:5432", "verdict": "allow"}
                    ]
                },
                "defaultVerdict": "deny",
                "defaultTransport": "upstream"
            }
        });

        apply_local_policy(
            &policy_json.to_string(),
            &proxy_state,
            &PlacedFiles::default(),
        )
        .await;

        // tcp rule kept, no http rules, and the operator's default verdict applied
        // (NOT force-denied by a spurious "malformed policy" path).
        assert_eq!(state.policy.read().unwrap().tcp_egress.len(), 1);
        assert!(state.policy.read().unwrap().routes.is_empty());
        assert_eq!(
            state.policy.read().unwrap().default_verdict,
            crate::routing::Verdict::Deny
        );
    }

    #[tokio::test]
    async fn allowed_routes_still_works_as_http_alias() {
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );
        let proxy_state = Some(state.clone());

        // Deprecated top-level allowedRoutes with no egress block.
        let policy_json = serde_json::json!({
            "network": {
                "allowedRoutes": [
                    {"match": "api.github.com", "verdict": "allow", "transport": "upstream"}
                ],
                "defaultVerdict": "deny",
                "defaultTransport": "upstream"
            }
        });

        apply_local_policy(
            &policy_json.to_string(),
            &proxy_state,
            &PlacedFiles::default(),
        )
        .await;

        assert_eq!(state.policy.read().unwrap().routes.len(), 1);
        assert!(state.policy.read().unwrap().tcp_egress.is_empty());
    }

    #[tokio::test]
    async fn egress_http_wins_over_allowed_routes() {
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );
        let proxy_state = Some(state.clone());

        // Both present: egress.http (two rules) must win over allowedRoutes (one rule).
        let policy_json = serde_json::json!({
            "network": {
                "allowedRoutes": [
                    {"match": "old.example.com", "verdict": "allow", "transport": "upstream"}
                ],
                "egress": {
                    "http": [
                        {"match": "a.example.com", "verdict": "allow", "transport": "upstream"},
                        {"match": "b.example.com", "verdict": "allow", "transport": "upstream"}
                    ]
                },
                "defaultVerdict": "deny",
                "defaultTransport": "upstream"
            }
        });

        apply_local_policy(
            &policy_json.to_string(),
            &proxy_state,
            &PlacedFiles::default(),
        )
        .await;

        assert_eq!(
            state.policy.read().unwrap().routes.len(),
            2,
            "egress.http should win over the deprecated allowedRoutes alias"
        );
    }

    #[tokio::test]
    async fn a_tcp_only_egress_block_does_not_revive_allowed_routes() {
        // An `egress` block is the operator saying "this is the policy now". A
        // tcp-only one grants no http routes — reading the deprecated list back
        // in would silently restore access the new policy never mentions.
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );
        let proxy_state = Some(state.clone());

        let policy_json = serde_json::json!({
            "network": {
                "allowedRoutes": [
                    {"match": "old.example.com", "verdict": "allow", "transport": "upstream"}
                ],
                "egress": {
                    "tcp": [{"match": "db.internal:5432", "verdict": "allow"}]
                },
                "defaultVerdict": "deny",
                "defaultTransport": "upstream"
            }
        });

        apply_local_policy(
            &policy_json.to_string(),
            &proxy_state,
            &PlacedFiles::default(),
        )
        .await;

        let policy = state.policy.read().unwrap();
        assert!(
            policy.routes.is_empty(),
            "an egress block supersedes allowedRoutes; got {:?}",
            policy.routes
        );
        assert_eq!(policy.tcp_egress.len(), 1, "the tcp rule must still apply");
    }

    #[tokio::test]
    async fn a_misspelled_egress_key_fails_closed_instead_of_reading_as_tcp_only() {
        // `htttp` leaves both known fields absent, which is exactly the shape a
        // legitimate tcp-only policy has. Accepting it publishes no routes and
        // lets `defaultVerdict: allow` govern the whole table — an operator typo
        // turning into allow-all.
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );
        let proxy_state = Some(state.clone());

        let policy_json = serde_json::json!({
            "network": {
                "egress": {
                    "htttp": [{"match": "api.github.com", "verdict": "allow"}]
                },
                "defaultVerdict": "allow",
                "defaultTransport": "direct"
            }
        });

        apply_local_policy(
            &policy_json.to_string(),
            &proxy_state,
            &PlacedFiles::default(),
        )
        .await;

        let policy = state.policy.read().unwrap();
        assert_eq!(
            policy.default_verdict,
            crate::routing::Verdict::Deny,
            "a typo must fail closed, not hand the table to defaultVerdict"
        );
        assert!(policy.routes.is_empty());
        assert!(policy.tcp_egress.is_empty());
    }

    #[tokio::test]
    async fn invalid_egress_tcp_fails_closed() {
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );
        let proxy_state = Some(state.clone());

        // A malformed egress.tcp (not an array) is rejected — the whole policy
        // fails closed rather than partially applying.
        let policy_json = serde_json::json!({
            "network": {
                "egress": {
                    "http": [
                        {"match": "api.github.com", "verdict": "allow", "transport": "upstream"}
                    ],
                    "tcp": "not-an-array"
                },
                "defaultVerdict": "allow",
                "defaultTransport": "upstream"
            }
        });

        apply_local_policy(
            &policy_json.to_string(),
            &proxy_state,
            &PlacedFiles::default(),
        )
        .await;

        assert!(state.policy.read().unwrap().routes.is_empty());
        assert!(state.policy.read().unwrap().tcp_egress.is_empty());
        assert_eq!(
            state.policy.read().unwrap().default_verdict,
            crate::routing::Verdict::Deny,
            "invalid egress.tcp must force the default verdict to deny"
        );
    }

    #[tokio::test]
    async fn malformed_egress_http_fails_closed_even_with_default_allow() {
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );
        let proxy_state = Some(state.clone());

        // egress.http is an object, not an array — an operator typo. With
        // defaultVerdict:allow, silently treating it as "no http rules" would open
        // everything. It must fail closed instead.
        let policy_json = serde_json::json!({
            "network": {
                "egress": {
                    "http": {"match": "api.github.com", "verdict": "allow"}
                },
                "defaultVerdict": "allow",
                "defaultTransport": "upstream"
            }
        });

        apply_local_policy(
            &policy_json.to_string(),
            &proxy_state,
            &PlacedFiles::default(),
        )
        .await;

        assert!(state.policy.read().unwrap().routes.is_empty());
        assert_eq!(
            state.policy.read().unwrap().default_verdict,
            crate::routing::Verdict::Deny,
            "a malformed egress.http must force deny, not fall through to default-allow"
        );
    }

    #[tokio::test]
    async fn malformed_egress_shape_fails_closed_and_does_not_retain_prior_policy() {
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );
        let proxy_state = Some(state.clone());

        // First apply a permissive policy that lands routes and default-allow.
        let good = serde_json::json!({
            "network": {
                "egress": {
                    "http": [
                        {"match": "api.github.com", "verdict": "allow", "transport": "upstream"}
                    ]
                },
                "defaultVerdict": "allow",
                "defaultTransport": "upstream"
            }
        });
        apply_local_policy(&good.to_string(), &proxy_state, &PlacedFiles::default()).await;
        assert_eq!(state.policy.read().unwrap().routes.len(), 1);

        // Now a policy whose `egress` is a non-object (operator typo). It must
        // fail closed — NOT be dropped, which would leave the permissive policy
        // above live.
        let malformed = serde_json::json!({
            "network": {
                "egress": "oops-not-an-object",
                "defaultVerdict": "allow",
                "defaultTransport": "upstream"
            }
        });
        apply_local_policy(
            &malformed.to_string(),
            &proxy_state,
            &PlacedFiles::default(),
        )
        .await;

        assert!(
            state.policy.read().unwrap().routes.is_empty(),
            "a malformed egress must clear the prior policy's routes"
        );
        assert_eq!(
            state.policy.read().unwrap().default_verdict,
            crate::routing::Verdict::Deny,
            "a malformed egress must force deny, not retain the prior default-allow"
        );
    }

    #[tokio::test]
    async fn egress_tcp_preserves_hostname_and_ip_rules_in_one_ordered_list() {
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );
        let proxy_state = Some(state.clone());

        // A hostname rule and an IP rule from one egress.tcp list land in a
        // single ordered `tcp_egress` vec, keeping their original positions so
        // connect resolution can honour global first-match order.
        let policy_json = serde_json::json!({
            "network": {
                "egress": {
                    "tcp": [
                        {"match": "db.internal:5432", "verdict": "allow"},
                        {"match": "10.0.0.0/24:6379", "verdict": "allow"}
                    ]
                },
                "defaultVerdict": "deny",
                "defaultTransport": "upstream"
            }
        });

        apply_local_policy(
            &policy_json.to_string(),
            &proxy_state,
            &PlacedFiles::default(),
        )
        .await;

        let policy = state.policy.read().unwrap();
        assert_eq!(policy.tcp_egress.len(), 2);
        assert!(matches!(
            &policy.tcp_egress[0].matcher,
            crate::routing::RouteMatcher::HostPort(h, 5432) if h == "db.internal"
        ));
        assert!(matches!(
            &policy.tcp_egress[1].matcher,
            crate::routing::RouteMatcher::CidrPort(_, 6379)
        ));
    }

    // Test with the exact JSON the Go CLI produces for a real k3s kubeconfig.
    // Uses RSA PKCS#1 key format ("RSA PRIVATE KEY") which is what k3s generates.
    // This is the end-to-end standalone path test.
    #[tokio::test]
    async fn apply_local_policy_real_kube_json_populates_state() {
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );
        let proxy_state = Some(state.clone());

        // Generate self-signed cert for testing (EC key — rcgen can't do RSA without extra features)
        let cert = rcgen::generate_simple_self_signed(vec!["test".to_string()]).unwrap();
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();

        // Simulate the exact structure the Go CLI writes to the Docker volume
        let policy_json = format!(
            r#"{{"network":{{"allowedRoutes":[{{"match":"host.docker.internal:6443","verdict":"allow","transport":"direct","forward":{{"dialAddr":"host.docker.internal:6443","tlsServerName":"127.0.0.1","upstreamHostHeader":"127.0.0.1:6443","certPem":{},"keyPem":{}}}}}],"defaultVerdict":"deny","defaultTransport":"upstream"}},"env":{{"KUBECONFIG":"/tmp/kubeconfig"}},"files":[{{"path":"/tmp/kubeconfig","content":"apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    server: https://host.docker.internal:6443\n  name: sandbox\n","mode":420}}]}}"#,
            serde_json::to_string(&cert_pem).unwrap(),
            serde_json::to_string(&key_pem).unwrap(),
        );

        let env = apply_local_policy(&policy_json, &proxy_state, &PlacedFiles::default()).await;

        // Verify env vars from policy
        assert_eq!(
            env.get("KUBECONFIG").map(String::as_str),
            Some("/tmp/kubeconfig")
        );

        // Verify client certs populated
        let certs = state.client_certs.read().unwrap();
        assert_eq!(certs.len(), 1, "expected 1 client cert entry");
        assert!(
            certs.contains_key("host.docker.internal:6443"),
            "cert should be keyed by host.docker.internal:6443, got: {:?}",
            certs.keys().collect::<Vec<_>>()
        );

        // Verify ephemeral CA initialized
        assert!(
            state.ephemeral_ca.get().is_some(),
            "ephemeral CA should be initialized"
        );

        // Verify route is allow-via-direct (not overridden to Deny)
        let policy = state.policy.read().unwrap();
        let routes = &policy.routes;
        assert_eq!(
            crate::routing::match_route(
                routes,
                "host.docker.internal:6443",
                crate::routing::Scheme::Https,
                crate::routing::Verdict::Deny,
                crate::routing::Transport::Upstream,
            ),
            crate::routing::MatchedRoute {
                verdict: crate::routing::Verdict::Allow,
                transport: crate::routing::Transport::Direct,
                tls_terminate: false,
            }
        );
    }

    // Malformed allowedRoutes forces defaultVerdict to Deny (fail-closed)
    #[tokio::test]
    async fn policy_invalid_routes_forces_deny_default() {
        let (listener, addr) = bind_server().await;
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();

            // allowedRoutes is a string, not an array — malformed
            let policy = serde_json::json!({
                "type": "policy",
                "network": {
                    "allowedRoutes": "not-an-array",
                    "defaultVerdict": "allow",
                    "defaultTransport": "direct"
                }
            });
            write
                .send(Message::Text(policy.to_string().into()))
                .await
                .unwrap();
            write.send(Message::Close(None)).await.ok();
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();
        let proxy_state = Some(state.clone());

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &proxy_state,
            &PlacedFiles::default(),
            session,
        )
        .await;

        // defaultVerdict should be forced to Deny, NOT "allow" from the policy
        assert_eq!(
            state.policy.read().unwrap().default_verdict,
            crate::routing::Verdict::Deny,
            "malformed routes should force defaultVerdict to Deny"
        );
    }

    // forward on a non-HostPort route is denied (fail-closed)
    #[tokio::test]
    async fn policy_forward_on_domain_route_is_denied() {
        let (listener, addr) = bind_server().await;
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();

            // forward on a domain (not host:port) route — invalid
            let policy = serde_json::json!({
                "type": "policy",
                "network": {
                    "allowedRoutes": [
                        {
                            "match": "example.com",
                            "verdict": "allow",
                            "transport": "direct",
                            "forward": {
                                "dialAddr": "example.com:443",
                                "tlsServerName": "example.com",
                                "certPem": "not-valid",
                                "keyPem": "not-valid"
                            }
                        }
                    ],
                    "defaultVerdict": "deny",
                    "defaultTransport": "upstream"
                }
            });
            write
                .send(Message::Text(policy.to_string().into()))
                .await
                .unwrap();
            write.send(Message::Close(None)).await.ok();
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();
        let proxy_state = Some(state.clone());

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &proxy_state,
            &PlacedFiles::default(),
            session,
        )
        .await;

        // The domain route with forward should be denied, not allow
        let policy = state.policy.read().unwrap();
        let routes = &policy.routes;
        assert_eq!(
            crate::routing::match_route(
                routes,
                "example.com:443",
                crate::routing::Scheme::Https,
                crate::routing::Verdict::Deny,
                crate::routing::Transport::Upstream,
            ),
            crate::routing::MatchedRoute {
                verdict: crate::routing::Verdict::Deny,
                transport: crate::routing::Transport::Direct,
                tls_terminate: false,
            },
            "forward on non-HostPort route should be denied"
        );
    }

    // Policy with malformed client cert adds Deny route (fail-closed)
    #[tokio::test]
    async fn policy_malformed_client_cert_adds_deny_route() {
        let (listener, addr) = bind_server().await;
        let (_proxy_server, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();

            let policy = serde_json::json!({
                "type": "policy",
                "network": {
                    "allowedRoutes": [
                        {
                            "match": "host.docker.internal:6443",
                            "verdict": "allow",
                            "transport": "direct",
                            "forward": {
                                "dialAddr": "host.docker.internal:6443",
                                "tlsServerName": "127.0.0.1",
                                "certPem": "not-valid-pem",
                                "keyPem": "not-valid-pem"
                            }
                        }
                    ],
                    "defaultVerdict": "deny",
                    "defaultTransport": "upstream"
                }
            });
            write
                .send(Message::Text(policy.to_string().into()))
                .await
                .unwrap();

            write.send(Message::Close(None)).await.ok();
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();
        let proxy_state = Some(state.clone());

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &proxy_state,
            &PlacedFiles::default(),
            session,
        )
        .await;

        // The malformed cert should have overridden the route verdict to Deny
        let policy = state.policy.read().unwrap();
        let routes = &policy.routes;
        assert!(
            !routes.is_empty(),
            "should have at least the deny override route"
        );
        assert_eq!(
            crate::routing::match_route(
                routes,
                "host.docker.internal:6443",
                crate::routing::Scheme::Https,
                crate::routing::Verdict::Deny,
                crate::routing::Transport::Upstream,
            ),
            crate::routing::MatchedRoute {
                verdict: crate::routing::Verdict::Deny,
                transport: crate::routing::Transport::Direct,
                tls_terminate: false,
            },
            "malformed client cert route should be denied, not allowed"
        );

        // No client certs should have been stored
        let certs = state.client_certs.read().unwrap();
        assert!(certs.is_empty(), "no valid client certs should be stored");
    }

    // Disconnect while a long-running exec is in flight must not block reconnect.
    #[tokio::test]
    async fn disconnect_during_long_exec_does_not_block_reconnect() {
        let (listener, addr) = bind_server().await;

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();

            // Send a 10-second exec then immediately drop the connection.
            let exec_msg = serde_json::json!({
                "type": "exec",
                "id": "slow-1",
                "command": "sleep 10"
            });
            write
                .send(Message::Text(exec_msg.to_string().into()))
                .await
                .unwrap();

            drop(write); // close without a close frame
        });

        let (ws_url, token) = make_config(addr);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let session = TestDispatcher.new_session();

        // Should return well within 2 seconds, not wait 10 seconds for the exec.
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            connect_and_run(
                &ws_url,
                &token,
                &last_activity,
                &None,
                &PlacedFiles::default(),
                session,
            ),
        )
        .await;

        assert!(
            result.is_ok(),
            "connect_and_run blocked waiting for long-running exec to finish"
        );
    }

    // CA cert installation tests moved to ca.rs

    #[tokio::test]
    async fn handle_watch_returns_empty_output_when_no_events() {
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let activity = ActivityStream::new();
        let raw = r#"{"type":"watch","id":"w1","waitMs":50}"#;

        handle_watch(&tx, &activity, raw).await;

        let msg = rx.try_recv().unwrap();
        let v: serde_json::Value = serde_json::from_str(&msg).unwrap();
        assert_eq!(v["type"], "watch_result");
        assert_eq!(v["id"], "w1");
        assert_eq!(v["output"], "");
    }

    #[tokio::test]
    async fn handle_watch_collects_events() {
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let activity = ActivityStream::new();

        // Emit events before subscribing — handle_watch subscribes inside,
        // so we need to emit after the subscribe. Use a task.
        let activity2 = activity.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            activity2.emit("event-one\n".to_string());
            activity2.emit("event-two\n".to_string());
        });

        let raw = r#"{"type":"watch","id":"w2","waitMs":100}"#;
        handle_watch(&tx, &activity, raw).await;

        let msg = rx.try_recv().unwrap();
        let v: serde_json::Value = serde_json::from_str(&msg).unwrap();
        assert_eq!(v["type"], "watch_result");
        assert_eq!(v["id"], "w2");
        let output = v["output"].as_str().unwrap();
        assert!(output.contains("event-one"));
        assert!(output.contains("event-two"));
    }

    #[tokio::test]
    async fn handle_watch_caps_output_size() {
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let activity = ActivityStream::new();

        // Emit enough data to exceed the 256 KB cap
        let activity2 = activity.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let big_line = "x".repeat(64 * 1024) + "\n";
            for _ in 0..5 {
                activity2.emit(big_line.clone());
            }
        });

        let raw = r#"{"type":"watch","id":"w3","waitMs":200}"#;
        handle_watch(&tx, &activity, raw).await;

        let msg = rx.try_recv().unwrap();
        let v: serde_json::Value = serde_json::from_str(&msg).unwrap();
        let output = v["output"].as_str().unwrap();
        assert!(output.contains("[...output truncated...]"));
        // Should not exceed cap + truncation message
        assert!(output.len() < 300 * 1024);
    }

    // handle_policy with matching minProtocolDate returns Ok
    #[tokio::test]
    async fn policy_matching_protocol_date_returns_ok() {
        let raw = serde_json::json!({
            "type": "policy",
            "minProtocolDate": crate::protocol::SANDBOX_PROTOCOL_DATE,
        });
        let result = handle_policy(&raw.to_string(), &None, &PlacedFiles::default()).await;
        assert!(matches!(result, PolicyResult::Ok(_)));
    }

    // handle_policy with older minProtocolDate returns Ok (sandbox is newer)
    #[tokio::test]
    async fn policy_older_protocol_date_returns_ok() {
        let raw = serde_json::json!({
            "type": "policy",
            "minProtocolDate": "2020-01-01",
        });
        let result = handle_policy(&raw.to_string(), &None, &PlacedFiles::default()).await;
        assert!(matches!(result, PolicyResult::Ok(_)));
    }

    // handle_policy with newer minProtocolDate returns VersionMismatch
    #[tokio::test]
    async fn policy_newer_protocol_date_returns_version_mismatch() {
        let raw = serde_json::json!({
            "type": "policy",
            "minProtocolDate": "2099-01-01",
        });
        let result = handle_policy(&raw.to_string(), &None, &PlacedFiles::default()).await;
        match result {
            PolicyResult::VersionMismatch { server_min, client } => {
                assert_eq!(server_min, "2099-01-01");
                assert_eq!(client, crate::protocol::SANDBOX_PROTOCOL_DATE);
            }
            _ => panic!("expected VersionMismatch"),
        }
    }

    // handle_policy without minProtocolDate returns Ok (backwards compat)
    #[tokio::test]
    async fn policy_missing_protocol_date_returns_ok() {
        let raw = serde_json::json!({
            "type": "policy",
            "env": { "FOO": "bar" },
        });
        let result = handle_policy(&raw.to_string(), &None, &PlacedFiles::default()).await;
        match result {
            PolicyResult::Ok(applied) => {
                assert_eq!(applied.env.get("FOO").map(|s| s.as_str()), Some("bar"));
                assert!(
                    applied.files.is_none(),
                    "a frame without files gets no report"
                );
            }
            _ => panic!("expected Ok"),
        }
    }

    // A future Lens Sandbox version may send credential shapes (e.g. a new
    // `injectionType`) that this sandbox can't parse. The version gate must
    // fire BEFORE the full typed parse — otherwise serde fails first, the
    // sandbox drops the whole message with a cryptic log, and the operator
    // gets no signal that an upgrade is needed.
    #[tokio::test]
    async fn policy_version_check_runs_before_typed_parse() {
        let raw = serde_json::json!({
            "type": "policy",
            "minProtocolDate": "2099-01-01",
            "credentials": [{
                "id": "future-cred",
                "injections": [{
                    "injectionType": "someFutureVariant",
                    "someField": "someValue"
                }]
            }]
        });
        let result = handle_policy(&raw.to_string(), &None, &PlacedFiles::default()).await;
        match result {
            PolicyResult::VersionMismatch { server_min, client } => {
                assert_eq!(server_min, "2099-01-01");
                assert_eq!(client, crate::protocol::SANDBOX_PROTOCOL_DATE);
            }
            _ => panic!("expected VersionMismatch; got other variant"),
        }
    }

    // handle_policy with invalid date format assumes compatible
    #[tokio::test]
    async fn policy_invalid_protocol_date_format_returns_ok() {
        let raw = serde_json::json!({
            "type": "policy",
            "minProtocolDate": "not-a-date",
        });
        let result = handle_policy(&raw.to_string(), &None, &PlacedFiles::default()).await;
        assert!(matches!(result, PolicyResult::Ok(_)));
    }

    // Server-pushed policy messages (initial + 10-min credential refresh) must NOT
    // count as sandbox activity, otherwise the idle shutdown timer never fires and
    // idle sandboxes never recycle. Only user/Lens Sandbox-orchestrated work (exec, spawn,
    // watch, etc.) should reset the idle clock.
    #[tokio::test]
    async fn policy_message_does_not_update_last_activity() {
        let (listener, addr) = bind_server().await;

        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut write, _read) = ws.split();

            let policy = serde_json::json!({
                "type": "policy",
                "env": { "FOO": "bar" },
            });
            write
                .send(Message::Text(policy.to_string().into()))
                .await
                .unwrap();
            write.send(Message::Close(None)).await.ok();
        });

        let (ws_url, token) = make_config(addr);
        // Seed last_activity with an old timestamp so we can detect whether the
        // policy message bumped it back to "now".
        let stale = Instant::now()
            .checked_sub(Duration::from_secs(3600))
            .expect("subtracting one hour from Instant::now() underflowed");
        let last_activity = Arc::new(Mutex::new(stale));
        let session = TestDispatcher.new_session();

        connect_and_run(
            &ws_url,
            &token,
            &last_activity,
            &None,
            &PlacedFiles::default(),
            session,
        )
        .await;

        let observed = *last_activity.lock().await;
        assert_eq!(
            observed,
            stale,
            "policy message must not reset last_activity (got elapsed {:?})",
            observed.elapsed(),
        );
    }

    // --- handle_policy unit tests with real ProxyState ---

    fn test_proxy_state() -> Arc<ProxyState> {
        let (_, state) = crate::proxy::ProxyServer::new_trusting_nowhere(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
        );
        state
    }

    /// The plain-HTTP form a policy frame leaves on the upstream, applied after `previous`.
    async fn upstream_plain_http_after(
        previous: Option<&str>,
        field: Option<serde_json::Value>,
    ) -> crate::proxy::UpstreamPlainHttp {
        let state = test_proxy_state();
        let frame = |field: Option<serde_json::Value>| {
            let mut policy = serde_json::json!({
                "type": "policy",
                "proxyUpstream": "http://some-user:some-pass@10.0.0.1:3128",
            });
            if let Some(value) = field {
                policy["proxyUpstreamPlainHttp"] = value;
            }
            policy.to_string()
        };
        if let Some(value) = previous {
            handle_policy(
                &frame(Some(serde_json::json!(value))),
                &Some(state.clone()),
                &PlacedFiles::default(),
            )
            .await;
        }
        let result =
            handle_policy(&frame(field), &Some(state.clone()), &PlacedFiles::default()).await;
        assert!(matches!(result, PolicyResult::Ok(_)));
        state
            .upstream
            .lock()
            .await
            .as_ref()
            .expect("the frame sets an upstream")
            .plain_http
    }

    #[tokio::test]
    async fn handle_policy_reads_proxy_upstream_plain_http() {
        use crate::proxy::UpstreamPlainHttp::{Forward, Tunnel};
        assert_eq!(
            upstream_plain_http_after(None, Some(serde_json::json!("forward"))).await,
            Forward
        );
        assert_eq!(
            upstream_plain_http_after(None, Some(serde_json::json!("tunnel"))).await,
            Tunnel
        );
        assert_eq!(upstream_plain_http_after(None, None).await, Tunnel);
    }

    #[tokio::test]
    async fn handle_policy_resets_proxy_upstream_plain_http_to_tunnel_on_a_frame_without_it() {
        assert_eq!(
            upstream_plain_http_after(Some("forward"), None).await,
            crate::proxy::UpstreamPlainHttp::Tunnel
        );
    }

    #[tokio::test]
    async fn handle_policy_falls_back_to_tunnel_on_an_unknown_proxy_upstream_plain_http() {
        for value in [
            serde_json::json!("absolute"),
            serde_json::json!("connect"),
            serde_json::json!(1),
        ] {
            assert_eq!(
                upstream_plain_http_after(Some("forward"), Some(value)).await,
                crate::proxy::UpstreamPlainHttp::Tunnel
            );
        }
    }

    #[tokio::test]
    async fn handle_policy_uri_placeholder_populates_domain_scoped_map() {
        let state = test_proxy_state();
        let policy = serde_json::json!({
            "type": "policy",
            "credentials": [{
                "id": "telegram-bot-token",
                "envVar": "TELEGRAM_BOT_TOKEN",
                "placeholder": "__lens_cred:telegram-bot-token__",
                "injections": [{
                    "injectionType": "uriPlaceholder",
                    "domain": "api.telegram.org",
                    "value": "123456:ABC-DEF"
                }]
            }]
        });
        let result = handle_policy(
            &policy.to_string(),
            &Some(state.clone()),
            &PlacedFiles::default(),
        )
        .await;
        assert!(matches!(result, PolicyResult::Ok(_)));

        // URI placeholder injections should be domain-scoped
        let map = state.uri_placeholder_injections.read().unwrap();
        let entries = map.get("api.telegram.org").expect("expected domain entry");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "__lens_cred:telegram-bot-token__");
        assert_eq!(entries[0].1, "123456:ABC-DEF");

        // Should NOT appear in header credential injections
        let header_map = state.credential_injections.read().unwrap();
        assert!(
            header_map.is_empty(),
            "uriPlaceholder should not create header injections"
        );
    }

    #[tokio::test]
    async fn handle_policy_oauth_token_answer_populates_the_token_endpoint_map() {
        let state = test_proxy_state();
        let policy = serde_json::json!({
            "type": "policy",
            "credentials": [{
                "id": "api-client",
                "envVar": "API_CLIENT_SECRET",
                "placeholder": "__lens_cred:api-client__",
                "injections": [
                    {
                        "injectionType": "oauthTokenAnswer",
                        "domain": "Login.Example.com",
                        "path": "/oauth2/token",
                        "clientId": "client-1",
                        "scope": "api.default",
                        "accessToken": "placeholder-token",
                        "expiresIn": 3600
                    },
                    {
                        "injectionType": "oauthTokenAnswer",
                        "domain": "login.example.com",
                        "path": "/oauth2/token",
                        "clientId": "client-1",
                        "scope": "not.yet.connected",
                        "accessToken": "",
                        "expiresIn": 3600
                    },
                    {
                        "injectionType": "header",
                        "domain": "api.example.com",
                        "header": "Authorization",
                        "value": "Bearer real-token"
                    }
                ]
            }]
        });
        let result = handle_policy(
            &policy.to_string(),
            &Some(state.clone()),
            &PlacedFiles::default(),
        )
        .await;
        assert!(matches!(result, PolicyResult::Ok(_)));

        {
            let answers = state.token_answers.read().unwrap();
            let entries = answers
                .get("login.example.com")
                .expect("expected domain entry");
            // The answer with no access token is installed unarmed, to hold
            // what it would answer until a connection backs it.
            assert_eq!(entries.len(), 2);
            assert!(!entries[1].is_armed());
            assert_eq!(entries[1].credential_id, "api-client");
            assert_eq!(entries[0].access_token, "placeholder-token");
            let crate::token_answer::Grant::ClientCredentials { client_id, scope } =
                &entries[0].grant
            else {
                panic!("expected a client-credentials answer");
            };
            assert_eq!(client_id, "client-1");
            assert!(scope.contains("api.default"));
        }
        assert!(state.intercept_for_token_answer("login.example.com"));
        assert!(!state.intercept_for_token_answer("api.example.com"));
        assert!(
            state
                .credential_injections
                .read()
                .unwrap()
                .contains_key("api.example.com")
        );

        // The next policy replaces the answers like every other injection.
        let cleared = serde_json::json!({ "type": "policy", "credentials": [] });
        handle_policy(
            &cleared.to_string(),
            &Some(state.clone()),
            &PlacedFiles::default(),
        )
        .await;
        assert!(state.token_answers.read().unwrap().is_empty());
        assert!(!state.intercept_for_token_answer("login.example.com"));
    }

    #[tokio::test]
    async fn handle_policy_oauth_refresh_answer_populates_the_map_and_indexes_both_placeholders() {
        let state = test_proxy_state();
        let policy = serde_json::json!({
            "type": "policy",
            "credentials": [{
                "id": "some-provider",
                "envVar": "SOME_PROVIDER_KEY",
                "placeholder": "placeholder-refresh",
                "injections": [
                    {
                        "injectionType": "oauthRefreshAnswer",
                        "domain": "Login.Example.com",
                        "path": "/oauth2/token",
                        "refreshToken": "placeholder-refresh",
                        "accessToken": "placeholder-token",
                        "expiresIn": 3600
                    },
                    {
                        "injectionType": "oauthRefreshAnswer",
                        "domain": "login.example.com",
                        "path": "/oauth2/token",
                        "refreshToken": "",
                        "accessToken": "dropped-token",
                        "expiresIn": 3600
                    }
                ]
            }]
        });
        let result = handle_policy(
            &policy.to_string(),
            &Some(state.clone()),
            &PlacedFiles::default(),
        )
        .await;
        assert!(matches!(result, PolicyResult::Ok(_)));

        {
            let answers = state.token_answers.read().unwrap();
            let entries = answers
                .get("login.example.com")
                .expect("expected domain entry");
            // The answer with no refresh token is dropped, not installed.
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].access_token, "placeholder-token");
            assert_eq!(
                entries[0].grant,
                crate::token_answer::Grant::RefreshToken {
                    refresh_token: "placeholder-refresh".into()
                }
            );
        }
        assert!(state.intercept_for_token_answer("login.example.com"));
        let index = state.placeholder_index.read().unwrap();
        assert_eq!(
            index.get("placeholder-token").map(String::as_str),
            Some("some-provider")
        );
        assert_eq!(
            index.get("placeholder-refresh").map(String::as_str),
            Some("some-provider")
        );
    }

    #[tokio::test]
    async fn an_unarmed_refresh_answer_is_installed_and_indexes_no_empty_placeholder() {
        let state = test_proxy_state();
        let policy = serde_json::json!({
            "type": "policy",
            "credentials": [{
                "id": "some-provider",
                "envVar": "SOME_PROVIDER_KEY",
                "placeholder": "placeholder-refresh",
                "injections": [{
                    "injectionType": "oauthRefreshAnswer",
                    "domain": "login.example.com",
                    "path": "/oauth2/token",
                    "refreshToken": "placeholder-refresh",
                    "accessToken": "",
                    "expiresIn": 0
                }]
            }]
        });
        handle_policy(
            &policy.to_string(),
            &Some(state.clone()),
            &PlacedFiles::default(),
        )
        .await;

        {
            let answers = state.token_answers.read().unwrap();
            let entries = answers.get("login.example.com").expect("installed");
            assert_eq!(entries.len(), 1);
            assert!(!entries[0].is_armed());
        }
        assert!(state.intercept_for_token_answer("login.example.com"));
        let index = state.placeholder_index.read().unwrap();
        assert!(!index.contains_key(""), "{index:?}");
        assert_eq!(
            index.get("placeholder-refresh").map(String::as_str),
            Some("some-provider")
        );
    }

    #[test]
    fn a_placeholder_a_credential_uses_twice_is_listed_once() {
        let cred: crate::policy_schema::Credential = serde_json::from_value(serde_json::json!({
            "id": "some-provider",
            "placeholder": "placeholder-refresh",
            "injections": [{
                "injectionType": "oauthRefreshAnswer",
                "domain": "login.example.com",
                "path": "/oauth2/token",
                "refreshToken": "placeholder-refresh",
                "accessToken": "placeholder-token",
                "expiresIn": 3600
            }]
        }))
        .unwrap();

        assert_eq!(
            answered_placeholders(&cred),
            std::collections::BTreeSet::from(["placeholder-token"]),
            "the refresh placeholder is the credential's own, so the answer does not list it again"
        );
    }

    #[tokio::test]
    async fn a_refresh_placeholder_without_a_parent_placeholder_is_still_indexed() {
        let state = test_proxy_state();
        let policy = serde_json::json!({
            "type": "policy",
            "credentials": [{
                "id": "some-provider",
                "injections": [{
                    "injectionType": "oauthRefreshAnswer",
                    "domain": "login.example.com",
                    "path": "/oauth2/token",
                    "refreshToken": "placeholder-refresh",
                    "accessToken": "placeholder-token",
                    "expiresIn": 3600
                }]
            }]
        });
        let result = handle_policy(
            &policy.to_string(),
            &Some(state.clone()),
            &PlacedFiles::default(),
        )
        .await;
        assert!(matches!(result, PolicyResult::Ok(_)));

        assert_eq!(
            state
                .placeholder_index
                .read()
                .unwrap()
                .get("placeholder-refresh")
                .map(String::as_str),
            Some("some-provider")
        );
    }

    #[tokio::test]
    async fn an_access_token_placeholder_belongs_to_the_credential_that_owns_it_in_either_order() {
        let answer = serde_json::json!({
            "id": "SOME_PROVIDER_API_KEY",
            "placeholder": "placeholder-refresh",
            "injections": [{
                "injectionType": "oauthRefreshAnswer",
                "domain": "login.example.com",
                "path": "/oauth2/token",
                "refreshToken": "placeholder-refresh",
                "accessToken": "placeholder-access",
                "expiresIn": 3600
            }]
        });
        let access = serde_json::json!({
            "id": "placeholder-access",
            "placeholder": "placeholder-access",
            "injections": [{
                "injectionType": "header",
                "domain": "api.example.com",
                "header": "Authorization",
                "value": "Bearer real-access"
            }]
        });
        for credentials in [vec![answer.clone(), access.clone()], vec![access, answer]] {
            let state = test_proxy_state();
            let policy = serde_json::json!({"type": "policy", "credentials": credentials});
            let result = handle_policy(
                &policy.to_string(),
                &Some(state.clone()),
                &PlacedFiles::default(),
            )
            .await;
            assert!(matches!(result, PolicyResult::Ok(_)));

            let index = state.placeholder_index.read().unwrap();
            assert_eq!(
                index.get("placeholder-access").map(String::as_str),
                Some("placeholder-access"),
                "the credential whose own placeholder it is gates it, wherever the answer sits in the list"
            );
            assert_eq!(
                index.get("placeholder-refresh").map(String::as_str),
                Some("SOME_PROVIDER_API_KEY")
            );
        }
    }

    #[tokio::test]
    async fn handle_policy_header_injection_not_in_uri_placeholder_map() {
        let state = test_proxy_state();
        let policy = serde_json::json!({
            "type": "policy",
            "credentials": [{
                "id": "anthropic-api-key",
                "envVar": "ANTHROPIC_API_KEY",
                "placeholder": "__lens_cred:anthropic-api-key__",
                "injections": [{
                    "injectionType": "header",
                    "domain": "api.anthropic.com",
                    "header": "x-api-key",
                    "value": "sk-ant-test"
                }]
            }]
        });
        let result = handle_policy(
            &policy.to_string(),
            &Some(state.clone()),
            &PlacedFiles::default(),
        )
        .await;
        assert!(matches!(result, PolicyResult::Ok(_)));

        // Header injections should be in credential_injections
        let header_map = state.credential_injections.read().unwrap();
        assert!(header_map.contains_key("api.anthropic.com"));

        // Should NOT appear in URI placeholder map
        let uri_map = state.uri_placeholder_injections.read().unwrap();
        assert!(
            uri_map.is_empty(),
            "header injection should not create URI placeholder entry"
        );
    }

    #[tokio::test]
    async fn handle_policy_header_injection_carries_its_body_field() {
        let state = test_proxy_state();
        let policy = serde_json::json!({
            "type": "policy",
            "credentials": [{
                "id": "slack",
                "placeholder": "__lens_cred:slack__",
                "injections": [{
                    "injectionType": "header",
                    "domain": "slack.com",
                    "header": "Authorization",
                    "value": "Bearer xoxb-real",
                    "bodyField": "token",
                    "bodyValue": "xoxb-real"
                }]
            }]
        });
        let result = handle_policy(
            &policy.to_string(),
            &Some(state.clone()),
            &PlacedFiles::default(),
        )
        .await;
        assert!(matches!(result, PolicyResult::Ok(_)));

        let header_map = state.credential_injections.read().unwrap();
        assert_eq!(
            header_map["slack.com"][0].body,
            Some(crate::body_field::BodyField {
                field: "token".into(),
                value: "xoxb-real".into(),
            })
        );
    }

    #[tokio::test]
    async fn handle_policy_drops_a_header_injection_with_half_a_body_field() {
        let state = test_proxy_state();
        let policy = serde_json::json!({
            "type": "policy",
            "credentials": [{
                "id": "slack",
                "placeholder": "__lens_cred:slack__",
                "injections": [{
                    "injectionType": "header",
                    "domain": "slack.com",
                    "header": "Authorization",
                    "value": "Bearer xoxb-real",
                    "bodyField": "token"
                }]
            }]
        });
        let result = handle_policy(
            &policy.to_string(),
            &Some(state.clone()),
            &PlacedFiles::default(),
        )
        .await;
        assert!(matches!(result, PolicyResult::Ok(_)));

        let header_map = state.credential_injections.read().unwrap();
        assert!(
            !header_map.contains_key("slack.com"),
            "a bodyField without its bodyValue must not arm the header alone"
        );
    }

    #[tokio::test]
    async fn handle_policy_mixed_injection_types() {
        let state = test_proxy_state();
        let policy = serde_json::json!({
            "type": "policy",
            "credentials": [
                {
                    "id": "anthropic-api-key",
                    "placeholder": "__lens_cred:anthropic-api-key__",
                    "injections": [{
                        "injectionType": "header",
                        "domain": "api.anthropic.com",
                        "header": "x-api-key",
                        "value": "sk-ant-test"
                    }]
                },
                {
                    "id": "telegram-bot-token",
                    "placeholder": "__lens_cred:telegram-bot-token__",
                    "injections": [{
                        "injectionType": "uriPlaceholder",
                        "domain": "api.telegram.org",
                        "value": "123:ABC"
                    }]
                }
            ]
        });
        let result = handle_policy(
            &policy.to_string(),
            &Some(state.clone()),
            &PlacedFiles::default(),
        )
        .await;
        assert!(matches!(result, PolicyResult::Ok(_)));

        let header_map = state.credential_injections.read().unwrap();
        assert!(header_map.contains_key("api.anthropic.com"));
        assert!(!header_map.contains_key("api.telegram.org"));

        let uri_map = state.uri_placeholder_injections.read().unwrap();
        assert!(uri_map.contains_key("api.telegram.org"));
        assert!(!uri_map.contains_key("api.anthropic.com"));
    }

    #[tokio::test]
    async fn handle_policy_parses_ask_as_default_verdict() {
        let state = test_proxy_state();
        let policy = serde_json::json!({
            "type": "policy",
            "network": {
                "allowedRoutes": [],
                "defaultVerdict": "ask",
                "defaultTransport": "upstream",
            },
        });
        handle_policy(
            &policy.to_string(),
            &Some(state.clone()),
            &PlacedFiles::default(),
        )
        .await;
        assert_eq!(
            state.policy.read().unwrap().default_verdict,
            crate::routing::Verdict::Ask,
            "defaultVerdict=\"ask\" must enable the gate"
        );
    }

    #[tokio::test]
    async fn handle_policy_ask_without_transport_forces_deny() {
        // Ask requires a transport selection (same as Allow) since the gate
        // resolves to allow-via-transport. Missing transport must fail closed.
        let state = test_proxy_state();
        let policy = serde_json::json!({
            "type": "policy",
            "network": {
                "allowedRoutes": [],
                "defaultVerdict": "ask",
            },
        });
        handle_policy(
            &policy.to_string(),
            &Some(state.clone()),
            &PlacedFiles::default(),
        )
        .await;
        assert_eq!(
            state.policy.read().unwrap().default_verdict,
            crate::routing::Verdict::Deny,
            "Ask without transport must fail closed"
        );
    }

    #[tokio::test]
    async fn handle_request_decision_resolves_pending_gate() {
        use crate::protocol::Decision;
        let (state, mut rx) = crate::proxy::tests::test_state();
        // Spawn a gate caller so a pending entry exists for "evil".
        let h = tokio::spawn({
            let state = state.clone();
            async move {
                crate::gate::gate_or_deny(
                    &state,
                    "evil",
                    "CONNECT evil:443",
                    "policy-ambiguous",
                    crate::protocol::Treatment::Inspected,
                )
                .await
            }
        });
        let frame = rx.recv().await.expect("request_pending emitted");
        let id = serde_json::from_str::<serde_json::Value>(&frame).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        let decision_frame =
            format!(r#"{{"type":"request_decision","id":"{id}","decision":"allow_once"}}"#);
        handle_request_decision(&state, &decision_frame);

        assert_eq!(h.await.unwrap(), Decision::AllowOnce);
    }

    #[tokio::test]
    async fn handle_request_decision_ignores_unknown_id() {
        let (state, _rx) = crate::proxy::tests::test_state();
        // No pending entries; this should just log and return without panic.
        handle_request_decision(
            &state,
            r#"{"type":"request_decision","id":"no-such","decision":"allow_always"}"#,
        );
    }

    #[test]
    fn a_package_blocklist_frame_replaces_the_list_and_a_broken_one_keeps_it() {
        use crate::policy_schema::PackageEcosystem;
        use base64::Engine;
        let (state, _rx) = crate::proxy::tests::test_state();
        let frame = |bytes: &[u8]| {
            serde_json::to_string(&crate::protocol::PackageBlocklistFrame {
                version: "v1".to_string(),
                list_b64: base64::engine::general_purpose::STANDARD.encode(bytes),
            })
            .unwrap()
        };
        let list = crate::package_gate::PackageBlocklist::from_keys(
            vec![crate::package_gate::package_key(
                PackageEcosystem::Npm,
                "evil-pkg",
                None,
            )],
            Vec::new(),
        );
        crate::proxy::apply_network_policy(
            &state,
            crate::proxy::NetworkPolicy {
                package_gate: Arc::new(
                    crate::package_gate::PackageGate::from_policy(
                        &crate::policy_schema::PackageGatePolicy {
                            registries: vec![crate::policy_schema::PackageRegistry {
                                host: "registry.npmjs.org".to_string(),
                                ecosystem: PackageEcosystem::Npm,
                                path_prefix: None,
                                exclude: Vec::new(),
                            }],
                        },
                    )
                    .unwrap(),
                ),
                ..Default::default()
            },
        );
        let refusal = |state: &ProxyState| {
            state
                .package_gate_refusal(
                    "registry.npmjs.org:443",
                    "GET",
                    "/evil-pkg/-/evil-pkg-1.0.0.tgz",
                )
                .map(|block| block.code())
        };

        handle_package_blocklist(&state, &frame(&list.to_bytes()));
        assert_eq!(refusal(&state), Some("malicious-package"));

        handle_package_blocklist(&state, &frame(b"broken"));
        assert_eq!(refusal(&state), Some("malicious-package"));
    }

    fn npm_key(name: &str) -> u64 {
        crate::package_gate::package_key(crate::policy_schema::PackageEcosystem::Npm, name, None)
    }

    fn list_b64(every_version: Vec<u64>) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(list_bytes(every_version))
    }

    fn delta_frame(base: &str, add: Vec<u64>, remove: Vec<u64>) -> String {
        serde_json::to_string(&crate::protocol::PackageBlocklistDeltaFrame {
            base: base.to_string(),
            version: "v2".to_string(),
            add_b64: list_b64(add),
            remove_b64: list_b64(remove),
        })
        .unwrap()
    }

    fn hold_v1(state: &ProxyState) {
        state.set_package_blocklist(
            crate::package_gate::VersionedBlocklist::new(
                "v1".to_string(),
                crate::package_gate::PackageBlocklist::from_keys(vec![npm_key("old")], Vec::new()),
            )
            .unwrap(),
        );
    }

    fn held_bytes(state: &ProxyState) -> Vec<u8> {
        state.held_package_blocklist().unwrap().list().to_bytes()
    }

    fn list_bytes(every_version: Vec<u64>) -> Vec<u8> {
        crate::package_gate::PackageBlocklist::from_keys(every_version, Vec::new()).to_bytes()
    }

    #[test]
    fn a_delta_for_the_held_list_changes_it_and_its_version() {
        let (state, _rx) = crate::proxy::tests::test_state();
        hold_v1(&state);
        let (tx, mut out) = mpsc::unbounded_channel();

        handle_package_blocklist_delta(
            &state,
            &delta_frame("v1", vec![npm_key("new")], vec![npm_key("old")]),
            &tx,
        );

        assert_eq!(state.package_blocklist_version().as_deref(), Some("v2"));
        assert_eq!(held_bytes(&state), list_bytes(vec![npm_key("new")]));
        assert!(out.try_recv().is_err(), "an applied delta sends nothing");
    }

    #[test]
    fn a_delta_for_another_list_keeps_the_held_one_and_names_it() {
        let (state, _rx) = crate::proxy::tests::test_state();
        hold_v1(&state);
        let (tx, mut out) = mpsc::unbounded_channel();

        handle_package_blocklist_delta(
            &state,
            &delta_frame("v0", vec![npm_key("new")], vec![]),
            &tx,
        );

        assert_eq!(state.package_blocklist_version().as_deref(), Some("v1"));
        assert_eq!(held_bytes(&state), list_bytes(vec![npm_key("old")]));
        assert_eq!(
            out.try_recv().unwrap(),
            r#"{"type":"package_blocklist_stale","version":"v1"}"#
        );
    }

    #[test]
    fn a_delta_to_a_version_that_cannot_be_one_keeps_the_held_list() {
        let (state, _rx) = crate::proxy::tests::test_state();
        hold_v1(&state);
        let (tx, mut out) = mpsc::unbounded_channel();
        let frame = serde_json::to_string(&crate::protocol::PackageBlocklistDeltaFrame {
            base: "v1".to_string(),
            version: "none".to_string(),
            add_b64: list_b64(vec![]),
            remove_b64: list_b64(vec![]),
        })
        .unwrap();

        handle_package_blocklist_delta(&state, &frame, &tx);

        assert_eq!(state.package_blocklist_version().as_deref(), Some("v1"));
        assert_eq!(
            out.try_recv().unwrap(),
            r#"{"type":"package_blocklist_stale","version":"v1"}"#
        );
    }

    #[test]
    fn a_delta_with_no_list_held_asks_for_the_full_list() {
        let (state, _rx) = crate::proxy::tests::test_state();
        let (tx, mut out) = mpsc::unbounded_channel();

        handle_package_blocklist_delta(&state, &delta_frame("v1", vec![], vec![]), &tx);

        assert_eq!(state.package_blocklist_version(), None);
        assert_eq!(
            out.try_recv().unwrap(),
            r#"{"type":"package_blocklist_stale","version":null}"#
        );
    }

    #[test]
    fn the_connect_header_names_the_held_list_or_none() {
        let (state, _rx) = crate::proxy::tests::test_state();
        let state = Some(state);
        assert_eq!(held_blocklist_version(&state), "none");
        assert_eq!(held_blocklist_version(&None), "none");
        hold_v1(state.as_ref().unwrap());
        assert_eq!(held_blocklist_version(&state), "v1");
    }

    #[tokio::test]
    async fn handle_credential_decision_resolves_pending_gate() {
        use crate::protocol::CredentialDecisionKind;
        let (state, mut rx) = crate::proxy::tests::test_state();
        let state_for_task = state.clone();
        let handle = tokio::spawn(async move {
            crate::gate::credential_gate_or_deny(&state_for_task, "github", "use of github").await
        });
        // Drain the credential_pending frame to get the id.
        let frame = rx.recv().await.expect("credential_pending");
        let parsed: serde_json::Value = serde_json::from_str(&frame).unwrap();
        let id = parsed["id"].as_str().unwrap().to_string();

        let decision_frame =
            format!(r#"{{"type":"credential_decision","id":"{id}","decision":"allow"}}"#);
        handle_credential_decision(&state, &decision_frame);

        let decision = handle.await.unwrap();
        assert_eq!(decision, CredentialDecisionKind::Allow);
    }

    #[tokio::test]
    async fn handle_credential_decision_ignores_unknown_id() {
        let (state, _rx) = crate::proxy::tests::test_state();
        handle_credential_decision(
            &state,
            r#"{"type":"credential_decision","id":"no-such","decision":"deny"}"#,
        );
    }

    #[tokio::test]
    async fn handle_credential_decision_ignores_malformed_json() {
        let (state, _rx) = crate::proxy::tests::test_state();
        handle_credential_decision(&state, "not-json");
    }

    #[tokio::test]
    async fn handle_request_decision_ignores_malformed_json() {
        let (state, _rx) = crate::proxy::tests::test_state();
        handle_request_decision(&state, "not-json");
    }
}
