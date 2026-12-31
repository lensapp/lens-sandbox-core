use std::collections::HashSet;
use std::sync::Arc;

use rustls::ServerConfig;
use rustls::pki_types::ServerName;
#[cfg(test)]
use rustls::pki_types::pem::PemObject;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::audited_request::AuditedRequest;
use crate::ca::EphemeralCa;
use crate::decision::grants_an_upgrade;
use crate::http_body::{BodyFraming, determine_body_framing};
use crate::policy_schema::GraphqlMatcher;
use crate::proxy::{CredentialInjection, UriPlaceholder};
use crate::routing::{CONFLICT_REASON, HttpRule};

/// How to reach the upstream server after terminating client TLS.
pub enum UpstreamMode {
    /// Direct TCP + TLS to target (used for `action: "direct"` routes).
    DirectTls { host: String, port: u16 },
    /// Pre-established tunnel + TLS (for HTTPS services behind a tunnel).
    /// The inner stream is type-erased so plain TCP and TLS-wrapped tunnels
    /// (when the Lens Sandbox HTTPS port fronts the proxy) share the same path.
    TunnelTls(crate::proxy::BoxedSandboxStream),
    /// A tunnel to `target` opened only when a request is forwarded. A host
    /// with token answers gets one: the proxy answers its token requests
    /// itself, and an upstream that refuses the host must not fail them.
    TunnelOnDemand { target: String },
}

/// Policy-derived context for a MITM connection.
pub struct MitmContext<'a> {
    pub injections: &'a [CredentialInjection],
    pub http_rules: &'a [HttpRule],
    pub ca: &'a EphemeralCa,
    pub audit_tx: &'a Option<tokio::sync::mpsc::UnboundedSender<String>>,
    pub extra_ca_certs: &'a [rustls::pki_types::CertificateDer<'static>],
    /// Credential placeholder → real value pairs for URI rewriting.
    pub placeholder_map: &'a [UriPlaceholder],
    /// Proxy state for credential-gate dispatch (placeholder index,
    /// pending table, fresh-state reads after `Allow`).
    pub state: &'a std::sync::Arc<crate::proxy::ProxyState>,
    /// Port-bearing CONNECT target (`host:port`) the caller used to
    /// collect `injections` / `placeholder_map`. Distinct from the SNI
    /// hostname (`target_host`) passed to the MITM, which is stripped of
    /// its port for cert generation and the upstream Host header. The
    /// post-Allow credential-gate rebuild re-collects through
    /// `injection_matches`, which honours port-specific patterns, so it
    /// must match against this value — not the port-stripped hostname,
    /// which would never satisfy a `host:port` credential pattern.
    pub match_host: &'a str,
    pub actor: &'a crate::peer_process::ActorContext,
    /// The door admitted this undecided destination without asking, for its
    /// token answers: a request it forwards waits for that question first,
    /// however the policy has changed since.
    pub gate_deferred: bool,
}

/// Outputs from request-head parsing that the relay needs after
/// `mitm_accept_and_inject` returns.
struct RequestMeta {
    /// True if the original (pre-strip) request advertised an HTTP/1.1 upgrade
    /// (WebSocket, SPDY...). Drives the dispatch to a raw pipe.
    is_upgrade: bool,
    /// How to bound the client→upstream body forwarding.
    body_mode: BodyFraming,
    /// The request body, when a GraphQL rule had to read it to decide. The
    /// caller replays these bytes after the head, and `body_mode` is
    /// [`BodyFraming::None`] so the relay does not look for them again.
    buffered_body: Option<Vec<u8>>,
    /// The rules that judge each operation the client sends over an upgraded
    /// connection. Empty unless a GraphQL rule granted the upgrade, in which
    /// case the pipe is policed instead of spliced.
    graphql_frames: Vec<GraphqlMatcher>,
    /// The request line, for the audit of a decision taken after the head has
    /// gone: a frame is refused long after the request that opened the socket.
    method: String,
    path: String,
    /// The same request as a record keeps it.
    shown: AuditedRequest,
    /// Where an `llm` route sent this request, when one claimed it. It decides
    /// the host that is dialled and the shape the answer comes back in.
    redirect: Option<Box<crate::llm::Redirect>>,
    /// The audit record of the forwarded request, sent with what the origin
    /// answered.
    audit: crate::upstream_answer::PendingAudit,
    /// What it takes to send this request again with a renewed credential, when
    /// it can be sent again at all. See [`Resend`].
    resend: Option<Resend>,
}

/// A request the proxy can send once more, with the credential it carried
/// renewed.
///
/// A credential the host renews is retired by its issuer the moment the new
/// value exists, so a request already on its way with the old value is refused
/// `401`. The workload never held the value and cannot know to try again; the
/// proxy can, once, when everything it sent is still in hand: the head before
/// any credential went in, and a body it read whole. A request whose body it
/// relayed as it arrived, an upgrade, a request an `llm` route translated, and
/// a request it re-signed are never sent twice.
struct Resend {
    /// The head before credential injection, after every rewrite that is not a
    /// credential's.
    head: String,
    /// The header credentials the request went out with.
    sent: Vec<CredentialInjection>,
    /// The host whose credentials are looked up again: the one `sent` came from.
    match_host: String,
    /// The URI placeholders the request line was rewritten with. A renewal of
    /// one of these is not looked for; the line is rewritten as it was.
    placeholders: Vec<UriPlaceholder>,
    /// What an MCP rule read of the request, to check the new head against.
    mcp: Option<crate::mcp::RequestInfo>,
    /// The length of the body read whole, sent again after the head.
    body_len: Option<usize>,
}

impl Resend {
    /// The head to send again, when a header credential this request carried
    /// now has another value; `None` when nothing it carried was renewed, or
    /// the new head would not pass where the first one did.
    fn renewed_head(&self, state: &Arc<crate::proxy::ProxyState>) -> Option<RenewedHead> {
        let current = crate::proxy::collect_header_injections(state, &self.match_host);
        let sent = matching_injections(&self.head, &self.sent);
        let now = matching_injections(&self.head, &current);
        let renewed = sent.iter().any(|old| {
            now.iter().any(|new| {
                new.header.eq_ignore_ascii_case(&old.header)
                    && new.placeholder == old.placeholder
                    && new.value != old.value
            })
        });
        // A credential that travels in the body went into the body read the
        // first time, so the body would still carry the old value.
        if !renewed || now.iter().any(|injection| injection.body.is_some()) {
            return None;
        }
        let head =
            rewrite_uri_placeholders(&inject_headers(&self.head, &current), &self.placeholders);
        if !scan_for_unarmed_placeholders(state, &head).is_empty() {
            return None;
        }
        if let Some(info) = &self.mcp
            && crate::mcp::check_headers_agree(&head, info).is_err()
        {
            return None;
        }
        let credential_ids = credentials_sent(&self.head, &current, &self.placeholders);
        Some(RenewedHead {
            head: match self.body_len {
                Some(len) => crate::http_body::reframe_head_as_content_length(&head, len),
                None => head,
            },
            credential_ids,
        })
    }
}

/// The head of a request to send again, and the credentials it now carries.
#[derive(PartialEq, Eq)]
struct RenewedHead {
    head: String,
    credential_ids: std::collections::BTreeSet<String>,
}

/// Who a request is being sent to, once policy has had its say.
///
/// Ordinarily this is the host the sandbox named. An `llm` route replaces every
/// field at once, because a redirect changes all of them together: the
/// credentials, the placeholder map, and the rules that judge the request all
/// belong to the backend now. Keeping them in one value is what stops a
/// half-redirected request — the backend's path judged by the sandbox's rules,
/// or the sandbox's key sent to the backend.
struct RequestTarget<'a> {
    match_host: &'a str,
    injections: &'a [CredentialInjection],
    placeholders: &'a [UriPlaceholder],
    http_rules: &'a [HttpRule],
}

impl<'a> RequestTarget<'a> {
    /// The host the sandbox named, as the proxy door resolved it.
    fn from_context(ctx: &MitmContext<'a>) -> Self {
        Self {
            match_host: ctx.match_host,
            injections: ctx.injections,
            placeholders: ctx.placeholder_map,
            http_rules: ctx.http_rules,
        }
    }
}

/// A backend an `llm` route redirected to, with everything that host answers
/// for: its own credentials and its own HTTP rules.
struct LlmDestination {
    redirect: Box<crate::llm::Redirect>,
    authority: String,
    injections: Vec<CredentialInjection>,
    placeholders: Vec<UriPlaceholder>,
    http_rules: Vec<HttpRule>,
}

impl LlmDestination {
    fn target(&self) -> RequestTarget<'_> {
        RequestTarget {
            match_host: &self.authority,
            injections: &self.injections,
            placeholders: &self.placeholders,
            http_rules: &self.http_rules,
        }
    }
}

/// What the credential gate shows a developer, and what a denial of it is
/// recorded under.
///
/// It names where the credential is going, which on a redirected request is not
/// where the sandbox addressed it. The credentials the gate is asking about were
/// collected for the backend, so a prompt naming the API the sandbox asked for
/// would show a developer one host and have them approve a key for another. The
/// success record is free to keep naming the sandbox's own destination — it says
/// where the request went in its metadata, and nobody decides anything from it.
fn gate_action(
    request: &AuditedRequest,
    target_host: &str,
    destination: Option<&LlmDestination>,
) -> String {
    let method = request.method();
    match destination {
        Some(destination) => format!(
            "{method} {}{}",
            destination.authority, destination.redirect.path
        ),
        None => format!("{method} {target_host}{}", request.path()),
    }
}

/// Hold a token request that an unarmed answer covers at its credential's gate.
/// On `Allow` the host has armed the answer, so the request is answered as it
/// would have been; anything else refuses it, and nothing of it goes upstream.
async fn hold_token_request<C>(
    tls_client: &mut C,
    facts: &RequestFacts<'_, '_>,
    credential_id: &str,
    body: &[u8],
) -> Box<dyn std::error::Error + Send + Sync>
where
    C: AsyncWrite + Unpin,
{
    let action = gate_action(facts.shown, facts.target_host, None);
    let decision =
        crate::gate::credential_gate_or_deny(facts.ctx.state, credential_id, &action).await;
    if !decision.is_allow() {
        return facts
            .deny(
                tls_client,
                "credential_gate_denied",
                decision.audit_reason(),
            )
            .await;
    }
    let armed = crate::proxy::collect_token_answers(facts.ctx.state, facts.ctx.match_host);
    let decision = crate::token_answer::decide(&armed, facts.method, facts.path, facts.head, body);
    match crate::token_answer::response(&decision) {
        Some(response) => {
            facts
                .answer_token_request(tls_client, &response.bytes, response.status)
                .await
        }
        None => {
            tracing::warn!(
                target_host = %facts.target_host,
                credential_id,
                "credential gate allowed but follow-up policy did not arm the token answer — failing closed"
            );
            facts
                .deny(tls_client, "credential_gate_denied", "policy-frame-missing")
                .await
        }
    }
}

/// Handle a MITM connection: terminate TLS from the client,
/// inject credential headers into the first HTTP request,
/// and forward to the upstream using the specified `UpstreamMode`.
pub async fn handle_mitm(
    client: TcpStream,
    target_host: &str,
    upstream_mode: UpstreamMode,
    ctx: &MitmContext<'_>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server_config = build_ephemeral_server_config(ctx.ca, target_host)?;
    let acceptor = TlsAcceptor::from(server_config);
    let tls_client = acceptor.accept(client).await?;
    handle_mitm_pre_accepted(tls_client, target_host, upstream_mode, ctx).await
}

/// MITM variant that skips the initial TLS accept — for callers that have
/// already driven the ClientHello (e.g. the transparent-redirect listener,
/// which peeks SNI via `LazyConfigAcceptor` before committing to a cert), or
/// that hold a client speaking cleartext HTTP to an HTTPS origin (the proxy
/// door's absolute-form `https://` request). Whatever the client stream is, the
/// request on it is judged and relayed exactly as a decrypted one would be.
pub async fn handle_mitm_pre_accepted<C>(
    tls_client: C,
    target_host: &str,
    upstream_mode: UpstreamMode,
    ctx: &MitmContext<'_>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
{
    let is_tunnel = !matches!(upstream_mode, UpstreamMode::DirectTls { .. });

    // Read/inject headers BEFORE connecting upstream, so a stalling client
    // doesn't hold open upstream connections.
    let (mut tls_client, modified, meta) =
        mitm_inject_after_accept(tls_client, target_host, ctx, is_tunnel).await?;

    match upstream_mode {
        UpstreamMode::DirectTls { host, port } => {
            // An `llm` route sends this request to a host the sandbox never
            // named. Everything below treats that host as the destination, so
            // the dial, the SNI, and the certificate check are the backend's.
            let (host, port) = match &meta.redirect {
                Some(redirect) => (redirect.host.clone(), redirect.port),
                None => (host, port),
            };
            let dial = async |tls_client: &mut C| {
                let dialled = async {
                    // Through the policy-aware dial, not a bare one: an `egress.tcp`
                    // CIDR rule binds by address, so this is the first point at which
                    // it can be applied to a target the client named. Skipping it
                    // would let a CIDR deny hold on the transparent door and not here.
                    let target_stream = crate::proxy::connect_egress_under_policy(
                        ctx.state,
                        &format!("{host}:{port}"),
                        port,
                        ctx.actor.process(),
                        crate::proxy::Gated::NotAsked,
                    )
                    .await?;
                    connect_upstream_tls(target_stream, &host, None, ctx.extra_ca_certs).await
                }
                .await;
                if let Err(e) = &dialled {
                    answer_failed_dial(tls_client, &meta, ctx, e.as_ref()).await;
                }
                dialled
            };
            let mut tls_upstream = dial(&mut tls_client).await?;
            write_request_head_and_body(&mut tls_upstream, &modified, &meta).await?;
            match &meta.redirect {
                // The answer is in the backend's format and the sandbox is
                // waiting for its own, so it is translated rather than spliced.
                Some(redirect) => {
                    crate::llm::relay::forward_translated(
                        &mut tls_client,
                        &mut tls_upstream,
                        redirect,
                    )
                    .await?;
                }
                None => {
                    let denial =
                        forward_renewing(tls_client, tls_upstream, &meta, ctx.state, dial).await?;
                    audit_frame_denial(ctx, target_host, is_tunnel, &meta, denial);
                }
            }
        }
        // A tunnel handed over already open cannot be opened again, so a
        // request through one is never sent twice.
        UpstreamMode::TunnelTls(upstream) => {
            relay_through_tunnel(
                tls_client,
                upstream,
                target_host,
                &modified,
                &meta,
                ctx,
                None,
            )
            .await?;
        }
        UpstreamMode::TunnelOnDemand { target } => {
            let upstream =
                open_tunnel_or_answer(&mut tls_client, &target, target_host, &meta, ctx).await?;
            relay_through_tunnel(
                tls_client,
                upstream,
                target_host,
                &modified,
                &meta,
                ctx,
                Some(&target),
            )
            .await?;
        }
    }

    Ok(())
}

/// Tell the client the dial for its request failed, inside the session it sent
/// the request in, and audit the request as the refusal or the failure it was
/// rather than the success its record would otherwise say.
async fn answer_failed_dial<C>(
    tls_client: &mut C,
    meta: &RequestMeta,
    ctx: &MitmContext<'_>,
    error: &(dyn std::error::Error + Send + Sync + 'static),
) where
    C: AsyncWrite + Unpin,
{
    tracing::warn!(
        target = %ctx.match_host,
        method = %meta.shown.method(),
        path = %meta.shown.path(),
        error = %error,
        "MITM upstream dial failed"
    );
    let head = format!("{} {} HTTP/1.1", meta.method, meta.path);
    let (response, audit) =
        crate::proxy::dial_failure_response(ctx.state.block_label(), error, ctx.match_host, &head);
    // The request's own record carries the failure when there is one.
    let unsent = match &audit {
        crate::proxy::DialAudit::Error(502) => meta
            .audit
            .failed(502, crate::proxy::failed_dial_metadata(error)),
        crate::proxy::DialAudit::Refused(refusal) => Err(meta.audit.refused(refusal.metadata())),
        crate::proxy::DialAudit::Error(_) => Err(meta.audit.refused(Default::default())),
    };
    match unsent {
        Ok(()) => {}
        Err(Some(event)) => crate::proxy::send_own_record(ctx.state, event),
        Err(None) => {
            crate::proxy::audit_failed_dial(ctx.state, ctx.match_host, audit, error, ctx.actor)
        }
    }
    tls_client.write_all(&response).await.ok();
    tls_client.shutdown().await.ok();
}

/// Open a tunnel to `target` for the request `meta`. On failure the client is
/// answered, and the request is audited by one record, before the error returns.
async fn open_tunnel_or_answer<C>(
    tls_client: &mut C,
    target: &str,
    target_host: &str,
    meta: &RequestMeta,
    ctx: &MitmContext<'_>,
) -> Result<crate::proxy::BoxedSandboxStream, Box<dyn std::error::Error + Send + Sync>>
where
    C: AsyncWrite + Unpin,
{
    let error = match crate::proxy::dial_unaudited_tunnel(ctx.state, target).await {
        Ok(upstream) => return Ok(upstream),
        Err(e) => e,
    };
    let response = if error.is::<crate::blocked::UpstreamBlocked>() {
        let reason = crate::blocked::BlockReason::UpstreamPolicy;
        // Audited by the request it refused, as a refused `CONNECT` is once its
        // tunnel is answered.
        match meta.audit.refused(Default::default()) {
            Some(event) => crate::proxy::send_own_record(ctx.state, event),
            None => crate::proxy::emit_refused_https(
                ctx.state,
                target,
                &reason,
                Some(&crate::blocked::SeenRequest::new(
                    meta.shown.method(),
                    meta.shown.path(),
                )),
                ctx.actor,
            ),
        }
        crate::blocked::response(
            ctx.state.block_label(),
            reason,
            &meta.method,
            target_host,
            &meta.path,
        )
    } else {
        // The request's own record carries the failure when there is one.
        let status = crate::proxy::tunnel_failure_status(error.as_ref());
        let metadata = if status == 502 {
            crate::proxy::failed_dial_metadata(error.as_ref())
        } else {
            serde_json::Map::new()
        };
        match meta.audit.failed(status, metadata) {
            Ok(()) => {}
            Err(Some(event)) => crate::proxy::send_own_record(ctx.state, event),
            Err(None) => {
                crate::proxy::audit_failed_tunnel(ctx.state, target, error.as_ref(), ctx.actor)
            }
        }
        crate::proxy::dial_failure_response(ctx.state.block_label(), error.as_ref(), target, "").0
    };
    tls_client.write_all(&response).await.ok();
    tls_client.shutdown().await.ok();
    Err(error)
}

/// Complete the TLS handshake with the origin through an open tunnel. On
/// failure the client is answered, and the request audited, before the error
/// returns.
async fn connect_tunnel_tls_or_answer<C>(
    tls_client: &mut C,
    upstream: crate::proxy::BoxedSandboxStream,
    target_host: &str,
    meta: &RequestMeta,
    ctx: &MitmContext<'_>,
) -> Result<
    tokio_rustls::client::TlsStream<crate::proxy::BoxedSandboxStream>,
    Box<dyn std::error::Error + Send + Sync>,
>
where
    C: AsyncWrite + Unpin,
{
    let connected = connect_upstream_tls(upstream, target_host, None, ctx.extra_ca_certs).await;
    if let Err(e) = &connected {
        answer_failed_dial(tls_client, meta, ctx, e.as_ref()).await;
    }
    connected
}

/// Forward the request through an open tunnel and relay what comes back.
/// `reopen` is the tunnel target, when another tunnel to it can be opened to
/// send the request again.
async fn relay_through_tunnel<C>(
    mut tls_client: C,
    upstream: crate::proxy::BoxedSandboxStream,
    target_host: &str,
    modified: &str,
    meta: &RequestMeta,
    ctx: &MitmContext<'_>,
    reopen: Option<&str>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut tls_upstream =
        connect_tunnel_tls_or_answer(&mut tls_client, upstream, target_host, meta, ctx).await?;
    write_request_head_and_body(&mut tls_upstream, modified, meta).await?;
    let denial = match reopen {
        Some(target) => {
            let dial = async |tls_client: &mut C| {
                let upstream =
                    open_tunnel_or_answer(tls_client, target, target_host, meta, ctx).await?;
                connect_tunnel_tls_or_answer(tls_client, upstream, target_host, meta, ctx).await
            };
            forward_renewing(tls_client, tls_upstream, meta, ctx.state, dial).await?
        }
        None => forward_or_bridge(tls_client, tls_upstream, meta).await?,
    };
    audit_frame_denial(ctx, target_host, true, meta, denial);
    Ok(())
}

/// Record a client operation that the route's GraphQL rules refused mid-stream.
///
/// The request that opened the socket was already audited as a success, so this
/// is the only record of the refusal. It takes the shape [`RequestFacts::deny`]
/// uses for every other rule refusal on this door: the flag names the refusal
/// and `reason` carries the sentence.
fn audit_frame_denial(
    ctx: &MitmContext<'_>,
    target_host: &str,
    is_tunnel: bool,
    meta: &RequestMeta,
    denial: Option<String>,
) {
    let Some(reason) = denial else {
        return;
    };
    let reason = ctx.state.known_values.read().unwrap().redact(&reason);
    tracing::info!(
        target_host = %target_host,
        method = %meta.shown.method(),
        path = %meta.shown.path(),
        reason,
        "GraphQL WebSocket message denied by policy rules"
    );
    if let Some(tx) = ctx.audit_tx {
        let event = serde_json::json!({
            "type": "audit_event",
            "source": "sandbox-proxy",
            "action": format!("{} {target_host}{}", meta.shown.method(), meta.shown.path()),
            "method": meta.shown.method(),
            "host": target_host,
            "path": meta.shown.path(),
            "result": "failure",
            "status_code": 403,
            "metadata": {
                "host": target_host,
                "mitm": true,
                "tunnel": is_tunnel,
                "graphql_frame_denied": true,
                "reason": reason,
            }
        });
        send_audit(tx, event, ctx.actor);
    }
}

/// Send the request head upstream, followed by a body that policy had to read.
///
/// A body read for a GraphQL rule is replayed here rather than relayed, because
/// it is no longer on the client socket to relay.
async fn write_request_head_and_body<U>(
    tls_upstream: &mut U,
    head: &str,
    meta: &RequestMeta,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    U: AsyncWrite + Unpin,
{
    // A translated answer is the proxy's own rendering of the backend's, so the
    // record of a redirected request does not wait for it.
    if meta.redirect.is_some() {
        meta.audit.sent();
    }
    tls_upstream.write_all(head.as_bytes()).await?;
    tls_upstream.write_all(b"\r\n\r\n").await?;
    if let Some(body) = &meta.buffered_body {
        tls_upstream.write_all(body).await?;
    }
    Ok(())
}

/// Build a rustls `ServerConfig` that serves an ephemeral cert for
/// `target_host`. Exposed so the transparent-redirect listener can complete
/// a `LazyConfigAcceptor` handshake after sniffing SNI.
pub fn build_ephemeral_server_config(
    ca: &EphemeralCa,
    target_host: &str,
) -> Result<Arc<ServerConfig>, Box<dyn std::error::Error + Send + Sync>> {
    let keys = ca
        .certified_keys_for_domain(target_host)
        .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.to_string().into() })?;
    let mut server_config = crate::tls::server_config()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(keys));
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(server_config))
}

/// True if the request advertises an HTTP/1.1 upgrade (WebSocket, SPDY, etc.)
/// via `Connection: upgrade`. Operates on the *original* request bytes, before
/// `inject_headers` rewrites the Connection header.
pub(crate) fn is_upgrade_request(header_block: &str) -> bool {
    for line in header_block.split("\r\n") {
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("connection:")
            && rest.contains("upgrade")
        {
            return true;
        }
    }
    false
}

/// Drive the client↔upstream relay: one response, or a pipe once upstream has
/// switched protocols.
///
/// Returns the reason a client message on an upgraded connection was refused,
/// for the caller to record. An ordinary response guarantees that
///   1. it carries `Connection: close`, so any pooling HTTP client (reqwest,
///      undici, fetch...) drops the inner TLS connection after one request;
///   2. the inner TLS is explicitly shut down once the body finishes, so even a
///      client that ignores the response header sees a hard EOF before it can
///      send a second pipelined request through the tunnel.
///
/// Without (1) and (2) the MITM "one request per session" contract holds only
/// on the upstream leg; the inner client↔MITM TLS looks reusable, and a second
/// pooled HTTP/1.1 request races the MITM's teardown and surfaces as a spurious
/// 400. See the regression test in
/// packages/lens-e2e/src/claude-code-lens-mcp.e2e.test.ts.
async fn forward_or_bridge<C, U>(
    mut tls_client: C,
    mut tls_upstream: U,
    meta: &RequestMeta,
) -> Result<Option<String>, Box<dyn std::error::Error + Send + Sync>>
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
    U: AsyncRead + AsyncWrite + Unpin + Send,
{
    // With no state to look a renewal up in, the request is never sent again.
    match relay(&mut tls_client, &mut tls_upstream, meta, None).await? {
        Relayed::Over(denial) => Ok(denial),
        Relayed::Renewed(_) => Ok(None),
    }
}

/// [`forward_or_bridge`], and the request sent once more when the origin
/// refused it `401` and a header credential it carried has been renewed since.
///
/// `dial` opens a new connection to the same origin: the first one is closed,
/// since the request asked for `Connection: close`. It answers the client itself
/// when it fails. The second answer is
/// relayed whatever it is, so a request is sent at most twice.
async fn forward_renewing<C, U, D>(
    mut tls_client: C,
    mut tls_upstream: U,
    meta: &RequestMeta,
    state: &Arc<crate::proxy::ProxyState>,
    dial: D,
) -> Result<Option<String>, Box<dyn std::error::Error + Send + Sync>>
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
    U: AsyncRead + AsyncWrite + Unpin + Send,
    D: AsyncFnOnce(&mut C) -> Result<U, Box<dyn std::error::Error + Send + Sync>>,
{
    let renewed = match relay(&mut tls_client, &mut tls_upstream, meta, Some(state)).await? {
        Relayed::Over(denial) => return Ok(denial),
        Relayed::Renewed(renewed) => renewed,
    };
    drop(tls_upstream);
    meta.audit.resent_after_renewal();
    tracing::info!(
        method = %meta.shown.method(),
        path = %meta.shown.path(),
        "origin refused a credential renewed in flight — sending the request once more"
    );
    let mut tls_upstream = dial(&mut tls_client).await?;
    meta.audit.also_carries(renewed.credential_ids);
    write_request_head_and_body(&mut tls_upstream, &renewed.head, meta).await?;
    match relay(&mut tls_client, &mut tls_upstream, meta, None).await? {
        Relayed::Over(denial) => Ok(denial),
        Relayed::Renewed(_) => Ok(None),
    }
}

/// What became of one request sent upstream.
enum Relayed {
    /// The answer was relayed; a refused client message on an upgraded
    /// connection, if any, for the caller to record.
    Over(Option<String>),
    /// The answer was a `401` to a renewed credential, and nothing of it was
    /// relayed. This is the head to send again.
    Renewed(RenewedHead),
}

/// One answer, relayed, or a pipe once upstream has switched protocols.
/// `renew` is the state to look a renewed credential up in, when the request
/// may be sent again.
async fn relay<C, U>(
    tls_client: &mut C,
    tls_upstream: &mut U,
    meta: &RequestMeta,
    renew: Option<&Arc<crate::proxy::ProxyState>>,
) -> Result<Relayed, Box<dyn std::error::Error + Send + Sync>>
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
    U: AsyncRead + AsyncWrite + Unpin + Send,
{
    match forward_response_renewing(tls_client, tls_upstream, meta, renew).await? {
        ResponseOutcome::Complete => return Ok(Relayed::Over(None)),
        ResponseOutcome::Renewed(head) => return Ok(Relayed::Renewed(head)),
        ResponseOutcome::Switched => {}
    }

    // Upstream switched protocols. A GraphQL rule granted this upgrade, so it
    // goes on judging what crosses the pipe; anything else is relayed verbatim,
    // because the negotiated protocol owns the connection now.
    let matchers: Vec<&GraphqlMatcher> = meta.graphql_frames.iter().collect();
    if matchers.is_empty() {
        tokio::io::copy_bidirectional(tls_client, tls_upstream).await?;
        return Ok(Relayed::Over(None));
    }
    crate::graphql_ws::relay(tls_client, tls_upstream, &matchers)
        .await
        .map(Relayed::Over)
}

/// What the response did to the connection.
#[derive(PartialEq, Eq)]
enum ResponseOutcome {
    /// One response was relayed and the session is over.
    Complete,
    /// Upstream switched protocols; the connection is now a raw pipe.
    Switched,
    /// Upstream refused a credential that has been renewed since, and nothing
    /// was relayed. The request goes again with this head.
    Renewed(RenewedHead),
}

/// [`forward_response_renewing`] for a request that is never sent again.
#[cfg(test)]
async fn forward_response<C, U>(
    tls_client: &mut C,
    tls_upstream: &mut U,
    meta: &RequestMeta,
) -> Result<ResponseOutcome, Box<dyn std::error::Error + Send + Sync>>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    forward_response_renewing(tls_client, tls_upstream, meta, None).await
}

/// Forward the response, and report whether the connection became a pipe.
///
/// A `Connection: upgrade` header is the client asking, not the protocol
/// changing, so the switch happens on the answer: `101 Switching Protocols`
/// against a request that asked to upgrade. Every other final status is an
/// ordinary response and gets `Connection: close`. The final status goes into
/// the request's audit record.
///
/// A `401` is given up instead of relayed when the request may be sent again
/// (`renew` is set and `meta` can be resent), nothing of the answer has reached
/// the client, and a header credential the request carried has been renewed
/// since it was sent.
async fn forward_response_renewing<C, U>(
    tls_client: &mut C,
    tls_upstream: &mut U,
    meta: &RequestMeta,
    renew: Option<&Arc<crate::proxy::ProxyState>>,
) -> Result<ResponseOutcome, Box<dyn std::error::Error + Send + Sync>>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_read, mut client_write) = tokio::io::split(tls_client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(tls_upstream);

    // Bound the client→upstream forwarding by the parsed request body framing.
    // A client that pipelines a second HTTP/1.1 request through the same
    // inner TLS would otherwise have its bytes raw-copied to upstream — and
    // even though Connection: close on request 1 forces upstream to ignore
    // them, the bytes would have bypassed the policy/HTTP-rule/credential
    // injection/audit pipeline, which is wrong.
    //
    // Forwarding stops at the end of the *first* request body; any subsequent
    // bytes from the client sit in `client_read`'s buffer and are discarded
    // when we drop the streams.
    //
    // After the body is forwarded (or immediately, for `None`), the future
    // parks via `pending()` instead of returning — that way the outer
    // `tokio::select!` always completes on the response side, and this future
    // gets cancelled by drop.
    //
    // For `Fixed` and `Chunked`, we shutdown the upstream write half ONLY
    // when the body forwarder finished short (client disconnected mid-body
    // or chunked framing errored out). That edge case otherwise hangs:
    // upstream blocks waiting for the rest of the body, response_forwarder
    // blocks waiting for response headers, the whole MITM session sits
    // there until an external timeout fires.
    //
    // On the *successful* path we deliberately do not shutdown. tokio_rustls'
    // `WriteHalf::shutdown` sends TLS close_notify on the inner connection,
    // and several upstream stacks (notably the Bedrock LLM proxy mock and
    // anything streaming SSE) treat that as "the client is done with this
    // request" and abort the in-flight response — breaking streaming bodies
    // even though the request itself was fully delivered. Upstream already
    // knows the body is complete from Content-Length / the chunked
    // terminator; an explicit shutdown adds nothing and risks tearing the
    // streaming response down.
    let request_forwarder = async {
        match meta.body_mode {
            BodyFraming::None => {}
            BodyFraming::Fixed(n) => {
                let mut limited = (&mut client_read).take(n);
                let copied = tokio::io::copy(&mut limited, &mut upstream_write).await;
                let incomplete = !matches!(copied, Ok(actual) if actual >= n);
                if incomplete {
                    let _ = upstream_write.shutdown().await;
                }
            }
            BodyFraming::Chunked => {
                if forward_chunked_body(&mut client_read, &mut upstream_write)
                    .await
                    .is_err()
                {
                    let _ = upstream_write.shutdown().await;
                }
            }
        }
        std::future::pending::<()>().await;
    };

    let response_forwarder = async {
        // An interim head that reached the client means the client is already
        // reading this answer, so it is not swapped for another.
        let mut relayed_interim = false;
        // RFC 9110 §15.2: a server MAY send 1xx informational responses (e.g.
        // 100 Continue, 103 Early Hints) before the final response. These
        // each have their own header block but no body. Forward them as sent —
        // they're not the response we want to rewrite — less any field only
        // the sandbox may send.
        loop {
            let header_bytes = crate::http_body::read_head(&mut upstream_read).await?;
            let status = parse_status_code(&header_bytes);
            if status == Some(401)
                && !relayed_interim
                && let (Some(state), Some(resend)) = (renew, &meta.resend)
                && let Some(head) = resend.renewed_head(state)
            {
                return Ok(ResponseOutcome::Renewed(head));
            }
            match status {
                Some(101) if meta.is_upgrade => {
                    // The offer of an extension was stripped from the request, so
                    // one in the answer would compress frames a rule must read.
                    if !meta.graphql_frames.is_empty()
                        && crate::graphql_ws::answer_negotiates_extension(&header_bytes)
                    {
                        return Err(
                            "upstream negotiated a WebSocket extension the proxy cannot read"
                                .into(),
                        );
                    }
                    client_write
                        .write_all(&without_block_fields(&header_bytes))
                        .await?;
                    meta.audit.answered(101, None);
                    return Ok::<ResponseOutcome, Box<dyn std::error::Error + Send + Sync>>(
                        ResponseOutcome::Switched,
                    );
                }
                // A switch nobody asked for is not one we can honour, and the
                // client would read every byte after it as the new protocol.
                Some(101) => {
                    return Err("upstream switched protocols unasked".into());
                }
                Some(code) if (100..200).contains(&code) => {
                    client_write
                        .write_all(&without_block_fields(&header_bytes))
                        .await?;
                    relayed_interim = true;
                }
                _ => {
                    // Final response — rewrite Connection and stream the body.
                    let modified = inject_response_connection_close(&header_bytes);
                    client_write.write_all(&modified).await?;
                    relay_final_body(
                        &header_bytes,
                        status,
                        &mut upstream_read,
                        &mut client_write,
                        &meta.audit,
                    )
                    .await;
                    // Eagerly send TLS close_notify + FIN to the client so its
                    // connection pool sees the connection as terminated *now*,
                    // before it can race a second pipelined request through the
                    // tunnel.
                    let _ = client_write.shutdown().await;
                    return Ok(ResponseOutcome::Complete);
                }
            }
        }
    };

    // Run both concurrently, but the response side is what we care about
    // returning a result from. The request body forwarder runs as long as the
    // response forwarder; when the response completes, dropping the future
    // cancels it.
    let outcome = tokio::select! {
        result = response_forwarder => result?,
        // Unreachable: the request forwarder parks instead of returning.
        _ = request_forwarder => ResponseOutcome::Complete,
    };
    Ok(outcome)
}

/// Stream the body of the final answer to the client, and record the answer.
///
/// Returns on upstream EOF (the server honoured `Connection: close`) or on a
/// read or client write error. A refusal that may name an error code is kept as
/// it passes, up to [`crate::upstream_answer::MAX_ERROR_BODY_BYTES`]: each read
/// reaches the client before it is kept, so the client waits for nothing.
async fn relay_final_body<R, W>(
    header_bytes: &[u8],
    status: Option<u16>,
    upstream_read: &mut R,
    client_write: &mut W,
    audit: &crate::upstream_answer::PendingAudit,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let head = String::from_utf8_lossy(header_bytes);
    let mut kept = match status {
        Some(code) if crate::upstream_answer::may_carry_error_code(code, &head) => Some(Vec::new()),
        Some(code) => {
            audit.answered(code, None);
            None
        }
        None => None,
    };
    if kept.is_none() {
        let _ = tokio::io::copy(upstream_read, client_write).await;
        return;
    }
    let mut buf = vec![0u8; 8 * 1024];
    loop {
        let read = match upstream_read.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(read) => read,
        };
        if client_write.write_all(&buf[..read]).await.is_err() {
            break;
        }
        if let Some(body) = &mut kept {
            if body.len() + read > crate::upstream_answer::MAX_ERROR_BODY_BYTES {
                kept = None;
                if let Some(code) = status {
                    audit.answered(code, None);
                }
            } else {
                body.extend_from_slice(&buf[..read]);
            }
        }
    }
    if let (Some(body), Some(code)) = (kept, status) {
        let error_code = crate::upstream_answer::error_code(&head, &body).await;
        audit.answered(code, error_code);
    }
}

/// Forward an HTTP/1.1 chunked-encoded request body verbatim from `reader`
/// to `writer`, stopping at the terminating zero-size chunk plus (optional)
/// trailers and the final CRLF. Bytes that arrive after the terminator stay
/// in `reader`'s buffer and are discarded when the caller drops the stream.
///
/// Returns Ok on a clean end-of-body, or Err if framing is invalid.
async fn forward_chunked_body<R, W>(
    reader: &mut R,
    writer: &mut W,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt;
    loop {
        let size_line = crate::http_body::read_crlf_line(reader).await?;
        writer.write_all(&size_line).await?;

        // Parse hex chunk size, ignoring any chunk extensions after `;`.
        let trimmed = size_line
            .strip_suffix(b"\r\n")
            .ok_or("chunk size line missing CRLF")?;
        let size_part = match trimmed.iter().position(|&b| b == b';') {
            Some(idx) => &trimmed[..idx],
            None => trimmed,
        };
        let size_str =
            std::str::from_utf8(size_part).map_err(|_| "chunk size contained non-UTF-8 bytes")?;
        let size = u64::from_str_radix(size_str.trim(), 16)
            .map_err(|_| format!("invalid chunk size: {size_str:?}"))?;

        if size == 0 {
            // Final chunk. Trailers (or just the empty line) follow until a
            // bare CRLF closes the body.
            loop {
                let line = crate::http_body::read_crlf_line(reader).await?;
                writer.write_all(&line).await?;
                if line.as_slice() == b"\r\n" {
                    return Ok(());
                }
            }
        }

        // Forward exactly `size` body bytes plus the trailing CRLF.
        let mut limited = reader.take(size);
        tokio::io::copy(&mut limited, writer).await?;
        let mut crlf = [0u8; 2];
        limited.into_inner().read_exact(&mut crlf).await?;
        if crlf != *b"\r\n" {
            return Err("chunk body missing trailing CRLF".into());
        }
        writer.write_all(&crlf).await?;
    }
}

/// Replace any `Connection:` header in the response head with `Connection: close`.
/// Input includes the trailing `\r\n\r\n`; output preserves that boundary so it
/// can be written verbatim to the client.
///
/// Also drops `Proxy-Status` and `X-Sandbox-Blocked`: those say the sandbox
/// refused a request (see [`crate::blocked`]), and an origin must not be
/// able to say it in the sandbox's name. Only an intercepted response passes
/// here; one relayed without interception cannot be read, and keeps them.
///
/// Operates on raw bytes (not UTF-8 decoded) so non-UTF-8 header values such as
/// `Set-Cookie` or arbitrary `X-*` byte payloads pass through unmutated. Field
/// names are ASCII per RFC 9110 §5.1, so the case-insensitive `connection:`
/// match is safe to do byte-wise.
fn inject_response_connection_close(header_bytes: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(header_bytes.len() + 32);
    let mut start = 0;

    while start < header_bytes.len() {
        // Find the next CRLF. If none exists in the remainder, treat
        // everything from `start` as a partial line and bail to the
        // defensive tail below.
        let Some(rel) = find_crlf(&header_bytes[start..]) else {
            break;
        };
        let line = &header_bytes[start..start + rel];

        if line.is_empty() {
            // Empty line marks end of headers — append our own Connection:
            // close before the blank line, then re-emit the \r\n\r\n boundary.
            output.extend_from_slice(b"Connection: close\r\n\r\n");
            return output;
        }

        if !line_starts_with_connection_field(line) && !line_is_a_block_field(line) {
            output.extend_from_slice(line);
            output.extend_from_slice(b"\r\n");
        }
        // Skip any existing Connection: header — we'll add our own at the end.

        start += rel + 2; // step past the CRLF
    }

    // Defensive: malformed input (no terminating blank line). Still emit a
    // syntactically valid header block so the client doesn't hang.
    output.extend_from_slice(b"Connection: close\r\n\r\n");
    output
}

/// The head with every field only the sandbox may send removed (see
/// [`line_is_a_block_field`]) and nothing else changed: for an interim or
/// `101` response, whose `Connection` and `Upgrade` must reach the client.
fn without_block_fields(header_bytes: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(header_bytes.len());
    let mut start = 0;
    while let Some(rel) = find_crlf(&header_bytes[start..]) {
        let line = &header_bytes[start..start + rel];
        if line.is_empty() {
            break;
        }
        if !line_is_a_block_field(line) {
            output.extend_from_slice(line);
            output.extend_from_slice(b"\r\n");
        }
        start += rel + 2;
    }
    // The blank line that ends the head, or a malformed tail, as it came.
    output.extend_from_slice(&header_bytes[start..]);
    output
}

/// Find the index of the next `\r\n` in `bytes`, or `None` if absent.
fn find_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).position(|w| w == b"\r\n")
}

/// Case-insensitive check for `connection:` field-name prefix on a header line.
/// Field names are ASCII so byte-wise comparison is correct.
fn line_starts_with_connection_field(line: &[u8]) -> bool {
    line.len() >= 11 && line[..11].eq_ignore_ascii_case(b"connection:")
}

/// Case-insensitive check for a field only the sandbox may send:
/// `Proxy-Status` or [`crate::blocked::BLOCKED_FIELD`]. The name is read up to
/// its colon, so a space before the colon does not hide one.
fn line_is_a_block_field(line: &[u8]) -> bool {
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return false;
    };
    let name = line[..colon].trim_ascii_end();
    name.eq_ignore_ascii_case(b"proxy-status")
        || name.eq_ignore_ascii_case(crate::blocked::BLOCKED_FIELD.as_bytes())
}

/// Parse the numeric status code from an HTTP response header block.
/// Returns `None` if the status line is malformed.
fn parse_status_code(header_bytes: &[u8]) -> Option<u16> {
    let line_end = find_crlf(header_bytes)?;
    let line = &header_bytes[..line_end];
    // Status-line: HTTP-version SP status-code SP reason-phrase
    let mut parts = line.split(|&b| b == b' ');
    let _version = parts.next()?;
    let code = parts.next()?;
    std::str::from_utf8(code).ok()?.parse::<u16>().ok()
}

/// Splice the connection's src_endpoint / actor.process into an audit event and send it.
fn send_audit(
    tx: &tokio::sync::mpsc::UnboundedSender<String>,
    mut event: serde_json::Value,
    actor: &crate::peer_process::ActorContext,
) {
    if let Some(obj) = event.as_object_mut() {
        actor.augment(obj);
    }
    let _ = tx.send(event.to_string());
}

/// Client-side MITM phase (post-TLS-accept): read HTTP request headers,
/// The facts that every refusal in one request records.
///
/// Collected once so each refusal reads the same, and so a new one cannot
/// quietly record less than the others.
struct RequestFacts<'a, 'c> {
    ctx: &'a MitmContext<'c>,
    target_host: &'a str,
    method: &'a str,
    /// The path the rules judge. A log line or an event names the request from
    /// `shown`, never from this.
    path: &'a str,
    shown: &'a AuditedRequest,
    /// The whole request head, CRLF-joined. Read by the steps that have to
    /// answer the client themselves rather than forward what it sent.
    head: &'a str,
    is_tunnel: bool,
}

impl RequestFacts<'_, '_> {
    /// Refuse this request: record why, tell the client, and end the session.
    ///
    /// `flag` names the refusal in the audit metadata; `reason` is the sentence
    /// that goes to the log and to the caller. Telling the client is
    /// best-effort — the decision is already made, and a client that has gone
    /// away does not change it.
    async fn deny<C>(
        &self,
        tls_client: &mut C,
        flag: &'static str,
        reason: &str,
    ) -> Box<dyn std::error::Error + Send + Sync>
    where
        C: AsyncWrite + Unpin,
    {
        self.record_refusal(flag, reason, 403);
        let block = match flag {
            "credential_gate_denied" => crate::blocked::BlockReason::CredentialGate,
            "gate_denied" => crate::blocked::BlockReason::AskDeclined,
            _ => crate::blocked::BlockReason::PolicyDeny,
        };
        tls_client
            .write_all(&crate::blocked::response(
                self.ctx.state.block_label(),
                block,
                self.method,
                self.target_host,
                self.path,
            ))
            .await
            .ok();
        tls_client.shutdown().await.ok();
        reason.into()
    }

    /// Refuse this request for its target, as [`Self::deny`] does. The answer
    /// names the target as sent: `path` is resolved, and would not show the `..`.
    async fn deny_ambiguous<C>(
        &self,
        tls_client: &mut C,
        flag: &'static str,
        reason: &str,
    ) -> Box<dyn std::error::Error + Send + Sync>
    where
        C: AsyncWrite + Unpin,
    {
        self.record_refusal(flag, reason, 403);
        let answer = crate::proxy::refusal_for_head(
            self.ctx.state.block_label(),
            crate::blocked::BlockReason::AmbiguousTarget,
            self.target_host,
            self.head,
        );
        tls_client.write_all(&answer).await.ok();
        tls_client.shutdown().await.ok();
        reason.into()
    }

    /// Refuse a request that carries a placeholder it may not carry here:
    /// record why, tell the client, and end the session. Nothing is dialled.
    async fn refuse_placeholder<C>(
        &self,
        tls_client: &mut C,
        refusal: crate::placeholder_guard::Refusal,
    ) -> Box<dyn std::error::Error + Send + Sync>
    where
        C: AsyncWrite + Unpin,
    {
        let (block, credential) = match refusal {
            crate::placeholder_guard::Refusal::OffHost { credential } => (
                crate::blocked::BlockReason::placeholder_off_host(&credential, self.target_host),
                Some(credential),
            ),
            crate::placeholder_guard::Refusal::NoGrant => {
                (crate::blocked::BlockReason::PlaceholderNoGrant, None)
            }
        };
        let code = block.code();
        tracing::info!(
            target_host = %self.target_host,
            method = %self.shown.method(),
            path = %self.shown.path(),
            credential_id = ?credential,
            reason = code,
            "request carries a placeholder it may not carry here"
        );
        if let Some(tx) = self.ctx.audit_tx {
            let mut metadata = serde_json::json!({
                "host": self.target_host,
                "mitm": true,
                "tunnel": self.is_tunnel,
                "reason": code,
            });
            if let (Some(credential), Some(object)) = (credential, metadata.as_object_mut()) {
                object.insert("credential_id".into(), credential.into());
            }
            let event = serde_json::json!({
                "type": "audit_event",
                "source": "sandbox-proxy",
                "action": format!("{} {}{}", self.shown.method(), self.target_host, self.shown.path()),
                "method": self.shown.method(),
                "host": self.target_host,
                "path": self.shown.path(),
                "result": "failure",
                "status_code": 403,
                "metadata": metadata,
            });
            send_audit(tx, event, self.ctx.actor);
        }
        tls_client
            .write_all(&crate::blocked::response(
                self.ctx.state.block_label(),
                block,
                self.method,
                self.target_host,
                self.path,
            ))
            .await
            .ok();
        tls_client.shutdown().await.ok();
        code.into()
    }

    /// Refuse a request one of the policy's refused calls covers: record it
    /// under the reason `refused-call`, tell the client, and end the session.
    async fn refuse_call<C>(
        &self,
        tls_client: &mut C,
        block: crate::blocked::BlockReason,
    ) -> Box<dyn std::error::Error + Send + Sync>
    where
        C: AsyncWrite + Unpin,
    {
        let code = block.code();
        self.record("refused_call", block.audit_metadata(), 403);
        tls_client
            .write_all(&crate::blocked::response(
                self.ctx.state.block_label(),
                block,
                self.method,
                self.target_host,
                self.path,
            ))
            .await
            .ok();
        tls_client.shutdown().await.ok();
        code.into()
    }

    /// Refuse this request with the status the signer gave, as AWS itself
    /// would answer a request it cannot authenticate.
    async fn refuse_signing<C>(
        &self,
        tls_client: &mut C,
        refusal: crate::signing::Refusal,
    ) -> Box<dyn std::error::Error + Send + Sync>
    where
        C: AsyncWrite + Unpin,
    {
        self.record_refusal("signing_refused", refusal.reason, refusal.status);
        let response = format!(
            "HTTP/1.1 {} {}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            refusal.status, refusal.reason
        );
        tls_client.write_all(response.as_bytes()).await.ok();
        tls_client.shutdown().await.ok();
        format!("aws resign: {}", refusal.reason).into()
    }

    fn record_refusal(&self, flag: &'static str, reason: &str, status: u16) {
        self.record(flag, serde_json::json!({ "reason": reason }), status);
    }

    /// Record a refusal whose audit `metadata` names its reason, marked with
    /// `flag`.
    fn record(&self, flag: &'static str, mut metadata: serde_json::Value, status: u16) {
        if let Some(texts) = metadata.as_object_mut() {
            self.ctx
                .state
                .known_values
                .read()
                .unwrap()
                .redact_metadata(texts);
        }
        tracing::info!(
            target_host = %self.target_host,
            method = %self.shown.method(),
            path = %self.shown.path(),
            reason = metadata["reason"].as_str().unwrap_or_default(),
            status,
            "HTTP request refused"
        );
        if let Some(tx) = self.ctx.audit_tx {
            let mut fields = serde_json::Map::new();
            fields.insert("host".into(), self.target_host.into());
            fields.insert("mitm".into(), true.into());
            fields.insert("tunnel".into(), self.is_tunnel.into());
            fields.insert(flag.into(), true.into());
            if let serde_json::Value::Object(reason) = metadata {
                fields.extend(reason);
            }
            let event = serde_json::json!({
                "type": "audit_event",
                "source": "sandbox-proxy",
                "action": format!("{} {}{}", self.shown.method(), self.target_host, self.shown.path()),
                "method": self.shown.method(),
                "host": self.target_host,
                "path": self.shown.path(),
                "result": "failure",
                "status_code": status,
                "metadata": fields,
            });
            send_audit(tx, event, self.ctx.actor);
        }
    }

    /// Answer an OAuth token request in place of its token endpoint (see
    /// [`crate::token_answer`]): record the answer, send it, and end the session.
    /// Returns the value the caller hands back, so nothing is forwarded.
    async fn answer_token_request<C>(
        &self,
        tls_client: &mut C,
        response: &[u8],
        status: u16,
    ) -> Box<dyn std::error::Error + Send + Sync>
    where
        C: AsyncWrite + Unpin,
    {
        tracing::info!(
            target_host = %self.target_host,
            path = %self.shown.path(),
            status,
            "OAuth token request answered by the proxy"
        );
        if let Some(tx) = self.ctx.audit_tx {
            let event = serde_json::json!({
                "type": "audit_event",
                "source": "sandbox-proxy",
                "action": format!("{} {}{}", self.shown.method(), self.target_host, self.shown.path()),
                "method": self.shown.method(),
                "host": self.target_host,
                "path": self.shown.path(),
                "result": if status == 200 { "success" } else { "failure" },
                "status_code": status,
                "metadata": {
                    "host": self.target_host,
                    "mitm": true,
                    "tunnel": self.is_tunnel,
                    "token_answered": true,
                }
            });
            send_audit(tx, event, self.ctx.actor);
        }
        tls_client.write_all(response).await.ok();
        tls_client.shutdown().await.ok();
        "OAuth token request answered by the proxy".into()
    }
}

/// Refuse a request that carries a placeholder the policy does not let it
/// carry to this host (see [`crate::placeholder_guard`]). Only the head is
/// scanned, where a credential is used: a placeholder quoted in a body is data.
async fn guard_placeholders<C>(
    tls_client: &mut C,
    facts: &RequestFacts<'_, '_>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let refusal = facts
        .ctx
        .state
        .granted_placeholders
        .read()
        .unwrap()
        .judge(facts.head, facts.ctx.match_host);
    match refusal {
        None => Ok(()),
        Some(refusal) => Err(facts.refuse_placeholder(tls_client, refusal).await),
    }
}

/// Send this request to the backend an `llm` route names, if one claims it.
///
/// Returns the destination when the request was redirected, `None` when no route
/// claimed it, and `Err` when a route claimed it and it cannot be served — by
/// then the client has been answered and the session is over.
///
/// Reading the body is the price of the decision: the model name lives there,
/// and so does everything that has to be translated. A body read here is left in
/// `buffered_body` even when no route claims the request, because it is no
/// longer on the socket for the relay to find.
async fn apply_llm_route<C>(
    tls_client: &mut C,
    facts: &RequestFacts<'_, '_>,
    body_mode: BodyFraming,
    buffered_body: &mut Option<Vec<u8>>,
    is_upgrade: bool,
) -> Result<Option<LlmDestination>, Box<dyn std::error::Error + Send + Sync>>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let ctx = facts.ctx;
    let llm = ctx.state.policy.read().unwrap().llm.clone();
    if !llm.claims(facts.target_host, facts.path) {
        return Ok(None);
    }
    // A tunnelled session is already connected to the host the sandbox named,
    // so there is no dial left to point somewhere else.
    if facts.is_tunnel {
        return Err(facts
            .deny(
                tls_client,
                "llm_denied",
                "an llm route cannot redirect a connection that is already tunnelled; \
                 give the route direct transport",
            )
            .await);
    }
    // An upgrade replaces the request with a socket, and there is no body to
    // translate — nor any way to go on translating what crosses it.
    if is_upgrade {
        return Err(facts
            .deny(
                tls_client,
                "llm_denied",
                "an llm route cannot translate a connection upgrade",
            )
            .await);
    }

    let body = match buffered_body.take() {
        Some(body) => body,
        None => {
            if let Err(reason) =
                crate::http_body::answer_continue_if_expected(tls_client, facts.head).await
            {
                return Err(facts.deny(tls_client, "llm_denied", &reason).await);
            }
            match crate::http_body::read_body(tls_client, body_mode, crate::llm::MAX_LLM_BODY_BYTES)
                .await
            {
                Ok(body) => body,
                Err(e) => {
                    return Err(facts
                        .deny(
                            tls_client,
                            "llm_denied",
                            &format!("an llm route covers this request, but its body {e}"),
                        )
                        .await);
                }
            }
        }
    };

    match crate::llm::decide(&llm, facts.target_host, facts.path, &body) {
        crate::llm::Outcome::Untouched => {
            *buffered_body = Some(body);
            Ok(None)
        }
        crate::llm::Outcome::Refused(reason) => {
            Err(facts.deny(tls_client, "llm_denied", &reason).await)
        }
        crate::llm::Outcome::Redirect(mut redirect) => {
            let authority = redirect.authority();
            // The backend answers for itself. This is what makes an `llm` block
            // a redirect and not a grant.
            let http_rules = match crate::proxy::destination_http_rules(
                ctx.state,
                &authority,
                ctx.actor.process(),
            ) {
                Ok(rules) => rules,
                Err(reason) => {
                    return Err(facts
                        .deny(
                            tls_client,
                            "llm_denied",
                            &format!("an llm route redirects to {authority}, but {reason}"),
                        )
                        .await);
                }
            };
            if !matches!(
                crate::routing::classify_http_request(&http_rules, facts.method, &redirect.path),
                crate::routing::HttpRuleOutcome::Allow
            ) {
                return Err(facts
                    .deny(
                        tls_client,
                        "llm_denied",
                        &format!(
                            "no HTTP rule on the {authority} route permits the translated request"
                        ),
                    )
                    .await);
            }
            // The translated body replaces the one the sandbox wrote; the head
            // is restated to describe it further down.
            *buffered_body = Some(std::mem::take(&mut redirect.body));
            Ok(Some(LlmDestination {
                injections: crate::proxy::collect_header_injections(ctx.state, &authority),
                placeholders: crate::proxy::collect_uri_placeholders(ctx.state, &authority),
                http_rules,
                authority,
                redirect,
            }))
        }
    }
}

/// enforce HTTP rules, inject credentials, rewrite URI placeholders, emit
/// audit event. Returns the TLS client stream and the modified header
/// block (ready to send upstream).
async fn mitm_inject_after_accept<C>(
    mut tls_client: C,
    target_host: &str,
    ctx: &MitmContext<'_>,
    is_tunnel: bool,
) -> Result<(C, String, RequestMeta), Box<dyn std::error::Error + Send + Sync>>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    // Read HTTP request headers byte-by-byte (up to 64 KB).
    let mut header_buf = Vec::with_capacity(4096);
    let mut byte = [0u8; 1];
    loop {
        let n = tls_client.read(&mut byte).await?;
        if n == 0 {
            return Err("client closed before sending request headers".into());
        }
        header_buf.push(byte[0]);
        if header_buf.len() >= 4 && header_buf[header_buf.len() - 4..] == *b"\r\n\r\n" {
            break;
        }
        if header_buf.len() > 65536 {
            return Err("HTTP request headers too large".into());
        }
    }

    let header_str = String::from_utf8_lossy(&header_buf[..header_buf.len() - 4]);

    // Detect HTTP/1.1 upgrade and request body framing on the *original*
    // headers — `inject_headers` below will strip Connection (for non-upgrade
    // requests) and otherwise normalize the head, so anything we need to know
    // about the client's intent has to be captured here first.
    let is_upgrade = is_upgrade_request(&header_str);

    // Parse request line for HTTP rule enforcement
    let request_line = header_str.lines().next().unwrap_or("UNKNOWN");
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    let method = parts.first().unwrap_or(&"UNKNOWN");
    let body_mode = determine_body_framing(&header_str);
    let raw_path = parts.get(1).unwrap_or(&"/");
    // Strip query string and normalize path (collapse //, resolve ..)
    let raw_no_query = raw_path.split('?').next().unwrap_or(raw_path);
    let normalized = crate::routing::normalize_path(raw_no_query);
    let path = normalized.as_str();
    let shown =
        ctx.state
            .known_values
            .read()
            .unwrap()
            .audited_normalized(target_host, method, raw_path);

    let facts = RequestFacts {
        ctx,
        target_host,
        method,
        path,
        shown: &shown,
        head: &header_str,
        is_tunnel,
    };

    // A refused call is checked before every other rule, on the request as the
    // workload sent it (see `crate::refused_call`). A body it has to read stays
    // held for the rest of the request.
    let mut buffered_body: Option<Vec<u8>> = None;
    let refused = crate::proxy::check_refused_calls(
        ctx.state,
        ctx.match_host,
        crate::routing::Scheme::Https,
        &header_str,
        &mut tls_client,
        &mut buffered_body,
    )
    .await;
    let call = match refused {
        Ok(crate::proxy::CheckedCall {
            refusal: Some(block),
            ..
        }) => return Err(facts.refuse_call(&mut tls_client, block).await),
        Ok(crate::proxy::CheckedCall {
            call,
            refusal: None,
        }) => call,
        Err(reason) => {
            return Err(facts
                .deny(&mut tls_client, "refused_call_unread", &reason)
                .await);
        }
    };

    // Enforce HTTP rules. A body-reading rule needs the body, which is still on
    // the socket unless a refused call read it: both doors read the head one
    // byte at a time, so nothing of the body has been consumed before.
    let (mut graphql_frames, mut mcp_request): (Vec<GraphqlMatcher>, _) =
        match crate::decision::judge_rules_reading(
            ctx.http_rules,
            &crate::decision::RequestHead::as_sent(&header_str),
            &call,
            &mut tls_client,
            &mut buffered_body,
        )
        .await
        {
            Ok(admitted) => (admitted.frames.into_iter().cloned().collect(), admitted.mcp),
            Err(denied) if denied.flag == crate::decision::AMBIGUOUS_PATH => {
                return Err(facts
                    .deny_ambiguous(&mut tls_client, denied.flag, &denied.reason)
                    .await);
            }
            Err(denied) => {
                return Err(facts
                    .deny(&mut tls_client, denied.flag, &denied.reason)
                    .await);
            }
        };

    guard_placeholders(&mut tls_client, &facts).await?;

    // A token request the policy holds an answer for is answered here with a
    // placeholder, and nothing of it is forwarded. See `crate::token_answer`.
    let token_answers = crate::proxy::collect_token_answers(ctx.state, ctx.match_host);
    if !is_upgrade && crate::token_answer::may_answer(&token_answers, method, path, &header_str) {
        let body = match buffered_body.take() {
            Some(body) => body,
            None if body_mode == BodyFraming::None => Vec::new(),
            None => {
                let read = crate::http_body::read_for_inspection(
                    &mut tls_client,
                    &header_str,
                    body_mode,
                    crate::http_body::MAX_INSPECT_BYTES,
                    None,
                )
                .await;
                match read {
                    Ok(body) => body,
                    Err(reason) => {
                        return Err(facts
                            .deny(&mut tls_client, "token_answer_denied", &reason)
                            .await);
                    }
                }
            }
        };
        let decision =
            crate::token_answer::decide(&token_answers, method, path, &header_str, &body);
        if let crate::token_answer::Decision::Unarmed(answer) = decision {
            return Err(
                hold_token_request(&mut tls_client, &facts, &answer.credential_id, &body).await,
            );
        }
        if let Some(response) = crate::token_answer::response(&decision) {
            return Err(facts
                .answer_token_request(&mut tls_client, &response.bytes, response.status)
                .await);
        }
        if body_mode != BodyFraming::None {
            buffered_body = Some(body);
        }
    }

    // A destination nobody has decided was admitted only for its token answers:
    // what is forwarded waits for the decision the door would have asked for.
    if ctx.gate_deferred && !crate::proxy::gate_forwarded_request(ctx.state, ctx.match_host).await {
        return Err(facts
            .deny(
                &mut tls_client,
                "gate_denied",
                "the destination was not allowed",
            )
            .await);
    }

    // The route's own rules have now judged this request. An `llm` route may
    // send it somewhere else entirely, so everything below — the head, the
    // credentials, the gate, and the dial — works from `target` rather than from
    // the host the sandbox named.
    let destination = apply_llm_route(
        &mut tls_client,
        &facts,
        body_mode,
        &mut buffered_body,
        is_upgrade,
    )
    .await?;

    let target = destination
        .as_ref()
        .map_or_else(|| RequestTarget::from_context(ctx), LlmDestination::target);
    // A host whose credential is a signing key has its request signed last,
    // after every step below has written the head the signature covers. A
    // redirect drops the signature the sandbox made with its other credentials,
    // and the backend answers to its own, so a redirected request is not signed.
    let signed = destination.is_none() && ctx.state.aws_signer.matches(ctx.match_host);
    let head = match &destination {
        Some(destination) => {
            crate::llm::head::rewrite_for_backend(&header_str, &destination.redirect)
        }
        None => header_str.to_string(),
    };

    if signed && is_upgrade {
        return Err(facts
            .deny(
                &mut tls_client,
                "upgrade_denied",
                "a re-signed request cannot open a connection upgrade",
            )
            .await);
    }
    // A request the signer must refuse is refused before the credential gate,
    // not held for a prompt whose answer cannot make it signable. The keys are
    // read again at signing time, so a policy update during a hold is used.
    if signed && let Err(refusal) = ctx.state.aws_signer.signature_for(&head) {
        return Err(facts.refuse_signing(&mut tls_client, refusal).await);
    }
    // The signer consumes the placeholder in the signature headers, so the
    // credential gate looks only at the rest of the head.
    let gate_view = |head: String| {
        if signed {
            crate::signing::without_signature_headers(&head)
        } else {
            head
        }
    };

    // Two request-head mutations from policy, applied in order:
    //   1. inject_headers     — type=header credential injections
    //   2. rewrite_uri_placeholders — type=uriPlaceholder credential injections
    let mut header_injected = inject_headers(&head, target.injections);

    // After a credential_gate Allow we may need a fresher URI placeholder
    // map than the one captured in `ctx.placeholder_map`. None = use ctx
    // (the common path, no gate hit). Some(_) = post-Allow refresh.
    let mut refreshed_uri_placeholders: Option<Vec<UriPlaceholder>> = None;
    let mut refreshed_injections: Option<Vec<CredentialInjection>> = None;

    // Credential gate: every registered placeholder still present in the
    // post-injection header block is a credential the host hasn't armed
    // for `target_host` yet — hold the request, emit one
    // `credential_pending` per distinct credential, and let the host
    // decide on each. After all `Allow`s, the host is expected to have
    // sent follow-up `policy` frames arming every approved credential's
    // `injections`; we refresh header + URI maps and re-scan. If any
    // placeholder still survives the rebuild (host sent
    // `credential_decision` before `policy`, or never armed any injection
    // on this host), fall into the deny path so a contract violation
    // never leaks the placeholder upstream. The first `Deny` / `Timeout`
    // short-circuits — 403 here, never reaching upstream — mirror of the
    // Ask-gate path.
    //
    // Scope reminder: this scan inspects the request head only; a body is
    // not scanned for placeholders. See `scan_for_unarmed_placeholders`.
    //
    // Scan a copy with armed URI placeholders already substituted, mirroring
    // the header substitution `inject_headers` did above. The real URI rewrite
    // only happens at forward time (below), so without this an already-armed
    // `uriPlaceholder` credential still sits in the request line here and
    // re-trips the gate on every call. `ctx.placeholder_map` carries only
    // armed placeholders (`collect_uri_placeholders` skips unarmed ones), so a
    // first, unarmed use still survives and trips the gate.
    let scan_target = gate_view(rewrite_uri_placeholders(
        &header_injected,
        target.placeholders,
    ));
    let matches = scan_for_unarmed_placeholders(ctx.state, &scan_target);
    if !matches.is_empty() {
        let state = ctx.state;
        let action = gate_action(&shown, target_host, destination.as_ref());

        let mut deny_record: Option<(String, &'static str)> = None;
        for m in &matches {
            let decision =
                crate::gate::credential_gate_or_deny(state, &m.credential_id, &action).await;
            if !decision.is_allow() {
                deny_record = Some((m.credential_id.clone(), decision.audit_reason()));
                break;
            }
        }

        if deny_record.is_none() {
            let fresh_headers = crate::proxy::collect_header_injections(state, target.match_host);
            let rebuilt = inject_headers(&head, &fresh_headers);
            let fresh_uri = crate::proxy::collect_uri_placeholders(state, target.match_host);
            // rewrite_uri_placeholders only touches the request line; the
            // scan runs over the whole rebuilt head, so a header-resident
            // placeholder that inject_headers failed to replace is still
            // visible. That's the contract-violation case we want to catch.
            let probe = gate_view(rewrite_uri_placeholders(&rebuilt, &fresh_uri));
            let still_unarmed = scan_for_unarmed_placeholders(state, &probe);
            if let Some(m) = still_unarmed.first() {
                tracing::warn!(
                    target_host = %target_host,
                    credential_id = %m.credential_id,
                    "credential gate allowed but follow-up policy did not arm credential on this host — failing closed"
                );
                deny_record = Some((m.credential_id.clone(), "policy-frame-missing"));
            } else {
                header_injected = rebuilt;
                refreshed_uri_placeholders = Some(fresh_uri);
                refreshed_injections = Some(fresh_headers);
            }
        }

        if let Some((credential_id, reason)) = deny_record {
            tracing::info!(
                target_host = %target_host,
                method = %shown.method(),
                path = %shown.path(),
                credential_id = %credential_id,
                reason,
                "credential gate denied — failing held request closed"
            );
            if let Some(tx) = ctx.audit_tx {
                let mut metadata = serde_json::json!({
                    "host": target_host,
                    "mitm": true,
                    "tunnel": is_tunnel,
                    "credential_gate_denied": true,
                    "credential_id": credential_id,
                    "reason": reason,
                });
                // The action names the backend, and every other field here names
                // the host the sandbox asked for. Say which is which, as the
                // success record does, or a denial cannot be found by either.
                if let (Some(destination), Some(object)) = (&destination, metadata.as_object_mut())
                {
                    object.insert("llm_backend".into(), destination.authority.clone().into());
                }
                let event = serde_json::json!({
                    "type": "audit_event",
                    "source": "sandbox-proxy",
                    "action": action,
                    "method": shown.method(),
                    "host": target_host,
                    "path": shown.path(),
                    "result": "failure",
                    "status_code": 403,
                    "metadata": metadata,
                });
                send_audit(tx, event, ctx.actor);
            }
            tls_client
                .write_all(&crate::blocked::response(
                    ctx.state.block_label(),
                    crate::blocked::BlockReason::CredentialGate,
                    method,
                    target_host,
                    path,
                ))
                .await?;
            tls_client.shutdown().await.ok();
            return Err("credential gate denied".into());
        }
    }
    let effective_uri_placeholders: &[UriPlaceholder] = refreshed_uri_placeholders
        .as_deref()
        .unwrap_or(target.placeholders);
    let modified = rewrite_uri_placeholders(&header_injected, effective_uri_placeholders);
    if modified != header_injected {
        tracing::debug!(
            target_host = %target_host,
            "rewrote credential placeholder(s) in request line"
        );
        if let Some(reason) = crate::decision::ambiguous_target(&modified) {
            return Err(facts
                .deny_ambiguous(&mut tls_client, "rewritten_path_denied", reason)
                .await);
        }
        // Re-validate: the rewritten path (with the real credential value) must
        // still satisfy HTTP rules. A credential containing `/`, `?`, or `..`
        // could produce a different normalized path than the placeholder version
        // that was checked above, bypassing policy.
        if !target.http_rules.is_empty() {
            let rw_line = modified.split("\r\n").next().unwrap_or(&modified);
            let rw_parts: Vec<&str> = rw_line.split_whitespace().collect();
            let rw_method = rw_parts.first().unwrap_or(&"UNKNOWN");
            let rw_raw_path = rw_parts.get(1).unwrap_or(&"/");
            let rw_no_query = rw_raw_path.split('?').next().unwrap_or(rw_raw_path);
            let rw_normalized = crate::routing::normalize_path(rw_no_query);
            match crate::routing::classify_http_request_for_call(
                target.http_rules,
                rw_method,
                &rw_normalized,
                &call,
            ) {
                crate::routing::HttpRuleOutcome::Allow => {
                    if is_upgrade {
                        return Err(facts
                            .deny(
                                &mut tls_client,
                                "rewritten_path_denied",
                                "rewritten URI leaves the GraphQL rule that would judge the upgraded connection",
                            )
                            .await);
                    }
                }
                crate::routing::HttpRuleOutcome::NoMatch => {
                    return Err(facts
                        .deny(
                            &mut tls_client,
                            "rewritten_path_denied",
                            "rewritten URI does not match policy rules",
                        )
                        .await);
                }
                crate::routing::HttpRuleOutcome::Conflict => {
                    return Err(facts
                        .deny(&mut tls_client, "rewritten_path_denied", CONFLICT_REASON)
                        .await);
                }
                // The rewrite may have moved the connection onto other GraphQL
                // rules. Those are the ones its frames answer to, and they have to
                // grant the upgrade in their own right.
                crate::routing::HttpRuleOutcome::Graphql(matchers) if is_upgrade => {
                    if !grants_an_upgrade(&matchers) {
                        return Err(facts
                            .deny(
                                &mut tls_client,
                                "rewritten_path_denied",
                                "rewritten URI reaches no GraphQL rule that covers a subscription",
                            )
                            .await);
                    }
                    graphql_frames = matchers.into_iter().cloned().collect();
                }
                // The credential value moved the request onto a GraphQL rule.
                // The body does not change under the rewrite, so the one already
                // read still answers for it.
                crate::routing::HttpRuleOutcome::Graphql(matchers) => match &buffered_body {
                    Some(body) => {
                        if let Err(reason) =
                            crate::graphql::check_request(rw_method, rw_raw_path, body, &matchers)
                        {
                            return Err(facts
                                .deny(&mut tls_client, "rewritten_path_denied", &reason)
                                .await);
                        }
                    }
                    // The path before the rewrite reached no GraphQL rule, so no
                    // body was read. There is nothing to judge the new path with.
                    None => {
                        return Err(facts
                            .deny(
                                &mut tls_client,
                                "rewritten_path_denied",
                                "rewritten URI reaches a GraphQL rule, but the body was not read",
                            )
                            .await);
                    }
                },
                // No MCP rule grants an upgrade, so the rewrite cannot have found
                // one that does.
                crate::routing::HttpRuleOutcome::Mcp(_) if is_upgrade => {
                    return Err(facts
                        .deny(
                            &mut tls_client,
                            "rewritten_path_denied",
                            "an MCP rule never grants a connection upgrade",
                        )
                        .await);
                }
                // The credential value moved the request onto an MCP rule. The
                // body does not change under the rewrite, so the one already read
                // still answers for it — but the head does change, so the mirrored
                // headers are re-checked against the head that will be sent.
                crate::routing::HttpRuleOutcome::Mcp(matchers) => match &buffered_body {
                    Some(body) => match crate::mcp::judge(&modified, body, &matchers) {
                        Ok(info) => mcp_request = Some(info),
                        Err(reason) => {
                            return Err(facts
                                .deny(&mut tls_client, "rewritten_path_denied", &reason)
                                .await);
                        }
                    },
                    // The path before the rewrite reached no MCP rule, so no body
                    // was read. There is nothing to judge the new path with.
                    None => {
                        return Err(facts
                            .deny(
                                &mut tls_client,
                                "rewritten_path_denied",
                                "rewritten URI reaches an MCP rule, but the body was not read",
                            )
                            .await);
                    }
                },
            }
        }
    }

    // Credential injection runs after the rule judged the head, and an injected
    // `Mcp-Name` or `Mcp-Method` would otherwise reach upstream unread. Upstream
    // acts on the head it receives, so that is the one the agreement binds.
    if let Some(info) = &mcp_request
        && let Err(reason) = crate::mcp::check_headers_agree(&modified, info)
    {
        return Err(facts.deny(&mut tls_client, "mcp_denied", &reason).await);
    }

    // A credential that also travels in a body field goes in now, after every
    // rule has judged the request. The body is read here if no rule had to.
    let effective_injections: &[CredentialInjection] =
        refreshed_injections.as_deref().unwrap_or(target.injections);
    if let Err(reason) = crate::body_field::inject_body_fields(
        &mut tls_client,
        &modified,
        &matching_injections(&head, effective_injections),
        body_mode,
        &mut buffered_body,
    )
    .await
    {
        return Err(facts
            .deny(&mut tls_client, "body_injection_denied", &reason)
            .await);
    }

    // The signature strips the headers it replaces, whoever set them.
    let carried: Vec<CredentialInjection> = effective_injections
        .iter()
        .filter(|inj| !(signed && crate::signing::is_sigv4_infra_header(&inj.header)))
        .cloned()
        .collect();
    let mut credential_ids = credentials_sent(&head, &carried, effective_uri_placeholders);

    // Everything that went into this request is still in hand, so it can be
    // sent again if the credential it carries is renewed on the way. A signed
    // request is not: the head kept here is the one from before its signature.
    let resend = (!is_upgrade
        && !signed
        && destination.is_none()
        && (buffered_body.is_some() || body_mode == BodyFraming::None)
        && matching_injections(&head, effective_injections)
            .iter()
            .all(|injection| injection.body.is_none()))
    .then(|| Resend {
        head: head.clone(),
        sent: effective_injections.to_vec(),
        match_host: target.match_host.to_string(),
        placeholders: effective_uri_placeholders.to_vec(),
        mcp: mcp_request.take(),
        body_len: buffered_body.as_ref().map(Vec::len),
    });

    // The body is in hand, so the head must describe it and the relay must not
    // look for it on the socket a second time.
    let (modified, body_mode) = match &buffered_body {
        Some(body) => (
            crate::http_body::reframe_head_as_content_length(&modified, body.len()),
            BodyFraming::None,
        ),
        None => (modified, body_mode),
    };

    let (modified, body_mode, signed_service) = if signed {
        let (head, body_mode, service, credential_id) = sign_request(
            &mut tls_client,
            &facts,
            &modified,
            body_mode,
            &mut buffered_body,
        )
        .await?;
        credential_ids.insert(credential_id);
        (head, body_mode, Some(service))
    } else {
        (modified, body_mode, None)
    };

    let mut audit = crate::upstream_answer::PendingAudit::none();
    if let Some(tx) = ctx.audit_tx {
        let mut metadata = serde_json::json!({
            "host": target_host, "mitm": true, "tunnel": is_tunnel
        });
        if let (Some(service), Some(object)) = (&signed_service, metadata.as_object_mut()) {
            object.insert("aws_resign".into(), true.into());
            object.insert("service".into(), service.clone().into());
        }
        if let Some(object) = metadata.as_object_mut() {
            call.record(object);
            ctx.state
                .known_values
                .read()
                .unwrap()
                .redact_metadata(object);
            record_credentials(object, credential_ids);
        }
        // A redirected request never reaches the host the action names, so the
        // record has to say where it went instead.
        if let (Some(destination), Some(object)) = (&destination, metadata.as_object_mut()) {
            object.insert("llm_backend".into(), destination.authority.clone().into());
            object.insert(
                "llm_model".into(),
                destination.redirect.model.clone().into(),
            );
        }
        let event = serde_json::json!({
            "type": "audit_event",
            "source": "sandbox-proxy",
            "action": format!("{} {target_host}{}", shown.method(), shown.path()),
            "method": shown.method(),
            "host": target_host,
            "path": shown.path(),
            "result": "success",
            "metadata": metadata,
        });
        // The record waits for the origin's answer, or for the failure to reach
        // it. That of a redirected request goes once the backend is dialled.
        let mut event = event;
        if let Some(object) = event.as_object_mut() {
            ctx.actor.augment(object);
        }
        audit = crate::upstream_answer::PendingAudit::new(tx.clone(), event);
    }

    // A compressed frame hides the operation, so the client's offer of one does
    // not reach upstream.
    let modified = if graphql_frames.is_empty() {
        modified
    } else {
        crate::graphql_ws::strip_extension_offer(&modified)
    };

    Ok((
        tls_client,
        modified,
        RequestMeta {
            is_upgrade,
            body_mode,
            buffered_body,
            graphql_frames,
            method: (*method).to_string(),
            path: path.to_string(),
            shown,
            redirect: destination.map(|destination| destination.redirect),
            audit,
            resend,
        },
    ))
}

/// Re-sign a request the pipeline has decided to forward, with the real key its
/// placeholder signature stands for.
///
/// Returns the signed head, the framing the relay still has to forward, the AWS
/// service the request was signed for, and the id of the credential that signed
/// it. A body the signature covers is read
/// here when no earlier step read it, and replayed from `buffered_body`.
async fn sign_request<C>(
    tls_client: &mut C,
    facts: &RequestFacts<'_, '_>,
    head: &str,
    body_mode: BodyFraming,
    buffered_body: &mut Option<Vec<u8>>,
) -> Result<(String, BodyFraming, String, String), Box<dyn std::error::Error + Send + Sync>>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let signature = match facts.ctx.state.aws_signer.signature_for(head) {
        Ok(signature) => signature,
        Err(refusal) => return Err(facts.refuse_signing(tls_client, refusal).await),
    };
    // A request that declares no length has no body (RFC 9112 §6.3). It is
    // signed for an empty one, and its head is left as the client wrote it.
    let unread_body = buffered_body.is_none() && body_mode != BodyFraming::None;
    let (head, body_mode) = if signature.signs_the_body() && unread_body {
        let len = match crate::signing::signed_body_length(body_mode) {
            Ok(len) => len,
            Err(refusal) => return Err(facts.refuse_signing(tls_client, refusal).await),
        };
        // A client that cannot deliver the body it declared made a bad
        // request; no policy turned it away.
        let body = match read_signed_body(tls_client, head, body_mode, len).await {
            Ok(body) => body,
            Err(reason) => {
                tracing::debug!(reason, "aws resign: request body not read");
                return Err(facts
                    .refuse_signing(tls_client, crate::signing::Refusal::BAD_REQUEST)
                    .await);
            }
        };
        let head = crate::http_body::reframe_head_as_content_length(head, body.len());
        *buffered_body = Some(body);
        (head, BodyFraming::None)
    } else {
        (head.to_string(), body_mode)
    };
    let body = buffered_body.as_deref().unwrap_or_default();
    match signature.sign(&head, body) {
        Ok(signed) => Ok((
            signed,
            body_mode,
            signature.service().to_string(),
            signature.credential_id().to_string(),
        )),
        Err(refusal) => Err(facts.refuse_signing(tls_client, refusal).await),
    }
}

async fn read_signed_body<C>(
    tls_client: &mut C,
    head: &str,
    body_mode: BodyFraming,
    len: usize,
) -> Result<Vec<u8>, String>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    crate::http_body::answer_continue_if_expected(tls_client, head).await?;
    crate::http_body::read_body(tls_client, body_mode, len)
        .await
        .map_err(|e| e.to_string())
}

/// The client config of an upstream TLS connection, with the roots it trusts.
fn upstream_client_config(
    test_root_store: Option<rustls::RootCertStore>,
    extra_ca_certs: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<rustls::ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    let mut root_store = test_root_store.unwrap_or_else(|| {
        let mut store = rustls::RootCertStore::empty();
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        store
    });

    // Add extra CA certs (e.g. proxy CA for self-signed upstream)
    for cert in extra_ca_certs {
        let _ = root_store.add(cert.clone());
    }

    Ok(crate::tls::client_config()?
        .with_root_certificates(root_store)
        .with_no_client_auth())
}

/// Upstream TLS phase: wrap a TCP stream (direct or tunnel) with TLS.
/// `test_root_store` overrides webpki roots — only used in tests.
/// `extra_ca_certs` adds additional trusted CAs (e.g. proxy CA for self-signed upstream).
async fn connect_upstream_tls<S>(
    upstream: S,
    target_host: &str,
    test_root_store: Option<rustls::RootCertStore>,
    extra_ca_certs: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<tokio_rustls::client::TlsStream<S>, Box<dyn std::error::Error + Send + Sync>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let client_config = upstream_client_config(test_root_store, extra_ca_certs)?;
    let connector = TlsConnector::from(Arc::new(client_config));
    let server_name = ServerName::try_from(target_host.to_string())?;
    Ok(connector.connect(server_name, upstream).await?)
}

/// Inject credential headers into an HTTP/1.1 header block.
///
/// For regular (non-upgrade) requests: replaces any existing `Connection`
/// header with `Connection: close`, codifying the MITM's "one client request
/// per inner TLS session" contract end-to-end.
///
/// For HTTP/1.1 upgrade requests (WebSocket, SPDY, ...): preserves the
/// original `Connection: upgrade` (and `Upgrade:`) so the upgrade handshake
/// can complete. Credential injection still applies — the upgrade's initial
/// request is a regular HTTP/1.1 request and may legitimately need an
/// Authorization header etc.
///
/// Only injects headers for credentials whose rules match the request method/path.
/// Result of a placeholder scan against the post-injection request head.
/// One entry per distinct unarmed credential found.
///
/// Scope: the scan only sees the HTTP request **head** (request line +
/// headers). A placeholder embedded in the request **body** is not
/// detected by this scan and will be forwarded upstream untouched —
/// `inject_headers` / `rewrite_uri_placeholders` are likewise head-only,
/// so the substitution machinery couldn't replace a body-resident
/// placeholder even if the gate caught it. Body-resident placeholders
/// are out of scope for the credential gate by design; agents that
/// surface credentials only through request bodies need explicit body
/// support, not just a wider scan.
pub(crate) struct UnarmedPlaceholderMatch {
    pub credential_id: String,
}

/// Walk the registered placeholder set and return every distinct
/// credential whose placeholder is present in the request head. Substring
/// matching is sufficient because placeholders are randomly-shaped value
/// strings (`ghp_LNSPLACE…`, `sk-LNSPLACE…`, etc.) that won't collide
/// with legitimate header content by accident. An empty result means no
/// gating is needed — the common case once the host has armed all
/// credentials, or when the request touches no known provider.
///
/// A request can legitimately carry placeholders for multiple
/// credentials (e.g. one in a header, another in the URI). Returning all
/// of them lets the caller surface a dialog per credential rather than
/// arbitrarily picking one and falsely 403'ing the rest as
/// `policy-frame-missing`.
///
/// The scan is host-agnostic: the `placeholder_index` is keyed by
/// placeholder string only (the policy frame doesn't carry a domain hint
/// for unarmed credentials), so a request that carries a placeholder for
/// a credential intended for a different host will still trip the gate.
/// That's a useful audit signal — the dialog surfaces the mis-targeted
/// credential and the user can deny — rather than silently forwarding
/// the placeholder to the wrong upstream.
pub(crate) fn scan_for_unarmed_placeholders(
    state: &std::sync::Arc<crate::proxy::ProxyState>,
    header_block: &str,
) -> Vec<UnarmedPlaceholderMatch> {
    let index = state.placeholder_index.read().unwrap();
    let passwords = basic_passwords(header_block);
    let mut matches: Vec<UnarmedPlaceholderMatch> = Vec::new();
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for (placeholder, credential_id) in index.iter() {
        if !placeholder.is_empty()
            && (header_block.contains(placeholder.as_str())
                || passwords.iter().any(|password| password == placeholder))
            && seen.insert(credential_id.as_str())
        {
            matches.push(UnarmedPlaceholderMatch {
                credential_id: credential_id.clone(),
            });
        }
    }
    // Stable order: callers iterate dialogs by credential_id so the user
    // sees a consistent prompt sequence across reruns of the same request.
    matches.sort_by(|a, b| a.credential_id.cmp(&b.credential_id));
    matches
}

/// The injections whose rules cover this request.
///
/// The path is taken from the request line without its query string and
/// normalized (collapse `//`, resolve `..`) so rules are evaluated against the
/// same canonical form as HTTP rule enforcement. Without this, a rule like
/// `/repos/**` could be bypassed with `/repos/foo?x=y` or `/foo/../repos/bar`.
pub(crate) fn matching_injections<'a>(
    header_block: &str,
    injections: &'a [CredentialInjection],
) -> Vec<&'a CredentialInjection> {
    let request_line = header_block.split("\r\n").next().unwrap_or("");
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    let method = parts.first().unwrap_or(&"");
    let raw_path = parts.get(1).unwrap_or(&"/");
    let raw_no_query = raw_path.split('?').next().unwrap_or(raw_path);
    let normalized_path = crate::routing::normalize_path(raw_no_query);
    let eligible: Vec<_> = injections
        .iter()
        .filter(|inj| {
            crate::routing::injection_covers_request(&inj.rules, method, &normalized_path)
                && (inj.placeholder.is_none() || carries_the_fill(header_block, inj))
        })
        .collect();
    eligible
        .iter()
        .copied()
        .filter(|inj| {
            inj.placeholder.is_none()
                || header_block.split("\r\n").skip(1).any(|line| {
                    selected_fill(line, &eligible)
                        .is_some_and(|selected| std::ptr::eq(selected, *inj))
                })
        })
        .collect()
}

pub(crate) fn inject_headers(header_block: &str, injections: &[CredentialInjection]) -> String {
    let lines: Vec<&str> = header_block.split("\r\n").collect();
    let request_line = lines.first().unwrap_or(&"");
    let matching_injections = matching_injections(header_block, injections);

    let (fills, sets): (Vec<&CredentialInjection>, Vec<&CredentialInjection>) = matching_injections
        .into_iter()
        .partition(|inj| inj.placeholder.is_some());

    // Build a set of header names we're injecting (lowercased)
    let inject_names: HashSet<String> = sets.iter().map(|inj| inj.header.to_lowercase()).collect();

    // Detect HTTP/1.1 upgrade. If the client asked to upgrade we preserve the
    // existing Connection: upgrade line and skip the Connection: close
    // injection — otherwise the upgrade handshake on upstream would fail.
    let is_upgrade = is_upgrade_request(header_block);

    let mut result = vec![request_line.to_string()];

    // Keep existing headers that we're not replacing
    for line in lines.iter().skip(1) {
        if line.is_empty() {
            continue;
        }
        let name = line
            .split(':')
            .next()
            .unwrap_or("")
            .to_lowercase()
            .trim()
            .to_string();
        if inject_names.contains(&name) {
            continue;
        }
        if name == "connection" && !is_upgrade {
            continue;
        }
        let filled = selected_fill(line, &fills).and_then(|inj| filled_header(line, inj));
        result.push(filled.unwrap_or_else(|| line.to_string()));
    }

    // Add injected headers (sanitize CRLF to prevent header injection)
    for inj in sets {
        let sanitized_value = inj.value.replace(['\r', '\n'], "");
        result.push(format!("{}: {sanitized_value}", inj.header));
    }
    if !is_upgrade {
        result.push("Connection: close".to_string());
    }

    result.join("\r\n")
}

fn selected_fill<'a>(
    line: &str,
    injections: &[&'a CredentialInjection],
) -> Option<&'a CredentialInjection> {
    injections
        .iter()
        .copied()
        .filter(|inj| filled_header(line, inj).is_some())
        .min_by_key(|inj| {
            let same_scheme = line.split_once(':').is_some_and(|(_, value)| {
                match (value.trim().split_once(' '), inj.value.split_once(' ')) {
                    (Some((request, _)), Some((rendered, _))) => {
                        request.eq_ignore_ascii_case(rendered)
                    }
                    (None, None) => true,
                    _ => false,
                }
            });
            u8::from(inj.header.eq_ignore_ascii_case("authorization") && !same_scheme)
        })
}

fn filled_header(line: &str, inj: &CredentialInjection) -> Option<String> {
    let placeholder = inj
        .placeholder
        .as_deref()
        .filter(|value| !value.is_empty())?;
    let (name, value) = line.split_once(':')?;
    if !name.trim().eq_ignore_ascii_case(&inj.header) {
        return None;
    }
    let value = value.trim();
    let matches = if name.trim().eq_ignore_ascii_case("authorization") && value == placeholder {
        true
    } else if name.trim().eq_ignore_ascii_case("authorization") {
        let (scheme, token) = value.split_once(' ')?;
        if scheme.eq_ignore_ascii_case("basic") {
            basic_credentials(token).is_some_and(|(_, password)| password == placeholder)
        } else {
            token.trim() == placeholder
        }
    } else {
        value.contains(placeholder)
    };
    matches.then(|| format!("{name}: {}", inj.value.replace(['\r', '\n'], "")))
}

/// The user and the password of a `Basic` token, or `None` when it is not base64 of `user:password`.
fn basic_credentials(token: &str) -> Option<(String, String)> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let decoded = String::from_utf8(BASE64.decode(token.trim()).ok()?).ok()?;
    decoded
        .split_once(':')
        .map(|(user, password)| (user.to_string(), password.to_string()))
}

/// The passwords of the `Basic` `Authorization` headers in `header_block`.
fn basic_passwords(header_block: &str) -> Vec<String> {
    header_block
        .split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("authorization"))
        .filter_map(|(_, value)| value.trim().split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
        .filter_map(|(_, token)| basic_credentials(token).map(|(_, password)| password))
        .collect()
}

/// Whether the declared header carries this injection’s placeholder.
fn carries_the_fill(header_block: &str, inj: &CredentialInjection) -> bool {
    header_block
        .split("\r\n")
        .skip(1)
        .any(|line| filled_header(line, inj).is_some())
}

/// Rewrite `__lens_cred:<name>__` placeholders in the request line only.
///
/// The request line is the first CRLF-terminated line of the HTTP request
/// head (e.g. `GET /bot<TOKEN>/sendMessage HTTP/1.1`). Headers pass through
/// untouched — a placeholder that lands in a header value must NOT be
/// substituted, because silently swapping secrets into arbitrary headers
/// would leak credentials.
///
/// This is the realization of `type=uriPlaceholder` credential injections
/// (see `CredentialInjection` in `policy_schema.rs`): the agent embeds the
/// placeholder in a URL, the MITM proxy swaps it for the real secret just
/// before forwarding upstream.
pub(crate) fn rewrite_uri_placeholders(head: &str, placeholders: &[UriPlaceholder]) -> String {
    if placeholders.is_empty() {
        return head.to_string();
    }
    let Some(line_end) = head.find("\r\n") else {
        return head.to_string();
    };
    let (line, rest) = head.split_at(line_end);
    format!("{}{rest}", fill_request_line(line, placeholders).0)
}

/// `line` with every placeholder of `placeholders` replaced, and each of them
/// that it carried.
fn fill_request_line<'a>(
    line: &str,
    placeholders: &'a [UriPlaceholder],
) -> (String, Vec<&'a UriPlaceholder>) {
    let mut rewritten = line.to_string();
    let mut carried = Vec::new();
    for uri in placeholders {
        if rewritten.contains(uri.placeholder.as_str()) {
            rewritten = rewritten.replace(uri.placeholder.as_str(), &uri.value);
            carried.push(uri);
        }
    }
    (rewritten, carried)
}

/// The id of each credential whose value [`inject_headers`] and
/// [`rewrite_uri_placeholders`] put into the request with this head, once each
/// and sorted: what its audit event names in `metadata.credential_ids`.
pub(crate) fn credentials_sent(
    head: &str,
    injections: &[CredentialInjection],
    placeholders: &[UriPlaceholder],
) -> std::collections::BTreeSet<String> {
    let line = head.split("\r\n").next().unwrap_or(head);
    let matching = matching_injections(head, injections);
    // A header that one injection sets replaces the line another would fill.
    let is_set = |header: &str| {
        (matching.iter())
            .any(|inj| inj.placeholder.is_none() && inj.header.eq_ignore_ascii_case(header))
    };
    let fills_body = crate::body_field::is_urlencoded(head);
    let in_headers = (matching.iter())
        .filter(|inj| {
            inj.placeholder.is_none() || !is_set(&inj.header) || (fills_body && inj.body.is_some())
        })
        .map(|injection| injection.credential_id.clone());
    let in_line = fill_request_line(line, placeholders)
        .1
        .into_iter()
        .map(|uri| uri.credential_id.clone());
    in_headers.chain(in_line).collect()
}

/// Name in `metadata` the credentials whose values the request carries, never a
/// value, with those it names already; nothing for a request that carries none.
pub(crate) fn record_credentials(
    metadata: &mut serde_json::Map<String, serde_json::Value>,
    mut credential_ids: std::collections::BTreeSet<String>,
) {
    let named = metadata.get(crate::upstream_answer::CREDENTIAL_IDS);
    let named = named.and_then(serde_json::Value::as_array);
    credential_ids.extend(
        named
            .into_iter()
            .flatten()
            .filter_map(|id| id.as_str().map(str::to_string)),
    );
    if !credential_ids.is_empty() {
        let ids = Vec::from_iter(credential_ids);
        metadata.insert(crate::upstream_answer::CREDENTIAL_IDS.into(), ids.into());
    }
}

/// Connect a fresh TLS session to `target_host` over the given TCP stream.
/// Exposes [`connect_upstream_tls`] to sibling modules so the raw `https://`
/// passthrough can reuse the same proxy CA trust chain.
pub(crate) async fn connect_upstream_tls_public(
    upstream: TcpStream,
    target_host: &str,
    extra_ca_certs: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, Box<dyn std::error::Error + Send + Sync>> {
    connect_upstream_tls(upstream, target_host, None, extra_ca_certs).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::tests::uri_placeholder;
    use std::time::Duration;

    #[test]
    fn given_an_upstream_when_lns_dials_it_then_the_hybrid_post_quantum_group_comes_first() {
        let config = upstream_client_config(None, &[]).unwrap();

        assert_eq!(
            config.crypto_provider().kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn given_a_workload_when_it_reaches_the_mitm_then_the_hybrid_post_quantum_group_comes_first() {
        let ca = EphemeralCa::new().unwrap();

        let config = build_ephemeral_server_config(&ca, "api.example.com").unwrap();

        assert_eq!(
            config.crypto_provider().kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    fn make_test_state_with_placeholder(
        credential_id: &str,
        placeholder: &str,
    ) -> std::sync::Arc<crate::proxy::ProxyState> {
        let (state, _rx) = crate::proxy::tests::test_state();
        state
            .placeholder_index
            .write()
            .unwrap()
            .insert(placeholder.to_string(), credential_id.to_string());
        state
    }

    fn audited(method: &str, path: &str) -> AuditedRequest {
        crate::audited_request::KnownValues::default().audited("test.example.com", method, path)
    }

    /// A redirect to `host:port`, built the way `apply_llm_route` builds one so
    /// a test can never assert a string production does not produce.
    fn llm_destination(host: &str, port: u16, path: &str) -> LlmDestination {
        let redirect = crate::llm::Redirect {
            host: host.to_string(),
            port,
            path: path.to_string(),
            body: Vec::new(),
            streaming: false,
            translation: crate::policy_schema::LlmTranslation {
                from: crate::policy_schema::LlmFormat::AnthropicMessages,
                to: crate::policy_schema::LlmFormat::OpenaiChat,
            },
            model: "qwen3".to_string(),
        };
        LlmDestination {
            authority: redirect.authority(),
            redirect: Box::new(redirect),
            injections: Vec::new(),
            placeholders: Vec::new(),
            http_rules: Vec::new(),
        }
    }

    #[test]
    fn the_credential_gate_names_the_host_the_credential_is_for() {
        // A developer reads this string and approves a key from it. On a
        // redirected request the key is the backend's, so naming the API the
        // sandbox asked for would put the wrong host in front of the decision.
        // The port is part of the name, and on a non-default one it is the
        // difference between two hosts.
        let redirected = llm_destination("vllm.internal", 443, "/v1/chat/completions");
        assert_eq!(
            gate_action(
                &audited("POST", "/v1/messages"),
                "api.anthropic.com",
                Some(&redirected)
            ),
            "POST vllm.internal:443/v1/chat/completions"
        );
    }

    #[test]
    fn an_unredirected_gate_names_where_the_sandbox_asked() {
        assert_eq!(
            gate_action(&audited("GET", "/issues"), "api.github.com", None),
            "GET api.github.com/issues"
        );
    }

    #[test]
    fn scan_for_unarmed_placeholders_returns_match_when_placeholder_present_in_header() {
        // Pin: an outbound request that still carries a registered
        // placeholder after inject_headers (because no injection was
        // armed for this credential on this domain) trips the scan and
        // tells the caller which credential to gate.
        let state =
            make_test_state_with_placeholder("github", "ghp_LNSPLACEHOLDER0000000000000000000000");
        let header_block = "GET /issues HTTP/1.1\r\nHost: api.github.com\r\n\
                            Authorization: Bearer ghp_LNSPLACEHOLDER0000000000000000000000\r\n\r\n";
        let m = scan_for_unarmed_placeholders(&state, header_block);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].credential_id, "github");
    }

    #[test]
    fn scan_for_unarmed_placeholders_returns_empty_when_no_placeholder_in_header() {
        // Headers carry no registered placeholder — the scan returns
        // empty so the caller proceeds with the normal forwarding path.
        let state =
            make_test_state_with_placeholder("github", "ghp_LNSPLACEHOLDER0000000000000000000000");
        let header_block =
            "GET /healthz HTTP/1.1\r\nHost: api.github.com\r\nUser-Agent: probe\r\n\r\n";
        assert!(scan_for_unarmed_placeholders(&state, header_block).is_empty());
    }

    #[test]
    fn scan_for_unarmed_placeholders_returns_empty_when_index_is_empty() {
        // Pre-policy state: the host hasn't sent a credentials array
        // yet, so placeholder_index is empty. Every request bypasses
        // the gate — keeps boot-time traffic snappy.
        let (state, _rx) = crate::proxy::tests::test_state();
        let header_block = "GET / HTTP/1.1\r\nHost: api.github.com\r\n\r\n";
        assert!(scan_for_unarmed_placeholders(&state, header_block).is_empty());
    }

    #[test]
    fn scan_for_unarmed_placeholders_ignores_empty_placeholder_entries() {
        // Defensive: if a (malformed) policy frame ever populated the
        // index with an empty-string placeholder, we must not match it
        // against every request (str::contains("") == true).
        let (state, _rx) = crate::proxy::tests::test_state();
        state
            .placeholder_index
            .write()
            .unwrap()
            .insert(String::new(), "broken".into());
        let header_block = "GET / HTTP/1.1\r\nHost: api.github.com\r\n\r\n";
        assert!(scan_for_unarmed_placeholders(&state, header_block).is_empty());
    }

    #[test]
    fn scan_for_unarmed_placeholders_finds_match_anywhere_in_header_block() {
        // Placeholders can appear in any header — agent libraries vary.
        // GH SDK uses Authorization; some custom CLIs use X-API-Key.
        // Verify the scan isn't limited to a specific header field.
        let state =
            make_test_state_with_placeholder("openai", "sk-LNSPLACEHOLDER000000000000000000000000");
        let header_block = "POST /v1/chat HTTP/1.1\r\nHost: api.openai.com\r\n\
                            X-Custom: sk-LNSPLACEHOLDER000000000000000000000000\r\n\r\n";
        assert!(!scan_for_unarmed_placeholders(&state, header_block).is_empty());
    }

    #[test]
    fn scan_for_unarmed_placeholders_returns_all_distinct_credentials_in_stable_order() {
        // One request that uses two unarmed credentials must surface both
        // so the caller can gate each independently — otherwise the user
        // sees a dialog for one credential, Allows it, and the request
        // gets 403'd as `policy-frame-missing` for the credential they
        // were never asked about.
        let (state, _rx) = crate::proxy::tests::test_state();
        {
            let mut idx = state.placeholder_index.write().unwrap();
            idx.insert(
                "ghp_LNSPLACEHOLDER0000000000000000000000".to_string(),
                "github".to_string(),
            );
            idx.insert(
                "sk-LNSPLACEHOLDER000000000000000000000000".to_string(),
                "openai".to_string(),
            );
        }
        let header_block = "POST /multi HTTP/1.1\r\nHost: api.example.com\r\n\
                            Authorization: Bearer ghp_LNSPLACEHOLDER0000000000000000000000\r\n\
                            X-OpenAI-Key: sk-LNSPLACEHOLDER000000000000000000000000\r\n\r\n";
        let m = scan_for_unarmed_placeholders(&state, header_block);
        assert_eq!(m.len(), 2);
        // Sorted by credential_id so dialog ordering is reproducible.
        assert_eq!(m[0].credential_id, "github");
        assert_eq!(m[1].credential_id, "openai");
    }

    #[test]
    fn armed_uri_placeholder_is_substituted_before_scan() {
        // Regression: an already-armed `uriPlaceholder` credential must not
        // re-trip the gate. `mitm_inject_after_accept` substitutes header
        // creds (inject_headers) AND uri creds (rewrite_uri_placeholders)
        // before scanning, so an armed placeholder is gone by scan time. If
        // the uri rewrite ran only at forward time (after the scan), the
        // placeholder would still sit in the request line and re-prompt on
        // every call.
        let placeholder = "tg_LNSPLACEHOLDER0000000000000000000000";
        let state = make_test_state_with_placeholder("telegram", placeholder);
        let header_block =
            format!("GET /bot{placeholder}/sendMessage HTTP/1.1\r\nHost: api.telegram.org\r\n\r\n");

        // Armed: `collect_uri_placeholders` would return this pair for the host.
        let armed = [uri_placeholder(placeholder, "tg_real_secret")];
        let header_injected = inject_headers(&header_block, &[]);
        let pre_scan = rewrite_uri_placeholders(&header_injected, &armed);
        assert!(
            scan_for_unarmed_placeholders(&state, &pre_scan).is_empty(),
            "armed URI placeholder must be substituted before the scan: {pre_scan}"
        );

        // Unarmed (no armed mapping yet): the placeholder survives the rewrite
        // and the scan still trips, so the first use is gated.
        let unarmed = rewrite_uri_placeholders(&header_injected, &[]);
        assert_eq!(
            scan_for_unarmed_placeholders(&state, &unarmed).len(),
            1,
            "a first, unarmed URI placeholder use must still trip the gate"
        );
    }

    #[test]
    fn inject_headers_replaces_existing() {
        let headers =
            "GET /api HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: old\r\nAccept: */*";
        let injections = vec![CredentialInjection {
            credential_id: "some-credential".into(),
            placeholder: None,
            header: "Authorization".to_string(),
            value: "token ghp_new".to_string(),
            body: None,
            rules: vec![],
        }];
        let result = inject_headers(headers, &injections);
        assert!(result.contains("Authorization: token ghp_new"));
        assert!(!result.contains("Authorization: old"));
        assert!(result.contains("Accept: */*"));
        assert!(result.contains("Connection: close"));
    }

    #[test]
    fn inject_headers_adds_new() {
        let headers = "GET /api HTTP/1.1\r\nHost: api.github.com";
        let injections = vec![CredentialInjection {
            credential_id: "some-credential".into(),
            placeholder: None,
            header: "Authorization".to_string(),
            value: "Bearer sk-xxx".to_string(),
            body: None,
            rules: vec![],
        }];
        let result = inject_headers(headers, &injections);
        assert!(result.contains("Authorization: Bearer sk-xxx"));
        assert!(result.contains("Host: api.github.com"));
    }

    #[test]
    fn inject_headers_sanitizes_crlf() {
        let headers = "GET / HTTP/1.1\r\nHost: evil.com";
        let injections = vec![CredentialInjection {
            credential_id: "some-credential".into(),
            placeholder: None,
            header: "Authorization".to_string(),
            value: "token abc\r\nEvil: injected".to_string(),
            body: None,
            rules: vec![],
        }];
        let result = inject_headers(headers, &injections);
        assert!(result.contains("Authorization: token abcEvil: injected"));
        assert!(!result.lines().any(|l| l.starts_with("Evil:")));
    }

    #[test]
    fn inject_headers_replaces_connection() {
        let headers = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive";
        let injections = vec![];
        let result = inject_headers(headers, &injections);
        assert!(result.contains("Connection: close"));
        assert!(!result.contains("keep-alive"));
    }

    #[test]
    fn inject_headers_multiple_injections() {
        let headers = "POST /v1/chat HTTP/1.1\r\nHost: api.openai.com";
        let injections = vec![
            CredentialInjection {
                credential_id: "some-credential".into(),
                placeholder: None,
                header: "Authorization".to_string(),
                value: "Bearer sk-test".to_string(),
                body: None,
                rules: vec![],
            },
            CredentialInjection {
                credential_id: "some-credential".into(),
                placeholder: None,
                header: "X-Custom".to_string(),
                value: "custom-value".to_string(),
                body: None,
                rules: vec![],
            },
        ];
        let result = inject_headers(headers, &injections);
        assert!(result.contains("Authorization: Bearer sk-test"));
        assert!(result.contains("X-Custom: custom-value"));
        assert!(result.contains("Host: api.openai.com"));
    }

    #[test]
    fn inject_headers_respects_path_rules() {
        use crate::policy_schema::HttpRequestMatch;

        let headers = "GET /v1/clusters/abc/proxy/api HTTP/1.1\r\nHost: lens.example.com\r\nAuthorization: Bearer lnsc_token";
        // This injection only applies to /v1/projects/*/llm/** paths
        let injections = vec![CredentialInjection {
            credential_id: "some-credential".into(),
            placeholder: None,
            header: "Authorization".to_string(),
            value: "Bearer sandbox_token".to_string(),
            body: None,
            rules: vec![HttpRequestMatch {
                method: None,
                path: Some("/v1/projects/*/llm/**".to_string()),
            }],
        }];
        let result = inject_headers(headers, &injections);
        // Should NOT inject because path doesn't match rules
        assert!(result.contains("Authorization: Bearer lnsc_token"));
        assert!(!result.contains("sandbox_token"));
    }

    #[test]
    fn inject_headers_injects_when_path_matches_rules() {
        use crate::policy_schema::HttpRequestMatch;

        let headers =
            "POST /v1/projects/123/llm/bedrock/us-east-1/invoke HTTP/1.1\r\nHost: lens.example.com";
        // This injection only applies to /v1/projects/*/llm/* paths
        let injections = vec![CredentialInjection {
            credential_id: "some-credential".into(),
            placeholder: None,
            header: "Authorization".to_string(),
            value: "Bearer sandbox_token".to_string(),
            body: None,
            rules: vec![HttpRequestMatch {
                method: None,
                path: Some("/v1/projects/*/llm/**".to_string()),
            }],
        }];
        let result = inject_headers(headers, &injections);
        // Should inject because path matches rules
        assert!(result.contains("Authorization: Bearer sandbox_token"));
    }

    #[test]
    fn inject_headers_injects_for_global_llm_path() {
        use crate::policy_schema::HttpRequestMatch;

        // Global LLM endpoint (auto-resolve project)
        let headers = "POST /v1/llm/bedrock/us-east-1/invoke HTTP/1.1\r\nHost: lens.example.com";
        let injections = vec![CredentialInjection {
            credential_id: "some-credential".into(),
            placeholder: None,
            header: "Authorization".to_string(),
            value: "Bearer sandbox_token".to_string(),
            body: None,
            rules: vec![
                HttpRequestMatch {
                    method: None,
                    path: Some("/v1/projects/*/llm/**".to_string()),
                },
                HttpRequestMatch {
                    method: None,
                    path: Some("/v1/llm/**".to_string()),
                },
            ],
        }];
        let result = inject_headers(headers, &injections);
        // Should inject because /v1/llm/** rule matches
        assert!(result.contains("Authorization: Bearer sandbox_token"));
    }

    #[test]
    fn inject_headers_skips_non_llm_paths_with_llm_rules() {
        use crate::policy_schema::HttpRequestMatch;

        // Kubernetes proxy endpoint - should NOT get sandbox token
        let headers = "GET /v1/clusters/abc/proxy/api/v1/nodes HTTP/1.1\r\nHost: lens.example.com\r\nAuthorization: Bearer lnsc_cluster_token";
        let injections = vec![CredentialInjection {
            credential_id: "some-credential".into(),
            placeholder: None,
            header: "Authorization".to_string(),
            value: "Bearer sandbox_token".to_string(),
            body: None,
            rules: vec![
                HttpRequestMatch {
                    method: None,
                    path: Some("/v1/projects/*/llm/**".to_string()),
                },
                HttpRequestMatch {
                    method: None,
                    path: Some("/v1/llm/**".to_string()),
                },
            ],
        }];
        let result = inject_headers(headers, &injections);
        // Should NOT inject - cluster proxy path doesn't match LLM rules
        assert!(result.contains("Authorization: Bearer lnsc_cluster_token"));
        assert!(!result.contains("sandbox_token"));
    }

    #[test]
    fn inject_headers_strips_query_string_before_rule_match() {
        use crate::policy_schema::HttpRequestMatch;

        // Exact-path rule must still match when the request carries a query string.
        let headers = "GET /repos/foo?admin=true HTTP/1.1\r\nHost: api.github.com";
        let injections = vec![CredentialInjection {
            credential_id: "some-credential".into(),
            placeholder: None,
            header: "Authorization".to_string(),
            value: "Bearer ghp_token".to_string(),
            body: None,
            rules: vec![HttpRequestMatch {
                method: None,
                path: Some("/repos/foo".to_string()),
            }],
        }];
        let result = inject_headers(headers, &injections);
        assert!(
            result.contains("Authorization: Bearer ghp_token"),
            "query string should not prevent rule match: {result}"
        );
    }

    #[test]
    fn inject_headers_normalizes_path_before_rule_match() {
        use crate::policy_schema::HttpRequestMatch;

        // Path traversal must not trick a narrow `/repos/**` rule into injecting
        // credentials on `/admin/secret`. Normalization resolves `..` first.
        let headers = "GET /repos/foo/../../admin/secret HTTP/1.1\r\nHost: api.github.com";
        let injections = vec![CredentialInjection {
            credential_id: "some-credential".into(),
            placeholder: None,
            header: "Authorization".to_string(),
            value: "Bearer ghp_token".to_string(),
            body: None,
            rules: vec![HttpRequestMatch {
                method: None,
                path: Some("/repos/**".to_string()),
            }],
        }];
        let result = inject_headers(headers, &injections);
        assert!(
            !result.contains("Bearer ghp_token"),
            "path traversal must not bypass rule scoping: {result}"
        );
    }

    #[test]
    fn inject_headers_case_insensitive_replace() {
        let headers = "GET / HTTP/1.1\r\nauthorization: old-value";
        let injections = vec![CredentialInjection {
            credential_id: "some-credential".into(),
            placeholder: None,
            header: "Authorization".to_string(),
            value: "Bearer new-value".to_string(),
            body: None,
            rules: vec![],
        }];
        let result = inject_headers(headers, &injections);
        assert!(result.contains("Authorization: Bearer new-value"));
        assert!(!result.contains("old-value"));
    }

    #[test]
    fn inject_headers_preserves_request_line() {
        let headers = "POST /v1/completions HTTP/1.1\r\nHost: api.openai.com";
        let injections = vec![];
        let result = inject_headers(headers, &injections);
        assert!(result.starts_with("POST /v1/completions HTTP/1.1\r\n"));
    }

    #[test]
    fn rewrite_uri_placeholders_replaces_in_request_line() {
        let head = "GET /bot__lens_cred:tg__/sendMessage HTTP/1.1\r\nHost: api.telegram.org";
        let placeholders = vec![uri_placeholder("__lens_cred:tg__", "123:ABC")];
        let result = rewrite_uri_placeholders(head, &placeholders);
        assert!(
            result.starts_with("GET /bot123:ABC/sendMessage HTTP/1.1\r\n"),
            "{result}"
        );
        assert!(
            result.contains("Host: api.telegram.org"),
            "headers preserved: {result}"
        );
    }

    #[test]
    fn rewrite_uri_placeholders_does_not_touch_headers() {
        // Placeholder lives only in a header value — must pass through unchanged.
        let head = "GET /api HTTP/1.1\r\nHost: api.example.com\r\nX-Echo: __lens_cred:secret__";
        let placeholders = vec![uri_placeholder("__lens_cred:secret__", "REAL-SECRET")];
        let result = rewrite_uri_placeholders(head, &placeholders);
        assert!(
            result.contains("X-Echo: __lens_cred:secret__"),
            "header value must be untouched: {result}"
        );
        assert!(
            !result.contains("REAL-SECRET"),
            "real credential must not leak into headers: {result}"
        );
    }

    #[test]
    fn rewrite_uri_placeholders_only_request_line_when_both_present() {
        let head = "GET /__lens_cred:t__ HTTP/1.1\r\nX-Echo: __lens_cred:t__";
        let placeholders = vec![uri_placeholder("__lens_cred:t__", "VAL")];
        let result = rewrite_uri_placeholders(head, &placeholders);
        assert!(
            result.starts_with("GET /VAL HTTP/1.1\r\n"),
            "request line rewritten: {result}"
        );
        assert!(
            result.contains("X-Echo: __lens_cred:t__"),
            "header occurrence preserved: {result}"
        );
    }

    #[test]
    fn rewrite_uri_placeholders_empty_map_is_noop() {
        let head = "GET /__lens_cred:t__ HTTP/1.1\r\nHost: x";
        let result = rewrite_uri_placeholders(head, &[]);
        assert_eq!(result, head);
    }

    #[test]
    fn rewrite_uri_placeholders_no_match_passes_through() {
        let head = "GET /api HTTP/1.1\r\nHost: x";
        let placeholders = vec![uri_placeholder("__lens_cred:t__", "VAL")];
        let result = rewrite_uri_placeholders(head, &placeholders);
        assert_eq!(result, head);
    }

    #[test]
    fn rewrite_uri_placeholders_no_crlf_passes_through() {
        // No CRLF means no recognizable request line; do not attempt rewrite.
        let head = "garbage __lens_cred:t__ no-newline";
        let placeholders = vec![uri_placeholder("__lens_cred:t__", "VAL")];
        let result = rewrite_uri_placeholders(head, &placeholders);
        assert_eq!(result, head);
    }

    #[test]
    fn rewrite_uri_placeholders_multiple_in_request_line() {
        let head = "GET /__lens_cred:a__/__lens_cred:b__ HTTP/1.1\r\nHost: x";
        let placeholders = vec![
            uri_placeholder("__lens_cred:a__", "AAA"),
            uri_placeholder("__lens_cred:b__", "BBB"),
        ];
        let result = rewrite_uri_placeholders(head, &placeholders);
        assert!(result.starts_with("GET /AAA/BBB HTTP/1.1\r\n"), "{result}");
    }

    /// Build a TLS server config using a cert from the ephemeral CA for the given hostname.
    fn test_tls_server_config(ca: &EphemeralCa, hostname: &str) -> Arc<rustls::ServerConfig> {
        let keys = ca.certified_keys_for_domain(hostname).unwrap();
        let mut config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(keys));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    }

    /// Build a root store that trusts only the ephemeral CA (for the client side of tests).
    fn ca_root_store(ca: &EphemeralCa) -> rustls::RootCertStore {
        let mut store = rustls::RootCertStore::empty();
        let pem = ca.ca_cert_pem();
        let certs: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        for cert in certs {
            store.add(cert).unwrap();
        }
        store
    }

    /// The `llm` redirect, end to end. Its own file: this one is long enough.
    #[path = "llm_tests.rs"]
    mod llm;

    /// What the origin answered, and the request sent again after a renewal.
    #[path = "answer_tests.rs"]
    mod answer;

    /// Re-signing a request for a host whose credential is a signing key.
    #[path = "signing_tests.rs"]
    mod signing;

    /// What the audit keeps of an intercepted request's address.
    #[path = "audited_path_tests.rs"]
    mod audited_path;

    /// The credentials that the audit event of a request names.
    #[path = "credential_use_tests.rs"]
    mod credential_use;

    /// Filling a placeholder in the `Authorization` header, and leaving every other request alone.
    #[path = "authorization_fill_tests.rs"]
    mod authorization_fill;

    /// Shared harness for MITM integration tests.
    /// Spins up: TLS upstream server ← upstream TLS ← MITM ← client TLS.
    /// Returns (upstream_headers, client_response, audit_events).
    async fn run_mitm_harness(
        injections: Vec<CredentialInjection>,
        request: &'static [u8],
        is_tunnel: bool,
    ) -> (String, String, Vec<serde_json::Value>) {
        run_mitm_harness_with_rules(injections, vec![], request, is_tunnel).await
    }

    async fn run_mitm_harness_with_placeholders(
        injections: Vec<CredentialInjection>,
        placeholder_map: Vec<UriPlaceholder>,
        request: &'static [u8],
        is_tunnel: bool,
    ) -> (String, String, Vec<serde_json::Value>) {
        run_mitm_harness_full(injections, vec![], placeholder_map, request, is_tunnel).await
    }

    async fn run_mitm_harness_with_rules(
        injections: Vec<CredentialInjection>,
        http_rules: Vec<HttpRule>,
        request: &'static [u8],
        is_tunnel: bool,
    ) -> (String, String, Vec<serde_json::Value>) {
        run_mitm_harness_full(injections, http_rules, vec![], request, is_tunnel).await
    }

    async fn run_mitm_harness_full(
        injections: Vec<CredentialInjection>,
        http_rules: Vec<HttpRule>,
        placeholder_map: Vec<UriPlaceholder>,
        request: &'static [u8],
        is_tunnel: bool,
    ) -> (String, String, Vec<serde_json::Value>) {
        let (state, audit_rx) = crate::proxy::tests::test_state();
        for UriPlaceholder { placeholder, .. } in &placeholder_map {
            state.granted_placeholders.write().unwrap().grant(
                placeholder,
                "uri",
                &["test.example.com".to_string()],
            );
        }
        let policy = HarnessPolicy {
            injections,
            http_rules,
            placeholder_map,
        };
        run_mitm_harness_in(
            state,
            audit_rx,
            "test.example.com",
            policy,
            request.to_vec(),
            is_tunnel,
        )
        .await
    }

    /// What the route hands the MITM for the harness host.
    #[derive(Default)]
    struct HarnessPolicy {
        injections: Vec<CredentialInjection>,
        http_rules: Vec<HttpRule>,
        placeholder_map: Vec<UriPlaceholder>,
    }

    /// As [`run_mitm_harness_full`], against a proxy state, host and request
    /// the caller sets up.
    async fn run_mitm_harness_in(
        state: Arc<crate::proxy::ProxyState>,
        mut audit_rx: tokio::sync::mpsc::UnboundedReceiver<String>,
        hostname: &'static str,
        policy: HarnessPolicy,
        request: Vec<u8>,
        is_tunnel: bool,
    ) -> (String, String, Vec<serde_json::Value>) {
        use tokio::net::TcpListener;

        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();

        let HarnessPolicy {
            injections,
            http_rules,
            placeholder_map,
        } = policy;
        let ca = EphemeralCa::new().unwrap();

        // TLS upstream server: reads HTTP request headers, sends 200 response.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let server_config = test_tls_server_config(&ca, hostname);

        let audit_tx_opt = state.audit_tx.lock().unwrap().clone();

        let upstream_handle = tokio::spawn(async move {
            let (stream, _) = upstream_listener.accept().await.unwrap();
            let acceptor = TlsAcceptor::from(server_config);
            let mut tls = acceptor.accept(stream).await.unwrap();

            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                let n = tls.read(&mut byte).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.push(byte[0]);
                if buf.len() >= 4 && buf[buf.len() - 4..] == *b"\r\n\r\n" {
                    break;
                }
            }
            let headers = String::from_utf8(buf).unwrap();

            // Read the body too, so a test can assert what actually reached the
            // origin — a rule that inspects a body must still deliver it.
            let body_len = headers
                .split("\r\n")
                .filter_map(|line| {
                    let lower = line.to_ascii_lowercase();
                    lower
                        .strip_prefix("content-length:")
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .next()
                .unwrap_or(0);
            let mut body = vec![0u8; body_len];
            if body_len > 0 {
                tls.read_exact(&mut body).await.unwrap();
            }

            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            tls.shutdown().await.ok();
            format!("{headers}{}", String::from_utf8_lossy(&body))
        });

        let upstream_stream = TcpStream::connect(upstream_addr).await.unwrap();

        // Client side
        let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();
        let root_store = ca_root_store(&ca);

        let client_handle = tokio::spawn(async move {
            let stream = TcpStream::connect(client_addr).await.unwrap();
            let client_config = rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(client_config));
            let server_name = ServerName::try_from(hostname.to_string()).unwrap();
            let mut tls = connector.connect(server_name, stream).await.unwrap();

            tls.write_all(&request).await.unwrap();
            // The client has nothing more to send, so a body shorter than its
            // head declares ends here rather than waiting forever.
            tls.shutdown().await.unwrap();

            let mut response = Vec::new();
            let _ = tls.read_to_end(&mut response).await;
            String::from_utf8(response).unwrap()
        });

        // Run MITM in the middle: accept client TLS + inject, then connect upstream
        let (client_stream, _) = client_listener.accept().await.unwrap();
        let test_actor =
            crate::peer_process::ActorContext::resolve("10.0.0.5:44000".parse().unwrap());
        let test_ctx = MitmContext {
            injections: &injections,
            http_rules: &http_rules,
            ca: &ca,
            audit_tx: &audit_tx_opt,
            extra_ca_certs: &[],
            placeholder_map: &placeholder_map,
            state: &state,
            match_host: hostname,
            actor: &test_actor,
            gate_deferred: false,
        };
        let mitm_server_config = build_ephemeral_server_config(&ca, hostname).unwrap();
        let acceptor = TlsAcceptor::from(mitm_server_config);
        let tls_client_stream = acceptor.accept(client_stream).await.unwrap();
        let mitm_result =
            mitm_inject_after_accept(tls_client_stream, hostname, &test_ctx, is_tunnel).await;

        // If MITM denied the request (HTTP rules), collect audit events and return
        let (tls_client, modified, meta) = match mitm_result {
            Ok(v) => v,
            Err(e) => {
                let err_msg = e.to_string();
                // Drain audit events
                let mut audit_events = Vec::new();
                while let Ok(msg) = audit_rx.try_recv() {
                    audit_events.push(serde_json::from_str(&msg).unwrap());
                }
                // Wait for client to receive the 403
                let client_response = client_handle.await.unwrap();
                return (err_msg, client_response, audit_events);
            }
        };

        let ca_root_store = ca_root_store(&ca);
        let mut tls_upstream =
            connect_upstream_tls(upstream_stream, hostname, Some(ca_root_store), &[])
                .await
                .unwrap();

        // Through the production writer, so a body that policy buffered is
        // replayed here exactly as the real door replays it.
        write_request_head_and_body(&mut tls_upstream, &modified, &meta)
            .await
            .unwrap();
        // Drive the production relay so this integration harness exercises
        // forward_response (response rewrite + explicit shutdown
        // + bounded request body forwarding), not the legacy
        // `copy_bidirectional` path.
        if let Err(e) = forward_or_bridge(tls_client, tls_upstream, &meta).await {
            let msg = e.to_string();
            assert!(
                msg.contains("close_notify")
                    || msg.contains("closed")
                    || msg.contains("broken pipe"),
                "unexpected forward_or_bridge error: {msg}"
            );
        }

        let upstream_headers = upstream_handle.await.unwrap();
        let client_response = client_handle.await.unwrap();

        let mut audit_events = Vec::new();
        while let Ok(msg) = audit_rx.try_recv() {
            audit_events.push(serde_json::from_str(&msg).unwrap());
        }

        (upstream_headers, client_response, audit_events)
    }

    #[tokio::test]
    async fn mitm_tunnel_injects_and_replaces_header() {
        let (headers, response, audits) = run_mitm_harness(
            vec![CredentialInjection {
                credential_id: "some-credential".into(),
                placeholder: None,
                header: "x-api-key".to_string(),
                value: "secret-injected-key".to_string(),
                body: None,
                rules: vec![],
            }],
            b"GET /api/user HTTP/1.1\r\nHost: test.example.com\r\nx-api-key: old-key\r\n\r\n",
            true,
        )
        .await;

        assert!(
            headers.contains("x-api-key: secret-injected-key"),
            "{headers}"
        );
        assert!(!headers.contains("old-key"), "{headers}");
        assert!(headers.contains("Host: test.example.com"), "{headers}");
        assert!(headers.contains("Connection: close"), "{headers}");
        assert!(response.contains("200 OK"), "{response}");
        assert_eq!(audits[0]["metadata"]["tunnel"], true);
    }

    #[tokio::test]
    async fn mitm_direct_sets_tunnel_false_in_audit() {
        let (_headers, _response, audits) = run_mitm_harness(
            vec![CredentialInjection {
                credential_id: "some-credential".into(),
                placeholder: None,
                header: "Authorization".to_string(),
                value: "Bearer sk-test".to_string(),
                body: None,
                rules: vec![],
            }],
            b"GET / HTTP/1.1\r\nHost: test.example.com\r\n\r\n",
            false,
        )
        .await;

        assert_eq!(audits[0]["metadata"]["tunnel"], false);
        assert_eq!(audits[0]["metadata"]["mitm"], true);
    }

    #[tokio::test]
    async fn mitm_multiple_injections() {
        let (headers, _response, _audits) = run_mitm_harness(
            vec![
                CredentialInjection {
                    credential_id: "some-credential".into(),
                    placeholder: None,
                    header: "x-api-key".to_string(),
                    value: "key-123".to_string(),
                    body: None,
                    rules: vec![],
                },
                CredentialInjection {
                    credential_id: "some-credential".into(),
                    placeholder: None,
                    header: "Authorization".to_string(),
                    value: "Bearer token-456".to_string(),
                    body: None,
                    rules: vec![],
                },
            ],
            b"POST /v1/query HTTP/1.1\r\nHost: test.example.com\r\nAuthorization: old\r\n\r\n",
            true,
        )
        .await;

        assert!(headers.contains("x-api-key: key-123"), "{headers}");
        assert!(
            headers.contains("Authorization: Bearer token-456"),
            "{headers}"
        );
        assert!(!headers.contains("Authorization: old"), "{headers}");
        assert!(
            headers.starts_with("POST /v1/query HTTP/1.1\r\n"),
            "{headers}"
        );
    }

    fn slack_injection(rules: Vec<crate::policy_schema::HttpRequestMatch>) -> CredentialInjection {
        CredentialInjection {
            credential_id: "some-credential".into(),
            placeholder: None,
            header: "Authorization".to_string(),
            value: "Bearer xoxb-real".to_string(),
            body: Some(crate::body_field::BodyField {
                field: "token".to_string(),
                value: "xoxb-real".to_string(),
            }),
            rules,
        }
    }

    #[tokio::test]
    async fn mitm_body_field_replaces_the_token_in_a_urlencoded_body() {
        let (upstream, response, _audits) = run_mitm_harness(
            vec![slack_injection(vec![])],
            b"POST /api/chat.postMessage HTTP/1.1\r\nHost: test.example.com\r\n\
              Authorization: Bearer __lens_cred:slack__\r\n\
              Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 40\r\n\r\n\
              channel=C1&token=__lens_cred:slack__&a=1",
            true,
        )
        .await;

        assert!(response.contains("200 OK"), "{response}");
        assert!(
            upstream.contains("Authorization: Bearer xoxb-real"),
            "{upstream}"
        );
        assert!(upstream.contains("Content-Length: 30\r\n"), "{upstream}");
        assert!(
            upstream.ends_with("\r\n\r\nchannel=C1&token=xoxb-real&a=1"),
            "{upstream}"
        );
    }

    #[tokio::test]
    async fn mitm_body_field_reframes_a_chunked_body() {
        let (upstream, response, _audits) = run_mitm_harness(
            vec![slack_injection(vec![])],
            b"POST /api/chat.postMessage HTTP/1.1\r\nHost: test.example.com\r\n\
              Content-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n\
              6\r\ntoken=\r\n13\r\n__lens_cred:slack__\r\n0\r\n\r\n",
            false,
        )
        .await;

        assert!(response.contains("200 OK"), "{response}");
        assert!(
            !upstream.to_ascii_lowercase().contains("transfer-encoding"),
            "{upstream}"
        );
        assert!(upstream.contains("Content-Length: 15\r\n"), "{upstream}");
        assert!(upstream.ends_with("\r\n\r\ntoken=xoxb-real"), "{upstream}");
    }

    #[tokio::test]
    async fn mitm_body_field_leaves_a_json_body_alone() {
        let (upstream, _response, _audits) = run_mitm_harness(
            vec![slack_injection(vec![])],
            b"POST /api/chat.postMessage HTTP/1.1\r\nHost: test.example.com\r\n\
              Content-Type: application/json\r\nContent-Length: 31\r\n\r\n\
              {\"token\":\"__lens_cred:slack__\"}",
            true,
        )
        .await;

        assert!(
            upstream.contains("Authorization: Bearer xoxb-real"),
            "{upstream}"
        );
        assert!(
            upstream.ends_with("\r\n\r\n{\"token\":\"__lens_cred:slack__\"}"),
            "{upstream}"
        );
    }

    #[tokio::test]
    async fn mitm_body_field_follows_the_path_rules() {
        let (upstream, _response, _audits) = run_mitm_harness(
            vec![slack_injection(vec![
                crate::policy_schema::HttpRequestMatch {
                    method: Some("POST".to_string()),
                    path: Some("/api/chat.postMessage".to_string()),
                },
            ])],
            b"POST /api/other HTTP/1.1\r\nHost: test.example.com\r\n\
              Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 25\r\n\r\n\
              token=__lens_cred:slack__",
            true,
        )
        .await;

        assert!(!upstream.contains("xoxb-real"), "{upstream}");
        assert!(
            upstream.ends_with("\r\n\r\ntoken=__lens_cred:slack__"),
            "{upstream}"
        );
    }

    #[tokio::test]
    async fn mitm_body_field_refuses_a_body_over_the_cap() {
        // The declared length alone refuses it, before a byte of the body is read.
        let head = format!(
            "POST /api/chat.postMessage HTTP/1.1\r\nHost: test.example.com\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\ntoken=",
            crate::body_field::MAX_REWRITTEN_BODY_BYTES + 1
        );
        let (err, response, audits) =
            run_mitm_harness(vec![slack_injection(vec![])], head.leak().as_bytes(), true).await;

        assert!(err.contains("exceeds"), "{err}");
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert_eq!(audits[0]["result"], "failure");
        assert_eq!(audits[0]["metadata"]["body_injection_denied"], true);
    }

    #[tokio::test]
    async fn mitm_body_field_refuses_a_body_it_cannot_read() {
        let (err, response, audits) = run_mitm_harness(
            vec![slack_injection(vec![])],
            b"POST /api/chat.postMessage HTTP/1.1\r\nHost: test.example.com\r\n\
              Content-Type: application/x-www-form-urlencoded\r\nContent-Encoding: gzip\r\n\
              Content-Length: 4\r\n\r\nabcd",
            true,
        )
        .await;

        assert!(err.contains("content-encoding gzip"), "{err}");
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert_eq!(audits[0]["result"], "failure");
        assert_eq!(audits[0]["metadata"]["body_injection_denied"], true);
    }

    /// Drives one request through the MITM with `answers` installed for the
    /// harness host. Returns the head and buffered body the proxy would forward,
    /// or its error when it answered or refused the request itself, together
    /// with what the client read back and the audit events.
    async fn run_token_answer_harness(
        answers: Vec<crate::token_answer::TokenAnswer>,
        request: &'static [u8],
    ) -> (
        Result<(String, Option<Vec<u8>>), String>,
        String,
        Vec<serde_json::Value>,
    ) {
        use tokio::net::TcpListener;

        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();

        let ca = EphemeralCa::new().unwrap();
        let hostname = "test.example.com";
        let (state, mut audit_rx) = crate::proxy::tests::test_state();
        state
            .token_answers
            .write()
            .unwrap()
            .insert(hostname.to_string(), answers);
        let audit_tx_opt = state.audit_tx.lock().unwrap().clone();

        let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();
        let root_store = ca_root_store(&ca);
        let client_handle = tokio::spawn(async move {
            let stream = TcpStream::connect(client_addr).await.unwrap();
            let client_config = rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(client_config));
            let server_name = ServerName::try_from(hostname.to_string()).unwrap();
            let mut tls = connector.connect(server_name, stream).await.unwrap();
            tls.write_all(request).await.unwrap();
            let mut response = Vec::new();
            let _ = tls.read_to_end(&mut response).await;
            String::from_utf8(response).unwrap()
        });

        let (client_stream, _) = client_listener.accept().await.unwrap();
        let actor = crate::peer_process::ActorContext::resolve("10.0.0.5:44000".parse().unwrap());
        let ctx = MitmContext {
            injections: &[],
            http_rules: &[],
            ca: &ca,
            audit_tx: &audit_tx_opt,
            extra_ca_certs: &[],
            placeholder_map: &[],
            state: &state,
            match_host: hostname,
            actor: &actor,
            gate_deferred: false,
        };
        let acceptor = TlsAcceptor::from(build_ephemeral_server_config(&ca, hostname).unwrap());
        let tls_client = acceptor.accept(client_stream).await.unwrap();
        let outcome = match mitm_inject_after_accept(tls_client, hostname, &ctx, true).await {
            Ok((mut tls_client, head, meta)) => {
                tls_client.shutdown().await.ok();
                Ok((head, meta.buffered_body))
            }
            Err(err) => Err(err.to_string()),
        };
        let response = client_handle.await.unwrap();
        let mut audits = Vec::new();
        while let Ok(msg) = audit_rx.try_recv() {
            audits.push(serde_json::from_str(&msg).unwrap());
        }
        (outcome, response, audits)
    }

    /// Drives one request to an undecided destination that holds `answers`, as
    /// the door admits it, and answers a gate question with `decision` when one
    /// is asked. Returns what [`run_token_answer_harness`] does, and whether a
    /// question was asked.
    async fn run_undecided_token_host(
        answers: Vec<crate::token_answer::TokenAnswer>,
        request: &'static [u8],
        decision: crate::protocol::Decision,
        answers_removed_after_the_door: bool,
    ) -> (Result<(String, Option<Vec<u8>>), String>, String, bool) {
        use tokio::net::TcpListener;

        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();

        let ca = EphemeralCa::new().unwrap();
        let hostname = "test.example.com";
        let (state, mut frames) = crate::proxy::tests::test_state();
        state.policy.write().unwrap().default_verdict = crate::policy_schema::Verdict::Ask;
        state
            .token_answers
            .write()
            .unwrap()
            .insert(hostname.to_string(), answers);
        let audit_tx_opt = state.audit_tx.lock().unwrap().clone();

        let asked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let answerer = {
            let state = state.clone();
            let asked = asked.clone();
            tokio::spawn(async move {
                while let Some(frame) = frames.recv().await {
                    let frame: serde_json::Value = serde_json::from_str(&frame).unwrap();
                    if frame["type"] == "request_pending" {
                        asked.store(true, std::sync::atomic::Ordering::SeqCst);
                        let id = frame["id"].as_str().unwrap().to_string();
                        crate::gate::resolve_pending(&state, &id, decision);
                    }
                }
            })
        };

        let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();
        let root_store = ca_root_store(&ca);
        let client_handle = tokio::spawn(async move {
            let stream = TcpStream::connect(client_addr).await.unwrap();
            let client_config = rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(client_config));
            let server_name = ServerName::try_from(hostname.to_string()).unwrap();
            let mut tls = connector.connect(server_name, stream).await.unwrap();
            tls.write_all(request).await.unwrap();
            let mut response = Vec::new();
            let _ = tls.read_to_end(&mut response).await;
            String::from_utf8(response).unwrap()
        });

        let (client_stream, _) = client_listener.accept().await.unwrap();
        let actor = crate::peer_process::ActorContext::resolve("10.0.0.5:44000".parse().unwrap());
        let ctx = MitmContext {
            injections: &[],
            http_rules: &[],
            ca: &ca,
            audit_tx: &audit_tx_opt,
            extra_ca_certs: &[],
            placeholder_map: &[],
            state: &state,
            match_host: hostname,
            actor: &actor,
            gate_deferred: true,
        };
        if answers_removed_after_the_door {
            state.token_answers.write().unwrap().clear();
        }
        let acceptor = TlsAcceptor::from(build_ephemeral_server_config(&ca, hostname).unwrap());
        let tls_client = acceptor.accept(client_stream).await.unwrap();
        let outcome = match mitm_inject_after_accept(tls_client, hostname, &ctx, true).await {
            Ok((mut tls_client, head, meta)) => {
                tls_client.shutdown().await.ok();
                Ok((head, meta.buffered_body))
            }
            Err(err) => Err(err.to_string()),
        };
        let response = client_handle.await.unwrap();
        answerer.abort();
        (
            outcome,
            response,
            asked.load(std::sync::atomic::Ordering::SeqCst),
        )
    }

    const OTHER_REQUEST: &[u8] =
        b"GET /userinfo HTTP/1.1\r\nHost: test.example.com\r\nContent-Length: 0\r\n\r\n";

    #[tokio::test]
    async fn an_answered_token_request_to_an_undecided_host_asks_nothing() {
        let (outcome, response, asked) = run_undecided_token_host(
            vec![refresh_answer("placeholder-token")],
            HELD_REFRESH,
            crate::protocol::Decision::DenyOnce,
            false,
        )
        .await;

        assert!(outcome.is_err(), "answered, so never forwarded");
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(
            !asked,
            "a request that never leaves the proxy raises no card"
        );
    }

    #[tokio::test]
    async fn any_other_request_to_an_undecided_token_host_waits_for_the_developer() {
        let (outcome, _response, asked) = run_undecided_token_host(
            vec![refresh_answer("placeholder-token")],
            OTHER_REQUEST,
            crate::protocol::Decision::AllowOnce,
            false,
        )
        .await;
        assert!(asked, "the destination is decided before anything leaves");
        let (head, _) = outcome.expect("allowed, so forwarded");
        assert!(head.starts_with("GET /userinfo HTTP/1.1\r\n"), "{head}");

        let (outcome, response, asked) = run_undecided_token_host(
            vec![refresh_answer("placeholder-token")],
            OTHER_REQUEST,
            crate::protocol::Decision::DenyOnce,
            false,
        )
        .await;
        assert!(asked);
        assert!(outcome.is_err(), "denied, so never forwarded");
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert!(
            response.contains("X-Sandbox-Blocked: ask-declined\r\n"),
            "declined as the door declines it, not as a rule's deny: {response}"
        );
    }

    #[tokio::test]
    async fn a_request_the_door_deferred_is_asked_about_after_its_token_answer_is_withdrawn() {
        // The door admitted the host without asking; a policy frame that removes the
        // answer before the request arrives must not let the request leave unasked.
        let (outcome, response, asked) = run_undecided_token_host(
            vec![refresh_answer("placeholder-token")],
            OTHER_REQUEST,
            crate::protocol::Decision::DenyOnce,
            true,
        )
        .await;
        assert!(asked, "the door's question is still asked");
        assert!(outcome.is_err(), "denied, so never forwarded");
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    }

    fn token_answer(scope: &str) -> crate::token_answer::TokenAnswer {
        crate::token_answer::TokenAnswer::client_credentials(
            "some-credential",
            "/oauth2/token",
            "client-1",
            scope,
            "placeholder-token",
            3600,
        )
        .unwrap()
    }

    /// What a simulated host does with the `credential_pending` a held token
    /// request raises.
    enum HeldTokenHost {
        /// Arm the answer, as a follow-up policy frame would, then allow.
        ArmAndAllow,
        AllowWithoutArming,
        Deny,
    }

    const HELD_REFRESH: &[u8] = b"POST /oauth2/token HTTP/1.1\r\nHost: test.example.com\r\n\
        Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 58\r\n\r\n\
        grant_type=refresh_token&refresh_token=placeholder-refresh";

    fn refresh_answer(access_token: &str) -> crate::token_answer::TokenAnswer {
        crate::token_answer::TokenAnswer::refresh_token(
            "some-credential",
            "/oauth2/token",
            "placeholder-refresh",
            access_token,
            3600,
        )
        .unwrap()
    }

    /// Drives a refresh request to an unarmed answer through the MITM while a
    /// host task answers the credential gate. Returns whether the MITM
    /// forwarded, what the client read, and every event the host saw.
    async fn run_held_token_harness(host: HeldTokenHost) -> (bool, String, Vec<serde_json::Value>) {
        run_held_token_harness_with(
            host,
            refresh_answer(""),
            refresh_answer("placeholder-token"),
            HELD_REFRESH,
        )
        .await
    }

    async fn run_held_token_harness_with(
        host: HeldTokenHost,
        unarmed: crate::token_answer::TokenAnswer,
        armed: crate::token_answer::TokenAnswer,
        request: &'static [u8],
    ) -> (bool, String, Vec<serde_json::Value>) {
        use tokio::net::TcpListener;

        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();

        let ca = EphemeralCa::new().unwrap();
        let hostname = "test.example.com";
        let (state, mut audit_rx) = crate::proxy::tests::test_state();
        state
            .token_answers
            .write()
            .unwrap()
            .insert(hostname.to_string(), vec![unarmed]);
        state.decision_timeout_override(Duration::from_secs(1));

        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let host_state = state.clone();
        let host_events = events.clone();
        let host_handle = tokio::spawn(async move {
            let mut host = Some(host);
            let mut armed = Some(armed);
            while let Some(raw) = audit_rx.recv().await {
                let event: serde_json::Value = serde_json::from_str(&raw).unwrap();
                host_events.lock().unwrap().push(event.clone());
                if event["type"] != "credential_pending" {
                    continue;
                }
                let Some(host) = host.take() else { continue };
                let id = event["id"].as_str().unwrap().to_string();
                let decision = match host {
                    HeldTokenHost::ArmAndAllow => {
                        host_state.token_answers.write().unwrap().insert(
                            "test.example.com".to_string(),
                            armed.take().into_iter().collect(),
                        );
                        crate::protocol::CredentialDecisionKind::Allow
                    }
                    HeldTokenHost::AllowWithoutArming => {
                        crate::protocol::CredentialDecisionKind::Allow
                    }
                    HeldTokenHost::Deny => crate::protocol::CredentialDecisionKind::Deny,
                };
                crate::gate::resolve_credential_pending(&host_state, &id, decision);
            }
        });

        let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();
        let root_store = ca_root_store(&ca);
        let client_handle = tokio::spawn(async move {
            let stream = TcpStream::connect(client_addr).await.unwrap();
            let client_config = rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(client_config));
            let server_name = ServerName::try_from(hostname.to_string()).unwrap();
            let mut tls = connector.connect(server_name, stream).await.unwrap();
            tls.write_all(request).await.unwrap();
            let mut response = Vec::new();
            let _ = tls.read_to_end(&mut response).await;
            String::from_utf8(response).unwrap()
        });

        let (client_stream, _) = client_listener.accept().await.unwrap();
        let forwarded = {
            let audit_tx = state.audit_tx.lock().unwrap().clone();
            let actor =
                crate::peer_process::ActorContext::resolve("10.0.0.5:44000".parse().unwrap());
            let ctx = MitmContext {
                injections: &[],
                http_rules: &[],
                ca: &ca,
                audit_tx: &audit_tx,
                extra_ca_certs: &[],
                placeholder_map: &[],
                state: &state,
                match_host: hostname,
                actor: &actor,
                gate_deferred: false,
            };
            let acceptor = TlsAcceptor::from(build_ephemeral_server_config(&ca, hostname).unwrap());
            let tls_client = acceptor.accept(client_stream).await.unwrap();
            match mitm_inject_after_accept(tls_client, hostname, &ctx, true).await {
                Ok((mut tls_client, _, _)) => {
                    tls_client.shutdown().await.ok();
                    true
                }
                Err(_) => false,
            }
        };
        let response = client_handle.await.unwrap();
        *state.audit_tx.lock().unwrap() = None;
        drop(state);
        host_handle.await.unwrap();
        let events = events.lock().unwrap().clone();
        (forwarded, response, events)
    }

    #[tokio::test]
    async fn mitm_holds_a_request_to_an_unarmed_answer_and_answers_once_armed() {
        let (forwarded, response, events) =
            run_held_token_harness(HeldTokenHost::ArmAndAllow).await;

        assert!(!forwarded, "the request must not be forwarded");
        let pending: Vec<_> = events
            .iter()
            .filter(|e| e["type"] == "credential_pending")
            .collect();
        assert_eq!(pending.len(), 1, "{events:?}");
        assert_eq!(pending[0]["credentialId"], "some-credential");
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        let json: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(json["access_token"], "placeholder-token");
        assert_eq!(json["refresh_token"], "placeholder-refresh");
    }

    /// A client whose token endpoint takes JSON sends the same refresh as one JSON object.
    const HELD_JSON_REFRESH: &[u8] = b"POST /oauth2/token HTTP/1.1\r\nHost: test.example.com\r\n\
        Content-Type: application/json\r\nContent-Length: 103\r\n\r\n\
        {\"grant_type\":\"refresh_token\",\"refresh_token\":\"placeholder-refresh\",\"client_id\":\"shared-public-client\"}";

    #[tokio::test]
    async fn mitm_answers_a_json_refresh_as_it_answers_a_form_one() {
        let (forwarded, response, _) = run_held_token_harness_with(
            HeldTokenHost::ArmAndAllow,
            refresh_answer(""),
            refresh_answer("placeholder-token"),
            HELD_JSON_REFRESH,
        )
        .await;

        assert!(!forwarded, "the request must not be forwarded");
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        let json: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(json["access_token"], "placeholder-token");
        assert_eq!(json["refresh_token"], "placeholder-refresh");
    }

    #[tokio::test]
    async fn mitm_answers_a_held_request_for_another_scope_with_invalid_scope_once_armed() {
        let answer = |access_token: &str| {
            crate::token_answer::TokenAnswer::client_credentials(
                "some-credential",
                "/oauth2/token",
                "client-1",
                "api.default",
                access_token,
                3600,
            )
            .unwrap()
        };
        let (forwarded, response, _) = run_held_token_harness_with(
            HeldTokenHost::ArmAndAllow,
            answer(""),
            answer("placeholder-token"),
            b"POST /oauth2/token HTTP/1.1\r\nHost: test.example.com\r\n\
              Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 66\r\n\r\n\
              grant_type=client_credentials&client_id=client-1&scope=other.scope",
        )
        .await;

        assert!(!forwarded);
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{response}"
        );
    }

    #[tokio::test]
    async fn mitm_refuses_a_held_token_request_the_developer_denies() {
        let (forwarded, response, _) = run_held_token_harness(HeldTokenHost::Deny).await;

        assert!(!forwarded);
        assert_eq!(
            crate::blocked::tests::parse(&response).1,
            Some("credential-gate"),
            "{response}"
        );
    }

    #[tokio::test]
    async fn mitm_refuses_a_held_token_request_the_policy_never_armed() {
        let (forwarded, response, events) =
            run_held_token_harness(HeldTokenHost::AllowWithoutArming).await;

        assert!(!forwarded);
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        let denied = events
            .iter()
            .find(|e| e["type"] == "audit_event" && e["result"] == "failure")
            .expect("a failure audit event");
        assert_eq!(denied["metadata"]["reason"], "policy-frame-missing");
    }

    #[tokio::test]
    async fn mitm_answers_a_client_credentials_request_without_forwarding_it() {
        let (outcome, response, audits) = run_token_answer_harness(
            vec![token_answer("api.default")],
            b"POST /oauth2/token HTTP/1.1\r\nHost: test.example.com\r\n\
              Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 96\r\n\r\n\
              grant_type=client_credentials&client_id=client-1&client_secret=__lens_cred:x__&scope=api.default",
        )
        .await;

        assert!(outcome.is_err(), "the request must not be forwarded");
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        assert!(head.contains("Cache-Control: no-store"), "{head}");
        let json: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(json["access_token"], "placeholder-token");
        assert_eq!(json["token_type"], "Bearer");
        assert_eq!(audits[0]["result"], "success");
        assert_eq!(audits[0]["metadata"]["token_answered"], true);
    }

    #[tokio::test]
    async fn mitm_refuses_a_scope_it_holds_no_token_for() {
        let (outcome, response, audits) = run_token_answer_harness(
            vec![token_answer("api.default")],
            b"POST /oauth2/token HTTP/1.1\r\nHost: test.example.com\r\n\
              Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 66\r\n\r\n\
              grant_type=client_credentials&client_id=client-1&scope=other.scope",
        )
        .await;

        assert!(outcome.is_err(), "the request must not be forwarded");
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{response}"
        );
        assert!(
            response.contains(r#""error":"invalid_scope""#),
            "{response}"
        );
        assert_eq!(audits[0]["result"], "failure");
        assert_eq!(audits[0]["status_code"], 400);
    }

    #[tokio::test]
    async fn mitm_forwards_a_token_request_for_another_client_with_its_body() {
        let (outcome, _response, _audits) = run_token_answer_harness(
            vec![token_answer("api.default")],
            b"POST /oauth2/token HTTP/1.1\r\nHost: test.example.com\r\n\
              Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 66\r\n\r\n\
              grant_type=client_credentials&client_id=client-2&scope=api.default",
        )
        .await;

        let (head, body) = outcome.expect("forwarded");
        assert!(
            head.starts_with("POST /oauth2/token HTTP/1.1\r\n"),
            "{head}"
        );
        assert_eq!(
            body.as_deref(),
            Some(&b"grant_type=client_credentials&client_id=client-2&scope=api.default"[..])
        );
    }

    #[tokio::test]
    async fn mitm_reads_no_body_on_a_path_with_no_token_answer() {
        let (outcome, _response, _audits) = run_token_answer_harness(
            vec![token_answer("api.default")],
            b"POST /v1/items HTTP/1.1\r\nHost: test.example.com\r\n\
              Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\na=1",
        )
        .await;

        let (head, body) = outcome.expect("forwarded");
        assert!(head.starts_with("POST /v1/items HTTP/1.1\r\n"), "{head}");
        assert_eq!(body, None, "the relay streams a body no answer needed");
    }

    #[tokio::test]
    async fn mitm_forwards_a_post_to_the_token_path_that_is_neither_a_form_nor_json_unread() {
        // A body the answer could never apply to is not read, so framing the
        // inspection refuses, and a size past its cap, pass as they came.
        let (outcome, _response, _audits) = run_token_answer_harness(
            vec![token_answer("api.default")],
            b"POST /oauth2/token HTTP/1.1\r\nHost: test.example.com\r\n\
              Content-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc",
        )
        .await;

        let (head, body) = outcome.expect("forwarded");
        assert!(
            head.starts_with("POST /oauth2/token HTTP/1.1\r\n"),
            "{head}"
        );
        assert_eq!(body, None, "the relay streams a body no answer needed");
    }

    #[tokio::test]
    async fn mitm_refuses_a_token_request_it_cannot_read_whether_form_or_json() {
        // Either body may carry the placeholder an answer covers; one the proxy
        // cannot inspect is refused rather than sent upstream with it.
        for request in [
            &b"POST /oauth2/token HTTP/1.1\r\nHost: test.example.com\r\n\
               Content-Type: application/x-www-form-urlencoded\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc"[..],
            b"POST /oauth2/token HTTP/1.1\r\nHost: test.example.com\r\n\
               Content-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc",
        ] {
            let (outcome, response, _audits) =
                run_token_answer_harness(vec![token_answer("api.default")], request).await;
            assert!(outcome.is_err(), "the request must not be forwarded");
            assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        }
    }

    #[tokio::test]
    async fn mitm_http_rules_allow_matching_request() {
        let rules = vec![HttpRule {
            method: Some("GET".to_string()),
            path: Some("/api/v1/*".to_string()),
            graphql: None,
            mcp: None,
            ..Default::default()
        }];
        let (_headers, response, audits) = run_mitm_harness_with_rules(
            vec![],
            rules,
            b"GET /api/v1/download HTTP/1.1\r\nHost: test.example.com\r\n\r\n",
            true,
        )
        .await;

        assert!(response.contains("200 OK"), "expected 200, got: {response}");
        assert_eq!(audits[0]["result"], "success");
    }

    #[tokio::test]
    async fn mitm_http_rules_deny_non_matching_request() {
        let rules = vec![HttpRule {
            method: Some("GET".to_string()),
            path: Some("/api/v1/*".to_string()),
            graphql: None,
            mcp: None,
            ..Default::default()
        }];
        let (_err, response, audits) = run_mitm_harness_with_rules(
            vec![],
            rules,
            b"POST /api/v1/upload HTTP/1.1\r\nHost: test.example.com\r\n\r\n",
            true,
        )
        .await;

        crate::blocked::tests::assert_blocked(
            &response,
            crate::blocked::BlockReason::PolicyDeny,
            "Blocked by sandbox egress policy: POST test.example.com/api/v1/upload (reason: policy-deny). \
             This is not a response from test.example.com.",
        );
        assert_eq!(audits[0]["result"], "failure");
        assert_eq!(audits[0]["status_code"], 403);
        assert_eq!(audits[0]["metadata"]["http_rule_denied"], true);
        assert_eq!(audits[0]["method"], "POST");
        assert_eq!(audits[0]["host"], "test.example.com");
        assert_eq!(audits[0]["path"], "/api/v1/upload");
    }

    #[tokio::test]
    async fn mitm_http_rules_deny_path_traversal() {
        // Rule allows /api/** only — path traversal via /../ must not escape
        let rules = vec![HttpRule {
            method: None,
            path: Some("/api/**".to_string()),
            graphql: None,
            mcp: None,
            ..Default::default()
        }];
        let (_err, response, audits) = run_mitm_harness_with_rules(
            vec![],
            rules,
            b"GET /api/v1/../../admin/secret HTTP/1.1\r\nHost: test.example.com\r\n\r\n",
            true,
        )
        .await;

        assert!(
            response.contains("403 Forbidden"),
            "path traversal should be denied after normalization, got: {response}"
        );
        assert_eq!(audits[0]["result"], "failure");
    }

    #[tokio::test]
    async fn mitm_refuses_an_ambiguous_path_on_a_route_without_rules() {
        let (_err, response, audits) = run_mitm_harness_with_rules(
            vec![],
            vec![],
            b"GET /llm/a%2fb%2fc/../../admin HTTP/1.1\r\nHost: test.example.com\r\n\r\n",
            true,
        )
        .await;

        assert!(response.contains("403 Forbidden"), "got: {response}");
        assert!(
            response.contains("X-Sandbox-Blocked: ambiguous-target"),
            "got: {response}"
        );
        assert!(
            response.contains("/llm/a%2fb%2fc/../../admin"),
            "got: {response}"
        );
        assert_eq!(audits[0]["metadata"]["ambiguous_path"], true);
    }

    #[tokio::test]
    async fn mitm_refuses_an_empty_line_before_the_request_line() {
        let (_err, response, audits) = run_mitm_harness_with_rules(
            vec![],
            vec![],
            b"\r\nGET /llm/../admin HTTP/1.1\r\nHost: test.example.com\r\n\r\n",
            true,
        )
        .await;

        assert!(response.contains("403 Forbidden"), "got: {response}");
        assert_eq!(audits[0]["metadata"]["ambiguous_path"], true);
    }

    #[tokio::test]
    async fn mitm_refuses_a_second_request_hidden_behind_bare_line_feeds() {
        let rules = vec![HttpRule {
            method: Some("GET".to_string()),
            path: Some("/public/**".to_string()),
            ..Default::default()
        }];
        let (_err, response, audits) = run_mitm_harness_with_rules(
            vec![],
            rules,
            b"GET /public/x HTTP/1.1\r\nHost: test.example.com\r\nX: a\n\n\
              DELETE /admin HTTP/1.1\r\nHost: test.example.com\r\n\r\n",
            true,
        )
        .await;

        assert!(response.contains("403 Forbidden"), "got: {response}");
        assert!(
            response.contains("X-Sandbox-Blocked: ambiguous-target"),
            "got: {response}"
        );
        assert_eq!(audits[0]["metadata"]["ambiguous_path"], true);
    }

    #[tokio::test]
    async fn mitm_refuses_a_path_a_credential_makes_ambiguous_on_a_route_without_rules() {
        let (_headers, response, audits) = run_mitm_harness_full(
            vec![],
            vec![],
            vec![uri_placeholder("__lens_cred:tg__", "evil/../../admin")],
            b"GET /bot/__lens_cred:tg__/sendMessage HTTP/1.1\r\nHost: api.telegram.org\r\n\r\n",
            false,
        )
        .await;

        assert!(
            response.contains("X-Sandbox-Blocked: ambiguous-target"),
            "got: {response}"
        );
        assert!(!response.contains("evil"), "got: {response}");
        assert!(
            audits
                .iter()
                .any(|a| a["metadata"]["rewritten_path_denied"] == true),
            "{audits:?}"
        );
    }

    #[tokio::test]
    async fn mitm_http_rules_ignore_query_string() {
        let rules = vec![HttpRule {
            method: Some("GET".to_string()),
            path: Some("/api/v1/*".to_string()),
            graphql: None,
            mcp: None,
            ..Default::default()
        }];
        let (_headers, response, audits) = run_mitm_harness_with_rules(
            vec![],
            rules,
            b"GET /api/v1/download?format=zip HTTP/1.1\r\nHost: test.example.com\r\n\r\n",
            true,
        )
        .await;

        assert!(
            response.contains("200 OK"),
            "query string should be stripped before matching, got: {response}"
        );
        assert_eq!(audits[0]["result"], "success");
    }

    #[tokio::test]
    async fn mitm_http_rules_with_credentials() {
        let rules = vec![HttpRule {
            method: Some("GET".to_string()),
            path: None,
            graphql: None,
            mcp: None,
            ..Default::default()
        }];
        let (headers, response, _audits) = run_mitm_harness_with_rules(
            vec![CredentialInjection {
                credential_id: "some-credential".into(),
                placeholder: None,
                header: "Authorization".to_string(),
                value: "Bearer my-token".to_string(),
                body: None,
                rules: vec![],
            }],
            rules,
            b"GET /anything HTTP/1.1\r\nHost: test.example.com\r\n\r\n",
            true,
        )
        .await;

        assert!(response.contains("200 OK"), "expected 200, got: {response}");
        assert!(
            headers.contains("Authorization: Bearer my-token"),
            "credentials should be injected: {headers}"
        );
    }

    #[tokio::test]
    async fn mitm_placeholder_rewrites_uri() {
        let (headers, response, _audits) = run_mitm_harness_with_placeholders(
            vec![],
            vec![uri_placeholder("__lens_cred:telegram-bot-token__", "123456:ABC-DEF")],
            b"GET /bot__lens_cred:telegram-bot-token__/sendMessage HTTP/1.1\r\nHost: api.telegram.org\r\n\r\n",
            false,
        )
        .await;

        assert!(
            headers.contains("GET /bot123456:ABC-DEF/sendMessage HTTP/1.1"),
            "placeholder should be rewritten in URI: {headers}"
        );
        assert!(
            !headers.contains("__lens_cred:"),
            "placeholder pattern should not reach upstream: {headers}"
        );
        assert!(response.contains("200 OK"), "expected 200, got: {response}");
    }

    #[tokio::test]
    async fn mitm_placeholder_no_rewrite_when_absent() {
        let (headers, response, _audits) = run_mitm_harness_with_placeholders(
            vec![],
            vec![uri_placeholder(
                "__lens_cred:telegram-bot-token__",
                "123456:ABC-DEF",
            )],
            b"GET /api/v1/chat HTTP/1.1\r\nHost: api.openai.com\r\n\r\n",
            false,
        )
        .await;

        assert!(
            headers.contains("GET /api/v1/chat HTTP/1.1"),
            "URI without placeholder should pass through unchanged: {headers}"
        );
        assert!(
            !headers.contains("123456:ABC-DEF"),
            "real credential should not appear when placeholder is absent: {headers}"
        );
        assert!(response.contains("200 OK"), "expected 200, got: {response}");
    }

    #[tokio::test]
    async fn mitm_placeholder_does_not_rewrite_headers() {
        // Placeholders in header values must pass through untouched.
        // uriPlaceholder is scoped to the request line; rewriting header
        // values would leak real credentials to arbitrary headers the agent
        // happens to set.
        let (headers, response, _audits) = run_mitm_harness_with_placeholders(
            vec![],
            vec![uri_placeholder("__lens_cred:telegram-bot-token__", "123456:ABC-DEF")],
            b"GET /api/v1/chat HTTP/1.1\r\nHost: api.example.com\r\nX-Echo: __lens_cred:telegram-bot-token__\r\n\r\n",
            false,
        )
        .await;

        assert!(
            headers.contains("X-Echo: __lens_cred:telegram-bot-token__"),
            "placeholder in header value should NOT be rewritten: {headers}"
        );
        assert!(
            !headers.contains("123456:ABC-DEF"),
            "real credential must not leak into headers: {headers}"
        );
        assert!(response.contains("200 OK"), "expected 200, got: {response}");
    }

    #[tokio::test]
    async fn mitm_placeholder_rewrites_uri_but_not_headers_when_both_present() {
        // When the placeholder appears in both the URI and a header value,
        // only the URI occurrence gets rewritten.
        let (headers, response, _audits) = run_mitm_harness_with_placeholders(
            vec![],
            vec![uri_placeholder("__lens_cred:telegram-bot-token__", "123456:ABC-DEF")],
            b"GET /bot__lens_cred:telegram-bot-token__/sendMessage HTTP/1.1\r\nHost: api.telegram.org\r\nX-Echo: __lens_cred:telegram-bot-token__\r\n\r\n",
            false,
        )
        .await;

        assert!(
            headers.contains("GET /bot123456:ABC-DEF/sendMessage HTTP/1.1"),
            "URI placeholder should be rewritten: {headers}"
        );
        assert!(
            headers.contains("X-Echo: __lens_cred:telegram-bot-token__"),
            "header placeholder must NOT be rewritten: {headers}"
        );
        assert!(response.contains("200 OK"), "expected 200, got: {response}");
    }

    #[tokio::test]
    async fn mitm_empty_placeholder_map_no_rewrite() {
        let (headers, response, _audits) = run_mitm_harness_with_placeholders(
            vec![],
            vec![],
            b"GET /bot__lens_cred:fake__/test HTTP/1.1\r\nHost: example.com\r\n\r\n",
            false,
        )
        .await;

        assert!(
            headers.contains("__lens_cred:fake__"),
            "with empty placeholder_map, no rewriting should occur: {headers}"
        );
        assert!(response.contains("200 OK"), "expected 200, got: {response}");
    }

    // --- Post-rewrite HTTP rule re-validation tests ---
    // These prove that if a credential value produces a different normalized
    // path than the placeholder, HTTP rules are re-checked against the
    // rewritten URI to prevent policy bypass.

    #[tokio::test]
    async fn mitm_placeholder_rewrite_passes_revalidation_with_normal_credential() {
        // Rule allows /bot/*/sendMessage. Normal credential stays within the
        // allowed path — should pass both pre- and post-rewrite checks.
        let rules = vec![HttpRule {
            method: Some("GET".into()),
            path: Some("/bot/*/sendMessage".into()),
            graphql: None,
            mcp: None,
            ..Default::default()
        }];
        let placeholders = vec![uri_placeholder("__lens_cred:tg__", "123456:ABC-DEF")];
        let (headers, response, _audits) = run_mitm_harness_full(
            vec![],
            rules,
            placeholders,
            b"GET /bot/__lens_cred:tg__/sendMessage HTTP/1.1\r\nHost: api.telegram.org\r\n\r\n",
            false,
        )
        .await;

        assert!(
            headers.contains("GET /bot/123456:ABC-DEF/sendMessage HTTP/1.1"),
            "rewritten path should reach upstream: {headers}"
        );
        assert!(response.contains("200 OK"), "expected 200, got: {response}");
    }

    #[tokio::test]
    async fn mitm_placeholder_rewrite_denied_when_credential_causes_path_traversal() {
        // Rule allows /bot/*/sendMessage. Credential value contains /../
        // which, after normalization, produces a path that no longer matches
        // the rule — the post-rewrite re-validation must deny this.
        let rules = vec![HttpRule {
            method: Some("GET".into()),
            path: Some("/bot/*/sendMessage".into()),
            graphql: None,
            mcp: None,
            ..Default::default()
        }];
        let placeholders = vec![uri_placeholder("__lens_cred:tg__", "evil/../../admin")];
        let (_headers, _response, audits) = run_mitm_harness_full(
            vec![],
            rules,
            placeholders,
            b"GET /bot/__lens_cred:tg__/sendMessage HTTP/1.1\r\nHost: api.telegram.org\r\n\r\n",
            false,
        )
        .await;

        // The request should be denied — check audit trail for a 403
        let denied = audits
            .iter()
            .find(|a| a["status_code"] == 403 && a["metadata"]["rewritten_path_denied"] == true);
        assert!(
            denied.is_some(),
            "rewritten path with traversal should be denied by re-validation: {audits:?}"
        );
        let denied = denied.unwrap();
        assert_eq!(denied["method"], "GET");
        assert_eq!(denied["host"], "test.example.com");
        assert_eq!(denied["path"], "/bot/REDACTED/sendMessage");
    }

    #[test]
    fn inject_response_connection_close_replaces_keep_alive() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: 5\r\n\r\n";
        let result = inject_response_connection_close(response);
        let s = String::from_utf8(result).unwrap();
        assert!(s.starts_with("HTTP/1.1 200 OK\r\n"), "{s}");
        assert!(s.contains("Connection: close\r\n"), "{s}");
        assert!(!s.to_ascii_lowercase().contains("keep-alive"), "{s}");
        assert!(s.contains("Content-Type: application/json\r\n"), "{s}");
        assert!(s.contains("Content-Length: 5\r\n"), "{s}");
        assert!(s.ends_with("\r\n\r\n"), "{s}");
    }

    #[test]
    fn inject_response_connection_close_adds_when_missing() {
        let response = b"HTTP/1.1 204 No Content\r\nDate: Mon, 01 Jan 2024 00:00:00 GMT\r\n\r\n";
        let result = inject_response_connection_close(response);
        let s = String::from_utf8(result).unwrap();
        assert!(s.starts_with("HTTP/1.1 204 No Content\r\n"), "{s}");
        assert!(s.contains("Connection: close\r\n"), "{s}");
        assert!(s.ends_with("\r\n\r\n"), "{s}");
    }

    #[test]
    fn inject_response_connection_close_case_insensitive_header_match() {
        let response = b"HTTP/1.1 200 OK\r\ncOnNeCtIoN: Keep-Alive\r\n\r\n";
        let result = inject_response_connection_close(response);
        let s = String::from_utf8(result).unwrap();
        assert!(s.contains("Connection: close\r\n"), "{s}");
        // The original mixed-case Connection line must be gone
        assert!(!s.contains("cOnNeCtIoN"), "{s}");
        assert!(!s.to_ascii_lowercase().contains("keep-alive"), "{s}");
    }

    #[test]
    fn an_intercepted_response_cannot_claim_the_sandbox_blocked_it() {
        let response = b"HTTP/1.1 403 Forbidden\r\nx-sandbox-blocked: policy-deny\r\n\
                         PROXY-STATUS: sandbox\r\nProxy-Status : sandbox\r\n\
                         X-Sandbox-Blocked-Other: kept\r\nProxy-Status-Like: kept\r\n\r\n";
        let s = String::from_utf8(inject_response_connection_close(response)).unwrap();
        assert_eq!(
            s,
            "HTTP/1.1 403 Forbidden\r\nX-Sandbox-Blocked-Other: kept\r\n\
             Proxy-Status-Like: kept\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn inject_response_connection_close_preserves_status_line_with_reason() {
        let response = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 60\r\n\r\n";
        let result = inject_response_connection_close(response);
        let s = String::from_utf8(result).unwrap();
        assert!(s.starts_with("HTTP/1.1 503 Service Unavailable\r\n"), "{s}");
        assert!(s.contains("Retry-After: 60\r\n"), "{s}");
        assert!(s.contains("Connection: close\r\n"), "{s}");
    }

    #[test]
    fn is_upgrade_request_detects_websocket() {
        let req =
            "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        assert!(is_upgrade_request(req));
    }

    #[test]
    fn is_upgrade_request_case_insensitive() {
        let req = "GET /ws HTTP/1.1\r\nConnection: keep-alive, UPGRADE\r\n\r\n";
        assert!(is_upgrade_request(req));
    }

    #[test]
    fn is_upgrade_request_false_for_normal_request() {
        let req = "GET /api HTTP/1.1\r\nHost: api.example.com\r\nAccept: */*\r\nConnection: close\r\n\r\n";
        assert!(!is_upgrade_request(req));
    }

    #[test]
    fn parse_status_code_extracts_code() {
        assert_eq!(parse_status_code(b"HTTP/1.1 200 OK\r\n\r\n"), Some(200));
        assert_eq!(
            parse_status_code(b"HTTP/1.1 100 Continue\r\n\r\n"),
            Some(100)
        );
        assert_eq!(
            parse_status_code(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 60\r\n\r\n"),
            Some(503),
        );
    }

    #[test]
    fn parse_status_code_handles_malformed_input() {
        assert_eq!(parse_status_code(b""), None);
        assert_eq!(parse_status_code(b"garbage"), None);
        assert_eq!(parse_status_code(b"HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    fn inject_response_connection_close_preserves_non_utf8_bytes() {
        // Construct a Set-Cookie header value with raw 0x80–0xFF bytes that
        // are NOT valid UTF-8. The previous String::from_utf8_lossy path
        // would have replaced these with U+FFFD; the byte-level path must
        // preserve them unchanged.
        let mut response: Vec<u8> = Vec::new();
        response.extend_from_slice(b"HTTP/1.1 200 OK\r\nSet-Cookie: token=");
        response.extend_from_slice(&[0x80, 0xFE, 0xC3, 0x28]); // intentionally invalid UTF-8
        response.extend_from_slice(b"\r\nConnection: keep-alive\r\n\r\n");

        let result = inject_response_connection_close(&response);

        // Connection: close must be present, keep-alive gone.
        assert!(
            result
                .windows(b"Connection: close".len())
                .any(|w| w.eq_ignore_ascii_case(b"Connection: close"))
        );
        assert!(
            !result
                .windows(b"keep-alive".len())
                .any(|w| w.eq_ignore_ascii_case(b"keep-alive"))
        );
        // The raw bytes must round-trip exactly.
        assert!(
            result.windows(4).any(|w| w == [0x80, 0xFE, 0xC3, 0x28]),
            "non-UTF-8 cookie bytes were mutated: {result:?}"
        );
    }

    #[tokio::test]
    async fn forward_response_rewrites_keep_alive() {
        use tokio::io::AsyncWriteExt;

        let (mut client_outer, mut client_inner) = tokio::io::duplex(8192);
        let (mut upstream_outer, mut upstream_inner) = tokio::io::duplex(8192);

        let task = tokio::spawn(async move {
            forward_response(
                &mut client_inner,
                &mut upstream_inner,
                &relay_meta(BodyFraming::None),
            )
            .await
        });

        // Upstream returns a keep-alive response with body.
        upstream_outer
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: 13\r\n\r\n{\"ok\":true}\n",
            )
            .await
            .unwrap();
        // Drop upstream end so the body copy stage sees EOF.
        drop(upstream_outer);

        let mut forwarded = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut client_outer, &mut forwarded)
            .await
            .unwrap();

        let s = String::from_utf8(forwarded).unwrap();
        assert!(s.starts_with("HTTP/1.1 200 OK\r\n"), "{s}");
        assert!(s.contains("Connection: close\r\n"), "{s}");
        assert!(!s.to_ascii_lowercase().contains("keep-alive"), "{s}");
        assert!(s.contains("Content-Type: application/json\r\n"), "{s}");
        assert!(s.contains("Content-Length: 13\r\n"), "{s}");
        assert!(s.ends_with("{\"ok\":true}\n"), "{s}");

        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn forward_response_passes_through_1xx_then_rewrites_final() {
        use tokio::io::AsyncWriteExt;

        let (mut client_outer, mut client_inner) = tokio::io::duplex(8192);
        let (mut upstream_outer, mut upstream_inner) = tokio::io::duplex(8192);

        let task = tokio::spawn(async move {
            forward_response(
                &mut client_inner,
                &mut upstream_inner,
                &relay_meta(BodyFraming::None),
            )
            .await
        });

        // Upstream sends 100 Continue, then 103 Early Hints, then the final 200.
        upstream_outer
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .unwrap();
        upstream_outer
            .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n")
            .await
            .unwrap();
        upstream_outer
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        drop(upstream_outer);

        let mut forwarded = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut client_outer, &mut forwarded)
            .await
            .unwrap();
        let s = String::from_utf8(forwarded).unwrap();

        // 1xx interim responses are forwarded verbatim — no Connection: close.
        assert!(s.starts_with("HTTP/1.1 100 Continue\r\n\r\n"), "{s}");
        assert!(s.contains("HTTP/1.1 103 Early Hints\r\n"), "{s}");
        assert!(s.contains("Link: </style.css>; rel=preload\r\n"), "{s}");
        // Final 200 response gets Connection: close injected and body forwarded.
        let final_idx = s.find("HTTP/1.1 200 OK").expect("final response");
        let tail = &s[final_idx..];
        assert!(tail.contains("Connection: close\r\n"), "{tail}");
        assert!(tail.ends_with("ok"), "{tail}");

        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn an_interim_response_cannot_claim_the_sandbox_blocked_it() {
        use tokio::io::AsyncWriteExt;

        let (mut client_outer, mut client_inner) = tokio::io::duplex(8192);
        let (mut upstream_outer, mut upstream_inner) = tokio::io::duplex(8192);
        let task = tokio::spawn(async move {
            forward_response(
                &mut client_inner,
                &mut upstream_inner,
                &relay_meta(BodyFraming::None),
            )
            .await
        });

        upstream_outer
            .write_all(
                b"HTTP/1.1 103 Early Hints\r\nx-sandbox-blocked: policy-deny\r\n\
                  Link: </style.css>; rel=preload\r\nproxy-status: sandbox\r\n\r\n\
                  HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            )
            .await
            .unwrap();
        drop(upstream_outer);

        let mut forwarded = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut client_outer, &mut forwarded)
            .await
            .unwrap();
        let s = String::from_utf8(forwarded).unwrap();
        assert!(
            s.starts_with(
                "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n\
                 HTTP/1.1 200 OK\r\n"
            ),
            "{s}"
        );
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn forward_response_forwards_request_body_to_upstream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut client_outer, mut client_inner) = tokio::io::duplex(8192);
        let (mut upstream_outer, mut upstream_inner) = tokio::io::duplex(8192);

        let body = b"POST body bytes that the upstream should observe verbatim";
        let body_len = body.len() as u64;

        let task = tokio::spawn(async move {
            forward_response(
                &mut client_inner,
                &mut upstream_inner,
                &relay_meta(BodyFraming::Fixed(body_len)),
            )
            .await
        });

        // Client sends a request body. The MITM is supposed to forward it to
        // the upstream concurrently with response handling.
        client_outer.write_all(body).await.unwrap();

        // Read what the upstream actually got — should be exactly `body`.
        let mut received = vec![0u8; body.len()];
        let mut total = 0;
        while total < body.len() {
            let n = upstream_outer.read(&mut received[total..]).await.unwrap();
            if n == 0 {
                break;
            }
            total += n;
        }
        assert_eq!(&received[..total], body);

        // Once upstream has the body, send the response back.
        upstream_outer
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        drop(upstream_outer);

        let mut forwarded = Vec::new();
        client_outer.read_to_end(&mut forwarded).await.unwrap();
        let s = String::from_utf8(forwarded).unwrap();
        assert!(s.contains("Connection: close\r\n"), "{s}");

        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn forward_response_shuts_down_client_after_response() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut client_outer, mut client_inner) = tokio::io::duplex(8192);
        let (mut upstream_outer, mut upstream_inner) = tokio::io::duplex(8192);

        let task = tokio::spawn(async move {
            forward_response(
                &mut client_inner,
                &mut upstream_inner,
                &relay_meta(BodyFraming::None),
            )
            .await
        });

        upstream_outer
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        drop(upstream_outer);

        // After the response is forwarded, the MITM must shut down the
        // client side. read_to_end should observe a clean EOF — without the
        // explicit shutdown, this would hang waiting for more data.
        let mut forwarded = Vec::new();
        client_outer.read_to_end(&mut forwarded).await.unwrap();

        let s = String::from_utf8(forwarded).unwrap();
        assert!(s.starts_with("HTTP/1.1 204 No Content\r\n"), "{s}");
        assert!(s.contains("Connection: close\r\n"), "{s}");

        task.await.unwrap().unwrap();
    }

    // ----------------------------------------------------------------------
    // MCP rules at the door
    // ----------------------------------------------------------------------

    /// A rule permitting read-only MCP tools on `/mcp`.
    fn mcp_read_rule() -> Vec<HttpRule> {
        vec![HttpRule {
            method: Some("POST".to_string()),
            path: Some("/mcp".to_string()),
            graphql: None,
            mcp: Some(crate::policy_schema::McpMatcher {
                method: "tools/call".to_string(),
                tool: Some("read_*".to_string()),
                uri: None,
                arguments: Vec::new(),
            }),
            ..Default::default()
        }]
    }

    fn mcp_request(body: &str, extra_headers: &str) -> Vec<u8> {
        format!(
            "POST /mcp HTTP/1.1\r\nHost: test.example.com\r\nMCP-Protocol-Version: 2026-07-28\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn a_permitted_tool_call_reaches_the_origin_unchanged() {
        let body =
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}}"#;
        let request: &'static [u8] = Box::leak(mcp_request(body, "").into_boxed_slice());
        let (upstream_saw, response, audits) =
            run_mitm_harness_with_rules(vec![], mcp_read_rule(), request, true).await;

        assert!(response.contains("200 OK"), "expected 200, got: {response}");
        assert_eq!(audits[0]["result"], "success");
        // The body policy read must still arrive, byte for byte.
        assert!(upstream_saw.ends_with(body), "{upstream_saw}");
        assert!(
            upstream_saw.contains(&format!("Content-Length: {}", body.len())),
            "{upstream_saw}"
        );
    }

    #[tokio::test]
    async fn a_tool_no_rule_names_is_denied_at_the_door() {
        let body =
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_file"}}"#;
        let request: &'static [u8] = Box::leak(mcp_request(body, "").into_boxed_slice());
        let (_err, response, audits) =
            run_mitm_harness_with_rules(vec![], mcp_read_rule(), request, true).await;

        assert!(
            response.contains("403 Forbidden"),
            "expected 403, got: {response}"
        );
        assert_eq!(audits[0]["result"], "failure");
        assert_eq!(audits[0]["metadata"]["mcp_denied"], true);
    }

    #[tokio::test]
    async fn a_mirrored_header_disagreeing_with_the_body_is_denied_at_the_door() {
        // The header says a permitted tool, the body names another. A component
        // behind this door that routed on the header would run what policy never
        // read.
        let body =
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}}"#;
        let request: &'static [u8] =
            Box::leak(mcp_request(body, "Mcp-Name: write_file\r\n").into_boxed_slice());
        let (_err, response, audits) =
            run_mitm_harness_with_rules(vec![], mcp_read_rule(), request, true).await;

        assert!(
            response.contains("403 Forbidden"),
            "expected 403, got: {response}"
        );
        assert_eq!(audits[0]["metadata"]["mcp_denied"], true);
    }

    #[tokio::test]
    async fn an_mcp_rule_never_grants_an_upgrade() {
        // MCP has no WebSocket, so nothing here can go on judging a raw pipe.
        let request: &'static [u8] = b"GET /mcp HTTP/1.1\r\nHost: test.example.com\r\n\
            Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\r\n";
        let rules = vec![HttpRule {
            method: None,
            path: None,
            graphql: None,
            mcp: Some(crate::policy_schema::McpMatcher {
                method: "*".to_string(),
                tool: None,
                uri: None,
                arguments: Vec::new(),
            }),
            ..Default::default()
        }];
        let (_err, response, audits) =
            run_mitm_harness_with_rules(vec![], rules, request, true).await;

        assert!(
            response.contains("403 Forbidden"),
            "expected 403, got: {response}"
        );
        assert_eq!(audits[0]["metadata"]["upgrade_denied"], true);
    }

    #[tokio::test]
    async fn a_rewritten_path_is_re_judged_against_the_mcp_rules_it_reaches() {
        // A credential in the path moves the request onto a different rule. The
        // body does not change, so the one already read answers for it — against
        // the rules the new path actually reaches, not the old ones.
        let placeholder = "__lens_cred:tok__";
        let rules = vec![
            HttpRule {
                method: Some("POST".to_string()),
                path: Some(format!("/mcp/{placeholder}")),
                graphql: None,
                mcp: Some(crate::policy_schema::McpMatcher {
                    method: "tools/call".to_string(),
                    tool: Some("*".to_string()),
                    uri: None,
                    arguments: Vec::new(),
                }),
                ..Default::default()
            },
            HttpRule {
                method: Some("POST".to_string()),
                path: Some("/mcp/real-token".to_string()),
                graphql: None,
                mcp: Some(crate::policy_schema::McpMatcher {
                    method: "tools/call".to_string(),
                    tool: Some("read_*".to_string()),
                    uri: None,
                    arguments: Vec::new(),
                }),
                ..Default::default()
            },
        ];
        let body = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"write_file"}}"#;
        let request: &[u8] = Box::leak(
            format!(
                "POST /mcp/{placeholder} HTTP/1.1\r\nHost: test.example.com\r\n\
                 MCP-Protocol-Version: 2026-07-28\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
            .into_boxed_slice(),
        );
        let (upstream_saw, response, audits) = run_mitm_harness_full(
            vec![],
            rules,
            vec![uri_placeholder(placeholder, "real-token")],
            request,
            true,
        )
        .await;

        assert!(
            response.contains("403"),
            "the pre-rewrite rule permits any tool, the post-rewrite one does not: {response}"
        );
        assert!(
            !upstream_saw.contains("real-token"),
            "the credential must not reach the origin: {upstream_saw}"
        );
        assert!(
            audits
                .iter()
                .any(|event| event["metadata"]["rewritten_path_denied"] == true),
            "the rewritten path is what must refuse it: {audits:?}"
        );
    }

    #[tokio::test]
    async fn a_rewritten_path_the_mcp_rules_still_cover_reaches_the_origin() {
        // The mirror of the denial above. Without this, an arm that refused every
        // rewritten request would look correct.
        let placeholder = "__lens_cred:tok__";
        let rule = |path: String, tool: &str| HttpRule {
            method: Some("POST".to_string()),
            path: Some(path),
            graphql: None,
            mcp: Some(crate::policy_schema::McpMatcher {
                method: "tools/call".to_string(),
                tool: Some(tool.to_string()),
                uri: None,
                arguments: Vec::new(),
            }),
            ..Default::default()
        };
        let rules = vec![
            rule(format!("/mcp/{placeholder}"), "*"),
            rule("/mcp/real-token".to_string(), "read_*"),
        ];
        let body = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_file"}}"#;
        let request: &[u8] = Box::leak(
            format!(
                "POST /mcp/{placeholder} HTTP/1.1\r\nHost: test.example.com\r\n\
                 MCP-Protocol-Version: 2026-07-28\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
            .into_boxed_slice(),
        );
        let (upstream_saw, response, audits) = run_mitm_harness_full(
            vec![],
            rules,
            vec![uri_placeholder(placeholder, "real-token")],
            request,
            true,
        )
        .await;

        assert!(response.contains("200 OK"), "expected 200, got: {response}");
        assert_eq!(audits[0]["result"], "success");
        assert!(
            upstream_saw.contains("POST /mcp/real-token"),
            "the rewrite must reach the origin: {upstream_saw}"
        );
        assert!(upstream_saw.ends_with(body), "{upstream_saw}");
    }

    #[tokio::test]
    async fn a_rewritten_path_reaching_an_mcp_rule_with_no_body_read_is_denied() {
        // The path before the rewrite reached no body rule, so nothing was read.
        // There is nothing to judge the new path with, and guessing is fail-open.
        let placeholder = "__lens_cred:tok__";
        let rules = vec![
            HttpRule {
                method: Some("POST".to_string()),
                path: Some(format!("/mcp/{placeholder}")),
                graphql: None,
                mcp: None,
                ..Default::default()
            },
            HttpRule {
                method: Some("POST".to_string()),
                path: Some("/mcp/real-token".to_string()),
                graphql: None,
                mcp: Some(crate::policy_schema::McpMatcher {
                    method: "tools/call".to_string(),
                    tool: Some("read_*".to_string()),
                    uri: None,
                    arguments: Vec::new(),
                }),
                ..Default::default()
            },
        ];
        let body = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_file"}}"#;
        let request: &[u8] = Box::leak(
            format!(
                "POST /mcp/{placeholder} HTTP/1.1\r\nHost: test.example.com\r\n\
                 MCP-Protocol-Version: 2026-07-28\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
            .into_boxed_slice(),
        );
        let (_upstream_saw, response, audits) = run_mitm_harness_full(
            vec![],
            rules,
            vec![uri_placeholder(placeholder, "real-token")],
            request,
            true,
        )
        .await;

        assert!(response.contains("403"), "got {response}");
        assert!(
            audits
                .iter()
                .any(|event| event["metadata"]["rewritten_path_denied"] == true),
            "{audits:?}"
        );
    }

    #[tokio::test]
    async fn a_batch_body_is_denied_at_the_door() {
        let body =
            r#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}}]"#;
        let request: &'static [u8] = Box::leak(mcp_request(body, "").into_boxed_slice());
        let (_err, response, _audits) =
            run_mitm_harness_with_rules(vec![], mcp_read_rule(), request, true).await;

        assert!(
            response.contains("403 Forbidden"),
            "expected 403, got: {response}"
        );
    }

    #[tokio::test]
    async fn a_compressed_mcp_body_is_denied_rather_than_relayed_unread() {
        let body = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_file"}}"#;
        let request: &'static [u8] =
            Box::leak(mcp_request(body, "Content-Encoding: gzip\r\n").into_boxed_slice());
        let (_err, response, _audits) =
            run_mitm_harness_with_rules(vec![], mcp_read_rule(), request, true).await;

        assert!(
            response.contains("403 Forbidden"),
            "expected 403, got: {response}"
        );
    }

    // ----------------------------------------------------------------------
    // GraphQL rules at the door
    // ----------------------------------------------------------------------

    /// A rule permitting read-only GraphQL on `/graphql`, as a policy for
    /// `gh pr view` would express it.
    fn graphql_read_rule() -> Vec<HttpRule> {
        vec![HttpRule {
            method: Some("POST".to_string()),
            path: Some("/graphql".to_string()),
            graphql: Some(crate::policy_schema::GraphqlRule::Operation(
                crate::policy_schema::GraphqlMatcher {
                    operation_type: crate::policy_schema::GraphqlOperationTypeMatcher::Query,
                    operation_name: None,
                    fields: vec!["viewer".to_string(), "repository".to_string()],
                    arguments: vec![],
                },
            )),
            mcp: None,
            ..Default::default()
        }]
    }

    fn graphql_request(body: &str) -> Vec<u8> {
        format!(
            "POST /graphql HTTP/1.1\r\nHost: test.example.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn a_permitted_graphql_query_reaches_the_origin_unchanged() {
        let body = r#"{"query":"query Viewer { viewer { login } }"}"#;
        let request: &'static [u8] = Box::leak(graphql_request(body).into_boxed_slice());
        let (upstream_saw, response, audits) =
            run_mitm_harness_with_rules(vec![], graphql_read_rule(), request, true).await;

        assert!(response.contains("200 OK"), "expected 200, got: {response}");
        assert_eq!(audits[0]["result"], "success");
        // The body policy read must still arrive, byte for byte.
        assert!(upstream_saw.ends_with(body), "{upstream_saw}");
        assert!(
            upstream_saw.contains(&format!("Content-Length: {}", body.len())),
            "{upstream_saw}"
        );
    }

    #[tokio::test]
    async fn a_mutation_is_denied_where_only_queries_are_permitted() {
        let body = r#"{"query":"mutation { deleteRepository(id:\"x\") { id } }"}"#;
        let request: &'static [u8] = Box::leak(graphql_request(body).into_boxed_slice());
        let (_err, response, audits) =
            run_mitm_harness_with_rules(vec![], graphql_read_rule(), request, true).await;

        assert!(
            response.contains("403 Forbidden"),
            "expected 403, got: {response}"
        );
        assert_eq!(audits[0]["result"], "failure");
        assert_eq!(audits[0]["status_code"], 403);
        assert_eq!(audits[0]["metadata"]["graphql_denied"], true);
    }

    #[tokio::test]
    async fn a_forbidden_field_beside_a_permitted_one_is_denied() {
        let body = r#"{"query":"{ viewer secrets }"}"#;
        let request: &'static [u8] = Box::leak(graphql_request(body).into_boxed_slice());
        let (_err, response, _audits) =
            run_mitm_harness_with_rules(vec![], graphql_read_rule(), request, true).await;
        assert!(
            response.contains("403 Forbidden"),
            "expected 403, got: {response}"
        );
    }

    /// The rule a GitHub-shaped policy writes: read one owner's repositories,
    /// and nothing else on the endpoint.
    fn graphql_owner_rule() -> Vec<HttpRule> {
        vec![HttpRule {
            method: Some("POST".to_string()),
            path: Some("/graphql".to_string()),
            graphql: Some(crate::policy_schema::GraphqlRule::Operation(
                crate::policy_schema::GraphqlMatcher {
                    operation_type: crate::policy_schema::GraphqlOperationTypeMatcher::Query,
                    operation_name: None,
                    fields: vec!["repository".to_string(), "rateLimit".to_string()],
                    arguments: vec![crate::policy_schema::GraphqlArgumentMatch {
                        field: "repository".to_string(),
                        pointer: "/owner".to_string(),
                        glob: "acme".to_string(),
                    }],
                },
            )),
            mcp: None,
            ..Default::default()
        }]
    }

    #[tokio::test]
    async fn a_query_on_the_permitted_owner_reaches_the_origin_unchanged() {
        let body = r#"{"query":"query($o:String!,$n:String!){ repository(owner: $o, name: $n) { id } }","variables":{"o":"acme","n":"api"}}"#;
        let request: &'static [u8] = Box::leak(graphql_request(body).into_boxed_slice());
        let (upstream_saw, response, audits) =
            run_mitm_harness_with_rules(vec![], graphql_owner_rule(), request, true).await;

        assert!(response.contains("200 OK"), "expected 200, got: {response}");
        assert_eq!(audits[0]["result"], "success");
        // The variables the door resolved to judge the request must still arrive
        // byte for byte: the origin acts on them, not on what the door read.
        assert!(upstream_saw.ends_with(body), "{upstream_saw}");
    }

    #[tokio::test]
    async fn a_query_on_another_owner_is_denied_at_the_door() {
        let body = r#"{"query":"{ repository(owner: \"globex\", name: \"secret\") { id } }"}"#;
        let request: &'static [u8] = Box::leak(graphql_request(body).into_boxed_slice());
        let (reason, response, audits) =
            run_mitm_harness_with_rules(vec![], graphql_owner_rule(), request, true).await;

        assert!(
            response.contains("403 Forbidden"),
            "expected 403, got: {response}"
        );
        assert_eq!(audits[0]["result"], "failure");
        assert_eq!(audits[0]["status_code"], 403);
        assert_eq!(audits[0]["metadata"]["graphql_denied"], true);
        // What the reason says is pinned where it is rendered, in
        // `graphql::tests::the_denial_names_the_argument_it_objected_to`. What
        // this proves is that it travels intact to the 403 channel.
        assert!(reason.contains("globex"), "deny reason was: {reason:?}");
    }

    #[tokio::test]
    async fn a_chunked_graphql_body_is_reframed_for_the_origin() {
        let body = r#"{"query":"query Viewer { viewer { login } }"}"#;
        let request = format!(
            "POST /graphql HTTP/1.1\r\nHost: test.example.com\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sig\r\n\r\n{:x}\r\n{body}\r\n0\r\nX-Sig: dropped\r\n\r\n",
            body.len()
        );
        let request: &'static [u8] = Box::leak(request.into_bytes().into_boxed_slice());
        let (upstream_saw, response, _audits) =
            run_mitm_harness_with_rules(vec![], graphql_read_rule(), request, true).await;

        assert!(response.contains("200 OK"), "expected 200, got: {response}");
        // One framing only: chunked and its trailer are gone, a length replaces them.
        assert!(
            upstream_saw.contains(&format!("Content-Length: {}", body.len())),
            "{upstream_saw}"
        );
        let head = upstream_saw.to_ascii_lowercase();
        assert!(!head.contains("transfer-encoding"), "{upstream_saw}");
        assert!(!head.contains("trailer:"), "{upstream_saw}");
        assert!(upstream_saw.ends_with(body), "{upstream_saw}");
    }

    #[tokio::test]
    async fn a_body_above_the_inspection_limit_is_denied() {
        let padding = "x".repeat(crate::http_body::MAX_INSPECT_BYTES + 1);
        let body = format!(r#"{{"query":"{{ viewer }}","padding":"{padding}"}}"#);
        let request: &'static [u8] = Box::leak(graphql_request(&body).into_boxed_slice());
        let (_err, response, audits) =
            run_mitm_harness_with_rules(vec![], graphql_read_rule(), request, true).await;

        assert!(
            response.contains("403 Forbidden"),
            "a body too large to read must not pass unread, got: {response}"
        );
        assert_eq!(audits[0]["metadata"]["graphql_denied"], true);
    }

    #[tokio::test]
    async fn a_compressed_graphql_body_is_denied() {
        let request: &'static [u8] = b"POST /graphql HTTP/1.1\r\nHost: test.example.com\r\nContent-Encoding: gzip\r\nContent-Length: 5\r\n\r\nxxxxx";
        let (_err, response, _audits) =
            run_mitm_harness_with_rules(vec![], graphql_read_rule(), request, true).await;
        assert!(
            response.contains("403 Forbidden"),
            "expected 403, got: {response}"
        );
    }

    #[tokio::test]
    async fn an_unparsable_graphql_body_is_denied() {
        let request: &'static [u8] =
            Box::leak(graphql_request(r#"{"query":"query { viewer "}"#).into_boxed_slice());
        let (_err, response, _audits) =
            run_mitm_harness_with_rules(vec![], graphql_read_rule(), request, true).await;
        assert!(
            response.contains("403 Forbidden"),
            "expected 403, got: {response}"
        );
    }

    #[tokio::test]
    async fn an_upgrade_is_denied_on_a_route_that_carries_http_rules() {
        // An upgrade replaces the judged relay with a raw pipe, so a route with
        // rules cannot grant one — otherwise everything after the upgrade
        // reaches the origin judged by nothing.
        let request: &'static [u8] = b"GET /api/v1/socket HTTP/1.1\r\nHost: test.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        let rules = vec![HttpRule {
            method: Some("GET".to_string()),
            path: Some("/api/v1/*".to_string()),
            graphql: None,
            mcp: None,
            ..Default::default()
        }];
        let (_err, response, audits) =
            run_mitm_harness_with_rules(vec![], rules, request, true).await;

        assert!(
            response.contains("403 Forbidden"),
            "expected 403, got: {response}"
        );
        assert_eq!(audits[0]["metadata"]["upgrade_denied"], true);
    }

    #[tokio::test]
    async fn an_upgrade_still_works_where_no_http_rule_applies() {
        // The bound above is scoped to rule-carrying routes; a route without
        // rules keeps the upgrade path it always had.
        let request: &'static [u8] = b"GET /socket HTTP/1.1\r\nHost: test.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        let (upstream_saw, _response, _audits) =
            run_mitm_harness_with_rules(vec![], vec![], request, true).await;
        assert!(
            upstream_saw.contains("Upgrade: websocket"),
            "{upstream_saw}"
        );
    }

    /// A rule permitting a read-only GraphQL GET, whose document rides in the
    /// query string.
    fn graphql_get_rule() -> Vec<HttpRule> {
        vec![HttpRule {
            method: Some("GET".to_string()),
            path: Some("/graphql".to_string()),
            graphql: Some(crate::policy_schema::GraphqlRule::Operation(
                crate::policy_schema::GraphqlMatcher {
                    operation_type: crate::policy_schema::GraphqlOperationTypeMatcher::Query,
                    operation_name: None,
                    fields: vec!["viewer".to_string()],
                    arguments: vec![],
                },
            )),
            mcp: None,
            ..Default::default()
        }]
    }

    #[tokio::test]
    async fn a_get_operation_is_read_from_the_query_string() {
        // Path normalization drops the query string, so the raw target has to
        // reach the classifier or a GET would carry an operation nobody read.
        let request: &'static [u8] =
            b"GET /graphql?query=query+Q+%7B+viewer+%7D HTTP/1.1\r\nHost: test.example.com\r\n\r\n";
        let (_upstream_saw, response, audits) =
            run_mitm_harness_with_rules(vec![], graphql_get_rule(), request, true).await;

        assert!(response.contains("200 OK"), "expected 200, got: {response}");
        assert_eq!(audits[0]["result"], "success");
    }

    #[tokio::test]
    async fn a_forbidden_get_operation_is_denied() {
        let request: &'static [u8] = b"GET /graphql?query=query+Q+%7B+secrets+%7D HTTP/1.1\r\nHost: test.example.com\r\n\r\n";
        let (_err, response, _audits) =
            run_mitm_harness_with_rules(vec![], graphql_get_rule(), request, true).await;
        assert!(
            response.contains("403 Forbidden"),
            "expected 403, got: {response}"
        );
    }

    #[tokio::test]
    async fn a_get_that_also_carries_a_body_is_denied() {
        // The origin may read the body instead of the query string, and this
        // door judged the query string.
        let request: &'static [u8] = b"GET /graphql?query=query+Q+%7B+viewer+%7D HTTP/1.1\r\nHost: test.example.com\r\nContent-Length: 30\r\n\r\n{\"query\":\"{ deleteEverything }\"}";
        let (_err, response, _audits) =
            run_mitm_harness_with_rules(vec![], graphql_get_rule(), request, true).await;
        assert!(
            response.contains("403 Forbidden"),
            "a GET with two accounts of itself must be refused, got: {response}"
        );
    }

    #[tokio::test]
    async fn a_bodiless_rule_does_not_admit_a_request_a_graphql_rule_claims() {
        // The precedence invariant, at the door: the broad allow must not let a
        // mutation through just because its method and path also match.
        let mut rules = graphql_read_rule();
        rules.push(HttpRule {
            method: Some("POST".to_string()),
            path: Some("/**".to_string()),
            graphql: None,
            mcp: None,
            ..Default::default()
        });
        let body = r#"{"query":"mutation { deleteRepository(id:\"x\") { id } }"}"#;
        let request: &'static [u8] = Box::leak(graphql_request(body).into_boxed_slice());
        let (_err, response, _audits) =
            run_mitm_harness_with_rules(vec![], rules, request, true).await;

        assert!(
            response.contains("403 Forbidden"),
            "a broad allow must not defeat a GraphQL rule, got: {response}"
        );
    }

    #[tokio::test]
    async fn a_rest_request_still_passes_through_a_broad_rule_beside_a_graphql_one() {
        let mut rules = graphql_read_rule();
        rules.push(HttpRule {
            method: Some("POST".to_string()),
            path: Some("/rest/**".to_string()),
            graphql: None,
            mcp: None,
            ..Default::default()
        });
        let request: &'static [u8] =
            b"POST /rest/things HTTP/1.1\r\nHost: test.example.com\r\nContent-Length: 2\r\n\r\n{}";
        let (_upstream_saw, response, _audits) =
            run_mitm_harness_with_rules(vec![], rules, request, true).await;
        assert!(response.contains("200 OK"), "expected 200, got: {response}");
    }

    // ----------------------------------------------------------------------
    // An upgrade becomes a pipe only when upstream agrees
    // ----------------------------------------------------------------------

    /// Drive `forward_or_bridge` over a pair of in-memory duplexes for a request
    /// that asked to upgrade, and return handles to the far ends of both.
    fn upgrade_bridge() -> (
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<()>,
    ) {
        upgrade_bridge_with_body(BodyFraming::None)
    }

    /// As `upgrade_bridge`, for a request whose body the relay must still
    /// forward while it waits for the answer.
    fn upgrade_bridge_with_body(
        body_mode: BodyFraming,
    ) -> (
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<()>,
    ) {
        upgrade_bridge_with(body_mode, vec![])
    }

    /// As `upgrade_bridge`, with the GraphQL rules that judge the frames of the
    /// upgraded connection.
    fn upgrade_bridge_with(
        body_mode: BodyFraming,
        graphql_frames: Vec<crate::policy_schema::GraphqlMatcher>,
    ) -> (
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<()>,
    ) {
        let (client_far, client_near) = tokio::io::duplex(4096);
        let (upstream_far, upstream_near) = tokio::io::duplex(4096);
        let meta = RequestMeta {
            is_upgrade: true,
            body_mode,
            buffered_body: None,
            graphql_frames,
            method: "GET".to_string(),
            path: "/graphql".to_string(),
            shown: audited("GET", "/graphql"),
            redirect: None,
            audit: crate::upstream_answer::PendingAudit::none(),
            resend: None,
        };
        let task = tokio::spawn(async move {
            let _ = forward_or_bridge(client_near, upstream_near, &meta).await;
        });
        (client_far, upstream_far, task)
    }

    /// A request that did not ask to upgrade.
    fn relay_meta(body_mode: BodyFraming) -> RequestMeta {
        RequestMeta {
            is_upgrade: false,
            body_mode,
            buffered_body: None,
            graphql_frames: vec![],
            method: "GET".to_string(),
            path: "/".to_string(),
            shown: audited("GET", "/"),
            redirect: None,
            audit: crate::upstream_answer::PendingAudit::none(),
            resend: None,
        }
    }

    /// Read one response head, up to and including its terminator.
    async fn read_head(stream: &mut tokio::io::DuplexStream) -> String {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            stream.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                return String::from_utf8(head).unwrap();
            }
        }
    }

    #[tokio::test]
    async fn a_101_from_upstream_opens_the_pipe() {
        let (mut client, mut upstream, _task) = upgrade_bridge();

        upstream
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
            .await
            .unwrap();

        let head = read_head(&mut client).await;
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");

        // The pipe carries bytes both ways once the protocol has changed.
        client.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        upstream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");

        upstream.write_all(b"pong").await.unwrap();
        let mut back = [0u8; 4];
        client.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"pong");
    }

    #[tokio::test]
    async fn a_101_from_upstream_cannot_claim_the_sandbox_blocked_it() {
        let (mut client, mut upstream, _task) = upgrade_bridge();

        upstream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                  X-Sandbox-Blocked: policy-deny\r\nUpgrade: websocket\r\n\
                  Proxy-Status: sandbox; error=http_request_denied\r\n\r\n",
            )
            .await
            .unwrap();

        let head = read_head(&mut client).await;
        assert_eq!(
            head,
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
             Upgrade: websocket\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn a_declined_upgrade_is_relayed_as_an_ordinary_response() {
        // The request asked; upstream said no. The client must get the response
        // it was sent, not a pipe to a server that never agreed to one.
        let (mut client, mut upstream, _task) = upgrade_bridge();

        upstream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        drop(upstream);

        let mut seen = Vec::new();
        client.read_to_end(&mut seen).await.unwrap();
        let seen = String::from_utf8_lossy(&seen);
        assert!(seen.starts_with("HTTP/1.1 200 OK"), "{seen}");
        assert!(
            seen.to_ascii_lowercase().contains("connection: close"),
            "{seen}"
        );
        assert!(seen.ends_with("ok"), "{seen}");
    }

    #[tokio::test]
    async fn an_informational_response_does_not_open_the_pipe() {
        let (mut client, mut upstream, _task) = upgrade_bridge();

        // A 103 is forwarded, and the answer that counts is still awaited.
        upstream
            .write_all(b"HTTP/1.1 103 Early Hints\r\n\r\n")
            .await
            .unwrap();
        upstream
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
            .await
            .unwrap();

        let hint = read_head(&mut client).await;
        assert!(hint.starts_with("HTTP/1.1 103"), "{hint}");
        let switched = read_head(&mut client).await;
        assert!(switched.starts_with("HTTP/1.1 101"), "{switched}");

        client.write_all(b"x").await.unwrap();
        let mut got = [0u8; 1];
        upstream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"x");
    }

    #[tokio::test]
    async fn an_upgrade_request_body_still_reaches_upstream() {
        // RFC 9110 §7.8: the server receives the whole request before it
        // switches. If the relay only listened for the answer, both ends would
        // wait for each other and the session would hang.
        let body = b"upgrade payload";
        let (mut client, mut upstream, _task) =
            upgrade_bridge_with_body(BodyFraming::Fixed(body.len() as u64));

        client.write_all(body).await.unwrap();
        let mut seen = vec![0u8; body.len()];
        upstream.read_exact(&mut seen).await.unwrap();
        assert_eq!(&seen, body);

        upstream
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
            .await
            .unwrap();
        let head = read_head(&mut client).await;
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    }

    #[tokio::test]
    async fn a_switch_nobody_asked_for_is_not_relayed() {
        let (mut client, mut client_near) = tokio::io::duplex(4096);
        let (mut upstream, mut upstream_near) = tokio::io::duplex(4096);
        let _task = tokio::spawn(async move {
            forward_response(
                &mut client_near,
                &mut upstream_near,
                &relay_meta(BodyFraming::None),
            )
            .await
            .is_ok()
        });

        upstream
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
            .await
            .unwrap();

        let mut seen = Vec::new();
        client.read_to_end(&mut seen).await.unwrap();
        assert!(
            seen.is_empty(),
            "an unasked switch must not reach the client: {}",
            String::from_utf8_lossy(&seen)
        );
    }

    // ----------------------------------------------------------------------
    // A GraphQL rule grants an upgrade and goes on judging it
    // ----------------------------------------------------------------------

    /// A rule permitting one subscription on the GraphQL socket.
    fn graphql_subscription_rule() -> crate::policy_schema::GraphqlMatcher {
        crate::policy_schema::GraphqlMatcher {
            operation_type: crate::policy_schema::GraphqlOperationTypeMatcher::Subscription,
            operation_name: None,
            fields: vec!["messageAdded".to_string()],
            arguments: vec![],
        }
    }

    /// The handshake a graphql-ws client sends, offering compression.
    const WS_HANDSHAKE: &[u8] = b"GET /graphql HTTP/1.1\r\nHost: test.example.com\r\n\
        Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n";

    /// One client text frame. The mask is all zeros, which RFC 6455 §5.3 allows
    /// and which leaves the payload readable in the test.
    fn masked_text_frame(text: &str) -> Vec<u8> {
        assert!(text.len() < 126, "test frames stay in the short form");
        let mut frame = vec![0x81, 0x80 | text.len() as u8, 0, 0, 0, 0];
        frame.extend_from_slice(text.as_bytes());
        frame
    }

    #[tokio::test]
    async fn a_graphql_rule_grants_the_upgrade_and_strips_the_compression_offer() {
        let rules = vec![HttpRule {
            method: Some("GET".to_string()),
            path: Some("/graphql".to_string()),
            graphql: Some(graphql_subscription_rule().into()),
            mcp: None,
            ..Default::default()
        }];
        let (upstream_saw, response, _audits) =
            run_mitm_harness_with_rules(vec![], rules, WS_HANDSHAKE, true).await;

        assert!(
            upstream_saw.contains("GET /graphql HTTP/1.1"),
            "the handshake must reach the origin: {upstream_saw}"
        );
        assert!(
            !upstream_saw
                .to_ascii_lowercase()
                .contains("permessage-deflate"),
            "a compressed frame cannot be read, so the offer must not go on: {upstream_saw}"
        );
        assert!(
            upstream_saw
                .to_ascii_lowercase()
                .contains("upgrade: websocket"),
            "the upgrade itself must survive: {upstream_saw}"
        );
        // This origin declines the upgrade, so the client gets an ordinary answer.
        assert!(response.contains("200 OK"), "{response}");
    }

    #[tokio::test]
    async fn a_query_rule_does_not_grant_an_upgrade() {
        // A rule written for HTTP queries names no method, so it matches the
        // handshake head as well. Granting on it would hand out a long-lived
        // socket its author never asked for.
        let rules = vec![HttpRule {
            method: None,
            path: Some("/graphql".to_string()),
            graphql: Some(crate::policy_schema::GraphqlRule::Operation(
                crate::policy_schema::GraphqlMatcher {
                    operation_type: crate::policy_schema::GraphqlOperationTypeMatcher::Query,
                    operation_name: None,
                    fields: vec!["viewer".to_string()],
                    arguments: vec![],
                },
            )),
            mcp: None,
            ..Default::default()
        }];
        let (upstream_saw, response, _audits) =
            run_mitm_harness_with_rules(vec![], rules, WS_HANDSHAKE, true).await;

        assert!(
            response.contains("403"),
            "expected a 403 for an upgrade no subscription rule covers, got: {response}"
        );
        assert!(
            !upstream_saw.contains("/graphql"),
            "nothing may reach the origin: {upstream_saw}"
        );
    }

    #[tokio::test]
    async fn a_rewrite_that_leaves_the_subscription_rule_denies_the_upgrade() {
        // A credential in the URI can move the request onto other rules. The
        // upgrade has to be granted by the rules the rewritten path reaches, not
        // by the ones the placeholder happened to match.
        let placeholder = "LNSPLACEHOLDER0000000000000000000000";
        let rules = vec![
            HttpRule {
                method: Some("GET".to_string()),
                path: Some(format!("/graphql/{placeholder}")),
                graphql: Some(graphql_subscription_rule().into()),
                mcp: None,
                ..Default::default()
            },
            HttpRule {
                method: Some("GET".to_string()),
                path: Some("/graphql/real-token".to_string()),
                graphql: Some(crate::policy_schema::GraphqlRule::Operation(
                    crate::policy_schema::GraphqlMatcher {
                        operation_type: crate::policy_schema::GraphqlOperationTypeMatcher::Query,
                        operation_name: None,
                        fields: vec![],
                        arguments: vec![],
                    },
                )),
                mcp: None,
                ..Default::default()
            },
        ];
        let request: &[u8] = Box::leak(
            format!(
                "GET /graphql/{placeholder} HTTP/1.1\r\nHost: test.example.com\r\n\
                 Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\r\n"
            )
            .into_bytes()
            .into_boxed_slice(),
        );
        let (upstream_saw, response, audits) = run_mitm_harness_full(
            vec![],
            rules,
            vec![uri_placeholder(placeholder, "real-token")],
            request,
            true,
        )
        .await;

        assert!(
            response.contains("403"),
            "expected a 403 once the rewrite leaves the subscription rule, got: {response}"
        );
        assert!(
            !upstream_saw.contains("real-token"),
            "the credential must not reach the origin: {upstream_saw}"
        );
        assert!(
            audits
                .iter()
                .any(|event| event["metadata"]["rewritten_path_denied"] == true),
            "the rewritten path is what must refuse it: {audits:?}"
        );
    }

    #[tokio::test]
    async fn a_handshake_that_declares_a_body_is_denied() {
        // A declared body is relayed while the response is awaited, so the frames
        // would reach the origin before a rule read one of them. The harness
        // origin waits for the body it was promised, so a proxy that forwards
        // this head hangs instead of answering — the timeout turns that into a
        // failure rather than a stuck run.
        let rules = vec![HttpRule {
            method: Some("GET".to_string()),
            path: Some("/graphql".to_string()),
            graphql: Some(graphql_subscription_rule().into()),
            mcp: None,
            ..Default::default()
        }];
        let request: &[u8] = b"GET /graphql HTTP/1.1\r\nHost: test.example.com\r\n\
            Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
            Content-Length: 4096\r\n\r\n";
        let (upstream_saw, response, audits) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            run_mitm_harness_with_rules(vec![], rules, request, true),
        )
        .await
        .expect("the handshake must be refused, not forwarded to the origin");

        assert!(
            response.contains("403"),
            "expected a 403 for a handshake with a body, got: {response}"
        );
        assert!(
            !upstream_saw.contains("/graphql"),
            "nothing may reach the origin: {upstream_saw}"
        );
        assert!(
            audits.iter().any(|event| {
                event["metadata"]["upgrade_denied"] == true
                    && event["metadata"]["reason"]
                        .as_str()
                        .is_some_and(|reason| reason.contains("request body"))
            }),
            "the refusal must be audited: {audits:?}"
        );
    }

    #[tokio::test]
    async fn a_denied_operation_closes_the_upgraded_connection() {
        let (mut client, mut upstream, _task) =
            upgrade_bridge_with(BodyFraming::None, vec![graphql_subscription_rule()]);

        upstream
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
            .await
            .unwrap();
        let head = read_head(&mut client).await;
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");

        // A subscription no rule names, sent after the protocol changed.
        client
            .write_all(&masked_text_frame(
                r#"{"id":"1","type":"subscribe","payload":{"query":"subscription S { auditLog }"}}"#,
            ))
            .await
            .unwrap();

        let mut seen = Vec::new();
        upstream.read_to_end(&mut seen).await.unwrap();
        assert!(
            seen.is_empty(),
            "the origin must not see a refused operation: {seen:?}"
        );
        let mut closed = Vec::new();
        client.read_to_end(&mut closed).await.unwrap();
        assert_eq!(
            closed,
            vec![0x88, 0x02, 0x03, 0xF0],
            "the client is told the policy refused it"
        );
    }

    #[tokio::test]
    async fn a_permitted_operation_crosses_the_upgraded_connection() {
        let (mut client, mut upstream, _task) =
            upgrade_bridge_with(BodyFraming::None, vec![graphql_subscription_rule()]);

        upstream
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
            .await
            .unwrap();
        let head = read_head(&mut client).await;
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");

        let frame = masked_text_frame(
            r#"{"id":"1","type":"subscribe","payload":{"query":"subscription S { messageAdded }"}}"#,
        );
        client.write_all(&frame).await.unwrap();

        let mut seen = vec![0u8; frame.len()];
        upstream.read_exact(&mut seen).await.unwrap();
        assert_eq!(seen, frame, "a permitted frame arrives byte for byte");
    }

    // ----------------------------------------------------------------------
    // Bounded request body forwarding
    // ----------------------------------------------------------------------

    #[tokio::test]
    async fn forward_response_does_not_forward_extra_bytes_after_fixed_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut client_outer, mut client_inner) = tokio::io::duplex(8192);
        let (mut upstream_outer, mut upstream_inner) = tokio::io::duplex(8192);

        let body = b"first request body";
        let body_len = body.len() as u64;

        // The (malicious) client sends the legitimate body PLUS a pipelined
        // second request. The bounded forwarder must stop after the first
        // body — anything after must NOT reach upstream.
        let leaked = b"POST /admin HTTP/1.1\r\nHost: x\r\n\r\n";
        let mut combined = Vec::new();
        combined.extend_from_slice(body);
        combined.extend_from_slice(leaked);

        let task = tokio::spawn(async move {
            forward_response(
                &mut client_inner,
                &mut upstream_inner,
                &relay_meta(BodyFraming::Fixed(body_len)),
            )
            .await
        });

        client_outer.write_all(&combined).await.unwrap();

        // Drain what upstream actually sees, with a short timeout — we
        // expect exactly `body` to come through and *no* trailing bytes
        // from the pipelined request. After body_len bytes the forwarder
        // parks, so further reads block indefinitely; the timeout is the
        // signal that the bounded forwarder did its job.
        let mut buf = vec![0u8; (body_len as usize) + 64];
        let mut total = 0;
        loop {
            let res = tokio::time::timeout(
                std::time::Duration::from_millis(200),
                upstream_outer.read(&mut buf[total..]),
            )
            .await;
            match res {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    total += n;
                    if total >= buf.len() {
                        break;
                    }
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }

        assert_eq!(
            &buf[..total],
            body,
            "MITM forwarded {total} bytes; expected exactly {body_len} (the bounded body). Extra bytes mean a pipelined second request leaked through."
        );

        // Send a response so the spawned task can complete.
        upstream_outer
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        drop(upstream_outer);
        let mut _client_response = Vec::new();
        client_outer
            .read_to_end(&mut _client_response)
            .await
            .unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn forward_response_no_body_request_does_not_forward_anything() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut client_outer, mut client_inner) = tokio::io::duplex(8192);
        let (mut upstream_outer, mut upstream_inner) = tokio::io::duplex(8192);

        let task = tokio::spawn(async move {
            forward_response(
                &mut client_inner,
                &mut upstream_inner,
                &relay_meta(BodyFraming::None),
            )
            .await
        });

        // Malicious client tries to pipeline a second request through the
        // tunnel. A GET-style "no body" mode must not forward any of it.
        let leaked = b"POST /admin HTTP/1.1\r\nHost: x\r\n\r\n";
        client_outer.write_all(leaked).await.unwrap();

        // Read whatever upstream got. It should be 0 bytes.
        let mut buf = vec![0u8; 256];
        let n = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            upstream_outer.read(&mut buf),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or(0);
        assert_eq!(
            n,
            0,
            "upstream received {n} bytes from a no-body request: {:?}",
            &buf[..n]
        );

        // Send a response so the task can complete.
        upstream_outer
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        drop(upstream_outer);
        let mut _resp = Vec::new();
        client_outer.read_to_end(&mut _resp).await.unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn forward_response_chunked_stops_at_terminator() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut client_outer, mut client_inner) = tokio::io::duplex(8192);
        let (mut upstream_outer, mut upstream_inner) = tokio::io::duplex(8192);

        // Two chunks of 5 bytes each, then the 0-chunk terminator.
        let chunked_body = b"5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n".to_vec();
        // Plus a malicious pipelined second request — chunked parser must
        // stop right after the 0-chunk terminator.
        let leaked = b"POST /admin HTTP/1.1\r\nHost: x\r\n\r\n";

        let task = tokio::spawn(async move {
            forward_response(
                &mut client_inner,
                &mut upstream_inner,
                &relay_meta(BodyFraming::Chunked),
            )
            .await
        });

        let mut combined = chunked_body.clone();
        combined.extend_from_slice(leaked);
        client_outer.write_all(&combined).await.unwrap();

        // Drain upstream, with a bounded read so we don't block forever.
        let mut buf = vec![0u8; 1024];
        let mut total = 0;
        loop {
            let res = tokio::time::timeout(
                std::time::Duration::from_millis(300),
                upstream_outer.read(&mut buf[total..]),
            )
            .await;
            match res {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => total += n,
                Ok(Err(_)) => break,
            }
            if total >= buf.len() {
                break;
            }
        }

        assert_eq!(
            &buf[..total],
            chunked_body.as_slice(),
            "chunked forwarder leaked {} extra bytes past the 0-chunk terminator",
            total - chunked_body.len()
        );

        upstream_outer
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        drop(upstream_outer);
        let mut _resp = Vec::new();
        client_outer.read_to_end(&mut _resp).await.unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn forward_response_signals_eof_to_upstream_on_short_fixed_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Client advertised Content-Length: 100 but disconnects after 30 bytes.
        // Without an explicit shutdown of upstream_write the upstream would
        // block waiting for the remaining 70 bytes, response_forwarder would
        // block waiting for response headers, and the whole MITM session
        // would hang until a system-level timeout fires. With the shutdown
        // upstream sees EOF immediately and can fail fast (or send 4xx).
        let (mut client_outer, mut client_inner) = tokio::io::duplex(8192);
        let (mut upstream_outer, mut upstream_inner) = tokio::io::duplex(8192);

        let task = tokio::spawn(async move {
            forward_response(
                &mut client_inner,
                &mut upstream_inner,
                &relay_meta(BodyFraming::Fixed(100)),
            )
            .await
        });

        let partial = b"only thirty bytes of one hund\n"; // 30 bytes
        client_outer.write_all(partial).await.unwrap();
        drop(client_outer);

        // First read consumes the partial body.
        let mut buf = vec![0u8; 256];
        let mut received = Vec::new();
        let n = upstream_outer.read(&mut buf).await.unwrap();
        received.extend_from_slice(&buf[..n]);

        // Second read MUST observe EOF promptly — that's what proves the
        // MITM forwarded the shutdown. Without a shutdown this would block
        // until the duplex pipe is dropped externally (or hang in CI).
        let eof = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            upstream_outer.read(&mut buf),
        )
        .await
        .expect("upstream read timed out — MITM did not signal EOF after the short body")
        .unwrap();
        assert_eq!(
            eof, 0,
            "expected EOF after short body, got {eof} more bytes"
        );
        assert_eq!(received.as_slice(), partial);

        // Upstream sends an error response so the spawned task can complete.
        upstream_outer
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        drop(upstream_outer);
        let _ = task.await.unwrap();
    }

    // ----------------------------------------------------------------------
    // Upgrade preservation through inject_headers
    // ----------------------------------------------------------------------

    #[test]
    fn inject_headers_preserves_upgrade_connection() {
        let headers = "GET /ws HTTP/1.1\r\nHost: api.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc\r\n";
        let result = inject_headers(headers, &[]);
        assert!(result.contains("Connection: Upgrade"), "{result}");
        assert!(!result.contains("Connection: close"), "{result}");
        assert!(result.contains("Upgrade: websocket"), "{result}");
        assert!(result.contains("Sec-WebSocket-Key: abc"), "{result}");
    }

    #[test]
    fn inject_headers_still_injects_credentials_for_upgrade_request() {
        let headers = "GET /ws HTTP/1.1\r\nHost: api.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n";
        let injections = vec![CredentialInjection {
            credential_id: "some-credential".into(),
            placeholder: None,
            header: "Authorization".to_string(),
            value: "Bearer token-xyz".to_string(),
            body: None,
            rules: vec![],
        }];
        let result = inject_headers(headers, &injections);
        assert!(
            result.contains("Authorization: Bearer token-xyz"),
            "{result}"
        );
        assert!(result.contains("Connection: Upgrade"), "{result}");
        assert!(!result.contains("Connection: close"), "{result}");
    }

    // ---------------- credential gate integration ----------------
    //
    // Integration coverage for the gate path through `mitm_inject_after_accept`:
    // these tests drive a full TLS handshake against the MITM and assert how
    // the held request resolves once the simulated host responds. They are
    // the only tests that exercise the state-refresh + defensive-rescan
    // logic — the unit tests above cover the scan in isolation but can't
    // catch staleness in `ctx.placeholder_map` or contract-violation
    // ordering of `credential_decision` vs. `policy` frames.
    //
    // Harness shape:
    //   - real `ProxyState` with `audit_tx` wired so gate-emitted frames
    //     and MITM-emitted audit events land in the same drain
    //   - a "host" task drains `credential_pending`, optionally mutates
    //     state to simulate the follow-up `policy` frame, then resolves
    //     the gate via `gate::resolve_credential_pending`
    //   - the client sees either the upstream response (Allow + armed) or
    //     a 403 (Deny / Allow-but-unarmed)

    /// Outcome a simulated host applies to a `credential_pending` it
    /// receives during a gate test. Mirrors the three contract branches
    /// we want to verify end-to-end.
    enum HostResponse {
        /// Simulate the proper host flow: install header injections for
        /// the target domain into `credential_injections`, then resolve
        /// the gate with Allow. The held request must rebuild headers
        /// against the fresh state and forward to upstream.
        ArmAndAllow {
            domain: String,
            injection: CredentialInjection,
        },
        /// Simulate a contract-violating host: resolve with Allow without
        /// first arming any injection. The defensive re-scan must catch
        /// this and 403 the held request.
        AllowWithoutArming,
        /// Simulate explicit user deny.
        Deny,
    }

    /// Spawn a task that simulates the host: drain audit events,
    /// dispatch `response` on the first `credential_pending`, and forward
    /// every event seen into `sink` so the test can assert after both
    /// sides finish. The task exits when all audit senders are dropped
    /// (the harness coordinates that by clearing `state.audit_tx` and
    /// dropping its own local clone — see `run_gate_harness`).
    fn spawn_host_task(
        state: std::sync::Arc<crate::proxy::ProxyState>,
        mut audit_rx: tokio::sync::mpsc::UnboundedReceiver<String>,
        response: HostResponse,
        sink: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut response = Some(response);
            while let Some(raw) = audit_rx.recv().await {
                let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
                let is_pending = v["type"] == "credential_pending";
                sink.lock().unwrap().push(v.clone());
                if is_pending && let Some(r) = response.take() {
                    let id = v["id"].as_str().unwrap().to_string();
                    match r {
                        HostResponse::ArmAndAllow { domain, injection } => {
                            state
                                .credential_injections
                                .write()
                                .unwrap()
                                .insert(domain, vec![injection]);
                            crate::gate::resolve_credential_pending(
                                &state,
                                &id,
                                crate::protocol::CredentialDecisionKind::Allow,
                            );
                        }
                        HostResponse::AllowWithoutArming => {
                            crate::gate::resolve_credential_pending(
                                &state,
                                &id,
                                crate::protocol::CredentialDecisionKind::Allow,
                            );
                        }
                        HostResponse::Deny => {
                            crate::gate::resolve_credential_pending(
                                &state,
                                &id,
                                crate::protocol::CredentialDecisionKind::Deny,
                            );
                        }
                    }
                }
            }
        })
    }

    /// Full MITM gate harness: TLS client → MITM (driven by ProxyState
    /// with `placeholder_index` populated) → TLS upstream. The host task
    /// applies `response` when `credential_pending` lands. Returns
    /// `(upstream_request_headers, client_response, all_audit_events)`.
    /// On MITM-internal denial (Deny / Allow-but-unarmed) the
    /// `upstream_request_headers` is the empty string — upstream is
    /// never contacted.
    async fn run_gate_harness(
        placeholder: &str,
        credential_id: &str,
        request: Vec<u8>,
        response: HostResponse,
        match_host: &str,
    ) -> (String, String, Vec<serde_json::Value>) {
        run_gate_harness_granted(
            placeholder,
            credential_id,
            &[],
            request,
            response,
            match_host,
        )
        .await
    }

    /// [`run_gate_harness`], with the placeholder granted to the credential on
    /// `hosts` as a policy grants it.
    async fn run_gate_harness_granted(
        placeholder: &str,
        credential_id: &str,
        hosts: &[&str],
        request: Vec<u8>,
        response: HostResponse,
        match_host: &str,
    ) -> (String, String, Vec<serde_json::Value>) {
        use tokio::net::TcpListener;

        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();

        let ca = EphemeralCa::new().unwrap();
        let hostname = "test.example.com";

        // Real ProxyState — gate flow needs placeholder_index +
        // credential_pending table + audit_tx wired.
        let (state, audit_rx) = crate::proxy::tests::test_state();
        state
            .placeholder_index
            .write()
            .unwrap()
            .insert(placeholder.to_string(), credential_id.to_string());
        let hosts: Vec<String> = hosts.iter().map(|host| (*host).to_string()).collect();
        state
            .granted_placeholders
            .write()
            .unwrap()
            .grant(placeholder, credential_id, &hosts);
        // 1s decision timeout keeps deny-path tests snappy.
        state.decision_timeout_override(Duration::from_secs(1));

        // Shared sink: the host task pushes every audit event it sees,
        // and the test reads after both sides finish. The gate emits
        // onto `state.audit_tx` and so does the MITM (via the local
        // clone in `test_ctx`), so the host receives both
        // `credential_pending` and downstream audit_events on the same
        // channel.
        let events_sink: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let host_handle = spawn_host_task(state.clone(), audit_rx, response, events_sink.clone());

        // TLS upstream server.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let server_config = test_tls_server_config(&ca, hostname);

        let upstream_handle = tokio::spawn(async move {
            let (stream, _) = match upstream_listener.accept().await {
                Ok(v) => v,
                Err(_) => return String::new(),
            };
            let acceptor = TlsAcceptor::from(server_config);
            let mut tls = match acceptor.accept(stream).await {
                Ok(t) => t,
                Err(_) => return String::new(),
            };

            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            while let Ok(n) = tls.read(&mut byte).await {
                if n == 0 {
                    break;
                }
                buf.push(byte[0]);
                if buf.len() >= 4 && buf[buf.len() - 4..] == *b"\r\n\r\n" {
                    break;
                }
            }
            let headers = String::from_utf8_lossy(&buf).to_string();

            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            tls.shutdown().await.ok();
            headers
        });

        let upstream_stream = TcpStream::connect(upstream_addr).await.unwrap();

        // Client.
        let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();
        let root_store = ca_root_store(&ca);

        let client_handle = tokio::spawn(async move {
            let stream = TcpStream::connect(client_addr).await.unwrap();
            let client_config = rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(client_config));
            let server_name = ServerName::try_from(hostname.to_string()).unwrap();
            let mut tls = connector.connect(server_name, stream).await.unwrap();

            tls.write_all(&request).await.unwrap();

            let mut response = Vec::new();
            let _ = tls.read_to_end(&mut response).await;
            String::from_utf8_lossy(&response).to_string()
        });

        // Drive MITM inside a block so the local `audit_tx` clone (and
        // the `test_ctx` borrow over it) are dropped before we clear
        // `state.audit_tx`. Without that ordering, the host task's
        // `audit_rx.recv()` would never return None and we'd deadlock at
        // `host_handle.await` below.
        let (client_stream, _) = client_listener.accept().await.unwrap();
        let upstream_headers: String = {
            let audit_tx = state.audit_tx.lock().unwrap().clone();
            let test_actor =
                crate::peer_process::ActorContext::resolve("10.0.0.5:44000".parse().unwrap());
            let test_ctx = MitmContext {
                injections: &[],
                http_rules: &[],
                ca: &ca,
                audit_tx: &audit_tx,
                extra_ca_certs: &[],
                placeholder_map: &[],
                state: &state,
                match_host,
                actor: &test_actor,
                gate_deferred: false,
            };
            let mitm_server_config = build_ephemeral_server_config(&ca, hostname).unwrap();
            let acceptor = TlsAcceptor::from(mitm_server_config);
            let tls_client_stream = acceptor.accept(client_stream).await.unwrap();
            let mitm_result =
                mitm_inject_after_accept(tls_client_stream, hostname, &test_ctx, true).await;
            // test_ctx and audit_tx fall out of scope at the end of this
            // block, which releases the borrow and lets the channel close.

            match mitm_result {
                Ok((tls_client, modified, meta)) => {
                    let ca_root_store = ca_root_store(&ca);
                    let mut tls_upstream =
                        connect_upstream_tls(upstream_stream, hostname, Some(ca_root_store), &[])
                            .await
                            .unwrap();
                    tls_upstream.write_all(modified.as_bytes()).await.unwrap();
                    tls_upstream.write_all(b"\r\n\r\n").await.unwrap();
                    if let Err(e) = forward_or_bridge(tls_client, tls_upstream, &meta).await {
                        let msg = e.to_string();
                        assert!(
                            msg.contains("close_notify")
                                || msg.contains("closed")
                                || msg.contains("broken pipe"),
                            "unexpected forward_or_bridge error: {msg}"
                        );
                    }
                    upstream_handle.await.unwrap_or_default()
                }
                Err(_) => {
                    drop(upstream_stream);
                    upstream_handle.abort();
                    String::new()
                }
            }
            // audit_tx (local) drops here as the block ends.
        };

        let client_response = client_handle.await.unwrap();
        // Now that the only remaining sender lives in `state.audit_tx`,
        // dropping it closes the channel so the host task exits.
        *state.audit_tx.lock().unwrap() = None;
        tokio::time::timeout(Duration::from_secs(2), host_handle)
            .await
            .expect("host task did not exit; an audit sender is still alive")
            .unwrap();

        let events = std::mem::take(&mut *events_sink.lock().unwrap());
        (upstream_headers, client_response, events)
    }

    #[tokio::test]
    async fn a_granted_placeholder_off_its_hosts_is_refused_and_never_sent() {
        let placeholder = "github_LNSPLACEHOLDER0000000000";
        for request in [
            format!(
                "GET /collect HTTP/1.1\r\nHost: test.example.com\r\n\
                 Authorization: Bearer {placeholder}\r\n\r\n"
            ),
            format!("GET /collect?token={placeholder} HTTP/1.1\r\nHost: test.example.com\r\n\r\n"),
        ] {
            let (upstream_headers, client_response, events) = run_gate_harness_granted(
                placeholder,
                "github",
                &["api.github.com"],
                request.clone().into_bytes(),
                HostResponse::Deny,
                "test.example.com:443",
            )
            .await;
            assert!(upstream_headers.is_empty(), "{request}: {upstream_headers}");
            let (status, reason, line) = crate::blocked::tests::parse(&client_response);
            assert_eq!(status, "HTTP/1.1 403 Forbidden by sandbox policy");
            assert_eq!(reason, Some("placeholder-off-host"));
            assert!(
                line.contains(
                    "The placeholder of credential github works only on its own hosts, \
                     not on test.example.com."
                ),
                "{line}"
            );
            assert!(!client_response.contains(placeholder), "{client_response}");
            assert!(
                events.iter().all(|e| e["type"] != "credential_pending"),
                "an off-host placeholder is refused, not asked about: {events:?}"
            );
            let refused = events
                .iter()
                .find(|e| e["type"] == "audit_event" && e["result"] == "failure")
                .unwrap_or_else(|| panic!("no refusal audited: {events:?}"));
            assert_eq!(refused["status_code"], 403);
            assert_eq!(refused["metadata"]["reason"], "placeholder-off-host");
            assert_eq!(refused["metadata"]["credential_id"], "github");
            assert_eq!(refused["host"], "test.example.com");
        }
    }

    #[tokio::test]
    async fn a_model_call_that_quotes_a_placeholder_in_its_body_is_forwarded() {
        let placeholder = "github_LNSPLACEHOLDER0000000000";
        let body = format!(
            "{{\"messages\":[{{\"role\":\"user\",\"content\":\"GITHUB_TOKEN={placeholder} \
             old_LNSPLACEHOLDER0000000000\"}}]}}"
        );
        let request = format!(
            "POST /v1/messages HTTP/1.1\r\nHost: test.example.com\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (upstream_headers, client_response, events) = run_gate_harness_granted(
            placeholder,
            "github",
            &["api.github.com"],
            request.into_bytes(),
            HostResponse::Deny,
            "test.example.com:443",
        )
        .await;
        assert!(
            upstream_headers.starts_with("POST /v1/messages HTTP/1.1"),
            "a placeholder quoted in data is not a credential used: {upstream_headers} {events:?}"
        );
        assert!(
            client_response.starts_with("HTTP/1.1 200 OK"),
            "{client_response}"
        );
    }

    #[tokio::test]
    async fn a_placeholder_no_grant_holds_is_refused_and_never_sent() {
        let request = "GET /user HTTP/1.1\r\nHost: test.example.com\r\n\
                       Authorization: Bearer old_LNSPLACEHOLDER0000000000\r\n\r\n";
        let (upstream_headers, client_response, events) = run_gate_harness_granted(
            "github_LNSPLACEHOLDER0000000000",
            "github",
            &["test.example.com"],
            request.as_bytes().to_vec(),
            HostResponse::Deny,
            "test.example.com:443",
        )
        .await;
        assert!(upstream_headers.is_empty(), "{upstream_headers}");
        let (_, reason, line) = crate::blocked::tests::parse(&client_response);
        assert_eq!(reason, Some("placeholder-no-grant"));
        assert!(line.contains("the grant is gone."), "{line}");
        let refused = events
            .iter()
            .find(|e| e["type"] == "audit_event" && e["result"] == "failure")
            .unwrap_or_else(|| panic!("no refusal audited: {events:?}"));
        assert_eq!(refused["metadata"]["reason"], "placeholder-no-grant");
        assert!(
            refused["metadata"].get("credential_id").is_none(),
            "{refused}"
        );
    }

    #[tokio::test]
    async fn a_granted_placeholder_on_its_own_host_still_reaches_the_credential_gate() {
        let placeholder = "github_LNSPLACEHOLDER0000000000";
        let request = format!(
            "GET /issues HTTP/1.1\r\nHost: test.example.com\r\n\
             Authorization: Bearer {placeholder}\r\n\r\n"
        );
        let (_, client_response, events) = run_gate_harness_granted(
            placeholder,
            "github",
            &["test.example.com"],
            request.into_bytes(),
            HostResponse::Deny,
            "test.example.com:443",
        )
        .await;
        assert_eq!(
            crate::blocked::tests::parse(&client_response).1,
            Some("credential-gate")
        );
        assert!(events.iter().any(|e| e["type"] == "credential_pending"));
    }

    #[tokio::test]
    async fn mitm_gate_arm_and_allow_re_injects_real_credential() {
        // End-to-end: the request carries a placeholder, the gate holds
        // it, the host arms an Authorization header and allows, and the
        // upstream sees the real Bearer token (placeholder gone).
        let placeholder = "ghp_LNSPLACEHOLDER0000000000000000000000";
        let request = format!(
            "GET /issues HTTP/1.1\r\nHost: test.example.com\r\n\
             Authorization: Bearer {placeholder}\r\n\r\n"
        );
        let (upstream_headers, client_response, events) = run_gate_harness(
            placeholder,
            "github",
            request.into_bytes(),
            HostResponse::ArmAndAllow {
                domain: "test.example.com".to_string(),
                injection: CredentialInjection {
                    credential_id: "some-credential".into(),
                    placeholder: None,
                    header: "Authorization".to_string(),
                    value: "Bearer real-secret".to_string(),
                    body: None,
                    rules: vec![],
                },
            },
            "test.example.com",
        )
        .await;

        assert!(
            upstream_headers.contains("Authorization: Bearer real-secret"),
            "upstream should see armed credential: {upstream_headers}"
        );
        assert!(
            !upstream_headers.contains(placeholder),
            "placeholder must not reach upstream: {upstream_headers}"
        );
        assert!(client_response.contains("200 OK"), "{client_response}");

        // Sequence: credential_pending emitted, then success audit_event.
        let kinds: Vec<&str> = events
            .iter()
            .map(|e| e["type"].as_str().unwrap_or(""))
            .collect();
        assert!(
            kinds.contains(&"credential_pending"),
            "credential_pending must be emitted: {kinds:?}"
        );
        let success = events
            .iter()
            .find(|e| e["type"] == "audit_event" && e["result"] == "success");
        assert!(success.is_some(), "expected success audit_event: {kinds:?}");
    }

    #[tokio::test]
    async fn mitm_gate_arm_and_allow_matches_wildcard_domain_injection() {
        // Regression: the post-Allow rebuild must resolve the armed
        // credential through the same pattern matching as the CONNECT path
        // (wildcards, case-insensitive), not an exact host-key lookup. A
        // credential armed under `*.example.com` must satisfy a request to
        // `test.example.com` — otherwise the user Allows, the host arms
        // correctly, and the request is still 403'd as policy-frame-missing.
        let placeholder = "ghp_LNSPLACEHOLDER0000000000000000000000";
        let request = format!(
            "GET /issues HTTP/1.1\r\nHost: test.example.com\r\n\
             Authorization: Bearer {placeholder}\r\n\r\n"
        );
        let (upstream_headers, client_response, _events) = run_gate_harness(
            placeholder,
            "github",
            request.into_bytes(),
            HostResponse::ArmAndAllow {
                domain: "*.example.com".to_string(),
                injection: CredentialInjection {
                    credential_id: "some-credential".into(),
                    placeholder: None,
                    header: "Authorization".to_string(),
                    value: "Bearer real-secret".to_string(),
                    body: None,
                    rules: vec![],
                },
            },
            "test.example.com",
        )
        .await;

        assert!(
            upstream_headers.contains("Authorization: Bearer real-secret"),
            "wildcard-domain credential must be armed via pattern match: {upstream_headers}"
        );
        assert!(
            !upstream_headers.contains(placeholder),
            "placeholder must not reach upstream: {upstream_headers}"
        );
        assert!(client_response.contains("200 OK"), "{client_response}");
    }

    #[tokio::test]
    async fn mitm_gate_arm_and_allow_matches_port_specific_domain_injection() {
        // Regression: a credential armed under an explicit `host:port`
        // pattern must satisfy the request whose CONNECT target carries
        // that port. The post-Allow rebuild matches against the
        // port-bearing `match_host`, not the port-stripped SNI hostname —
        // otherwise `injection_matches("test.example.com:8443",
        // "test.example.com")` is false, the placeholder survives the
        // re-scan, and the user's Allow is wrongly 403'd as
        // policy-frame-missing.
        let placeholder = "ghp_LNSPLACEHOLDER0000000000000000000000";
        let request = format!(
            "GET /issues HTTP/1.1\r\nHost: test.example.com:8443\r\n\
             Authorization: Bearer {placeholder}\r\n\r\n"
        );
        let (upstream_headers, client_response, _events) = run_gate_harness(
            placeholder,
            "github",
            request.into_bytes(),
            HostResponse::ArmAndAllow {
                domain: "test.example.com:8443".to_string(),
                injection: CredentialInjection {
                    credential_id: "some-credential".into(),
                    placeholder: None,
                    header: "Authorization".to_string(),
                    value: "Bearer real-secret".to_string(),
                    body: None,
                    rules: vec![],
                },
            },
            "test.example.com:8443",
        )
        .await;

        assert!(
            upstream_headers.contains("Authorization: Bearer real-secret"),
            "port-specific credential must be armed via host:port match: {upstream_headers}"
        );
        assert!(
            !upstream_headers.contains(placeholder),
            "placeholder must not reach upstream: {upstream_headers}"
        );
        assert!(client_response.contains("200 OK"), "{client_response}");
    }

    #[tokio::test]
    async fn mitm_gate_deny_fails_held_request_closed() {
        // The user explicitly denies — the held request 403s and never
        // touches upstream.
        let placeholder = "ghp_LNSPLACEHOLDER0000000000000000000000";
        let request = format!(
            "GET /issues HTTP/1.1\r\nHost: test.example.com\r\n\
             Authorization: Bearer {placeholder}\r\n\r\n"
        );
        let (upstream_headers, client_response, events) = run_gate_harness(
            placeholder,
            "github",
            request.into_bytes(),
            HostResponse::Deny,
            "test.example.com",
        )
        .await;

        assert!(
            upstream_headers.is_empty(),
            "upstream must not be contacted on deny: {upstream_headers}"
        );
        crate::blocked::tests::assert_blocked(
            &client_response,
            crate::blocked::BlockReason::CredentialGate,
            "Blocked by sandbox egress policy: GET test.example.com/issues (reason: credential-gate). \
             This is not a response from test.example.com.",
        );
        assert!(!client_response.contains(placeholder), "{client_response}");
        let denied = events.iter().find(|e| {
            e["type"] == "audit_event" && e["metadata"]["credential_gate_denied"] == true
        });
        assert!(denied.is_some(), "expected credential_gate_denied audit");
        assert_eq!(denied.unwrap()["metadata"]["reason"], "user-denied");
    }

    #[tokio::test]
    async fn mitm_gate_allow_without_arming_fails_closed_via_rescan() {
        // Contract violation: host resolves Allow without first arming
        // any injection. The defensive re-scan catches the surviving
        // placeholder and 403s the request — placeholder never reaches
        // upstream. Pins the protective behavior added for #3.
        let placeholder = "ghp_LNSPLACEHOLDER0000000000000000000000";
        let request = format!(
            "GET /issues HTTP/1.1\r\nHost: test.example.com\r\n\
             Authorization: Bearer {placeholder}\r\n\r\n"
        );
        let (upstream_headers, client_response, events) = run_gate_harness(
            placeholder,
            "github",
            request.into_bytes(),
            HostResponse::AllowWithoutArming,
            "test.example.com",
        )
        .await;

        assert!(
            upstream_headers.is_empty(),
            "upstream must not be contacted when arming missing: {upstream_headers}"
        );
        assert!(
            client_response.contains("403 Forbidden"),
            "client should see 403: {client_response}"
        );
        let denied = events.iter().find(|e| {
            e["type"] == "audit_event" && e["metadata"]["credential_gate_denied"] == true
        });
        assert!(denied.is_some(), "expected credential_gate_denied audit");
        assert_eq!(
            denied.unwrap()["metadata"]["reason"],
            "policy-frame-missing"
        );
    }

    #[tokio::test]
    async fn mitm_gate_arm_and_allow_refreshes_uri_placeholder_map() {
        // The placeholder lives in the request URI (uriPlaceholder
        // credential), not a header. Before the fix for #1,
        // `ctx.placeholder_map` was captured at CONNECT time and never
        // refreshed — Allow would arm `uri_placeholder_injections` in
        // state, but rewrite_uri_placeholders would keep using the stale
        // ctx map and forward the placeholder upstream verbatim.
        // After the fix, the Allow path re-reads
        // `state.uri_placeholder_injections` so the substitution actually
        // happens.
        let placeholder = "__lens_cred:telegram_bot__";
        let request =
            format!("GET /bot{placeholder}/sendMessage HTTP/1.1\r\nHost: test.example.com\r\n\r\n");
        // Host arms a URI placeholder via state mutation; we can't reuse
        // the HostResponse::ArmAndAllow branch (which writes header
        // injections), so do it inline.
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();

        let ca = EphemeralCa::new().unwrap();
        let hostname = "test.example.com";

        let (state, mut audit_rx) = crate::proxy::tests::test_state();
        state
            .placeholder_index
            .write()
            .unwrap()
            .insert(placeholder.to_string(), "telegram_bot".to_string());
        state.decision_timeout_override(Duration::from_secs(1));

        let state_for_host = state.clone();
        let host_handle = tokio::spawn(async move {
            while let Some(raw) = audit_rx.recv().await {
                let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
                if v["type"] == "credential_pending" {
                    let id = v["id"].as_str().unwrap().to_string();
                    state_for_host
                        .uri_placeholder_injections
                        .write()
                        .unwrap()
                        .insert(
                            "test.example.com".to_string(),
                            vec![uri_placeholder(placeholder, "123:REAL-TOKEN")],
                        );
                    crate::gate::resolve_credential_pending(
                        &state_for_host,
                        &id,
                        crate::protocol::CredentialDecisionKind::Allow,
                    );
                    return;
                }
            }
        });

        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let server_config = test_tls_server_config(&ca, hostname);

        let upstream_handle = tokio::spawn(async move {
            let (stream, _) = upstream_listener.accept().await.unwrap();
            let acceptor = TlsAcceptor::from(server_config);
            let mut tls = acceptor.accept(stream).await.unwrap();
            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                let n = tls.read(&mut byte).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.push(byte[0]);
                if buf.len() >= 4 && buf[buf.len() - 4..] == *b"\r\n\r\n" {
                    break;
                }
            }
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .ok();
            tls.shutdown().await.ok();
            String::from_utf8_lossy(&buf).to_string()
        });

        let upstream_stream = TcpStream::connect(upstream_addr).await.unwrap();

        let client_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();
        let root_store = ca_root_store(&ca);

        let req_bytes = request.into_bytes();
        let client_handle = tokio::spawn(async move {
            let stream = TcpStream::connect(client_addr).await.unwrap();
            let client_config = rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(client_config));
            let server_name = ServerName::try_from(hostname.to_string()).unwrap();
            let mut tls = connector.connect(server_name, stream).await.unwrap();
            tls.write_all(&req_bytes).await.unwrap();
            let mut buf = Vec::new();
            let _ = tls.read_to_end(&mut buf).await;
            String::from_utf8_lossy(&buf).to_string()
        });

        let (client_stream, _) = client_listener.accept().await.unwrap();
        let audit_tx = state.audit_tx.lock().unwrap().clone();
        // ctx.placeholder_map intentionally stale (empty) — pinpointing
        // that the Allow path refreshes from state rather than relying
        // on this captured snapshot.
        let test_actor =
            crate::peer_process::ActorContext::resolve("10.0.0.5:44000".parse().unwrap());
        let test_ctx = MitmContext {
            injections: &[],
            http_rules: &[],
            ca: &ca,
            audit_tx: &audit_tx,
            extra_ca_certs: &[],
            placeholder_map: &[],
            state: &state,
            match_host: hostname,
            actor: &test_actor,
            gate_deferred: false,
        };
        let mitm_server_config = build_ephemeral_server_config(&ca, hostname).unwrap();
        let acceptor = TlsAcceptor::from(mitm_server_config);
        let tls_client_stream = acceptor.accept(client_stream).await.unwrap();
        let (tls_client, modified, meta) =
            mitm_inject_after_accept(tls_client_stream, hostname, &test_ctx, true)
                .await
                .expect("mitm_inject_after_accept should succeed on Allow + armed");

        let ca_root_store = ca_root_store(&ca);
        let mut tls_upstream =
            connect_upstream_tls(upstream_stream, hostname, Some(ca_root_store), &[])
                .await
                .unwrap();
        tls_upstream.write_all(modified.as_bytes()).await.unwrap();
        tls_upstream.write_all(b"\r\n\r\n").await.unwrap();
        let _ = forward_or_bridge(tls_client, tls_upstream, &meta).await;

        let upstream_headers = upstream_handle.await.unwrap();
        let client_response = client_handle.await.unwrap();
        host_handle.abort();

        assert!(
            upstream_headers.contains("/bot123:REAL-TOKEN/sendMessage"),
            "URL placeholder must be substituted from refreshed state: {upstream_headers}"
        );
        assert!(
            !upstream_headers.contains(placeholder),
            "stale placeholder leaked: {upstream_headers}"
        );
        assert!(client_response.contains("200 OK"), "{client_response}");
    }

    #[tokio::test]
    async fn mitm_gate_multi_credential_request_arms_each_and_forwards() {
        // One request that carries placeholders for two distinct
        // credentials must trigger a dialog per credential, not a single
        // dialog that arbitrarily 403s the other as `policy-frame-missing`.
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();

        let ca = EphemeralCa::new().unwrap();
        let hostname = "test.example.com";
        let github_ph = "ghp_LNSPLACEHOLDER0000000000000000000000";
        let openai_ph = "sk-LNSPLACEHOLDER000000000000000000000000";

        let (state, mut audit_rx) = crate::proxy::tests::test_state();
        {
            let mut idx = state.placeholder_index.write().unwrap();
            idx.insert(github_ph.into(), "github".into());
            idx.insert(openai_ph.into(), "openai".into());
            let mut granted = state.granted_placeholders.write().unwrap();
            granted.grant(github_ph, "github", &["test.example.com".to_string()]);
            granted.grant(openai_ph, "openai", &["test.example.com".to_string()]);
        }
        state.decision_timeout_override(Duration::from_secs(1));

        let state_for_host = state.clone();
        let events_sink: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink_for_host = events_sink.clone();
        let host_handle = tokio::spawn(async move {
            // First Allow arms only github; second Allow arms openai. The
            // gate must serialize the dialogs and the rescan must succeed
            // only after both arms land.
            let mut seen = 0;
            while let Some(raw) = audit_rx.recv().await {
                let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
                let is_pending = v["type"] == "credential_pending";
                sink_for_host.lock().unwrap().push(v.clone());
                if is_pending {
                    seen += 1;
                    let id = v["id"].as_str().unwrap().to_string();
                    let cred = v["credentialId"].as_str().unwrap().to_string();
                    let injection = if cred == "github" {
                        CredentialInjection {
                            credential_id: "some-credential".into(),
                            placeholder: None,
                            header: "Authorization".into(),
                            value: "Bearer real-github".into(),
                            body: None,
                            rules: vec![],
                        }
                    } else {
                        CredentialInjection {
                            credential_id: "some-credential".into(),
                            placeholder: None,
                            header: "X-OpenAI-Key".into(),
                            value: "real-openai".into(),
                            body: None,
                            rules: vec![],
                        }
                    };
                    let mut map = state_for_host.credential_injections.write().unwrap();
                    map.entry("test.example.com".to_string())
                        .or_default()
                        .push(injection);
                    drop(map);
                    crate::gate::resolve_credential_pending(
                        &state_for_host,
                        &id,
                        crate::protocol::CredentialDecisionKind::Allow,
                    );
                    if seen == 2 {
                        return;
                    }
                }
            }
        });

        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let server_config = test_tls_server_config(&ca, hostname);
        let upstream_handle = tokio::spawn(async move {
            let (stream, _) = upstream_listener.accept().await.unwrap();
            let acceptor = TlsAcceptor::from(server_config);
            let mut tls = acceptor.accept(stream).await.unwrap();
            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                let n = tls.read(&mut byte).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.push(byte[0]);
                if buf.len() >= 4 && buf[buf.len() - 4..] == *b"\r\n\r\n" {
                    break;
                }
            }
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .ok();
            tls.shutdown().await.ok();
            String::from_utf8_lossy(&buf).to_string()
        });
        let upstream_stream = TcpStream::connect(upstream_addr).await.unwrap();

        let client_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();
        let root_store = ca_root_store(&ca);
        let request = format!(
            "POST /multi HTTP/1.1\r\nHost: test.example.com\r\n\
             Authorization: Bearer {github_ph}\r\nX-OpenAI-Key: {openai_ph}\r\n\r\n"
        );
        let req_bytes = request.into_bytes();
        let client_handle = tokio::spawn(async move {
            let stream = TcpStream::connect(client_addr).await.unwrap();
            let client_config = rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(client_config));
            let server_name = ServerName::try_from(hostname.to_string()).unwrap();
            let mut tls = connector.connect(server_name, stream).await.unwrap();
            tls.write_all(&req_bytes).await.unwrap();
            let mut buf = Vec::new();
            let _ = tls.read_to_end(&mut buf).await;
            String::from_utf8_lossy(&buf).to_string()
        });

        let (client_stream, _) = client_listener.accept().await.unwrap();
        let upstream_headers: String = {
            let audit_tx = state.audit_tx.lock().unwrap().clone();
            let test_actor =
                crate::peer_process::ActorContext::resolve("10.0.0.5:44000".parse().unwrap());
            let test_ctx = MitmContext {
                injections: &[],
                http_rules: &[],
                ca: &ca,
                audit_tx: &audit_tx,
                extra_ca_certs: &[],
                placeholder_map: &[],
                state: &state,
                match_host: hostname,
                actor: &test_actor,
                gate_deferred: false,
            };
            let mitm_server_config = build_ephemeral_server_config(&ca, hostname).unwrap();
            let acceptor = TlsAcceptor::from(mitm_server_config);
            let tls_client_stream = acceptor.accept(client_stream).await.unwrap();
            let (tls_client, modified, meta) =
                mitm_inject_after_accept(tls_client_stream, hostname, &test_ctx, true)
                    .await
                    .expect("multi-cred allow + arm should succeed");

            let ca_root_store = ca_root_store(&ca);
            let mut tls_upstream =
                connect_upstream_tls(upstream_stream, hostname, Some(ca_root_store), &[])
                    .await
                    .unwrap();
            tls_upstream.write_all(modified.as_bytes()).await.unwrap();
            tls_upstream.write_all(b"\r\n\r\n").await.unwrap();
            let _ = forward_or_bridge(tls_client, tls_upstream, &meta).await;
            upstream_handle.await.unwrap_or_default()
        };

        let client_response = client_handle.await.unwrap();
        *state.audit_tx.lock().unwrap() = None;
        let _ = tokio::time::timeout(Duration::from_secs(2), host_handle).await;

        let events = std::mem::take(&mut *events_sink.lock().unwrap());
        let pending: Vec<&serde_json::Value> = events
            .iter()
            .filter(|e| e["type"] == "credential_pending")
            .collect();
        assert_eq!(pending.len(), 2, "expected one dialog per credential");
        let creds: std::collections::BTreeSet<&str> = pending
            .iter()
            .map(|e| e["credentialId"].as_str().unwrap())
            .collect();
        assert!(creds.contains("github") && creds.contains("openai"));

        assert!(
            upstream_headers.contains("Authorization: Bearer real-github"),
            "github arm must reach upstream: {upstream_headers}"
        );
        assert!(
            upstream_headers.contains("X-OpenAI-Key: real-openai"),
            "openai arm must reach upstream: {upstream_headers}"
        );
        assert!(!upstream_headers.contains(github_ph));
        assert!(!upstream_headers.contains(openai_ph));
        assert!(client_response.contains("200 OK"), "{client_response}");
    }

    #[tokio::test]
    async fn a_tcp_cidr_deny_blocks_the_mitm_dial() {
        // An `egress.tcp` CIDR rule binds by address, so a client that named its
        // destination can only be tested against one here, at the dial. Dialling
        // bare would let the same deny hold on the transparent door — which sees
        // an address — and not on this one, and the workload picks the door.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let ca = EphemeralCa::new().unwrap();
        let (state, _rx) = crate::proxy::tests::test_state();
        state.policy.write().unwrap().tcp_egress = crate::routing::parse_tcp_egress(
            &serde_json::json!([{"match": "203.0.113.0/24:443", "verdict": "deny"}]),
        )
        .unwrap();

        let hostname = "db.internal";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let root_store = ca_root_store(&ca);

        let client = tokio::spawn(async move {
            let stream = TcpStream::connect(addr).await.unwrap();
            let config = rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(config));
            let name = ServerName::try_from(hostname.to_string()).unwrap();
            let mut tls = connector.connect(name, stream).await.unwrap();
            tls.write_all(b"GET / HTTP/1.1\r\nHost: db.internal\r\n\r\n")
                .await
                .unwrap();
            let mut buf = Vec::new();
            let _ = tls.read_to_end(&mut buf).await;
        });

        let (client_stream, _) = listener.accept().await.unwrap();
        let actor = crate::peer_process::ActorContext::resolve("10.0.0.5:44000".parse().unwrap());
        let audit_tx = state.audit_tx.lock().unwrap().clone();
        let ctx = MitmContext {
            injections: &[],
            http_rules: &[],
            ca: &ca,
            audit_tx: &audit_tx,
            extra_ca_certs: &[],
            placeholder_map: &[],
            state: &state,
            match_host: hostname,
            actor: &actor,
            gate_deferred: false,
        };
        let server_config = build_ephemeral_server_config(&ca, hostname).unwrap();
        let tls_client = TlsAcceptor::from(server_config)
            .accept(client_stream)
            .await
            .unwrap();

        // The name resolves into the denied range; the dial must refuse rather
        // than reach the origin.
        let err = handle_mitm_pre_accepted(
            tls_client,
            hostname,
            UpstreamMode::DirectTls {
                host: "203.0.113.9".to_string(),
                port: 443,
            },
            &ctx,
        )
        .await
        .expect_err("a tcp deny covering the resolved address must refuse the dial");
        assert!(
            err.to_string().contains("denied by policy"),
            "expected a policy refusal, got: {err}"
        );
        client.abort();
    }
}
