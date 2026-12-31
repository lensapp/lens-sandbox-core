use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::task::JoinSet;

use crate::audit_dedup::Admission;
use crate::routing::{
    HttpRule, RawTarget, RouteOutcome, RouteRule, Scheme, Transport, Verdict,
    find_matching_raw_egress, find_matching_route,
};
use crate::transparent::{self, Protocol};

/// Type-erased stream used for the Lens Sandbox upstream tunnel. Either a raw
/// `TcpStream` (plain HTTP CONNECT proxy) or a `TlsStream<TcpStream>` when
/// the policy URL uses `https://`. The trait alias keeps the public surface
/// short; both `AsyncRead` and `AsyncWrite` are required so the same
/// downstream pipeline (CONNECT handshake, MITM, copy_bidirectional) works
/// for both.
pub trait UpstreamStream: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite + ?Sized> UpstreamStream for T {}

pub type BoxedSandboxStream = Box<dyn UpstreamStream + Send + Unpin>;

/// Lens Sandbox upstream extracted from the policy message.
#[derive(Debug, Clone)]
pub struct SandboxUpstream {
    pub host: String,
    pub port: u16,
    pub auth_header: Option<String>,
    /// `true` when the policy URL used `https://`. We TLS-wrap the TCP socket
    /// before writing the CONNECT envelope so the proxy-auth token doesn't
    /// ride plaintext over an untrusted path (BYOA, cross-region NLB).
    pub tls: bool,
    pub plain_http: UpstreamPlainHttp,
}

/// How a plain-HTTP request reaches the upstream proxy (`proxyUpstreamPlainHttp`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UpstreamPlainHttp {
    /// Open a `CONNECT host:80` tunnel and send the request through it; the Lens Agents gateway accepts only CONNECT.
    #[default]
    Tunnel,
    /// Send a forward-proxy request in absolute form, so the upstream proxy judges it as `http`.
    Forward,
}

impl UpstreamPlainHttp {
    /// The mode a `proxyUpstreamPlainHttp` value names, or `None` for an unknown value.
    pub fn from_policy(value: &str) -> Option<Self> {
        match value {
            "tunnel" => Some(Self::Tunnel),
            "forward" => Some(Self::Forward),
            _ => None,
        }
    }
}

/// Well-known DNS port. The nat chain only redirects DNS over UDP to the stub, so
/// this is also the port whose TCP traffic must keep being dropped rather than
/// offered as a splice — see [`unclassified_splice_decision`].
const DNS_PORT: u16 = 53;

/// Floor and ceiling applied to a DNS record's TTL when pinning its IPs. The
/// floor keeps a 0-TTL answer usable long enough for the follow-up connect; the
/// ceiling bounds how long a stale pin outlives a policy change or a DNS
/// rebind. Values are seconds.
const PIN_TTL_FLOOR_SECS: u64 = 30;
const PIN_TTL_CAP_SECS: u64 = 3600;
/// Hard cap on the TOTAL number of pin entries across all IPs; a
/// prune-expired-then-refuse backstop against unbounded growth — whether from
/// many IPs, or from many distinct names all resolving to one IP (a wildcard
/// rule). Counting total entries rather than distinct IP keys is what bounds
/// both the store and the per-connect linear scan of a single IP's list.
///
/// One cap serves both raw tables, because one pin does: it records the name a
/// lookup was allowed for, not the rule that wanted it. So a workload resolving
/// many `egress.udp` names can crowd out `egress.tcp` pins, and the other way
/// round. What that costs is a raw splice or a datagram for a *hostname* rule,
/// never a permission — an unpinned name simply matches nothing.
const MAX_PINNED_ENTRIES: usize = 4096;

/// An IP pinned from a DNS answer for a hostname `egress.tcp` rule, plus its
/// expiry.
///
/// Stores the originating `qname`, not the winning rule: a DNS caller may skip
/// an earlier caller-scoped deny and pin from a later allow, so admitting a
/// raw-TCP connection must re-evaluate the ordered `tcp_egress` rules for this
/// name against the *connecting* caller — see [`tcp_egress_verdict`]. Storing
/// only the selected allow rule would let a different caller, one an earlier
/// deny would reject, reuse the pin.
#[derive(Debug, Clone)]
pub struct PinnedIp {
    pub qname: String,
    pub expiry: Instant,
}

/// The complete network egress policy as one atomically-published snapshot:
/// the L7 routes and their default verdict/transport, the raw-TCP rules, the
/// live DNS pins, and a generation counter. Every allow / deny / transport
/// decision reads these fields in combination (an L7 verdict falls back to the
/// default; a DNS classification pairs the L7 routes with the tcp rules and the
/// generation; a raw-TCP connect pairs the tcp rules with the pins), so they
/// must move together. Bundling them under one lock makes that consistency
/// structural rather than by-convention: a reader takes a single consistent
/// snapshot and a reload swaps the whole thing at once, so no decision can ever
/// combine fields from two different policy generations.
pub struct NetworkPolicy {
    /// Application-layer routes (`egress.http` / the deprecated `allowedRoutes`),
    /// consulted after protocol classification.
    pub routes: Vec<RouteRule>,
    /// Verdict applied when no `routes` entry matches the host.
    pub default_verdict: Verdict,
    /// Transport applied when no `routes` entry matches the host.
    pub default_transport: Transport,
    /// The `egress.tcp` rules as ONE ordered list, consulted before protocol
    /// classification. `Cidr`/`CidrPort` matchers match the resolved dst IP
    /// directly; `Domain`/`HostPort` matchers match only a dst IP that a live
    /// DNS pin bound to a name the rule covers (the raw path never sees a name,
    /// so hostname rules drive DNS-answer pinning). Both kinds are evaluated in
    /// one ordered pass by [`tcp_egress_verdict`] / `find_matching_raw_egress`,
    /// and the DNS stub gates lookups against the hostname entries of this same
    /// list via `hostname_match_for_caller`.
    pub tcp_egress: Vec<RouteRule>,
    /// The `egress.udp` rules as ONE ordered list, matched exactly as
    /// `tcp_egress` is — the same matchers, the same pins, the same ordered
    /// pass. What it governs, and what the default verdict has to do with it,
    /// is [`crate::policy_schema::Egress::udp`].
    pub udp_egress: Vec<RouteRule>,
    /// IPs pinned from DNS answers of hostname `tcp_egress` names, each carrying
    /// the originating `qname` and a TTL-bounded expiry. Consulted by
    /// [`tcp_egress_verdict`] to match hostname rules against a raw connection.
    pub pins: HashMap<IpAddr, Vec<PinnedIp>>,
    /// Optional LLM routing — where a request the sandbox addressed to one LLM
    /// API actually goes, and what it is translated into. Lives here because a
    /// redirect is an egress decision: the backend it names is judged by the
    /// same `routes` this snapshot carries, and a reload must not leave a route
    /// pointing into a superseded policy's table. `Arc` because every
    /// intercepted request reads it and none of them modifies it.
    pub llm: Arc<crate::llm::LlmRouting>,
    /// Bumped every time the policy is (re)applied. The DNS stub captures it
    /// when it authorizes a lookup and hands it back at pin-insertion time; an
    /// in-flight answer whose generation no longer matches is dropped, so a
    /// lookup authorized under a revoked policy can't reinstate a pin the new
    /// policy's tables no longer cover. Living under the same lock as the rules
    /// is what keeps the capture consistent with the rule reads.
    pub generation: u64,
    /// The classifiers that name the calls of the requests to their
    /// destinations (`network.calls`).
    pub calls: crate::calls::Classifiers,
}

impl NetworkPolicy {
    /// Whether two snapshots express the same egress policy.
    fn egress_eq(&self, other: &Self) -> bool {
        // Destructure so adding a NetworkPolicy field forces a decision here.
        let Self {
            routes,
            default_verdict,
            default_transport,
            tcp_egress,
            udp_egress,
            llm,
            calls,
            pins: _,       // runtime state owned by apply_network_policy
            generation: _, // ditto
        } = self;
        *routes == other.routes
            && *default_verdict == other.default_verdict
            && *default_transport == other.default_transport
            && *tcp_egress == other.tcp_egress
            && *udp_egress == other.udp_egress
            && *llm == other.llm
            && *calls == other.calls
    }
}

impl Default for NetworkPolicy {
    /// The pre-policy state: no routes or tcp rules, and an allow-all default
    /// via the upstream (matching the constructor's historical initial values;
    /// the first policy frame replaces it).
    fn default() -> Self {
        Self {
            routes: Vec::new(),
            default_verdict: Verdict::Allow,
            default_transport: Transport::Upstream,
            tcp_egress: Vec::new(),
            udp_egress: Vec::new(),
            llm: Arc::new(crate::llm::LlmRouting::default()),
            pins: HashMap::new(),
            generation: 0,
            calls: crate::calls::Classifiers::default(),
        }
    }
}

/// A single header injection for a credential bound to a domain.
#[derive(Debug, Clone)]
pub struct CredentialInjection {
    /// The id of the credential whose value this is, as the policy names it.
    pub credential_id: String,
    pub header: String,
    pub value: String,
    pub body: Option<crate::body_field::BodyField>,
    /// Optional path rules. When present, only inject for matching requests.
    /// When empty, inject for all requests to the domain.
    pub rules: Vec<crate::policy_schema::HttpRequestMatch>,
    /// Only a header carrying this placeholder changes; none explicitly sets it unconditionally.
    pub placeholder: Option<String>,
}

/// The value a credential puts in the place of its placeholder in a request line.
#[derive(Clone)]
pub struct UriPlaceholder {
    /// The id of the credential whose value this is, as the policy names it.
    pub credential_id: String,
    pub placeholder: String,
    pub value: String,
}

/// Shared state for the proxy — upstream + routes can be updated at runtime.
pub struct ProxyState {
    pub upstream: Mutex<Option<SandboxUpstream>>,
    /// The complete network egress policy — L7 routes + defaults, raw-TCP
    /// rules, DNS pins, and the generation — under one lock so every egress
    /// decision reads a consistent snapshot and a reload swaps it atomically.
    /// See [`NetworkPolicy`] for why these fields must live together.
    pub policy: RwLock<NetworkPolicy>,
    pub audit_tx: std::sync::Mutex<Option<mpsc::UnboundedSender<String>>>,
    pub(crate) deny_dedup: std::sync::Mutex<crate::audit_dedup::DenyWindows>,
    /// The refusals queued on the audit channel, with when each was refused.
    pub(crate) queued_refusals: std::sync::Mutex<crate::audit_dedup::QueuedRefusals>,
    /// Credential injections received via policy — maps domain to headers.
    /// Used for MITM header injection in the sandbox proxy.
    pub credential_injections: RwLock<HashMap<String, Vec<CredentialInjection>>>,
    /// Ephemeral CA for MITM TLS interception — lazily initialized on first
    /// policy with credentials or HTTP rules.
    pub ephemeral_ca: std::sync::OnceLock<Arc<crate::ca::EphemeralCa>>,
    /// Domain-scoped credential placeholder → real value mapping for URI rewriting.
    /// Keyed by domain (lowercase). Only domains with `uriPlaceholder` injections
    /// trigger MITM for URI rewriting (not globally).
    pub uri_placeholder_injections: RwLock<HashMap<String, Vec<UriPlaceholder>>>,
    /// OAuth token requests the proxy answers itself, keyed by the token
    /// endpoint's domain pattern (lowercase). See [`crate::token_answer`].
    pub token_answers: RwLock<HashMap<String, Vec<crate::token_answer::TokenAnswer>>>,
    /// Extra CA certs to trust for upstream TLS (e.g. proxy CA for self-signed Lens Sandbox).
    pub extra_ca_certs: RwLock<Vec<rustls::pki_types::CertificateDer<'static>>>,
    /// Cached `TlsConnector` for the Lens Sandbox upstream, built from webpki
    /// roots + `extra_ca_certs` on first use. Cleared whenever `extra_ca_certs`
    /// changes so the next CONNECT picks up the updated CA bundle. `TlsConnector`
    /// holds `Arc<ClientConfig>` so cloning is cheap.
    pub(crate) sandbox_tls_connector: RwLock<Option<tokio_rustls::TlsConnector>>,
    /// How this judge dials upstream: marked past the guest's cage, or plain from a host.
    pub egress: Arc<dyn crate::egress::Egress>,
    /// AWS SigV4 signer. Owns the placeholder → real-STS-creds map and the
    /// domain patterns whose requests the MITM pipeline re-signs. Real STS
    /// session credentials live only in this process memory — they never touch
    /// the sandbox filesystem or agent process memory.
    pub aws_signer: crate::signing::AwsSigner,
    /// Just-in-time approval gate: dedup map of host → pending decision +
    /// id → host lookup for inbound `request_decision` frames.
    pub(crate) pending: std::sync::Mutex<crate::gate::PendingTable<crate::protocol::Decision>>,
    /// Sibling table for credential dialogs — see
    /// [`crate::gate::credential_gate_or_deny`].
    pub(crate) credential_pending:
        std::sync::Mutex<crate::gate::PendingTable<crate::protocol::CredentialDecisionKind>>,
    /// Map of placeholder string → credential id, populated from the
    /// policy frame's `credentials` array. The MITM scans outbound
    /// request bytes against this map's keys; a placeholder that survives
    /// injection (its credential is unarmed for the request's domain) makes
    /// the MITM call [`crate::gate::credential_gate_or_deny`] to hold the
    /// request and emit `credential_pending`. Updated atomically on every
    /// policy apply.
    pub placeholder_index: RwLock<HashMap<String, String>>,
    /// Every placeholder the policy granted, with the hosts its credential
    /// names; the MITM refuses one it finds on a request to another host.
    pub(crate) granted_placeholders: RwLock<crate::placeholder_guard::Granted>,
    /// The values the policy gave the sandbox, which no record may hold.
    pub(crate) known_values: RwLock<crate::audited_request::KnownValues>,
    /// Domain patterns of credential injections that are still unarmed
    /// (empty `value`), sourced from [`crate::policy_schema::CredentialInjection::unarmed_domain`]
    /// on each policy apply. A CONNECT target matching any of these is MITM'd
    /// even with no armed injection, so the first, pre-arm use of the
    /// placeholder is decrypted and trips the credential gate instead of
    /// leaking. Scoped per-host via [`Self::intercept_for_unarmed`] rather
    /// than intercepting all egress; empties once every injection is armed.
    pub unarmed_credential_domains: RwLock<Vec<String>>,
    /// How long the gate waits for a developer response before defaulting
    /// to a deny. Mutable for tests; production callers leave it at
    /// `gate::DECISION_TIMEOUT`.
    pub(crate) decision_timeout: std::sync::RwLock<Duration>,
    /// How long [`connect_sandbox_upstream`] waits for the TCP connect and TLS
    /// handshake to the forward-proxy upstream before returning an error.
    /// Mutable for tests; production callers leave it at `UPSTREAM_CONNECT_TIMEOUT`.
    pub(crate) upstream_connect_timeout: std::sync::RwLock<Duration>,
    /// How long an upstream dial waits for its name to resolve before the
    /// door answers `502` with `dns_error`. Mutable for tests; production
    /// callers leave it at [`crate::egress::RESOLVE_TIMEOUT`].
    pub(crate) resolve_timeout: std::sync::RwLock<Duration>,
    /// How long a refused TLS session may take, from its ClientHello to the
    /// answer. Mutable for tests; production callers leave it at
    /// `blocked::DENIED_TUNNEL_TIMEOUT`.
    pub(crate) denied_tunnel_timeout: std::sync::RwLock<Duration>,
    /// Hostnames the supervisor itself needs to resolve before any policy
    /// arrives — chiefly the Lens Sandbox host. The DNS stub checks this list
    /// before the policy-driven `routes`, so the supervisor's bootstrap
    /// `getaddrinfo()` succeeds even with an empty policy. Set once at
    /// construction; never mutated.
    pub bootstrap_dns_allowlist: Vec<String>,
    /// Hostnames the JIT approval gate has allowed this session (lowercased,
    /// bare host). The DNS stub consults this after the policy `routes`, so a
    /// just-approved host resolves immediately — without waiting for the
    /// follow-up `policy` frame (the "allow always" first-request race) and
    /// even for an "allow once" decision that never persists a route. Only a
    /// developer's gate click adds entries, so the workload can't grow it to
    /// open a DNS exfil channel for names nobody approved.
    pub(crate) gate_resolved_hosts: RwLock<HashSet<String>>,
    /// The product a block response names, if the embedder named one (see
    /// [`Self::set_block_label`]); unset, the response is product-neutral.
    block_label: std::sync::OnceLock<String>,
    /// Where this proxy's CAs are installed for the workload to trust: the
    /// system trust store in the guest, nowhere in unit tests and on a host.
    pub(crate) trust_store: Arc<crate::ca::TrustStore>,
}

impl ProxyState {
    /// Wire the audit channel a new connection to the host opened, sending it
    /// first the refusal summaries no channel was connected to take.
    pub fn connect_audit(&self, tx: mpsc::UnboundedSender<String>) {
        let mut audit_tx = self.audit_tx.lock().unwrap();
        for tally in self.deny_dedup.lock().unwrap().take_held() {
            let _ = tx.send(tally.summary().to_string());
        }
        *audit_tx = Some(tx);
    }

    /// The audit channel's consumer wrote or discarded `message`, so it no longer holds it for a later connection.
    pub fn audit_written(&self, message: &str) {
        self.queued_refusals.lock().unwrap().written(message);
    }

    /// Refusals sent on the audit channel that its consumer has not yet said it wrote.
    pub fn unwritten_refusals(&self) -> usize {
        self.queued_refusals.lock().unwrap().len()
    }

    /// Hold, for the next connection, the failure events among `messages`,
    /// those the audit channel took but did not write, oldest first; anything
    /// else is let go. A refusal is held as refused when it was sent. See
    /// [`crate::audit_dedup`].
    pub(crate) fn hold_unwritten<'a>(&self, messages: impl IntoIterator<Item = &'a str>) {
        let now = std::time::SystemTime::now();
        let tallies: Vec<_> = {
            let mut queued = self.queued_refusals.lock().unwrap();
            let tallies = messages
                .into_iter()
                .filter_map(|message| {
                    let refused_at = queued.refused_at(message).unwrap_or(now);
                    crate::audit_dedup::Tally::unwritten(message, refused_at)
                })
                .collect();
            queued.clear();
            tallies
        };
        let mut deny_dedup = self.deny_dedup.lock().unwrap();
        for tally in tallies {
            deny_dedup.hold(tally);
        }
    }

    /// Whether `target_host` matches the domain of any still-unarmed
    /// credential and so must be MITM'd to gate its first use — see
    /// [`Self::unarmed_credential_domains`].
    pub(crate) fn intercept_for_unarmed(&self, target_host: &str) -> bool {
        self.unarmed_credential_domains
            .read()
            .unwrap()
            .iter()
            .any(|pattern| crate::routing::injection_matches(pattern, target_host))
    }

    /// Whether an `llm` route could claim a request to this host, so the
    /// connection has to be intercepted for one to be able to.
    ///
    /// A route this misses is a route that never fires — the request is spliced
    /// through to the API the sandbox named, carrying the key the redirect
    /// exists to withhold.
    pub(crate) fn intercept_for_llm(&self, target_host: &str) -> bool {
        self.policy.read().unwrap().llm.claims_host(target_host)
    }

    /// Whether a refused call covers this `https` host, so the connection has
    /// to be intercepted for its requests to be checked (see
    /// [`crate::refused_call`]).
    pub(crate) fn intercept_for_refused_calls(&self, target_host: &str) -> bool {
        crate::refused_call::covers_destination(
            &self.policy.read().unwrap().routes,
            target_host,
            Some(Scheme::Https),
        )
    }

    /// Whether a token request to this host may be one the proxy answers, so
    /// the connection has to be intercepted for it to be answered.
    pub(crate) fn intercept_for_token_answer(&self, target_host: &str) -> bool {
        self.token_answers
            .read()
            .unwrap()
            .keys()
            .any(|pattern| crate::routing::injection_matches(pattern, target_host))
    }

    /// The request `method` `target` to `host`, as a record keeps it (see
    /// [`crate::audited_request`]).
    pub(crate) fn audited_request(
        &self,
        host: &str,
        method: &str,
        target: &str,
    ) -> crate::audited_request::AuditedRequest {
        self.known_values
            .read()
            .unwrap()
            .audited(host, method, target)
    }

    /// Name the embedding product in every block response: `Forbidden by
    /// <label> sandbox policy`, `Blocked by <label> sandbox egress policy: …`.
    /// Unset, both read `sandbox` alone. Set once, before traffic flows; a
    /// label that is not printable ASCII, is blank or has surrounding spaces,
    /// or is longer than 64 bytes is refused, as is a second call.
    pub fn set_block_label(&self, label: &str) -> Result<(), String> {
        crate::blocked::check_label(label)?;
        self.block_label
            .set(label.to_string())
            .map_err(|_| "the block label is already set".to_string())
    }

    /// The product label for a block response, if the embedder set one.
    pub(crate) fn block_label(&self) -> Option<&str> {
        self.block_label.get().map(String::as_str)
    }

    /// Override the gate timeout. Test-only seam; production keeps the
    /// `gate::DECISION_TIMEOUT` default set at construction.
    #[cfg(test)]
    pub(crate) fn decision_timeout_override(&self, d: Duration) {
        *self.decision_timeout.write().unwrap() = d;
    }
}

/// Collect URI placeholder pairs (placeholder → real value) that match the
/// given target host. Returns an empty vec if no domains match.
pub(crate) fn collect_uri_placeholders(
    state: &ProxyState,
    target_host: &str,
) -> Vec<UriPlaceholder> {
    let map = state.uri_placeholder_injections.read().unwrap();
    let mut matched = Vec::new();
    for (pattern, pairs) in map.iter() {
        if crate::routing::injection_matches(pattern, target_host) {
            matched.extend(pairs.iter().cloned());
        }
    }
    matched
}

/// Collect the token answers whose domain pattern matches the given target
/// host. Returns an empty vec if no domains match.
pub(crate) fn collect_token_answers(
    state: &ProxyState,
    target_host: &str,
) -> Vec<crate::token_answer::TokenAnswer> {
    let map = state.token_answers.read().unwrap();
    let mut matched = Vec::new();
    for (pattern, answers) in map.iter() {
        if crate::routing::injection_matches(pattern, target_host) {
            matched.extend(answers.iter().cloned());
        }
    }
    matched
}

/// Collect header credential injections whose domain pattern matches the
/// given target host. `credential_injections` is keyed by the credential's
/// configured domain *pattern* (wildcards, port-specific, etc.), so matching
/// must go through `injection_matches`, not an exact key lookup — otherwise a
/// credential armed under `*.example.com` would never satisfy a request to
/// `api.example.com`.
pub(crate) fn collect_header_injections(
    state: &ProxyState,
    target_host: &str,
) -> Vec<CredentialInjection> {
    let map = state.credential_injections.read().unwrap();
    let mut matched = Vec::new();
    for (pattern, injs) in map.iter() {
        if crate::routing::injection_matches(pattern, target_host) {
            matched.extend(injs.iter().cloned());
        }
    }
    matched
}

/// The HTTP rules that govern a destination the proxy is about to dial on its
/// own initiative, or the reason that destination is not reachable at all.
///
/// An LLM redirect names a host the sandbox never asked for, so nothing has
/// judged it yet: the CONNECT that opened this session was judged against the
/// host the sandbox *did* name. This is where the backend answers for itself.
/// That is what makes an `llm` block a redirect and not a grant — the backend
/// still needs its own `egress.http` allow rule, and the translated request
/// still has to satisfy that route's HTTP rules.
///
/// Only an explicit `allow` counts. An `ask` would need a developer's answer,
/// and there is no request left to suspend: the sandbox is already mid-session
/// with a route that was approved for a different host.
pub(crate) fn destination_http_rules(
    state: &ProxyState,
    authority: &str,
    caller: Option<&crate::peer_process::PeerProcess>,
) -> Result<Vec<crate::routing::HttpRule>, String> {
    let policy = state.policy.read().unwrap();
    match crate::routing::find_matching_route(&policy.routes, authority, Scheme::Https, caller) {
        crate::routing::RouteOutcome::Matched(rule) if rule.verdict == Verdict::Allow => {
            Ok(rule.http_rules.clone())
        }
        crate::routing::RouteOutcome::Matched(rule) => Err(format!(
            "the egress.http rule covering {authority} says {:?}, not allow",
            rule.verdict
        )),
        crate::routing::RouteOutcome::NoMatch {
            binary_filtered: false,
        } if policy.default_verdict == Verdict::Allow => Ok(Vec::new()),
        crate::routing::RouteOutcome::NoMatch { .. } => {
            Err(format!("no egress.http rule allows {authority}"))
        }
    }
}

/// What the policy's classifiers name the request whose head is `head`, sent
/// to `target_host` (`host:port`) over `scheme`, with `body`, and what its
/// refused calls decide for it.
pub(crate) fn refused_call(
    state: &ProxyState,
    target_host: &str,
    scheme: Scheme,
    head: &str,
    body: crate::refused_call::Body<'_>,
) -> (crate::calls::Call, RefusedCall) {
    let policy = state.policy.read().unwrap();
    let request = crate::refused_call::ReadRequest::from_head(head);
    let call = policy.calls.name(target_host, &request, body);
    let decided = match crate::refused_call::check(
        &policy.routes,
        target_host,
        scheme,
        &request,
        body,
        &call,
    ) {
        crate::refused_call::Decision::Pass => RefusedCall::Pass,
        crate::refused_call::Decision::NeedsBody => RefusedCall::NeedsBody,
        crate::refused_call::Decision::Refuse {
            rule,
            line,
            unchecked,
            name,
        } => {
            // A line that could not check the request did not refuse a name.
            let shown = match unchecked {
                Some(_) => None,
                None => name.or_else(|| call.first().map(str::to_string)),
            };
            RefusedCall::Refuse(crate::blocked::BlockReason::refused_call(
                rule.refusal.as_ref(),
                Some(crate::blocked::RefusingLine {
                    rule: rule.id.clone(),
                    line,
                }),
                unchecked,
                crate::blocked::CallNames {
                    shown,
                    all: call.names().to_vec(),
                },
            ))
        }
    };
    let names_need_body = call.needs_body()
        && crate::refused_call::call_lines_cover(&policy.routes, target_host, scheme);
    match decided {
        RefusedCall::Pass if names_need_body => (call, RefusedCall::NeedsBody),
        decided => (call, decided),
    }
}

/// What the refused calls decide for one request, as a door acts on it.
#[derive(Debug)]
pub(crate) enum RefusedCall {
    Pass,
    /// A refused call, or the call name a line reads, needs the body, still on
    /// the socket.
    NeedsBody,
    Refuse(crate::blocked::BlockReason),
}

/// A request's call, and its refusal when one of the policy's refused calls
/// covers it.
#[derive(Debug)]
pub(crate) struct CheckedCall {
    pub(crate) call: crate::calls::Call,
    pub(crate) refusal: Option<crate::blocked::BlockReason>,
}

/// The call of the request whose head is `head`, and its refusal when one of
/// the policy's refused calls covers it, its body read from `client` when a
/// line needs it or a `call` line reads a name a step reads from it. A body
/// read is kept in `held`, `Transfer-Encoding` undone, for the rest of the
/// request to replay. A body that could not be read whole is refused as one
/// a refused call could not check, whatever else allows it: a body read in
/// part cannot go on. `Err` when the body ends early or its framing is broken.
pub(crate) async fn check_refused_calls<C>(
    state: &ProxyState,
    target_host: &str,
    scheme: Scheme,
    head: &str,
    client: &mut C,
    held: &mut Option<Vec<u8>>,
) -> Result<CheckedCall, String>
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use crate::refused_call::Body;
    let (call, decided) = refused_call(state, target_host, scheme, head, Body::NotRead);
    match decided {
        RefusedCall::Pass => {
            return Ok(CheckedCall {
                call,
                refusal: None,
            });
        }
        RefusedCall::Refuse(block) => {
            return Ok(CheckedCall {
                call,
                refusal: Some(block),
            });
        }
        RefusedCall::NeedsBody => {}
    }
    let read = crate::refused_call::read_body(client, head).await?;
    let body = match &read {
        Ok(bytes) => Body::Read(bytes),
        Err(reason) => Body::Unreadable(*reason),
    };
    let (call, decided) = refused_call(state, target_host, scheme, head, body);
    let read = match read {
        Ok(bytes) => {
            if crate::http_body::determine_body_framing(head) != crate::http_body::BodyFraming::None
            {
                *held = Some(bytes);
            }
            Ok(())
        }
        Err(reason) => Err(reason),
    };
    match (decided, read) {
        (RefusedCall::Refuse(block), _) => Ok(CheckedCall {
            call,
            refusal: Some(block),
        }),
        (_, Err(reason)) => Ok(CheckedCall {
            call,
            refusal: Some(crate::blocked::BlockReason::refused_call(
                None,
                None,
                Some(crate::refused_call::CouldNotCheck::Body(reason)),
                crate::blocked::CallNames::default(),
            )),
        }),
        (RefusedCall::Pass | RefusedCall::NeedsBody, Ok(())) => Ok(CheckedCall {
            call,
            refusal: None,
        }),
    }
}

/// Get or initialize the ephemeral CA for MITM TLS interception.
/// Also installs the CA cert into the system trust store (idempotent).
/// Uses `get_or_init` to ensure only one CA is created under contention.
pub(crate) fn get_or_init_ca(
    state: &ProxyState,
) -> Result<&Arc<crate::ca::EphemeralCa>, Box<dyn std::error::Error + Send + Sync>> {
    Ok(state.ephemeral_ca.get_or_init(|| {
        let ca = Arc::new(
            crate::ca::EphemeralCa::new()
                .unwrap_or_else(|e| panic!("failed to create ephemeral CA: {e}")),
        );
        state.trust_store.install(ca.ca_cert_pem());
        tracing::info!("ephemeral CA generated and installed for MITM (proxy path)");
        ca
    }))
}

const MAX_CONCURRENT_CONNECTIONS: usize = 256;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Bound the TCP connect + TLS handshake to the forward-proxy upstream. Without
/// it, a black-holed upstream (e.g. a stale/unreachable address or a
/// security group that drops the SYN) hangs until the OS TCP stack gives up
/// (~2 min) — long past any client's patience and never reaching the per-CONNECT
/// `HEADER_READ_TIMEOUT`, which only applies once this returns. Kept under that
/// 30s budget so a dead upstream surfaces quickly as a 502 at the callers.
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub struct ProxyServer {
    listen_addr: SocketAddr,
    transparent_listen_addr: SocketAddr,
    dns_stub_listen_addr: SocketAddr,
    extra_listen_ips: Vec<IpAddr>,
    state: Arc<ProxyState>,
}

/// Which handler an accepted connection goes to. The two lanes differ only in
/// that, so they share one accept loop.
#[derive(Clone, Copy)]
enum Lane {
    Explicit,
    Transparent,
}

impl Lane {
    fn kind(self) -> &'static str {
        match self {
            Lane::Explicit => "explicit",
            Lane::Transparent => "transparent",
        }
    }

    /// What a listener on this lane says when it comes up. The two read
    /// differently because operators grep supervisor logs for them.
    fn listening_message(self) -> &'static str {
        match self {
            Lane::Explicit => "local CONNECT proxy listening",
            Lane::Transparent => "transparent redirect listener running",
        }
    }
}

/// What [`ProxyServer::lane_addrs`] returns: one address list per lane.
struct LaneAddrs {
    explicit: Vec<SocketAddr>,
    transparent: Vec<SocketAddr>,
    dns: Vec<SocketAddr>,
}

/// Every address a listener binds: the primary first, then one per extra IP on
/// the primary's port.
///
/// Duplicates are folded away. The extra IPs come from configuration, nothing
/// stops that configuration repeating loopback or an address twice, and the
/// second `bind` of the same address fails — which would take the whole proxy
/// down for a harmless mistake.
fn listen_addrs(primary: SocketAddr, extra: &[IpAddr]) -> Vec<SocketAddr> {
    let mut addrs = vec![primary];
    for ip in extra {
        let addr = SocketAddr::new(*ip, primary.port());
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    addrs
}

/// Bind every address, or fail naming the one that would not bind.
///
/// All or nothing: a listener that is silently missing is a cage with a hole in
/// it, so a partial success is reported as a failure.
fn bind_all(addrs: &[SocketAddr], lane: Lane) -> Result<Vec<TcpListener>, String> {
    let kind = lane.kind();
    let mut listeners = Vec::with_capacity(addrs.len());
    for addr in addrs {
        let listener =
            crate::listen::tcp(*addr).map_err(|e| format!("{kind} proxy bind {addr}: {e}"))?;
        tracing::info!(kind, addr = %addr, "{}", lane.listening_message());
        listeners.push(listener);
    }
    Ok(listeners)
}

/// True when no redirect rewrote this connection, so its reported "original
/// destination" is not a destination at all.
///
/// Two shapes, both reachable only by dialling the listener directly:
///
///  * Loopback. The nat chain's `oifname "lo" return` rule should keep it out
///    of here; this catches what slips through, such as a manual
///    `curl 127.0.0.1:3129`.
///  * The listener's own address. Conntrack has no rewritten tuple to report,
///    so it reports where the packet actually went — here. Treating that as a
///    destination would splice the listener to itself, once per dial, until the
///    connection semaphore saturates. Only reachable since the listener may
///    bind an address other than loopback (see `config::EXTRA_LISTEN_IPS_ENV`).
///
/// A redirected connection always names a destination that is not the listener,
/// so nothing legitimate is refused here.
fn is_unredirected(orig_dst: SocketAddr, local: Option<SocketAddr>) -> bool {
    orig_dst.ip().is_loopback() || local == Some(orig_dst)
}

/// Accept forever on one listener, handing each connection to its lane.
///
/// Never returns: every error path continues the loop. It ends only by panic or
/// by abort, so the caller cannot learn which listener died from a return value
/// — see `run`, which keeps the names beside the `JoinSet` instead.
async fn accept_loop(
    listener: TcpListener,
    lane: Lane,
    semaphore: Arc<Semaphore>,
    state: Arc<ProxyState>,
) {
    let kind = lane.kind();
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(kind, "proxy accept error: {e}");
                continue;
            }
        };
        let permit = match semaphore.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                tracing::warn!(kind, peer = %peer, "proxy connection limit reached, dropping");
                drop(stream);
                continue;
            }
        };
        let state = state.clone();
        tokio::spawn(async move {
            let result = match lane {
                Lane::Explicit => handle_connection(stream, peer, &state).await,
                Lane::Transparent => handle_transparent_connection(stream, peer, state).await,
            };
            if let Err(e) = result {
                tracing::debug!(kind, peer = %peer, "proxy connection error: {e}");
            }
            drop(permit);
        });
    }
}

impl ProxyState {
    /// The state a host embedder builds: it judges with [`crate::egress::HostEgress`], intercepts with a CA the embedder owns, and never installs it into the system trust store — the embedder hands the guest `ca_cert_pem` itself.
    pub fn for_host(
        ca: Arc<crate::ca::EphemeralCa>,
        bootstrap_dns_allowlist: Vec<String>,
    ) -> Arc<Self> {
        Self::for_host_with_egress(
            ca,
            bootstrap_dns_allowlist,
            Arc::new(crate::egress::HostEgress),
        )
    }

    /// [`Self::for_host`], dialling every upstream through `egress`.
    ///
    /// Each door resolves an upstream name with [`crate::egress::Egress::resolve`]
    /// and opens the socket with [`crate::egress::Egress::connect`]; the SSRF
    /// floor and the `egress.tcp` table run between the two whatever `egress`
    /// is. An embedder that has a better resolver than the default, such as the
    /// system resolver of a Mac, which follows a VPN and its split DNS, wraps
    /// [`crate::egress::HostEgress`]: it overrides `resolve` and hands
    /// `connect` and `bind_udp` to `HostEgress`, so the host's own addresses
    /// stay refused.
    pub fn for_host_with_egress(
        ca: Arc<crate::ca::EphemeralCa>,
        bootstrap_dns_allowlist: Vec<String>,
        egress: Arc<dyn crate::egress::Egress>,
    ) -> Arc<Self> {
        let state = Self::new(
            bootstrap_dns_allowlist,
            egress,
            Arc::new(crate::ca::TrustStore::nowhere()),
        );
        let _ = state.ephemeral_ca.set(ca);
        state
    }

    pub(crate) fn new(
        bootstrap_dns_allowlist: Vec<String>,
        egress: Arc<dyn crate::egress::Egress>,
        trust_store: Arc<crate::ca::TrustStore>,
    ) -> Arc<Self> {
        Arc::new(ProxyState {
            upstream: Mutex::new(None),
            policy: RwLock::new(NetworkPolicy::default()),
            audit_tx: std::sync::Mutex::new(None),
            deny_dedup: std::sync::Mutex::default(),
            queued_refusals: std::sync::Mutex::default(),
            credential_injections: RwLock::new(HashMap::new()),
            ephemeral_ca: std::sync::OnceLock::new(),
            uri_placeholder_injections: RwLock::new(HashMap::new()),
            token_answers: RwLock::new(HashMap::new()),
            extra_ca_certs: RwLock::new(Vec::new()),
            sandbox_tls_connector: RwLock::new(None),
            egress,
            aws_signer: crate::signing::AwsSigner::new(),
            pending: std::sync::Mutex::new(crate::gate::PendingTable::new()),
            credential_pending: std::sync::Mutex::new(crate::gate::PendingTable::new()),
            placeholder_index: RwLock::new(HashMap::new()),
            granted_placeholders: RwLock::new(crate::placeholder_guard::Granted::default()),
            known_values: RwLock::default(),
            unarmed_credential_domains: RwLock::new(Vec::new()),
            decision_timeout: std::sync::RwLock::new(crate::gate::DECISION_TIMEOUT),
            upstream_connect_timeout: std::sync::RwLock::new(UPSTREAM_CONNECT_TIMEOUT),
            resolve_timeout: std::sync::RwLock::new(crate::egress::RESOLVE_TIMEOUT),
            denied_tunnel_timeout: std::sync::RwLock::new(crate::blocked::DENIED_TUNNEL_TIMEOUT),
            bootstrap_dns_allowlist: bootstrap_dns_allowlist
                .into_iter()
                .map(|h| h.to_ascii_lowercase())
                .collect(),
            gate_resolved_hosts: RwLock::new(HashSet::new()),
            block_label: std::sync::OnceLock::new(),
            trust_store,
        })
    }
}

impl ProxyServer {
    /// A proxy whose CAs go into the host's trust store.
    pub fn new(
        listen_addr: SocketAddr,
        transparent_listen_addr: SocketAddr,
        dns_stub_listen_addr: SocketAddr,
        bootstrap_dns_allowlist: Vec<String>,
    ) -> (Self, Arc<ProxyState>) {
        Self::new_with_trust_store(
            listen_addr,
            transparent_listen_addr,
            dns_stub_listen_addr,
            bootstrap_dns_allowlist,
            crate::ca::TrustStore::host(),
        )
    }

    /// [`Self::new`] for a unit test, whose CAs go nowhere outside it.
    #[cfg(test)]
    pub(crate) fn new_trusting_nowhere(
        listen_addr: SocketAddr,
        transparent_listen_addr: SocketAddr,
        dns_stub_listen_addr: SocketAddr,
        bootstrap_dns_allowlist: Vec<String>,
    ) -> (Self, Arc<ProxyState>) {
        Self::new_with_trust_store(
            listen_addr,
            transparent_listen_addr,
            dns_stub_listen_addr,
            bootstrap_dns_allowlist,
            Arc::new(crate::ca::TrustStore::nowhere()),
        )
    }

    fn new_with_trust_store(
        listen_addr: SocketAddr,
        transparent_listen_addr: SocketAddr,
        dns_stub_listen_addr: SocketAddr,
        bootstrap_dns_allowlist: Vec<String>,
        trust_store: Arc<crate::ca::TrustStore>,
    ) -> (Self, Arc<ProxyState>) {
        let state = ProxyState::new(
            bootstrap_dns_allowlist,
            Arc::new(crate::sock_mark::MarkedEgress),
            trust_store,
        );
        let server = Self {
            listen_addr,
            transparent_listen_addr,
            dns_stub_listen_addr,
            extra_listen_ips: Vec::new(),
            state: state.clone(),
        };
        (server, state)
    }

    /// Also accept redirected traffic on these local addresses, on the same
    /// ports. See `config::EXTRA_LISTEN_IPS_ENV` for why a nested namespace
    /// needs it. The explicit CONNECT proxy is deliberately not included.
    pub fn with_extra_listen_ips(mut self, ips: Vec<IpAddr>) -> Self {
        self.extra_listen_ips = ips;
        self
    }

    /// The addresses each lane binds.
    ///
    /// Derived in one place because the asymmetry between them is a security
    /// property rather than an oversight, and three separate `bind_all` calls
    /// invite a reader to tidy it away. The extra addresses reach the
    /// transparent listener and the DNS stub. They never reach the explicit
    /// CONNECT proxy, which serves the agent process through `HTTPS_PROXY` and
    /// has no business being reachable from a nested namespace.
    fn lane_addrs(&self) -> LaneAddrs {
        LaneAddrs {
            explicit: vec![self.listen_addr],
            transparent: listen_addrs(self.transparent_listen_addr, &self.extra_listen_ips),
            dns: listen_addrs(self.dns_stub_listen_addr, &self.extra_listen_ips),
        }
    }

    pub async fn run(self) -> Result<(), String> {
        let addrs = self.lane_addrs();
        let explicit = bind_all(&addrs.explicit, Lane::Explicit)?;
        let transparent = bind_all(&addrs.transparent, Lane::Transparent)?;
        let dns_listen = addrs.dns;

        // One semaphore spans every listener so a burst on one path can't
        // starve the others of file descriptors or memory.
        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
        let dns_state = self.state.clone();

        let mut lanes = JoinSet::new();
        // A lane task never returns — it ends by panic or by abort, which
        // carries a task id and nothing else. With one listener per address,
        // "a listener ended" does not say which door fell off the cage, so keep
        // the names here where the id can be looked up.
        let mut doors: HashMap<tokio::task::Id, String> = HashMap::new();
        for (listener, lane) in explicit
            .into_iter()
            .map(|l| (l, Lane::Explicit))
            .chain(transparent.into_iter().map(|l| (l, Lane::Transparent)))
        {
            let door = match listener.local_addr() {
                Ok(addr) => format!("{} {addr}", lane.kind()),
                Err(_) => lane.kind().to_string(),
            };
            let handle = lanes.spawn(accept_loop(
                listener,
                lane,
                semaphore.clone(),
                self.state.clone(),
            ));
            doors.insert(handle.id(), door);
        }

        // The UDP relay runs on its own thread, not a task: it judges each
        // datagram synchronously against the kernel queue. Failing to start is
        // not fatal and not a way through — with nothing reading the queue, the
        // filter chain keeps dropping UDP.
        crate::udp_egress::spawn(dns_state.clone());

        let dns_task = tokio::spawn(async move {
            // The stub is best-effort: a bind failure or missing
            // /etc/resolv.conf shouldn't take the whole proxy down, but we
            // do log loudly so the operator notices. UDP/53 from the sandbox
            // stays REDIRECTed to us — it will just start timing out for
            // the sandboxed process, which is the safe degrade.
            if let Err(e) = crate::dns::run(&dns_listen, dns_state).await {
                tracing::error!("dns stub task ended: {e}");
            }
        });

        // Any TCP listener terminating is fatal, and dropping the set aborts
        // the rest. DNS stub failure degrades to "no hostname resolution for
        // sandbox user" — loud log, proxy stays up so explicit-CONNECT traffic
        // keeps flowing.
        let ended = lanes.join_next_with_id().await;
        let door = match &ended {
            Some(Ok((id, ()))) => doors.get(id),
            Some(Err(e)) => doors.get(&e.id()),
            None => None,
        };
        tracing::error!(
            listener = door.map(String::as_str).unwrap_or("unknown"),
            "proxy listener task ended: {ended:?}"
        );
        dns_task.abort();
        Err("proxy listener terminated".into())
    }
}

async fn handle_connection(
    client: TcpStream,
    peer: SocketAddr,
    state: &Arc<ProxyState>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let actor = crate::peer_process::ActorContext::resolve_offloaded(peer).await;
    serve_explicit(client, actor, state.clone()).await
}

/// Judge and serve one explicit-proxy connection whose caller is already known.
pub async fn serve_explicit(
    mut client: TcpStream,
    actor: crate::peer_process::ActorContext,
    state: Arc<ProxyState>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let state = &state;
    // Read unbuffered: for a CONNECT the bytes right after the header are the
    // client's TLS ClientHello, which the tunnel must forward verbatim — a
    // buffered reader would consume and drop them. The timeout is slow-loris defense.
    let request = match tokio::time::timeout(
        HEADER_READ_TIMEOUT,
        read_proxy_request_unbuffered(&mut client),
    )
    .await
    {
        Ok(Ok(request)) => request,
        // Answered rather than dropped: a client left holding a closed socket
        // cannot tell a request the proxy refused from a proxy that is broken.
        Ok(Err(e)) => {
            client.write_all(BAD_REQUEST_RESPONSE).await.ok();
            return Err(e);
        }
        Err(_) => {
            client
                .write_all(b"HTTP/1.1 408 Request Timeout\r\n\r\n")
                .await?;
            return Err("header read timeout".into());
        }
    };

    // Dispatch based on request type
    match request {
        ProxyRequest::Http {
            target_host,
            header_bytes,
        } => {
            return handle_http_forward(client, &target_host, header_bytes, state, &actor).await;
        }
        ProxyRequest::Https {
            target,
            header_bytes,
        } => {
            return handle_https_forward(client, &target, header_bytes, state, &actor).await;
        }
        ProxyRequest::Connect {
            target: target_host,
        } => {
            return handle_connect(client, &target_host, &actor, state).await;
        }
    }
}

/// The effective policy decision for a target: `(verdict, transport,
/// tls_terminate, http_rules, refusal)`, where `refusal` is what a deny tells
/// the client.
type RouteDecision = (
    Verdict,
    Transport,
    bool,
    Vec<HttpRule>,
    crate::blocked::BlockReason,
);

/// Resolve `host` against the route table for `caller`, collapsing the
/// lock-guarded lookup the three proxy handlers share. Returns the effective
/// decision — falling back to the default verdict/transport on a plain host
/// miss — or `None` when a host-matching rule's `binaries` filter excluded the
/// caller, which the handler must fail closed.
fn resolve_route(
    state: &Arc<ProxyState>,
    host: &str,
    scheme: Scheme,
    caller: Option<&crate::peer_process::PeerProcess>,
) -> Option<RouteDecision> {
    // One snapshot: the routes and the defaults they fall back to must come
    // from the same policy generation.
    let policy = state.policy.read().unwrap();
    let default_verdict = policy.default_verdict;
    let default_transport = policy.default_transport;
    match find_matching_route(&policy.routes, host, scheme, caller) {
        RouteOutcome::Matched(rule) => Some((
            rule.verdict,
            rule.transport,
            rule.tls_terminate,
            rule.http_rules.clone(),
            crate::blocked::BlockReason::of_rule(rule.refusal.as_ref()),
        )),
        RouteOutcome::NoMatch {
            binary_filtered: false,
        } => Some((
            default_verdict,
            default_transport,
            false,
            Vec::new(),
            crate::blocked::BlockReason::PolicyDeny,
        )),
        // Host matched but the rule's `binaries` filter excluded the caller:
        // fail closed rather than fall through to the default action.
        RouteOutcome::NoMatch {
            binary_filtered: true,
        } => None,
    }
}

/// What a client is told when the proxy cannot read its request as one it serves.
const BAD_REQUEST_RESPONSE: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

/// What a client is told when the destination was admitted but could not be reached.
const BAD_GATEWAY_RESPONSE: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

/// What a `CONNECT` client is told when the dial to an admitted destination
/// fails, sent before any tunnel opens, and the reason its refusal is audited
/// with when the dial was refused rather than failed.
fn connect_dial_failure_response(
    label: Option<&str>,
    target_host: &str,
    error: &std::io::Error,
) -> (Vec<u8>, Option<DialRefusal>) {
    match dial_refusal(error, target_host) {
        Some(audited) => {
            let refusal =
                crate::blocked::response(label, audited.block_reason(), "CONNECT", target_host, "");
            (refusal, Some(audited))
        }
        None => (failed_dial_response(target_host, error), None),
    }
}

/// How a dial to `target_host` that the egress floor or an `egress.tcp` rule
/// refused is audited on every door, or `None` when `error` is no such refusal.
fn dial_refusal(error: &std::io::Error, target_host: &str) -> Option<DialRefusal> {
    Some(match crate::egress::refusal_of(error)? {
        crate::egress::EgressRefused::Floor(_) | crate::egress::EgressRefused::OwnAddress(_) => {
            DialRefusal {
                reason: BLOCKED_DESTINATION,
                destination: target_host.to_string(),
            }
        }
        crate::egress::EgressRefused::InstanceMetadata(_) => DialRefusal {
            reason: INSTANCE_METADATA,
            destination: target_host.to_string(),
        },
        crate::egress::EgressRefused::Rule(resolved) => DialRefusal {
            reason: "policy-deny",
            destination: resolved.to_string(),
        },
    })
}

/// The `502` a client is told when its dial to `target_host` failed, naming why
/// in `Proxy-Status`.
fn failed_dial_response(target_host: &str, error: &std::io::Error) -> Vec<u8> {
    let body = format!("Sandbox proxy could not connect to {target_host}: {error}\n");
    format!(
        "HTTP/1.1 502 Bad Gateway\r\n\
         Proxy-Status: sandbox; error={}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        dial_proxy_status_error(error),
        body.len()
    )
    .into_bytes()
}

/// How a dial refused before it was made is audited: the reason, and the
/// destination the event names.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DialRefusal {
    reason: &'static str,
    destination: String,
}

impl DialRefusal {
    /// What the record of a request it refused says of it.
    pub(crate) fn metadata(&self) -> serde_json::Map<String, serde_json::Value> {
        [
            ("reason".to_string(), self.reason.into()),
            ("destination".to_string(), self.destination.clone().into()),
        ]
        .into_iter()
        .collect()
    }

    /// What the client is told: the metadata floor says so, every other refusal is `policy-deny`.
    fn block_reason(&self) -> crate::blocked::BlockReason {
        if self.reason == INSTANCE_METADATA {
            crate::blocked::BlockReason::InstanceMetadata
        } else {
            crate::blocked::BlockReason::PolicyDeny
        }
    }
}

/// The audit reason of a destination no sandbox egress reaches: loopback, unspecified, or the host's own address.
const BLOCKED_DESTINATION: &str = "blocked-destination";

/// The audit reason, and the `X-Sandbox-Blocked` code, of the metadata floor.
const INSTANCE_METADATA: &str = "instance-metadata";

/// How a target [`validate_connect_target`] refused is audited and answered.
fn floor_refusal(target: &str) -> (&'static str, crate::blocked::BlockReason) {
    if target_is_instance_metadata(target) {
        (
            INSTANCE_METADATA,
            crate::blocked::BlockReason::InstanceMetadata,
        )
    } else {
        (BLOCKED_DESTINATION, crate::blocked::BlockReason::PolicyDeny)
    }
}

/// Whether `target` (`host`, `host:port` or `[v6]:port`) names an instance metadata service by its address or its name.
fn target_is_instance_metadata(target: &str) -> bool {
    let hostname = target_hostname(target);
    crate::egress::is_instance_metadata_name(hostname)
        || hostname
            .parse::<std::net::IpAddr>()
            .is_ok_and(crate::egress::is_instance_metadata)
}

/// The RFC 9209 `Proxy-Status` error type of a dial that failed.
fn dial_proxy_status_error(error: &std::io::Error) -> &'static str {
    if caused_by::<crate::resolver::ResolveFailed>(error) {
        return "dns_error";
    }
    match error.kind() {
        std::io::ErrorKind::TimedOut => "connection_timeout",
        std::io::ErrorKind::ConnectionRefused => "connection_refused",
        _ => "destination_unavailable",
    }
}

fn caused_by<E: std::error::Error + 'static>(error: &std::io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<E>())
}

/// Tell a `CONNECT` client its dial failed, and audit it as a refusal or as an error.
async fn answer_failed_connect_dial(
    client: &mut TcpStream,
    state: &Arc<ProxyState>,
    target_host: &str,
    error: &std::io::Error,
    actor: &crate::peer_process::ActorContext,
) -> std::io::Result<()> {
    let (response, refused) =
        connect_dial_failure_response(state.block_label(), target_host, error);
    let audit = refused.map_or(DialAudit::Error(502), DialAudit::Refused);
    audit_failed_dial(state, target_host, audit, error, actor);
    client.write_all(&response).await
}

/// The audit `metadata` of a request whose upstream dial failed: the reason,
/// which no policy refusal uses, the RFC 9209 error type the client was told
/// when it was told one, and what failed.
pub(crate) fn failed_dial_metadata(
    error: &(dyn std::error::Error + 'static),
) -> serde_json::Map<String, serde_json::Value> {
    let mut metadata = serde_json::Map::new();
    metadata.insert("reason".into(), "dial-failed".into());
    if let Some(io) = error
        .downcast_ref::<std::io::Error>()
        .filter(|io| !is_tls_setup_failure(io))
    {
        metadata.insert("proxy_status".into(), dial_proxy_status_error(io).into());
    }
    metadata.insert("error".into(), error.to_string().into());
    metadata
}

/// The facts every refusal on this door records, collected once.
struct ForwardRequest<'a> {
    state: &'a Arc<ProxyState>,
    target_host: &'a str,
    method: &'a str,
    path: &'a str,
    /// The request head as the client sent it, never one with a credential
    /// injected. The refusal names its request from this, not from `path`, so
    /// it reads the URL with the same boundaries as every other door.
    head: &'a str,
    actor: &'a crate::peer_process::ActorContext,
}

impl ForwardRequest<'_> {
    /// Refuse this request: record it, tell the client, end the connection.
    ///
    /// The audit reason stays `policy-deny` whatever the detail, because the
    /// relay's notify dispatcher matches on that exact value to raise the
    /// developer's Allow/Skip dialog. `detail` says which rule refused, in the
    /// log.
    async fn deny(
        &self,
        client: &mut TcpStream,
        detail: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.deny_as(client, crate::blocked::BlockReason::PolicyDeny, detail)
            .await
    }

    /// Refuse this request for its target, which no Allow in the dialog opens.
    async fn deny_ambiguous(
        &self,
        client: &mut TcpStream,
        detail: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.deny_as(client, crate::blocked::BlockReason::AmbiguousTarget, detail)
            .await
    }

    async fn deny_as(
        &self,
        client: &mut TcpStream,
        reason: crate::blocked::BlockReason,
        detail: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let shown = self
            .state
            .audited_request(self.target_host, self.method, self.path);
        tracing::info!(
            target = %self.target_host,
            method = %shown.method(),
            path = %shown.path(),
            detail = %self.state.known_values.read().unwrap().redact(detail),
            "HTTP forward proxy request denied by policy rules"
        );
        emit_policy_deny_http(
            self.state,
            self.target_host,
            self.method,
            self.path,
            reason.code(),
            self.actor,
        );
        self.refuse(client, reason).await
    }

    /// Tell the client policy refused this request, for `reason`.
    async fn refuse(
        &self,
        client: &mut TcpStream,
        reason: crate::blocked::BlockReason,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        client
            .write_all(&refusal_for_head(
                self.state.block_label(),
                reason,
                self.target_host,
                self.head,
            ))
            .await?;
        Ok(())
    }
}

/// Handle an HTTP forward proxy request (plain HTTP, not CONNECT).
///
/// The client sent something like `GET http://host:port/path HTTP/1.1`.
/// We apply the same policy routing, credential injection, HTTP rules, and
/// audit as CONNECT+MITM — but without TLS termination since the traffic is
/// already plaintext.
async fn handle_http_forward(
    mut client: TcpStream,
    target_host: &str,
    header_bytes: Vec<u8>,
    state: &Arc<ProxyState>,
    actor: &crate::peer_process::ActorContext,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let header_str = String::from_utf8_lossy(&header_bytes);

    // Parse method and path from request line for HTTP rule enforcement and audit
    let request_line = header_str.lines().next().unwrap_or("UNKNOWN");
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    let method = parts.first().copied().unwrap_or("UNKNOWN");
    let path = crate::decision::origin_target(parts.get(1).copied().unwrap_or("/"));
    let raw_no_query = path.split('?').next().unwrap_or(&path);
    let normalized_path = crate::routing::normalize_path(raw_no_query);
    let refusal = ForwardRequest {
        state,
        target_host,
        method,
        path: &path,
        head: &header_str,
        actor,
    };

    // Validate target: reject CRLF injection and loopback/link-local targets
    if let Err(e) = validate_connect_target(target_host) {
        let (reason, block) = floor_refusal(target_host);
        emit_policy_deny_connect(state, target_host, reason, actor);
        refusal.refuse(&mut client, block).await?;
        return Err(e);
    }

    // A refused call is checked before every other rule, the `egress.tcp`
    // table's included: this door holds the head whatever is done with it. A
    // body it has to read stays held for the rest of the request.
    let mut buffered_body: Option<Vec<u8>> = None;
    let refused = check_refused_calls(
        state,
        target_host,
        Scheme::Http,
        &header_str,
        &mut client,
        &mut buffered_body,
    )
    .await;
    let call = match refused {
        Ok(CheckedCall {
            call,
            refusal: None,
        }) => call,
        Ok(CheckedCall {
            refusal: Some(block),
            ..
        }) => {
            let shown = state.audited_request(target_host, method, &path);
            tracing::info!(target = %target_host, method = %shown.method(), path = %shown.path(), "HTTP forward proxy request is a refused call");
            emit_http_refusal(
                state,
                target_host,
                method,
                &path,
                block.audit_metadata(),
                actor,
            );
            return refusal.refuse(&mut client, block).await;
        }
        Err(detail) => return refusal.deny(&mut client, &detail).await,
    };

    // An `llm` route claims this request and this door cannot honour it: there is
    // no TLS session to redirect, and cleartext is no place to put a backend
    // credential anyway. Refusing is the whole point — passing it on would send
    // the request, with the key the proxy injects, to the very API the redirect
    // exists to withhold it from. Checked before the raw `egress.tcp`
    // passthrough below, which is otherwise final on every door: a claim the
    // proxy cannot honour must never become one it ignores.
    if state
        .policy
        .read()
        .unwrap()
        .llm
        .claims(target_host, &normalized_path)
    {
        return refusal
            .deny(
                &mut client,
                "an llm route claims this request, and it cannot be redirected over cleartext \
                 http; address the api over https so the proxy can intercept it",
            )
            .await;
    }

    // `egress.tcp` claims are final on every door — see `tcp_egress_verdict`.
    // Absolute-form `http://` is port 80, not 443.
    if let Some(decision) = tcp_egress_verdict_for_hostport(state, target_host, 80, actor.process())
    {
        let head =
            rewrite_http_forward_request(&header_str, &path, target_host, Reuse::OneRequestOnly);
        return http_forward_raw_passthrough(
            client,
            target_host,
            &head,
            buffered_body,
            &decision,
            state,
            actor,
        )
        .await;
    }

    // Find the matching route rule (same logic as CONNECT, but scheme is http
    // since the request came in as an absolute-form http:// URL). It comes
    // first because whether the route carries HTTP rules decides how the head
    // below is framed.
    let (verdict, transport, _tls_terminate, domain_http_rules, refused_as) = match resolve_route(
        state,
        target_host,
        Scheme::Http,
        actor.process(),
    ) {
        Some(decision) => decision,
        None => {
            tracing::info!(target = %target_host, method = %method, "HTTP forward proxy DENIED (binary not allowed)");
            emit_policy_deny_http(
                state,
                target_host,
                method,
                &path,
                "binary-not-allowed",
                actor,
            );
            return refusal
                .refuse(&mut client, crate::blocked::BlockReason::BinaryNotAllowed)
                .await;
        }
    };

    // Origin-form rewrite: proxy framing for the inspected path.
    //
    // This door judges the first request on a connection and then splices the
    // rest of it (`copy_bidirectional` below). So where rules apply, the client
    // must not keep the connection for a second request that nothing would
    // judge — `OneRequestOnly` makes the origin close after one response.
    // A refused call judges every request to its host, as a route's rules do.
    let judged_per_request = crate::decision::judged_per_request(
        &state.policy.read().unwrap(),
        &domain_http_rules,
        target_host,
    );
    let reuse = if judged_per_request {
        Reuse::OneRequestOnly
    } else {
        Reuse::AsClientSent
    };

    // Forcing the origin to close is not enough on its own: an upgrade the
    // origin accepts with a 101 turns the rest of this connection into a pipe
    // that `copy_bidirectional` splices unread. Refuse it outright, as the TLS
    // door does, rather than depend on the origin declining.
    if judged_per_request && crate::mitm::is_upgrade_request(&header_str) {
        return refusal
            .deny(&mut client, crate::decision::PLAIN_UPGRADE_REASON)
            .await;
    }

    let relative_request = rewrite_http_forward_request(&header_str, &path, target_host, reuse);

    // Enforce HTTP rules. A body-reading rule reads the body, which is still on
    // the socket unless a refused call read it: the head was read one byte at a
    // time, up to its terminator.
    let mut mcp_request = match crate::decision::judge_rules_reading(
        &domain_http_rules,
        &crate::decision::RequestHead::parse(&header_str, Scheme::Http),
        &call,
        &mut client,
        &mut buffered_body,
    )
    .await
    {
        Ok(admitted) => admitted.mcp,
        Err(denied) if denied.flag == crate::decision::AMBIGUOUS_PATH => {
            return refusal.deny_ambiguous(&mut client, &denied.reason).await;
        }
        Err(denied) => return refusal.deny(&mut client, &denied.reason).await,
    };

    // Collect credential injections for this domain
    let injections = {
        let map = state.credential_injections.read().unwrap();
        let mut matched = Vec::new();
        for (pattern, injs) in map.iter() {
            if crate::routing::injection_matches(pattern, target_host) {
                matched.extend(injs.iter().cloned());
            }
        }
        matched
    };
    let uri_placeholders = collect_uri_placeholders(state, target_host);

    // Inject credentials and apply URI placeholder replacements.
    let header_injected = crate::mitm::inject_headers(&relative_request, &injections);
    let modified = crate::mitm::rewrite_uri_placeholders(&header_injected, &uri_placeholders);

    if modified != header_injected
        && let Some(reason) = crate::decision::ambiguous_target(&modified)
    {
        return refusal.deny_ambiguous(&mut client, reason).await;
    }

    // Re-validate HTTP rules after URI placeholder rewriting (same as MITM path)
    if !uri_placeholders.is_empty() && modified != header_injected && !domain_http_rules.is_empty()
    {
        let rw_line = modified.split("\r\n").next().unwrap_or(&modified);
        let rw_parts: Vec<&str> = rw_line.split_whitespace().collect();
        let rw_raw_path = rw_parts.get(1).unwrap_or(&"/");
        let rw_no_query = rw_raw_path.split('?').next().unwrap_or(rw_raw_path);
        let rw_normalized = crate::routing::normalize_path(rw_no_query);
        let denial = match crate::routing::classify_http_request_for_call(
            &domain_http_rules,
            method,
            &rw_normalized,
            &call,
        ) {
            crate::routing::HttpRuleOutcome::Allow => None,
            crate::routing::HttpRuleOutcome::NoMatch => {
                Some("rewritten URI does not match policy rules".to_string())
            }
            crate::routing::HttpRuleOutcome::Conflict => {
                Some(crate::routing::CONFLICT_REASON.to_string())
            }
            // The credential value moved the request onto a GraphQL rule. The
            // rewrite does not touch the body, so the one already read answers
            // for it; without one there is nothing to judge the new path with.
            crate::routing::HttpRuleOutcome::Graphql(matchers) => match &buffered_body {
                Some(body) => {
                    crate::graphql::check_request(method, rw_raw_path, body, &matchers).err()
                }
                None => Some(
                    "rewritten URI reaches a GraphQL rule, but the body was not read".to_string(),
                ),
            },
            // The same for an MCP rule, but the mirrored headers are re-read
            // from the head that will be sent, not the one that arrived.
            crate::routing::HttpRuleOutcome::Mcp(matchers) => match &buffered_body {
                Some(body) => match crate::mcp::judge(&modified, body, &matchers) {
                    Ok(info) => {
                        mcp_request = Some(info);
                        None
                    }
                    Err(detail) => Some(detail),
                },
                None => {
                    Some("rewritten URI reaches an MCP rule, but the body was not read".to_string())
                }
            },
        };
        if let Some(detail) = denial {
            return refusal.deny(&mut client, &detail).await;
        }
    }

    // Credential injection runs after the rule judged the head, and an injected
    // `Mcp-Name` or `Mcp-Method` would otherwise reach upstream unread. Upstream
    // acts on the head it receives, so that is the one the agreement binds.
    if let Some(info) = &mcp_request
        && let Err(detail) = crate::mcp::check_headers_agree(&modified, info)
    {
        return refusal.deny(&mut client, &detail).await;
    }

    // A credential that also travels in a body field goes in now, after every
    // rule has judged the request. The body is read here if no rule had to.
    if let Err(detail) = crate::body_field::inject_body_fields(
        &mut client,
        &modified,
        &crate::mitm::matching_injections(&relative_request, &injections),
        crate::http_body::determine_body_framing(&header_str),
        &mut buffered_body,
    )
    .await
    {
        return refusal.deny(&mut client, &detail).await;
    }

    let credential_ids =
        crate::mitm::credentials_sent(&relative_request, &injections, &uri_placeholders);
    let sent = (&call, credential_ids);

    // A body that policy had to read is no longer on the socket to relay, so the
    // head must describe it and the bytes must be replayed with it.
    let modified_bytes: Vec<u8> = match &buffered_body {
        Some(body) => {
            let head = crate::http_body::reframe_head_as_content_length(&modified, body.len());
            let mut bytes = format!("{head}\r\n\r\n").into_bytes();
            bytes.extend_from_slice(body);
            bytes
        }
        None => format!("{modified}\r\n\r\n").into_bytes(),
    };

    let effective_transport = match verdict {
        Verdict::Deny => {
            refusal.refuse(&mut client, refused_as).await?;
            tracing::info!(target = %target_host, method = %method, "HTTP forward proxy DENIED");
            emit_policy_deny_http(state, target_host, method, &path, "policy-deny", actor);
            return Ok(());
        }
        Verdict::Ask => {
            let shown = state.audited_request(target_host, method, &path);
            let action_str = format!("{} http://{target_host}{}", shown.method(), shown.path());
            let key = gate_key(target_host);
            let decision = crate::gate::gate_request_or_deny(
                state,
                &key,
                &format!("{method} http://{target_host}{path}"),
                &action_str,
                "policy-ambiguous",
                crate::protocol::Treatment::Inspected,
            )
            .await;
            if !decision.is_allow() {
                emit_gate_denied(state, &action_str, decision);
                refusal
                    .refuse(&mut client, crate::blocked::BlockReason::AskDeclined)
                    .await?;
                tracing::info!(target = %target_host, method = %method, reason = decision.audit_reason(), "HTTP forward proxy DENIED (gated)");
                return Ok(());
            }
            emit_gate_resolved(state, &action_str, decision);
            tracing::info!(target = %target_host, method = %method, reason = decision.audit_reason(), "HTTP forward proxy ALLOWED (gated)");
            transport
        }
        Verdict::Allow => transport,
    };

    match effective_transport {
        Transport::Direct => {
            // Direct connection to upstream — send modified request, relay response
            let mut upstream = match connect_egress_under_policy(
                state,
                target_host,
                80,
                actor.process(),
                Gated::NotAsked,
            )
            .await
            {
                Ok(t) => t,
                Err(e) => {
                    tracing::warn!(
                        target = %target_host,
                        error = %e,
                        "HTTP forward proxy DIRECT dial failed"
                    );
                    // A dial the floor or an `egress.tcp` rule refused is a
                    // refusal, as on the `CONNECT` door; anything else is a
                    // `502` that says why.
                    if let Some(refused) = dial_refusal(&e, target_host) {
                        emit_policy_deny_connect(
                            state,
                            &refused.destination,
                            refused.reason,
                            actor,
                        );
                        refusal.refuse(&mut client, refused.block_reason()).await?;
                    } else {
                        emit_failed_http_dial(state, target_host, method, &path, &e, actor);
                        client
                            .write_all(&failed_dial_response(target_host, &e))
                            .await?;
                    }
                    return Err(
                        format!("HTTP forward proxy direct connect to {target_host}: {e}").into(),
                    );
                }
            };

            tracing::debug!(
                target = %target_host,
                method = %method,
                has_injections = !injections.is_empty(),
                "HTTP forward proxy DIRECT"
            );

            // Audited before the write: one that fails halfway may have sent a
            // credential.
            emit_http_success(state, target_host, method, &path, sent, actor);
            upstream.write_all(&modified_bytes).await?;

            // Relay the rest bidirectionally (request body + response)
            tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
        }
        Transport::Upstream => {
            let opened = async {
                let (upstream, stream) = dial_sandbox_upstream(state).await?;
                match upstream.plain_http {
                    // A CONNECT would make an outer LNS proxy judge this request as https.
                    UpstreamPlainHttp::Forward => {
                        let request = to_upstream_absolute_form(
                            &modified_bytes,
                            target_host,
                            upstream.auth_header.as_deref(),
                        );
                        Ok((stream, request))
                    }
                    // The Lens Agents gateway accepts only CONNECT.
                    UpstreamPlainHttp::Tunnel => {
                        let tunnel = open_tunnel(stream, &upstream, target_host).await?;
                        Ok((tunnel, modified_bytes))
                    }
                }
            };
            let opened: Result<_, Box<dyn std::error::Error + Send + Sync>> = opened.await;
            let (mut upstream_stream, request) = match opened {
                Ok(opened) => opened,
                Err(e) if e.is::<crate::blocked::UpstreamBlocked>() => {
                    emit_http_audit(state, target_host, method, &path, "failure", 403, actor);
                    return refusal
                        .refuse(&mut client, crate::blocked::BlockReason::UpstreamPolicy)
                        .await;
                }
                Err(e) => {
                    let status = tunnel_failure_status(e.as_ref());
                    tracing::warn!(target = %target_host, status, error = %e, "HTTP forward proxy upstream failed");
                    if status == 502 {
                        emit_failed_http_dial(state, target_host, method, &path, e.as_ref(), actor);
                    } else {
                        emit_http_audit(state, target_host, method, &path, "error", status, actor);
                    }
                    client
                        .write_all(&tunnel_failure_response(target_host, e.as_ref()))
                        .await?;
                    return Err(e);
                }
            };
            tracing::debug!(
                target = %target_host,
                method = %method,
                has_injections = !injections.is_empty(),
                "HTTP forward proxy LENS"
            );
            emit_http_success(state, target_host, method, &path, sent, actor);
            upstream_stream.write_all(&request).await?;

            // Relay the rest bidirectionally (request body + response)
            tokio::io::copy_bidirectional(&mut client, &mut upstream_stream).await?;
        }
    }

    Ok(())
}

/// Turn an origin-form request into the absolute form an upstream proxy reads.
fn to_upstream_absolute_form(
    origin_form: &[u8],
    target_host: &str,
    proxy_auth: Option<&str>,
) -> Vec<u8> {
    let line_end = origin_form
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(origin_form.len());
    let request_line = String::from_utf8_lossy(&origin_form[..line_end]);
    let mut parts = request_line.split_whitespace();
    let mut out = match (parts.next(), parts.next(), parts.next()) {
        (Some(method), Some(target), Some(version)) => {
            format!("{method} http://{target_host}{target} {version}")
        }
        _ => request_line.to_string(),
    };
    if let Some(auth) = proxy_auth {
        out.push_str(&format!("\r\nProxy-Authorization: {auth}"));
    }
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&origin_form[line_end..]);
    bytes
}

/// Whether the rewritten head keeps the client's connection semantics or forces
/// the origin to close after one response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reuse {
    /// Leave `Connection`/`Keep-Alive` as the client sent them. Safe wherever
    /// the proxy stays in the loop and judges every request on the connection.
    AsClientSent,
    /// Force `Connection: close`. Required wherever the proxy splices after the
    /// head: everything past it is opaque, so a second request would reach the
    /// origin with its `Proxy-*` headers intact, still in absolute form, and
    /// judged by nothing.
    OneRequestOnly,
}

/// Rewrite an HTTP forward proxy request from absolute URL to relative path.
/// Input:  "GET http://host:port/path HTTP/1.1\r\nHost: ...\r\n..."
/// Output: "GET /path HTTP/1.1\r\nHost: host:port\r\n..."
fn rewrite_http_forward_request(
    header_str: &str,
    path: &str,
    target_host: &str,
    reuse: Reuse,
) -> String {
    let lines: Vec<&str> = header_str.split("\r\n").collect();
    let mut result = Vec::new();

    if let Some(request_line) = lines.first() {
        // Rewrite request line: replace absolute URL with relative path
        let parts: Vec<&str> = request_line.split_whitespace().collect();
        if parts.len() >= 3 {
            result.push(format!("{} {} {}", parts[0], path, parts[2]));
        } else {
            result.push(request_line.to_string());
        }
    }

    // Overwrite Host with the target derived from the absolute URL and
    // strip Proxy-* hop-by-hop headers (RFC 7230 §6.1).
    let mut has_host = false;
    for line in lines.iter().skip(1) {
        if line.is_empty() {
            continue;
        }
        let name = line.split(':').next().unwrap_or("").trim().to_lowercase();
        if name == "host" {
            if !has_host {
                result.push(format!("Host: {target_host}"));
                has_host = true;
            }
            continue;
        }
        if name.starts_with("proxy-") {
            continue;
        }
        // Dropped so the forced `Connection: close` below is the only one.
        if reuse == Reuse::OneRequestOnly && (name == "connection" || name == "keep-alive") {
            continue;
        }
        result.push(line.to_string());
    }

    if !has_host {
        result.insert(1, format!("Host: {target_host}"));
    }

    if reuse == Reuse::OneRequestOnly {
        result.push("Connection: close".to_string());
    }

    result.join("\r\n")
}

/// Handle a CONNECT tunnel request (existing flow).
async fn handle_connect(
    mut client: TcpStream,
    target_host: &str,
    actor: &crate::peer_process::ActorContext,
    state: &Arc<ProxyState>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Validate target: reject CRLF injection and loopback/link-local targets
    if let Err(e) = validate_connect_target(target_host) {
        let (reason, block) = floor_refusal(target_host);
        emit_policy_deny_connect(state, target_host, reason, actor);
        client
            .write_all(&crate::blocked::response(
                state.block_label(),
                block,
                "CONNECT",
                target_host,
                "",
            ))
            .await?;
        return Err(e);
    }

    // `egress.tcp` claims are final on every door — see `tcp_egress_verdict`.
    if let Some(decision) =
        tcp_egress_verdict_for_hostport(state, target_host, 443, actor.process())
    {
        return connect_raw_passthrough(client, target_host, &decision, state, actor).await;
    }

    let HttpsAdmission {
        transport: effective_transport,
        tls_terminate,
        http_rules: domain_http_rules,
        deferred,
    } = match admit_https_destination(state, target_host, actor).await {
        Ok(admission) => admission,
        Err(reason) => return refuse_connect(client, target_host, reason, state, actor).await,
    };

    let hostname = extract_hostname(target_host);

    // Collect credential injections AFTER the gate resolves: accepting an integration
    // offer during a Verdict::Ask hold arms a credential mid-connection, and the resumed
    // request must MITM to inject it. Collecting before the gate would use a stale (empty)
    // snapshot, relay the placeholder upstream, and fail the request. Patterns with an
    // explicit port match host:port; wildcard/hostname-only patterns match on hostname
    // only (e.g. bedrock-runtime.*.amazonaws.com).
    let injections = {
        let matched = collect_header_injections(state, target_host);
        (!matched.is_empty()).then_some(matched)
    };

    match effective_transport {
        Transport::Direct => {
            let uri_placeholders = collect_uri_placeholders(state, target_host);
            // A deferred door has a question to ask before anything leaves, which
            // only the MITM can ask, however the policy has changed since.
            let needs_mitm = deferred
                || needs_interception(
                    state,
                    target_host,
                    injections.as_deref().unwrap_or(&[]),
                    &domain_http_rules,
                    &uri_placeholders,
                );

            // The MITM accepts the client's TLS inside the tunnel and dials only
            // once it has read and judged the request, so the tunnel has to open
            // first. A plain relay has nothing to read, so it dials first: a
            // destination it cannot reach is told as a 502, not as a tunnel that
            // closes empty.
            let relay = if needs_mitm {
                None
            } else {
                match connect_egress_under_policy(
                    state,
                    target_host,
                    443,
                    actor.process(),
                    Gated::NotAsked,
                )
                .await
                {
                    Ok(t) => Some(t),
                    Err(e) => {
                        tracing::warn!(
                            target = %target_host,
                            error = %e,
                            "proxy DIRECT dial failed"
                        );
                        answer_failed_connect_dial(&mut client, state, target_host, &e, actor)
                            .await?;
                        return Err(format!("direct connect to {target_host}: {e}").into());
                    }
                }
            };

            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;

            tracing::debug!(
                target = %target_host,
                has_injections = injections.is_some(),
                has_http_rules = !domain_http_rules.is_empty(),
                has_ephemeral_ca = state.ephemeral_ca.get().is_some(),
                "proxy DIRECT dispatch decision"
            );

            if needs_mitm {
                let ca = get_or_init_ca(state)?;
                let injs = injections.as_deref().unwrap_or(&[]);
                tracing::debug!(target = %target_host, injections = injs.len(), http_rules = domain_http_rules.len(), uri_placeholders = uri_placeholders.len(), "proxy DIRECT+MITM");
                let port = extract_port(target_host, 443);
                let audit_tx = state.audit_tx.lock().unwrap().clone();
                let mode = crate::mitm::UpstreamMode::DirectTls {
                    host: hostname.to_string(),
                    port,
                };
                let extra_certs = state.extra_ca_certs.read().unwrap().clone();
                let ctx = crate::mitm::MitmContext {
                    injections: injs,
                    http_rules: &domain_http_rules,
                    ca,
                    audit_tx: &audit_tx,
                    extra_ca_certs: &extra_certs,
                    placeholder_map: &uri_placeholders,
                    state,
                    match_host: target_host,
                    actor,
                    gate_deferred: deferred,
                };
                crate::mitm::handle_mitm(client, &hostname, mode, &ctx).await?;
            } else if let Some(mut target) = relay {
                // Neither → plain TCP relay, dialled above
                tracing::debug!(target = %target_host, "proxy DIRECT");
                tokio::io::copy_bidirectional(&mut client, &mut target).await?;
            }
        }
        Transport::Upstream => {
            // The proxy answers this host's token requests itself, so its tunnel
            // opens only for a request that is forwarded, and an upstream that
            // refuses the host cannot fail an answer. The CA is made here if it
            // has to be, since an answer cannot survive a splice.
            if deferred || state.intercept_for_token_answer(target_host) {
                let ca = get_or_init_ca(state)?;
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                let audit_tx = state.audit_tx.lock().unwrap().clone();
                let placeholders = collect_uri_placeholders(state, target_host);
                let extra_certs = state.extra_ca_certs.read().unwrap().clone();
                tracing::debug!(target = %target_host, "proxy LENS+MITM (tunnel on demand)");
                let ctx = crate::mitm::MitmContext {
                    injections: injections.as_deref().unwrap_or(&[]),
                    http_rules: &domain_http_rules,
                    ca,
                    audit_tx: &audit_tx,
                    extra_ca_certs: &extra_certs,
                    placeholder_map: &placeholders,
                    state,
                    match_host: target_host,
                    actor,
                    gate_deferred: deferred,
                };
                let mode = crate::mitm::UpstreamMode::TunnelOnDemand {
                    target: target_host.to_string(),
                };
                crate::mitm::handle_mitm(client, &hostname, mode, &ctx).await?;
                return Ok(());
            }

            // Every branch below terminates the connection only where a CA
            // already exists and splices it otherwise, and a redirect cannot
            // survive a splice: it reaches the API the route exists to keep it
            // away from. So the CA is made here if it has to be, exactly as the
            // direct door makes it. In a sandbox it is there already — the
            // policy message that carries the `llm` block installs one with it —
            // and this only repairs a proxy that was given a route before one.
            if state.intercept_for_llm(target_host)
                || state.intercept_for_refused_calls(target_host)
            {
                get_or_init_ca(state)?;
            }

            let mut upstream_stream = match dial_upstream_tunnel(state, target_host, actor).await {
                Ok(tunnel) => tunnel,
                Err(e) if e.is::<crate::blocked::UpstreamBlocked>() => {
                    return refuse_connect(
                        client,
                        target_host,
                        crate::blocked::BlockReason::UpstreamPolicy,
                        state,
                        actor,
                    )
                    .await;
                }
                Err(e) => {
                    client
                        .write_all(&tunnel_failure_response(target_host, e.as_ref()))
                        .await?;
                    return Err(e);
                }
            };

            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;

            let hostname = extract_hostname(target_host);
            let audit_tx = state.audit_tx.lock().unwrap().clone();
            let injs = injections.as_deref().unwrap_or(&[]);
            // Hoist placeholder collection so ALL Lens Sandbox dispatch branches
            // can check it in their MITM guard — not just tls_terminate.
            // Without this, a domain with only uriPlaceholder injections on
            // a non-tls_terminate Lens Sandbox route would bypass MITM entirely,
            // forwarding __lens_cred:..__ upstream unchanged.
            let placeholders = collect_uri_placeholders(state, target_host);

            if tls_terminate {
                if let Some(ca) = state.ephemeral_ca.get() {
                    // Tunnel route: terminate client TLS and re-encrypt to upstream.
                    // Plain HTTP upstreams are handled by the HTTP forward proxy path.
                    tracing::debug!(
                        target = %target_host,
                        injections = injs.len(),
                        "proxy LENS+TLS_TERM"
                    );
                    let mode = crate::mitm::UpstreamMode::TunnelTls(upstream_stream);
                    let extra_certs = state.extra_ca_certs.read().unwrap().clone();
                    let ctx = crate::mitm::MitmContext {
                        injections: injs,
                        http_rules: &domain_http_rules,
                        ca,
                        audit_tx: &audit_tx,
                        extra_ca_certs: &extra_certs,
                        placeholder_map: &placeholders,
                        state,
                        match_host: target_host,
                        actor,
                        gate_deferred: deferred,
                    };
                    crate::mitm::handle_mitm(client, &hostname, mode, &ctx).await?;
                } else {
                    emit_audit(state, target_host, "success", 200, actor);
                    tracing::debug!(target = %target_host, "proxy LENS (passthrough, no CA)");
                    tokio::io::copy_bidirectional(&mut client, &mut upstream_stream).await?;
                }
            } else if needs_interception(
                state,
                target_host,
                injs,
                &domain_http_rules,
                &placeholders,
            ) {
                if let Some(ca) = state.ephemeral_ca.get() {
                    // HTTPS upstream via Lens Sandbox tunnel — MITM to inject credentials,
                    // enforce HTTP rules, or rewrite URI placeholders.
                    tracing::debug!(
                        target = %target_host,
                        injections = injs.len(),
                        http_rules = domain_http_rules.len(),
                        uri_placeholders = placeholders.len(),
                        "proxy LENS+MITM (TLS upstream)"
                    );
                    let mode = crate::mitm::UpstreamMode::TunnelTls(upstream_stream);
                    let extra_certs = state.extra_ca_certs.read().unwrap().clone();
                    let ctx = crate::mitm::MitmContext {
                        injections: injs,
                        http_rules: &domain_http_rules,
                        ca,
                        audit_tx: &audit_tx,
                        extra_ca_certs: &extra_certs,
                        placeholder_map: &placeholders,
                        state,
                        match_host: target_host,
                        actor,
                        gate_deferred: deferred,
                    };
                    crate::mitm::handle_mitm(client, &hostname, mode, &ctx).await?;
                } else {
                    emit_audit(state, target_host, "success", 200, actor);
                    tracing::debug!(target = %target_host, "proxy LENS (passthrough, no CA)");
                    tokio::io::copy_bidirectional(&mut client, &mut upstream_stream).await?;
                }
            } else {
                // No TLS termination, no injections — raw TCP passthrough
                emit_audit(state, target_host, "success", 200, actor);
                tracing::debug!(target = %target_host, "proxy LENS (passthrough)");
                tokio::io::copy_bidirectional(&mut client, &mut upstream_stream).await?;
            }
        }
    }

    Ok(())
}

/// Refuse a `CONNECT` to `target_host` for `reason`. Said inside the tunnel,
/// where the client shows it; a host no certificate can be made for is told on
/// the `CONNECT`. Audited once it is said (see [`emit_refused_https`]).
async fn refuse_connect(
    mut client: TcpStream,
    target_host: &str,
    reason: crate::blocked::BlockReason,
    state: &Arc<ProxyState>,
    actor: &crate::peer_process::ActorContext,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let session_bound = *state.denied_tunnel_timeout.read().unwrap();
    let answered = match get_or_init_ca(state).and_then(|ca| {
        crate::mitm::build_ephemeral_server_config(ca, &extract_hostname(target_host))
    }) {
        Ok(config) => {
            crate::blocked::answer_in_tunnel(
                client,
                config,
                state.block_label(),
                target_host,
                reason.clone(),
                session_bound,
            )
            .await
        }
        Err(_) => client
            .write_all(&crate::blocked::response(
                state.block_label(),
                reason.clone(),
                "CONNECT",
                target_host,
                "",
            ))
            .await
            .map(|()| None)
            .map_err(Into::into),
    };
    let seen = answered.as_ref().ok().and_then(Option::as_ref);
    emit_refused_https(state, target_host, &reason, seen, actor);
    answered.map(|_| ())
}

/// The policy an HTTPS destination was admitted under.
struct HttpsAdmission {
    transport: Transport,
    tls_terminate: bool,
    http_rules: Vec<HttpRule>,
    /// Admitted without asking, for its token answers ([`defers_to_token_answers`]).
    deferred: bool,
}

/// Admit an HTTPS destination, written `host:port`, the way a `CONNECT` to it
/// is admitted: its `egress.http` route for the `https` scheme, then a deny or
/// the developer's answer. Every door that names an HTTPS origin this way
/// shares it, so a destination is decided once however a client reaches it, and
/// an answer raised by one door — the same action, under the same key — covers
/// the others.
///
/// `Err` is a refusal, already logged; the caller tells its client in its own
/// framing, then audits it (see [`emit_refused_https`]).
async fn admit_https_destination(
    state: &Arc<ProxyState>,
    target_host: &str,
    actor: &crate::peer_process::ActorContext,
) -> Result<HttpsAdmission, crate::blocked::BlockReason> {
    // Find the matching route rule (first match wins, preserving order/specificity).
    // CONNECT is always HTTPS — plain HTTP uses the absolute-form forward path.
    let Some((verdict, transport, tls_terminate, http_rules, refused_as)) =
        resolve_route(state, target_host, Scheme::Https, actor.process())
    else {
        tracing::info!(target = %target_host, "proxy DENIED (binary not allowed)");
        return Err(crate::blocked::BlockReason::BinaryNotAllowed);
    };

    let deferred = verdict == Verdict::Ask && defers_to_token_answers(state, target_host);
    match verdict {
        Verdict::Deny => {
            tracing::info!(target = %target_host, "proxy DENIED");
            return Err(refused_as);
        }
        Verdict::Ask if deferred => {
            tracing::info!(target = %target_host, "proxy ADMITTED for token answers (forwarded requests are gated)");
        }
        Verdict::Ask => {
            let action_str = format!("CONNECT {target_host}");
            let key = gate_key(target_host);
            let decision = crate::gate::gate_or_deny(
                state,
                &key,
                &action_str,
                "policy-ambiguous",
                crate::protocol::Treatment::Inspected,
            )
            .await;
            if !decision.is_allow() {
                emit_gate_denied(state, &action_str, decision);
                tracing::info!(target = %target_host, reason = decision.audit_reason(), "proxy DENIED (gated)");
                return Err(crate::blocked::BlockReason::AskDeclined);
            }
            emit_gate_resolved(state, &action_str, decision);
            tracing::info!(target = %target_host, reason = decision.audit_reason(), "proxy ALLOWED (gated)");
        }
        Verdict::Allow => {}
    }

    Ok(HttpsAdmission {
        transport,
        tls_terminate,
        http_rules,
        deferred,
    })
}

/// Whether the door admits an undecided destination without asking, because it
/// holds token answers. An answered token request never leaves the proxy, so it
/// raises no question; a request the proxy forwards from such a host waits for
/// the decision the door would have asked for ([`gate_forwarded_request`]).
fn defers_to_token_answers(state: &Arc<ProxyState>, target_host: &str) -> bool {
    state.intercept_for_token_answer(target_host)
}

/// The door's question about `target_host`, asked for a request the proxy is
/// about to forward from a host [`defers_to_token_answers`] admitted: the same key, action
/// and audit, so one answer covers both and the developer sees one question.
pub(crate) async fn gate_forwarded_request(state: &Arc<ProxyState>, target_host: &str) -> bool {
    let action_str = format!("CONNECT {target_host}");
    let decision = crate::gate::gate_or_deny(
        state,
        &gate_key(target_host),
        &action_str,
        "policy-ambiguous",
        crate::protocol::Treatment::Inspected,
    )
    .await;
    if decision.is_allow() {
        emit_gate_resolved(state, &action_str, decision);
        true
    } else {
        emit_gate_denied(state, &action_str, decision);
        false
    }
}

/// Whether a request to `target_host` has to be read before it is relayed:
/// something policy holds for the host — a credential, an HTTP rule, a URI
/// placeholder, an unarmed credential, an `llm` route, a token answer, a SigV4
/// signature — only applies to a request the proxy can see.
fn needs_interception(
    state: &ProxyState,
    target_host: &str,
    injections: &[CredentialInjection],
    http_rules: &[HttpRule],
    uri_placeholders: &[UriPlaceholder],
) -> bool {
    !injections.is_empty()
        || !http_rules.is_empty()
        || !uri_placeholders.is_empty()
        || state.intercept_for_unarmed(target_host)
        || state.intercept_for_llm(target_host)
        || state.intercept_for_token_answer(target_host)
        || state.intercept_for_refused_calls(target_host)
        || state.aws_signer.matches(target_host)
}

/// Handle an absolute-form `https://` request — `GET https://host/path HTTP/1.1`,
/// sent to the proxy in the clear.
///
/// A client may hand a proxy an HTTPS URL this way instead of opening a
/// `CONNECT` tunnel and speaking TLS through it; BusyBox `wget`, the stock HTTP
/// client on Alpine, always does. The request names the destination a
/// `CONNECT host:443` would, so it is admitted exactly as that `CONNECT` is (see
/// [`admit_https_destination`]), and one answer covers a client of either kind.
/// What follows is the `CONNECT` interception with the client's TLS already
/// off: the head is restated in origin form and the request goes through the
/// MITM pipeline, so HTTP rules, credentials, `llm` routes and the audit apply
/// as they do to a decrypted request. The proxy opens the TLS session to the
/// origin itself, verified as every upstream session is.
///
/// Every refusal is answered, so the client is never left holding a closed
/// socket it cannot tell from a broken proxy.
async fn handle_https_forward(
    mut client: TcpStream,
    target_host: &str,
    header_bytes: Vec<u8>,
    state: &Arc<ProxyState>,
    actor: &crate::peer_process::ActorContext,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let header_str = String::from_utf8_lossy(&header_bytes);

    // Validate target: reject CRLF injection and loopback/link-local targets
    if let Err(e) = validate_connect_target(target_host) {
        let (reason, block) = floor_refusal(target_host);
        emit_policy_deny_connect(state, target_host, reason, actor);
        client
            .write_all(&refusal_for_head(
                state.block_label(),
                block,
                target_host,
                &header_str,
            ))
            .await?;
        return Err(e);
    }

    let raw_url = header_str
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or_default();
    // The parser only hands this door a URL it could split.
    let Some((authority, path)) = split_absolute_url(raw_url, "https://") else {
        client.write_all(BAD_REQUEST_RESPONSE).await?;
        return Err("not an absolute https URL".into());
    };

    // A refused call is checked before every other rule, as on the plain
    // `http://` door; the MITM checks a request this door hands it again, and
    // reads its body there when a line needs it.
    if let (_, RefusedCall::Refuse(block)) = refused_call(
        state,
        target_host,
        Scheme::Https,
        &header_str,
        crate::refused_call::Body::NotRead,
    ) {
        let (method, _) = request_target(&header_str);
        let seen = crate::blocked::SeenRequest::new(method, &path);
        emit_refused_https(state, target_host, &block, Some(&seen), actor);
        client
            .write_all(&refusal_for_head(
                state.block_label(),
                block,
                target_host,
                &header_str,
            ))
            .await?;
        return Ok(());
    }

    // `egress.tcp` claims are final on every door — see `tcp_egress_verdict`.
    if let Some(decision) =
        tcp_egress_verdict_for_hostport(state, target_host, 443, actor.process())
    {
        let head =
            rewrite_http_forward_request(&header_str, &path, authority, Reuse::OneRequestOnly);
        return https_forward_raw_passthrough(client, target_host, &head, &decision, state, actor)
            .await;
    }

    let HttpsAdmission {
        transport,
        http_rules,
        deferred,
        ..
    } = match admit_https_destination(state, target_host, actor).await {
        Ok(admission) => admission,
        Err(reason) => {
            // Audited by its destination, as the `CONNECT` it stands for.
            emit_refused_https(state, target_host, &reason, None, actor);
            client
                .write_all(&refusal_for_head(
                    state.block_label(),
                    reason,
                    target_host,
                    &header_str,
                ))
                .await?;
            return Ok(());
        }
    };

    // The MITM judges the head restated below, which has lost some of its lines.
    if crate::decision::ambiguous_target(&header_str).is_some() {
        let block = crate::blocked::BlockReason::AmbiguousTarget;
        let (method, _) = request_target(&header_str);
        let seen = crate::blocked::SeenRequest::new(method, &path);
        emit_refused_https(state, target_host, &block, Some(&seen), actor);
        client
            .write_all(&refusal_for_head(
                state.block_label(),
                block,
                target_host,
                &header_str,
            ))
            .await?;
        return Ok(());
    }

    let hostname = extract_hostname(target_host);
    let port = extract_port(target_host, 443);
    // After the gate, for the reason `handle_connect` gives.
    let injections = collect_header_injections(state, target_host);
    let placeholders = collect_uri_placeholders(state, target_host);

    let ca = match get_or_init_ca(state) {
        Ok(ca) => ca,
        Err(e) => {
            client.write_all(BAD_GATEWAY_RESPONSE).await?;
            emit_audit(state, target_host, "error", 502, actor);
            return Err(e);
        }
    };

    let mode = match transport {
        Transport::Direct => crate::mitm::UpstreamMode::DirectTls {
            host: hostname.clone(),
            port,
        },
        // The proxy answers this host's token requests itself, so its tunnel
        // opens only for a request that is forwarded — as on the CONNECT door.
        Transport::Upstream if deferred || state.intercept_for_token_answer(target_host) => {
            crate::mitm::UpstreamMode::TunnelOnDemand {
                target: target_host.to_string(),
            }
        }
        Transport::Upstream => match open_upstream_tunnel(state, target_host, actor).await {
            Ok(tunnel) => crate::mitm::UpstreamMode::TunnelTls(tunnel),
            Err(e) => {
                let (response, _) = dial_failure_response(
                    state.block_label(),
                    e.as_ref(),
                    target_host,
                    &header_str,
                );
                client.write_all(&response).await?;
                return Err(e);
            }
        },
    };

    // The head was read off the socket to learn where the request goes, so it
    // is replayed ahead of the rest — restated in origin form, the shape a
    // decrypted `CONNECT` request already has.
    use tokio::io::AsyncReadExt;
    let head = rewrite_http_forward_request(&header_str, &path, authority, Reuse::AsClientSent);
    let (client_read, client_write) = client.into_split();
    let client = tokio::io::join(
        std::io::Cursor::new(format!("{head}\r\n\r\n").into_bytes()).chain(client_read),
        client_write,
    );

    tracing::debug!(target = %target_host, http_rules = http_rules.len(), injections = injections.len(), "proxy HTTPS forward+MITM");
    let audit_tx = state.audit_tx.lock().unwrap().clone();
    let extra_certs = state.extra_ca_certs.read().unwrap().clone();
    let ctx = crate::mitm::MitmContext {
        injections: &injections,
        http_rules: &http_rules,
        ca,
        audit_tx: &audit_tx,
        extra_ca_certs: &extra_certs,
        placeholder_map: &placeholders,
        state,
        match_host: target_host,
        actor,
        gate_deferred: deferred,
    };
    let mut client = Answered::new(client);
    let result = crate::mitm::handle_mitm_pre_accepted(&mut client, &hostname, mode, &ctx).await;
    // The pipeline answers every refusal it makes itself; a dial or TLS setup
    // that fails after the head was judged leaves the client unanswered.
    if let Err(e) = &result
        && !client.answered
    {
        let (response, audit) =
            dial_failure_response(state.block_label(), e.as_ref(), target_host, &header_str);
        client.write_all(&response).await.ok();
        audit_failed_dial(state, target_host, audit, e.as_ref(), actor);
    }
    result
}

/// What a client is told when the dial to an admitted destination, or the TLS
/// setup over it, fails, and how it is audited: a policy refusal of the request
/// in `head` when the dial guard refused the address the name resolved to, as on
/// the `CONNECT` door, or the upstream proxy refused the destination by its
/// policy, else 502.
pub(crate) fn dial_failure_response(
    label: Option<&str>,
    error: &(dyn std::error::Error + 'static),
    target_host: &str,
    head: &str,
) -> (Vec<u8>, DialAudit) {
    if error.is::<crate::blocked::UpstreamBlocked>() {
        let reason = crate::blocked::BlockReason::UpstreamPolicy;
        return (
            refusal_for_head(label, reason, target_host, head),
            DialAudit::Error(403),
        );
    }
    let Some(error) = error
        .downcast_ref::<std::io::Error>()
        .filter(|error| !is_tls_setup_failure(error))
    else {
        return (BAD_GATEWAY_RESPONSE.to_vec(), DialAudit::Error(502));
    };
    match dial_refusal(error, target_host) {
        Some(refusal) => (
            refusal_for_head(label, refusal.block_reason(), target_host, head),
            DialAudit::Refused(refusal),
        ),
        None => (
            failed_dial_response(target_host, error),
            DialAudit::Error(502),
        ),
    }
}

/// Whether `error` is a TLS handshake that failed after the TCP dial succeeded, which tokio-rustls returns as an `io::Error`.
fn is_tls_setup_failure(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<rustls::Error>())
}

/// How a failed dial is audited: as the refusal it was, or as an error with
/// the status the client was told.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DialAudit {
    Refused(DialRefusal),
    Error(u16),
}

/// Audit a dial to `target_host` that failed with `error`, as `audit` says: a
/// refusal by the destination it refused, or an error that carries
/// [`failed_dial_metadata`] when the client was told `502`.
pub(crate) fn audit_failed_dial(
    state: &Arc<ProxyState>,
    target_host: &str,
    audit: DialAudit,
    error: &(dyn std::error::Error + 'static),
    actor: &crate::peer_process::ActorContext,
) {
    match audit {
        DialAudit::Refused(refusal) => {
            emit_policy_deny_connect(state, &refusal.destination, refusal.reason, actor)
        }
        DialAudit::Error(502) => {
            emit_audit_action_with_metadata(
                state,
                "error",
                502,
                Some(failed_dial_metadata(error).into()),
                RequestFacts::connect(target_host),
                actor,
            );
        }
        DialAudit::Error(status) => emit_audit(state, target_host, "error", status, actor),
    }
}

/// The policy refusal of the request whose head is `head`, as the client is told
/// it on a door that reads the request in the clear.
pub(crate) fn refusal_for_head(
    label: Option<&str>,
    reason: crate::blocked::BlockReason,
    target_host: &str,
    head: &str,
) -> Vec<u8> {
    let (method, path) = request_target(head);
    crate::blocked::response(label, reason, method, target_host, path)
}

/// The method and the path, query included, of the request whose head is
/// `head`. The method is empty when the request line names none.
pub(crate) fn request_target(head: &str) -> (&str, &str) {
    let mut parts = head.lines().next().unwrap_or_default().split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or("/");
    // The absolute form names the origin as well; the body names it once. The
    // authority ends at the first `/`, `?` or `#`, and a `/` in a query is not
    // the start of a path. A `://` after a `/`, `?` or `#` is in the path or
    // the query of an origin-form target, not after its scheme.
    let path = match target
        .split_once("://")
        .filter(|(scheme, _)| !scheme.contains(['/', '?', '#']))
    {
        Some((_, rest)) => match rest.find(['/', '?', '#']) {
            Some(i) if rest.as_bytes()[i] == b'/' => &rest[i..],
            _ => "/",
        },
        None => target,
    };
    (method, path)
}

/// A client stream that records whether an answer to it was attempted, so a door
/// can tell a request the pipeline ended, and audited, from one it left hanging.
/// An attempt on a client that has gone counts.
struct Answered<S> {
    inner: S,
    answered: bool,
}

impl<S> Answered<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            answered: false,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Answered<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Answered<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.answered = true;
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Entry point for connections redirected by nftables into the transparent
/// listener. Recovers the pre-redirect destination and the caller, then hands
/// the connection to [`serve_egress`].
async fn handle_transparent_connection(
    stream: TcpStream,
    peer: SocketAddr,
    state: Arc<ProxyState>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let orig_dst = match transparent::so_original_dst(&stream) {
        Ok(addr) => addr,
        Err(e) => {
            // On non-Linux, or if the connection wasn't routed through
            // the REDIRECT chain (e.g. a curl against 127.0.0.1:3129 from
            // within the container), SO_ORIGINAL_DST is not set. Nothing
            // meaningful we can do with this connection.
            tracing::debug!("transparent: SO_ORIGINAL_DST unavailable: {e}");
            return Ok(());
        }
    };

    if is_unredirected(orig_dst, stream.local_addr().ok()) {
        return Ok(());
    }

    // Resolve the caller once, up front, and thread it into the l7 handlers:
    // the `egress.tcp` binary filter needs it, and one `/proc` read per
    // connection is the budget.
    let actor = crate::peer_process::ActorContext::resolve_offloaded(peer).await;
    serve_egress(stream, orig_dst, actor, state).await
}

/// Judge and serve one workload connection whose destination and caller are
/// already known: the transparent listener learns them from the redirect, the
/// runtime channel from the syscall its broker intercepted.
///
/// Classifies the first bytes and hands off to the TLS or HTTP handler. A
/// connection it cannot classify is offered to the developer as a raw splice,
/// unless the default verdict already denies what no rule names, or the
/// destination is one this crate filters itself — see
/// [`unclassified_splice_decision`].
pub async fn serve_egress(
    stream: TcpStream,
    orig_dst: SocketAddr,
    actor: crate::peer_process::ActorContext,
    state: Arc<ProxyState>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Raw TCP egress: an `egress.tcp` rule matching the raw destination splices
    // bytes through untouched — no protocol peek, no TLS interception. Decided
    // before classification so TLS-speaking databases are not MITM'd.
    if let Some(decision) = tcp_egress_verdict(
        &state,
        &orig_dst.ip().to_string(),
        orig_dst.port(),
        actor.process(),
    ) {
        return handle_raw_passthrough(stream, orig_dst, &decision, &state, &actor).await;
    }

    // 8 bytes covers every classifier prefix: TLS needs 3, `OPTIONS ` and
    // `CONNECT ` are 8.
    let first = transparent::peek_first_bytes(&stream, 8).await?;
    match transparent::classify(&first) {
        Protocol::Tls => handle_transparent_tls(stream, orig_dst, actor, &state).await,
        Protocol::Http => handle_transparent_http(stream, orig_dst, actor, &state).await,
        Protocol::Unknown => match unclassified_splice_decision(&state, orig_dst) {
            Some(decision) => {
                handle_raw_passthrough(stream, orig_dst, &decision, &state, &actor).await
            }
            None => {
                emit_transparent_deny(&state, orig_dst, "unknown-protocol");
                // Dropping the stream closes the socket.
                Ok(())
            }
        },
    }
}

/// A raw table's verdict and the destination as the policy author wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawDecision {
    pub(crate) verdict: Verdict,
    /// `name:port` when the rule bound through a name, `None` when it matched
    /// by address. Feeds the ask dialog and, via `gate_key`, the QNAME-keyed
    /// approval set — never the audit trail, which names the real address.
    /// Owned: the name may come from a pin borrowed under the policy lock, and
    /// re-deriving it later could observe a different pin after a reload.
    pub(crate) matched_target: Option<String>,
    /// The policy generation this verdict was read from. Stamped under the same
    /// lock that produced the verdict, so a reload landing between the two
    /// cannot leave a stale verdict wearing the current generation.
    pub(crate) generation: u64,
    /// Why a dialog is being raised, for the card to explain itself with: a rule
    /// asked, or the protocol could not be classified. On a deny that lifts a
    /// refused call, [`TCP_LIFTS_REFUSED_CALL`], which its audit names.
    pub(crate) reason: &'static str,
    /// Whether the caller decided this, rather than the destination alone. Such
    /// a verdict is the asking process's and no other's, so nothing may reuse it
    /// for a second caller — see [`crate::udp_egress`], the only place that
    /// would want to. Carried from [`crate::routing::RawMatch::caller_scoped`].
    pub(crate) caller_scoped: bool,
}

/// The `egress.tcp` table's decision for one destination, or `None` when no
/// rule claims it — the connection then falls through to the `egress.http`
/// routes. Every door asks this same question, in the one ordered pass
/// [`parse_tcp_egress`] built the list for.
///
/// A `Cidr`/`CidrPort` rule binds by address, so on the doors that name their
/// destination it has nothing to match until [`connect_egress_under_policy`]
/// re-asks after resolution — where it can only refuse, never authorize a
/// splice. A CIDR *allow* therefore reaches only the transparent door.
///
/// `hostname` is a name or an IP literal; `port` is the destination port, the
/// scheme default already applied. A rule that claimed the target but excluded
/// the caller fails closed as a deny, same as [`find_matching_route`]. Raw TCP
/// always egresses directly, so no transport is returned.
fn tcp_egress_verdict(
    state: &Arc<ProxyState>,
    hostname: &str,
    port: u16,
    caller: Option<&crate::peer_process::PeerProcess>,
) -> Option<RawDecision> {
    // Rules and pins come from one snapshot (see `NetworkPolicy`), so a
    // connection never pairs new rules with a superseded policy's pins.
    let policy = state.policy.read().unwrap();
    let decision = raw_egress_verdict(&policy, &policy.tcp_egress, hostname, port, caller)?;
    if decision.verdict != Verdict::Deny && splices_past_a_refused_call(&policy, hostname, port) {
        return Some(RawDecision {
            verdict: Verdict::Deny,
            reason: TCP_LIFTS_REFUSED_CALL,
            ..decision
        });
    }
    Some(decision)
}

/// The audit reason of a raw splice refused because it would pass, unread, a
/// destination a refused call covers.
const TCP_LIFTS_REFUSED_CALL: &str = "tcp_lifts_refused_call";

/// What the client of such a splice is told.
const TCP_LIFTS_NOTE: &str =
    "A tcp rule would pass this destination unread, past a refused call on it";

/// Whether a raw splice to `hostname` (a name, or an address and the names live
/// DNS pins bound to it) on `port` would pass a destination a refused call
/// covers. A refused call cannot be checked on a stream nothing reads, so such
/// a splice is refused; an address no pin names cannot be compared, and is not.
fn splices_past_a_refused_call(policy: &NetworkPolicy, hostname: &str, port: u16) -> bool {
    let covers = |name: &str| {
        crate::refused_call::covers_destination(&policy.routes, &format!("{name}:{port}"), None)
    };
    if hostname.parse::<IpAddr>().is_ok() {
        live_pinned_qnames(policy, hostname).into_iter().any(covers)
    } else {
        covers(hostname)
    }
}

/// The `egress.udp` table's decision for one datagram's destination.
///
/// Unlike [`tcp_egress_verdict`] this always answers. A connection the tcp table
/// does not claim falls through to the `egress.http` routes; a datagram has
/// nowhere to fall to, so the table is the whole of the policy and silence from
/// it is a refusal. That is what makes UDP deny-by-default without the default
/// verdict — which governs the connection tables — having to say anything.
///
/// The relay holds an address, never a name, so a hostname rule binds here only
/// through a live DNS pin, exactly as it does on the transparent door.
// Its only caller is the relay, which runs on Linux alone — see `udp_egress`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn udp_egress_verdict(
    state: &Arc<ProxyState>,
    dst: SocketAddr,
    caller: Option<&crate::peer_process::PeerProcess>,
) -> RawDecision {
    let policy = state.policy.read().unwrap();
    let hostname = dst.ip().to_string();
    raw_egress_verdict(&policy, &policy.udp_egress, &hostname, dst.port(), caller).unwrap_or(
        RawDecision {
            verdict: Verdict::Deny,
            matched_target: None,
            generation: policy.generation,
            reason: "no-udp-rule",
            // An empty table refuses every caller alike.
            caller_scoped: false,
        },
    )
}

/// One ordered pass over one raw table, against the pins and generation of the
/// snapshot the caller already holds. `None` means no rule claimed the
/// destination; what that silence means belongs to the table, so the two
/// callers above answer it themselves.
fn raw_egress_verdict(
    policy: &NetworkPolicy,
    rules: &[RouteRule],
    hostname: &str,
    port: u16,
    caller: Option<&crate::peer_process::PeerProcess>,
) -> Option<RawDecision> {
    let pinned_qnames = live_pinned_qnames(policy, hostname);
    let target = RawTarget::at(hostname, &pinned_qnames);
    let found = find_matching_raw_egress(rules, target, port, caller);
    let matched_target = found.matched_name.map(|n| format!("{n}:{port}"));
    let generation = policy.generation;
    match found.outcome {
        RouteOutcome::Matched(rule) => Some(RawDecision {
            verdict: rule.verdict,
            matched_target,
            generation,
            reason: "policy-ambiguous",
            caller_scoped: found.caller_scoped,
        }),
        RouteOutcome::NoMatch {
            binary_filtered: true,
        } => Some(RawDecision {
            verdict: Verdict::Deny,
            matched_target,
            generation,
            reason: "policy-ambiguous",
            caller_scoped: found.caller_scoped,
        }),
        RouteOutcome::NoMatch { .. } => None,
    }
}

/// The live (unexpired) qnames pinned to `host`, empty unless it is an IP
/// literal. Storing only the name is what lets the ordered rules — including any
/// earlier caller-scoped deny — be re-evaluated against the *connecting* caller
/// rather than the DNS caller.
///
/// The key is canonicalized because pins are recorded under the A record's IPv4
/// address: a client-supplied mapped literal addresses the same host and must
/// reach the same pins.
fn live_pinned_qnames<'p>(policy: &'p NetworkPolicy, host: &str) -> Vec<&'p str> {
    let Ok(ip) = host.parse::<IpAddr>() else {
        return Vec::new();
    };
    let now = Instant::now();
    policy
        .pins
        .get(&ip.to_canonical())
        .map(|entries| {
            entries
                .iter()
                .filter(|p| p.expiry > now)
                .map(|p| p.qname.as_str())
                .collect()
        })
        .unwrap_or_default()
}

/// [`tcp_egress_verdict`] for a target still written as `host:port`, applying
/// `default_port` when the target carries no explicit one (443 for `CONNECT`,
/// 80 for absolute-form `http://`).
fn tcp_egress_verdict_for_hostport(
    state: &Arc<ProxyState>,
    target_host: &str,
    default_port: u16,
    caller: Option<&crate::peer_process::PeerProcess>,
) -> Option<RawDecision> {
    let hostname = extract_hostname(target_host);
    let port = extract_port(target_host, default_port);
    tcp_egress_verdict(state, &hostname, port, caller)
}

/// Dial a sandbox-egress target, re-running the `egress.tcp` table on the
/// resolved address. A CIDR rule can match a named target only once the name has
/// resolved, so a `CONNECT internal.example:22` that the L7 table admits is
/// checked here against a `10.0.0.0/8:22` rule it could not be tested against
/// before.
///
/// `already_gated` carries whether a developer has already answered for this
/// connection — see [`tcp_egress_admits`] for what that changes.
///
/// Every dial to a destination the workload names goes through here — the raw
/// doors and the MITM upstream — so no path reaches the network with the tcp
/// table unread.
pub(crate) async fn connect_egress_under_policy(
    state: &Arc<ProxyState>,
    target_host: &str,
    default_port: u16,
    caller: Option<&crate::peer_process::PeerProcess>,
    already_gated: Gated,
) -> std::io::Result<TcpStream> {
    let port = extract_port(target_host, default_port);
    let resolve_limit = *state.resolve_timeout.read().unwrap();
    crate::egress::connect_tcp_egress_within(
        resolve_limit,
        state.egress.as_ref(),
        &extract_hostname(target_host),
        port,
        |ip| tcp_egress_admits(state, ip, port, caller, already_gated),
    )
    .await
}

/// Whether *this* connection already carries a developer's answer, which is
/// what decides how the dial guard may treat an `ask` it finds on the resolved
/// address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gated {
    /// A gate ran for this connection and the developer allowed it.
    ByTheDeveloper,
    /// No gate ran. An `ask` here has never been seen by anyone — an `allow`
    /// on the name was never put to a human, so a CIDR `ask` waiting on the
    /// resolved address is still an unanswered question.
    NotAsked,
}

/// Whether the `egress.tcp` table, as it stands *now*, admits this resolved
/// address. This guards a dial against a rule the target could not be tested
/// against while it was still a name. It is not what keeps an approval from
/// outliving its policy — see the generation check in [`raw_verdict_admits`].
///
/// No claim at all admits: the destination was authorized by the L7 table and
/// the tcp table has nothing to say about it.
///
/// An `ask` depends on whether this connection already carries an answer. No
/// gate can run inside a dial, so an ungated connection must refuse rather than
/// answer more permissively than the door that puts it to a human. But an
/// approval is never written back into the table, so a gated connection meets
/// the very rule it was just approved under — refusing there would make `ask`
/// unusable on every door that resolves a name.
fn tcp_egress_admits(
    state: &Arc<ProxyState>,
    ip: IpAddr,
    port: u16,
    caller: Option<&crate::peer_process::PeerProcess>,
    already_gated: Gated,
) -> bool {
    match tcp_egress_verdict(state, &ip.to_string(), port, caller).map(|d| d.verdict) {
        None | Some(Verdict::Allow) => true,
        Some(Verdict::Ask) => already_gated == Gated::ByTheDeveloper,
        Some(Verdict::Deny) => false,
    }
}

/// (Re)apply the entire network egress policy in one atomic swap: publish the
/// L7 `routes` and their `default_verdict`/`default_transport`, the ordered
/// `tcp_egress` rules, drop every pin the new tables no longer cover, and bump
/// the generation — all under one `policy` write lock. This is the ONLY entry
/// point for changing the egress policy; it is what makes the snapshot
/// `NetworkPolicy` promises actually atomic. Pass empty vectors / the deny
/// defaults to reset.
///
/// The pins are filtered, not cleared: a pin survives exactly when a hostname
/// matcher in the new `tcp_egress` or `udp_egress` still covers its `qname` —
/// see [`pins_the_next_tables_still_cover`].
///
/// Bumping the generation in the same swap that filters the pins is what makes
/// [`pin_dns_answers`]'s check race-free: an in-flight answer from the old
/// generation either inserted before this ran (and is filtered here against the
/// new tables) or runs after (and is rejected by the check), never landing a
/// name the new policy does not cover.
///
/// Takes the next policy as a whole `NetworkPolicy` value so callers name every
/// field — the rules, defaults, and tcp lists can't be transposed at a call
/// site the way positional same-typed `Vec`s could. Whatever `next` carries for
/// `pins`/`generation` is ignored: the surviving pins come from the previous
/// snapshot filtered against `next`'s raw tables, and the generation always
/// advances monotonically, controlled here.
///
/// Re-applying an unchanged egress policy is a no-op — policy frames also carry
/// periodic credential refreshes, so this runs routinely with identical rules.
pub fn apply_network_policy(state: &ProxyState, next: NetworkPolicy) {
    let mut policy = state.policy.write().unwrap();
    if policy.egress_eq(&next) {
        return;
    }
    for (tcp, http) in crate::routing::overlapping_http_rules(&next.tcp_egress, &next.routes) {
        tracing::warn!(
            ?tcp,
            ?http,
            "egress.tcp claims this port, so the egress.http rule for the same host is not applied: \
             traffic is spliced raw, with no HTTP rules, credential injection, or inspection"
        );
    }
    // A UDP rule shadows nothing — it opens a second door. The http rule still
    // governs TCP, but an HTTP/3 client offered a datagram path to the same host
    // takes it, and everything that door applies is skipped.
    for (udp, http) in crate::routing::overlapping_http_rules(&next.udp_egress, &next.routes) {
        tracing::warn!(
            ?udp,
            ?http,
            "egress.udp opens a datagram path to a host the egress.http table governs: an HTTP/3 \
             client can take it and skip the HTTP rules, credential injection, and inspection that \
             apply over TCP"
        );
    }
    let pins = pins_the_next_tables_still_cover(&policy.pins, &next);
    *policy = NetworkPolicy {
        generation: policy.generation + 1,
        pins,
        ..next
    };
}

/// The subset of `pins` whose `qname` a hostname rule of the next raw tables
/// still covers. A name neither table names loses its binding, so a revoked
/// hostname rule takes its IPs with it; a name still covered keeps a binding the
/// next lookup would re-establish unchanged, because a pin carries a name and no
/// verdict.
fn pins_the_next_tables_still_cover(
    pins: &HashMap<IpAddr, Vec<PinnedIp>>,
    next: &NetworkPolicy,
) -> HashMap<IpAddr, Vec<PinnedIp>> {
    let covered = |qname: &str| {
        crate::routing::any_rule_covers_qname(&next.tcp_egress, qname)
            || crate::routing::any_rule_covers_qname(&next.udp_egress, qname)
    };
    pins.iter()
        .filter_map(|(ip, entries)| {
            let kept: Vec<PinnedIp> = entries
                .iter()
                .filter(|p| covered(&p.qname))
                .cloned()
                .collect();
            (!kept.is_empty()).then_some((*ip, kept))
        })
        .collect()
}

/// Record `ips` (from a DNS answer) against `qname` (the normalized name whose
/// lookup was authorized), expiring after `ttl_secs` clamped to
/// [`PIN_TTL_FLOOR_SECS`, `PIN_TTL_CAP_SECS`]. Called by the DNS stub after it
/// forwards an allowed answer. A no-op when there are no IPs.
///
/// Only the name is stored — not the `tcp_egress` rule it matched — so the
/// connect path re-evaluates the ordered rules against the *connecting* caller
/// (see [`tcp_egress_verdict`]) rather than trusting the DNS caller's verdict.
///
/// `generation` is the policy generation in force when the lookup was
/// authorized; if a policy has since been applied (bumping the generation and
/// filtering the pins) the answer is stale and dropped, so a lookup authorized
/// under a now-revoked policy can't reinstate its pin.
///
/// Re-resolving the same name refreshes an existing pin's expiry rather than
/// appending a duplicate, so a hot name's per-IP list stays bounded by the
/// number of *distinct* names that resolve to it, not the resolve rate.
pub(crate) fn pin_dns_answers(
    state: &Arc<ProxyState>,
    ips: &[IpAddr],
    qname: &str,
    ttl_secs: u32,
    generation: u64,
) {
    if ips.is_empty() {
        return;
    }
    let ttl = (ttl_secs as u64).clamp(PIN_TTL_FLOOR_SECS, PIN_TTL_CAP_SECS);
    let expiry = Instant::now() + Duration::from_secs(ttl);

    let mut policy = state.policy.write().unwrap();
    // Reject an answer whose authorizing policy has since been replaced. The
    // check and the generation bump happen under the same `policy` lock, so
    // there is no window where a stale pin slips in between the bump and the
    // filter.
    if policy.generation != generation {
        return;
    }
    // Backstop against unbounded growth (see MAX_PINNED_ENTRIES): once at the
    // cap, drop everything expired; if still at the cap, refuse to grow. A
    // hostname `egress.tcp` rule still binds without a pin, because both the
    // CONNECT/forward doors and the transparent TLS door match it against the
    // name the client supplied; what a missing pin costs is the raw splice, not
    // the rule.
    let total_entries =
        |pins: &HashMap<IpAddr, Vec<PinnedIp>>| pins.values().map(Vec::len).sum::<usize>();
    if total_entries(&policy.pins) >= MAX_PINNED_ENTRIES {
        let now = Instant::now();
        policy.pins.retain(|_, v| {
            v.retain(|p| p.expiry > now);
            !v.is_empty()
        });
        if total_entries(&policy.pins) >= MAX_PINNED_ENTRIES {
            return;
        }
    }
    for &ip in ips {
        let entry = policy.pins.entry(ip).or_default();
        match entry.iter_mut().find(|p| p.qname == qname) {
            Some(existing) => existing.expiry = expiry,
            None => entry.push(PinnedIp {
                qname: qname.to_owned(),
                expiry,
            }),
        }
    }
}

/// Open an opaque CONNECT tunnel to `target` through the Lens Sandbox upstream
/// and return the stream once the upstream answers `200`. On any failure a
/// matching audit event is emitted and the error returned.
pub(crate) async fn open_upstream_tunnel(
    state: &Arc<ProxyState>,
    target: &str,
    actor: &crate::peer_process::ActorContext,
) -> Result<BoxedSandboxStream, Box<dyn std::error::Error + Send + Sync>> {
    let tunnel = dial_upstream_tunnel(state, target, actor).await;
    if tunnel
        .as_ref()
        .is_err_and(|e| e.is::<crate::blocked::UpstreamBlocked>())
    {
        emit_audit(state, target, "failure", 403, actor);
    }
    tunnel
}

/// [`open_upstream_tunnel`], leaving a refusal by the upstream's policy
/// unaudited, for a door that audits it once it has read the request it
/// refuses.
pub(crate) async fn dial_upstream_tunnel(
    state: &Arc<ProxyState>,
    target: &str,
    actor: &crate::peer_process::ActorContext,
) -> Result<BoxedSandboxStream, Box<dyn std::error::Error + Send + Sync>> {
    let tunnel = dial_unaudited_tunnel(state, target).await;
    if let Err(e) = &tunnel
        && !e.is::<crate::blocked::UpstreamBlocked>()
    {
        audit_failed_tunnel(state, target, e.as_ref(), actor);
    }
    tunnel
}

/// [`dial_upstream_tunnel`], with no audit, for a door that has read the request
/// already and audits the failure in its record.
pub(crate) async fn dial_unaudited_tunnel(
    state: &Arc<ProxyState>,
    target: &str,
) -> Result<BoxedSandboxStream, Box<dyn std::error::Error + Send + Sync>> {
    let tunnel = async {
        let (upstream, stream) = dial_sandbox_upstream(state).await?;
        open_tunnel(stream, &upstream, target).await
    }
    .await;
    if let Err(e) = &tunnel
        && !e.is::<crate::blocked::UpstreamBlocked>()
    {
        tracing::warn!(target = %target, status = tunnel_failure_status(e.as_ref()), error = %e, "upstream tunnel failed");
    }
    tunnel
}

/// Audit a tunnel to `target` that did not open, by its target.
pub(crate) fn audit_failed_tunnel(
    state: &Arc<ProxyState>,
    target: &str,
    error: &(dyn std::error::Error + 'static),
    actor: &crate::peer_process::ActorContext,
) {
    let audit = DialAudit::Error(tunnel_failure_status(error));
    audit_failed_dial(state, target, audit, error, actor);
}

/// A failure of the upstream that is audited with a status other than `502`.
#[derive(Debug)]
enum UpstreamUnavailable {
    NotConfigured,
    HeaderTimeout,
}

impl std::fmt::Display for UpstreamUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotConfigured => "Lens Sandbox upstream not configured yet",
            Self::HeaderTimeout => "upstream header read timeout",
        })
    }
}

impl std::error::Error for UpstreamUnavailable {}

/// The status that a failure to go through the upstream is audited with.
pub(crate) fn tunnel_failure_status(error: &(dyn std::error::Error + 'static)) -> u16 {
    match error.downcast_ref::<UpstreamUnavailable>() {
        Some(UpstreamUnavailable::NotConfigured) => 503,
        Some(UpstreamUnavailable::HeaderTimeout) => 504,
        None => 502,
    }
}

/// What a client is told on a door that passes on [`tunnel_failure_status`].
fn tunnel_failure_response(
    target_host: &str,
    error: &(dyn std::error::Error + 'static),
) -> Vec<u8> {
    match error.downcast_ref::<UpstreamUnavailable>() {
        Some(UpstreamUnavailable::NotConfigured) => {
            b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                .to_vec()
        }
        Some(UpstreamUnavailable::HeaderTimeout) => {
            b"HTTP/1.1 504 Gateway Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                .to_vec()
        }
        None => dial_failure_response(None, error, target_host, "").0,
    }
}

/// Connect to the configured Lens Sandbox upstream.
async fn dial_sandbox_upstream(
    state: &Arc<ProxyState>,
) -> Result<(SandboxUpstream, BoxedSandboxStream), Box<dyn std::error::Error + Send + Sync>> {
    let Some(upstream) = state.upstream.lock().await.clone() else {
        return Err(UpstreamUnavailable::NotConfigured.into());
    };
    let stream = connect_sandbox_upstream(state, &upstream)
        .await
        .map_err(|e| {
            let addr = format!("{}:{}", upstream.host, upstream.port);
            format!("connect to Lens Sandbox upstream {addr}: {e}")
        })?;
    Ok((upstream, stream))
}

/// Ask `upstream`, over `stream`, for a tunnel to `target`. Fails with
/// [`crate::blocked::UpstreamBlocked`] when the upstream's policy refuses it.
/// An I/O error is returned as it is, because its kind decides the
/// `Proxy-Status` of the answer.
async fn open_tunnel(
    mut stream: BoxedSandboxStream,
    upstream: &SandboxUpstream,
    target: &str,
) -> Result<BoxedSandboxStream, Box<dyn std::error::Error + Send + Sync>> {
    let mut connect_req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(auth) = &upstream.auth_header {
        connect_req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    connect_req.push_str("\r\n");
    stream.write_all(connect_req.as_bytes()).await?;

    let (status, blocked) = tokio::time::timeout(
        HEADER_READ_TIMEOUT,
        read_response_status_unbuffered(&mut stream),
    )
    .await
    .map_err(|_| UpstreamUnavailable::HeaderTimeout)??;
    if blocked {
        return Err(crate::blocked::UpstreamBlocked.into());
    }
    let code = status.split_whitespace().next().unwrap_or_default();
    if code == "200" {
        return Ok(stream);
    }
    // Only a numeric code is kept: the rest of the line is the upstream's own
    // text, and this error is logged and audited.
    Err(match code.parse::<u16>() {
        Ok(code) => format!("Lens Sandbox upstream answered CONNECT with {code}"),
        Err(_) => "Lens Sandbox upstream gave an unreadable answer to CONNECT".to_string(),
    }
    .into())
}

/// Splice a policy-approved raw TCP connection to its original destination
/// without interpreting the payload. Raw TCP always egresses directly: a
/// SO_MARK'd socket dials the destination, bypassing the nftables cage, and the
/// bytes are spliced through untouched. Honors `deny`/`ask` exactly as the
/// transparent TLS path does. `orig_dst` is the pre-redirect destination.
async fn handle_raw_passthrough(
    mut stream: TcpStream,
    orig_dst: SocketAddr,
    decision: &RawDecision,
    state: &Arc<ProxyState>,
    actor: &crate::peer_process::ActorContext,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let raw_target = orig_dst.to_string();
    // Same destination guard the L7 CONNECT/TLS paths run: a raw connection
    // egresses directly via SO_MARK, so a loopback or link-local target (e.g. a
    // pinned or CIDR-matched `169.254.169.254`) would reach the host itself or
    // cloud metadata, bypassing the cage. Reject before any dial, regardless of
    // verdict — this is not policy, it is a hard floor.
    if let Err(e) = validate_connect_target(&raw_target) {
        emit_policy_deny_connect(state, &raw_target, floor_refusal(&raw_target).0, actor);
        tracing::debug!(target = %raw_target, "raw passthrough blocked: {e}");
        return Ok(());
    }

    // No `Gated` to carry: this door already holds the resolved address, so
    // there is no post-resolution re-check for an approval to have to survive.
    if raw_verdict_admits(state, &raw_target, decision, actor)
        .await
        .is_err()
    {
        return Ok(());
    }

    // Raw TCP always egresses directly: SO_MARK bypasses the nftables cage and
    // the bytes are spliced through untouched.
    // A raw flow has no protocol to say a failure in, so dropping `stream`
    // on the way out closes it at once.
    let resolve_limit = *state.resolve_timeout.read().unwrap();
    let mut upstream = match crate::egress::connect_tcp_egress_within(
        resolve_limit,
        state.egress.as_ref(),
        &orig_dst.ip().to_string(),
        orig_dst.port(),
        |_| true,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            audit_failed_dial(state, &raw_target, DialAudit::Error(502), &e, actor);
            return Err(format!("passthrough connect to {raw_target}: {e}").into());
        }
    };
    tracing::debug!(target = %raw_target, "transparent passthrough DIRECT");
    emit_audit(state, &raw_target, "success", 200, actor);
    tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
    Ok(())
}

/// Whether an `egress.tcp` verdict admits the splice, running the developer
/// gate for `Ask` and emitting the deny audit. How a refusal reaches the client
/// — a 403 on the explicit-proxy doors, a silent close on the transparent one —
/// is the caller's business.
///
/// The admitting answer carries the [`Gated`] the dial then needs, because that
/// value is only meaningful once the verdict has been resolved here: deriving
/// it separately would let the two drift apart.
async fn raw_verdict_admits(
    state: &Arc<ProxyState>,
    target: &str,
    decision: &RawDecision,
    actor: &crate::peer_process::ActorContext,
) -> Result<Gated, crate::blocked::BlockReason> {
    match decision.verdict {
        Verdict::Allow => Ok(Gated::NotAsked),
        Verdict::Deny if decision.reason == TCP_LIFTS_REFUSED_CALL => {
            emit_policy_deny_connect(state, target, TCP_LIFTS_REFUSED_CALL, actor);
            Err(crate::blocked::BlockReason::RefusedCall {
                note: Some(TCP_LIFTS_NOTE.to_string()),
                unchecked: None,
                by: None,
                call: crate::blocked::CallNames::default(),
            })
        }
        Verdict::Deny => {
            emit_policy_deny_connect(state, target, "policy-deny", actor);
            Err(crate::blocked::BlockReason::PolicyDeny)
        }
        Verdict::Ask => {
            // The dialog names the destination the way the policy author wrote
            // it, so the gate events carry that name and stay correlated with
            // the prompt. That name is not enough on its own: on the transparent
            // door it came from a DNS pin, and several names can share one
            // address, so it attributes the attempt to an arbitrary one of them.
            // An allow is followed by a success audit naming the address; a
            // denial has to record it here or the trail never says where the
            // workload was going.
            let shown = decision.matched_target.as_deref().unwrap_or(target);
            let action_str = format!("CONNECT {shown}");
            let answer = crate::gate::gate_or_deny(
                state,
                &gate_key(shown),
                &action_str,
                decision.reason,
                crate::protocol::Treatment::Raw,
            )
            .await;
            if !answer.is_allow() {
                emit_gate_denied(state, &action_str, answer);
                emit_audit(state, target, "failure", 403, actor);
                tracing::info!(target = %target, reason = answer.audit_reason(), "raw passthrough DENIED (gated)");
                return Err(crate::blocked::BlockReason::AskDeclined);
            }
            emit_gate_resolved(state, &action_str, answer);
            // The gate can hold a connection for `DECISION_TIMEOUT`, long enough
            // for a policy to land. Consent belongs to the generation that
            // granted it, so a moved policy is re-read rather than trusted: the
            // rule may have been deleted, narrowed, or turned into a deny.
            //
            // Re-reading, not refusing, is what lets an answer be remembered at
            // all — writing the approval back as a rule is itself a reload, so a
            // bare generation check would deny the request that raised the card.
            // The fresh verdict must be an allow on its own account; anything
            // else leaves this connection unauthorized and consent stays void.
            if state.policy.read().unwrap().generation != decision.generation
                && !reallows_after_reload(state, decision, target, actor)
            {
                emit_policy_deny_connect(state, target, "policy-changed", actor);
                tracing::info!(target = %target, "raw passthrough DENIED (policy changed under the dialog)");
                return Err(crate::blocked::BlockReason::PolicyDeny);
            }
            tracing::info!(target = %target, reason = answer.audit_reason(), "raw passthrough ALLOWED (gated)");
            Ok(Gated::ByTheDeveloper)
        }
    }
}

/// The decision for a connection the classifier reported as neither TLS nor HTTP,
/// on a destination the `egress.tcp` table did not claim: ask whether to splice it
/// raw, or `None` to drop it as this door always did.
///
/// This is the only place a raw splice is discovered rather than declared, and it
/// has to be: an unclassified connection cannot be matched against `egress.http`
/// rules or carry credential injection, so dropping it left the developer with a
/// dead connection and no way to allow it except to hand-write a rule for a
/// destination they had not been told about. Nothing reaching here can be
/// classified, so no inspectable destination is diverted into an opaque splice.
///
/// A `deny` default is the one answer that is already given: it says block what no
/// rule names and do not ask, so raising a card would overrule it. Every other
/// default asks -- including `allow`, because a default is not consent to splice a
/// connection nothing can inspect, and this door dropped it until now.
///
/// Port 53 is never asked about. Asking is only safe where being unclassifiable is
/// the whole of what is wrong with a connection, and DNS is the one protocol this
/// crate filters in its own right: [`crate::dns`] gates every lookup against the
/// same allowlist, because a QNAME carries data out whether or not a connection to
/// that name is permitted. The stub is UDP-only and relies on this branch dropping
/// DNS over TCP (see its module docs). A card offering to splice port 53 would
/// offer to reopen the covert channel the stub exists to close, and nothing on the
/// card could convey that.
fn unclassified_splice_decision(
    state: &Arc<ProxyState>,
    orig_dst: SocketAddr,
) -> Option<RawDecision> {
    if orig_dst.port() == DNS_PORT {
        return None;
    }
    let policy = state.policy.read().unwrap();
    if policy.default_verdict == Verdict::Deny {
        return None;
    }
    Some(RawDecision {
        verdict: Verdict::Ask,
        // The table named nothing here, so the address is all the card can show —
        // and a raw rule must carry a port, which the door's target has.
        matched_target: None,
        generation: policy.generation,
        reason: "unknown-protocol",
        caller_scoped: false,
    })
}

/// Whether the reloaded table allows this destination on its own account, asked
/// about the destination the door holds: the name the rule bound through when
/// there was one — which a hostname rule can be re-read by without the pins the
/// reload cleared — else the address itself.
fn reallows_after_reload(
    state: &Arc<ProxyState>,
    decision: &RawDecision,
    target: &str,
    actor: &crate::peer_process::ActorContext,
) -> bool {
    let shown = decision.matched_target.as_deref().unwrap_or(target);
    // Bracket-aware, so an IPv6 address reaches the table as the address it is
    // rather than as a hostname no address rule could ever match.
    let port = extract_port(shown, 0);
    if port == 0 {
        return false;
    }
    tcp_egress_verdict(state, &extract_hostname(shown), port, actor.process())
        .is_some_and(|fresh| fresh.verdict == Verdict::Allow)
}

/// Serve a `CONNECT` whose destination the `egress.tcp` table claimed: refuse
/// it, or open the tunnel and splice the bytes through untouched. No protocol
/// peek, no TLS interception, no credential injection — claiming a port in the
/// tcp table is what opts it out of all of that.
///
/// The dial re-runs the table on the resolved address, so a CIDR deny the client
/// could not be tested against while it was still a name still binds.
async fn connect_raw_passthrough(
    mut client: TcpStream,
    target_host: &str,
    decision: &RawDecision,
    state: &Arc<ProxyState>,
    actor: &crate::peer_process::ActorContext,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let gated = match raw_verdict_admits(state, target_host, decision, actor).await {
        Ok(gated) => gated,
        Err(reason) => {
            tracing::info!(target = %target_host, "proxy DENIED (egress.tcp)");
            client
                .write_all(&crate::blocked::response(
                    state.block_label(),
                    reason,
                    "CONNECT",
                    target_host,
                    "",
                ))
                .await?;
            return Ok(());
        }
    };

    let mut upstream =
        match connect_egress_under_policy(state, target_host, 443, actor.process(), gated).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(target = %target_host, error = %e, "proxy RAW dial failed");
                answer_failed_connect_dial(&mut client, state, target_host, &e, actor).await?;
                return Err(format!("raw passthrough connect to {target_host}: {e}").into());
            }
        };

    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    tracing::debug!(target = %target_host, "proxy RAW passthrough");
    emit_audit(state, target_host, "success", 200, actor);
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

/// Serve an absolute-form `http://` request whose destination the `egress.tcp`
/// table claimed: refuse it, or send the origin-form rewrite of the request head
/// upstream and splice the rest through untouched. The rewrite is proxy framing,
/// not inspection — no HTTP rules, no credential injection, no URI placeholder
/// rewriting.
///
/// `request_head` must be built with [`Reuse::OneRequestOnly`]: the rewrite
/// (which strips `Proxy-*`) reaches only the first request, and everything
/// after it is spliced verbatim.
///
/// The refusal is audited as a connect rather than an HTTP transaction: the tcp
/// table judged the destination, not the request line.
async fn http_forward_raw_passthrough(
    mut client: TcpStream,
    target_host: &str,
    request_head: &str,
    held_body: Option<Vec<u8>>,
    decision: &RawDecision,
    state: &Arc<ProxyState>,
    actor: &crate::peer_process::ActorContext,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let gated = match raw_verdict_admits(state, target_host, decision, actor).await {
        Ok(gated) => gated,
        Err(reason) => {
            tracing::info!(target = %target_host, "HTTP forward proxy DENIED (egress.tcp)");
            client
                .write_all(&refusal_for_head(
                    state.block_label(),
                    reason,
                    target_host,
                    request_head,
                ))
                .await?;
            return Ok(());
        }
    };

    let mut upstream =
        match connect_egress_under_policy(state, target_host, 80, actor.process(), gated).await {
            Ok(s) => s,
            Err(e) => {
                let (response, audit) =
                    dial_failure_response(state.block_label(), &e, target_host, request_head);
                audit_failed_dial(state, target_host, audit, &e, actor);
                client.write_all(&response).await?;
                return Err(format!("raw passthrough connect to {target_host}: {e}").into());
            }
        };

    // A body a refused call read is off the socket, so it goes with the head.
    let sent = match held_body {
        Some(body) => {
            let head = crate::http_body::reframe_head_as_content_length(request_head, body.len());
            let mut sent = format!("{head}\r\n\r\n").into_bytes();
            sent.extend_from_slice(&body);
            sent
        }
        None => format!("{request_head}\r\n\r\n").into_bytes(),
    };
    upstream.write_all(&sent).await?;
    tracing::debug!(target = %target_host, "HTTP forward proxy RAW passthrough");
    emit_audit(state, target_host, "success", 200, actor);
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

/// Serve an absolute-form `https://` request whose destination the `egress.tcp`
/// table claimed: refuse it, or open the TLS session the client left to the
/// proxy, send the origin-form rewrite of the head, and splice the rest through
/// untouched — the `https` counterpart of [`http_forward_raw_passthrough`], with
/// the same framing contract for `request_head`.
async fn https_forward_raw_passthrough(
    mut client: TcpStream,
    target_host: &str,
    request_head: &str,
    decision: &RawDecision,
    state: &Arc<ProxyState>,
    actor: &crate::peer_process::ActorContext,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let gated = match raw_verdict_admits(state, target_host, decision, actor).await {
        Ok(gated) => gated,
        Err(reason) => {
            tracing::info!(target = %target_host, "HTTPS forward proxy DENIED (egress.tcp)");
            client
                .write_all(&refusal_for_head(
                    state.block_label(),
                    reason,
                    target_host,
                    request_head,
                ))
                .await?;
            return Ok(());
        }
    };

    let extra_certs = state.extra_ca_certs.read().unwrap().clone();
    let dialled =
        match connect_egress_under_policy(state, target_host, 443, actor.process(), gated).await {
            Ok(stream) => {
                crate::mitm::connect_upstream_tls_public(
                    stream,
                    &extract_hostname(target_host),
                    &extra_certs,
                )
                .await
            }
            Err(e) => Err(e.into()),
        };
    let mut upstream = match dialled {
        Ok(s) => s,
        Err(e) => {
            let (response, audit) =
                dial_failure_response(state.block_label(), e.as_ref(), target_host, request_head);
            audit_failed_dial(state, target_host, audit, e.as_ref(), actor);
            client.write_all(&response).await?;
            return Err(format!("raw passthrough connect to {target_host}: {e}").into());
        }
    };

    upstream
        .write_all(format!("{request_head}\r\n\r\n").as_bytes())
        .await?;
    tracing::debug!(target = %target_host, "HTTPS forward proxy RAW passthrough");
    emit_audit(state, target_host, "success", 200, actor);
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

async fn handle_transparent_tls(
    stream: TcpStream,
    orig_dst: SocketAddr,
    actor: crate::peer_process::ActorContext,
    state: &Arc<ProxyState>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Peek the SNI before committing to a ServerConfig, so a policy-denied host
    // is rejected before we mint an ephemeral cert for it. (LazyConfigAcceptor
    // is what lets us read the ClientHello without accepting the connection yet.)
    let acceptor = rustls::server::Acceptor::default();
    let start = match tokio_rustls::LazyConfigAcceptor::new(acceptor, stream).await {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!("transparent TLS: ClientHello read failed: {e}");
            return Ok(());
        }
    };

    let sni = start.client_hello().server_name().map(|s| s.to_string());

    let sni = match sni {
        Some(s) => s,
        None => {
            // Without SNI we have no hostname to match against the
            // allowlist and no name to sign an ephemeral cert for.
            // Drop with an audit event — dropping `start` closes the
            // underlying TcpStream with a normal FIN. No TLS Alert is
            // sent (we never built a ServerConfig), which is what we
            // want: the client gets a connection close, not a leak of
            // policy state via Alert codes.
            emit_transparent_deny(state, orig_dst, "tls-no-sni");
            drop(start);
            return Ok(());
        }
    };

    let target_host = format!("{sni}:{}", orig_dst.port());

    if target_is_instance_metadata(&target_host) {
        return refuse_transparent_tls(
            start,
            &target_host,
            crate::blocked::BlockReason::InstanceMetadata,
            state,
            &actor,
        )
        .await;
    }
    if let Err(e) = validate_connect_target(&target_host) {
        emit_transparent_deny(state, orig_dst, &format!("blocked-target: {e}"));
        drop(start);
        return Ok(());
    }

    // `egress.tcp` claims are final on every door — see `tcp_egress_verdict`.
    // The check in `handle_transparent_connection` had only the address, so a
    // hostname rule bound there only through a live DNS pin. The SNI is the
    // same client-supplied name the CONNECT door matches by, so the rule has
    // to bind here too — otherwise a name whose pin has lapsed slips past a
    // deny this door alone would miss, and the workload picks the door.
    //
    // A claim can only refuse here: the ClientHello is already consumed, so
    // there is nothing left to splice. That includes an allow — the developer
    // asked for a raw splice, and MITM-ing it instead is the wrong answer.
    // Re-resolving the name repins it and the pre-classification check takes
    // the connection down the raw path where it belongs.
    if let Some(decision) =
        tcp_egress_verdict_for_hostport(state, &target_host, 443, actor.process())
    {
        // A deny is a deny on whichever door the workload picked, so it audits
        // as one here too. The other verdicts would have been spliced had the
        // pin been live, and the trail should say that is what they lost.
        let reason = match decision.verdict {
            Verdict::Deny if decision.reason == TCP_LIFTS_REFUSED_CALL => TCP_LIFTS_REFUSED_CALL,
            Verdict::Deny => "policy-deny",
            _ => "egress-tcp-unpinned",
        };
        tracing::info!(
            target = %target_host,
            verdict = ?decision.verdict,
            reason,
            "transparent TLS DENIED (egress.tcp claims this name)"
        );
        emit_policy_deny_connect(state, &target_host, reason, &actor);
        drop(start);
        return Ok(());
    }

    let (verdict, transport, _tls_terminate, domain_http_rules, refused_as) = match resolve_route(
        state,
        &target_host,
        Scheme::Https,
        actor.process(),
    ) {
        Some(decision) => decision,
        None => {
            tracing::info!(target = %target_host, "transparent TLS DENIED (binary not allowed)");
            return refuse_transparent_tls(
                start,
                &target_host,
                crate::blocked::BlockReason::BinaryNotAllowed,
                state,
                &actor,
            )
            .await;
        }
    };

    let deferred = verdict == Verdict::Ask && defers_to_token_answers(state, &target_host);
    let effective_transport = match verdict {
        Verdict::Deny => {
            return refuse_transparent_tls(start, &target_host, refused_as, state, &actor).await;
        }
        Verdict::Ask if deferred => {
            tracing::info!(target = %target_host, "transparent TLS ADMITTED for token answers (forwarded requests are gated)");
            transport
        }
        Verdict::Ask => {
            let action_str = format!("CONNECT {target_host}");
            let key = gate_key(&target_host);
            let decision = crate::gate::gate_or_deny(
                state,
                &key,
                &action_str,
                "policy-ambiguous",
                crate::protocol::Treatment::Inspected,
            )
            .await;
            if !decision.is_allow() {
                emit_gate_denied(state, &action_str, decision);
                tracing::info!(target = %target_host, reason = decision.audit_reason(), "transparent TLS DENIED (gated)");
                return refuse_transparent_tls(
                    start,
                    &target_host,
                    crate::blocked::BlockReason::AskDeclined,
                    state,
                    &actor,
                )
                .await;
            }
            emit_gate_resolved(state, &action_str, decision);
            tracing::info!(target = %target_host, reason = decision.audit_reason(), "transparent TLS ALLOWED (gated)");
            transport
        }
        Verdict::Allow => transport,
    };

    // Non-denied: complete the TLS handshake with an ephemeral cert and
    // run the MITM pipeline. Unlike the CONNECT path, transparent TLS is
    // always MITM'd — we've already committed to TLS termination by the
    // time we've peeked the ClientHello, so there is no opt-out on
    // `Transport::Direct`. Clients that pin a CA bundle excluding the
    // sandbox's ephemeral CA will fail-closed on the transparent path
    // even if the policy says `direct`. The cooperative CONNECT path
    // (`HTTPS_PROXY=http://127.0.0.1:3128`) still passes such clients
    // through untouched.
    let ca = get_or_init_ca(state)?;
    let server_config = crate::mitm::build_ephemeral_server_config(ca, &sni)?;
    let tls_client = start.into_stream(server_config).await?;

    let hostname = extract_hostname(&target_host);
    let injections = {
        let map = state.credential_injections.read().unwrap();
        let mut matched = Vec::new();
        for (pattern, injs) in map.iter() {
            if crate::routing::injection_matches(pattern, &target_host) {
                matched.extend(injs.iter().cloned());
            }
        }
        matched
    };
    let uri_placeholders = collect_uri_placeholders(state, &target_host);
    let audit_tx = state.audit_tx.lock().unwrap().clone();
    let extra_certs = state.extra_ca_certs.read().unwrap().clone();

    let ctx = crate::mitm::MitmContext {
        injections: &injections,
        http_rules: &domain_http_rules,
        ca,
        audit_tx: &audit_tx,
        extra_ca_certs: &extra_certs,
        placeholder_map: &uri_placeholders,
        state,
        match_host: &target_host,
        actor: &actor,
        gate_deferred: deferred,
    };

    match effective_transport {
        Transport::Direct => {
            tracing::debug!(target = %target_host, "transparent TLS DIRECT+MITM");
            let mode = crate::mitm::UpstreamMode::DirectTls {
                host: hostname.clone(),
                port: orig_dst.port(),
            };
            crate::mitm::handle_mitm_pre_accepted(tls_client, &hostname, mode, &ctx).await?;
        }
        Transport::Upstream => {
            // Open a CONNECT tunnel through Lens Sandbox before handing the
            // pre-accepted TLS stream to the MITM pipeline, unless the proxy
            // answers this host's token requests itself. No success audit
            // here — the MITM pipeline audits per request.
            let mode = if deferred || state.intercept_for_token_answer(&target_host) {
                crate::mitm::UpstreamMode::TunnelOnDemand {
                    target: target_host.clone(),
                }
            } else {
                match dial_upstream_tunnel(state, &target_host, &actor).await {
                    Ok(tunnel) => crate::mitm::UpstreamMode::TunnelTls(tunnel),
                    Err(e) if e.is::<crate::blocked::UpstreamBlocked>() => {
                        let reason = crate::blocked::BlockReason::UpstreamPolicy;
                        let session_bound = *state.denied_tunnel_timeout.read().unwrap();
                        let seen = tokio::time::timeout(
                            session_bound,
                            crate::blocked::answer_tls(
                                tls_client,
                                state.block_label(),
                                &sni,
                                reason.clone(),
                            ),
                        )
                        .await;
                        emit_refused_https(
                            state,
                            &target_host,
                            &reason,
                            seen.ok().flatten().as_ref(),
                            &actor,
                        );
                        return Ok(());
                    }
                    Err(e) => {
                        let session_bound = *state.denied_tunnel_timeout.read().unwrap();
                        let (response, _) = dial_failure_response(
                            state.block_label(),
                            e.as_ref(),
                            &target_host,
                            "",
                        );
                        let _ = tokio::time::timeout(
                            session_bound,
                            answer_first_request(tls_client, &response),
                        )
                        .await;
                        return Err(e);
                    }
                }
            };
            tracing::debug!(target = %target_host, "transparent TLS LENS+MITM");
            crate::mitm::handle_mitm_pre_accepted(tls_client, &hostname, mode, &ctx).await?;
        }
    }

    Ok(())
}

/// Answer the first request on an accepted TLS session with `response`, then end
/// the session. The request is read first, because a close with unread data
/// resets the connection and can discard the answer.
async fn answer_first_request<S>(mut tls: S, response: &[u8])
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if crate::http_body::read_head(&mut tls).await.is_ok() {
        tls.write_all(response).await.ok();
        tls.shutdown().await.ok();
    }
}

/// Refuse a transparent TLS connection to `target_host`, the SNI and the
/// port, by policy: complete the handshake whose ClientHello was peeked, and
/// answer the request inside it. Audited once it is answered (see
/// [`emit_refused_https`]).
async fn refuse_transparent_tls(
    start: tokio_rustls::StartHandshake<TcpStream>,
    target_host: &str,
    reason: crate::blocked::BlockReason,
    state: &Arc<ProxyState>,
    actor: &crate::peer_process::ActorContext,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let sni = extract_hostname(target_host);
    let answered = match get_or_init_ca(state)
        .and_then(|ca| crate::mitm::build_ephemeral_server_config(ca, &sni))
    {
        Ok(config) => {
            let answer = async {
                let tls = start.into_stream(config).await.ok()?;
                crate::blocked::answer_tls(tls, state.block_label(), &sni, reason.clone()).await
            };
            let bound = *state.denied_tunnel_timeout.read().unwrap();
            let seen = tokio::time::timeout(bound, answer).await;
            Ok(seen.ok().flatten())
        }
        Err(e) => Err(e),
    };
    let seen = answered.as_ref().ok().and_then(Option::as_ref);
    emit_refused_https(state, target_host, &reason, seen, actor);
    answered.map(|_| ())
}

async fn handle_transparent_http(
    mut stream: TcpStream,
    orig_dst: SocketAddr,
    actor: crate::peer_process::ActorContext,
    state: &Arc<ProxyState>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let header_bytes = match tokio::time::timeout(
        HEADER_READ_TIMEOUT,
        read_until_double_crlf(&mut stream),
    )
    .await
    {
        Ok(result) => result?,
        Err(_) => {
            stream
                .write_all(b"HTTP/1.1 408 Request Timeout\r\n\r\n")
                .await?;
            return Err("transparent HTTP header read timeout".into());
        }
    };

    let header_str = String::from_utf8_lossy(&header_bytes);

    // Reject CONNECT on the transparent path. A client only sends raw
    // CONNECT on the wire when it thinks it's talking to a proxy — and
    // the only correct way to do that here is via HTTPS_PROXY (port 3128,
    // exempted from REDIRECT). A CONNECT arriving at 3129 means the
    // client was pointed at a non-proxy target as its proxy and got
    // REDIRECTed in. Forwarding it via `handle_http_forward` would route
    // with `Scheme::Http` — wrong scheme for the true target — and never
    // send the 200 Connection Established the client expects. Fail-closed
    // with a specific audit reason instead.
    let request_line = header_str.lines().next().unwrap_or("");
    let method = request_line.split_whitespace().next().unwrap_or("");
    if method.eq_ignore_ascii_case("CONNECT") {
        emit_transparent_deny(state, orig_dst, "http-connect-on-transparent");
        return Ok(());
    }

    // Host header is authoritative for routing — the client believes it's
    // talking directly to origin, so its Host value reflects what it intends.
    let host_value = header_str
        .lines()
        .skip(1) // skip request line
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("host") {
                Some(value.trim().to_string())
            } else {
                None
            }
        });

    let host = match host_value {
        Some(h) if !h.is_empty() => h,
        _ => {
            emit_transparent_deny(state, orig_dst, "http-no-host");
            stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                )
                .await?;
            return Ok(());
        }
    };

    // If the Host header already carries an explicit port, trust it.
    // Otherwise combine with the original destination port, since the
    // client dialed that port directly.
    let has_port = if host.starts_with('[') {
        host.rfind("]:").is_some()
    } else {
        host.contains(':')
    };
    let target_host = if has_port {
        host
    } else {
        format!("{host}:{}", orig_dst.port())
    };

    // `handle_http_forward` re-validates, but bail here too — a CRLF or
    // loopback target in the Host header should never reach routing, and
    // the transparent TLS branch already validates at the same stage.
    if let Err(e) = validate_connect_target(&target_host) {
        if target_is_instance_metadata(&target_host) {
            emit_transparent_deny(state, orig_dst, INSTANCE_METADATA);
            stream
                .write_all(&refusal_for_head(
                    state.block_label(),
                    crate::blocked::BlockReason::InstanceMetadata,
                    &target_host,
                    &header_str,
                ))
                .await?;
            return Ok(());
        }
        emit_transparent_deny(state, orig_dst, &format!("blocked-target: {e}"));
        stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await?;
        return Ok(());
    }

    handle_http_forward(stream, &target_host, header_bytes, state, &actor).await
}

/// Audit event for a transparent connection that was dropped before reaching
/// any policy or MITM machinery (unknown protocol, missing SNI, missing Host,
/// etc.). The action carries the original destination's port, so a process
/// that probes `evil.com:443`, `evil.com:8443`, `evil.com:8080` in quick
/// succession produces three distinct events rather than one.
fn emit_transparent_deny(state: &Arc<ProxyState>, orig_dst: SocketAddr, reason: &str) {
    tracing::info!(target = %orig_dst, reason, "transparent redirect dropped connection");
    emit_deny_event(
        state,
        format!("TRANSPARENT {orig_dst}"),
        serde_json::json!({ "transparent": true, "reason": reason }),
        None,
    );
}

/// Shared deny-event emitter for paths that drop traffic before hitting
/// `emit_audit_action` (transparent redirect, DNS stub). Repeats are
/// folded by the audit dedup ([`crate::audit_dedup`]). A resolved `caller` is
/// named in `actor.process`, as [`crate::peer_process::ActorContext`] names it.
pub(crate) fn emit_deny_event(
    state: &Arc<ProxyState>,
    action: String,
    metadata: serde_json::Value,
    caller: Option<&crate::peer_process::PeerProcess>,
) {
    let mut event = serde_json::json!({
        "type": "audit_event",
        "source": "sandbox-proxy",
        "action": action,
        "result": "failure",
        "status_code": 0,
        "metadata": metadata,
    });
    if let (Some(caller), Some(fields)) = (caller, event.as_object_mut()) {
        crate::peer_process::ActorContext::attributed(caller.clone()).augment(fields);
    }
    send_failure_event(state, event);
}

fn send_audit_event(state: &ProxyState, event: &serde_json::Value) {
    if let Some(tx) = state.audit_tx.lock().unwrap().as_ref() {
        let _ = tx.send(event.to_string());
    }
}

/// Sends `event`, the own record of a request that failed or was refused, on the
/// current audit channel, a refusal as every other one is sent.
pub(crate) fn send_own_record(state: &Arc<ProxyState>, event: serde_json::Value) {
    match event["result"] == "failure" {
        true => send_failure_event(state, event),
        false => send_audit_event(state, &event),
    }
}

/// Sends a refusal summary, or holds its count for the next audit channel when
/// none takes it: the refusals it counts were sent no other way.
fn send_summary(state: &ProxyState, tally: crate::audit_dedup::Tally) {
    send_or_hold(state, tally.summary().to_string(), None, || tally);
}

/// Sends a refusal, or holds it, counted as one, for the next audit channel
/// when none takes it, so a refusal while disconnected is counted too. One the
/// channel takes is queued with `refused_at`, so it is held as refused then if
/// the connection goes before writing it.
fn send_refusal(state: &ProxyState, event: &serde_json::Value, refused_at: std::time::SystemTime) {
    send_or_hold(state, event.to_string(), Some(refused_at), || {
        crate::audit_dedup::Tally::refused(event, refused_at)
    });
}

/// Sends `event` on the audit channel, or holds the count `tally` gives when
/// no channel takes it. The channel's lock is held throughout, so
/// [`ProxyState::connect_audit`] sees the count held or the channel `event`
/// was sent on. An event `refused_at` is queued as a refusal sent then, before
/// the writer can write it.
fn send_or_hold(
    state: &ProxyState,
    event: String,
    refused_at: Option<std::time::SystemTime>,
    tally: impl FnOnce() -> crate::audit_dedup::Tally,
) {
    let audit_tx = state.audit_tx.lock().unwrap();
    let sent = audit_tx.as_ref().is_some_and(|tx| match refused_at {
        None => tx.send(event).is_ok(),
        Some(refused_at) => {
            let mut queued = state.queued_refusals.lock().unwrap();
            let sent = tx.send(event.clone()).is_ok();
            if sent {
                queued.sent(event, refused_at);
            }
            sent
        }
    });
    if !sent {
        state.deny_dedup.lock().unwrap().hold(tally());
    }
}

/// Sends a failure event through the audit dedup ([`crate::audit_dedup`]).
/// With no runtime to close a window on, nothing is folded, so no refusal
/// goes uncounted.
fn send_failure_event(state: &Arc<ProxyState>, event: serde_json::Value) {
    let refused_at = std::time::SystemTime::now();
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        send_refusal(state, &event, refused_at);
        return;
    };
    let admission =
        state
            .deny_dedup
            .lock()
            .unwrap()
            .admit(&event, tokio::time::Instant::now(), refused_at);
    match admission {
        Admission::Send { closed } => {
            for tally in closed {
                send_summary(state, tally);
            }
            send_refusal(state, &event, refused_at);
        }
        Admission::Folded {
            first: Some(window),
        } => {
            let state = Arc::downgrade(state);
            runtime.spawn(async move {
                tokio::time::sleep_until(window.closes_at()).await;
                let Some(state) = state.upgrade() else {
                    return;
                };
                let tally = state.deny_dedup.lock().unwrap().close(&window);
                if let Some(tally) = tally {
                    send_summary(&state, tally);
                }
            });
        }
        Admission::Folded { first: None } => {}
    }
}

/// One egress request as the door read it. The event names it by the combined
/// `action` string and by structured fields, `host` without its port, and
/// keeps of its address what [`crate::audited_request`] says.
struct RequestFacts<'a> {
    method: &'a str,
    target_host: &'a str,
    /// The scheme and the request target, query and all. `None` for a CONNECT
    /// tunnel, which has none.
    target: Option<(&'static str, &'a str)>,
    longest_path: usize,
}

impl<'a> RequestFacts<'a> {
    fn connect(target_host: &'a str) -> Self {
        Self {
            method: "CONNECT",
            target_host,
            target: None,
            longest_path: usize::MAX,
        }
    }

    fn http(target_host: &'a str, method: &'a str, target: &'a str) -> Self {
        Self {
            method,
            target_host,
            target: Some(("http://", target)),
            longest_path: usize::MAX,
        }
    }
}

/// Emit an audit event for a CONNECT tunnel request.
pub(crate) fn emit_audit(
    state: &Arc<ProxyState>,
    target_host: &str,
    result: &str,
    status_code: u16,
    actor: &crate::peer_process::ActorContext,
) {
    emit_audit_action(
        state,
        result,
        status_code,
        RequestFacts::connect(target_host),
        actor,
    );
}

/// Audit a plain HTTP request whose upstream dial failed with `error`.
fn emit_failed_http_dial(
    state: &Arc<ProxyState>,
    target_host: &str,
    method: &str,
    path: &str,
    error: &(dyn std::error::Error + 'static),
    actor: &crate::peer_process::ActorContext,
) {
    emit_audit_action_with_metadata(
        state,
        "error",
        502,
        Some(failed_dial_metadata(error).into()),
        RequestFacts::http(target_host, method, path),
        actor,
    );
}

fn emit_http_audit(
    state: &Arc<ProxyState>,
    target_host: &str,
    method: &str,
    path: &str,
    result: &str,
    status_code: u16,
    actor: &crate::peer_process::ActorContext,
) {
    emit_audit_action(
        state,
        result,
        status_code,
        RequestFacts::http(target_host, method, path),
        actor,
    );
}

/// Record a plain `http://` request sent on, with the names of its call and the
/// credentials it carries.
fn emit_http_success(
    state: &Arc<ProxyState>,
    target_host: &str,
    method: &str,
    path: &str,
    (call, credential_ids): (&crate::calls::Call, std::collections::BTreeSet<String>),
    actor: &crate::peer_process::ActorContext,
) {
    let mut metadata = serde_json::Map::new();
    call.record(&mut metadata);
    crate::mitm::record_credentials(&mut metadata, credential_ids);
    emit_audit_action_with_metadata(
        state,
        "success",
        200,
        (!metadata.is_empty()).then(|| metadata.into()),
        RequestFacts::http(target_host, method, path),
        actor,
    );
}

/// Emit an audit event back to Lens Sandbox via the WebSocket channel.
/// Failure events go through the audit dedup ([`crate::audit_dedup`]). Success
/// and error events are always emitted.
fn emit_audit_action(
    state: &Arc<ProxyState>,
    result: &str,
    status_code: u16,
    facts: RequestFacts<'_>,
    actor: &crate::peer_process::ActorContext,
) {
    emit_audit_action_with_metadata(state, result, status_code, None, facts, actor);
}

/// Variant that attaches a `metadata` object to the audit_event. Used by
/// the policy-deny call sites so the relay's notify dispatcher can match
/// on `metadata.reason="policy-deny"` and surface the failure to the
/// developer as an Allow/Skip dialog.
fn emit_audit_action_with_metadata(
    state: &Arc<ProxyState>,
    result: &str,
    status_code: u16,
    metadata: Option<serde_json::Value>,
    facts: RequestFacts<'_>,
    actor: &crate::peer_process::ActorContext,
) {
    let authority = crate::audited_request::audited_authority(facts.target_host);
    let (scheme, target) = facts.target.unwrap_or_default();
    let request = state
        .audited_request(facts.target_host, facts.method, target)
        .cut_to(facts.longest_path);
    let mut event = serde_json::json!({
        "type": "audit_event",
        "source": "sandbox-proxy",
        "action": format!("{} {scheme}{authority}{}", request.method(), request.path()),
        "method": request.method(),
        "host": extract_hostname(&authority),
        "result": result,
        "status_code": status_code,
    });
    if facts.target.is_some() {
        event["path"] = serde_json::Value::from(request.path());
    }
    if let Some(mut meta) = metadata {
        if let Some(meta) = meta.as_object_mut() {
            state.known_values.read().unwrap().redact_metadata(meta);
        }
        event["metadata"] = meta;
    }
    if let Some(obj) = event.as_object_mut() {
        actor.augment(obj);
    }
    if result == "failure" {
        send_failure_event(state, event);
    } else {
        send_audit_event(state, &event);
    }
}

/// Audit a CONNECT denied by policy. `reason` (`policy-deny` for a verdict
/// deny, `binary-not-allowed` for a `binaries`-filter miss) rides in
/// `metadata.reason` so the relay daemon can surface it to the developer as an
/// Allow/Skip notification rather than letting it disappear into the audit log.
pub(crate) fn emit_policy_deny_connect(
    state: &Arc<ProxyState>,
    target_host: &str,
    reason: &str,
    actor: &crate::peer_process::ActorContext,
) {
    emit_audit_action_with_metadata(
        state,
        "failure",
        403,
        Some(serde_json::json!({ "reason": reason })),
        RequestFacts::connect(target_host),
        actor,
    );
}

/// Audit an HTTPS destination refused for `reason`, once the client is told:
/// by the request it sent inside the refused TLS session, `seen`, or by the
/// destination when none was read, as a refused `CONNECT` is audited. The
/// request is `<METHOD> https://<host>:<port><path>`, its path as
/// [`SeenRequest`] keeps it. A refusal by the upstream proxy has no `metadata.reason`, and
/// one the developer answered was audited with the answer.
///
/// [`SeenRequest`]: crate::blocked::SeenRequest
pub(crate) fn emit_refused_https(
    state: &Arc<ProxyState>,
    target_host: &str,
    block: &crate::blocked::BlockReason,
    seen: Option<&crate::blocked::SeenRequest>,
    actor: &crate::peer_process::ActorContext,
) {
    use crate::blocked::BlockReason;
    let reason = match block {
        BlockReason::PolicyDeny
        | BlockReason::BinaryNotAllowed
        | BlockReason::InstanceMetadata
        | BlockReason::AmbiguousTarget
        | BlockReason::RefusedCall { .. } => Some(block.code()),
        BlockReason::ConnectorElsewhere { .. } => Some(BlockReason::PolicyDeny.code()),
        BlockReason::UpstreamPolicy => None,
        BlockReason::AskDeclined
        | BlockReason::CredentialGate
        | BlockReason::PlaceholderOffHost { .. }
        | BlockReason::PlaceholderNoGrant => return,
    };
    let Some(request) = seen else {
        match reason {
            Some(reason) => emit_policy_deny_connect(state, target_host, reason, actor),
            None => emit_audit(state, target_host, "failure", 403, actor),
        }
        return;
    };
    let metadata = match block {
        BlockReason::RefusedCall { .. } => Some(block.audit_metadata()),
        _ => reason.map(|reason| serde_json::json!({ "reason": reason })),
    };
    emit_audit_action_with_metadata(
        state,
        "failure",
        403,
        metadata,
        RequestFacts {
            method: &request.method,
            target_host,
            target: Some(("https://", &request.path)),
            longest_path: crate::blocked::MAX_FIELD_BYTES,
        },
        actor,
    );
}

/// Audit an HTTP forward request denied by policy. `reason` semantics match
/// emit_policy_deny_connect.
fn emit_policy_deny_http(
    state: &Arc<ProxyState>,
    target_host: &str,
    method: &str,
    path: &str,
    reason: &str,
    actor: &crate::peer_process::ActorContext,
) {
    emit_http_refusal(
        state,
        target_host,
        method,
        path,
        serde_json::json!({ "reason": reason }),
        actor,
    );
}

/// Audit an HTTP forward request refused by policy, with its `metadata`.
fn emit_http_refusal(
    state: &Arc<ProxyState>,
    target_host: &str,
    method: &str,
    path: &str,
    metadata: serde_json::Value,
    actor: &crate::peer_process::ActorContext,
) {
    emit_audit_action_with_metadata(
        state,
        "failure",
        403,
        Some(metadata),
        RequestFacts::http(target_host, method, path),
        actor,
    );
}

/// Emit a decision audit event the moment the gate resolves on the
/// *allow* path. This is a policy-decision marker — "user-allowed-once"
/// / "user-allowed-persisted" — not a request-outcome event. The
/// downstream dispatch arm (MITM, plain relay) is
/// responsible for the request's own audit event when the transport
/// actually completes; emitting `result`/`status_code` here would
/// double-count allows and paint false successes when the upstream
/// connect later fails.
///
/// Bypasses both dedup pools intentionally: a fresh user click is not a
/// retry storm, even if a second click on the same host arrives inside
/// the storm window.
pub(crate) fn emit_gate_resolved(
    state: &Arc<ProxyState>,
    action: &str,
    decision: crate::protocol::Decision,
) {
    let tx = state.audit_tx.lock().unwrap();
    if let Some(tx) = tx.as_ref() {
        let event = serde_json::json!({
            "type": "audit_event",
            "source": "sandbox-proxy",
            "action": action,
            "metadata": {"reason": decision.audit_reason()},
        });
        let _ = tx.send(event.to_string());
    }
}

/// Audit the request-outcome failure for an `Ask`-verdict request whose
/// gate decision was a deny (user denied, or timed out). Carries
/// `result=failure, status_code=403` so audit consumers filtering on
/// `result == "failure"` see gate-denied requests the same way they see
/// policy-deny rejections; the `metadata.reason` (`user-denied-once`,
/// `decision-timeout`, …) records why the deny happened.
///
/// This is the sole audit event on the Ask→Deny path: no separate
/// marker is emitted, since the marker mapped to a synthetic
/// `result=failure` row in the audit table would double-count the same
/// denial against `WHERE result='failure'` queries.
///
/// Bypasses the failure-event dedup pool: a second user click on the
/// same host inside the audit dedup window is a fresh decision, not a retry
/// storm. It is still sent as a refusal ([`send_refusal`]), so one the channel
/// does not write is held as refused when the gate denied it.
pub(crate) fn emit_gate_denied(
    state: &Arc<ProxyState>,
    action: &str,
    decision: crate::protocol::Decision,
) {
    let event = serde_json::json!({
        "type": "audit_event",
        "source": "sandbox-proxy",
        "action": action,
        "result": "failure",
        "status_code": 403,
        "metadata": {"reason": decision.audit_reason()},
    });
    send_refusal(state, &event, std::time::SystemTime::now());
}

/// Canonical dedup key for the JIT approval gate: bare hostname, no
/// port, no brackets. The three TCP entry points (explicit CONNECT,
/// transparent TLS, HTTP forward) hand us slightly different target
/// strings — CONNECT always carries `host:port`, HTTP forward usually
/// omits port, transparent TLS uses whatever `SO_ORIGINAL_DST` gives.
/// Normalising at the gate boundary so the same hostname reached via
/// different methods dedups onto one developer dialog instead of three.
pub(crate) fn gate_key(target: &str) -> String {
    if let Some(rest) = target.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return rest[..end].to_string();
    }
    if let Some((host, port)) = target.rsplit_once(':')
        && !port.is_empty()
        && port.chars().all(|c| c.is_ascii_digit())
    {
        return host.to_string();
    }
    target.to_string()
}

/// Validate that a CONNECT target is safe to forward.
pub(crate) fn validate_connect_target(
    target: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Reject CRLF injection
    if target.contains('\r') || target.contains('\n') {
        return Err("CONNECT target contains CRLF".into());
    }

    if target_is_instance_metadata(target) {
        return Err("CONNECT to instance metadata denied".into());
    }
    // Such a target names no host, or another than a reader of its audit event
    // would think, and a part of it may be a password.
    if crate::audited_request::audited_authority(target) != target {
        return Err("CONNECT target is not a host and a port".into());
    }
    let hostname = target_hostname(target);
    // Block localhost hostnames (not just IPs)
    let lower = hostname.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return Err("CONNECT to localhost denied".into());
    }

    if let Ok(ip) = hostname.parse::<std::net::IpAddr>()
        && crate::egress::is_disallowed_egress_ip(ip)
    {
        return Err("CONNECT to loopback/link-local/unspecified denied".into());
    }

    Ok(())
}

/// The host of a `CONNECT`-style target, without its port or the brackets of an IPv6 literal.
fn target_hostname(target: &str) -> &str {
    if target.starts_with('[') {
        target
            .split(']')
            .next()
            .unwrap_or(target)
            .trim_start_matches('[')
    } else {
        target.split(':').next().unwrap_or(target)
    }
}

/// A parsed incoming proxy request — either CONNECT tunnel or HTTP forward proxy.
enum ProxyRequest {
    /// CONNECT host:port — tunnel mode (existing).
    Connect { target: String },
    /// HTTP forward proxy — method + absolute URL (e.g. GET http://host/path).
    /// `header_bytes` includes the full request headers (including request line).
    Http {
        target_host: String,
        header_bytes: Vec<u8>,
    },
    /// HTTPS forward proxy — method + absolute `https://` URL, sent in the clear
    /// for the proxy to carry over TLS. `target` is the `host:port` a `CONNECT`
    /// to the same URL would name.
    Https {
        target: String,
        header_bytes: Vec<u8>,
    },
}

/// Read an HTTP request line + headers one byte at a time so we never buffer
/// past the `\r\n\r\n` boundary. Returns either a CONNECT target or an HTTP
/// forward proxy request with the full headers preserved.
async fn read_proxy_request_unbuffered(
    stream: &mut TcpStream,
) -> Result<ProxyRequest, Box<dyn std::error::Error + Send + Sync>> {
    let header_bytes = read_until_double_crlf(stream).await?;
    let header_str = String::from_utf8_lossy(&header_bytes);

    let request_line = header_str.lines().next().ok_or("empty request")?;

    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 3 {
        return Err("invalid request line".into());
    }

    if parts[0] == "CONNECT" {
        return Ok(ProxyRequest::Connect {
            target: parts[1].to_string(),
        });
    }

    // HTTP forward proxy: method + absolute URL (e.g. "GET http://host:port/path HTTP/1.1")
    let url = parts[1];
    if let Some(target) = parse_http_forward_target(url) {
        Ok(ProxyRequest::Http {
            target_host: target,
            header_bytes,
        })
    } else if let Some(target) = parse_https_forward_target(url) {
        Ok(ProxyRequest::Https {
            target,
            header_bytes,
        })
    } else {
        Err("not a proxy request (relative URL or unsupported URL)".into())
    }
}

/// Parse the `host[:port]` authority from an absolute-form HTTP URL.
/// Returns `None` for non-`http://` URLs. Handles bracketed IPv6 authorities
/// (`http://[::1]:8080/`) and URLs with a query but no path (`http://host?q=1`).
/// Defaults to port 80 when unspecified.
fn parse_http_forward_target(url: &str) -> Option<String> {
    let rest = url.strip_prefix("http://")?;
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    Some(with_default_port(&rest[..authority_end], 80))
}

/// Parse the `host[:port]` a `CONNECT` would name from an absolute-form HTTPS
/// URL, defaulting to port 443. Stricter than its `http://` counterpart, since
/// what it returns is admitted as that `CONNECT`: an authority with no host, or
/// with userinfo, names no destination and is not a request this door serves.
fn parse_https_forward_target(url: &str) -> Option<String> {
    let (authority, _) = split_absolute_url(url, "https://")?;
    if authority.is_empty() || authority.starts_with(':') || authority.contains('@') {
        return None;
    }
    Some(with_default_port(authority, 443))
}

/// Split an absolute-form URL into its authority and the origin-form target
/// after it: `https://host:8443/a?b` gives `host:8443` and `/a?b`, and a URL
/// with a query but no path (`https://host?q=1`) gives `/?q=1`. A fragment is
/// the client's own and is dropped, so no rule judges a path the origin never
/// reads.
pub(crate) fn split_absolute_url<'a>(
    url: &'a str,
    scheme_prefix: &str,
) -> Option<(&'a str, String)> {
    let rest = url.strip_prefix(scheme_prefix)?;
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, target) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    let path = if target.starts_with('/') {
        target.to_string()
    } else {
        format!("/{target}")
    };
    Some((authority, path))
}

/// `authority` with `default_port` appended when it names none.
fn with_default_port(authority: &str, default_port: u16) -> String {
    // For bracketed IPv6 (`[::1]`), the port follows the closing `]`.
    // For bare hosts, any `:` indicates a port.
    let has_explicit_port = if authority.starts_with('[') {
        authority
            .rfind(']')
            .is_some_and(|close| authority[close + 1..].starts_with(':'))
    } else {
        authority.contains(':')
    };

    if has_explicit_port {
        authority.to_string()
    } else {
        format!("{authority}:{default_port}")
    }
}

/// Read an HTTP response status line + headers one byte at a time.
/// Returns the status code + reason (e.g. "200 Connection Established"), and
/// whether the upstream proxy marked the answer as a refusal by its policy.
async fn read_response_status_unbuffered<S>(
    stream: &mut S,
) -> Result<(String, bool), Box<dyn std::error::Error + Send + Sync>>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let header_bytes = read_until_double_crlf(stream).await?;
    let header_str = String::from_utf8_lossy(&header_bytes);

    let status_line = header_str.lines().next().ok_or("empty response")?;

    // "HTTP/1.1 200 Connection Established" -> "200 Connection Established"
    let status = status_line
        .split_once(' ')
        .map(|(_, rest)| rest)
        .unwrap_or("")
        .to_string();

    Ok((status, crate::blocked::upstream_blocked(&header_str)))
}

/// Read from an `AsyncRead` one byte at a time until we see `\r\n\r\n`.
/// Returns all bytes read (including the final `\r\n\r\n`).
/// Caps at 8KB to prevent abuse.
async fn read_until_double_crlf<S>(
    stream: &mut S,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>
where
    S: AsyncRead + Unpin + ?Sized,
{
    use tokio::io::AsyncReadExt;

    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];

    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err("connection closed before end of headers".into());
        }
        buf.push(byte[0]);

        if buf.len() >= 4 && buf[buf.len() - 4..] == *b"\r\n\r\n" {
            return Ok(buf);
        }
        if buf.len() > 8192 {
            return Err("headers too large".into());
        }
    }
}

/// Parse an HTTPS_PROXY URL into a `SandboxUpstream`. Accepts both `http://` and
/// `https://`; the scheme is recorded in [`SandboxUpstream::tls`] and drives whether
/// [`connect_sandbox_upstream`] TLS-wraps the socket before the CONNECT envelope.
/// Returns `None` for any other scheme or a malformed authority.
pub fn parse_upstream_url(url: &str) -> Option<SandboxUpstream> {
    // Strip scheme. The scheme dictates whether the upstream connection is
    // TLS-wrapped before the CONNECT envelope is written.
    let (without_scheme, tls) = if let Some(rest) = url.strip_prefix("https://") {
        (rest, true)
    } else {
        // Anything but http:// (and the https:// handled above) is not an
        // upstream we can speak — bail. `?` keeps clippy's question_mark
        // lint happy on newer toolchains.
        (url.strip_prefix("http://")?, false)
    };

    let (auth, host_port) = if let Some(at_pos) = without_scheme.rfind('@') {
        let auth_part = &without_scheme[..at_pos];
        let host_part = &without_scheme[at_pos + 1..];
        // Decode percent-encoding (e.g. %2F → /) before base64 encoding,
        // since Lens Sandbox builds the URL with encodeURIComponent(token).
        let decoded = percent_decode(auth_part);
        let encoded = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            decoded.as_bytes(),
        );
        (Some(format!("Basic {encoded}")), host_part)
    } else {
        (None, without_scheme)
    };

    // Strip trailing slash
    let host_port = host_port.trim_end_matches('/');

    let (host, port) = if let Some((h, p)) = host_port.rsplit_once(':') {
        let port = p.parse::<u16>().ok()?;
        (h.to_string(), port)
    } else {
        (host_port.to_string(), 3128)
    };

    Some(SandboxUpstream {
        host,
        port,
        auth_header: auth,
        tls,
        plain_http: UpstreamPlainHttp::default(),
    })
}

/// Dial the Lens Sandbox upstream and (optionally) TLS-wrap the socket. Returns
/// a type-erased stream so the caller can write the CONNECT envelope and feed
/// the same handle into MITM / passthrough without caring whether the wire is
/// plain HTTP or HTTPS.
///
/// Trust source: `state.extra_ca_certs` (populated by `client.rs:handle_policy`
/// from the `proxyCaCert` policy field — which the TypeScript side builds by
/// concatenating the MITM proxy CA and the Lens Sandbox self-signed CA).
pub async fn connect_sandbox_upstream(
    state: &ProxyState,
    upstream: &SandboxUpstream,
) -> Result<BoxedSandboxStream, Box<dyn std::error::Error + Send + Sync>> {
    let addr = format!("{}:{}", upstream.host, upstream.port);
    let connect_timeout = *state.upstream_connect_timeout.read().unwrap();
    let tcp = match tokio::time::timeout(
        connect_timeout,
        crate::egress::connect_tcp_resolve(state.egress.as_ref(), &upstream.host, upstream.port),
    )
    .await
    {
        Ok(result) => result?,
        Err(_) => return Err(format!("upstream TCP connect to {addr} timed out").into()),
    };
    if !upstream.tls {
        return Ok(Box::new(tcp));
    }
    let connector = get_or_build_sandbox_tls_connector(state)?;
    let server_name = rustls::pki_types::ServerName::try_from(upstream.host.clone())?;
    let tls_stream =
        match tokio::time::timeout(connect_timeout, connector.connect(server_name, tcp)).await {
            Ok(result) => result?,
            Err(_) => {
                return Err(
                    format!("upstream TLS handshake to {} timed out", upstream.host).into(),
                );
            }
        };
    Ok(Box::new(tls_stream))
}

/// Return the cached `TlsConnector` for the Lens Sandbox upstream, building one
/// on first use (or after a policy refresh has cleared the cache). The trust
/// store layers webpki publicly-trusted roots — so ALB/ACM-fronted deployments
/// work with no extra policy plumbing — over `extra_ca_certs`, which carries the
/// in-cluster self-signed CA from the policy frame.
fn get_or_build_sandbox_tls_connector(
    state: &ProxyState,
) -> Result<tokio_rustls::TlsConnector, rustls::Error> {
    if let Some(connector) = state.sandbox_tls_connector.read().unwrap().as_ref() {
        return Ok(connector.clone());
    }
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for cert in state.extra_ca_certs.read().unwrap().iter() {
        if let Err(e) = root_store.add(cert.clone()) {
            tracing::warn!(error = %e, "skipping extra CA cert for Lens Sandbox upstream trust");
        }
    }
    let client_config = crate::tls::client_config()?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
    *state.sandbox_tls_connector.write().unwrap() = Some(connector.clone());
    Ok(connector)
}

/// Decode percent-encoded strings (e.g. `%2F` → `/`).
pub(crate) fn percent_decode(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            let hex: String = chars.by_ref().take(2).collect();
            if hex.len() == 2
                && let Ok(byte) = u8::from_str_radix(&hex, 16)
            {
                result.push(byte as char);
                continue;
            }
            // Malformed — keep as-is
            result.push('%');
            result.push_str(&hex);
        } else {
            result.push(c);
        }
    }
    result
}

pub(crate) fn extract_hostname(target: &str) -> String {
    if target.starts_with('[') {
        // IPv6 bracket notation
        target
            .split(']')
            .next()
            .unwrap_or(target)
            .trim_start_matches('[')
            .to_string()
    } else {
        target.split(':').next().unwrap_or(target).to_string()
    }
}

pub(crate) fn extract_port(target: &str, default: u16) -> u16 {
    if target.starts_with('[') {
        target
            .rsplit_once("]:")
            .and_then(|(_, p)| p.parse().ok())
            .unwrap_or(default)
    } else {
        target
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse().ok())
            .unwrap_or(default)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[path = "audited_target_tests.rs"]
    mod audited_target;
    #[path = "dial_failure_tests.rs"]
    mod dial_failure;
    #[path = "refused_call_tests.rs"]
    mod refused_call;
    #[path = "signed_door_tests.rs"]
    mod signed_door;
    #[path = "tunnel_failure_tests.rs"]
    mod tunnel_failure;
    use crate::blocked::BlockReason;
    use crate::blocked::tests::assert_blocked;

    #[test]
    fn given_a_sandbox_upstream_when_the_proxy_dials_it_then_the_hybrid_post_quantum_group_comes_first()
     {
        let (state, _rx) = test_state();

        let connector = get_or_build_sandbox_tls_connector(&state).unwrap();

        assert_eq!(
            connector.config().crypto_provider().kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn listen_addrs_keeps_loopback_first_and_reuses_its_port() {
        let primary = SocketAddr::from(([127, 0, 0, 1], 3129));
        let extra = vec!["169.254.32.1".parse().unwrap()];
        assert_eq!(
            listen_addrs(primary, &extra),
            vec![primary, SocketAddr::from(([169, 254, 32, 1], 3129))]
        );
    }

    /// The one thing enforcing this is which list `run` hands each `bind_all`,
    /// and the three calls look alike enough to invite tidying into one. A
    /// reader who does that would open the explicit CONNECT proxy to the
    /// nested namespace with a green suite.
    #[test]
    fn the_explicit_lane_never_takes_an_extra_address() {
        let (mut server, _state) = ProxyServer::new_trusting_nowhere(
            "127.0.0.1:3128".parse().unwrap(),
            "127.0.0.1:3129".parse().unwrap(),
            "127.0.0.1:5355".parse().unwrap(),
            Vec::new(),
        );
        server = server.with_extra_listen_ips(vec!["169.254.32.1".parse().unwrap()]);

        let addrs = server.lane_addrs();
        assert_eq!(addrs.explicit, vec![server.listen_addr]);
        assert_eq!(addrs.transparent.len(), 2);
        assert_eq!(addrs.dns.len(), 2);
    }

    #[test]
    fn listen_addrs_without_extras_is_just_the_primary() {
        let primary = SocketAddr::from(([127, 0, 0, 1], 3129));
        assert_eq!(listen_addrs(primary, &[]), vec![primary]);
    }

    #[test]
    fn listen_addrs_drops_a_repeat_of_the_primary() {
        // The provisioner names the veth address, and nothing stops it naming
        // loopback too. Binding the same address twice fails, and that failure
        // is fatal to the proxy — so fold the duplicate away instead.
        let primary = SocketAddr::from(([127, 0, 0, 1], 3129));
        let extra = vec![
            "127.0.0.1".parse().unwrap(),
            "169.254.32.1".parse().unwrap(),
            "169.254.32.1".parse().unwrap(),
        ];
        assert_eq!(
            listen_addrs(primary, &extra),
            vec![primary, SocketAddr::from(([169, 254, 32, 1], 3129))]
        );
    }

    #[test]
    fn a_dial_straight_at_the_listener_is_not_a_destination() {
        let veth: SocketAddr = "169.254.32.1:3129".parse().unwrap();
        assert!(is_unredirected(veth, Some(veth)));
        assert!(is_unredirected(
            "127.0.0.1:3129".parse().unwrap(),
            Some(veth)
        ));
    }

    #[test]
    fn a_redirected_connection_still_names_its_destination() {
        let veth: SocketAddr = "169.254.32.1:3129".parse().unwrap();
        let real: SocketAddr = "93.184.216.34:443".parse().unwrap();
        assert!(!is_unredirected(real, Some(veth)));
        // A listener address we could not read is not evidence of a direct
        // dial, so the connection proceeds to policy rather than being dropped.
        assert!(!is_unredirected(real, None));
    }

    #[tokio::test]
    async fn bind_all_opens_every_address() {
        let addrs = vec![
            SocketAddr::from(([127, 0, 0, 1], 0)),
            SocketAddr::from(([127, 0, 0, 1], 0)),
        ];
        let listeners = bind_all(&addrs, Lane::Transparent).expect("bind");
        assert_eq!(listeners.len(), 2);
    }

    #[tokio::test]
    async fn bind_all_reports_the_address_that_failed() {
        let taken = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("bind");
        let addr = taken.local_addr().expect("local addr");
        let err = bind_all(
            &[SocketAddr::from(([127, 0, 0, 1], 0)), addr],
            Lane::Transparent,
        )
        .expect_err("second bind must fail");
        assert!(err.contains(&addr.to_string()), "{err}");
    }

    #[test]
    fn parse_upstream_with_auth() {
        let u = parse_upstream_url("http://user:pass@proxy.example.com:8080").unwrap();
        assert_eq!(u.host, "proxy.example.com");
        assert_eq!(u.port, 8080);
        assert!(u.auth_header.as_ref().unwrap().starts_with("Basic "));
        assert!(!u.tls);
    }

    #[test]
    fn parse_upstream_no_auth() {
        let u = parse_upstream_url("http://proxy.example.com:3128").unwrap();
        assert_eq!(u.host, "proxy.example.com");
        assert_eq!(u.port, 3128);
        assert!(u.auth_header.is_none());
        assert!(!u.tls);
    }

    #[test]
    fn parse_upstream_https_scheme_sets_tls_flag() {
        let u = parse_upstream_url("https://sandbox:tok@nexus.example.com:3003").unwrap();
        assert_eq!(u.host, "nexus.example.com");
        assert_eq!(u.port, 3003);
        assert!(u.tls);
        assert!(u.auth_header.is_some());
    }

    #[test]
    fn parse_upstream_no_port() {
        let u = parse_upstream_url("http://proxy.example.com").unwrap();
        assert_eq!(u.host, "proxy.example.com");
        assert_eq!(u.port, 3128);
    }

    #[test]
    fn parse_upstream_trailing_slash() {
        let u = parse_upstream_url("http://proxy.example.com:9090/").unwrap();
        assert_eq!(u.host, "proxy.example.com");
        assert_eq!(u.port, 9090);
    }

    #[test]
    fn parse_upstream_invalid() {
        assert!(parse_upstream_url("not-a-url").is_none());
    }

    #[test]
    fn parse_upstream_invalid_port_returns_none() {
        assert!(parse_upstream_url("http://proxy.example.com:abc").is_none());
    }

    #[test]
    fn parse_upstream_percent_encoded_token() {
        // Lens Sandbox builds URLs with encodeURIComponent(token), e.g. slashes become %2F
        let u = parse_upstream_url("http://user:tok%2Fen@proxy.example.com:8080").unwrap();
        assert_eq!(u.host, "proxy.example.com");
        assert_eq!(u.port, 8080);
        // The Basic header should contain the decoded "user:tok/en", not "user:tok%2Fen"
        let header = u.auth_header.unwrap();
        let b64 = header.strip_prefix("Basic ").unwrap();
        let decoded = String::from_utf8(
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64).unwrap(),
        )
        .unwrap();
        assert_eq!(decoded, "user:tok/en");
    }

    #[test]
    fn percent_decode_basic() {
        assert_eq!(percent_decode("hello%20world"), "hello world");
        assert_eq!(percent_decode("no%2Fslash"), "no/slash");
        assert_eq!(percent_decode("plain"), "plain");
        assert_eq!(percent_decode("%25percent"), "%percent");
    }

    #[test]
    fn validate_rejects_crlf() {
        assert!(validate_connect_target("evil.com:443\r\nInjected: yes").is_err());
    }

    #[test]
    fn validate_rejects_loopback_v4() {
        assert!(validate_connect_target("127.0.0.1:22").is_err());
    }

    #[test]
    fn validate_rejects_loopback_v6() {
        assert!(validate_connect_target("[::1]:22").is_err());
    }

    #[test]
    fn validate_rejects_link_local() {
        assert!(validate_connect_target("169.254.169.254:80").is_err());
    }

    #[test]
    fn validate_rejects_link_local_v6() {
        assert!(validate_connect_target("[fe80::1]:80").is_err());
    }

    #[test]
    fn validate_rejects_unspecified() {
        assert!(validate_connect_target("0.0.0.0:80").is_err());
    }

    #[test]
    fn validate_rejects_mapped_loopback() {
        // IPv4-mapped IPv6 must canonicalize to its v4 form before the check.
        assert!(validate_connect_target("[::ffff:127.0.0.1]:80").is_err());
    }

    #[test]
    fn validate_rejects_localhost() {
        assert!(validate_connect_target("localhost:22").is_err());
    }

    #[test]
    fn validate_rejects_subdomain_localhost() {
        assert!(validate_connect_target("foo.localhost:22").is_err());
    }

    #[test]
    fn validate_accepts_normal_target() {
        assert!(validate_connect_target("api.github.com:443").is_ok());
    }

    #[test]
    fn validate_accepts_ip_target() {
        assert!(validate_connect_target("1.2.3.4:443").is_ok());
    }

    #[test]
    fn gate_key_strips_port_from_hostname() {
        assert_eq!(gate_key("evil.example.com:443"), "evil.example.com");
        assert_eq!(gate_key("evil.example.com"), "evil.example.com");
    }

    #[test]
    fn gate_key_strips_port_from_ipv4() {
        assert_eq!(gate_key("1.2.3.4:443"), "1.2.3.4");
        assert_eq!(gate_key("1.2.3.4"), "1.2.3.4");
    }

    #[test]
    fn gate_key_unwraps_bracketed_ipv6() {
        // CONNECT/transparent paths emit `[::1]:443`; the bare hostname for
        // the dedup key is `::1`, matching what the user reads in a dialog.
        assert_eq!(gate_key("[::1]:443"), "::1");
        assert_eq!(gate_key("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(gate_key("[::1]"), "::1");
    }

    #[test]
    fn gate_key_dedups_across_entry_points() {
        // CONNECT carries port, HTTP forward usually doesn't — both must
        // collapse onto the same dedup key so the developer sees one dialog
        // for the same destination, regardless of which path tripped the gate.
        assert_eq!(gate_key("api.evil.com:443"), gate_key("api.evil.com"));
    }

    /// What a unit test's egress dials meet in place of this host's network, so
    /// no result depends on the host's resolver, routes, or firewall; a dial to
    /// loopback still reaches the test's own listener, as a trusted dial does.
    pub(crate) enum TestNetwork {
        /// Only an address literal resolves, and no dial off loopback is answered.
        Offline,
        /// Only an address literal resolves, and every dial off loopback is refused at once.
        Refusing,
        /// A dial to `target` reaches `origin`, a loopback listener the test owns.
        Reaching {
            target: SocketAddr,
            origin: SocketAddr,
        },
        /// `name` resolves to `to` as well as any literal, and no dial is answered.
        Resolving { name: &'static str, to: IpAddr },
        /// `name` resolves to `target`, and a dial there reaches `origin`.
        Serving {
            name: &'static str,
            target: SocketAddr,
            origin: SocketAddr,
        },
    }

    #[async_trait::async_trait]
    impl crate::egress::Egress for TestNetwork {
        async fn resolve(&self, host: &str, port: u16) -> std::io::Result<SocketAddr> {
            let literal = match self {
                Self::Resolving { name, to } if *name == host => Ok(*to),
                Self::Serving { name, target, .. } if *name == host => Ok(target.ip()),
                _ => host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<IpAddr>(),
            };
            literal.map(|ip| SocketAddr::new(ip, port)).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    crate::resolver::ResolveFailed(format!(
                        "resolve {host}: a unit test resolves no name"
                    )),
                )
            })
        }

        async fn connect(&self, resolved: SocketAddr) -> std::io::Result<TcpStream> {
            match self {
                Self::Reaching { target, origin } | Self::Serving { target, origin, .. }
                    if *target == resolved =>
                {
                    TcpStream::connect(origin).await
                }
                _ if resolved.ip().is_loopback() => TcpStream::connect(resolved).await,
                Self::Refusing => Err(std::io::ErrorKind::ConnectionRefused.into()),
                _ => Err(std::io::Error::new(
                    std::io::ErrorKind::NetworkUnreachable,
                    format!("a unit test reaches no network, so not {resolved}"),
                )),
            }
        }

        async fn bind_udp(&self, _local: SocketAddr) -> std::io::Result<tokio::net::UdpSocket> {
            Err(std::io::Error::new(
                std::io::ErrorKind::NetworkUnreachable,
                "a unit test reaches no network",
            ))
        }
    }

    pub(crate) fn uri_placeholder(placeholder: &str, value: &str) -> UriPlaceholder {
        UriPlaceholder {
            credential_id: "uri".into(),
            placeholder: placeholder.into(),
            value: value.into(),
        }
    }

    pub(crate) fn test_state() -> (Arc<ProxyState>, mpsc::UnboundedReceiver<String>) {
        test_state_on(TestNetwork::Offline)
    }

    pub(crate) fn test_state_on(
        network: impl crate::egress::Egress + 'static,
    ) -> (Arc<ProxyState>, mpsc::UnboundedReceiver<String>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let state = ProxyState::new(
            Vec::new(),
            Arc::new(network),
            Arc::new(crate::ca::TrustStore::nowhere()),
        );
        state.connect_audit(tx);
        (state, rx)
    }

    #[test]
    fn a_host_embedder_keeps_the_ca_it_gives() {
        let ca = Arc::new(crate::ca::EphemeralCa::new().unwrap());
        let state = ProxyState::for_host(ca.clone(), Vec::new());
        assert_eq!(
            get_or_init_ca(&state).unwrap().ca_cert_pem(),
            ca.ca_cert_pem()
        );
    }

    #[test]
    fn a_state_without_a_ca_generates_one_on_first_use() {
        let state = ProxyState::new(
            Vec::new(),
            Arc::new(crate::sock_mark::MarkedEgress),
            Arc::new(crate::ca::TrustStore::nowhere()),
        );
        assert!(state.ephemeral_ca.get().is_none());
        assert!(
            get_or_init_ca(&state)
                .unwrap()
                .ca_cert_pem()
                .contains("BEGIN CERTIFICATE")
        );
    }

    /// One `egress.tcp` rule, built through the real parser so a test can only
    /// construct shapes a policy could actually carry. Hand-assembling a
    /// `RouteRule` here would let a test exercise a matcher the port requirement
    /// rules out, and keep the matching code for it alive on that basis alone.
    fn tcp_rule(pattern: &str, verdict: Verdict, binaries: Option<Vec<&str>>) -> RouteRule {
        let mut obj = serde_json::json!({
            "match": pattern,
            "verdict": serde_json::to_value(verdict).unwrap(),
        });
        if let Some(paths) = binaries {
            obj["binaries"] = serde_json::json!(paths);
        }
        crate::routing::parse_tcp_egress(&serde_json::json!([obj]))
            .expect("test rule must be a shape production accepts")
            .pop()
            .expect("one rule in, one rule out")
    }

    /// [`tcp_rule`] for the common hostname case.
    fn fqdn_rule(host: &str, port: u16, verdict: Verdict) -> RouteRule {
        tcp_rule(&format!("{host}:{port}"), verdict, None)
    }

    /// A throwaway actor for the `emit_*` unit tests. Off a booted Linux guest
    /// the `/proc` walk finds nothing, so `process` stays `None` — the tests
    /// that care about attribution assert on `src_endpoint`, which is always
    /// stamped.
    fn test_actor() -> crate::peer_process::ActorContext {
        crate::peer_process::ActorContext::resolve("10.0.0.5:54321".parse().unwrap())
    }

    /// A timeout must bound the upstream TLS handshake. A peer that accepts the
    /// TCP connection but never sends a ServerHello would otherwise hang the
    /// connect forever; with a small budget the call returns a `timed out`
    /// error promptly. If the timeout were removed this test would hang past
    /// its deadline instead of asserting — i.e. it fails when the guard is lost.
    #[tokio::test]
    async fn upstream_tls_handshake_times_out() {
        // Building the TLS connector needs a process-wide rustls CryptoProvider;
        // install it (no-op if another test already installed the default).
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        // Accept the connection but never speak TLS, stalling the client's
        // handshake until the upstream timeout fires.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _silent_peer = tokio::spawn(async move {
            let _accepted = listener.accept().await;
            std::future::pending::<()>().await;
        });

        let (state, _rx) = test_state();
        *state.upstream_connect_timeout.write().unwrap() = Duration::from_millis(50);

        let upstream = SandboxUpstream {
            host: "127.0.0.1".to_string(),
            port: addr.port(),
            auth_header: None,
            tls: true,
            plain_http: UpstreamPlainHttp::Tunnel,
        };

        // `BoxedSandboxStream` isn't `Debug`, so match rather than `expect_err`.
        let err = match connect_sandbox_upstream(&state, &upstream).await {
            Ok(_) => panic!("handshake against a silent peer must time out"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("timed out"),
            "expected a timeout error, got: {err}"
        );
    }

    #[test]
    fn emit_audit_sends_connect_action_format() {
        let (state, mut rx) = test_state();
        emit_audit(&state, "api.openai.com:443", "success", 200, &test_actor());

        let msg = rx.try_recv().unwrap();
        let event: serde_json::Value = serde_json::from_str(&msg).unwrap();
        assert_eq!(event["type"], "audit_event");
        assert_eq!(event["source"], "sandbox-proxy");
        assert_eq!(event["action"], "CONNECT api.openai.com:443");
        assert_eq!(event["method"], "CONNECT");
        assert_eq!(event["host"], "api.openai.com");
        assert!(
            event.get("path").is_none(),
            "a CONNECT tunnel has no HTTP path"
        );
        assert_eq!(event["result"], "success");
        assert_eq!(event["status_code"], 200);
    }

    #[test]
    fn emit_policy_deny_connect_carries_reason_metadata() {
        let (state, mut rx) = test_state();
        emit_policy_deny_connect(&state, "evil.example.com:443", "policy-deny", &test_actor());

        let msg = rx.try_recv().unwrap();
        let event: serde_json::Value = serde_json::from_str(&msg).unwrap();
        assert_eq!(event["action"], "CONNECT evil.example.com:443");
        assert_eq!(event["method"], "CONNECT");
        assert_eq!(event["host"], "evil.example.com");
        assert_eq!(event["result"], "failure");
        assert_eq!(event["status_code"], 403);
        assert_eq!(event["metadata"]["reason"], "policy-deny");
    }

    #[test]
    fn resolve_route_fails_closed_when_the_binaries_filter_excludes_the_caller() {
        let (state, _rx) = test_state();
        // One rule, matching the host but only for /usr/bin/curl.
        state.policy.write().unwrap().routes = vec![crate::routing::RouteRule {
            matcher: crate::routing::RouteMatcher::Domain("api.openai.com".to_string()),
            verdict: Verdict::Allow,
            transport: Transport::Direct,
            tls_terminate: false,
            http_rules: Vec::new(),
            scheme: None,
            binaries: Some(vec![std::path::PathBuf::from("/usr/bin/curl")]),
            refusal: None,
            id: None,
        }];

        let curl = crate::peer_process::PeerProcess {
            pid: 100,
            name: "curl".to_string(),
            exe: Some(std::path::PathBuf::from("/usr/bin/curl")),
            ancestors: Vec::new(),
        };
        let wget = crate::peer_process::PeerProcess {
            pid: 101,
            name: "wget".to_string(),
            exe: Some(std::path::PathBuf::from("/usr/bin/wget")),
            ancestors: Vec::new(),
        };

        // The allowed binary resolves to the rule's Allow verdict.
        let (verdict, ..) =
            resolve_route(&state, "api.openai.com:443", Scheme::Https, Some(&curl)).unwrap();
        assert_eq!(verdict, Verdict::Allow);

        // A different binary matches the host but not the filter: the handler
        // sees None and must fail closed, not fall through to the default. Each
        // handler turns this None into a 403 audited `binary-not-allowed`.
        assert!(
            resolve_route(&state, "api.openai.com:443", Scheme::Https, Some(&wget)).is_none(),
            "an excluded caller must not fall through to the default verdict",
        );
    }

    #[test]
    fn pinned_dns_answer_resolves_the_raw_target() {
        let (state, _rx) = test_state();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        // A port-scoped fqdn allow rule for the resolved name, plus its pin.
        state.policy.write().unwrap().tcp_egress =
            vec![fqdn_rule("db.example.com", 5432, Verdict::Allow)];
        pin_dns_answers(&state, &[ip], "db.example.com", 300, 0);

        // A connect to the pinned ip:port re-evaluates the rule and admits it.
        let verdict = tcp_verdict(&state, "203.0.113.7:5432", None).expect("pin should match");
        assert_eq!(verdict, Verdict::Allow);

        // A different port on the same ip is not covered by the port-scoped rule.
        assert!(tcp_verdict(&state, "203.0.113.7:6379", None).is_none());
        // An ip that was never pinned does not match.
        assert!(tcp_verdict(&state, "198.51.100.1:5432", None).is_none());
    }

    #[test]
    fn expired_pins_do_not_resolve() {
        let (state, _rx) = test_state();
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        // Insert a pin that is already expired. Its name still has a live allow
        // rule, so only the expiry — checked before re-evaluation — keeps it out.
        {
            let mut policy = state.policy.write().unwrap();
            policy.tcp_egress = vec![fqdn_rule("db.example.com", 5432, Verdict::Allow)];
            policy.pins.insert(
                ip,
                vec![PinnedIp {
                    qname: "db.example.com".to_string(),
                    expiry: Instant::now() - Duration::from_secs(1),
                }],
            );
        }

        // An expired pin is skipped at connect time, so the connection is
        // denied. The read path no longer prunes — storage is reclaimed at
        // insert time and on reload — so the entry may still be present.
        assert!(tcp_verdict(&state, "203.0.113.9:5432", None).is_none());
    }

    #[test]
    fn pin_dns_answers_is_a_noop_without_ips() {
        let (state, _rx) = test_state();

        pin_dns_answers(&state, &[], "db.example.com", 300, 0);
        assert!(state.policy.read().unwrap().pins.is_empty());
    }

    #[test]
    fn pin_dns_answers_refreshes_expiry_instead_of_duplicating() {
        let (state, _rx) = test_state();
        let ip: IpAddr = "203.0.113.30".parse().unwrap();

        // Re-resolving the same name to the same IP must not grow the per-IP list.
        pin_dns_answers(&state, &[ip], "db.example.com", 300, 0);
        pin_dns_answers(&state, &[ip], "db.example.com", 300, 0);
        pin_dns_answers(&state, &[ip], "db.example.com", 300, 0);

        let policy = state.policy.read().unwrap();
        assert_eq!(policy.pins.get(&ip).map(Vec::len), Some(1));
    }

    #[test]
    fn pin_dns_answers_bounds_growth_at_the_cap() {
        let (state, _rx) = test_state();
        // Fill the store to the cap with distinct, unexpired IPs.
        {
            let mut policy = state.policy.write().unwrap();
            let expiry = Instant::now() + Duration::from_secs(300);
            for i in 0..MAX_PINNED_ENTRIES {
                let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000u32 + i as u32));
                policy.pins.insert(
                    ip,
                    vec![PinnedIp {
                        qname: "db.example.com".to_string(),
                        expiry,
                    }],
                );
            }
        }

        // A fresh IP over the cap (nothing expired to reclaim) must be refused,
        // not appended — the map stays bounded.
        let overflow: IpAddr = "203.0.113.250".parse().unwrap();
        pin_dns_answers(&state, &[overflow], "db.example.com", 300, 0);

        let policy = state.policy.read().unwrap();
        assert!(policy.pins.values().map(Vec::len).sum::<usize>() <= MAX_PINNED_ENTRIES);
        assert!(!policy.pins.contains_key(&overflow));
    }

    #[test]
    fn pin_dns_answers_bounds_total_entries_for_a_hot_ip() {
        // Many distinct qnames resolving to one constant IP (wildcard rule) must
        // still be bounded: the cap counts entries, not distinct IP keys.
        let (state, _rx) = test_state();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        for i in 0..(MAX_PINNED_ENTRIES + 50) {
            let qname = format!("sub{i}.evil.example");
            pin_dns_answers(&state, &[ip], &qname, 300, 0);
        }
        let policy = state.policy.read().unwrap();
        let total: usize = policy.pins.values().map(Vec::len).sum();
        assert!(
            total <= MAX_PINNED_ENTRIES,
            "one IP's pin list must be bounded by the cap, got {total}"
        );
    }

    #[test]
    fn reapplying_an_unchanged_policy_keeps_the_pins() {
        let (state, _rx) = test_state();
        let egress = || NetworkPolicy {
            tcp_egress: vec![fqdn_rule("db.internal", 5432, Verdict::Allow)],
            ..Default::default()
        };
        apply_network_policy(&state, egress());
        let generation = state.policy.read().unwrap().generation;

        let ip: IpAddr = "203.0.113.90".parse().unwrap();
        pin_dns_answers(&state, &[ip], "db.internal", 300, generation);
        assert_eq!(state.policy.read().unwrap().pins.len(), 1);

        // A byte-identical egress policy — the credential-refresh case.
        apply_network_policy(&state, egress());

        let policy = state.policy.read().unwrap();
        assert_eq!(
            policy.pins.len(),
            1,
            "an unchanged policy must keep its pins"
        );
        assert_eq!(
            policy.generation, generation,
            "an unchanged policy must not invalidate in-flight answers"
        );
    }

    #[test]
    fn applying_a_changed_policy_drops_a_pin_the_new_table_no_longer_covers() {
        let (state, _rx) = test_state();
        apply_network_policy(
            &state,
            NetworkPolicy {
                tcp_egress: vec![fqdn_rule("db.internal", 5432, Verdict::Allow)],
                ..Default::default()
            },
        );
        let generation = state.policy.read().unwrap().generation;
        let ip: IpAddr = "203.0.113.91".parse().unwrap();
        pin_dns_answers(&state, &[ip], "db.internal", 300, generation);
        assert_eq!(state.policy.read().unwrap().pins.len(), 1);

        apply_network_policy(
            &state,
            NetworkPolicy {
                tcp_egress: vec![fqdn_rule("other.internal", 5432, Verdict::Allow)],
                ..Default::default()
            },
        );

        let policy = state.policy.read().unwrap();
        assert!(policy.pins.is_empty(), "a revoked policy's pins must go");
        assert!(policy.generation > generation);
    }

    #[test]
    fn applying_a_changed_policy_keeps_a_pin_the_new_table_still_covers() {
        // The ordinary "Allow always" click adds a rule and leaves the rest of
        // the table standing. A raw-TCP connection to an already-resolved IP
        // must keep matching its hostname rule across that reload.
        let (state, _rx) = test_state();
        apply_network_policy(
            &state,
            NetworkPolicy {
                tcp_egress: vec![fqdn_rule("db.internal", 5432, Verdict::Allow)],
                ..Default::default()
            },
        );
        let generation = state.policy.read().unwrap().generation;
        let ip: IpAddr = "203.0.113.92".parse().unwrap();
        pin_dns_answers(&state, &[ip], "db.internal", 300, generation);
        assert_eq!(
            tcp_verdict(&state, "203.0.113.92:5432", None),
            Some(Verdict::Allow)
        );

        apply_network_policy(
            &state,
            NetworkPolicy {
                tcp_egress: vec![
                    fqdn_rule("db.internal", 5432, Verdict::Allow),
                    fqdn_rule("api.example.com", 443, Verdict::Allow),
                ],
                ..Default::default()
            },
        );

        assert!(
            state.policy.read().unwrap().generation > generation,
            "a changed policy must still bump the generation"
        );
        assert_eq!(
            tcp_verdict(&state, "203.0.113.92:5432", None),
            Some(Verdict::Allow),
            "a pin the new table still covers must survive the reload"
        );
    }

    #[test]
    fn applying_a_changed_policy_keeps_a_pin_the_new_udp_table_still_covers() {
        // One pin serves both raw tables, so the udp table alone is enough to
        // keep a name's binding alive.
        let (state, _rx) = test_state();
        apply_network_policy(
            &state,
            NetworkPolicy {
                tcp_egress: vec![fqdn_rule("db.internal", 5432, Verdict::Allow)],
                ..Default::default()
            },
        );
        let generation = state.policy.read().unwrap().generation;
        let ip: IpAddr = "203.0.113.93".parse().unwrap();
        pin_dns_answers(&state, &[ip], "db.internal", 300, generation);

        apply_network_policy(
            &state,
            NetworkPolicy {
                udp_egress: vec![fqdn_rule("db.internal", 5432, Verdict::Allow)],
                ..Default::default()
            },
        );

        assert!(
            state.policy.read().unwrap().pins.contains_key(&ip),
            "a name the new udp table covers must keep its pin"
        );
    }

    #[test]
    fn applying_a_changed_policy_drops_only_the_pins_the_new_table_lost() {
        let (state, _rx) = test_state();
        apply_network_policy(
            &state,
            NetworkPolicy {
                tcp_egress: vec![
                    fqdn_rule("db.internal", 5432, Verdict::Allow),
                    fqdn_rule("gone.internal", 5432, Verdict::Allow),
                ],
                ..Default::default()
            },
        );
        let generation = state.policy.read().unwrap().generation;
        let shared: IpAddr = "203.0.113.94".parse().unwrap();
        pin_dns_answers(&state, &[shared], "db.internal", 300, generation);
        pin_dns_answers(&state, &[shared], "gone.internal", 300, generation);

        apply_network_policy(
            &state,
            NetworkPolicy {
                tcp_egress: vec![fqdn_rule("db.internal", 5432, Verdict::Allow)],
                ..Default::default()
            },
        );

        let policy = state.policy.read().unwrap();
        let names: Vec<&str> = policy
            .pins
            .get(&shared)
            .map(|e| e.iter().map(|p| p.qname.as_str()).collect())
            .unwrap_or_default();
        assert_eq!(
            names,
            vec!["db.internal"],
            "only the name the new table dropped loses its pin"
        );
    }

    #[test]
    fn a_revoked_lookup_cannot_reinstate_its_pin_even_when_the_name_survives() {
        // Pin retention must not weaken the generation guard: an in-flight
        // answer authorized under the old policy is still refused, whether or
        // not the new table happens to cover the same name.
        let (state, _rx) = test_state();
        apply_network_policy(
            &state,
            NetworkPolicy {
                tcp_egress: vec![fqdn_rule("db.internal", 5432, Verdict::Allow)],
                ..Default::default()
            },
        );
        let stale_generation = state.policy.read().unwrap().generation;

        apply_network_policy(
            &state,
            NetworkPolicy {
                tcp_egress: vec![
                    fqdn_rule("db.internal", 5432, Verdict::Allow),
                    fqdn_rule("api.example.com", 443, Verdict::Allow),
                ],
                ..Default::default()
            },
        );

        let ip: IpAddr = "203.0.113.95".parse().unwrap();
        pin_dns_answers(&state, &[ip], "db.internal", 300, stale_generation);

        assert!(
            state.policy.read().unwrap().pins.is_empty(),
            "an answer from a superseded generation must never land"
        );
    }

    #[test]
    fn pin_dns_answers_drops_a_stale_generation_insert() {
        let (state, _rx) = test_state();
        let ip: IpAddr = "203.0.113.30".parse().unwrap();

        // An in-flight DNS response was classified under generation 0, but a
        // policy revocation cleared the pins and bumped the generation before
        // its answer landed. The stale insert must be dropped, not applied.
        apply_network_policy(
            &state,
            NetworkPolicy {
                default_verdict: Verdict::Deny,
                ..Default::default()
            },
        );
        pin_dns_answers(&state, &[ip], "db.example.com", 300, 0);

        assert!(state.policy.read().unwrap().pins.is_empty());
    }

    #[test]
    fn pin_dns_answers_applies_a_current_generation_insert() {
        let (state, _rx) = test_state();
        let ip: IpAddr = "203.0.113.31".parse().unwrap();

        // After a revocation, a response classified under the new generation
        // still pins normally.
        apply_network_policy(
            &state,
            NetworkPolicy {
                default_verdict: Verdict::Deny,
                ..Default::default()
            },
        );
        let generation = state.policy.read().unwrap().generation;
        pin_dns_answers(&state, &[ip], "db.example.com", 300, generation);

        assert!(state.policy.read().unwrap().pins.contains_key(&ip));
    }

    #[test]
    fn reload_supersedes_old_pins() {
        let (state, _rx) = test_state();
        let target = "203.0.113.40:5432";
        let x: IpAddr = "203.0.113.40".parse().unwrap();

        // Policy A: a CIDR deny covering X listed BEFORE a hostname allow for
        // the name that resolves into it. First-match by policy order means the
        // earlier deny wins, so X is denied under the complete policy.
        state.policy.write().unwrap().tcp_egress = vec![
            tcp_rule("203.0.113.0/24:5432", Verdict::Deny, None),
            fqdn_rule("db.example.com", 5432, Verdict::Allow),
        ];
        let generation = state.policy.read().unwrap().generation;
        pin_dns_answers(&state, &[x], "db.example.com", 300, generation);
        assert_eq!(tcp_verdict(&state, target, None), Some(Verdict::Deny));

        // Reload to policy B (no static rules, default deny). Publishing the
        // empty rules and clearing the pin happen together, so the allow-pin
        // from A can never combine with B's empty rules to open a splice.
        apply_network_policy(
            &state,
            NetworkPolicy {
                default_verdict: Verdict::Deny,
                ..Default::default()
            },
        );
        assert_eq!(tcp_verdict(&state, target, None), None);
        assert!(state.policy.read().unwrap().pins.is_empty());
    }

    #[test]
    fn a_wildcard_hostname_rule_does_not_reach_an_unpinned_ip_literal() {
        // An IP literal is not a name, on any door: hostname rules reach it only
        // through a DNS pin. See `RawTarget::at`.
        let (state, _rx) = test_state();
        install_tcp_rules(&state, r#"[{"match": "*:443", "verdict": "deny"}]"#);
        assert_eq!(tcp_verdict(&state, "203.0.113.7:443", None), None);
    }

    #[test]
    fn pinned_binaries_filter_is_rechecked_at_connect() {
        let (state, _rx) = test_state();
        let ip: IpAddr = "203.0.113.20".parse().unwrap();
        // A binary-scoped fqdn allow rule; the pin only stores the name, so the
        // filter is applied fresh against the connecting caller.
        state.policy.write().unwrap().tcp_egress = vec![tcp_rule(
            "db.example.com:5432",
            Verdict::Allow,
            Some(vec!["/usr/bin/psql"]),
        )];
        pin_dns_answers(&state, &[ip], "db.example.com", 300, 0);

        let psql = crate::peer_process::PeerProcess {
            pid: 200,
            name: "psql".to_string(),
            exe: Some(std::path::PathBuf::from("/usr/bin/psql")),
            ancestors: Vec::new(),
        };
        let curl = crate::peer_process::PeerProcess {
            pid: 201,
            name: "curl".to_string(),
            exe: Some(std::path::PathBuf::from("/usr/bin/curl")),
            ancestors: Vec::new(),
        };

        // The listed binary is admitted by the pin.
        assert_eq!(
            tcp_verdict(&state, "203.0.113.20:5432", Some(&psql)),
            Some(Verdict::Allow)
        );
        // A different binary is not — the pin's filter fails closed.
        assert_eq!(
            tcp_verdict(&state, "203.0.113.20:5432", Some(&curl)),
            Some(Verdict::Deny)
        );
    }

    #[test]
    fn a_binary_scoped_rule_denies_an_unresolvable_caller_instead_of_deferring() {
        let (state, _rx) = test_state();
        install_tcp_rules(
            &state,
            r#"[{"match": "10.0.0.0/8:5432", "verdict": "deny",
                 "binaries": ["/usr/bin/curl"]}]"#,
        );
        assert_eq!(
            tcp_verdict(&state, "10.0.0.5:5432", None),
            Some(Verdict::Deny),
            "an unresolvable caller must not slip past a binary-scoped deny"
        );
    }

    #[test]
    fn binary_scoped_static_rule_is_not_reopened_by_a_pin() {
        let (state, _rx) = test_state();
        let ip: IpAddr = "203.0.113.50".parse().unwrap();

        // A static CIDR rule allows the IP, but only for /usr/bin/psql, listed
        // BEFORE an unrestricted hostname rule that resolves to the same IP. The
        // binary-excluded match must not be re-opened by the later unrestricted
        // rule — the no-reopen guard runs across the single ordered list.
        state.policy.write().unwrap().tcp_egress = vec![
            tcp_rule(
                "203.0.113.0/24:5432",
                Verdict::Allow,
                Some(vec!["/usr/bin/psql"]),
            ),
            fqdn_rule("db.example.com", 5432, Verdict::Allow),
        ];
        pin_dns_answers(&state, &[ip], "db.example.com", 300, 0);

        let curl = crate::peer_process::PeerProcess {
            pid: 201,
            name: "curl".to_string(),
            exe: Some(std::path::PathBuf::from("/usr/bin/curl")),
            ancestors: Vec::new(),
        };
        let psql = crate::peer_process::PeerProcess {
            pid: 200,
            name: "psql".to_string(),
            exe: Some(std::path::PathBuf::from("/usr/bin/psql")),
            ancestors: Vec::new(),
        };

        // curl is excluded by the static rule's binary filter. The unrestricted
        // pin must NOT re-open the connection — the binary-excluded match fails
        // closed rather than falling through to the pin.
        assert_eq!(
            tcp_verdict(&state, "203.0.113.50:5432", Some(&curl)),
            Some(Verdict::Deny)
        );
        // psql is admitted by the static rule directly.
        assert_eq!(
            tcp_verdict(&state, "203.0.113.50:5432", Some(&psql)),
            Some(Verdict::Allow)
        );
    }

    #[test]
    fn pin_reevaluates_an_earlier_caller_scoped_deny() {
        // Ordered fqdn rules: deny for anything under `bad-parent`, then allow
        // `client`. A direct client skips the deny and creates a pin; a client
        // launched under `bad-parent` must still hit the earlier deny at
        // connect, not ride the pin the direct client left behind. The pin
        // stores only the QNAME, so the ordered rules are re-evaluated against
        // the connecting caller's ancestry.
        let (state, _rx) = test_state();
        let ip: IpAddr = "203.0.113.60".parse().unwrap();
        state.policy.write().unwrap().tcp_egress = vec![
            tcp_rule(
                "db.example.com:5432",
                Verdict::Deny,
                Some(vec!["/usr/bin/bad-parent"]),
            ),
            tcp_rule(
                "db.example.com:5432",
                Verdict::Allow,
                Some(vec!["/usr/bin/client"]),
            ),
        ];

        // The direct client's DNS lookup lands on the allow rule and pins the IP.
        let direct = crate::peer_process::PeerProcess {
            pid: 300,
            name: "client".to_string(),
            exe: Some(std::path::PathBuf::from("/usr/bin/client")),
            ancestors: Vec::new(),
        };
        pin_dns_answers(&state, &[ip], "db.example.com", 300, 0);

        // Direct client connecting is admitted by the allow rule.
        assert_eq!(
            tcp_verdict(&state, "203.0.113.60:5432", Some(&direct)),
            Some(Verdict::Allow)
        );

        // A client under `bad-parent` matches the earlier deny at connect and is
        // refused with an explicit Deny, even though the direct client's pin
        // already exists — the name-scoped deny is terminal, not a fall-through.
        let under_bad_parent = crate::peer_process::PeerProcess {
            pid: 301,
            name: "client".to_string(),
            exe: Some(std::path::PathBuf::from("/usr/bin/client")),
            ancestors: vec![std::path::PathBuf::from("/usr/bin/bad-parent")],
        };
        assert_eq!(
            tcp_verdict(&state, "203.0.113.60:5432", Some(&under_bad_parent)),
            Some(Verdict::Deny),
            "the earlier caller-scoped deny must apply to the reused pin"
        );
    }

    #[test]
    fn pin_resolves_per_destination_port_across_rules() {
        // Two allows for the same host on different ports. Connect-time
        // evaluation must pick the rule matching the actual destination port,
        // not just the first hostname match — otherwise the second port is
        // wrongly denied.
        let (state, _rx) = test_state();
        let ip: IpAddr = "203.0.113.70".parse().unwrap();
        state.policy.write().unwrap().tcp_egress = vec![
            fqdn_rule("db.example.com", 5432, Verdict::Allow),
            fqdn_rule("db.example.com", 6379, Verdict::Allow),
        ];
        pin_dns_answers(&state, &[ip], "db.example.com", 300, 0);

        assert_eq!(
            tcp_verdict(&state, "203.0.113.70:5432", None),
            Some(Verdict::Allow),
            "the first port-scoped allow must admit its port"
        );
        assert_eq!(
            tcp_verdict(&state, "203.0.113.70:6379", None),
            Some(Verdict::Allow),
            "a later port-scoped allow must admit its port too"
        );
        // A port neither rule covers stays unmatched.
        assert!(tcp_verdict(&state, "203.0.113.70:9999", None).is_none());
    }

    #[test]
    fn pin_honors_a_port_scoped_deny_before_an_allow() {
        // Ordered deny :5432 then allow :6379 for one host. The name resolves
        // and pins (DNS is port-blind), but at connect the deny binds :5432 and
        // the allow binds :6379.
        let (state, _rx) = test_state();
        let ip: IpAddr = "203.0.113.71".parse().unwrap();
        state.policy.write().unwrap().tcp_egress = vec![
            fqdn_rule("db.example.com", 5432, Verdict::Deny),
            fqdn_rule("db.example.com", 6379, Verdict::Allow),
        ];
        pin_dns_answers(&state, &[ip], "db.example.com", 300, 0);

        assert_eq!(
            tcp_verdict(&state, "203.0.113.71:5432", None),
            Some(Verdict::Deny),
            "the port-scoped deny must bind its port"
        );
        assert_eq!(
            tcp_verdict(&state, "203.0.113.71:6379", None),
            Some(Verdict::Allow),
            "the later allow must bind its own port"
        );
    }

    #[test]
    fn pin_shared_ip_resolves_by_policy_order_not_insertion_order() {
        // Two names resolve to one IP (CDN-style). The rules are ordered deny
        // `blocked` BEFORE allow `db`, so the earlier deny wins — and that
        // outcome must not depend on which name's answer was pinned first.
        let rules = || {
            vec![
                fqdn_rule("blocked.example.com", 5432, Verdict::Deny),
                fqdn_rule("db.example.com", 5432, Verdict::Allow),
            ]
        };
        let ip: IpAddr = "203.0.113.80".parse().unwrap();

        for order in [
            ["blocked.example.com", "db.example.com"],
            ["db.example.com", "blocked.example.com"],
        ] {
            let (state, _rx) = test_state();
            state.policy.write().unwrap().tcp_egress = rules();
            for name in order {
                pin_dns_answers(&state, &[ip], name, 300, 0);
            }
            assert_eq!(
                tcp_verdict(&state, "203.0.113.80:5432", None),
                Some(Verdict::Deny),
                "the earlier deny rule wins regardless of pin insertion order"
            );
        }
    }

    #[test]
    fn earlier_hostname_rule_beats_a_later_ip_rule() {
        // One ordered pass, so an earlier rule wins whatever its matcher kind:
        // a hostname `ask` listed before a CIDR `allow` covering the resolved IP
        // still decides.
        let (state, _rx) = test_state();
        let ip: IpAddr = "203.0.113.90".parse().unwrap();
        state.policy.write().unwrap().tcp_egress = vec![
            fqdn_rule("db.example.com", 5432, Verdict::Ask),
            RouteRule {
                matcher: crate::routing::RouteMatcher::CidrPort(
                    "203.0.113.0/24".parse().unwrap(),
                    5432,
                ),
                verdict: Verdict::Allow,
                transport: Transport::Direct,
                tls_terminate: false,
                http_rules: Vec::new(),
                scheme: None,
                binaries: None,
                refusal: None,
                id: None,
            },
        ];
        pin_dns_answers(&state, &[ip], "db.example.com", 300, 0);

        assert_eq!(
            tcp_verdict(&state, "203.0.113.90:5432", None),
            Some(Verdict::Ask),
            "the earlier hostname rule must win over the later CIDR allow"
        );
    }

    #[test]
    fn earlier_ip_rule_beats_a_later_hostname_rule() {
        // The mirror of the above: a CIDR `allow` listed BEFORE a hostname
        // `deny` for a name resolving into it. Global first-match means the
        // earlier IP allow wins, so the pinned deny does not apply.
        let (state, _rx) = test_state();
        let ip: IpAddr = "203.0.113.95".parse().unwrap();
        state.policy.write().unwrap().tcp_egress = vec![
            RouteRule {
                matcher: crate::routing::RouteMatcher::CidrPort(
                    "203.0.113.0/24".parse().unwrap(),
                    5432,
                ),
                verdict: Verdict::Allow,
                transport: Transport::Direct,
                tls_terminate: false,
                http_rules: Vec::new(),
                scheme: None,
                binaries: None,
                refusal: None,
                id: None,
            },
            fqdn_rule("db.example.com", 5432, Verdict::Deny),
        ];
        pin_dns_answers(&state, &[ip], "db.example.com", 300, 0);

        assert_eq!(
            tcp_verdict(&state, "203.0.113.95:5432", None),
            Some(Verdict::Allow),
            "the earlier CIDR allow must win over the later hostname deny"
        );
    }

    #[test]
    fn emit_policy_deny_http_carries_reason_metadata() {
        let (state, mut rx) = test_state();
        emit_policy_deny_http(
            &state,
            "evil.example.com",
            "GET",
            "/x",
            "policy-deny",
            &test_actor(),
        );

        let msg = rx.try_recv().unwrap();
        let event: serde_json::Value = serde_json::from_str(&msg).unwrap();
        assert_eq!(event["action"], "GET http://evil.example.com/x");
        assert_eq!(event["result"], "failure");
        assert_eq!(event["status_code"], 403);
        assert_eq!(event["metadata"]["reason"], "policy-deny");
    }

    #[test]
    fn emit_policy_deny_http_stamps_the_client_endpoint() {
        let (state, mut rx) = test_state();
        emit_policy_deny_http(
            &state,
            "evil.example.com",
            "GET",
            "/x",
            "policy-deny",
            &test_actor(),
        );

        let msg = rx.try_recv().unwrap();
        let event: serde_json::Value = serde_json::from_str(&msg).unwrap();
        assert_eq!(event["action"], "GET http://evil.example.com/x");
        assert_eq!(event["method"], "GET");
        assert_eq!(event["host"], "evil.example.com");
        assert_eq!(event["path"], "/x");
        assert_eq!(
            event["src_endpoint"],
            serde_json::json!({"ip": "10.0.0.5", "port": 54321})
        );
    }

    #[test]
    fn emit_http_audit_sends_method_and_path() {
        let (state, mut rx) = test_state();
        emit_http_audit(
            &state,
            "example.com:8080",
            "GET",
            "/api/data",
            "success",
            200,
            &test_actor(),
        );

        let msg = rx.try_recv().unwrap();
        let event: serde_json::Value = serde_json::from_str(&msg).unwrap();
        assert_eq!(event["action"], "GET http://example.com:8080/api/data");
        assert_eq!(event["method"], "GET");
        // `host` is the bare hostname — the port is dropped, matching the MITM path.
        assert_eq!(event["host"], "example.com");
        assert_eq!(event["path"], "/api/data");
        assert_eq!(event["result"], "success");
    }

    #[tokio::test]
    async fn emit_audit_failure_dedup_suppresses_rapid_repeats() {
        let (state, mut rx) = test_state();
        emit_audit(&state, "evil.com:443", "failure", 403, &test_actor());
        emit_audit(&state, "evil.com:443", "failure", 403, &test_actor());

        assert!(rx.try_recv().is_ok());
        assert!(
            rx.try_recv().is_err(),
            "second failure should be deduplicated"
        );
    }

    #[test]
    fn emit_audit_success_not_deduplicated() {
        let (state, mut rx) = test_state();
        emit_audit(&state, "api.openai.com:443", "success", 200, &test_actor());
        emit_audit(&state, "api.openai.com:443", "success", 200, &test_actor());

        assert!(rx.try_recv().is_ok());
        assert!(
            rx.try_recv().is_ok(),
            "success events should not be deduplicated"
        );
    }

    #[test]
    fn emit_audit_error_not_deduplicated() {
        let (state, mut rx) = test_state();
        emit_audit(&state, "api.openai.com:443", "error", 502, &test_actor());
        emit_audit(&state, "api.openai.com:443", "error", 502, &test_actor());

        assert!(rx.try_recv().is_ok());
        assert!(
            rx.try_recv().is_ok(),
            "error events should not be deduplicated"
        );
    }

    #[test]
    fn transparent_deny_distinguishes_different_ports_on_same_ip() {
        // A process that probes `evil.com:443`, `evil.com:8443`,
        // `evil.com:8080` in quick succession produces three distinct
        // policy-relevant events. The dedup key includes the port so
        // they aren't collapsed into a single audit entry.
        let (state, mut rx) = test_state();
        emit_transparent_deny(&state, "1.2.3.4:443".parse().unwrap(), "unknown-protocol");
        emit_transparent_deny(&state, "1.2.3.4:8443".parse().unwrap(), "unknown-protocol");
        emit_transparent_deny(&state, "1.2.3.4:8080".parse().unwrap(), "unknown-protocol");

        assert!(rx.try_recv().is_ok(), "port 443 deny should emit");
        assert!(rx.try_recv().is_ok(), "port 8443 deny should emit");
        assert!(rx.try_recv().is_ok(), "port 8080 deny should emit");
    }

    #[tokio::test]
    async fn transparent_deny_dedups_repeated_hits_on_same_ip_port() {
        // Same IP+port within the dedup window collapses to one event —
        // otherwise a tight retry loop would spam the audit channel.
        let (state, mut rx) = test_state();
        let orig_dst: SocketAddr = "1.2.3.4:443".parse().unwrap();
        emit_transparent_deny(&state, orig_dst, "unknown-protocol");
        emit_transparent_deny(&state, orig_dst, "unknown-protocol");

        assert!(rx.try_recv().is_ok(), "first deny emits");
        assert!(rx.try_recv().is_err(), "second deny is suppressed");
    }

    #[test]
    fn transparent_deny_does_not_suppress_connect_deny_on_same_ip() {
        // A CONNECT failure to `1.2.3.4:443` is not the same refusal as a
        // transparent denial on `1.2.3.4:443`; folding one into the other
        // would silently swallow one of the audit events.
        let (state, mut rx) = test_state();
        let orig_dst: SocketAddr = "1.2.3.4:443".parse().unwrap();
        emit_transparent_deny(&state, orig_dst, "unknown-protocol");
        emit_audit(&state, "1.2.3.4:443", "failure", 403, &test_actor());

        assert!(rx.try_recv().is_ok(), "transparent deny should emit");
        assert!(
            rx.try_recv().is_ok(),
            "connect deny on same IP must not be suppressed by transparent-deny's dedup entry"
        );
    }

    #[test]
    fn emit_deny_dedup_different_hosts_not_suppressed() {
        let (state, mut rx) = test_state();
        emit_audit(&state, "evil.com:443", "failure", 403, &test_actor());
        emit_audit(&state, "other.com:443", "failure", 403, &test_actor());

        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_ok());
    }

    fn caller(exe: &str) -> crate::peer_process::ActorContext {
        crate::peer_process::ActorContext::attributed(crate::peer_process::PeerProcess {
            pid: 7,
            name: exe.rsplit('/').next().unwrap_or(exe).to_string(),
            exe: Some(exe.into()),
            ancestors: Vec::new(),
        })
    }

    pub(crate) fn events_in(rx: &mut mpsc::UnboundedReceiver<String>) -> Vec<serde_json::Value> {
        std::iter::from_fn(|| rx.try_recv().ok())
            .map(|msg| serde_json::from_str(&msg).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn a_refusal_unlike_the_one_its_host_last_sent_is_sent_too() {
        // A folded refusal is counted against the event it repeats, so a
        // refusal with another reason, port, path or caller must not fold into
        // it: the consumer would file it under the wrong destination.
        let (state, mut rx) = test_state();
        emit_policy_deny_connect(
            &state,
            "evil.com:443",
            "policy-deny",
            &caller("/usr/bin/curl"),
        );
        emit_policy_deny_connect(
            &state,
            "evil.com:443",
            "binary-not-allowed",
            &caller("/usr/bin/curl"),
        );
        emit_policy_deny_connect(
            &state,
            "evil.com:8443",
            "policy-deny",
            &caller("/usr/bin/curl"),
        );
        emit_policy_deny_connect(
            &state,
            "evil.com:443",
            "policy-deny",
            &caller("/usr/bin/wget"),
        );
        emit_policy_deny_http(
            &state,
            "evil.com",
            "GET",
            "/a",
            "policy-deny",
            &caller("/usr/bin/curl"),
        );
        emit_policy_deny_http(
            &state,
            "evil.com",
            "GET",
            "/b",
            "policy-deny",
            &caller("/usr/bin/curl"),
        );

        let actions: Vec<_> = events_in(&mut rx)
            .iter()
            .map(|event| {
                format!(
                    "{} {} {}",
                    event["action"].as_str().unwrap(),
                    event["metadata"]["reason"].as_str().unwrap(),
                    event["actor"]["process"]["file"]["path"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            actions,
            [
                "CONNECT evil.com:443 policy-deny /usr/bin/curl",
                "CONNECT evil.com:443 binary-not-allowed /usr/bin/curl",
                "CONNECT evil.com:8443 policy-deny /usr/bin/curl",
                "CONNECT evil.com:443 policy-deny /usr/bin/wget",
                "GET http://evil.com/a policy-deny /usr/bin/curl",
                "GET http://evil.com/b policy-deny /usr/bin/curl",
            ]
        );
    }

    #[tokio::test]
    async fn a_repeat_from_another_process_of_the_same_binary_folds() {
        // The pid and source port change on every retry a fresh process
        // makes; they name the connection, not the refusal.
        let (state, mut rx) = test_state();
        let process = |pid| {
            crate::peer_process::ActorContext::attributed(crate::peer_process::PeerProcess {
                pid,
                name: "curl".into(),
                exe: Some("/usr/bin/curl".into()),
                ancestors: Vec::new(),
            })
        };
        emit_policy_deny_connect(&state, "evil.com:443", "policy-deny", &process(7));
        emit_policy_deny_connect(&state, "evil.com:443", "policy-deny", &process(8));

        assert_eq!(events_in(&mut rx).len(), 1);
    }

    #[tokio::test]
    async fn a_transparent_refusal_for_another_reason_is_sent_too() {
        let (state, mut rx) = test_state();
        let orig_dst: SocketAddr = "1.2.3.4:443".parse().unwrap();
        emit_transparent_deny(&state, orig_dst, "unknown-protocol");
        emit_transparent_deny(&state, orig_dst, "tls-no-sni");

        let reasons: Vec<_> = events_in(&mut rx)
            .iter()
            .map(|event| event["metadata"]["reason"].clone())
            .collect();
        assert_eq!(reasons, ["unknown-protocol", "tls-no-sni"]);
    }

    /// Every audit event sent by the time each dedup window open now has closed.
    pub(crate) async fn events_once_the_windows_close(
        rx: &mut mpsc::UnboundedReceiver<String>,
    ) -> Vec<serde_json::Value> {
        tokio::time::sleep(Duration::from_secs(
            crate::audit_dedup::AUDIT_DEDUP_SECS + 1,
        ))
        .await;
        events_in(rx)
    }

    fn is_summary(event: &serde_json::Value) -> bool {
        event["metadata"]["summary"] == true
    }

    /// The refusals `events` stand for: one per event, and every refusal a
    /// summary folded for a summary.
    pub(crate) fn refusals_in(events: &[serde_json::Value]) -> u64 {
        events
            .iter()
            .map(|event| match is_summary(event) {
                true => event["metadata"]["suppressed"].as_u64().unwrap(),
                false => 1,
            })
            .sum()
    }

    /// Asserts `events` are one refusal and the summary of `suppressed`
    /// repeats of it, the last refused between `last_between`.
    pub(crate) fn assert_one_refusal_and_its_summary(
        events: &[serde_json::Value],
        suppressed: u64,
        last_between: (std::time::SystemTime, std::time::SystemTime),
    ) {
        let [refused, summary] = events else {
            panic!("expected a refusal and its summary, got {events:#?}");
        };
        assert!(!is_summary(refused), "the first refusal is sent as it is");
        assert!(is_summary(summary), "{summary:#}");
        assert_eq!(summary["metadata"]["suppressed"], suppressed);
        let last = time::OffsetDateTime::parse(
            summary["metadata"]["last_suppressed_at"].as_str().unwrap(),
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        let last = std::time::SystemTime::from(last);
        assert!(
            last_between.0 <= last && last <= last_between.1,
            "the summary names the last refusal it folded, not another time"
        );
        let mut identity = summary.clone();
        let metadata = identity["metadata"].as_object_mut().unwrap();
        for field in ["summary", "suppressed", "last_suppressed_at"] {
            metadata.remove(field);
        }
        assert_eq!(
            identity,
            crate::audit_dedup::refusal_identity(refused),
            "the summary names the refusal it folded, so a consumer counts it on the same row"
        );
    }

    /// Calls `refuse` `times` times and returns the wall-clock span of the last call.
    pub(crate) fn refuse_times(
        times: usize,
        mut refuse: impl FnMut(),
    ) -> (std::time::SystemTime, std::time::SystemTime) {
        for _ in 1..times {
            refuse();
        }
        std::thread::sleep(Duration::from_millis(2));
        let before = std::time::SystemTime::now();
        refuse();
        (before, std::time::SystemTime::now())
    }

    #[tokio::test(start_paused = true)]
    async fn a_folded_connect_refusal_is_counted_when_its_window_closes() {
        let (state, mut rx) = test_state();
        let last = refuse_times(3, || {
            emit_policy_deny_connect(
                &state,
                "evil.com:443",
                "policy-deny",
                &caller("/usr/bin/curl"),
            )
        });

        let events = events_once_the_windows_close(&mut rx).await;
        assert_one_refusal_and_its_summary(&events, 2, last);
        assert_eq!(refusals_in(&events), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_folded_http_refusal_is_counted_when_its_window_closes() {
        let (state, mut rx) = test_state();
        let last = refuse_times(4, || {
            emit_policy_deny_http(
                &state,
                "evil.com",
                "GET",
                "/x",
                "policy-deny",
                &caller("/usr/bin/curl"),
            )
        });

        let events = events_once_the_windows_close(&mut rx).await;
        assert_one_refusal_and_its_summary(&events, 3, last);
        assert_eq!(refusals_in(&events), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn a_folded_transparent_refusal_is_counted_when_its_window_closes() {
        let (state, mut rx) = test_state();
        let orig_dst: SocketAddr = "1.2.3.4:443".parse().unwrap();
        let last = refuse_times(5, || {
            emit_transparent_deny(&state, orig_dst, "unknown-protocol")
        });

        let events = events_once_the_windows_close(&mut rx).await;
        assert_one_refusal_and_its_summary(&events, 4, last);
        assert_eq!(refusals_in(&events), 5);
    }

    #[tokio::test(start_paused = true)]
    async fn a_repeat_folded_shortly_after_the_first_refusal_is_reported_within_1_s() {
        // The host's denied count must move within 1 s of a refusal.
        let (state, mut rx) = test_state();
        let refuse =
            || emit_policy_deny_connect(&state, "evil.com:443", "policy-deny", &test_actor());
        refuse();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let last = refuse_times(1, refuse);

        tokio::time::sleep(Duration::from_secs(1)).await;
        let events = events_in(&mut rx);
        assert_one_refusal_and_its_summary(&events, 1, last);
    }

    #[tokio::test(start_paused = true)]
    async fn a_summary_due_while_the_audit_channel_is_down_is_sent_when_it_reconnects() {
        let (state, mut rx) = test_state();
        let refuse =
            || emit_policy_deny_connect(&state, "evil.com:443", "policy-deny", &test_actor());
        let window = Duration::from_secs(crate::audit_dedup::AUDIT_DEDUP_SECS);
        refuse();
        tokio::time::sleep(window / 10).await;
        let last = refuse_times(1, refuse);
        let delivered = events_in(&mut rx);

        tokio::time::sleep(window * 7 / 10).await;
        *state.audit_tx.lock().unwrap() = None;
        tokio::time::sleep(window).await;
        let (tx, mut reconnected) = mpsc::unbounded_channel();
        state.connect_audit(tx);

        let events = [delivered, events_in(&mut reconnected)].concat();
        assert_one_refusal_and_its_summary(&events, 1, last);
        assert_eq!(refusals_in(&events), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_summary_a_closed_audit_channel_refuses_is_held_for_the_next() {
        let (state, rx) = test_state();
        let refuse =
            || emit_policy_deny_connect(&state, "evil.com:443", "policy-deny", &test_actor());
        refuse();
        refuse();
        drop(rx);

        tokio::time::sleep(Duration::from_secs(
            crate::audit_dedup::AUDIT_DEDUP_SECS + 1,
        ))
        .await;
        let (tx, mut reconnected) = mpsc::unbounded_channel();
        state.connect_audit(tx);

        let events = events_in(&mut reconnected);
        assert_eq!(refusals_in(&events), 1, "{events:#?}");
        assert!(is_summary(&events[0]));
    }

    /// Refuses a CONNECT to evil.com `times` times with no audit channel
    /// connected, then returns what a channel connected once the windows have
    /// closed is sent, and the wall-clock span of the last refusal.
    async fn refused_while_disconnected(
        times: usize,
    ) -> (
        Vec<serde_json::Value>,
        (std::time::SystemTime, std::time::SystemTime),
    ) {
        let (state, _rx) = test_state();
        *state.audit_tx.lock().unwrap() = None;
        let last = refuse_times(times, || {
            emit_policy_deny_connect(&state, "evil.com:443", "policy-deny", &test_actor())
        });

        tokio::time::sleep(Duration::from_secs(
            crate::audit_dedup::AUDIT_DEDUP_SECS + 1,
        ))
        .await;
        let (tx, mut reconnected) = mpsc::unbounded_channel();
        state.connect_audit(tx);
        (events_in(&mut reconnected), last)
    }

    /// Asserts `events` are one summary of `suppressed` refusals of evil.com,
    /// the last refused between `last_between`.
    fn assert_one_summary_of_evil_com(
        events: &[serde_json::Value],
        suppressed: u64,
        last_between: (std::time::SystemTime, std::time::SystemTime),
    ) {
        let [summary] = events else {
            panic!("expected one summary, got {events:#?}");
        };
        assert!(is_summary(summary), "{summary:#}");
        assert_eq!(summary["action"], "CONNECT evil.com:443");
        assert_eq!(summary["metadata"]["reason"], "policy-deny");
        assert_eq!(summary["metadata"]["suppressed"], suppressed);
        let last = time::OffsetDateTime::parse(
            summary["metadata"]["last_suppressed_at"].as_str().unwrap(),
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        let last = std::time::SystemTime::from(last);
        assert!(last_between.0 <= last && last <= last_between.1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_while_the_audit_channel_is_down_is_counted_when_it_reconnects() {
        let (events, last) = refused_while_disconnected(1).await;
        assert_one_summary_of_evil_com(&events, 1, last);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_and_its_repeat_while_the_audit_channel_is_down_are_both_counted() {
        // The first refusal was never sent, so it folds into the summary of
        // the repeat its window folded rather than going uncounted.
        let (events, last) = refused_while_disconnected(2).await;
        assert_one_summary_of_evil_com(&events, 2, last);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_a_closed_audit_channel_refuses_is_held_for_the_next() {
        let (state, rx) = test_state();
        drop(rx);
        emit_policy_deny_connect(&state, "evil.com:443", "policy-deny", &test_actor());

        let (tx, mut reconnected) = mpsc::unbounded_channel();
        state.connect_audit(tx);
        let events = events_in(&mut reconnected);
        assert_eq!(refusals_in(&events), 1, "{events:#?}");
    }

    #[test]
    fn without_a_runtime_a_refusal_while_the_audit_channel_is_down_is_held() {
        let (state, _rx) = test_state();
        *state.audit_tx.lock().unwrap() = None;
        emit_policy_deny_connect(&state, "evil.com:443", "policy-deny", &test_actor());
        emit_policy_deny_connect(&state, "evil.com:443", "policy-deny", &test_actor());

        let (tx, mut reconnected) = mpsc::unbounded_channel();
        state.connect_audit(tx);
        assert_eq!(refusals_in(&events_in(&mut reconnected)), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn refusals_held_past_the_cap_while_the_audit_channel_is_down_are_all_counted() {
        // More distinct refusals than the held cap: those past it are counted
        // in the overflow summary, the rest each in its own.
        let (state, _rx) = test_state();
        *state.audit_tx.lock().unwrap() = None;
        let hosts = 1100;
        for host in 0..hosts {
            let target = format!("host-{host}.com:443");
            emit_policy_deny_connect(&state, &target, "policy-deny", &test_actor());
            emit_policy_deny_connect(&state, &target, "policy-deny", &test_actor());
        }

        tokio::time::sleep(Duration::from_secs(
            crate::audit_dedup::AUDIT_DEDUP_SECS + 1,
        ))
        .await;
        let (tx, mut reconnected) = mpsc::unbounded_channel();
        state.connect_audit(tx);
        let events = events_in(&mut reconnected);

        assert_eq!(refusals_in(&events), 2 * hosts);
        let (overflow, held): (Vec<_>, Vec<_>) = events
            .iter()
            .partition(|event| event["metadata"]["reason"] == "audit-overflow");
        assert_eq!(held.len(), 1024);
        for (host, summary) in held.iter().enumerate() {
            assert_eq!(summary["host"], format!("host-{host}.com"));
            assert_eq!(summary["metadata"]["suppressed"], 2);
        }
        let [overflow] = overflow.as_slice() else {
            panic!("expected one overflow summary, got {overflow:#?}");
        };
        assert_eq!(overflow["metadata"]["suppressed"], 2 * (hosts - 1024));
    }

    #[tokio::test(start_paused = true)]
    async fn a_window_that_folded_nothing_closes_without_a_summary() {
        let (state, mut rx) = test_state();
        emit_policy_deny_connect(&state, "evil.com:443", "policy-deny", &test_actor());

        let events = events_once_the_windows_close(&mut rx).await;
        assert_eq!(events.len(), 1);
        assert!(!is_summary(&events[0]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_after_its_window_closed_opens_a_fresh_one() {
        let (state, mut rx) = test_state();
        let refuse =
            || emit_policy_deny_connect(&state, "evil.com:443", "policy-deny", &test_actor());
        let last = refuse_times(2, refuse);
        assert_one_refusal_and_its_summary(&events_once_the_windows_close(&mut rx).await, 1, last);

        refuse();
        let events = events_once_the_windows_close(&mut rx).await;
        assert_eq!(events.len(), 1, "{events:#?}");
        assert!(
            !is_summary(&events[0]),
            "the closed window's count does not carry over"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn refusals_folded_into_different_windows_are_counted_apart() {
        let (state, mut rx) = test_state();
        for host in [
            "a.com:443",
            "b.com:443",
            "a.com:443",
            "b.com:443",
            "a.com:443",
        ] {
            emit_policy_deny_connect(&state, host, "policy-deny", &test_actor());
        }

        let events = events_once_the_windows_close(&mut rx).await;
        let suppressed = |host: &str| {
            events
                .iter()
                .filter(|event| is_summary(event) && event["host"] == host)
                .map(|event| event["metadata"]["suppressed"].clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(suppressed("a.com"), [2]);
        assert_eq!(suppressed("b.com"), [1]);
        assert_eq!(refusals_in(&events), 5);
    }

    #[tokio::test(start_paused = true)]
    async fn every_refused_request_is_counted_across_windows() {
        let (state, mut rx) = test_state();
        let mut refused = 0;
        for (times, pause) in [(3, 4), (5, 7), (1, 12), (4, 0), (2, 9), (6, 3)] {
            for host in ["a.com:443", "b.com:443"] {
                for _ in 0..times {
                    emit_policy_deny_connect(&state, host, "policy-deny", &test_actor());
                    refused += 1;
                }
            }
            tokio::time::sleep(Duration::from_secs(pause)).await;
        }

        let events = events_once_the_windows_close(&mut rx).await;
        assert_eq!(refusals_in(&events), refused);
    }

    #[tokio::test(start_paused = true)]
    async fn overflowing_the_dedup_map_loses_no_folded_refusal() {
        let (state, mut rx) = test_state();
        for host in 0..1100 {
            let target = format!("host-{host}.com:443");
            emit_policy_deny_connect(&state, &target, "policy-deny", &test_actor());
            emit_policy_deny_connect(&state, &target, "policy-deny", &test_actor());
        }

        let events = events_once_the_windows_close(&mut rx).await;
        assert_eq!(refusals_in(&events), 2200);
    }

    #[test]
    fn without_a_runtime_to_close_its_window_every_refusal_is_sent() {
        // A fold is only counted by the task that closes its window, so with
        // no runtime to run that task nothing may fold.
        let (state, mut rx) = test_state();
        emit_policy_deny_connect(&state, "evil.com:443", "policy-deny", &test_actor());
        emit_policy_deny_connect(&state, "evil.com:443", "policy-deny", &test_actor());

        assert_eq!(refusals_in(&events_in(&mut rx)), 2);
    }

    #[test]
    fn emit_gate_resolved_is_decision_marker_without_result_or_status_code() {
        let (state, mut rx) = test_state();
        emit_gate_resolved(
            &state,
            "CONNECT evil.example.com:443",
            crate::protocol::Decision::AllowOnce,
        );

        let msg = rx.try_recv().unwrap();
        let event: serde_json::Value = serde_json::from_str(&msg).unwrap();
        assert_eq!(event["type"], "audit_event");
        assert_eq!(event["action"], "CONNECT evil.example.com:443");
        assert_eq!(event["metadata"]["reason"], "user-allowed-once");
        assert!(
            event.get("result").is_none(),
            "gate decision must not carry result"
        );
        assert!(
            event.get("status_code").is_none(),
            "gate decision must not carry status_code"
        );
    }

    #[test]
    fn emit_gate_denied_bypasses_failure_dedup_for_repeated_user_decisions() {
        // A second user click on the same host inside the dedup window is a
        // real new decision, not a retry storm — both audits must surface so
        // the audit log records every distinct denial intent.
        let (state, mut rx) = test_state();
        emit_gate_denied(
            &state,
            "CONNECT evil.example.com:443",
            crate::protocol::Decision::DenyOnce,
        );
        emit_gate_denied(
            &state,
            "CONNECT evil.example.com:443",
            crate::protocol::Decision::DenyOnce,
        );

        let first: serde_json::Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
        assert_eq!(first["result"], "failure");
        assert_eq!(first["metadata"]["reason"], "user-denied-once");
        let second: serde_json::Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
        assert_eq!(second["result"], "failure");
        assert_eq!(second["metadata"]["reason"], "user-denied-once");
    }

    #[test]
    fn emit_gate_denied_while_disconnected_is_held_for_the_next_channel() {
        // Each user click is still counted: held, not folded away.
        let (state, _rx) = test_state();
        *state.audit_tx.lock().unwrap() = None;
        for _ in 0..2 {
            emit_gate_denied(
                &state,
                "CONNECT evil.example.com:443",
                crate::protocol::Decision::DenyOnce,
            );
        }

        let (tx, mut rx) = mpsc::unbounded_channel();
        state.connect_audit(tx);
        let events = events_in(&mut rx);
        assert_eq!(refusals_in(&events), 2);
        assert_eq!(events[0]["metadata"]["reason"], "user-denied-once");
    }

    #[test]
    fn emit_gate_denied_does_not_consume_policy_deny_dedup_slot() {
        // The gate-deny path runs through its own emit (no shared dedup pool),
        // so a real policy-deny on the same hostname right after still emits.
        let (state, mut rx) = test_state();
        emit_gate_denied(
            &state,
            "CONNECT evil.com:443",
            crate::protocol::Decision::DenyOnce,
        );
        emit_policy_deny_connect(&state, "evil.com:443", "policy-deny", &test_actor());

        assert!(rx.try_recv().is_ok(), "gate-denied failure emits");
        assert!(
            rx.try_recv().is_ok(),
            "policy-deny on same host must not be suppressed by gate-denied dedup",
        );
    }

    /// The shape an operator writes when `egress.tcp` is meant to carve denies
    /// out of a broad L7 allowance.
    fn install_catch_all_allow(state: &Arc<ProxyState>) {
        state
            .policy
            .write()
            .unwrap()
            .routes
            .push(crate::routing::RouteRule {
                matcher: crate::routing::RouteMatcher::Domain("*".to_string()),
                verdict: Verdict::Allow,
                transport: Transport::Direct,
                tls_terminate: false,
                http_rules: Vec::new(),
                scheme: None,
                binaries: None,
                refusal: None,
                id: None,
            });
    }

    /// Every log line this thread writes until the guard is dropped.
    pub(crate) fn captured_log() -> (
        tracing::subscriber::DefaultGuard,
        Arc<std::sync::Mutex<Vec<u8>>>,
    ) {
        struct Lines(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Lines {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        // With one subscriber alone, a log line that another test's thread reaches
        // first is cached as off for every thread.
        static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_writer(std::io::sink)
                .finish()
                .into()
        });
        std::sync::LazyLock::force(&SECOND);
        let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
        let written = lines.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || Lines(written.clone()))
            .finish();
        (tracing::subscriber::set_default(subscriber), lines)
    }

    /// A catch-all allow whose HTTP rules permit read-only GraphQL only.
    fn install_graphql_read_allow(state: &Arc<ProxyState>) {
        state
            .policy
            .write()
            .unwrap()
            .routes
            .push(crate::routing::RouteRule {
                matcher: crate::routing::RouteMatcher::Domain("*".to_string()),
                verdict: Verdict::Allow,
                transport: Transport::Direct,
                tls_terminate: false,
                http_rules: vec![crate::policy_schema::HttpRule {
                    method: Some("POST".to_string()),
                    path: Some("/graphql".to_string()),
                    graphql: Some(crate::policy_schema::GraphqlRule::Operation(
                        crate::policy_schema::GraphqlMatcher {
                            operation_type:
                                crate::policy_schema::GraphqlOperationTypeMatcher::Query,
                            operation_name: None,
                            fields: vec!["viewer".to_string()],
                            arguments: vec![],
                        },
                    )),
                    mcp: None,
                    ..Default::default()
                }],
                scheme: None,
                binaries: None,
                refusal: None,
                id: None,
            });
    }

    /// A catch-all allow whose HTTP rules permit read-only MCP tools only.
    fn install_mcp_read_allow(state: &Arc<ProxyState>) {
        state
            .policy
            .write()
            .unwrap()
            .routes
            .push(crate::routing::RouteRule {
                matcher: crate::routing::RouteMatcher::Domain("*".to_string()),
                verdict: Verdict::Allow,
                transport: Transport::Direct,
                tls_terminate: false,
                http_rules: vec![crate::policy_schema::HttpRule {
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
                }],
                scheme: None,
                binaries: None,
                refusal: None,
                id: None,
            });
    }

    /// Drive the forward-proxy door with an MCP body and return its answer.
    ///
    /// The plaintext door enforces the same rules as the MITM one; a rule that
    /// governed only HTTPS would leave `http://` unjudged.
    async fn forward_mcp(state: &Arc<ProxyState>, body: &'static str) -> String {
        let head = format!(
            "POST http://10.0.0.5/mcp HTTP/1.1\r\nHost: 10.0.0.5\r\nMCP-Protocol-Version: 2026-07-28\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let actor = test_actor();
            handle_http_forward(server, "10.0.0.5:80", head, &state_for_handler, &actor).await
        });
        client.write_all(body.as_bytes()).await.unwrap();
        read_response(&mut client).await
    }

    /// Two MCP rules, one for the path carrying the placeholder and one for the
    /// path the credential produces, plus the placeholder that moves between them.
    fn install_mcp_rewrite_allow(state: &Arc<ProxyState>, permit_after_rewrite: &str) {
        {
            let mut map = state.uri_placeholder_injections.write().unwrap();
            map.insert(
                "10.0.0.5".into(),
                vec![uri_placeholder("__lens_cred:tok__", "real-token")],
            );
        }
        let rule = |path: &str, tool: &str| crate::policy_schema::HttpRule {
            method: Some("POST".to_string()),
            path: Some(path.to_string()),
            graphql: None,
            mcp: Some(crate::policy_schema::McpMatcher {
                method: "tools/call".to_string(),
                tool: Some(tool.to_string()),
                uri: None,
                arguments: Vec::new(),
            }),
            ..Default::default()
        };
        state
            .policy
            .write()
            .unwrap()
            .routes
            .push(crate::routing::RouteRule {
                matcher: crate::routing::RouteMatcher::Domain("*".to_string()),
                verdict: Verdict::Allow,
                transport: Transport::Direct,
                tls_terminate: false,
                http_rules: vec![
                    rule("/mcp/__lens_cred:tok__", "*"),
                    rule("/mcp/real-token", permit_after_rewrite),
                ],
                scheme: None,
                binaries: None,
                refusal: None,
                id: None,
            });
    }

    /// Drive the forward-proxy door with a placeholder in the path.
    async fn forward_mcp_with_placeholder(state: &Arc<ProxyState>, body: &'static str) -> String {
        let head = format!(
            "POST http://10.0.0.5/mcp/__lens_cred:tok__ HTTP/1.1\r\nHost: 10.0.0.5\r\nMCP-Protocol-Version: 2026-07-28\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let actor = test_actor();
            handle_http_forward(server, "10.0.0.5:80", head, &state_for_handler, &actor).await
        });
        client.write_all(body.as_bytes()).await.unwrap();
        read_response(&mut client).await
    }

    #[tokio::test]
    async fn http_forward_re_judges_a_rewritten_path_against_the_mcp_rules_it_reaches() {
        // The rule for the placeholder path permits any tool; the one the
        // credential produces permits only `read_*`. The body must answer to the
        // rules the rewritten path actually reaches.
        let (state, _rx) = test_state();
        install_mcp_rewrite_allow(&state, "read_*");

        let response = forward_mcp_with_placeholder(
            &state,
            r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"write_file"}}"#,
        )
        .await;
        assert!(
            response.contains("403"),
            "the post-rewrite rule must decide; got {response:?}"
        );
    }

    #[tokio::test]
    async fn http_forward_denies_a_tool_no_mcp_rule_names() {
        let (state, _rx) = test_state();
        install_mcp_read_allow(&state);

        let response = forward_mcp(
            &state,
            r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"write_file"}}"#,
        )
        .await;
        assert!(
            response.contains("403"),
            "the plaintext door must judge the body too; got {response:?}"
        );
    }

    #[tokio::test]
    async fn http_forward_denies_a_batch_body() {
        let (state, _rx) = test_state();
        install_mcp_read_allow(&state);

        let response = forward_mcp(
            &state,
            r#"[{"method":"tools/call","params":{"name":"read_file"}}]"#,
        )
        .await;
        assert!(response.contains("403"), "got {response:?}");
    }

    /// The head of an absolute-form forward-proxy GraphQL request.
    ///
    /// Head only: this door is handed the head that was already read off the
    /// socket, and the body is still on the socket for a rule to read.
    fn graphql_forward_head(body_len: usize) -> Vec<u8> {
        format!(
            "POST http://10.0.0.5/graphql HTTP/1.1\r\nHost: 10.0.0.5\r\nContent-Type: application/json\r\nContent-Length: {body_len}\r\n\r\n"
        )
        .into_bytes()
    }

    /// Drive the forward-proxy door with a GraphQL body and return its answer.
    async fn forward_graphql(state: &Arc<ProxyState>, body: &'static str) -> String {
        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let actor = test_actor();
            handle_http_forward(
                server,
                "10.0.0.5:80",
                graphql_forward_head(body.len()),
                &state_for_handler,
                &actor,
            )
            .await
        });
        client.write_all(body.as_bytes()).await.unwrap();
        read_response(&mut client).await
    }

    #[tokio::test]
    async fn http_forward_refuses_a_request_an_llm_route_claims() {
        // The redirect needs a TLS session it can point elsewhere. This door has
        // none, so passing the request on would send it — with the key the proxy
        // injects — to the very API the redirect exists to withhold it from.
        let (state, _rx) = test_state();
        let llm = crate::llm::LlmRouting::from_policy(
            &serde_json::from_str(
                r#"{
                    "backends": [{ "id": "b", "url": "https://vllm.internal/v1/chat/completions" }],
                    "routes": [{ "match": { "domain": "10.0.0.5", "path": "/v1/messages" },
                        "translate": { "from": "anthropicMessages", "to": "openaiChat" }, "backend": "b" }]
                }"#,
            )
            .unwrap(),
        )
        .unwrap();
        apply_network_policy(
            &state,
            NetworkPolicy {
                default_verdict: Verdict::Allow,
                default_transport: Transport::Direct,
                llm: Arc::new(llm),
                ..Default::default()
            },
        );

        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            handle_http_forward(
                server,
                "10.0.0.5:80",
                b"POST http://10.0.0.5/v1/messages HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n".to_vec(),
                &state_for_handler,
                &test_actor(),
            )
            .await
        });
        let response = read_response(&mut client).await;
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "a claimed request must not leave over cleartext; got {response:?}"
        );
    }

    #[tokio::test]
    async fn http_forward_denies_a_mutation_where_only_queries_are_permitted() {
        let (state, _rx) = test_state();
        install_graphql_read_allow(&state);

        let response =
            forward_graphql(&state, r#"{"query":"mutation { deleteRepository }"}"#).await;
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "a mutation must be denied on the plaintext door too; got {response:?}"
        );
    }

    #[tokio::test]
    async fn http_forward_denies_a_forbidden_field_on_a_permitted_operation() {
        let (state, _rx) = test_state();
        install_graphql_read_allow(&state);

        let response = forward_graphql(&state, r#"{"query":"{ viewer secrets }"}"#).await;
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "containment applies on this door too; got {response:?}"
        );
    }

    #[tokio::test]
    async fn http_forward_denies_an_upgrade_on_a_rule_carrying_route() {
        // Closing the connection after one response is not enough: a 101 from a
        // lenient origin would turn the rest of it into a spliced pipe that no
        // rule judged. Parity with the TLS door.
        let (state, _rx) = test_state();
        install_graphql_read_allow(&state);

        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let actor = test_actor();
            let headers = b"GET http://10.0.0.5/graphql HTTP/1.1\r\nHost: 10.0.0.5\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n".to_vec();
            handle_http_forward(server, "10.0.0.5:80", headers, &state_for_handler, &actor).await
        });

        let response = read_response(&mut client).await;
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "an upgrade must not be granted where rules apply; got {response:?}"
        );
    }

    #[tokio::test]
    async fn http_forward_denies_a_path_no_rule_covers() {
        let (state, _rx) = test_state();
        install_graphql_read_allow(&state);

        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let actor = test_actor();
            let headers =
                b"GET http://10.0.0.5/rest/things HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n".to_vec();
            handle_http_forward(server, "10.0.0.5:80", headers, &state_for_handler, &actor).await
        });

        let response = read_response(&mut client).await;
        assert_blocked(
            &response,
            BlockReason::PolicyDeny,
            "Blocked by sandbox egress policy: GET 10.0.0.5/rest/things (reason: policy-deny). \
             This is not a response from 10.0.0.5.",
        );
    }

    #[test]
    fn a_rule_carrying_route_forces_the_origin_to_close_after_one_response() {
        // This door judges the first request and then splices, so a client must
        // not be able to keep the connection for a second, unjudged one.
        let head = "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n";
        let rewritten =
            rewrite_http_forward_request(head, "/x", "example.com:80", Reuse::OneRequestOnly);
        let lower = rewritten.to_ascii_lowercase();
        assert!(lower.contains("connection: close"), "{rewritten}");
        assert!(!lower.contains("keep-alive"), "{rewritten}");
    }

    /// The tcp table's verdict for `target`; tests that also care about the
    /// name the rule bound through call `tcp_egress_verdict_for_hostport`.
    fn tcp_verdict(
        state: &Arc<ProxyState>,
        target: &str,
        caller: Option<&crate::peer_process::PeerProcess>,
    ) -> Option<Verdict> {
        tcp_egress_verdict_for_hostport(state, target, 0, caller).map(|d| d.verdict)
    }

    fn install_tcp_rules(state: &Arc<ProxyState>, json: &str) {
        let parsed: serde_json::Value = serde_json::from_str(json).unwrap();
        state.policy.write().unwrap().tcp_egress =
            crate::routing::parse_tcp_egress(&parsed).unwrap();
    }

    /// Publish a new tcp table through the real reload entry point, so the
    /// policy generation advances exactly as it does for an operator's frame.
    /// `install_tcp_rules` writes the field directly and deliberately does not.
    fn reload_tcp_rules(state: &Arc<ProxyState>, json: &str) {
        let parsed: serde_json::Value = serde_json::from_str(json).unwrap();
        apply_network_policy(
            state,
            NetworkPolicy {
                tcp_egress: crate::routing::parse_tcp_egress(&parsed).unwrap(),
                ..Default::default()
            },
        );
    }

    fn install_tcp_deny(state: &Arc<ProxyState>, pattern: &str) {
        install_tcp_rules(
            state,
            &format!(r#"[{{"match": "{pattern}", "verdict": "deny"}}]"#),
        );
    }

    /// A loopback socket pair plus the client end, for driving one handler.
    async fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    /// Read the handler's first response. The timeout is the assertion that
    /// matters for the tcp-deny tests: a handler that ignores the deny goes on
    /// to *dial* the denied destination, which never answers.
    async fn read_response(client: &mut TcpStream) -> String {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("handler must answer from policy, not dial the denied target")
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    }

    /// Helper for the Ask end-to-end tests. Installs a single `Verdict::Ask`
    /// rule (transport defaulted to `Upstream`) for `domain`.
    fn install_ask_route(state: &Arc<ProxyState>, domain: &str) {
        state
            .policy
            .write()
            .unwrap()
            .routes
            .push(crate::routing::RouteRule {
                matcher: crate::routing::RouteMatcher::Domain(domain.to_string()),
                verdict: Verdict::Ask,
                transport: Transport::Upstream,
                tls_terminate: false,
                http_rules: Vec::new(),
                scheme: None,
                binaries: None,
                refusal: None,
                id: None,
            });
    }

    /// Forward one plain-HTTP request through an upstream-transport route to a
    /// fake upstream proxy. Returns the heads the upstream received (a CONNECT
    /// head, then the tunnelled one) and the answer the client received.
    async fn forward_http_via_upstream(
        state: &Arc<ProxyState>,
        plain_http: UpstreamPlainHttp,
        head: &'static str,
    ) -> (Vec<String>, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        *state.upstream.lock().await = Some(SandboxUpstream {
            host: "127.0.0.1".to_string(),
            port,
            auth_header: Some("Basic c29tZS11c2VyOnNvbWUtcGFzcw==".to_string()),
            tls: false,
            plain_http,
        });
        state
            .policy
            .write()
            .unwrap()
            .routes
            .push(crate::routing::RouteRule {
                matcher: crate::routing::RouteMatcher::Domain("*".to_string()),
                verdict: Verdict::Allow,
                transport: Transport::Upstream,
                tls_terminate: false,
                http_rules: Vec::new(),
                scheme: None,
                binaries: None,
                refusal: None,
                id: None,
            });
        let fake_upstream = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut heads = Vec::new();
            loop {
                let head = read_until_double_crlf(&mut conn).await.unwrap();
                let head = String::from_utf8_lossy(&head).to_string();
                let tunnel = head.starts_with("CONNECT ");
                heads.push(head);
                if !tunnel {
                    break;
                }
                conn.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .unwrap();
            }
            conn.write_all(
                b"HTTP/1.1 418 I'm a teapot\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            heads
        });

        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let actor = test_actor();
            handle_http_forward(
                server,
                "10.0.0.5:80",
                head.as_bytes().to_vec(),
                &state_for_handler,
                &actor,
            )
            .await
        });
        let answer = read_response(&mut client).await;
        let received = tokio::time::timeout(Duration::from_secs(2), fake_upstream)
            .await
            .expect("the upstream proxy must receive the request")
            .unwrap();
        (received, answer)
    }

    /// An upstream proxy that answers every `CONNECT` with `answer`, behind a
    /// catch-all `upstream` route.
    async fn install_refusing_upstream(state: &Arc<ProxyState>, answer: &'static [u8]) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        *state.upstream.lock().await = Some(SandboxUpstream {
            host: "127.0.0.1".to_string(),
            port,
            auth_header: None,
            tls: false,
            plain_http: UpstreamPlainHttp::Tunnel,
        });
        state.policy.write().unwrap().routes = vec![crate::routing::RouteRule {
            matcher: crate::routing::RouteMatcher::Domain("*".to_string()),
            verdict: Verdict::Allow,
            transport: Transport::Upstream,
            tls_terminate: false,
            http_rules: Vec::new(),
            scheme: None,
            binaries: None,
            refusal: None,
            id: None,
        }];
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                let _ = read_until_double_crlf(&mut conn).await;
                let _ = conn.write_all(answer).await;
            }
        });
    }

    const UPSTREAM_POLICY_REFUSAL: &[u8] =
        b"HTTP/1.1 403 Forbidden\r\nX-Sandbox-Blocked: upstream-policy\r\n\r\n";

    #[tokio::test]
    async fn http_forward_relays_the_upstream_policy_refusal_as_a_block() {
        let (state, mut rx) = test_state();
        install_refusing_upstream(&state, UPSTREAM_POLICY_REFUSAL).await;
        assert_blocked(
            &plain_http_answer(&state).await,
            BlockReason::UpstreamPolicy,
            "Blocked by sandbox egress policy: GET api.example.test/v1/x (reason: upstream-policy). \
             This is not a response from api.example.test.",
        );
        let events = drain_audit_lines(&mut rx);
        assert!(
            events
                .iter()
                .any(|e| e["result"] == "failure" && e["status_code"] == 403),
            "the refusal is audited as the 403 the client was told; got {events:#?}"
        );
    }

    /// Have the proxy answer the token requests of `host` itself, so a tunnel
    /// through the upstream to it opens only for a request it forwards, inside
    /// the session it already accepted.
    fn answer_token_requests_for(state: &Arc<ProxyState>, host: &str) {
        state.token_answers.write().unwrap().insert(
            host.into(),
            vec![
                crate::token_answer::TokenAnswer::client_credentials(
                    "some-credential",
                    "/oauth2/token",
                    "client-1",
                    "api.default",
                    "placeholder-token",
                    3600,
                )
                .unwrap(),
            ],
        );
    }

    #[tokio::test]
    async fn a_session_opened_on_demand_relays_the_upstream_policy_refusal() {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        let (state, _rx) = test_state();
        install_refusing_upstream(&state, UPSTREAM_POLICY_REFUSAL).await;
        answer_token_requests_for(&state, "api.example.test");
        let (client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            handle_connect(
                server,
                "api.example.test:443",
                &test_actor(),
                &state_for_handler,
            )
            .await
        });
        assert_blocked(
            &request_in_refused_tunnel(&state, client, "api.example.test").await,
            BlockReason::UpstreamPolicy,
            "Blocked by sandbox egress policy: GET api.example.test/v1/foo (reason: upstream-policy). \
             This is not a response from api.example.test.",
        );
    }

    #[tokio::test]
    async fn an_unmarked_upstream_refusal_stays_a_gateway_failure() {
        let (state, _rx) = test_state();
        install_refusing_upstream(&state, b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
        let response = plain_http_answer(&state).await;
        assert!(response.starts_with("HTTP/1.1 502"), "{response}");

        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            handle_connect(
                server,
                "api.example.test:443",
                &test_actor(),
                &state_for_handler,
            )
            .await
        });
        let response = read_response(&mut client).await;
        assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    }

    #[tokio::test]
    async fn connect_relays_the_upstream_policy_refusal_inside_the_tunnel() {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        let (state, _rx) = test_state();
        install_refusing_upstream(&state, UPSTREAM_POLICY_REFUSAL).await;
        let (client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            handle_connect(
                server,
                "api.example.test:443",
                &test_actor(),
                &state_for_handler,
            )
            .await
        });
        assert_blocked(
            &request_in_refused_tunnel(&state, client, "api.example.test").await,
            BlockReason::UpstreamPolicy,
            "Blocked by sandbox egress policy: GET api.example.test/v1/foo (reason: upstream-policy). \
             This is not a response from api.example.test.",
        );
    }

    #[tokio::test]
    async fn an_absolute_https_request_relays_the_upstream_policy_refusal() {
        let (state, _rx) = test_state();
        install_refusing_upstream(&state, UPSTREAM_POLICY_REFUSAL).await;
        let (mut client, server) = socket_pair().await;
        let _handler = https_forward(&state, server, WGET_HTTPS_HEAD);
        assert_blocked(
            &read_response(&mut client).await,
            BlockReason::UpstreamPolicy,
            "Blocked by sandbox egress policy: GET api.example.test/v1/things (reason: upstream-policy). \
             This is not a response from api.example.test.",
        );
    }

    #[tokio::test]
    async fn an_absolute_https_request_whose_tunnel_opens_on_demand_is_audited_with_its_request() {
        let (state, mut rx) = test_state();
        install_refusing_upstream(&state, UPSTREAM_POLICY_REFUSAL).await;
        answer_token_requests_for(&state, "api.example.test");
        let (mut client, server) = socket_pair().await;
        let _handler = https_forward(&state, server, WGET_HTTPS_HEAD);
        assert_blocked(
            &read_response(&mut client).await,
            BlockReason::UpstreamPolicy,
            "Blocked by sandbox egress policy: GET api.example.test/v1/things (reason: upstream-policy). \
             This is not a response from api.example.test.",
        );
        assert_eq!(
            refusal_events(&mut rx),
            [request_refusal(
                "api.example.test:443",
                None,
                &test_actor(),
                "GET",
                "/v1/things"
            )]
        );
    }

    #[tokio::test]
    async fn a_transparent_tls_upstream_policy_refusal_is_answered_inside_the_session() {
        let (state, _rx) = test_state();
        install_refusing_upstream(&state, UPSTREAM_POLICY_REFUSAL).await;
        assert_blocked(
            &transparent_tls_answer(&state).await,
            BlockReason::UpstreamPolicy,
            "Blocked by sandbox egress policy: GET api.example.test/v1/foo (reason: upstream-policy). \
             This is not a response from api.example.test.",
        );
    }

    /// The Lens Agents gateway answers every method but CONNECT with a 405, so
    /// a policy that does not ask for forward keeps the CONNECT tunnel.
    #[tokio::test]
    async fn http_forward_tunnels_plain_http_through_connect_by_default_for_the_lens_agents_gateway()
     {
        let (state, _rx) = test_state();
        let (received, answer) = forward_http_via_upstream(
            &state,
            UpstreamPlainHttp::default(),
            "GET http://10.0.0.5/some/path?q=1 HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n",
        )
        .await;

        assert_eq!(
            received[0],
            "CONNECT 10.0.0.5:80 HTTP/1.1\r\nHost: 10.0.0.5:80\r\nProxy-Authorization: Basic c29tZS11c2VyOnNvbWUtcGFzcw==\r\n\r\n"
        );
        assert!(
            received[1].starts_with("GET /some/path?q=1 HTTP/1.1\r\n"),
            "the tunnel must carry the origin-form request; got {received:?}"
        );
        assert!(
            answer.starts_with("HTTP/1.1 418"),
            "the origin's answer must reach the client; got {answer:?}"
        );
    }

    /// The outer proxy judges a CONNECT as https, so plain HTTP sent as
    /// `CONNECT host:80` would skip its `scheme: http` rules.
    #[tokio::test]
    async fn http_forward_sends_plain_http_as_a_forward_request_when_the_policy_asks() {
        let (state, _rx) = test_state();
        let (received, answer) = forward_http_via_upstream(
            &state,
            UpstreamPlainHttp::Forward,
            "GET http://10.0.0.5/some/path?q=1 HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n",
        )
        .await;

        assert_eq!(
            received.len(),
            1,
            "no CONNECT may precede it; got {received:?}"
        );
        assert!(
            received[0].starts_with("GET http://10.0.0.5:80/some/path?q=1 HTTP/1.1\r\n"),
            "the upstream proxy must receive an absolute-form request; got {received:?}"
        );
        assert!(
            received[0].contains("\r\nHost: 10.0.0.5:80\r\n"),
            "got {received:?}"
        );
        assert!(
            received[0].contains("\r\nProxy-Authorization: Basic c29tZS11c2VyOnNvbWUtcGFzcw==\r\n"),
            "got {received:?}"
        );
        assert!(
            answer.starts_with("HTTP/1.1 418"),
            "the upstream proxy's own answer must reach the client; got {answer:?}"
        );
    }

    #[tokio::test]
    async fn http_forward_injects_credentials_into_the_forward_request_it_sends_upstream() {
        let (state, mut rx) = test_state();
        state.credential_injections.write().unwrap().insert(
            "10.0.0.5".to_string(),
            vec![CredentialInjection {
                credential_id: "some-credential".into(),
                placeholder: None,
                header: "X-Api-Key".to_string(),
                value: "some-key".to_string(),
                body: None,
                rules: Vec::new(),
            }],
        );
        let (received, _answer) = forward_http_via_upstream(
            &state,
            UpstreamPlainHttp::Forward,
            "GET http://10.0.0.5/some/path HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n",
        )
        .await;

        assert!(
            received[0].starts_with("GET http://10.0.0.5:80/some/path HTTP/1.1\r\n"),
            "got {received:?}"
        );
        assert!(
            received[0].contains("\r\nX-Api-Key: some-key\r\n"),
            "got {received:?}"
        );
        let event: serde_json::Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
        assert_eq!(
            event["metadata"]["credential_ids"],
            serde_json::json!(["some-credential"]),
            "{event}"
        );
        assert!(!event.to_string().contains("some-key"), "{event}");
    }

    #[tokio::test]
    async fn an_outer_proxy_applies_its_http_only_deny_to_a_request_the_inner_proxy_forwards() {
        let rule = |verdict, scheme| crate::routing::RouteRule {
            matcher: crate::routing::RouteMatcher::Domain("10.0.0.5".to_string()),
            verdict,
            transport: Transport::Direct,
            tls_terminate: false,
            http_rules: Vec::new(),
            scheme,
            binaries: None,
            refusal: None,
            id: None,
        };
        let (outer, _outer_rx) = test_state();
        {
            let mut policy = outer.policy.write().unwrap();
            policy.routes.push(rule(Verdict::Deny, Some(Scheme::Http)));
            policy.routes.push(rule(Verdict::Allow, None));
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (conn, peer) = listener.accept().await.unwrap();
            handle_connection(conn, peer, &outer).await
        });

        let (inner, _inner_rx) = test_state();
        *inner.upstream.lock().await = Some(SandboxUpstream {
            host: "127.0.0.1".to_string(),
            port,
            auth_header: None,
            tls: false,
            plain_http: UpstreamPlainHttp::Forward,
        });
        inner
            .policy
            .write()
            .unwrap()
            .routes
            .push(crate::routing::RouteRule {
                transport: Transport::Upstream,
                ..rule(Verdict::Allow, None)
            });
        let (mut client, server) = socket_pair().await;
        tokio::spawn(async move {
            let actor = test_actor();
            let head = b"GET http://10.0.0.5/ HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n".to_vec();
            handle_http_forward(server, "10.0.0.5:80", head, &inner, &actor).await
        });

        let answer = read_response(&mut client).await;
        assert!(
            answer.starts_with("HTTP/1.1 403"),
            "the outer http-only deny must decide; got {answer:?}"
        );
    }

    /// Install one allow rule with `transport` for `domain`, and an `llm` route
    /// that claims every request to it.
    fn install_llm_route(state: &Arc<ProxyState>, domain: &str, transport: Transport) {
        let llm = crate::llm::LlmRouting::from_policy(
            &serde_json::from_str(&format!(
                r#"{{
                    "backends": [{{ "id": "b", "url": "https://vllm.internal/v1/chat/completions" }}],
                    "routes": [{{ "match": {{ "domain": "{domain}", "path": "/v1/**" }},
                        "translate": {{ "from": "anthropicMessages", "to": "openaiChat" }},
                        "backend": "b" }}]
                }}"#,
            ))
            .unwrap(),
        )
        .unwrap();
        apply_network_policy(
            state,
            NetworkPolicy {
                default_verdict: Verdict::Allow,
                default_transport: transport,
                llm: Arc::new(llm),
                ..Default::default()
            },
        );
    }

    /// Drive the CONNECT door and read what it answered the client.
    async fn connect_answer(state: &Arc<ProxyState>, target: &'static str) -> (String, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();

        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            handle_connect(server, target, &test_actor(), &state_for_handler).await
        });

        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("the door answers rather than dialling")
            .unwrap();
        let reason = handler
            .await
            .unwrap()
            .expect_err("the connection is refused")
            .to_string();
        (String::from_utf8_lossy(&buf[..n]).to_string(), reason)
    }

    /// Drive the CONNECT door at `target` on a direct route and return the
    /// client end once the handler has started.
    async fn connect_direct(
        state: &Arc<ProxyState>,
        target: String,
    ) -> (
        TcpStream,
        tokio::task::JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>,
    ) {
        state.policy.write().unwrap().default_transport = Transport::Direct;
        let (client, server) = socket_pair().await;
        let state = state.clone();
        let handler = tokio::spawn(async move {
            let actor = test_actor();
            handle_connect(server, &target, &actor, &state).await
        });
        (client, handler)
    }

    /// A documentation address (RFC 5737) the egress floor admits, which no test
    /// network routes anywhere.
    const DIRECT_TARGET: &str = "203.0.113.7:443";

    #[tokio::test]
    async fn a_refused_direct_dial_is_answered_502_not_200() {
        // Dialling after the 200 left the client holding a tunnel that closed
        // empty, which it reported as a broken pipe or a TLS EOF.
        let (state, mut rx) = test_state_on(TestNetwork::Refusing);
        let target = DIRECT_TARGET.to_string();

        let (mut client, handler) = connect_direct(&state, target.clone()).await;
        let response = read_response(&mut client).await;
        assert!(
            response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "{response}"
        );
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(
            body.starts_with(&format!("Sandbox proxy could not connect to {target}: ")),
            "the client is told what failed: {body:?}"
        );
        assert!(
            response.contains("\r\nProxy-Status: sandbox; error=connection_refused\r\n"),
            "a client reads why from Proxy-Status: {response}"
        );
        let reason = handler.await.unwrap().expect_err("the dial failed");
        assert!(reason.to_string().contains(&target), "{reason}");
        let events = drain_audit_lines(&mut rx);
        assert!(
            events
                .iter()
                .any(|ev| ev["result"] == "error" && ev["status_code"] == 502),
            "{events:?}"
        );
    }

    /// The tests around this one dial a [`TestNetwork`]; this one checks that a
    /// refusal from a real kernel takes the same path. Only Linux answers a dial
    /// to a closed port on its own address at once: a Mac whose firewall is in
    /// stealth mode never answers it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_dial_this_host_refuses_is_answered_502() {
        let (state, _rx) = test_state_on(crate::sock_mark::MarkedEgress);
        let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        probe
            .connect("192.0.2.1:9")
            .expect("this test needs a route off the host");
        let ip = probe.local_addr().unwrap().ip();
        assert!(!crate::egress::is_disallowed_egress_ip(ip), "{ip}");
        let closed = std::net::TcpListener::bind((ip, 0)).unwrap();
        let target = closed.local_addr().unwrap().to_string();
        drop(closed);

        let (mut client, handler) = connect_direct(&state, target.clone()).await;
        let response = read_response(&mut client).await;
        assert!(
            response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "{response}"
        );
        assert!(
            response.contains(&format!("could not connect to {target}: ")),
            "{response}"
        );
        handler.await.unwrap().expect_err("the dial was refused");
    }

    #[tokio::test]
    async fn an_unresolvable_direct_target_is_answered_502_not_200() {
        let (state, _rx) = test_state();
        let (mut client, handler) =
            connect_direct(&state, "nonexistent.invalid:443".to_string()).await;
        let response = read_response(&mut client).await;
        assert!(
            response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "{response}"
        );
        assert!(
            response.contains("could not connect to nonexistent.invalid:443"),
            "{response}"
        );
        assert!(
            response.contains("\r\nProxy-Status: sandbox; error=dns_error\r\n"),
            "{response}"
        );
        handler
            .await
            .unwrap()
            .expect_err("the name did not resolve");
    }

    #[test]
    fn a_connect_the_egress_floor_refuses_at_the_dial_is_answered_as_a_refusal() {
        let error = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            crate::egress::EgressRefused::Floor("127.0.0.1:443".parse().unwrap()),
        );
        let (response, refused) =
            connect_dial_failure_response(None, "127.0.0.1.nip.io:443", &error);
        assert_eq!(
            refused,
            Some(DialRefusal {
                reason: "blocked-destination",
                destination: "127.0.0.1.nip.io:443".to_string(),
            }),
            "audited as a literal loopback CONNECT is"
        );
        assert_blocked(
            &String::from_utf8(response).unwrap(),
            BlockReason::PolicyDeny,
            "Blocked by sandbox egress policy: CONNECT 127.0.0.1.nip.io:443 \
             (reason: policy-deny). This is not a response from 127.0.0.1.nip.io.",
        );
    }

    #[test]
    fn a_connect_a_tcp_rule_refuses_at_the_dial_is_answered_as_a_refusal() {
        let error = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            crate::egress::EgressRefused::Rule("10.1.2.3:443".parse().unwrap()),
        );
        let (response, refused) = connect_dial_failure_response(None, "db.internal:443", &error);
        assert_eq!(
            refused,
            Some(DialRefusal {
                reason: "policy-deny",
                destination: "10.1.2.3:443".to_string(),
            }),
            "audited by the address the rule refused, which a CIDR rule can match and the name cannot"
        );
        assert_blocked(
            &String::from_utf8(response).unwrap(),
            BlockReason::PolicyDeny,
            "Blocked by sandbox egress policy: CONNECT db.internal:443 \
             (reason: policy-deny). This is not a response from db.internal.",
        );
    }

    #[tokio::test]
    async fn a_name_a_tcp_cidr_rule_refuses_at_the_dial_is_audited_by_the_address_it_refused() {
        // Audited by the name, the refusal read as the `egress.http` allow that
        // admitted it, because a CIDR rule never matches a name.
        let (state, mut rx) = test_state_on(TestNetwork::Resolving {
            name: "db.internal",
            to: "10.1.2.3".parse().unwrap(),
        });
        install_tcp_rules(
            &state,
            r#"[{"match": "10.0.0.0/8:443", "verdict": "deny"}]"#,
        );

        let (mut client, handler) = connect_direct(&state, "db.internal:443".to_string()).await;
        let response = read_response(&mut client).await;
        assert!(
            response.starts_with("HTTP/1.1 403 Forbidden by sandbox policy\r\n"),
            "{response}"
        );
        assert!(
            response.contains("CONNECT db.internal:443"),
            "the client is told the target it sent: {response}"
        );
        let _ = handler.await.unwrap();
        assert_eq!(
            refusal_events(&mut rx),
            [host_only_refusal(
                "10.1.2.3:443",
                Some("policy-deny"),
                &test_actor()
            )]
        );
    }

    #[test]
    fn a_dial_the_os_refused_is_a_failed_dial_not_a_policy_refusal() {
        // `connect` can fail with EACCES or EPERM, from an LSM or for a
        // broadcast address; no rule refused it.
        let error = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let (response, refused) = connect_dial_failure_response(None, "x.example:443", &error);
        let response = String::from_utf8(response).unwrap();
        assert_eq!(refused, None, "{response}");
        assert!(
            response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "{response}"
        );
        assert!(
            response.contains("\r\nProxy-Status: sandbox; error=destination_unavailable\r\n"),
            "{response}"
        );
    }

    #[test]
    fn a_connect_dial_that_failed_names_its_proxy_status_error() {
        let failures = [
            (
                std::io::Error::from(std::io::ErrorKind::TimedOut),
                "connection_timeout",
            ),
            (
                std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
                "connection_refused",
            ),
            (
                std::io::Error::other(crate::resolver::ResolveFailed(
                    "resolve x.example: no record".into(),
                )),
                "dns_error",
            ),
            (
                std::io::Error::from(std::io::ErrorKind::HostUnreachable),
                "destination_unavailable",
            ),
        ];
        for (error, expected) in failures {
            let (response, refused) = connect_dial_failure_response(None, "x.example:443", &error);
            let response = String::from_utf8(response).unwrap();
            assert_eq!(refused, None, "{error}: a failure is not a refusal");
            assert!(
                response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
                "{response}"
            );
            assert!(
                response.contains(&format!("\r\nProxy-Status: sandbox; error={expected}\r\n")),
                "{error}: {response}"
            );
        }
    }

    #[tokio::test]
    async fn a_direct_connect_opens_once_the_dial_succeeds() {
        use tokio::io::AsyncReadExt;
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (state, _rx) = test_state_on(TestNetwork::Reaching {
            target: DIRECT_TARGET.parse().unwrap(),
            origin: origin.local_addr().unwrap(),
        });
        tokio::spawn(async move {
            let (mut conn, _) = origin.accept().await.unwrap();
            let mut buf = [0u8; 4];
            conn.read_exact(&mut buf).await.unwrap();
            conn.write_all(&buf).await.unwrap();
        });

        let (mut client, _handler) = connect_direct(&state, DIRECT_TARGET.to_string()).await;
        let mut established = [0u8; 39];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut established))
            .await
            .expect("the tunnel opens")
            .unwrap();
        assert_eq!(&established, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        client.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut echoed))
            .await
            .expect("the origin answers through the tunnel")
            .unwrap();
        assert_eq!(&echoed, b"ping");
    }

    #[tokio::test]
    async fn a_tunnelled_llm_claim_is_given_the_ca_it_needs() {
        // Without one this branch splices the connection, and a spliced
        // connection carries the request to the API the route claims it from.
        let (state, _rx) = test_state();
        install_llm_route(&state, "api.anthropic.com", Transport::Upstream);
        assert!(
            state.ephemeral_ca.get().is_none(),
            "the fixture must start without one"
        );

        // No upstream is configured, so the connection ends there — after the
        // door has decided what this route needs.
        let _ = connect_answer(&state, "api.anthropic.com:443").await;
        assert!(state.ephemeral_ca.get().is_some());
    }

    #[tokio::test]
    async fn a_tunnelled_token_request_is_answered_without_an_upstream() {
        // The proxy holds everything the answer needs, so it answers with no
        // upstream configured and no CA made before the connection.
        use rustls::pki_types::pem::PemObject;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        let (state, _rx) = test_state();
        apply_network_policy(
            &state,
            NetworkPolicy {
                default_verdict: Verdict::Allow,
                default_transport: Transport::Upstream,
                ..Default::default()
            },
        );
        state.token_answers.write().unwrap().insert(
            "login.example.com".into(),
            vec![
                crate::token_answer::TokenAnswer::client_credentials(
                    "some-credential",
                    "/oauth2/token",
                    "client-1",
                    "api.default",
                    "placeholder-token",
                    3600,
                )
                .unwrap(),
            ],
        );
        assert!(state.upstream.lock().await.is_none());
        assert!(state.ephemeral_ca.get().is_none());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let handler_state = state.clone();
        let handler = tokio::spawn(async move {
            handle_connect(
                server,
                "login.example.com:443",
                &test_actor(),
                &handler_state,
            )
            .await
        });

        let mut established = [0u8; 39];
        client.read_exact(&mut established).await.unwrap();
        assert_eq!(&established, b"HTTP/1.1 200 Connection Established\r\n\r\n");

        let mut roots = rustls::RootCertStore::empty();
        let pem = state.ephemeral_ca.get().unwrap().ca_cert_pem();
        for cert in rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(
                rustls::pki_types::ServerName::try_from("login.example.com").unwrap(),
                client,
            )
            .await
            .unwrap();
        tls.write_all(
            b"POST /oauth2/token HTTP/1.1\r\nHost: login.example.com\r\n\
              Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 96\r\n\r\n\
              grant_type=client_credentials&client_id=client-1&client_secret=__lens_cred:x__&scope=api.default",
        )
        .await
        .unwrap();
        let mut response = Vec::new();
        let _ = tls.read_to_end(&mut response).await;
        let response = String::from_utf8(response).unwrap();

        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(response.contains("placeholder-token"), "{response}");
        let _ = handler.await;
    }

    /// Drain everything currently on `rx` and decode as JSON, ignoring any
    /// line that fails to parse (e.g. test fixtures that emit non-JSON).
    fn drain_audit_lines(rx: &mut mpsc::UnboundedReceiver<String>) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        while let Ok(line) = rx.try_recv() {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
                out.push(v);
            }
        }
        out
    }

    #[tokio::test]
    async fn connect_is_denied_by_a_tcp_rule_despite_a_catch_all_http_allow() {
        // Without the tcp check on this door, the catch-all `egress.http` allow
        // that the deny was written to carve into opens an uninspected tunnel
        // straight to the denied destination.
        let (state, _rx) = test_state();
        install_catch_all_allow(&state);
        install_tcp_deny(&state, "10.0.0.0/8:22");

        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let actor = test_actor();
            handle_connect(server, "10.0.0.5:22", &actor, &state_for_handler).await
        });

        let response = read_response(&mut client).await;
        assert_blocked(
            &response,
            BlockReason::PolicyDeny,
            "Blocked by sandbox egress policy: CONNECT 10.0.0.5:22 (reason: policy-deny). \
             This is not a response from 10.0.0.5.",
        );
    }

    #[tokio::test]
    async fn connect_to_a_denied_hostname_needs_no_dns_pin() {
        // On this door the client names the destination, so hostname rules match
        // the name directly — the pinning machinery exists only because the
        // transparent path loses the name.
        let (state, _rx) = test_state();
        install_catch_all_allow(&state);
        install_tcp_deny(&state, "db.internal:5432");

        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let actor = test_actor();
            handle_connect(server, "db.internal:5432", &actor, &state_for_handler).await
        });

        let response = read_response(&mut client).await;
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "hostname tcp deny must be terminal on CONNECT; got {response:?}"
        );
    }

    /// What the plain-HTTP door answers `GET http://api.example.test/v1/x?q=1`.
    async fn plain_http_answer(state: &Arc<ProxyState>) -> String {
        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let headers =
                b"GET http://api.example.test/v1/x?q=1 HTTP/1.1\r\nHost: api.example.test\r\n\r\n"
                    .to_vec();
            handle_http_forward(
                server,
                "api.example.test:80",
                headers,
                &state_for_handler,
                &test_actor(),
            )
            .await
        });
        read_response(&mut client).await
    }

    async fn plain_http_answer_to(state: &Arc<ProxyState>, target: &str) -> String {
        let head = format!("GET http://10.0.0.5{target} HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n");
        let (mut client, server) = socket_pair().await;
        let state = state.clone();
        tokio::spawn(async move {
            handle_http_forward(
                server,
                "10.0.0.5:80",
                head.into_bytes(),
                &state,
                &test_actor(),
            )
            .await
        });
        read_response(&mut client).await
    }

    async fn plain_http_status(state: &Arc<ProxyState>, target: &str) -> String {
        let response = plain_http_answer_to(state, target).await;
        response.lines().next().unwrap_or_default().to_string()
    }

    #[tokio::test]
    async fn http_forward_refuses_an_ambiguous_path_on_a_route_without_rules() {
        let (state, mut rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Allow;

        let response = plain_http_answer_to(&state, "/llm/a%2fb/../../admin").await;

        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert!(
            response.contains("10.0.0.5/llm/a%2fb/../../admin (reason: ambiguous-target)"),
            "{response}"
        );
        let event: serde_json::Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
        assert_eq!(event["metadata"]["reason"], "ambiguous-target");
    }

    #[tokio::test]
    async fn http_forward_refuses_a_path_a_credential_makes_ambiguous() {
        let (state, _rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Allow;
        state.uri_placeholder_injections.write().unwrap().insert(
            "10.0.0.5".into(),
            vec![uri_placeholder("__lens_cred:tok__", "x/../../admin")],
        );

        let status = plain_http_status(&state, "/bot/__lens_cred:tok__/send").await;

        assert!(status.contains("403"), "{status}");
    }

    #[tokio::test]
    async fn http_forward_says_a_deny_is_a_block() {
        let (state, _rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        let response = plain_http_answer(&state).await;
        assert_blocked(
            &response,
            BlockReason::PolicyDeny,
            "Blocked by sandbox egress policy: GET api.example.test/v1/x (reason: policy-deny). \
             This is not a response from api.example.test.",
        );
        assert!(!response.contains("q=1"), "{response}");
    }

    #[tokio::test]
    async fn http_forward_does_not_repeat_a_slash_in_the_query_as_the_path() {
        let (state, _rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let headers =
                b"GET http://api.example.test?token=/secret HTTP/1.1\r\nHost: api.example.test\r\n\r\n"
                    .to_vec();
            handle_http_forward(
                server,
                "api.example.test:80",
                headers,
                &state_for_handler,
                &test_actor(),
            )
            .await
        });
        let response = read_response(&mut client).await;
        assert_blocked(
            &response,
            BlockReason::PolicyDeny,
            "Blocked by sandbox egress policy: GET api.example.test/ (reason: policy-deny). \
             This is not a response from api.example.test.",
        );
        assert!(!response.contains("secret"), "{response}");
    }

    #[tokio::test]
    async fn a_block_names_the_product_the_embedder_set() {
        let (state, _rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        assert!(state.set_block_label("Lens\r\nX-Injected: 1").is_err());
        state.set_block_label("Lens Agents").unwrap();
        assert!(
            state.set_block_label("Other").is_err(),
            "the label is set once"
        );
        let response = plain_http_answer(&state).await;
        assert!(
            response.starts_with("HTTP/1.1 403 Forbidden by Lens Agents sandbox policy\r\n"),
            "{response}"
        );
        assert_eq!(
            crate::blocked::tests::parse(&response).2,
            "Blocked by Lens Agents sandbox egress policy: GET api.example.test/v1/x \
             (reason: policy-deny). This is not a response from api.example.test."
        );
    }

    #[tokio::test]
    async fn http_forward_says_a_caller_the_rule_excludes_is_blocked() {
        let (state, _rx) = test_state();
        state.policy.write().unwrap().routes = vec![crate::routing::RouteRule {
            matcher: crate::routing::RouteMatcher::Domain("api.example.test".to_string()),
            verdict: Verdict::Allow,
            transport: Transport::Direct,
            tls_terminate: false,
            http_rules: Vec::new(),
            scheme: None,
            binaries: Some(vec![std::path::PathBuf::from("/usr/bin/curl")]),
            refusal: None,
            id: None,
        }];
        assert_blocked(
            &plain_http_answer(&state).await,
            BlockReason::BinaryNotAllowed,
            "Blocked by sandbox egress policy: GET api.example.test/v1/x (reason: binary-not-allowed). \
             This is not a response from api.example.test.",
        );
    }

    #[tokio::test]
    async fn http_forward_applies_the_tcp_deny_on_port_80() {
        // `parse_http_forward_target` appends `:80` when the URL carries no
        // port, so this is the shape real absolute-form traffic arrives in —
        // resolving it as CONNECT's 443 would miss every :80 rule.
        let (state, _rx) = test_state();
        install_catch_all_allow(&state);
        install_tcp_deny(&state, "10.0.0.0/8:80");

        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let actor = test_actor();
            let headers = b"GET http://10.0.0.5/ HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n".to_vec();
            handle_http_forward(server, "10.0.0.5:80", headers, &state_for_handler, &actor).await
        });

        let response = read_response(&mut client).await;
        assert_blocked(
            &response,
            BlockReason::PolicyDeny,
            "Blocked by sandbox egress policy: GET 10.0.0.5/ (reason: policy-deny). This is not a response from 10.0.0.5.",
        );
    }

    #[tokio::test]
    async fn transparent_tls_applies_a_hostname_tcp_deny_without_a_pin() {
        // The other doors read the name off the request; this one reads it off
        // the SNI. Binding hostname rules only through a live DNS pin would
        // make a lapsed pin — a long-TTL name, or a pin store the workload
        // filled — the difference between a deny and an MITM'd allow, and the
        // workload picks the door. A deny audits as one wherever it lands.
        assert_eq!(
            transparent_tls_deny_reason(r#"[{"match": "db.internal:443", "verdict": "deny"}]"#)
                .await,
            Some("policy-deny".to_string())
        );
    }

    #[tokio::test]
    async fn transparent_tls_refuses_even_a_tcp_allow_it_cannot_splice() {
        // The ClientHello is spent by the time the SNI is readable, so an allow
        // has no raw splice left to grant. MITM-ing it instead would inspect
        // exactly the traffic the rule opted out of inspecting; the audit says
        // what the connection actually lost.
        assert_eq!(
            transparent_tls_deny_reason(r#"[{"match": "db.internal:443", "verdict": "allow"}]"#)
                .await,
            Some("egress-tcp-unpinned".to_string())
        );
    }

    /// Drive `handle_transparent_tls` with SNI `db.internal` against a tcp
    /// table that claims the name but not the address, and report the audited
    /// deny reason. The catch-all http allow is what the refusal has to beat:
    /// without the SNI check the handler MITMs the connection instead.
    async fn transparent_tls_deny_reason(tcp_rules: &str) -> Option<String> {
        let (state, mut rx) = test_state();
        install_catch_all_allow(&state);
        install_tcp_rules(&state, tcp_rules);
        // No `pin_dns_answers`: the address is unknown to the tcp table, so the
        // pre-classification check in `handle_transparent_connection` passes.
        assert!(
            tcp_egress_verdict(&state, "203.0.113.9", 443, None).is_none(),
            "the address alone must not match, or the test proves nothing"
        );

        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let stream = TcpStream::connect(addr).await.unwrap();
            let config = rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let name = rustls::pki_types::ServerName::try_from("db.internal").unwrap();
            // The handler closes on us; we only need the ClientHello on the wire.
            let _ = connector.connect(name, stream).await;
        });

        let (server, peer) = listener.accept().await.unwrap();
        let actor = crate::peer_process::ActorContext::resolve(peer);
        let orig_dst: SocketAddr = "203.0.113.9:443".parse().unwrap();
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            handle_transparent_tls(server, orig_dst, actor, &state),
        )
        .await
        .expect("handler must not park on an upstream dial");

        let reason = drain_audit(&mut rx)
            .iter()
            .find_map(|e| e["metadata"]["reason"].as_str().map(str::to_string));
        // A refusal closes the socket and returns. Reaching the MITM pipeline
        // instead is the regression this test exists for, and it surfaces here:
        // the client trusts no CA, so the ephemeral cert draws an alert.
        outcome.expect("the connection must be refused, not intercepted");
        reason
    }

    #[tokio::test]
    async fn a_pinned_hostname_ask_names_the_host_in_the_dialog() {
        // The transparent door has only SO_ORIGINAL_DST, but the rule bound
        // through a DNS pin, so the name is known. Ask about the name the
        // policy author wrote, not the address it happened to resolve to —
        // and record that name, since the set it lands in is keyed by QNAME.
        let (state, mut rx) = test_state();
        install_tcp_rules(
            &state,
            r#"[{"match": "db.internal:5432", "verdict": "ask"}]"#,
        );
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        pin_dns_answers(&state, &[ip], "db.internal", 300, 0);

        // Straight from the table, exactly as the transparent door gets it.
        let decision = tcp_egress_verdict_for_hostport(&state, "203.0.113.9:5432", 0, None)
            .expect("the pinned hostname rule must claim this address");

        let (_client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let actor = test_actor();
            handle_raw_passthrough(
                server,
                "203.0.113.9:5432".parse().unwrap(),
                &decision,
                &state_for_handler,
                &actor,
            )
            .await
        });

        let pending = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("a dialog must be raised")
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&pending).unwrap();
        assert_eq!(parsed["host"], "db.internal");
        assert_eq!(parsed["action"], "CONNECT db.internal:5432");
        // A raw splice is opaque: nothing about it will be inspected, logged
        // per-request, or credential-injected. The dialog must say so.
        assert_eq!(parsed["treatment"], "raw");

        // An approval is recorded under that same name. The DNS stub compares
        // this set against QNAMEs, so an address here would never match.
        let id = parsed["id"].as_str().unwrap().to_string();
        assert!(crate::gate::resolve_pending(
            &state,
            &id,
            crate::protocol::Decision::AllowOnce,
        ));
        let resolved = tokio::time::timeout(Duration::from_secs(2), async {
            while !state
                .gate_resolved_hosts
                .read()
                .unwrap()
                .contains("db.internal")
            {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(resolved.is_ok(), "the approved name must be recorded");
    }

    /// Every audit event queued so far, parsed. Assertions read better against
    /// the whole batch than against a positional `try_recv` chain.
    fn drain_audit(rx: &mut mpsc::UnboundedReceiver<String>) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            out.push(serde_json::from_str(&msg).unwrap());
        }
        out
    }

    /// Drive `handle_raw_passthrough` to completion, answering its dialog with
    /// `answer` once the prompt appears. `before_answer` runs while the prompt
    /// is still open, which is where a policy reload lands.
    async fn raw_passthrough_answering(
        state: &Arc<ProxyState>,
        rx: &mut mpsc::UnboundedReceiver<String>,
        dst: SocketAddr,
        answer: crate::protocol::Decision,
        before_answer: impl FnOnce(),
    ) {
        let decision = tcp_egress_verdict(state, &dst.ip().to_string(), dst.port(), None)
            .expect("the rule under test must claim this address");
        let (_client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            let actor = test_actor();
            handle_raw_passthrough(server, dst, &decision, &state_for_handler, &actor).await
        });

        let prompt = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("a dialog must be raised")
            .unwrap();
        let id = serde_json::from_str::<serde_json::Value>(&prompt).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        before_answer();
        assert!(crate::gate::resolve_pending(state, &id, answer));

        // A handler that gets past policy parks on the dial — for an approval
        // that *is* the success case, so completion is not required. Every audit
        // the callers assert on is emitted before any dial is attempted.
        let _ = tokio::time::timeout(Duration::from_millis(500), handler).await;
    }

    #[tokio::test]
    async fn a_policy_reload_during_the_dialog_refuses_the_approved_splice() {
        // The gate parks the connection for up to DECISION_TIMEOUT and a policy
        // can land in that window. The proxy doors re-read the table at their
        // dial; this door resolves nothing, so it has to re-read explicitly.
        // Otherwise an approval outlives the rule that prompted it — and the
        // workload, which picks its own door, would pick this one.
        let (state, mut rx) = test_state();
        install_tcp_rules(
            &state,
            r#"[{"match": "203.0.113.0/24:5432", "verdict": "ask"}]"#,
        );

        raw_passthrough_answering(
            &state,
            &mut rx,
            "203.0.113.9:5432".parse().unwrap(),
            crate::protocol::Decision::AllowAlways,
            // The operator revokes the rule while the prompt is still on screen.
            || {
                reload_tcp_rules(
                    &state,
                    r#"[{"match": "203.0.113.0/24:5432", "verdict": "deny"}]"#,
                )
            },
        )
        .await;

        let events = drain_audit(&mut rx);
        assert!(
            events
                .iter()
                .any(|e| e["metadata"]["reason"] == "policy-changed"),
            "the revoked rule must refuse the approved splice; got {events:#?}"
        );
        assert!(
            !events.iter().any(|e| e["result"] == "success"),
            "nothing may splice under a rule that no longer exists; got {events:#?}"
        );
    }

    #[tokio::test]
    async fn a_rule_deleted_during_the_dialog_refuses_on_the_proxy_door_too() {
        // The transparent door refuses this. The workload picks its door, so
        // the CONNECT door must not be the softer one — its dial guard asks
        // about the resolved address, and a table that no longer claims that
        // address reads as "not my business" rather than "the grant is gone".
        let (state, mut rx) = test_state();
        install_tcp_rules(
            &state,
            r#"[{"match": "203.0.113.0/24:5432", "verdict": "ask"}]"#,
        );
        let decision = tcp_egress_verdict_for_hostport(&state, "203.0.113.9:5432", 443, None)
            .expect("the cidr rule must claim this address");

        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let actor = test_actor();
            connect_raw_passthrough(
                server,
                "203.0.113.9:5432",
                &decision,
                &state_for_handler,
                &actor,
            )
            .await
        });

        let prompt = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("a dialog must be raised")
            .unwrap();
        let id = serde_json::from_str::<serde_json::Value>(&prompt).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        reload_tcp_rules(&state, "[]");
        assert!(crate::gate::resolve_pending(
            &state,
            &id,
            crate::protocol::Decision::AllowAlways
        ));

        let response = read_response(&mut client).await;
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "a deleted rule must refuse before the dial; got {response:?}"
        );
    }

    #[tokio::test]
    async fn a_rule_deleted_during_the_dialog_refuses_the_approved_splice() {
        // Revoking by deletion is the ordinary way to withdraw a grant, and it
        // must land as hard as swapping in a deny. Silence from the new table is
        // not consent: the rule that justified splicing this raw is gone.
        let (state, mut rx) = test_state();
        install_tcp_rules(
            &state,
            r#"[{"match": "203.0.113.0/24:5432", "verdict": "ask"}]"#,
        );

        raw_passthrough_answering(
            &state,
            &mut rx,
            "203.0.113.9:5432".parse().unwrap(),
            crate::protocol::Decision::AllowAlways,
            || reload_tcp_rules(&state, "[]"),
        )
        .await;

        let events = drain_audit(&mut rx);
        assert!(
            events
                .iter()
                .any(|e| e["metadata"]["reason"] == "policy-changed"),
            "a deleted rule must refuse the approved splice; got {events:#?}"
        );
        assert!(
            !events.iter().any(|e| e["result"] == "success"),
            "nothing may splice once the rule is gone; got {events:#?}"
        );
    }

    #[tokio::test]
    async fn the_rule_an_approval_writes_does_not_void_that_approval() {
        // "Always allow" is answered by writing the rule, which reloads the
        // policy and advances the generation — so a bare generation check refuses
        // the very request that raised the card, and remembering a decision reads
        // as denying it. The held connection must complete, not just a redial.
        let (state, mut rx) = test_state();
        install_tcp_rules(
            &state,
            r#"[{"match": "203.0.113.0/24:5432", "verdict": "ask"}]"#,
        );

        raw_passthrough_answering(
            &state,
            &mut rx,
            "203.0.113.9:5432".parse().unwrap(),
            crate::protocol::Decision::AllowAlways,
            // The approval lands as a rule ahead of the ask that raised it.
            || {
                reload_tcp_rules(
                    &state,
                    r#"[
                        {"match": "203.0.113.9:5432", "verdict": "allow"},
                        {"match": "203.0.113.0/24:5432", "verdict": "ask"}
                    ]"#,
                )
            },
        )
        .await;

        let events = drain_audit(&mut rx);
        assert!(
            !events
                .iter()
                .any(|e| e["metadata"]["reason"] == "policy-changed"),
            "the approval's own rule must not read as a revocation; got {events:#?}"
        );
    }

    #[tokio::test]
    async fn the_rule_an_approval_writes_does_not_void_it_for_an_ipv6_destination() {
        // The re-read has to reach the table as an address, and an IPv6 door
        // target is bracketed — split naively it arrives as a hostname that no
        // address rule can match, so every v6 approval would refuse itself.
        let (state, mut rx) = test_state();
        install_tcp_rules(
            &state,
            r#"[{"match": "[2001:db8::/32]:5432", "verdict": "ask"}]"#,
        );

        raw_passthrough_answering(
            &state,
            &mut rx,
            "[2001:db8::1]:5432".parse().unwrap(),
            crate::protocol::Decision::AllowAlways,
            || {
                reload_tcp_rules(
                    &state,
                    r#"[
                        {"match": "[2001:db8::1]:5432", "verdict": "allow"},
                        {"match": "[2001:db8::/32]:5432", "verdict": "ask"}
                    ]"#,
                )
            },
        )
        .await;

        let events = drain_audit(&mut rx);
        assert!(
            !events
                .iter()
                .any(|e| e["metadata"]["reason"] == "policy-changed"),
            "a v6 approval's own rule must not read as a revocation; got {events:#?}"
        );
    }

    #[tokio::test]
    async fn a_narrowing_reload_still_refuses_the_approved_splice() {
        // The re-check admits only what the fresh table allows: a reload that
        // keeps the destination claimed but narrows the grant to another caller
        // leaves this connection unauthorized, so consent stays void.
        let (state, mut rx) = test_state();
        install_tcp_rules(
            &state,
            r#"[{"match": "203.0.113.0/24:5432", "verdict": "ask"}]"#,
        );

        raw_passthrough_answering(
            &state,
            &mut rx,
            "203.0.113.9:5432".parse().unwrap(),
            crate::protocol::Decision::AllowAlways,
            || {
                reload_tcp_rules(
                    &state,
                    r#"[{"match": "203.0.113.9:5432", "verdict": "allow",
                          "binaries": ["/usr/bin/psql"]}]"#,
                )
            },
        )
        .await;

        let events = drain_audit(&mut rx);
        assert!(
            events
                .iter()
                .any(|e| e["metadata"]["reason"] == "policy-changed"),
            "a grant that no longer covers this caller must refuse; got {events:#?}"
        );
    }

    #[tokio::test]
    async fn the_card_for_an_unclassified_connection_names_the_address_and_port() {
        // Postgres and SSH are not HTTP, so the classifier reports neither TLS nor
        // HTTP and no `egress.http` rule can apply. Dropping the connection left
        // the developer with no way to allow it but to hand-write a rule; the
        // question is raised on its own now, and an approval writes the
        // destination it was shown — which a raw rule needs a port for.
        let (state, mut rx) = test_state();
        let dst: SocketAddr = "203.0.113.7:4444".parse().unwrap();
        let decision = unclassified_splice_decision(&state, dst).expect("the default asks");
        assert_eq!(decision.verdict, Verdict::Ask);

        let (_client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            handle_raw_passthrough(server, dst, &decision, &state_for_handler, &test_actor()).await
        });

        let pending = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("a dialog must be raised")
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&pending).unwrap();
        assert_eq!(parsed["action"], "CONNECT 203.0.113.7:4444");
        assert_eq!(parsed["host"], "203.0.113.7");
        assert_eq!(parsed["treatment"], "raw");
        assert_eq!(parsed["reason"], "unknown-protocol");
    }

    #[test]
    fn dns_over_tcp_is_dropped_rather_than_offered_as_a_splice() {
        // The stub filters every lookup because a QNAME carries data out whether
        // or not a connection to that name is permitted — and it is UDP-only, so
        // DNS over TCP is blocked by this branch dropping it. A card here would
        // offer to reopen that channel, and no wording on it could convey what
        // approving means.
        let (state, _rx) = test_state();
        for dst in ["192.168.64.1:53", "1.1.1.1:53", "[2001:db8::1]:53"] {
            assert!(
                unclassified_splice_decision(&state, dst.parse().unwrap()).is_none(),
                "{dst} must be dropped, not asked about"
            );
        }
        // The neighbouring port is ordinary traffic and still asks.
        assert!(unclassified_splice_decision(&state, "192.168.64.1:54".parse().unwrap()).is_some());
    }

    #[test]
    fn a_deny_default_drops_an_unclassified_connection_rather_than_asking() {
        // `defaultVerdict: deny` is an answer already given — block what no rule
        // names, and do not ask. Raising a card would overrule it and prompt the
        // one operator who said they never wanted prompting.
        let (state, _rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        assert!(
            unclassified_splice_decision(&state, "203.0.113.7:4444".parse().unwrap()).is_none()
        );
    }

    #[test]
    fn every_other_default_asks_about_an_unclassified_connection() {
        // `allow` asks too: a default is not consent to splice a connection
        // nothing can inspect, and this door dropped it until now — so the answer
        // moves from dropped to a question, never straight to spliced.
        for default in [Verdict::Ask, Verdict::Allow] {
            let (state, _rx) = test_state();
            state.policy.write().unwrap().default_verdict = default;
            let decision =
                unclassified_splice_decision(&state, "203.0.113.7:4444".parse().unwrap())
                    .unwrap_or_else(|| panic!("{default:?} must raise a question"));
            assert_eq!(decision.verdict, Verdict::Ask);
        }
    }

    #[tokio::test]
    async fn the_destination_floor_beats_the_card_for_an_unclassified_connection() {
        // Asking about an undeclared destination is only safe while the hard floor
        // runs first: a metadata or link-local address reaches the host itself
        // past the cage, so it must never be offered to a human to approve.
        let (state, mut rx) = test_state();
        let dst: SocketAddr = "169.254.169.254:80".parse().unwrap();
        let decision = unclassified_splice_decision(&state, dst).expect("the default asks");

        let (_client, server) = socket_pair().await;
        handle_raw_passthrough(server, dst, &decision, &state, &test_actor())
            .await
            .unwrap();

        let events = drain_audit(&mut rx);
        assert!(
            events
                .iter()
                .any(|e| e["metadata"]["reason"] == "instance-metadata"),
            "the floor must refuse it; got {events:#?}"
        );
        assert!(
            !events.iter().any(|e| e["type"] == "request_pending"),
            "no dialog may be raised for a blocked destination; got {events:#?}"
        );
    }

    #[tokio::test]
    async fn an_approved_ask_still_splices_when_the_policy_has_not_moved() {
        // The rule stays `ask` after the click — an approval is not written back
        // into the table. A re-check that simply re-asks the table would refuse
        // every connection the developer just allowed.
        let (state, mut rx) = test_state();
        install_tcp_rules(
            &state,
            r#"[{"match": "203.0.113.0/24:5432", "verdict": "ask"}]"#,
        );

        raw_passthrough_answering(
            &state,
            &mut rx,
            "203.0.113.9:5432".parse().unwrap(),
            crate::protocol::Decision::AllowAlways,
            || {},
        )
        .await;

        let events = drain_audit(&mut rx);
        assert!(
            !events
                .iter()
                .any(|e| e["metadata"]["reason"] == "policy-deny"),
            "an approval under an unchanged policy must be honored; got {events:#?}"
        );
    }

    #[tokio::test]
    async fn a_gate_denied_raw_connection_audits_the_address_it_was_reaching() {
        // The dialog names the pinned hostname, because that is the rule the
        // author wrote. The trail must still name the address: several names can
        // pin to one address and `matching_name` takes the first, so the name
        // alone attributes a denied attempt to an arbitrary one of them.
        let (state, mut rx) = test_state();
        install_tcp_rules(
            &state,
            r#"[{"match": "db.internal:5432", "verdict": "ask"}]"#,
        );
        pin_dns_answers(
            &state,
            &["203.0.113.9".parse().unwrap()],
            "db.internal",
            300,
            0,
        );

        raw_passthrough_answering(
            &state,
            &mut rx,
            "203.0.113.9:5432".parse().unwrap(),
            crate::protocol::Decision::DenyOnce,
            || {},
        )
        .await;

        let events = drain_audit(&mut rx);
        assert!(
            events
                .iter()
                .any(|e| e["action"] == "CONNECT db.internal:5432"
                    && e["metadata"]["reason"] == "user-denied-once"),
            "the gate event must stay correlated with the prompt; got {events:#?}"
        );
        assert!(
            events
                .iter()
                .any(|e| e["action"] == "CONNECT 203.0.113.9:5432" && e["result"] == "failure"),
            "the denied attempt must record the address; got {events:#?}"
        );
    }

    #[test]
    fn a_cidr_rule_names_no_host_even_when_the_address_is_pinned() {
        // The dialog must fall back to the address. Surfacing the pin here
        // "for consistency" would ask about — and then record as approved — a
        // name the policy author never wrote a rule about.
        let (state, _rx) = test_state();
        install_tcp_rules(
            &state,
            r#"[{"match": "203.0.113.0/24:5432", "verdict": "ask"}]"#,
        );
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        pin_dns_answers(&state, &[ip], "db.internal", 300, 0);

        let decision = tcp_egress_verdict_for_hostport(&state, "203.0.113.9:5432", 0, None)
            .expect("the cidr rule must claim this address");
        assert_eq!(decision.verdict, Verdict::Ask);
        assert_eq!(decision.matched_target, None);
    }

    #[test]
    fn the_raw_forward_head_forces_one_request_per_connection() {
        let header = "GET http://api.example.com/x HTTP/1.1\r\n\
                      Host: api.example.com\r\n\
                      Proxy-Authorization: Basic c2VjcmV0\r\n\
                      Connection: keep-alive\r\n";

        let raw =
            rewrite_http_forward_request(header, "/x", "api.example.com:80", Reuse::OneRequestOnly);
        assert!(raw.contains("Connection: close"), "got {raw:?}");
        assert!(!raw.to_lowercase().contains("keep-alive"), "got {raw:?}");
        assert!(
            !raw.to_lowercase().contains("proxy-authorization"),
            "the strip must not be undone by a reused connection; got {raw:?}"
        );

        // The inspected path judges every request on the connection, so reuse
        // stays the client's call there.
        let inspected =
            rewrite_http_forward_request(header, "/x", "api.example.com:80", Reuse::AsClientSent);
        assert!(
            inspected.contains("Connection: keep-alive"),
            "got {inspected:?}"
        );
    }

    #[tokio::test]
    async fn a_tcp_allow_splices_raw_on_the_http_forward_door() {
        // Same pre-filter rule as the CONNECT door. The destination is
        // unresolvable, so 502 (the splice tried to dial) distinguishes the raw
        // path from the l7 default deny, which would answer 403 without dialing.
        let (state, _rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        install_tcp_rules(
            &state,
            r#"[{"match": "nonexistent.invalid:80", "verdict": "allow"}]"#,
        );

        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let actor = test_actor();
            let headers =
                b"GET http://nonexistent.invalid/ HTTP/1.1\r\nHost: nonexistent.invalid\r\n\r\n"
                    .to_vec();
            handle_http_forward(
                server,
                "nonexistent.invalid:80",
                headers,
                &state_for_handler,
                &actor,
            )
            .await
        });

        let response = read_response(&mut client).await;
        assert!(
            response.starts_with("HTTP/1.1 502"),
            "a tcp allow must take the raw path, not the l7 table; got {response:?}"
        );
    }

    #[tokio::test]
    async fn connect_to_a_pinned_ip_still_hits_the_hostname_tcp_deny() {
        // A port-scoped deny alongside an allow on another port: the name still
        // resolves (the :443 allow survives the DNS gate) and pins its IP. The
        // transparent door then catches a :5432 connect through that pin, so the
        // proxy door must too — otherwise the workload just resolves the name
        // and reconnects to the bare IP.
        let (state, _rx) = test_state();
        install_catch_all_allow(&state);
        install_tcp_rules(
            &state,
            r#"[{"match": "db.internal:5432", "verdict": "deny"},
                {"match": "db.internal:443",  "verdict": "allow"}]"#,
        );
        let ip: IpAddr = "203.0.113.80".parse().unwrap();
        pin_dns_answers(&state, &[ip], "db.internal", 300, 0);

        // The transparent door already refuses it.
        assert_eq!(
            tcp_verdict(&state, "203.0.113.80:5432", None),
            Some(Verdict::Deny)
        );

        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let actor = test_actor();
            handle_connect(server, "203.0.113.80:5432", &actor, &state_for_handler).await
        });

        let response = read_response(&mut client).await;
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "a pinned name's deny must bind on the proxy door too; got {response:?}"
        );
    }

    #[tokio::test]
    async fn connect_to_a_mapped_pinned_ip_still_hits_the_hostname_tcp_deny() {
        // Pins are keyed by the A record's IPv4 address, so the mapped spelling
        // of the same host must canonicalize before the lookup or the pins come
        // back empty and the hostname deny is evaded by spelling alone.
        let (state, _rx) = test_state();
        install_catch_all_allow(&state);
        install_tcp_rules(
            &state,
            r#"[{"match": "db.internal:5432", "verdict": "deny"},
                {"match": "db.internal:443",  "verdict": "allow"}]"#,
        );
        let ip: IpAddr = "203.0.113.80".parse().unwrap();
        pin_dns_answers(&state, &[ip], "db.internal", 300, 0);

        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let actor = test_actor();
            handle_connect(
                server,
                "[::ffff:203.0.113.80]:5432",
                &actor,
                &state_for_handler,
            )
            .await
        });

        let response = read_response(&mut client).await;
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "the mapped spelling must reach the same pins; got {response:?}"
        );
    }

    #[tokio::test]
    async fn a_tcp_allow_splices_raw_on_the_proxy_door() {
        // The tcp table is the pre-filter: what it claims, it governs. A default
        // deny in the l7 table is not consulted for a destination a tcp allow
        // already claimed, exactly as on the transparent door.
        //
        // The destination is unresolvable, so the splice reports 502 rather than
        // opening. That is the assertion: the l7 default deny would have answered
        // 403 without ever dialing.
        let (state, _rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        install_tcp_rules(
            &state,
            r#"[{"match": "nonexistent.invalid:22", "verdict": "allow"}]"#,
        );

        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let actor = test_actor();
            handle_connect(server, "nonexistent.invalid:22", &actor, &state_for_handler).await
        });

        let response = read_response(&mut client).await;
        assert!(
            response.starts_with("HTTP/1.1 502"),
            "a tcp allow must take the raw path, not the l7 table; got {response:?}"
        );
    }

    #[tokio::test]
    async fn a_tcp_ask_gates_before_splicing_on_the_proxy_door() {
        // `ask` reaches the developer on this door too; a refusal is a 403, not
        // a fall-through to the l7 table.
        let (state, mut rx) = test_state();
        install_catch_all_allow(&state);
        install_tcp_rules(&state, r#"[{"match": "10.0.0.0/8:22", "verdict": "ask"}]"#);

        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            let actor = test_actor();
            handle_connect(server, "10.0.0.5:22", &actor, &state_for_handler).await
        });

        let pending = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("request_pending arrived")
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&pending).unwrap();
        assert_eq!(parsed["type"], "request_pending");
        let id = parsed["id"].as_str().unwrap().to_string();
        assert!(crate::gate::resolve_pending(
            &state,
            &id,
            crate::protocol::Decision::DenyOnce,
        ));

        let response = read_response(&mut client).await;
        let _ = handler.await;
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "a refused gate must deny the splice; got {response:?}"
        );
    }

    #[tokio::test]
    async fn an_approved_ask_still_splices_on_the_proxy_door() {
        // The allow side of the test above. An approval is not written back into
        // the table, so the rule is still `ask` when the dial re-reads it — a
        // guard that simply refuses every `ask` refuses every connection the
        // developer just allowed, and `ask` becomes unusable on this door.
        let (state, mut rx) = test_state();
        install_catch_all_allow(&state);
        install_tcp_rules(
            &state,
            r#"[{"match": "203.0.113.0/24:5432", "verdict": "ask"}]"#,
        );

        let (_client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            let actor = test_actor();
            handle_connect(server, "203.0.113.9:5432", &actor, &state_for_handler).await
        });

        let pending = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("request_pending arrived")
            .unwrap();
        let id = serde_json::from_str::<serde_json::Value>(&pending).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(crate::gate::resolve_pending(
            &state,
            &id,
            crate::protocol::Decision::AllowAlways,
        ));

        // Reaching the dial is the whole assertion, and what TEST-NET-3 does
        // with a SYN is the platform's business — refused on one, swallowed on
        // the next. So a handler still parked in `connect` has already made the
        // point; only the guard's own refusal fails, and it names itself.
        let outcome = match tokio::time::timeout(Duration::from_secs(2), handler).await {
            Ok(joined) => format!("{:?}", joined.expect("handler must not panic")),
            Err(_) => String::new(),
        };
        assert!(
            !outcome.contains("denied by policy"),
            "the approved ask must reach the dial, not be refused by it; got {outcome}"
        );
    }

    #[tokio::test]
    async fn an_allow_carries_no_developer_answer_into_the_dial() {
        // The dial guard relaxes only for an `ask`, because that is the one
        // verdict a developer actually answered. An `allow` answered nothing,
        // so a CIDR `ask` waiting on the resolved address is still unseen and
        // must refuse — treating every raw door as "gated" would reopen exactly
        // that hole. The `ask` half is
        // `an_approved_ask_still_splices_on_the_proxy_door`, which needs a
        // live gate.
        let (state, _rx) = test_state();
        let at = |verdict| RawDecision {
            verdict,
            matched_target: None,
            generation: state.policy.read().unwrap().generation,
            reason: "policy-ambiguous",
            caller_scoped: false,
        };
        let actor = test_actor();
        assert_eq!(
            raw_verdict_admits(&state, "10.0.0.5:5432", &at(Verdict::Allow), &actor).await,
            Ok(Gated::NotAsked)
        );
        assert_eq!(
            raw_verdict_admits(&state, "10.0.0.5:5432", &at(Verdict::Deny), &actor).await,
            Err(crate::blocked::BlockReason::PolicyDeny)
        );
    }

    #[tokio::test]
    async fn connect_egress_under_policy_refuses_a_post_resolution_ask() {
        // No gate can run inside the dial, and admitting would let this door
        // skip a decision the transparent door asks a human for — the workload
        // chooses the door, so the permissive answer must not be reachable.
        let (state, _rx) = test_state();
        install_tcp_rules(
            &state,
            r#"[{"match": "10.0.0.0/8:5432", "verdict": "ask"}]"#,
        );
        let dial =
            connect_egress_under_policy(&state, "10.0.0.5:5432", 5432, None, Gated::NotAsked);
        let err = tokio::time::timeout(Duration::from_secs(2), dial)
            .await
            .expect("policy must refuse before dialing")
            .expect_err("an ask that cannot be gated must not admit");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn connect_egress_under_policy_applies_an_ipv6_cidr_deny() {
        // The post-resolution re-check has to survive the round trip through an
        // `ip:port` string, which for IPv6 only parses back when bracketed.
        let (state, _rx) = test_state();
        install_tcp_rules(
            &state,
            r#"[{"match": "[2001:db8::/32]:443", "verdict": "deny"}]"#,
        );
        let dial =
            connect_egress_under_policy(&state, "[2001:db8::1]:443", 443, None, Gated::NotAsked);
        let err = tokio::time::timeout(Duration::from_secs(2), dial)
            .await
            .expect("policy must refuse before dialing")
            .expect_err("the v6 CIDR deny must apply");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn connect_fails_closed_when_a_binary_scoped_rule_excludes_the_caller() {
        // The same fail-closed rule `tcp_egress_verdict` applies must hold on
        // the door the workload is actually pointed at by HTTPS_PROXY.
        let (state, _rx) = test_state();
        install_catch_all_allow(&state);
        install_tcp_rules(
            &state,
            r#"[{"match": "10.0.0.0/8:22", "verdict": "deny",
                 "binaries": ["/usr/bin/curl"]}]"#,
        );

        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            // `test_actor` resolves no process off a Linux guest, so this is the
            // unresolvable-caller case.
            let actor = test_actor();
            handle_connect(server, "10.0.0.5:22", &actor, &state_for_handler).await
        });

        let response = read_response(&mut client).await;
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "a binary-excluded caller must not fall through to the l7 allow; got {response:?}"
        );
    }

    #[tokio::test]
    async fn connect_reaches_the_l7_table_when_no_tcp_rule_claims_the_destination() {
        // The tcp rule covers a different host, so it claims nothing here and
        // the l7 table governs in full — an `ask` route still suspends.
        let (state, mut rx) = test_state();
        install_ask_route(&state, "evil.example.com");
        install_tcp_deny(&state, "10.0.0.0/8:22");

        let (_client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let actor = test_actor();
            handle_connect(server, "evil.example.com:443", &actor, &state_for_handler).await
        });

        let pending = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("the L7 ask path must still run")
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&pending).unwrap();
        assert_eq!(parsed["type"], "request_pending");
    }

    /// Read the `200` a refused `CONNECT` opens its tunnel with, complete the TLS
    /// handshake trusting the sandbox CA, send `GET /v1/foo?secret=1`, and return
    /// what comes back.
    async fn request_in_refused_tunnel(
        state: &Arc<ProxyState>,
        client: TcpStream,
        host: &str,
    ) -> String {
        let head = format!("GET /v1/foo?secret=1 HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let response = send_in_refused_tunnel(state, client, host, &head).await;
        assert!(!response.contains("secret"), "{response}");
        response
    }

    /// Read the `200` a refused `CONNECT` opens its tunnel with, complete the TLS
    /// handshake trusting the sandbox CA, send `head`, and return what comes back.
    async fn send_in_refused_tunnel(
        state: &Arc<ProxyState>,
        mut client: TcpStream,
        host: &str,
        head: &str,
    ) -> String {
        use tokio::io::AsyncReadExt;
        read_established(&mut client).await;
        let mut tls = sandbox_tls_client(state, client, host).await;
        tls.write_all(head.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        let _ = tls.read_to_end(&mut response).await;
        String::from_utf8(response).unwrap()
    }

    /// Read the `200` a refused `CONNECT` opens its tunnel with.
    async fn read_established(client: &mut TcpStream) {
        use tokio::io::AsyncReadExt;
        let mut established = [0u8; 39];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut established))
            .await
            .expect("the tunnel opens")
            .unwrap();
        assert_eq!(&established, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    }

    /// A TLS client to `host` that trusts the sandbox CA and nothing else.
    async fn sandbox_tls_client(
        state: &Arc<ProxyState>,
        stream: TcpStream,
        host: &str,
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        use rustls::pki_types::pem::PemObject;
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        let mut roots = rustls::RootCertStore::empty();
        let pem = state.ephemeral_ca.get().unwrap().ca_cert_pem();
        for cert in rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(
                rustls::pki_types::ServerName::try_from(host.to_string()).unwrap(),
                stream,
            )
            .await
            .expect("the refusal is served under the sandbox CA")
    }

    #[tokio::test]
    async fn a_refused_connect_is_answered_inside_the_tunnel() {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        // Default deny and no upstream configured: the tunnel must be answered
        // without dialling anything.
        let (state, _rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        let (client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            handle_connect(
                server,
                "api.example.test:443",
                &test_actor(),
                &state_for_handler,
            )
            .await
        });
        let response = request_in_refused_tunnel(&state, client, "api.example.test").await;
        assert_blocked(
            &response,
            BlockReason::PolicyDeny,
            "Blocked by sandbox egress policy: GET api.example.test/v1/foo (reason: policy-deny). \
             This is not a response from api.example.test.",
        );
        handler.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_connect_from_a_caller_the_rule_excludes_is_answered_inside_the_tunnel() {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        let (state, _rx) = test_state();
        state.policy.write().unwrap().routes = vec![crate::routing::RouteRule {
            matcher: crate::routing::RouteMatcher::Domain("api.example.test".to_string()),
            verdict: Verdict::Allow,
            transport: Transport::Direct,
            tls_terminate: false,
            http_rules: Vec::new(),
            scheme: None,
            binaries: Some(vec![std::path::PathBuf::from("/usr/bin/curl")]),
            refusal: None,
            id: None,
        }];
        let (client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            handle_connect(
                server,
                "api.example.test:443",
                &test_actor(),
                &state_for_handler,
            )
            .await
        });
        assert_blocked(
            &request_in_refused_tunnel(&state, client, "api.example.test").await,
            BlockReason::BinaryNotAllowed,
            "Blocked by sandbox egress policy: GET api.example.test/v1/foo (reason: binary-not-allowed). \
             This is not a response from api.example.test.",
        );
    }

    #[tokio::test]
    async fn a_refused_connect_no_certificate_can_be_made_for_is_told_on_the_connect() {
        let (state, _rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            handle_connect(
                server,
                "bücher.example:443",
                &test_actor(),
                &state_for_handler,
            )
            .await
        });
        let response = read_response(&mut client).await;
        assert_eq!(
            crate::blocked::tests::parse(&response).1,
            Some("policy-deny"),
            "{response}"
        );
        assert!(
            response.contains("CONNECT b?cher.example:443"),
            "{response}"
        );
        handler.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_refused_tunnel_that_does_not_speak_tls_is_closed() {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        let (state, _rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            handle_connect(
                server,
                "api.example.test:22",
                &test_actor(),
                &state_for_handler,
            )
            .await
        });
        use tokio::io::AsyncReadExt;
        let mut established = [0u8; 39];
        client.read_exact(&mut established).await.unwrap();
        assert_eq!(&established, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        client.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.unwrap();
        // Closed with the client's bytes unread, which may reach it as a reset.
        let mut rest = [0u8; 64];
        let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut rest))
            .await
            .expect("the tunnel is closed");
        assert!(
            !matches!(read, Ok(n) if n > 0),
            "nothing more is said: {read:?}"
        );
    }

    /// What a transparent TLS connection to `api.example.test` is answered with.
    async fn transparent_tls_answer(state: &Arc<ProxyState>) -> String {
        let response = transparent_tls_answer_to(
            state,
            "GET /v1/foo?secret=1 HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
        )
        .await;
        assert!(!response.contains("secret"), "{response}");
        response
    }

    /// What a transparent TLS connection to `api.example.test` that sends
    /// `head` is answered with, once the handler is done.
    async fn transparent_tls_answer_to(state: &Arc<ProxyState>, head: &'static str) -> String {
        let (response, handled) = transparent_tls_sending(state, head).await;
        handled.unwrap();
        response
    }

    /// Send `head` in a transparent TLS connection to `api.example.test`: the
    /// answer, and what the handler returned.
    async fn transparent_tls_sending(
        state: &Arc<ProxyState>,
        head: &'static str,
    ) -> (String, Result<(), Box<dyn std::error::Error + Send + Sync>>) {
        let (stream, handler) = transparent_tls_connection(state).await;
        let client_state = state.clone();
        let client = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut tls = sandbox_tls_client(&client_state, stream, "api.example.test").await;
            tls.write_all(head.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            let _ = tls.read_to_end(&mut response).await;
            String::from_utf8(response).unwrap()
        });
        let handled = tokio::time::timeout(Duration::from_secs(5), handler)
            .await
            .expect("the refusal does not dial")
            .unwrap();
        (client.await.unwrap(), handled)
    }

    /// A transparent TLS connection to `api.example.test` at `203.0.113.9:443`:
    /// the client end, and the handler serving the other.
    async fn transparent_tls_connection(
        state: &Arc<ProxyState>,
    ) -> (
        TcpStream,
        tokio::task::JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>,
    ) {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        get_or_init_ca(state).unwrap();
        let (client, server) = socket_pair().await;
        let actor = crate::peer_process::ActorContext::resolve(client.local_addr().unwrap());
        let orig_dst: SocketAddr = "203.0.113.9:443".parse().unwrap();
        let state = state.clone();
        let handler =
            tokio::spawn(
                async move { handle_transparent_tls(server, orig_dst, actor, &state).await },
            );
        (client, handler)
    }

    #[tokio::test]
    async fn a_transparent_tls_connection_to_a_metadata_name_is_answered_inside_the_session() {
        let (state, mut rx) = test_state();
        install_catch_all_allow(&state);
        let (stream, handler) = transparent_tls_connection(&state).await;
        let client_state = state.clone();
        let client = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut tls =
                sandbox_tls_client(&client_state, stream, "metadata.google.internal").await;
            tls.write_all(
                b"GET /computeMetadata/v1/ HTTP/1.1\r\nHost: metadata.google.internal\r\n\r\n",
            )
            .await
            .unwrap();
            let mut response = Vec::new();
            let _ = tls.read_to_end(&mut response).await;
            String::from_utf8(response).unwrap()
        });
        tokio::time::timeout(Duration::from_secs(5), handler)
            .await
            .expect("the refusal does not dial")
            .unwrap()
            .unwrap();
        let response = client.await.unwrap();
        let events = drain_audit_lines(&mut rx);
        assert_refused_as_instance_metadata(
            &response,
            &events,
            "metadata.google.internal",
            "a metadata name in the SNI",
        );
    }

    #[tokio::test]
    async fn a_transparent_tls_deny_is_answered_inside_the_session() {
        let (state, _rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        assert_blocked(
            &transparent_tls_answer(&state).await,
            BlockReason::PolicyDeny,
            "Blocked by sandbox egress policy: GET api.example.test/v1/foo (reason: policy-deny). \
             This is not a response from api.example.test.",
        );
    }

    #[tokio::test]
    async fn a_transparent_tls_caller_the_rule_excludes_is_answered_inside_the_session() {
        let (state, _rx) = test_state();
        state.policy.write().unwrap().routes = vec![crate::routing::RouteRule {
            matcher: crate::routing::RouteMatcher::Domain("api.example.test".to_string()),
            verdict: Verdict::Allow,
            transport: Transport::Direct,
            tls_terminate: false,
            http_rules: Vec::new(),
            scheme: None,
            binaries: Some(vec![std::path::PathBuf::from("/usr/bin/curl")]),
            refusal: None,
            id: None,
        }];
        assert_blocked(
            &transparent_tls_answer(&state).await,
            BlockReason::BinaryNotAllowed,
            "Blocked by sandbox egress policy: GET api.example.test/v1/foo (reason: binary-not-allowed). \
             This is not a response from api.example.test.",
        );
    }

    /// The failure events sent so far.
    fn refusal_events(rx: &mut mpsc::UnboundedReceiver<String>) -> Vec<serde_json::Value> {
        drain_audit_lines(rx)
            .into_iter()
            .filter(|event| event["result"] == "failure")
            .collect()
    }

    /// The event a refusal of `target` was audited with at connect time, before
    /// the request inside it was read: `metadata.reason` is `reason`, or there is
    /// no metadata when the upstream proxy refused.
    fn host_only_refusal(
        target: &str,
        reason: Option<&str>,
        actor: &crate::peer_process::ActorContext,
    ) -> serde_json::Value {
        let (state, mut rx) = test_state();
        match reason {
            Some(reason) => emit_policy_deny_connect(&state, target, reason, actor),
            None => emit_audit(&state, target, "failure", 403, actor),
        }
        let events = refusal_events(&mut rx);
        assert_eq!(events.len(), 1, "{events:?}");
        events.into_iter().next().unwrap()
    }

    /// [`host_only_refusal`], naming the request `method` to `path` instead.
    fn request_refusal(
        target: &str,
        reason: Option<&str>,
        actor: &crate::peer_process::ActorContext,
        method: &str,
        path: &str,
    ) -> serde_json::Value {
        let mut event = host_only_refusal(target, reason, actor);
        event["action"] = serde_json::Value::from(format!("{method} https://{target}{path}"));
        event["method"] = serde_json::Value::from(method);
        event["path"] = serde_json::Value::from(path);
        event
    }

    /// Refuse a `CONNECT` to `api.example.test:443` under `state`, send `head`
    /// inside the tunnel, and return the answer once the handler is done.
    async fn refused_connect_sending(state: &Arc<ProxyState>, head: &str) -> String {
        refused_connect_to_sending(state, "api.example.test:443", head).await
    }

    /// [`refused_connect_sending`], to `target` on `api.example.test`.
    async fn refused_connect_to_sending(
        state: &Arc<ProxyState>,
        target: &'static str,
        head: &str,
    ) -> String {
        let (response, handled) = connect_sending(state, target, head).await;
        handled.unwrap();
        response
    }

    /// Send `head` inside a `CONNECT` to `target` on `api.example.test` that is
    /// answered inside the tunnel: the answer, and what the handler returned.
    async fn connect_sending(
        state: &Arc<ProxyState>,
        target: &'static str,
        head: &str,
    ) -> (String, Result<(), Box<dyn std::error::Error + Send + Sync>>) {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        let (client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            handle_connect(server, target, &test_actor(), &state_for_handler).await
        });
        let response = send_in_refused_tunnel(state, client, "api.example.test", head).await;
        (response, handler.await.unwrap())
    }

    /// A `CONNECT` to `target` that default deny refuses: the events, the
    /// client end, and the handler serving the other.
    async fn refused_connect_to(
        target: &'static str,
    ) -> (
        Arc<ProxyState>,
        mpsc::UnboundedReceiver<String>,
        TcpStream,
        tokio::task::JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>,
    ) {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        let (state, rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        let (client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            handle_connect(server, target, &test_actor(), &state_for_handler).await
        });
        (state, rx, client, handler)
    }

    /// A TLS client that trusts no CA at all, so it refuses the sandbox's.
    async fn distrusting_tls_client(stream: TcpStream, host: &str) {
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let handshake = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(
                rustls::pki_types::ServerName::try_from(host.to_string()).unwrap(),
                stream,
            )
            .await;
        assert!(handshake.is_err(), "the sandbox CA is not trusted");
    }

    const GET_A_B: &str = "GET /a/b?x=1 HTTP/1.1\r\nHost: api.example.test\r\n\r\n";

    #[tokio::test]
    async fn a_refused_connect_is_audited_with_the_request_inside_it() {
        let (state, mut rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        let response = refused_connect_sending(&state, GET_A_B).await;
        assert_blocked(
            &response,
            BlockReason::PolicyDeny,
            "Blocked by sandbox egress policy: GET api.example.test/a/b (reason: policy-deny). \
             This is not a response from api.example.test.",
        );
        let events = refusal_events(&mut rx);
        assert_eq!(
            events,
            [request_refusal(
                "api.example.test:443",
                Some("policy-deny"),
                &test_actor(),
                "GET",
                "/a/b"
            )]
        );
        assert_eq!(events[0]["action"], "GET https://api.example.test:443/a/b");
    }

    #[tokio::test]
    async fn a_refused_connect_to_another_port_is_audited_with_its_port() {
        let (state, mut rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        refused_connect_to_sending(&state, "api.example.test:8443", GET_A_B).await;
        let events = refusal_events(&mut rx);
        assert_eq!(
            events,
            [request_refusal(
                "api.example.test:8443",
                Some("policy-deny"),
                &test_actor(),
                "GET",
                "/a/b"
            )]
        );
        assert_eq!(events[0]["action"], "GET https://api.example.test:8443/a/b");
    }

    #[tokio::test]
    async fn the_same_request_refused_on_two_ports_is_counted_apart() {
        let (state, mut rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        refused_connect_to_sending(&state, "api.example.test:443", GET_A_B).await;
        refused_connect_to_sending(&state, "api.example.test:8443", GET_A_B).await;
        let actions: Vec<_> = refusal_events(&mut rx)
            .iter()
            .map(|event| event["action"].clone())
            .collect();
        assert_eq!(
            actions,
            [
                "GET https://api.example.test:443/a/b",
                "GET https://api.example.test:8443/a/b"
            ]
        );
    }

    #[tokio::test]
    async fn a_connect_from_a_caller_the_rule_excludes_is_audited_with_the_request_inside_it() {
        let (state, mut rx) = test_state();
        state.policy.write().unwrap().routes = vec![crate::routing::RouteRule {
            matcher: crate::routing::RouteMatcher::Domain("api.example.test".to_string()),
            verdict: Verdict::Allow,
            transport: Transport::Direct,
            tls_terminate: false,
            http_rules: Vec::new(),
            scheme: None,
            binaries: Some(vec![std::path::PathBuf::from("/usr/bin/curl")]),
            refusal: None,
            id: None,
        }];
        refused_connect_sending(&state, GET_A_B).await;
        assert_eq!(
            refusal_events(&mut rx),
            [request_refusal(
                "api.example.test:443",
                Some("binary-not-allowed"),
                &test_actor(),
                "GET",
                "/a/b"
            )]
        );
    }

    #[tokio::test]
    async fn a_connect_the_upstream_refuses_is_audited_with_the_request_inside_it() {
        let (state, mut rx) = test_state();
        install_refusing_upstream(&state, UPSTREAM_POLICY_REFUSAL).await;
        refused_connect_sending(&state, GET_A_B).await;
        assert_eq!(
            refusal_events(&mut rx),
            [request_refusal(
                "api.example.test:443",
                None,
                &test_actor(),
                "GET",
                "/a/b"
            )]
        );
    }

    #[tokio::test]
    async fn a_refused_transparent_tls_connection_is_audited_with_the_request_inside_it() {
        for (reason, policy) in [
            ("policy-deny", Verdict::Deny),
            ("binary-not-allowed", Verdict::Allow),
        ] {
            let (state, mut rx) = test_state();
            if policy == Verdict::Deny {
                state.policy.write().unwrap().default_verdict = Verdict::Deny;
            } else {
                state.policy.write().unwrap().routes = vec![crate::routing::RouteRule {
                    matcher: crate::routing::RouteMatcher::Domain("api.example.test".to_string()),
                    verdict: Verdict::Allow,
                    transport: Transport::Direct,
                    tls_terminate: false,
                    http_rules: Vec::new(),
                    scheme: None,
                    binaries: Some(vec![std::path::PathBuf::from("/usr/bin/curl")]),
                    refusal: None,
                    id: None,
                }];
            }
            let (stream, handler) = transparent_tls_connection(&state).await;
            let actor = crate::peer_process::ActorContext::resolve(stream.local_addr().unwrap());
            let client_state = state.clone();
            let client = tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut tls = sandbox_tls_client(&client_state, stream, "api.example.test").await;
                tls.write_all(GET_A_B.as_bytes()).await.unwrap();
                let mut response = Vec::new();
                let _ = tls.read_to_end(&mut response).await;
            });
            handler.await.unwrap().unwrap();
            client.await.unwrap();
            assert_eq!(
                refusal_events(&mut rx),
                [request_refusal(
                    "api.example.test:443",
                    Some(reason),
                    &actor,
                    "GET",
                    "/a/b"
                )],
                "{reason}"
            );
        }
    }

    #[tokio::test]
    async fn a_transparent_tls_connection_the_upstream_refuses_is_audited_with_the_request_inside_it()
     {
        let (state, mut rx) = test_state();
        install_refusing_upstream(&state, UPSTREAM_POLICY_REFUSAL).await;
        transparent_tls_answer_to(&state, GET_A_B).await;
        let events = refusal_events(&mut rx);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["method"], "GET");
        assert_eq!(events[0]["path"], "/a/b");
        assert_eq!(events[0]["action"], "GET https://api.example.test:443/a/b");
        assert!(events[0].get("metadata").is_none(), "{events:?}");
    }

    #[tokio::test]
    async fn a_connect_whose_tunnel_opens_on_demand_is_audited_with_the_request_the_upstream_refuses()
     {
        let (state, mut rx) = test_state();
        install_refusing_upstream(&state, UPSTREAM_POLICY_REFUSAL).await;
        answer_token_requests_for(&state, "api.example.test");
        let (response, handled) = connect_sending(&state, "api.example.test:443", GET_A_B).await;
        assert!(handled.is_err_and(|e| e.is::<crate::blocked::UpstreamBlocked>()));
        assert_blocked(
            &response,
            BlockReason::UpstreamPolicy,
            "Blocked by sandbox egress policy: GET api.example.test/a/b (reason: upstream-policy). \
             This is not a response from api.example.test.",
        );
        assert_eq!(
            refusal_events(&mut rx),
            [request_refusal(
                "api.example.test:443",
                None,
                &test_actor(),
                "GET",
                "/a/b"
            )]
        );
    }

    #[tokio::test]
    async fn a_transparent_tls_session_whose_tunnel_opens_on_demand_is_audited_with_the_request_the_upstream_refuses()
     {
        let (state, mut rx) = test_state();
        install_refusing_upstream(&state, UPSTREAM_POLICY_REFUSAL).await;
        answer_token_requests_for(&state, "api.example.test");
        let (response, handled) = transparent_tls_sending(&state, GET_A_B).await;
        assert!(handled.is_err_and(|e| e.is::<crate::blocked::UpstreamBlocked>()));
        assert_eq!(
            crate::blocked::tests::parse(&response).1,
            Some("upstream-policy"),
            "{response}"
        );
        let events = refusal_events(&mut rx);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["method"], "GET");
        assert_eq!(events[0]["path"], "/a/b");
        assert_eq!(events[0]["action"], "GET https://api.example.test:443/a/b");
        assert!(events[0].get("metadata").is_none(), "{events:?}");
    }

    #[tokio::test]
    async fn a_tunnel_opened_on_demand_audits_the_refused_path_as_a_refused_connect_does() {
        let (state, mut rx) = test_state();
        install_refusing_upstream(&state, UPSTREAM_POLICY_REFUSAL).await;
        answer_token_requests_for(&state, "api.example.test");
        let _ = connect_sending(
            &state,
            "api.example.test:443",
            "POST /bot__lens_cred:telegram-bot-token__/sendMessage?chat=1 HTTP/1.1\r\n\
             Host: api.example.test\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        // `/` and two-byte characters: byte 256 falls inside one.
        let long = format!("/{}", "é".repeat(200));
        let _ = connect_sending(
            &state,
            "api.example.test:443",
            &format!("GET {long}?x=1 HTTP/1.1\r\nHost: api.example.test\r\n\r\n"),
        )
        .await;
        let named: Vec<_> = refusal_events(&mut rx)
            .iter()
            .map(|event| format!("{} {}", event["method"], event["path"]))
            .collect();
        assert_eq!(
            named,
            [
                r#""POST" "/botREDACTED/sendMessage""#.to_string(),
                format!(r#""GET" "/{}""#, "é".repeat(127)),
            ]
        );
    }

    #[tokio::test]
    async fn a_refused_connect_audits_a_long_path_cut_on_a_character() {
        let (state, mut rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        // `/` and two-byte characters: byte 256 falls inside one.
        let long = format!("/{}", "é".repeat(200));
        refused_connect_sending(
            &state,
            &format!("GET {long}?x=1 HTTP/1.1\r\nHost: api.example.test\r\n\r\n"),
        )
        .await;
        let events = refusal_events(&mut rx);
        assert_eq!(events.len(), 1, "{events:?}");
        let path = events[0]["path"].as_str().unwrap();
        assert_eq!(path, format!("/{}", "é".repeat(127)), "{events:?}");
        assert_eq!(path.len(), 255);
    }

    #[tokio::test]
    async fn a_refused_connect_does_not_audit_a_placeholder_it_carries() {
        let (state, mut rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        refused_connect_sending(
            &state,
            "POST /bot__lens_cred:telegram-bot-token__/sendMessage?chat=1 HTTP/1.1\r\n\
             Host: api.example.test\r\n\r\n",
        )
        .await;
        let events = refusal_events(&mut rx);
        assert_eq!(
            events,
            [request_refusal(
                "api.example.test:443",
                Some("policy-deny"),
                &test_actor(),
                "POST",
                "/botREDACTED/sendMessage"
            )]
        );
    }

    #[tokio::test]
    async fn each_request_a_refused_connect_carries_is_counted_apart() {
        let (state, mut rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        refused_connect_sending(&state, GET_A_B).await;
        refused_connect_sending(
            &state,
            "GET /a/c HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
        )
        .await;
        refused_connect_sending(
            &state,
            "POST /a/b HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
        )
        .await;
        // The same request again is a repeat, folded into the first.
        refused_connect_sending(&state, GET_A_B).await;
        let named: Vec<_> = refusal_events(&mut rx)
            .iter()
            .map(|event| format!("{} {}", event["method"], event["path"]))
            .collect();
        assert_eq!(
            named,
            [r#""GET" "/a/b""#, r#""GET" "/a/c""#, r#""POST" "/a/b""#]
        );
    }

    // A refused tunnel the client sends no request through is audited by its
    // target, on every way the session can end.

    #[tokio::test]
    async fn a_refused_tunnel_that_does_not_speak_tls_is_audited_by_its_target() {
        let (_state, mut rx, mut client, handler) = refused_connect_to("api.example.test:22").await;
        read_established(&mut client).await;
        client.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.unwrap();
        handler.await.unwrap().unwrap();
        assert_eq!(
            refusal_events(&mut rx),
            [host_only_refusal(
                "api.example.test:22",
                Some("policy-deny"),
                &test_actor()
            )]
        );
    }

    #[tokio::test]
    async fn a_refused_tunnel_the_client_says_nothing_in_is_audited_by_its_target() {
        let (_state, mut rx, mut client, handler) =
            refused_connect_to("api.example.test:443").await;
        read_established(&mut client).await;
        tokio::time::timeout(Duration::from_secs(5), handler)
            .await
            .expect("the first byte is waited for 2 s")
            .unwrap()
            .unwrap();
        assert_eq!(
            refusal_events(&mut rx),
            [host_only_refusal(
                "api.example.test:443",
                Some("policy-deny"),
                &test_actor()
            )]
        );
        drop(client);
    }

    #[tokio::test]
    async fn a_refused_tunnel_the_client_closes_is_audited_by_its_target() {
        let (_state, mut rx, mut client, handler) =
            refused_connect_to("api.example.test:443").await;
        read_established(&mut client).await;
        drop(client);
        handler.await.unwrap().unwrap();
        assert_eq!(
            refusal_events(&mut rx),
            [host_only_refusal(
                "api.example.test:443",
                Some("policy-deny"),
                &test_actor()
            )]
        );
    }

    #[tokio::test]
    async fn a_refused_tunnel_whose_client_distrusts_the_sandbox_ca_is_audited_by_its_target() {
        let (_state, mut rx, mut client, handler) =
            refused_connect_to("api.example.test:443").await;
        read_established(&mut client).await;
        distrusting_tls_client(client, "api.example.test").await;
        handler.await.unwrap().unwrap();
        assert_eq!(
            refusal_events(&mut rx),
            [host_only_refusal(
                "api.example.test:443",
                Some("policy-deny"),
                &test_actor()
            )]
        );
    }

    #[tokio::test]
    async fn a_refused_tunnel_whose_handshake_stalls_is_audited_by_its_target() {
        // On a paused clock the bound fired while a real socket still carried
        // the client's bytes, so this runs on the real one with a short bound.
        let (state, mut rx, mut client, handler) = refused_connect_to("api.example.test:443").await;
        *state.denied_tunnel_timeout.write().unwrap() = Duration::from_millis(200);
        read_established(&mut client).await;
        // A handshake record header, and then nothing.
        client.write_all(&[0x16, 0x03, 0x01]).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), handler)
            .await
            .expect("the stalled handshake is cut off at its bound")
            .unwrap()
            .unwrap();
        assert_eq!(
            refusal_events(&mut rx),
            [host_only_refusal(
                "api.example.test:443",
                Some("policy-deny"),
                &test_actor()
            )]
        );
        drop(client);
    }

    #[tokio::test]
    async fn a_refused_tunnel_closed_before_a_request_is_audited_by_its_target() {
        let (state, mut rx, mut client, handler) = refused_connect_to("api.example.test:443").await;
        read_established(&mut client).await;
        let mut tls = sandbox_tls_client(&state, client, "api.example.test").await;
        tls.shutdown().await.unwrap();
        drop(tls);
        handler.await.unwrap().unwrap();
        assert_eq!(
            refusal_events(&mut rx),
            [host_only_refusal(
                "api.example.test:443",
                Some("policy-deny"),
                &test_actor()
            )]
        );
    }

    #[tokio::test]
    async fn a_refused_connect_no_certificate_can_be_made_for_is_audited_by_its_target() {
        let (_state, mut rx, mut client, handler) = refused_connect_to("bücher.example:443").await;
        read_response(&mut client).await;
        handler.await.unwrap().unwrap();
        assert_eq!(
            refusal_events(&mut rx),
            [host_only_refusal(
                "bücher.example:443",
                Some("policy-deny"),
                &test_actor()
            )]
        );
    }

    #[tokio::test]
    async fn a_refused_transparent_tls_connection_whose_client_distrusts_the_ca_is_audited_by_its_target()
     {
        let (state, mut rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        let (stream, handler) = transparent_tls_connection(&state).await;
        let actor = crate::peer_process::ActorContext::resolve(stream.local_addr().unwrap());
        distrusting_tls_client(stream, "api.example.test").await;
        handler.await.unwrap().unwrap();
        assert_eq!(
            refusal_events(&mut rx),
            [host_only_refusal(
                "api.example.test:443",
                Some("policy-deny"),
                &actor
            )]
        );
    }

    #[tokio::test]
    async fn a_refused_transparent_tls_connection_closed_before_a_request_is_audited_by_its_target()
    {
        let (state, mut rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        let (stream, handler) = transparent_tls_connection(&state).await;
        let actor = crate::peer_process::ActorContext::resolve(stream.local_addr().unwrap());
        let mut tls = sandbox_tls_client(&state, stream, "api.example.test").await;
        tls.shutdown().await.unwrap();
        drop(tls);
        handler.await.unwrap().unwrap();
        assert_eq!(
            refusal_events(&mut rx),
            [host_only_refusal(
                "api.example.test:443",
                Some("policy-deny"),
                &actor
            )]
        );
    }

    // A raw TCP refusal names the address only, the bytes it always did.

    #[tokio::test]
    async fn a_connect_an_egress_tcp_rule_refuses_is_audited_as_it_always_was() {
        let (state, mut rx) = test_state();
        install_tcp_deny(&state, "10.0.0.0/8:22");
        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            handle_connect(server, "10.0.0.5:22", &test_actor(), &state_for_handler).await
        });
        read_response(&mut client).await;
        handler.await.unwrap().unwrap();
        let sent: Vec<String> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert_eq!(
            sent,
            [
                r#"{"action":"CONNECT 10.0.0.5:22","host":"10.0.0.5","metadata":{"reason":"policy-deny"},"method":"CONNECT","result":"failure","source":"sandbox-proxy","src_endpoint":{"ip":"10.0.0.5","port":54321},"status_code":403,"type":"audit_event"}"#
            ]
        );
    }

    #[tokio::test]
    async fn a_transparent_tls_name_an_egress_tcp_rule_refuses_is_audited_as_it_always_was() {
        let (state, mut rx) = test_state();
        install_tcp_deny(&state, "api.example.test:443");
        let (stream, handler) = transparent_tls_connection(&state).await;
        let source = stream.local_addr().unwrap();
        // What resolving the caller finds depends on the host the test runs on.
        let mut caller = serde_json::Map::new();
        crate::peer_process::ActorContext::resolve(source).augment(&mut caller);
        let actor = caller
            .get("actor")
            .map(|actor| format!(r#""actor":{actor},"#))
            .unwrap_or_default();
        let client = tokio::spawn(async move {
            let config = rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
            let _ = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(
                    rustls::pki_types::ServerName::try_from("api.example.test").unwrap(),
                    stream,
                )
                .await;
        });
        handler.await.unwrap().unwrap();
        client.await.unwrap();
        let sent: Vec<String> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert_eq!(
            sent,
            [format!(
                r#"{{"action":"CONNECT api.example.test:443",{actor}"host":"api.example.test","metadata":{{"reason":"policy-deny"}},"method":"CONNECT","result":"failure","source":"sandbox-proxy","src_endpoint":{{"ip":"127.0.0.1","port":{port}}},"status_code":403,"type":"audit_event"}}"#,
                port = source.port()
            )]
        );
    }

    #[tokio::test]
    async fn handle_connect_ask_path_denies_on_user_decision() {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        // Verdict::Ask should suspend the request, emit `request_pending`
        // keyed on the bare hostname (no port — see `gate_key`), await a
        // decision, and on Deny:
        //   - send HTTP/1.1 403 to the client
        //   - emit a single `user-denied-once` outcome event
        //     (result=failure, status=403). No decision marker — the marker
        //     would double-count the failure in audit consumers.
        let (state, mut rx) = test_state();
        install_ask_route(&state, "evil.example.com");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();

        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            let actor =
                crate::peer_process::ActorContext::resolve("10.0.0.5:44000".parse().unwrap());
            handle_connect(server, "evil.example.com:443", &actor, &state_for_handler).await
        });

        let pending = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("request_pending arrived")
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&pending).unwrap();
        assert_eq!(parsed["type"], "request_pending");
        assert_eq!(parsed["host"], "evil.example.com");
        assert_eq!(parsed["treatment"], "inspected");
        let id = parsed["id"].as_str().unwrap().to_string();

        assert!(crate::gate::resolve_pending(
            &state,
            &id,
            crate::protocol::Decision::DenyOnce,
        ));

        let response = request_in_refused_tunnel(&state, client, "evil.example.com").await;
        handler.await.unwrap().unwrap();
        assert_blocked(
            &response,
            BlockReason::AskDeclined,
            "Blocked by sandbox egress policy: GET evil.example.com/v1/foo (reason: ask-declined). \
             This is not a response from evil.example.com.",
        );

        let events = drain_audit_lines(&mut rx);
        let user_denied: Vec<_> = events
            .iter()
            .filter(|ev| ev["metadata"]["reason"] == "user-denied-once")
            .collect();
        assert_eq!(
            user_denied.len(),
            1,
            "exactly one user-denied-once event; got {events:?}"
        );
        // The answer is the refusal's audit: the request read in the tunnel
        // after it adds none.
        assert_eq!(
            events.iter().filter(|ev| ev["result"] == "failure").count(),
            1,
            "{events:?}"
        );
        let failure = user_denied[0];
        assert_eq!(failure["action"], "CONNECT evil.example.com:443");
        assert_eq!(failure["result"], "failure");
        assert_eq!(failure["status_code"], 403);
    }

    #[tokio::test]
    async fn handle_connect_ask_path_emits_decision_on_user_allow() {
        // Verifies the Ask→Allow wiring: `request_pending` carries the bare
        // hostname, and a `user-allowed-once` decision marker is emitted as
        // soon as the gate resolves. The downstream forwarding attempt is
        // unobserved (covered by Direct-path tests). We abort the handler
        // once the decision lands.
        let (state, mut rx) = test_state();
        install_ask_route(&state, "evil.example.com");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();

        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            let actor =
                crate::peer_process::ActorContext::resolve("10.0.0.5:44000".parse().unwrap());
            handle_connect(server, "evil.example.com:443", &actor, &state_for_handler).await
        });

        let pending = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("request_pending arrived")
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&pending).unwrap();
        assert_eq!(parsed["host"], "evil.example.com");
        let id = parsed["id"].as_str().unwrap().to_string();
        assert!(crate::gate::resolve_pending(
            &state,
            &id,
            crate::protocol::Decision::AllowOnce,
        ));

        let decision = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("decision audit arrived")
            .unwrap();
        let ev: serde_json::Value = serde_json::from_str(&decision).unwrap();
        assert_eq!(ev["metadata"]["reason"], "user-allowed-once");
        assert_eq!(ev["action"], "CONNECT evil.example.com:443");
        assert!(ev.get("result").is_none());
        assert!(ev.get("status_code").is_none());

        handler.abort();
    }

    #[tokio::test]
    async fn an_undecided_host_holding_a_token_answer_is_admitted_without_asking() {
        // An answered token request never leaves the proxy, so it must not wait for a
        // decision about the destination; what the proxy would forward is gated later.
        let (state, mut rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Ask;
        state.policy.write().unwrap().default_transport = Transport::Direct;
        state.token_answers.write().unwrap().insert(
            "auth.some-provider.example".to_string(),
            vec![
                crate::token_answer::TokenAnswer::refresh_token(
                    "some-credential",
                    "/oauth/token",
                    "placeholder-refresh",
                    "placeholder-token",
                    3600,
                )
                .unwrap(),
            ],
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            let actor =
                crate::peer_process::ActorContext::resolve("10.0.0.5:44000".parse().unwrap());
            handle_connect(
                server,
                "auth.some-provider.example:443",
                &actor,
                &state_for_handler,
            )
            .await
        });

        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("the door answers without waiting for a decision")
            .unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"),
            "the tunnel opens for interception"
        );
        while let Ok(frame) = rx.try_recv() {
            assert!(
                !frame.contains("request_pending"),
                "no question about the destination at the door: {frame}"
            );
        }
        handler.abort();
    }

    #[tokio::test]
    async fn a_token_host_whose_requests_are_signed_is_admitted_for_its_answers() {
        // Signing is a step of the MITM pipeline, which serves token answers and
        // asks about whatever it forwards. So the door defers such a host as it
        // defers any other token host.
        let (state, mut rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Ask;
        state.policy.write().unwrap().default_transport = Transport::Direct;
        state.aws_signer.update(
            std::collections::HashMap::new(),
            vec!["auth.some-provider.example".to_string()],
        );
        state.token_answers.write().unwrap().insert(
            "auth.some-provider.example".to_string(),
            vec![
                crate::token_answer::TokenAnswer::refresh_token(
                    "some-credential",
                    "/oauth/token",
                    "placeholder-refresh",
                    "placeholder-token",
                    3600,
                )
                .unwrap(),
            ],
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            let actor =
                crate::peer_process::ActorContext::resolve("10.0.0.5:44000".parse().unwrap());
            handle_connect(
                server,
                "auth.some-provider.example:443",
                &actor,
                &state_for_handler,
            )
            .await
        });

        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("the tunnel opens without a question")
            .unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&buf[..n])
        );
        while let Ok(frame) = rx.try_recv() {
            assert!(
                !frame.contains("request_pending"),
                "no question about the destination at the door: {frame}"
            );
        }
        handler.abort();
    }

    #[tokio::test]
    async fn handle_connect_ask_then_offer_armed_credential_mitms_the_held_connection() {
        // Regression: accepting an integration offer during a Verdict::Ask hold arms a
        // credential mid-connection. The resumed request must MITM so the freshly-armed
        // token is injected — collecting the injection snapshot *before* the gate (the
        // old bug) left it empty, so the held connection was plain-relayed and the
        // placeholder leaked upstream. `ephemeral_ca` is initialised only on the MITM
        // dispatch, never on the plain relay, so its presence proves the resumed
        // connection was terminated rather than forwarded raw.
        let (state, mut rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Ask;
        state.policy.write().unwrap().default_transport = Transport::Direct;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();

        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            let actor =
                crate::peer_process::ActorContext::resolve("10.0.0.5:44000".parse().unwrap());
            handle_connect(
                server,
                "api.some-provider.example:443",
                &actor,
                &state_for_handler,
            )
            .await
        });

        let pending = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("request_pending arrived")
            .unwrap();
        let id = serde_json::from_str::<serde_json::Value>(&pending).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Accepting the offer mid-hold arms the credential for the held host.
        state.credential_injections.write().unwrap().insert(
            "api.some-provider.example".to_string(),
            vec![CredentialInjection {
                credential_id: "some-credential".into(),
                placeholder: None,
                header: "Authorization".to_string(),
                value: "Bearer some-token".to_string(),
                body: None,
                rules: Vec::new(),
            }],
        );
        assert!(crate::gate::resolve_pending(
            &state,
            &id,
            crate::protocol::Decision::AllowOnce,
        ));

        // Reading the `200 Connection Established` means dispatch has begun; the MITM
        // arm then initialises the CA before terminating TLS.
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("proxy responded to CONNECT")
            .unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"),
            "expected the tunnel to be established"
        );

        let mut mitmed = false;
        for _ in 0..40 {
            if state.ephemeral_ca.get().is_some() {
                mitmed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            mitmed,
            "the resumed connection must MITM so the offer-armed credential is injected; \
             a stale pre-gate injection snapshot would have plain-relayed the placeholder"
        );

        handler.abort();
    }

    #[tokio::test]
    async fn the_forward_door_refuses_a_body_field_it_cannot_write() {
        // The plaintext door runs the same body-field injection as the MITM one.
        // A body it cannot read is refused before the dial, so the answer comes
        // from policy: an unreachable target that was dialed would time out.
        let (state, _rx) = test_state();
        install_catch_all_allow(&state);
        state.credential_injections.write().unwrap().insert(
            "api.example.com".to_string(),
            vec![CredentialInjection {
                credential_id: "some-credential".into(),
                placeholder: None,
                header: "Authorization".to_string(),
                value: "Bearer xoxb-real".to_string(),
                body: Some(crate::body_field::BodyField {
                    field: "token".to_string(),
                    value: "xoxb-real".to_string(),
                }),
                rules: Vec::new(),
            }],
        );

        let head = b"POST http://api.example.com/api/chat.postMessage HTTP/1.1\r\n\
                     Host: api.example.com\r\n\
                     Content-Type: application/x-www-form-urlencoded\r\n\
                     Content-Encoding: gzip\r\nContent-Length: 4\r\n\r\n"
            .to_vec();
        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            let actor = test_actor();
            handle_http_forward(
                server,
                "api.example.com:80",
                head,
                &state_for_handler,
                &actor,
            )
            .await
        });
        client.write_all(b"abcd").await.unwrap();

        let response = read_response(&mut client).await;
        assert!(response.starts_with("HTTP/1.1 403"), "{response:?}");
    }

    #[tokio::test]
    async fn handle_http_forward_ask_path_denies_on_user_decision() {
        // Same shape as the CONNECT test, but exercising the HTTP
        // forward-proxy dispatch arm.
        let (state, mut rx) = test_state();
        install_ask_route(&state, "api.evil.example.com");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();

        let header_bytes = b"GET http://api.evil.example.com/foo HTTP/1.1\r\n\
                             Host: api.evil.example.com\r\n\r\n"
            .to_vec();

        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            let actor = test_actor();
            handle_http_forward(
                server,
                "api.evil.example.com",
                header_bytes,
                &state_for_handler,
                &actor,
            )
            .await
        });

        let pending = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("request_pending arrived")
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&pending).unwrap();
        assert_eq!(parsed["type"], "request_pending");
        assert_eq!(parsed["host"], "api.evil.example.com");
        let id = parsed["id"].as_str().unwrap().to_string();

        assert!(crate::gate::resolve_pending(
            &state,
            &id,
            crate::protocol::Decision::DenyAlways,
        ));

        handler.await.unwrap().unwrap();

        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 4096];
        let n = client.read(&mut buf).await.unwrap();
        let response = String::from_utf8_lossy(&buf[..n]);
        assert_blocked(
            &response,
            BlockReason::AskDeclined,
            "Blocked by sandbox egress policy: GET api.evil.example.com/foo (reason: ask-declined). \
             This is not a response from api.evil.example.com.",
        );

        let events = drain_audit_lines(&mut rx);
        let user_denied: Vec<_> = events
            .iter()
            .filter(|ev| ev["metadata"]["reason"] == "user-denied-persisted")
            .collect();
        assert_eq!(
            user_denied.len(),
            1,
            "exactly one user-denied-persisted event; got {events:?}"
        );
        let failure = user_denied[0];
        assert_eq!(failure["action"], "GET http://api.evil.example.com/foo");
        assert_eq!(failure["result"], "failure");
        assert_eq!(failure["status_code"], 403);
    }

    // --- collect_uri_placeholders tests ---
    // These prove the guard condition for MITM dispatch: a domain with
    // only uriPlaceholder injections (no header injections, no http rules)
    // must still trigger MITM so the placeholder gets rewritten.

    #[test]
    fn collect_uri_placeholders_returns_matching_pairs() {
        let (state, _rx) = test_state();
        {
            let mut map = state.uri_placeholder_injections.write().unwrap();
            map.insert(
                "api.telegram.org".into(),
                vec![uri_placeholder("__lens_cred:tg__", "123:ABC")],
            );
        }
        let result = collect_uri_placeholders(&state, "api.telegram.org:443");
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].placeholder, "__lens_cred:tg__");
        assert_eq!(result[0].value, "123:ABC");
    }

    #[test]
    fn collect_uri_placeholders_empty_for_non_matching_domain() {
        let (state, _rx) = test_state();
        {
            let mut map = state.uri_placeholder_injections.write().unwrap();
            map.insert(
                "api.telegram.org".into(),
                vec![uri_placeholder("__lens_cred:tg__", "123:ABC")],
            );
        }
        let result = collect_uri_placeholders(&state, "api.openai.com:443");
        assert!(
            result.is_empty(),
            "non-matching domain should return empty: {}",
            result.len()
        );
    }

    #[test]
    fn collect_uri_placeholders_empty_when_no_injections() {
        let (state, _rx) = test_state();
        let result = collect_uri_placeholders(&state, "api.telegram.org:443");
        assert!(result.is_empty());
    }

    // --- rewrite_http_forward_request tests ---

    #[test]
    fn rewrite_replaces_absolute_url_with_relative_path() {
        let header = "GET http://example.com:8080/api/data HTTP/1.1\r\nHost: example.com:8080\r\n";
        let result = rewrite_http_forward_request(
            header,
            "/api/data",
            "example.com:8080",
            Reuse::AsClientSent,
        );
        assert!(result.starts_with("GET /api/data HTTP/1.1\r\n"));
        assert!(result.contains("Host: example.com:8080"));
    }

    #[test]
    fn rewrite_overwrites_host_header() {
        // Host header should always match target_host, even if the original differs
        let header = "POST http://svc.local/path HTTP/1.1\r\nHost: wrong-host\r\nContent-Type: application/json\r\n";
        let result =
            rewrite_http_forward_request(header, "/path", "svc.local:80", Reuse::AsClientSent);
        assert!(result.contains("Content-Type: application/json"));
        assert!(result.contains("Host: svc.local:80"));
        assert!(!result.contains("Host: wrong-host"));
    }

    #[test]
    fn rewrite_strips_proxy_headers() {
        let header = "GET http://example.com/path HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic abc\r\nProxy-Connection: keep-alive\r\nAccept: */*\r\n";
        let result =
            rewrite_http_forward_request(header, "/path", "example.com:80", Reuse::AsClientSent);
        assert!(!result.contains("Proxy-Authorization"));
        assert!(!result.contains("Proxy-Connection"));
        assert!(result.contains("Accept: */*"));
    }

    #[test]
    fn rewrite_root_path() {
        let header = "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n";
        let result =
            rewrite_http_forward_request(header, "/", "example.com:80", Reuse::AsClientSent);
        assert!(result.starts_with("GET / HTTP/1.1\r\n"));
    }

    #[test]
    fn rewrite_inserts_host_header_when_missing() {
        let header = "GET http://example.com:9090/path HTTP/1.1\r\nAccept: */*\r\n";
        let result =
            rewrite_http_forward_request(header, "/path", "example.com:9090", Reuse::AsClientSent);
        assert!(result.contains("Host: example.com:9090"));
        let lines: Vec<&str> = result.split("\r\n").collect();
        assert_eq!(lines[1], "Host: example.com:9090");
    }

    // --- read_proxy_request_unbuffered tests (via tokio) ---

    #[tokio::test]
    async fn parse_connect_request() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            client
                .write_all(
                    b"CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n",
                )
                .await
                .unwrap();
        });

        // read_proxy_request_unbuffered needs a TcpStream, so we test the parsing logic
        // by directly checking header parsing instead.
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        server.read_to_end(&mut buf).await.unwrap();
        let header_str = String::from_utf8_lossy(&buf);
        let request_line = header_str.lines().next().unwrap();
        let parts: Vec<&str> = request_line.split_whitespace().collect();
        assert_eq!(parts[0], "CONNECT");
        assert_eq!(parts[1], "api.github.com:443");
    }

    #[test]
    fn parse_http_target_explicit_port() {
        assert_eq!(
            parse_http_forward_target("http://svc.cluster.local:8080/api/v1/data").as_deref(),
            Some("svc.cluster.local:8080"),
        );
    }

    #[test]
    fn parse_http_target_defaults_port_80() {
        assert_eq!(
            parse_http_forward_target("http://example.com/path").as_deref(),
            Some("example.com:80"),
        );
    }

    #[test]
    fn parse_http_target_no_path() {
        assert_eq!(
            parse_http_forward_target("http://example.com").as_deref(),
            Some("example.com:80"),
        );
    }

    #[test]
    fn parse_http_target_query_no_path() {
        assert_eq!(
            parse_http_forward_target("http://example.com?q=1").as_deref(),
            Some("example.com:80"),
        );
    }

    #[test]
    fn parse_http_target_ipv6_default_port() {
        assert_eq!(
            parse_http_forward_target("http://[2001:db8::1]/foo").as_deref(),
            Some("[2001:db8::1]:80"),
        );
    }

    #[test]
    fn parse_http_target_ipv6_explicit_port() {
        assert_eq!(
            parse_http_forward_target("http://[2001:db8::1]:8080/foo").as_deref(),
            Some("[2001:db8::1]:8080"),
        );
    }

    #[test]
    fn parse_http_target_ipv6_no_path() {
        assert_eq!(
            parse_http_forward_target("http://[::1]").as_deref(),
            Some("[::1]:80"),
        );
    }

    #[test]
    fn parse_http_target_rejects_relative_url() {
        assert!(parse_http_forward_target("/path").is_none());
    }

    #[test]
    fn parse_http_target_rejects_https_url() {
        // HTTPS should use CONNECT, not forward proxy
        assert!(parse_http_forward_target("https://example.com/path").is_none());
    }

    // --- absolute-form https:// forward tests ---

    #[test]
    fn parse_https_target_names_the_host_a_connect_would() {
        for (url, target) in [
            ("https://api.github.com/", "api.github.com:443"),
            ("https://api.github.com", "api.github.com:443"),
            ("https://api.github.com?q=1", "api.github.com:443"),
            ("https://svc.example:8443/a/b", "svc.example:8443"),
            ("https://[2001:db8::1]/foo", "[2001:db8::1]:443"),
            ("https://[2001:db8::1]:8443/foo", "[2001:db8::1]:8443"),
        ] {
            assert_eq!(
                parse_https_forward_target(url).as_deref(),
                Some(target),
                "{url}"
            );
        }
    }

    #[test]
    fn parse_https_target_refuses_a_url_that_names_no_destination() {
        for url in [
            "http://example.com/",
            "https://",
            "https:///path",
            "https://:443/",
            "https://user:secret@example.com/",
            "/relative",
        ] {
            assert_eq!(parse_https_forward_target(url), None, "{url}");
        }
    }

    #[test]
    fn split_absolute_url_gives_the_origin_form_target() {
        for (url, authority, path) in [
            ("https://h/a/b?c=1", "h", "/a/b?c=1"),
            ("https://h", "h", "/"),
            ("https://h:1?q=1", "h:1", "/?q=1"),
            ("https://h/admin#/../v1/ok", "h", "/admin"),
        ] {
            assert_eq!(
                split_absolute_url(url, "https://"),
                Some((authority, path.to_string())),
                "{url}"
            );
        }
    }

    /// The head BusyBox `wget` sends a proxy for an `https://` URL, byte for byte.
    const WGET_HTTPS_HEAD: &[u8] = b"GET https://api.example.test/v1/things?page=2 HTTP/1.1\r\nHost: api.example.test\r\nUser-Agent: Wget\r\nConnection: close\r\n\r\n";

    #[tokio::test]
    async fn an_absolute_https_request_is_read_as_one() {
        let (mut client, mut server) = socket_pair().await;
        client.write_all(WGET_HTTPS_HEAD).await.unwrap();
        let ProxyRequest::Https {
            target,
            header_bytes,
        } = read_proxy_request_unbuffered(&mut server).await.unwrap()
        else {
            panic!("an https:// URL is an HTTPS forward request");
        };
        assert_eq!(target, "api.example.test:443");
        assert_eq!(header_bytes, WGET_HTTPS_HEAD);
    }

    /// Send `request` to the proxy door, as a client would, and read the answer.
    async fn proxy_door_answer(state: &Arc<ProxyState>, request: &[u8]) -> String {
        let (mut client, server) = socket_pair().await;
        let peer = client.local_addr().unwrap();
        let state_for_handler = state.clone();
        tokio::spawn(async move { handle_connection(server, peer, &state_for_handler).await });
        client.write_all(request).await.unwrap();
        read_response(&mut client).await
    }

    #[tokio::test]
    async fn a_second_request_hidden_behind_bare_line_feeds_is_refused_at_the_proxy_door() {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        for (scheme, name) in [
            ("http", "X"),
            ("https", "X"),
            ("http", "Proxy-Note"),
            ("https", "Proxy-Note"),
        ] {
            let (state, mut rx) = test_state();
            install_catch_all_allow(&state);
            let request = format!(
                "GET {scheme}://10.0.0.5/public HTTP/1.1\r\nHost: 10.0.0.5\r\n\
                 {name}: a\n\nDELETE /admin HTTP/1.1\nHost: 10.0.0.5\nY: b\r\n\r\n"
            );
            let response = proxy_door_answer(&state, request.as_bytes()).await;
            assert!(
                response.starts_with("HTTP/1.1 403"),
                "{scheme} {name}: {response}"
            );
            assert!(
                response.contains("(reason: ambiguous-target)"),
                "{scheme} {name}: {response}"
            );
            let event: serde_json::Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
            assert_eq!(event["metadata"]["reason"], "ambiguous-target", "{event}");
        }
    }

    #[tokio::test]
    async fn a_caller_with_no_known_process_is_judged_at_the_proxy_door() {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        let (state, mut rx) = test_state();
        apply_network_policy(
            &state,
            NetworkPolicy {
                default_verdict: Verdict::Deny,
                ..Default::default()
            },
        );
        let (mut client, server) = socket_pair().await;
        tokio::spawn(serve_explicit(
            server,
            crate::peer_process::ActorContext::unattributed(),
            state,
        ));
        client
            .write_all(
                b"CONNECT api.example.test:443 HTTP/1.1\r\nHost: api.example.test:443\r\n\r\n",
            )
            .await
            .unwrap();
        drop(client);
        let refusal: serde_json::Value = serde_json::from_str(
            &tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("the refusal is audited")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(refusal["action"], "CONNECT api.example.test:443");
        assert_eq!(refusal["metadata"]["reason"], "policy-deny");
    }

    #[tokio::test]
    async fn a_request_the_door_cannot_serve_is_answered_with_400() {
        // A closed socket is what BusyBox reported as "error getting response":
        // nothing that tells a refusal from a broken proxy.
        let (state, _rx) = test_state();
        install_catch_all_allow(&state);
        for request in [
            &b"GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n"[..],
            b"GET https:///v1 HTTP/1.1\r\n\r\n",
            b"GET https://user@api.example.test/ HTTP/1.1\r\n\r\n",
            b"GET ftp://api.example.test/ HTTP/1.1\r\n\r\n",
            b"nonsense\r\n\r\n",
        ] {
            let response = proxy_door_answer(&state, request).await;
            assert!(
                response.starts_with("HTTP/1.1 400"),
                "{:?} must be answered with 400; got {response:?}",
                String::from_utf8_lossy(request)
            );
        }
    }

    /// The first card a door raises for `request`, against a fresh ask route.
    async fn first_card(request: &'static [u8]) -> serde_json::Value {
        let (state, mut rx) = test_state();
        install_ask_route(&state, "api.example.test");
        let (mut client, server) = socket_pair().await;
        let peer = client.local_addr().unwrap();
        let state_for_handler = state.clone();
        tokio::spawn(async move { handle_connection(server, peer, &state_for_handler).await });
        client.write_all(request).await.unwrap();
        let pending = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("a card must be raised")
            .unwrap();
        serde_json::from_str(&pending).unwrap()
    }

    #[tokio::test]
    async fn an_absolute_https_request_raises_the_card_its_connect_would() {
        // One card for a destination however a client reaches it, so the answer
        // given for it — and what Always Allow writes back — is the same too.
        let wget = first_card(WGET_HTTPS_HEAD).await;
        let curl = first_card(
            b"CONNECT api.example.test:443 HTTP/1.1\r\nHost: api.example.test:443\r\n\r\n",
        )
        .await;
        assert_eq!(wget["type"], "request_pending");
        assert_eq!(wget["host"], "api.example.test");
        assert_eq!(wget["action"], "CONNECT api.example.test:443");
        assert_eq!(wget["treatment"], "inspected");
        for field in ["type", "host", "action", "treatment", "reason"] {
            assert_eq!(wget[field], curl[field], "{field}");
        }
    }

    /// Drive the HTTPS forward door with [`WGET_HTTPS_HEAD`]-shaped `head` and
    /// return the handler, so a test can answer the card it raises.
    fn https_forward(
        state: &Arc<ProxyState>,
        server: TcpStream,
        head: &'static [u8],
    ) -> tokio::task::JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>> {
        let state_for_handler = state.clone();
        tokio::spawn(async move {
            handle_https_forward(
                server,
                "api.example.test:443",
                head.to_vec(),
                &state_for_handler,
                &test_actor(),
            )
            .await
        })
    }

    #[tokio::test]
    async fn a_denied_card_refuses_an_absolute_https_request_with_403() {
        let (state, mut rx) = test_state();
        install_ask_route(&state, "api.example.test");
        let (mut client, server) = socket_pair().await;
        let _handler = https_forward(&state, server, WGET_HTTPS_HEAD);

        let pending = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("a card must be raised")
            .unwrap();
        let id = serde_json::from_str::<serde_json::Value>(&pending).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(crate::gate::resolve_pending(
            &state,
            &id,
            crate::protocol::Decision::DenyOnce,
        ));

        let response = read_response(&mut client).await;
        assert_blocked(
            &response,
            BlockReason::AskDeclined,
            "Blocked by sandbox egress policy: GET api.example.test/v1/things (reason: ask-declined). \
             This is not a response from api.example.test.",
        );
    }

    const ELSEWHERE_NOTE: &str =
        "Connector example-acme, connection acme/app, works only on the fleets of acme";

    /// A policy whose only rule for `api.example.test` denies it, saying the
    /// connector that serves it works elsewhere, as an embedder sends it.
    fn install_connector_elsewhere(state: &Arc<ProxyState>) {
        let routes = crate::routing::parse_proxy_routes(&serde_json::json!([{
            "match": "api.example.test",
            "verdict": "deny",
            "transport": "direct",
            "refusal": { "reason": "connector-elsewhere", "note": ELSEWHERE_NOTE }
        }]))
        .unwrap();
        let mut policy = state.policy.write().unwrap();
        policy.routes = routes;
        policy.default_verdict = Verdict::Deny;
    }

    fn connector_elsewhere() -> BlockReason {
        BlockReason::ConnectorElsewhere {
            note: ELSEWHERE_NOTE.to_string(),
        }
    }

    /// The refusal of a rule's deny is still audited as a policy deny.
    fn assert_audited_as_policy_deny(rx: &mut mpsc::UnboundedReceiver<String>) {
        let refusals = drain_audit_lines(rx);
        assert!(
            refusals
                .iter()
                .any(|e| e["result"] == "failure" && e["metadata"]["reason"] == "policy-deny"),
            "{refusals:?}"
        );
        assert!(
            !refusals.iter().any(|e| e.to_string().contains("acme/app")),
            "{refusals:?}"
        );
    }

    #[tokio::test]
    async fn a_rule_s_refusal_answers_an_absolute_https_request() {
        let (state, mut rx) = test_state();
        install_connector_elsewhere(&state);
        let (mut client, server) = socket_pair().await;
        let _handler = https_forward(&state, server, WGET_HTTPS_HEAD);

        assert_blocked(
            &read_response(&mut client).await,
            connector_elsewhere(),
            "Blocked by sandbox egress policy: GET api.example.test/v1/things \
             (reason: connector-elsewhere). Connector example-acme, connection acme/app, \
             works only on the fleets of acme. This is not a response from api.example.test.",
        );
        assert_audited_as_policy_deny(&mut rx);
    }

    #[tokio::test]
    async fn a_rule_s_refusal_answers_inside_a_refused_tunnel() {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        let (state, mut rx) = test_state();
        install_connector_elsewhere(&state);
        let (client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            handle_connect(
                server,
                "api.example.test:443",
                &test_actor(),
                &state_for_handler,
            )
            .await
        });
        assert_blocked(
            &request_in_refused_tunnel(&state, client, "api.example.test").await,
            connector_elsewhere(),
            "Blocked by sandbox egress policy: GET api.example.test/v1/foo \
             (reason: connector-elsewhere). Connector example-acme, connection acme/app, \
             works only on the fleets of acme. This is not a response from api.example.test.",
        );
        handler.await.unwrap().unwrap();
        assert_audited_as_policy_deny(&mut rx);
    }

    #[tokio::test]
    async fn a_rule_s_refusal_answers_a_plain_http_request() {
        let (state, mut rx) = test_state();
        install_connector_elsewhere(&state);
        assert_blocked(
            &plain_http_answer(&state).await,
            connector_elsewhere(),
            "Blocked by sandbox egress policy: GET api.example.test/v1/x \
             (reason: connector-elsewhere). Connector example-acme, connection acme/app, \
             works only on the fleets of acme. This is not a response from api.example.test.",
        );
        assert_audited_as_policy_deny(&mut rx);
    }

    #[tokio::test]
    async fn a_rule_s_refusal_answers_a_transparent_tls_request() {
        let (state, mut rx) = test_state();
        install_connector_elsewhere(&state);
        assert_blocked(
            &transparent_tls_answer(&state).await,
            connector_elsewhere(),
            "Blocked by sandbox egress policy: GET api.example.test/v1/foo \
             (reason: connector-elsewhere). Connector example-acme, connection acme/app, \
             works only on the fleets of acme. This is not a response from api.example.test.",
        );
        assert_audited_as_policy_deny(&mut rx);
    }

    #[tokio::test]
    async fn a_rule_before_the_refusing_one_still_decides() {
        let (state, _rx) = test_state();
        install_connector_elsewhere(&state);
        state.policy.write().unwrap().routes.insert(
            0,
            crate::routing::RouteRule {
                matcher: crate::routing::RouteMatcher::Domain("api.example.test".to_string()),
                verdict: Verdict::Deny,
                transport: Transport::Direct,
                tls_terminate: false,
                http_rules: Vec::new(),
                scheme: None,
                binaries: None,
                refusal: None,
                id: None,
            },
        );
        assert_blocked(
            &plain_http_answer(&state).await,
            BlockReason::PolicyDeny,
            "Blocked by sandbox egress policy: GET api.example.test/v1/x (reason: policy-deny). \
             This is not a response from api.example.test.",
        );
    }

    #[tokio::test]
    async fn a_route_that_denies_refuses_an_absolute_https_request_with_403() {
        let (state, mut rx) = test_state();
        state.policy.write().unwrap().default_verdict = Verdict::Deny;
        let (mut client, server) = socket_pair().await;
        let _handler = https_forward(&state, server, WGET_HTTPS_HEAD);

        let response = read_response(&mut client).await;
        assert_blocked(
            &response,
            BlockReason::PolicyDeny,
            "Blocked by sandbox egress policy: GET api.example.test/v1/things (reason: policy-deny). \
             This is not a response from api.example.test.",
        );
        assert!(!response.contains("page=2"), "{response}");
        // Recorded as its CONNECT would be, which is what the relay raises an
        // Allow card from.
        let refusals = drain_audit_lines(&mut rx);
        assert!(
            refusals
                .iter()
                .any(|e| e["action"] == "CONNECT api.example.test:443"
                    && e["metadata"]["reason"] == "policy-deny"),
            "{refusals:?}"
        );
    }

    /// One `egress.http` route for `api.example.test` permitting `GET /v1/**` only.
    fn install_v1_route(state: &Arc<ProxyState>, verdict: Verdict, transport: Transport) {
        state
            .policy
            .write()
            .unwrap()
            .routes
            .push(crate::routing::RouteRule {
                matcher: crate::routing::RouteMatcher::Domain("api.example.test".to_string()),
                verdict,
                transport,
                tls_terminate: false,
                http_rules: vec![crate::policy_schema::HttpRule {
                    method: Some("GET".to_string()),
                    path: Some("/v1/**".to_string()),
                    graphql: None,
                    mcp: None,
                    ..Default::default()
                }],
                scheme: None,
                binaries: None,
                refusal: None,
                id: None,
            });
    }

    #[tokio::test]
    async fn an_absolute_https_request_is_judged_by_the_routes_http_rules() {
        let (state, mut rx) = test_state();
        install_v1_route(&state, Verdict::Allow, Transport::Direct);
        let (mut client, server) = socket_pair().await;
        let _handler = https_forward(
            &state,
            server,
            b"GET https://api.example.test/admin HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
        );

        let response = read_response(&mut client).await;
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "a path no rule covers must be refused; got {response:?}"
        );
        let refusals = drain_audit_lines(&mut rx);
        assert!(
            refusals
                .iter()
                .any(|e| e["path"] == "/admin" && e["metadata"]["http_rule_denied"] == true),
            "{refusals:?}"
        );
    }

    /// A Lens Sandbox upstream that opens the tunnel it is asked for and serves
    /// HTTPS at the far end, under a certificate for `hostname` from a CA of its
    /// own — trusted by nothing unless a test says so. Returns the upstream, that
    /// CA's certificate, and a handle yielding the `CONNECT` the upstream got and
    /// the request head the origin got.
    async fn tls_origin_behind_a_tunnel(
        hostname: &'static str,
        body: &'static str,
    ) -> (
        SandboxUpstream,
        Vec<rustls::pki_types::CertificateDer<'static>>,
        tokio::task::JoinHandle<(String, String)>,
    ) {
        use rustls::pki_types::pem::PemObject;
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let origin_ca = crate::ca::EphemeralCa::new().unwrap();
        let origin_ca_certs =
            rustls::pki_types::CertificateDer::pem_slice_iter(origin_ca.ca_cert_pem().as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(
            crate::mitm::build_ephemeral_server_config(&origin_ca, hostname).unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let origin = tokio::spawn(async move {
            let (mut tunnel, _) = listener.accept().await.unwrap();
            let connect = read_until_double_crlf(&mut tunnel).await.unwrap();
            tunnel
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut tls = acceptor.accept(tunnel).await.unwrap();
            let head = read_until_double_crlf(&mut tls).await.unwrap();
            tls.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            tls.shutdown().await.ok();
            (
                String::from_utf8(connect).unwrap(),
                String::from_utf8(head).unwrap(),
            )
        });
        let upstream = SandboxUpstream {
            host: "127.0.0.1".to_string(),
            port,
            auth_header: None,
            tls: false,
            plain_http: UpstreamPlainHttp::Tunnel,
        };
        (upstream, origin_ca_certs, origin)
    }

    #[tokio::test]
    async fn an_approved_absolute_https_request_reaches_the_origin_over_tls() {
        let (state, mut rx) = test_state();
        install_v1_route(&state, Verdict::Ask, Transport::Upstream);
        let (upstream, origin_ca_certs, origin) =
            tls_origin_behind_a_tunnel("api.example.test", "served-over-tls").await;
        *state.upstream.lock().await = Some(upstream);
        // The origin's CA is trusted by this proxy alone, and its certificate is
        // still checked against the host the request named.
        *state.extra_ca_certs.write().unwrap() = origin_ca_certs;

        let (mut client, server) = socket_pair().await;
        let _handler = https_forward(
            &state,
            server,
            b"GET https://api.example.test/v1/things?page=2 HTTP/1.1\r\nHost: api.example.test\r\nUser-Agent: Wget\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\nConnection: close\r\n\r\n",
        );

        let pending = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("a card must be raised")
            .unwrap();
        let id = serde_json::from_str::<serde_json::Value>(&pending).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(crate::gate::resolve_pending(
            &state,
            &id,
            crate::protocol::Decision::AllowOnce,
        ));

        use tokio::io::AsyncReadExt;
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response))
            .await
            .expect("the origin's answer must reach the client")
            .unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with("served-over-tls"), "{response}");

        let (connect, head) = origin.await.unwrap();
        assert!(
            connect.starts_with("CONNECT api.example.test:443 HTTP/1.1\r\n"),
            "{connect}"
        );
        assert!(
            head.starts_with("GET /v1/things?page=2 HTTP/1.1\r\n"),
            "the origin must get the request in origin form: {head}"
        );
        assert!(head.contains("\r\nHost: api.example.test\r\n"), "{head}");
        assert!(
            !head.to_ascii_lowercase().contains("proxy-authorization"),
            "a Proxy-* header is for the proxy alone: {head}"
        );
    }

    #[tokio::test]
    async fn an_absolute_https_request_to_a_tcp_denied_destination_is_refused_with_403() {
        let (state, _rx) = test_state();
        install_catch_all_allow(&state);
        install_tcp_deny(&state, "api.example.test:443");
        let (mut client, server) = socket_pair().await;
        let _handler = https_forward(&state, server, WGET_HTTPS_HEAD);

        let response = read_response(&mut client).await;
        assert_blocked(
            &response,
            BlockReason::PolicyDeny,
            "Blocked by sandbox egress policy: GET api.example.test/v1/things (reason: policy-deny). \
             This is not a response from api.example.test.",
        );
    }

    #[tokio::test]
    async fn a_destination_the_proxy_never_dials_is_refused_with_403_on_every_door() {
        // Refused and recorded, as the transparent door records the same floor:
        // `blocked-destination`, which raises no card, since no answer could
        // open it.
        let (state, mut rx) = test_state();
        install_catch_all_allow(&state);
        for (request, host) in [
            (
                &b"CONNECT localhost:22 HTTP/1.1\r\nHost: localhost:22\r\n\r\n"[..],
                "localhost",
            ),
            (
                b"GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                "127.0.0.1",
            ),
        ] {
            let request_line = String::from_utf8_lossy(request);
            let response = proxy_door_answer(&state, request).await;
            assert_eq!(
                crate::blocked::tests::parse(&response).1,
                Some("policy-deny"),
                "{request_line:?} must be refused as a block; got {response:?}"
            );
            let events = drain_audit_lines(&mut rx);
            assert!(
                events.iter().any(|e| e["host"] == host
                    && e["result"] == "failure"
                    && e["status_code"] == 403
                    && e["metadata"]["reason"] == "blocked-destination"),
                "{request_line:?} must be audited as a blocked destination; got {events:#?}"
            );
            assert!(
                !events.iter().any(|e| e["type"] == "request_pending"),
                "no card may be raised for a blocked destination; got {events:#?}"
            );
        }
    }

    fn assert_refused_as_instance_metadata(
        response: &str,
        events: &[serde_json::Value],
        host: &str,
        what: &str,
    ) {
        let (status, reason, line) = crate::blocked::tests::parse(response);
        assert_eq!(
            status, "HTTP/1.1 403 Forbidden by sandbox policy",
            "{what}: {response}"
        );
        assert_eq!(reason, Some("instance-metadata"), "{what}: {response}");
        assert!(
            line.contains(
                "Link-local and instance metadata addresses are never reachable from a sandbox."
            ),
            "{what}: {line}"
        );
        assert!(
            events.iter().any(|e| e["host"] == host
                && e["result"] == "failure"
                && e["metadata"]["reason"] == "instance-metadata"),
            "{what} must be audited as instance metadata; got {events:#?}"
        );
        assert!(
            !events.iter().any(|e| e["type"] == "request_pending"),
            "no card may be raised for the metadata floor; got {events:#?}"
        );
    }

    #[tokio::test]
    async fn a_link_local_device_is_refused_in_words_that_name_link_local() {
        let (state, mut rx) = test_state();
        install_catch_all_allow(&state);
        let response = proxy_door_answer(
            &state,
            b"GET http://169.254.10.20/ HTTP/1.1\r\nHost: 169.254.10.20\r\n\r\n",
        )
        .await;
        let events = drain_audit_lines(&mut rx);
        assert_refused_as_instance_metadata(&response, &events, "169.254.10.20", "a printer");
    }

    #[tokio::test]
    async fn the_metadata_floor_is_refused_as_instance_metadata_on_every_door() {
        let (state, mut rx) = test_state();
        install_catch_all_allow(&state);
        for (request, host) in [
            (
                &b"CONNECT 168.63.129.16:443 HTTP/1.1\r\nHost: 168.63.129.16:443\r\n\r\n"[..],
                "168.63.129.16",
            ),
            (
                b"CONNECT metadata.google.internal:80 HTTP/1.1\r\n\r\n",
                "metadata.google.internal",
            ),
            (
                b"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
                "169.254.169.254",
            ),
            (
                b"GET https://100.100.100.200/latest/meta-data/ HTTP/1.1\r\nHost: 100.100.100.200\r\n\r\n",
                "100.100.100.200",
            ),
        ] {
            let what = String::from_utf8_lossy(request).into_owned();
            let response = proxy_door_answer(&state, request).await;
            let events = drain_audit_lines(&mut rx);
            assert_refused_as_instance_metadata(&response, &events, host, &what);
        }
    }

    #[tokio::test]
    async fn a_name_that_resolves_to_the_metadata_floor_is_refused_at_the_dial() {
        let (state, mut rx) = test_state_on(TestNetwork::Resolving {
            name: "wire.example",
            to: "168.63.129.16".parse().unwrap(),
        });
        install_catch_all_allow(&state);
        let response = proxy_door_answer(
            &state,
            b"GET http://wire.example/machine HTTP/1.1\r\nHost: wire.example\r\n\r\n",
        )
        .await;
        let events = drain_audit_lines(&mut rx);
        assert_refused_as_instance_metadata(&response, &events, "wire.example", "a rebound name");
    }

    #[tokio::test]
    async fn the_transparent_door_refuses_the_metadata_floor_with_403() {
        let (state, mut rx) = test_state();
        install_catch_all_allow(&state);
        let (mut client, server) = socket_pair().await;
        let dst: SocketAddr = "169.254.169.254:80".parse().unwrap();
        let state_for_handler = state.clone();
        tokio::spawn(
            async move { serve_egress(server, dst, test_actor(), state_for_handler).await },
        );
        client
            .write_all(b"GET /latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n")
            .await
            .unwrap();
        let response = read_response(&mut client).await;
        let events = drain_audit_lines(&mut rx);
        assert_eq!(
            crate::blocked::tests::parse(&response).1,
            Some("instance-metadata"),
            "{response}"
        );
        assert!(
            events.iter().any(|e| e["result"] == "failure"
                && e["metadata"]["reason"] == "instance-metadata"),
            "{events:#?}"
        );
    }

    #[tokio::test]
    async fn no_tcp_rule_opens_the_metadata_floor() {
        let (state, mut rx) = test_state();
        install_tcp_rules(
            &state,
            r#"[{"match": "168.63.129.16:80", "verdict": "allow"}]"#,
        );
        let dst: SocketAddr = "168.63.129.16:80".parse().unwrap();
        let decision = tcp_egress_verdict(&state, "168.63.129.16", 80, None).expect("the rule");
        let (_client, server) = socket_pair().await;
        handle_raw_passthrough(server, dst, &decision, &state, &test_actor())
            .await
            .unwrap();
        let events = drain_audit(&mut rx);
        assert!(
            events
                .iter()
                .any(|e| e["metadata"]["reason"] == "instance-metadata"),
            "the floor must refuse it whatever the rule says; got {events:#?}"
        );
    }

    const EVERY_PORT_EVERYWHERE: &str = r#"[
        {"match": "0.0.0.0/0:*", "verdict": "allow"},
        {"match": "[::/0]:*", "verdict": "allow"},
        {"match": "*:*", "verdict": "allow"}
    ]"#;

    #[tokio::test]
    async fn no_any_port_tcp_rule_opens_the_metadata_floor() {
        let (state, mut rx) = test_state();
        install_tcp_rules(&state, EVERY_PORT_EVERYWHERE);
        for dst in ["169.254.169.254:80", "168.63.129.16:8443"] {
            let dst: SocketAddr = dst.parse().unwrap();
            let (_client, server) = socket_pair().await;
            serve_egress(server, dst, test_actor(), state.clone())
                .await
                .unwrap();
            let events = drain_audit(&mut rx);
            assert!(
                events
                    .iter()
                    .any(|e| e["result"] == "failure"
                        && e["metadata"]["reason"] == "instance-metadata"),
                "{dst}: the floor must refuse it under an any-port allow; got {events:#?}"
            );
            assert!(
                !events.iter().any(|e| e["result"] == "success"),
                "{dst}: nothing may be spliced; got {events:#?}"
            );
        }
        // A fresh state, so the audit dedup cannot fold this into the refusal above.
        let (state, mut rx) = test_state();
        install_tcp_rules(&state, EVERY_PORT_EVERYWHERE);
        let response = proxy_door_answer(
            &state,
            b"CONNECT 168.63.129.16:8443 HTTP/1.1\r\nHost: 168.63.129.16:8443\r\n\r\n",
        )
        .await;
        let events = drain_audit_lines(&mut rx);
        assert_refused_as_instance_metadata(
            &response,
            &events,
            "168.63.129.16",
            "CONNECT under an any-port allow",
        );
    }

    #[tokio::test]
    async fn an_any_port_tcp_allow_splices_a_tls_connection_raw() {
        // The tcp table decides before the protocol peek, so a TLS ClientHello
        // on any port reaches the origin byte for byte instead of being MITM'd.
        use tokio::io::AsyncReadExt;
        let hello = b"\x16\x03\x01\x00\x05hello";
        for target in ["203.0.113.7:443", "203.0.113.7:2222"] {
            let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (state, mut rx) = test_state_on(TestNetwork::Reaching {
                target: target.parse().unwrap(),
                origin: origin.local_addr().unwrap(),
            });
            install_tcp_rules(&state, EVERY_PORT_EVERYWHERE);
            tokio::spawn(async move {
                let (mut conn, _) = origin.accept().await.unwrap();
                let mut buf = [0u8; 10];
                conn.read_exact(&mut buf).await.unwrap();
                conn.write_all(&buf).await.unwrap();
            });
            let (mut client, server) = socket_pair().await;
            let state_for_handler = state.clone();
            let dst: SocketAddr = target.parse().unwrap();
            tokio::spawn(async move {
                serve_egress(server, dst, test_actor(), state_for_handler).await
            });
            client.write_all(hello).await.unwrap();
            let mut echoed = [0u8; 10];
            tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut echoed))
                .await
                .unwrap_or_else(|_| panic!("{target}: the origin answers through the splice"))
                .unwrap();
            assert_eq!(&echoed, hello, "{target}");
            let events = drain_audit(&mut rx);
            assert!(
                events
                    .iter()
                    .any(|e| e["result"] == "success" && e["action"] == format!("CONNECT {target}")),
                "{target}: the splice is audited; got {events:#?}"
            );
        }
    }

    #[tokio::test]
    async fn an_admitted_https_request_whose_dial_fails_is_answered_with_502() {
        // The pipeline judged the request and then could not reach the origin;
        // the client must hear so rather than be left with a closed socket.
        let (state, mut rx) = test_state();
        install_catch_all_allow(&state);
        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            handle_https_forward(
                server,
                "nonexistent.invalid:443",
                b"GET https://nonexistent.invalid/ HTTP/1.1\r\nHost: nonexistent.invalid\r\n\r\n"
                    .to_vec(),
                &state_for_handler,
                &test_actor(),
            )
            .await
        });

        use tokio::io::AsyncReadExt;
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut response))
            .await
            .expect("the door must answer once the dial fails")
            .unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 502"), "{response:?}");
        assert!(
            response.contains("\r\nProxy-Status: sandbox; error=dns_error\r\n"),
            "the client is told why, as on the CONNECT door: {response:?}"
        );
        assert!(handler.await.unwrap().is_err());
        assert!(
            drain_audit_lines(&mut rx)
                .iter()
                .any(|e| e["result"] == "error" && e["status_code"] == 502),
        );
    }

    #[test]
    fn a_dial_the_guard_refused_is_answered_as_a_refusal() {
        let refused: Box<dyn std::error::Error + Send + Sync> = Box::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            crate::egress::EgressRefused::Rule("10.0.0.5:443".parse().unwrap()),
        ));
        let (response, audit) = dial_failure_response(
            None,
            refused.as_ref(),
            "203.0.113.80:443",
            "GET /v1/x?q=1 HTTP/1.1",
        );
        assert_eq!(
            audit,
            DialAudit::Refused(DialRefusal {
                reason: "policy-deny",
                destination: "10.0.0.5:443".to_string(),
            }),
            "a rule refusal is audited by the address the rule refused, as on the CONNECT door"
        );
        crate::blocked::tests::assert_blocked(
            &String::from_utf8(response).unwrap(),
            crate::blocked::BlockReason::PolicyDeny,
            "Blocked by sandbox egress policy: GET 203.0.113.80/v1/x \
             (reason: policy-deny). This is not a response from 203.0.113.80.",
        );
        for head in [
            "GET https://h/x?t=a/b HTTP/1.1",
            "GET https://h?t=a/b HTTP/1.1",
        ] {
            let (response, _) = dial_failure_response(None, refused.as_ref(), "h:443", head);
            let response = String::from_utf8(response).unwrap();
            let line = crate::blocked::tests::parse(&response).2;
            assert!(
                !line.contains("t=") && !line.contains("/b"),
                "{head}: {line}"
            );
        }
        let failed: Box<dyn std::error::Error + Send + Sync> = "handshake failed".into();
        assert_eq!(
            dial_failure_response(None, failed.as_ref(), "h:443", "GET / HTTP/1.1").1,
            DialAudit::Error(502)
        );
    }

    #[test]
    fn a_dial_the_floor_refused_on_the_https_forward_door_is_a_blocked_destination() {
        let refused: Box<dyn std::error::Error + Send + Sync> = Box::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            crate::egress::EgressRefused::Floor("127.0.0.1:443".parse().unwrap()),
        ));
        let (response, audit) = dial_failure_response(
            None,
            refused.as_ref(),
            "127.0.0.1.nip.io:443",
            "GET https://127.0.0.1.nip.io/ HTTP/1.1",
        );
        assert_eq!(
            audit,
            DialAudit::Refused(DialRefusal {
                reason: "blocked-destination",
                destination: "127.0.0.1.nip.io:443".to_string(),
            }),
            "audited as the door audits a literal loopback target"
        );
        assert!(
            String::from_utf8(response)
                .unwrap()
                .starts_with("HTTP/1.1 403 "),
        );
    }

    #[test]
    fn a_tls_setup_that_failed_after_the_dial_is_a_plain_bad_gateway() {
        // tokio-rustls returns a handshake failure as an io::Error that wraps the rustls::Error.
        let handshake: Box<dyn std::error::Error + Send + Sync> = Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
        ));
        let (response, audit) = dial_failure_response(
            None,
            handshake.as_ref(),
            "x.example:443",
            "GET https://x.example/ HTTP/1.1",
        );
        assert_eq!(audit, DialAudit::Error(502));
        assert_eq!(response, BAD_GATEWAY_RESPONSE);
    }

    #[tokio::test]
    async fn a_dial_host_egress_refuses_for_the_hosts_own_address_names_no_address_on_either_door()
    {
        use crate::egress::Egress;
        let own = || async {
            crate::egress::HostEgress
                .connect("127.0.0.1:443".parse().unwrap())
                .await
                .expect_err("the host's own address is refused before any dial")
        };
        let blocked = || DialRefusal {
            reason: "blocked-destination",
            destination: "host.docker.internal:443".to_string(),
        };

        let (connect, refused) =
            connect_dial_failure_response(None, "host.docker.internal:443", &own().await);
        let connect = String::from_utf8(connect).unwrap();
        assert_eq!(refused, Some(blocked()));
        assert!(!connect.contains("127.0.0.1"), "{connect}");

        let failed: Box<dyn std::error::Error + Send + Sync> = Box::new(own().await);
        let (forward, audit) = dial_failure_response(
            None,
            failed.as_ref(),
            "host.docker.internal:443",
            "GET https://host.docker.internal/ HTTP/1.1",
        );
        let forward = String::from_utf8(forward).unwrap();
        assert_eq!(audit, DialAudit::Refused(blocked()));
        assert!(forward.starts_with("HTTP/1.1 403 "), "{forward}");
        assert!(!forward.contains("127.0.0.1"), "{forward}");
    }

    #[test]
    fn a_dial_the_os_refused_on_the_https_forward_door_is_a_failed_dial() {
        // `connect` itself can fail with EACCES or EPERM; no rule refused it.
        let failed: Box<dyn std::error::Error + Send + Sync> =
            Box::new(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        let (response, audit) =
            dial_failure_response(None, failed.as_ref(), "x.example:443", "GET / HTTP/1.1");
        let response = String::from_utf8(response).unwrap();
        assert_eq!(audit, DialAudit::Error(502), "{response}");
        assert!(
            response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "{response}"
        );
        assert!(
            response.contains("\r\nProxy-Status: sandbox; error=destination_unavailable\r\n"),
            "{response}"
        );
    }

    #[tokio::test]
    async fn an_https_forward_a_tcp_cidr_rule_refuses_at_the_dial_is_audited_by_the_address_it_refused()
     {
        // Audited by the name as an error, the refusal was never listed as one,
        // and a CIDR rule could not have matched it anyway.
        let (state, mut rx) = test_state_on(TestNetwork::Resolving {
            name: "db.internal",
            to: "10.1.2.3".parse().unwrap(),
        });
        install_catch_all_allow(&state);
        install_tcp_rules(
            &state,
            r#"[{"match": "10.0.0.0/8:443", "verdict": "deny"}]"#,
        );
        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            handle_https_forward(
                server,
                "db.internal:443",
                b"GET https://db.internal/v1 HTTP/1.1\r\nHost: db.internal\r\n\r\n".to_vec(),
                &state_for_handler,
                &test_actor(),
            )
            .await
        });

        let response = read_response(&mut client).await;
        assert!(
            response.starts_with("HTTP/1.1 403 Forbidden by sandbox policy\r\n"),
            "{response}"
        );
        assert!(
            response.contains("GET db.internal/v1"),
            "the client is told the request it sent: {response}"
        );
        let _ = handler.await.unwrap();
        assert_eq!(
            refusal_events(&mut rx),
            [host_only_refusal(
                "10.1.2.3:443",
                Some("policy-deny"),
                &test_actor()
            )]
        );
    }

    #[tokio::test]
    async fn a_raw_https_forward_the_dial_guard_refuses_is_answered_with_403() {
        // The tcp claim binds `db.internal` through its pin, and the pin lapses
        // while the card is up, so the approved dial meets the CIDR deny on the
        // address. That is a policy refusal and must read as one, as on the
        // inspected path, not as a gateway that failed.
        let (state, mut rx) = test_state();
        install_tcp_rules(
            &state,
            r#"[{"match": "db.internal:443", "verdict": "ask"},
                {"match": "203.0.113.0/24:443", "verdict": "deny"}]"#,
        );
        pin_dns_answers(
            &state,
            &["203.0.113.80".parse().unwrap()],
            "db.internal",
            300,
            0,
        );

        let (mut client, server) = socket_pair().await;
        let state_for_handler = state.clone();
        let handler = tokio::spawn(async move {
            handle_https_forward(
                server,
                "203.0.113.80:443",
                b"GET https://203.0.113.80/ HTTP/1.1\r\nHost: 203.0.113.80\r\n\r\n".to_vec(),
                &state_for_handler,
                &test_actor(),
            )
            .await
        });

        let prompt = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("the ask must raise a card")
            .unwrap();
        let prompt: serde_json::Value = serde_json::from_str(&prompt).unwrap();
        assert_eq!(prompt["type"], "request_pending");
        state.policy.write().unwrap().pins.clear();
        assert!(crate::gate::resolve_pending(
            &state,
            prompt["id"].as_str().unwrap(),
            crate::protocol::Decision::AllowOnce,
        ));

        let response = read_response(&mut client).await;
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "a policy refusal at the dial is a 403; got {response:?}"
        );
        assert!(handler.await.unwrap().is_err());
        let events = drain_audit_lines(&mut rx);
        assert!(
            events
                .iter()
                .any(|e| e["action"] == "CONNECT 203.0.113.80:443"
                    && e["result"] == "failure"
                    && e["status_code"] == 403
                    && e["metadata"]["reason"] == "policy-deny"),
            "the refusal must be audited as one, by the address the rule refused; got {events:#?}"
        );
        assert!(
            !events.iter().any(|e| e["status_code"] == 502),
            "nothing may record it as a gateway failure; got {events:#?}"
        );
    }
}
