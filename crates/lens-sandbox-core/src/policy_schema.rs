//! Public policy types for JSON Schema generation.
//!
//! These types define the policy document the sandbox accepts. They serve as the
//! canonical schema for validating policies across components (sandbox, API, CLI, UI).
//!
//! Transport-only fields (proxyUpstream, proxyUpstreamPlainHttp, proxyCaCert, minProtocolDate) are intentionally
//! excluded — they're filled by the server, not part of the policy definition.

use std::collections::{BTreeMap, HashMap};

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};

use crate::protocol::TempFile;

/// Deserialize a `Vec<T>` that tolerates JSON `null` by returning an empty vec.
/// `#[serde(default)]` only handles absent keys, not explicit `null` values.
fn deserialize_null_as_empty_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<Vec<T>>::deserialize(deserializer).map(|opt| opt.unwrap_or_default())
}

/// The sandbox policy document.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDocument {
    /// Network routing rules and default verdict + transport.
    #[serde(default)]
    pub network: Option<NetworkPolicy>,

    /// Credentials delivered to the sandbox. Each entry carries a `kind`
    /// discriminator: `static` for fixed-value injection (header / URI
    /// placeholder), `awsSigv4` for MITM SigV4 re-signing.
    #[serde(default)]
    pub credentials: Option<Vec<Credential>>,

    /// Environment variables set in the sandbox.
    #[serde(default)]
    pub env: Option<HashMap<String, String>>,

    /// Files written into the sandbox before execution.
    #[serde(default)]
    pub files: Option<Vec<TempFile>>,

    /// Optional LLM routing: send a request the sandbox addressed to one LLM
    /// API to a different backend, and translate the wire format on the way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm: Option<LlmPolicy>,

    /// Optional package gate: refuse a package download that is on the
    /// known-malicious package list the embedder supplies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_gate: Option<PackageGatePolicy>,
}

/// The registries whose package downloads the proxy checks.
///
/// The proxy terminates TLS to every registry host here, and compares each
/// download with the list the embedder sets through
/// `ProxyState::set_package_blocklist`. Until a list is set, a download from
/// one of these registries is refused. Other requests to the registry, such as
/// metadata, pass unchecked. An `egress.tcp` rule for a registry host is a raw
/// splice, so the proxy cannot check what it carries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackageGatePolicy {
    #[serde(default)]
    pub registries: Vec<PackageRegistry>,
}

/// One registry the package gate checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackageRegistry {
    /// The host the registry serves downloads from, with `:port` when it is
    /// not the default port of the scheme.
    pub host: String,

    pub ecosystem: PackageEcosystem,

    /// The path under which the registry uses the standard layout of its
    /// ecosystem, such as `/artifactory/api/npm/npm-remote`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,

    /// Package-name globs this registry does not check: internal packages
    /// whose names a public package also uses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PackageEcosystem {
    Npm,
    Pypi,
    Crates,
}

impl PackageEcosystem {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Pypi => "pypi",
            Self::Crates => "crates",
        }
    }
}

/// Where LLM requests go, and what they are translated into.
///
/// This block **redirects, it does not grant**. The backend host is an ordinary
/// destination: it still needs its own [`Egress::http`] rule, and the request
/// still passes every rule on that route. It also names no credential — the
/// [`credentials`](PolicyDocument::credentials) list stays the one place that
/// decides what a host is sent. A redirect drops the credential the sandbox
/// wrote and injects the backend's own, so the key for the API the agent
/// thought it called never reaches the backend.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LlmPolicy {
    /// The backends routes can name. Every [`LlmRoute::backend`] must name one
    /// of these; an unknown id fails the policy.
    #[serde(default)]
    pub backends: Vec<LlmBackend>,

    /// Ordered routes, first match wins.
    #[serde(default)]
    pub routes: Vec<LlmRoute>,
}

/// One LLM backend: where the request goes, and what model it asks for there.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LlmBackend {
    /// Identifier a route points at.
    pub id: String,

    /// Full `https://host[:port]/path` URL of the backend endpoint. The scheme
    /// must be `https`: the proxy re-encrypts to the backend, and a plain-HTTP
    /// backend would carry the injected credential in the clear.
    pub url: String,

    /// Ordered model-name rules, first match wins. Each entry maps the model the
    /// sandbox asked for to the model this backend serves. A name no entry
    /// covers is sent unchanged — many OpenAI-compatible servers serve one model
    /// and ignore the field.
    #[serde(default)]
    pub model_map: Vec<LlmModelMapping>,

    /// What this backend accepts. A request that needs more than it declares is
    /// denied, not quietly cut down: an agent that asked for tools and got prose
    /// cannot tell the difference between a backend that has none and a model
    /// that chose not to use them.
    #[serde(default)]
    pub capabilities: LlmCapabilities,
}

/// One first-match-wins model-name rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LlmModelMapping {
    /// Glob over the model name the sandbox asked for (`claude-haiku-*`, `*`).
    #[serde(rename = "match")]
    pub match_pattern: String,

    /// Model name to ask the backend for.
    pub model: String,
}

/// The parts of a request a backend can serve. Every field defaults to true, so
/// an omitted `capabilities` block promises a backend that accepts everything —
/// which is what an OpenAI-compatible frontier model does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LlmCapabilities {
    /// The backend can be given tools and can call them.
    #[serde(default = "enabled")]
    pub tools: bool,

    /// The backend accepts images in a message.
    #[serde(default = "enabled")]
    pub images: bool,
}

fn enabled() -> bool {
    true
}

impl Default for LlmCapabilities {
    fn default() -> Self {
        Self {
            tools: true,
            images: true,
        }
    }
}

/// A single first-match-wins LLM route.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LlmRoute {
    /// The requests this route claims.
    #[serde(rename = "match")]
    pub match_request: LlmRouteMatch,

    /// The translation applied to the request and to the answer.
    pub translate: LlmTranslation,

    /// [`LlmBackend::id`] of the backend that serves these requests.
    pub backend: String,

    /// Human-readable description of this route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// The requests one [`LlmRoute`] claims. Every field that is set must match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LlmRouteMatch {
    /// Host the sandbox addressed, as a domain pattern (`api.anthropic.com`,
    /// `*.anthropic.com`).
    pub domain: String,

    /// URL path glob, matched exactly as [`HttpRule::path`] is.
    pub path: String,

    /// Glob over the model name in the request body. Omit to claim every model
    /// the domain and path cover — which is how one route sends a whole API to
    /// one backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

/// The wire formats a route translates between.
///
/// Any pair is allowed, including a pair that names the same format twice. That
/// is a route which changes only where the request goes: nothing in the body is
/// rewritten but the model it names, and the backend is reached with its own
/// credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LlmTranslation {
    /// The format the sandbox speaks, and the format its answer is written in.
    pub from: LlmFormat,

    /// The format the backend speaks.
    pub to: LlmFormat,
}

/// A wire format the proxy can read and write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum LlmFormat {
    /// Anthropic Messages, `POST /v1/messages`.
    AnthropicMessages,
    /// OpenAI Chat Completions, `POST /v1/chat/completions`.
    OpenaiChat,
    /// OpenAI Responses, `POST /v1/responses`.
    OpenaiResponses,
}

/// Network policy controlling what the sandbox can reach.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct NetworkPolicy {
    /// **Deprecated** — use [`egress.http`](Egress::http). Accepted as a
    /// back-compat alias: when both are present, `egress.http` wins. Ordered
    /// list of application-layer route rules (first match wins).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_routes: Option<Vec<RouteRule>>,

    /// Egress rules grouped by the layer they filter at. Optional so older
    /// policies that only set the deprecated top-level `allowedRoutes` still
    /// parse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<Egress>,

    /// Verdict for destinations not matching any rule.
    pub default_verdict: Verdict,

    /// Transport applied when the default verdict is `allow`. Ignored when the
    /// default verdict is `deny`.
    pub default_transport: Transport,
}

/// Egress rules split by the protocol at which the destination is filtered.
///
/// - [`http`](Self::http) filters by hostname and can see and rewrite the
///   payload (HTTP rules, TLS termination, credential injection).
/// - [`tcp`](Self::tcp) filters by IP/CIDR and port and never inspects the
///   payload — an opaque byte splice for non-HTTP services.
/// - [`udp`](Self::udp) governs datagrams, which the other two never see.
///
/// `tcp` is a pre-filter: whatever it claims, it governs, and its verdict is
/// final. Only a destination no `tcp` rule matches falls through to `http`.
///
/// Hostname `tcp` rules apply however the traffic reaches the proxy. An IP/CIDR
/// rule can only match an address, so when the workload connects by name it
/// binds after resolution — in time to deny the connection, but not to grant a
/// raw splice, and only where the sandbox resolves the name itself. A route the
/// `http` table sends over `upstream` transport is tunnelled to Lens Sandbox
/// unresolved, so no IP/CIDR rule sees it. Write a hostname rule whenever you
/// want a `tcp` rule to bind by name.
///
/// So a `tcp` allow turns off HTTP rules, credential injection, and inspection
/// for the port it names — that is what asking for a raw splice means. A `tcp`
/// rule with a numbered port leaves every other port of its host to `http`:
/// `db.internal:5432` in `tcp` leaves `db.internal:443` to `http`. A `tcp` allow
/// that names every port (`db.internal:*`) takes every port of its host from
/// `http`, so no `http` rule for that host applies. An overlap is allowed, and
/// logged at load.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Egress {
    /// Application-layer (hostname + HTTP/TLS) route rules, first match wins.
    /// Same rule type as the deprecated top-level `allowedRoutes`.
    #[serde(default)]
    pub http: Vec<RouteRule>,

    /// Raw TCP rules, first match wins. Each matches a destination by IP/CIDR
    /// or hostname scoped to a required port, and splices the connection
    /// through opaquely — no protocol classification, no TLS interception, no
    /// HTTP rules. Intended for databases, brokers, and caches, including those
    /// that speak TLS (the connection is not intercepted, so pinning works).
    ///
    /// A hostname rule permits its own DNS lookup and pins the resolved IPs, so
    /// it needs no paired [`http`](Self::http) rule (see [`TcpEgressRule`]).
    #[serde(default)]
    pub tcp: Vec<TcpEgressRule>,

    /// Raw UDP rules, first match wins. Matched exactly as [`tcp`](Self::tcp)
    /// is — by IP/CIDR or hostname, always scoped to a port — and never
    /// inspected. UDP is a different protocol from the other two tables, so
    /// this list cannot collide with them: it alone decides what leaves the
    /// sandbox as a datagram.
    ///
    /// UDP is denied unless a rule here allows it. [`default_verdict`] does not
    /// reach this table: it governs destinations the *connection* tables did
    /// not name, and reading it as a datagram grant would open every UDP port
    /// of every policy that allows by default.
    ///
    /// [`default_verdict`]: NetworkPolicy::default_verdict
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(extend("default" = []))]
    pub udp: Vec<UdpEgressRule>,
}

/// A single first-match-wins raw-TCP egress rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TcpEgressRule {
    /// Destination as `ip:port`, `cidr:port`, or `hostname:port` (e.g.
    /// `10.20.5.10:6379`, `10.20.0.0/24:5432`, `[2001:db8::/32]:5432`,
    /// `db.internal:5432`). A port is **required** — a raw connection is spliced
    /// opaquely with no inspection, so a pattern without a port is rejected and
    /// fails the policy closed. Every port is written on purpose as `*`:
    /// `*:*`, `db.internal:*`, `0.0.0.0/0:*`, `[::/0]:*` (an IPv6 address or
    /// CIDR is bracketed, as with a numbered port).
    ///
    /// Rules are first-match in list order, whatever their port: a
    /// `db.internal:443` rule decides port 443 only when it comes before
    /// `db.internal:*`. No rule reaches an instance metadata or link-local
    /// address, any-port rules included.
    ///
    /// IP/CIDR patterns match the resolved destination directly at connect
    /// time. Hostname patterns can only match via DNS forward-pinning: the DNS
    /// stub permits the lookup for a matching hostname rule, then pins the
    /// resolved A-record IPs so the raw TCP layer admits the follow-up
    /// connection. A hostname rule is self-sufficient — it gates its own DNS
    /// lookup, so no paired [`http`](Egress::http) rule is required.
    #[serde(rename = "match")]
    pub match_pattern: String,

    /// Policy verdict: allow, deny, or ask.
    pub verdict: Verdict,

    /// Restrict this rule to connections initiated by specific binaries. Same
    /// semantics as [`RouteRule::binaries`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binaries: Option<Vec<String>>,

    /// Human-readable description of this rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// A single first-match-wins raw-UDP egress rule.
///
/// The fields are [`TcpEgressRule`]'s, and a destination is matched the same
/// way, including DNS forward-pinning for a hostname pattern. What differs is
/// what a rule can promise, because UDP carries no connection:
///
/// - There is nothing to hold open, so an `ask` verdict cannot suspend the
///   datagram that raised it — see [`Verdict::Ask`].
/// - A verdict is decided once per flow, keyed by address and port. A flow is
///   not a kernel object the way a connection is, so a source port freed by one
///   process and taken by another inherits the decision until the flow expires.
/// - [`binaries`](Self::binaries) needs the sending socket to still be open when
///   the datagram is judged. A program that sends and exits at once (statsd,
///   syslog) cannot be identified, and fails closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct UdpEgressRule {
    /// Destination as `ip:port`, `cidr:port`, or `hostname:port`. A port is
    /// **required**, exactly as in [`TcpEgressRule::match_pattern`], and for the
    /// same reason: a datagram is forwarded uninspected, so a portless grant
    /// would be too broad. Unlike there, every port (`:*`) is refused.
    ///
    /// Port `53` is refused. Every unmarked DNS datagram is claimed by the
    /// sandbox's own DNS stub before any rule here can see it, so such a rule
    /// could never take effect — and a rule that cannot match is worse than no
    /// rule, because a dead `deny` fails open.
    #[serde(rename = "match")]
    pub match_pattern: String,

    /// Policy verdict: allow, deny, or ask.
    pub verdict: Verdict,

    /// Restrict this rule to datagrams sent by specific binaries. Same
    /// semantics as [`RouteRule::binaries`], with the caveat above.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binaries: Option<Vec<String>>,

    /// Human-readable description of this rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Verdict for a matched route or as default: should the connection be allowed,
/// blocked, or held for developer approval?
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// Allow the connection using `transport`.
    Allow,
    /// Block the connection. `transport` is ignored.
    Deny,
    /// Suspend the request and prompt the developer; on approval, allow using
    /// `transport`. Only meaningful in interactive environments (local CLI
    /// relay); remote/unattended consumers should keep using `Deny` so
    /// requests fail closed without waiting for a human.
    ///
    /// On a [`UdpEgressRule`] there is no request to suspend, so the datagram
    /// that raised the dialog is dropped and the answer governs the ones that
    /// follow. A client that retries — which is every client that expects a
    /// reply — gets through on the retry.
    Ask,
}

/// How an allowed connection reaches its destination — through the Lens Sandbox
/// upstream proxy or by direct egress from the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// Route through the upstream Lens Sandbox proxy (audit, credential injection,
    /// usage tracking).
    Upstream,
    /// Direct egress from the sandbox (no proxy).
    Direct,
}

/// URI scheme a route rule applies to. When omitted on a rule, the rule matches
/// both schemes; when set, only requests with that scheme match. CONNECT is
/// always `https`; HTTP forward-proxy requests are always `http`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    Http,
    Https,
}

/// A single first-match-wins route rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RouteRule {
    /// Domain pattern, wildcard (*.github.com), CIDR (10.0.0.0/8), or host:port.
    #[serde(rename = "match")]
    pub match_pattern: String,

    /// Policy verdict: allow or deny.
    pub verdict: Verdict,

    /// Transport for the connection when allowed. Required on every rule;
    /// ignored when `verdict` is `deny`.
    pub transport: Transport,

    /// Restrict this rule to a specific URI scheme (`http` or `https`).
    /// When omitted, the rule matches both schemes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<Scheme>,

    /// Human-readable description of this rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// When true, the proxy terminates client TLS and forwards through the tunnel.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(extend("default" = false))]
    pub tls_terminate: bool,

    /// Forwarding config for tunnel-routed connections (mTLS bridge).
    /// Server-injected — not set in user-defined policies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward: Option<ForwardConfig>,

    /// HTTP-level rules, one line each. On an `allow` or `ask` rule, only the
    /// requests a line covers are admitted (deny-by-default); absent or empty,
    /// every request to the destination is.
    ///
    /// On a `deny` rule, the lines are its **refused calls**: the rule refuses
    /// only the requests a line covers, and takes no part in choosing the rule
    /// that decides a destination. Every request any door reads to a
    /// destination its `match` (and `scheme`) covers is checked against them
    /// before any other rule, whatever their order, and no `allow` lifts one.
    /// A destination a refused call covers always has its requests read: the
    /// proxy terminates TLS for it even where the rule that admits it does not
    /// set `tlsTerminate`. A refused request is answered `403` with
    /// `X-Sandbox-Blocked: refused-call`. A refused-calls rule may not carry
    /// `binaries`, and its `refusal`, if any, gives the reason `refused-call`.
    /// Each line sets at least one of `method`, `path`, `headers`, `query`,
    /// `form`, `json` and `graphql` (a string); `mcp` is refused on it for now.
    ///
    /// A line that sets `form`, `json` or `graphql` reads the body, and only
    /// once its other fields match. The body is read in the format the field
    /// names, whatever `Content-Type` says, at most
    /// [`crate::http_body::MAX_REFUSED_CALL_BODY_BYTES`] once
    /// `Transfer-Encoding` is undone, never decompressed, and sent upstream
    /// unchanged once read (a chunked body as one `Content-Length` body). An
    /// empty or missing body holds nothing: no field, no member, no root field
    /// (nor does a URL with no `query` parameter), so a line that names one
    /// does not match it. A body that is present but cannot be read is
    /// refused, and the body of the `403` says why after the reason:
    /// `Could not check it: the body is over the limit`
    /// (`body_too_large`), `the body is compressed` (`body_compressed`, a
    /// body under a `Content-Encoding` other than `identity`; an absent one is
    /// empty whatever its coding), `the body is not JSON`,
    /// `GraphQL` or `a form` (`body_not_format`, a body that does not parse or a
    /// persisted query sent by its hash alone), or `the body is a stream`
    /// (`body_stream`, a request that upgrades its connection). The audit
    /// carries the code as `metadata.unchecked`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(extend("default" = []))]
    pub rules: Vec<HttpRule>,

    /// Restrict this rule to connections initiated by specific binaries.
    /// When omitted, the rule matches any caller. When present, the connecting
    /// process's executable path — or any ancestor's path up to `init` — must
    /// equal one of the listed absolute paths (e.g. `/usr/bin/curl`). Paths are
    /// matched against the kernel-resolved `/proc/<pid>/exe` target, so list the
    /// canonical binary path, not a symlink or PATH shim.
    ///
    /// The filter scopes the whole rule regardless of `verdict`: a rule whose
    /// host matches but whose binary filter excludes the caller fails closed —
    /// the connection is denied rather than falling through to the default
    /// action. On a `deny` rule this means every caller reaching the host is
    /// denied (the listed binaries by verdict, the rest by fail-closed), so
    /// `binaries` is only meaningful on `allow` rules.
    ///
    /// Once a binary-scoped rule claims a host, a later *unrestricted* `allow`
    /// or `ask` for the same host does not re-open it for the excluded caller
    /// (the excluded caller is denied, not prompted). To grant several
    /// binaries, list them together or add more binary-scoped rules; order an
    /// unrestricted rule before the scoped one only if you intend it to win for
    /// everyone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binaries: Option<Vec<String>>,

    /// How the client is told this rule refused it, in place of `policy-deny`.
    /// Only a `deny` rule may carry it; on any other verdict it fails the
    /// policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<Refusal>,
}

/// What a `deny` rule tells the client it refused: the reason code its
/// response carries in `X-Sandbox-Blocked`, and a note its body adds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Refusal {
    /// The reason code, from the fixed set a policy may give.
    pub reason: RefusalReason,

    /// One clause the body adds after the reason, and ends with a full stop:
    /// 1 to 256 bytes of printable ASCII and spaces, with no surrounding spaces
    /// and no full stop of its own. Anything else fails the policy. The
    /// workload reads it, so it names nothing the workload may not know.
    #[schemars(length(min = 1, max = 256))]
    pub note: String,
}

/// A reason code a `deny` rule may give. The set is fixed, and a client
/// matches on the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RefusalReason {
    /// `connector-elsewhere`: a connector the sandbox was granted serves the
    /// destination, and its connection works only somewhere else.
    ConnectorElsewhere,
    /// `refused-call`: the request is one of a `deny` rule's refused calls.
    /// Only a `deny` rule with `rules` gives it, and such a rule gives no other.
    RefusedCall,
}

/// A request restriction within a route rule: the method and path it covers,
/// and for a GraphQL endpoint the operation it covers.
///
/// An unknown key fails the policy. Every field here narrows what the rule
/// admits, so a key serde could not place is a narrowing that would go missing:
/// a misspelt `graphql` or `mcp` would leave the bare method and path behind as
/// an unconditional allow.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpRule {
    /// HTTP method (GET, POST, * for any). Omit for any method. On a refused
    /// call the method is matched exactly, without regard to case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,

    /// URL path glob pattern (/api/v1/*, /health, ** for any). Omit for any path.
    ///
    /// On a refused call it is a path pattern: cut into segments at `/`, `*`
    /// within a segment matches any run of characters (`*:generate*`), and `**`
    /// as a whole segment matches zero or more segments. It must start with
    /// `/`. The request's path is normalized first: percent-encoded unreserved
    /// characters decoded, other escapes in uppercase hex, `.` and `..`
    /// segments removed, repeated `/` merged, and an encoded `/` kept in its
    /// segment. It is matched a second time with each encoded `/` (and `\`)
    /// read as a separator, and refused when either matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,

    /// Refused calls only: each named header's value against a value pattern,
    /// the name without regard to case. A value pattern is text in which `*`
    /// matches any run of characters, the empty one included; without `*` it
    /// matches only that exact value. A header the request does not carry
    /// matches nothing, `*` included; one it carries more than once matches
    /// when any of its values does. At least one name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<BTreeMap<String, String>>,

    /// Refused calls only: each named parameter of the query string,
    /// percent-decoded (`+` read both as itself and as a space), against a
    /// value pattern, as [`Self::headers`] reads a header. At least one name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<BTreeMap<String, String>>,

    /// Refused calls only: each named field of the body read as a form
    /// (`application/x-www-form-urlencoded`), decoded as [`Self::query`] is,
    /// against a value pattern. At least one name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form: Option<BTreeMap<String, String>>,

    /// Refused calls only: each named member of the body's top-level JSON
    /// object against a value pattern. A string matches by its text; a number,
    /// `true`, `false` or `null` as it is written; an object or an array
    /// matches no pattern but `*`. A member written twice matches when either
    /// value does; a body that is JSON but not an object carries no member. At
    /// least one name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json: Option<BTreeMap<String, String>>,

    /// Refused calls only: match the path and every value of the line without
    /// regard to case. Default `false`.
    #[serde(
        default,
        rename = "ignoreCase",
        skip_serializing_if = "std::ops::Not::not"
    )]
    #[schemars(extend("default" = false))]
    pub ignore_case: bool,

    /// GraphQL operation this rule covers. Set it only for a GraphQL endpoint:
    /// the proxy then reads the request body, because a GraphQL request puts
    /// the operation there and every call looks like the same `POST /graphql`.
    /// On an `allow` or `ask` line it is an object ([`GraphqlMatcher`]); on a
    /// refused call it is a string ([`GraphqlRule::RootFields`]), and each form
    /// is refused where the other belongs.
    ///
    /// A GraphQL rule is authoritative over the requests its `method` and
    /// `path` cover. Once one of them matches a request, only a GraphQL rule
    /// can admit it — a rule with no `graphql` block does not apply, even if
    /// its method and path also match. Without that, a broad `POST /**` allow
    /// beside a narrow GraphQL rule would leave the GraphQL rule with no
    /// effect.
    ///
    /// A request the proxy cannot read is denied, never passed on. This covers
    /// a compressed or `multipart/*` body, a body above the inspection limit, a
    /// document that does not parse, and a persisted query that carries no
    /// document.
    ///
    /// A GraphQL rule also covers the WebSocket that carries subscriptions, on
    /// an `https` connection that the proxy terminates. A rule whose
    /// `operationType` is `subscription` or `*` is the only thing that grants a
    /// `Connection: upgrade`, because a GraphQL rule is the only one that can go
    /// on judging what crosses the connection: every graphql-ws message the
    /// sandbox sends is matched against these same rules, and one that no rule
    /// permits closes the connection. A `query` rule that also matches the
    /// handshake head grants nothing, so writing one for HTTP does not hand out a
    /// socket by accident.
    ///
    /// The handshake drops the client's compression offer, because a compressed
    /// frame hides the operation. Plain `ws://` through the forward proxy stays
    /// refused: that door relays a response without reading it, so it cannot tell
    /// an accepted upgrade from a declined one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graphql: Option<GraphqlRule>,

    /// MCP operation this rule covers. Set it only for an MCP endpoint: the
    /// proxy then reads the request body, because an MCP request puts its method
    /// and its tool there and every call looks like the same `POST /mcp`.
    ///
    /// This governs a remote MCP server only. A server the agent launches as a
    /// child process speaks over its standard streams and never reaches this
    /// proxy, so no rule here can bound it.
    ///
    /// An MCP rule is authoritative over the requests its `method` and `path`
    /// cover, exactly as [`Self::graphql`] is. The two cannot be combined, on one
    /// rule or on one route: two body grammars over one request have no defined
    /// winner.
    ///
    /// A request the proxy cannot read is denied, never passed on. This covers a
    /// compressed or `multipart/*` body, a body above
    /// [`crate::http_body::MAX_JUDGED_BODY_BYTES`], a body that is not one
    /// JSON-RPC object, and a body carrying a duplicate key.
    ///
    /// An MCP rule never grants a `Connection: upgrade`, because MCP has no
    /// WebSocket. Its streams are ordinary SSE responses to a `POST`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpMatcher>,
}

/// The `graphql` field of an [`HttpRule`]: a string on a refused call, an
/// object on an `allow` or `ask` line. The route's verdict decides which one a
/// line may carry; the loader refuses the other (see `crate::routing`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum GraphqlRule {
    /// Refused calls only: a value pattern over each root field of the
    /// request's GraphQL operations, written `<operation type>.<field>`
    /// (`query.viewer`, `mutation.createIssue`, `mutation.*Token*`). The line
    /// matches when any root field of any operation does. Fragment spreads and
    /// inline fragments are expanded, an alias is not a field's name, and a
    /// directive such as `@skip` is ignored. The operations are read from the
    /// `query` parameters of the URL, on every method, and from the body.
    RootFields(String),
    /// `allow` and `ask` lines only: the operations the line admits.
    Operation(GraphqlMatcher),
}

impl GraphqlRule {
    /// The operations an `allow` or `ask` line admits, when this is that form.
    pub fn operation(&self) -> Option<&GraphqlMatcher> {
        match self {
            Self::Operation(matcher) => Some(matcher),
            Self::RootFields(_) => None,
        }
    }
}

impl From<GraphqlMatcher> for GraphqlRule {
    fn from(matcher: GraphqlMatcher) -> Self {
        Self::Operation(matcher)
    }
}

/// A string is a refused call's pattern and anything else is read as a
/// [`GraphqlMatcher`], so a misspelt key in an object keeps its own error
/// rather than the bare "did not match any variant" of an untagged enum.
impl<'de> Deserialize<'de> for GraphqlRule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RuleVisitor;
        impl<'de> serde::de::Visitor<'de> for RuleVisitor {
            type Value = GraphqlRule;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a root field pattern or a GraphQL operation object")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<GraphqlRule, E> {
                Ok(GraphqlRule::RootFields(value.to_string()))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<GraphqlRule, A::Error> {
                GraphqlMatcher::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map(GraphqlRule::Operation)
            }
        }
        deserializer.deserialize_any(RuleVisitor)
    }
}

/// The GraphQL operations one [`HttpRule`] covers. Every field that is set must
/// match the operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GraphqlMatcher {
    /// The operation type this rule covers. It is required, with `*` for any
    /// type: a rule that left the type out would read as a query but would
    /// also cover every mutation.
    pub operation_type: GraphqlOperationTypeMatcher,

    /// The operation name the document must declare, as a glob (`Viewer`,
    /// `Get*`). Omit to cover any name, an unnamed operation included.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_name: Option<String>,

    /// The root fields this rule permits, as globs.
    ///
    /// These bound the selection. They do not pick a part of it: **every** root
    /// field the operation selects must match one of the patterns. Thus
    /// `{ viewer deleteRepository }` does not satisfy a rule that lists only
    /// `viewer`. One rule must cover an operation alone — two rules that each
    /// permit one half of a selection do not combine.
    ///
    /// Omit to put no condition on the fields. A rule that names fields also
    /// denies every field it does not name, which includes introspection
    /// through `__schema`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,

    /// Conditions on the arguments a root field carries. Every entry must match.
    ///
    /// This is what binds an operation to a subject rather than to a shape:
    /// `repository(owner: "acme")` and `repository(owner: $o)` with
    /// `variables: {"o": "acme"}` both resolve to `acme`, and a condition reads
    /// the resolved value — what the server acts on.
    ///
    /// Each entry bounds the argument it names on the field it names, and says
    /// nothing about other arguments. A field whose arguments decide what it
    /// reaches needs one entry per argument that matters. Where a field occurs
    /// more than once — aliases and fragments both allow it — every occurrence
    /// must satisfy the entry, so `{ a: repository(owner: "acme") b:
    /// repository(owner: "other") }` cannot pass on the strength of its first
    /// half.
    ///
    /// # An entry needs a `fields` bound beside it
    ///
    /// An entry says nothing about an operation that does not select its field,
    /// so it is [`fields`](Self::fields) that decides what else the rule admits.
    /// A policy writing entries beside no `fields` is refused, and so is an entry
    /// naming a field that `fields` denies. Neither check can judge how tightly
    /// `fields` is written: with `fields: ["*"]`, an entry on `repository` leaves
    /// every other root field free. Draw that bound as narrowly as the rule needs
    /// to mean what it says.
    ///
    /// # What arguments cannot bound
    ///
    /// They bound the operation's entry points, not everything it reaches. A
    /// selection nested under a permitted field can leave the subject through
    /// arguments of its own or through no argument at all — a fork's `parent`,
    /// an `owner { repositories }`. Nor can they bound a mutation, whose subject
    /// is an opaque node id the caller can build offline. Only the credential's
    /// own scope bounds those, so a rule that must confine an agent to a subject
    /// pairs this with a token scoped to it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<GraphqlArgumentMatch>,
}

/// One condition on the arguments of one GraphQL root field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GraphqlArgumentMatch {
    /// The root field this condition reads, by exact name — never a glob, and
    /// never an alias. [`GraphqlMatcher::fields`] is what selects which fields a
    /// rule admits; a glob here would only spread one condition thinner.
    pub field: String,

    /// RFC 6901 JSON pointer to the argument, rooted at the field's arguments,
    /// so `/owner` reaches the `owner` argument and `/input/name` reaches inside
    /// an input object. A `/` inside a key is written `~1`, and a `~` is written
    /// `~0`. See [`McpArgumentMatch::pointer`] for why a pointer and not a
    /// dotted path.
    ///
    /// An argument given as a variable is resolved from the request's
    /// `variables` before the pointer reads it. A variable the request does not
    /// supply resolves to nothing and so does not match.
    ///
    /// A pointer into a list addresses one element (`/ids/0`) and says nothing
    /// about the others.
    pub pointer: String,

    /// Glob the argument value must match, compared against the value written as
    /// text: a string bare, a number in the form the document wrote it, an enum
    /// by its name.
    ///
    /// A pointer that reaches nothing, or reaches `null`, a list, or an object,
    /// does not match. So a mistyped pointer denies the request rather than
    /// widening the rule. The comparison is case-sensitive, which for a subject
    /// the server treats case-insensitively — a GitHub owner or repository name
    /// — denies a spelling the server would have accepted.
    pub glob: String,
}

/// The operation types a [`GraphqlMatcher`] can cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum GraphqlOperationTypeMatcher {
    /// A read.
    Query,
    /// A write.
    Mutation,
    /// A stream. This is the type that grants a `Connection: upgrade`, so a rule
    /// naming it is what lets a subscription open at all. See the note on
    /// [`HttpRule::graphql`].
    Subscription,
    /// Any operation type, `subscription` included, so this grants an upgrade too.
    #[serde(rename = "*")]
    Any,
}

/// The MCP requests one [`HttpRule`] covers. Every field that is set must match.
///
/// This reads MCP revision `2026-07-28`: one JSON-RPC request or notification per
/// `POST`, never a batch, and the sandbox is the only side that sends a request.
/// A request that names any other revision in its `MCP-Protocol-Version` header
/// is refused, and so is one that names none.
///
/// Each field bounds only the methods that read it: `tool` the ones that name at
/// `params.name`, `uri` the ones that name at `params.uri`, `arguments` the ones
/// that carry them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpMatcher {
    /// The JSON-RPC method this rule covers, as a glob (`tools/call`, `tools/*`).
    /// It is required, with `*` for any: a rule that left the method out would
    /// read as narrow but would cover every method there is.
    pub method: String,

    /// The tool the request must name, as a glob, read from `params.name`.
    ///
    /// `prompts/get` carries its name in the same place, so this bounds a prompt
    /// too — the field is named for its common case. Omit to put no condition on
    /// the name. Setting this beside `uri` is refused: one request carries one
    /// name, so a rule asking for both can never match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,

    /// The resource the request must name, as a glob, read from `params.uri`.
    /// The `resources/*` methods carry it.
    ///
    /// `*` spans a `/` here, unlike a `path` glob, so `file:///projects/*` also
    /// covers `file:///projects/a/b/anything`. Because of that reach, a rule that
    /// sets this refuses a URI holding a `.` or `..` segment, or any percent
    /// escape: the server resolves those and this door cannot, so the URI could
    /// land outside the tree the glob bounds. A resource whose URI must carry an
    /// escape needs a rule that names the method and puts no condition here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,

    /// Conditions on the arguments, which `tools/call` and `prompts/get` carry.
    /// Every entry must match.
    ///
    /// Each entry bounds the argument it names and says nothing about the rest.
    /// This is unlike [`GraphqlMatcher::fields`], which every root field must
    /// satisfy: a tool whose arguments decide what it reaches needs one entry per
    /// argument that matters.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<McpArgumentMatch>,
}

/// One condition on an MCP tool argument.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct McpArgumentMatch {
    /// RFC 6901 JSON pointer to the argument, rooted at `params.arguments`, so
    /// `/region` reaches the `region` argument. A `/` inside a key is written
    /// `~1`, and a `~` is written `~0`.
    ///
    /// A pointer is used rather than a dotted path because a `.` is a legal
    /// character in a JSON key: a dotted path would leave such an argument
    /// unreachable and read ambiguously for the rest.
    pub pointer: String,

    /// Glob the argument value must match.
    ///
    /// A pointer that reaches nothing, or reaches a value that is not a string,
    /// does not match. So a mistyped pointer denies the request rather than
    /// widening the rule.
    pub glob: String,
}

/// HTTP method/path restriction on a credential injection.
///
/// This is deliberately not [`HttpRule`]. An injection is decided from the
/// request head alone, so a GraphQL matcher would have nothing here to act on.
/// Two types keep that state unrepresentable instead of quietly ignored — and
/// an unknown key fails the policy, so `graphql` written here is refused at the
/// parse boundary rather than dropped on the way in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpRequestMatch {
    /// HTTP method (GET, POST, * for any). Omit for any method.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,

    /// URL path glob pattern (/api/v1/*, /health, ** for any). Omit for any path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// What a GraphQL operation does. Names the three operation types the GraphQL
/// specification defines, with no wildcard: this is what a request *is*, either
/// as parsed from its document or as recorded for a persisted query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum GraphqlOperationType {
    /// A read.
    Query,
    /// A write.
    Mutation,
    /// A long-lived stream. Served over a WebSocket upgrade, where the proxy
    /// reads each message the sandbox sends — see [`crate::graphql_ws`].
    Subscription,
}

impl std::fmt::Display for GraphqlOperationType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Query => write!(f, "query"),
            Self::Mutation => write!(f, "mutation"),
            Self::Subscription => write!(f, "subscription"),
        }
    }
}

/// TLS bridge forwarding config for tunnel-routed connections.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ForwardConfig {
    /// Address to dial through the tunnel.
    pub dial_addr: String,

    /// TLS server name for upstream verification.
    pub tls_server_name: String,

    /// Host header to send to upstream (for path-based gateways).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_host_header: Option<String>,

    /// Client certificate PEM.
    pub cert_pem: String,

    /// Client private key PEM.
    pub key_pem: String,

    /// CA certificate PEM for upstream verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
}

/// A credential delivered to the sandbox. The credential shape is uniform
/// — what differs is HOW each of its [`injections`](Self::injections) is
/// applied at the MITM (see [`CredentialInjection`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Credential {
    /// Credential identifier.
    pub id: String,

    /// Environment variable name to expose a placeholder value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,

    /// Placeholder value set in the environment variable. For
    /// `awsSigv4` injections this doubles as the fake access key ID the
    /// sandbox SDK signs requests with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,

    /// Per-domain injection rules. Each entry carries its own
    /// `injectionType` discriminator and the fields required for that kind.
    /// An entry whose resolved `value` is empty is *unarmed*: its domain is
    /// declared so the proxy can gate the placeholder's first use, but no
    /// secret is substituted until a follow-up policy arms it. See
    /// [`CredentialInjection::unarmed_domain`].
    #[serde(default, deserialize_with = "deserialize_null_as_empty_vec")]
    pub injections: Vec<CredentialInjection>,
}

/// How a credential applies to outbound requests on a specific domain.
/// Tagged at the JSON level by `injectionType` — each variant carries the
/// fields it actually needs, required at compile time.
///
/// - **`header`**: replace an HTTP header on matching requests. The MITM
///   substitutes [`value`] into [`header`]. When `bodyField` and `bodyValue`
///   are set, the same requests also get `bodyValue` written into that field
///   of a `application/x-www-form-urlencoded` body — for an API that reads its
///   token from the body before the header.
/// - **`uriPlaceholder`**: rewrite `__lens_cred:<name>__` placeholder
///   patterns in the request URI to the real credential value.
/// - **`authorizationPlaceholder`**: fill the parent credential's
///   `placeholder` where it is the whole token of an `Authorization` header,
///   and leave every other request unchanged.
/// - **`awsSigv4`**: strip the fake AWS SigV4 signature (the SDK signs with
///   `placeholder` on the parent [`Credential`]) and re-sign with the real
///   STS credentials below. Real creds live only in sandbox-core process
///   memory — they never touch the sandbox filesystem.
/// - **`oauthTokenAnswer`**: answer an OAuth 2.0 client-credentials token
///   request (RFC 6749 §4.4) in the proxy with a placeholder access token, so
///   the request never leaves the sandbox. Paired with a `header` injection on
///   each API domain that replaces the placeholder with the real token.
/// - **`oauthRefreshAnswer`**: the same answer for an OAuth 2.0 refresh-token
///   request (RFC 6749 §6) that carries a placeholder refresh token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "injectionType",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum CredentialInjection {
    Header {
        /// Domain this injection applies to.
        domain: String,
        /// HTTP header name to replace.
        header: String,
        /// Resolved header value (e.g. `Bearer <token>`).
        value: String,
        /// Urlencoded body field that also carries the credential. Set
        /// together with `bodyValue`; one without the other drops the injection.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body_field: Option<String>,
        /// Bare value written into `bodyField` (e.g. `<token>`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body_value: Option<String>,
        /// Optional path rules. When empty, inject for all requests.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[schemars(extend("default" = []))]
        rules: Vec<HttpRequestMatch>,
    },
    UriPlaceholder {
        /// Domain this injection applies to.
        domain: String,
        /// Resolved credential value used for URI rewriting.
        value: String,
        /// Optional path rules. When empty, rewrite for all requests.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[schemars(extend("default" = []))]
        rules: Vec<HttpRequestMatch>,
    },
    /// Fills the parent credential's `placeholder` in the `Authorization`
    /// header of a request to [`domain`](Self::AuthorizationPlaceholder::domain):
    /// `Bearer <placeholder>` becomes `Bearer <value>`, and `Basic` whose
    /// password is the placeholder becomes `Basic` of `<username>:<value>`,
    /// or of the request's own user when `username` is empty. A request whose `Authorization` does
    /// not carry the placeholder, or that has none, is forwarded unchanged.
    AuthorizationPlaceholder {
        /// Domain this injection applies to.
        domain: String,
        /// User name a filled `Basic` header carries; empty keeps the request's own.
        #[serde(default)]
        username: String,
        /// Resolved credential value that replaces the placeholder.
        value: String,
    },
    /// Re-signs every request to [`domain`](Self::AwsSigv4::domain). This
    /// variant takes no path rules: signing is decided by domain alone, and a
    /// `rules` key here is read and dropped.
    AwsSigv4 {
        /// Domain pattern this credential re-signs (e.g. `*.amazonaws.com`).
        domain: String,
        /// Real STS-derived access key ID (starts with `ASIA`).
        access_key_id: String,
        /// Real STS-derived secret access key.
        secret_access_key: String,
        /// Real STS session token.
        session_token: String,
    },
    /// Answers a `POST` to [`path`](Self::OauthTokenAnswer::path) on
    /// [`domain`](Self::OauthTokenAnswer::domain) whose body (a form, or one
    /// JSON object of string parameters) asks for `grant_type=client_credentials` for
    /// [`clientId`](Self::OauthTokenAnswer::client_id) (in the body or in HTTP
    /// Basic authentication). A request for exactly
    /// [`scope`](Self::OauthTokenAnswer::scope) gets
    /// [`accessToken`](Self::OauthTokenAnswer::access_token); a request for a
    /// scope no answer names gets `invalid_scope`. Every other request to the
    /// domain is forwarded unchanged.
    OauthTokenAnswer {
        /// Host of the token endpoint.
        domain: String,
        /// Path of the token endpoint (e.g. `/oauth2/v2.0/token`).
        path: String,
        /// The client whose token requests are answered.
        client_id: String,
        /// Space-separated scope this answer covers, compared as a set. Empty
        /// answers a request that names no scope.
        #[serde(default)]
        scope: String,
        /// Placeholder returned as `access_token`. It grants nothing outside
        /// the proxy. Empty leaves the answer unarmed: a request it would
        /// answer is held at the credential's gate until a policy arms it.
        access_token: String,
        /// Lifetime in seconds returned as `expires_in`.
        expires_in: u64,
    },
    /// Answers a `POST` to [`path`](Self::OauthRefreshAnswer::path) on
    /// [`domain`](Self::OauthRefreshAnswer::domain) whose body (a form, or one
    /// JSON object of string parameters) asks for `grant_type=refresh_token` with
    /// [`refreshToken`](Self::OauthRefreshAnswer::refresh_token), whatever
    /// client and scope it names. Every other request to the domain, including
    /// one with another refresh token, is forwarded unchanged.
    OauthRefreshAnswer {
        /// Host of the token endpoint.
        domain: String,
        /// Path of the token endpoint (e.g. `/oauth2/token`).
        path: String,
        /// Placeholder the sandbox holds as its refresh token, and returned
        /// as `refresh_token`.
        refresh_token: String,
        /// Placeholder returned as `access_token`. It grants nothing outside
        /// the proxy. Empty leaves the answer unarmed: a request it would
        /// answer is held at the credential's gate until a policy arms it.
        access_token: String,
        /// Lifetime in seconds returned as `expires_in`.
        expires_in: u64,
    },
}

impl CredentialInjection {
    /// The domain this injection targets while it carries no resolved secret
    /// (`value` empty) — the credential-gate trigger for an unarmed
    /// credential. `None` for armed injections and for `awsSigv4`, whose
    /// secret is resolved out-of-band and is not gated this way.
    pub fn unarmed_domain(&self) -> Option<&str> {
        match self {
            CredentialInjection::Header { domain, value, .. }
            | CredentialInjection::UriPlaceholder { domain, value, .. }
            | CredentialInjection::AuthorizationPlaceholder { domain, value, .. }
                if value.is_empty() =>
            {
                Some(domain)
            }
            _ => None,
        }
    }
}

/// Stands in for a secret wherever it would be printed, and says whether one is armed.
struct Secret<'a>(&'a str);

impl std::fmt::Debug for Secret<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_empty() {
            "<unarmed>"
        } else {
            "<redacted>"
        })
    }
}

/// Hand-written so no log of a policy prints a credential: every value the
/// proxy substitutes or hands out renders as `<redacted>`, or `<unarmed>`
/// while it is empty.
impl std::fmt::Debug for CredentialInjection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Header {
                domain,
                header,
                value,
                body_field,
                body_value,
                rules,
            } => f
                .debug_struct("Header")
                .field("domain", domain)
                .field("header", header)
                .field("value", &Secret(value))
                .field("body_field", body_field)
                .field("body_value", &body_value.as_deref().map(Secret))
                .field("rules", rules)
                .finish(),
            Self::UriPlaceholder {
                domain,
                value,
                rules,
            } => f
                .debug_struct("UriPlaceholder")
                .field("domain", domain)
                .field("value", &Secret(value))
                .field("rules", rules)
                .finish(),
            Self::AuthorizationPlaceholder {
                domain,
                username,
                value,
            } => f
                .debug_struct("AuthorizationPlaceholder")
                .field("domain", domain)
                .field("username", username)
                .field("value", &Secret(value))
                .finish(),
            Self::AwsSigv4 {
                domain,
                access_key_id,
                secret_access_key,
                session_token,
            } => f
                .debug_struct("AwsSigv4")
                .field("domain", domain)
                .field("access_key_id", &Secret(access_key_id))
                .field("secret_access_key", &Secret(secret_access_key))
                .field("session_token", &Secret(session_token))
                .finish(),
            Self::OauthTokenAnswer {
                domain,
                path,
                client_id,
                scope,
                access_token,
                expires_in,
            } => f
                .debug_struct("OauthTokenAnswer")
                .field("domain", domain)
                .field("path", path)
                .field("client_id", client_id)
                .field("scope", scope)
                .field("access_token", &Secret(access_token))
                .field("expires_in", expires_in)
                .finish(),
            Self::OauthRefreshAnswer {
                domain,
                path,
                refresh_token,
                access_token,
                expires_in,
            } => f
                .debug_struct("OauthRefreshAnswer")
                .field("domain", domain)
                .field("path", path)
                .field("refresh_token", &Secret(refresh_token))
                .field("access_token", &Secret(access_token))
                .field("expires_in", expires_in)
                .finish(),
        }
    }
}

/// The client key never renders, so a log of a route cannot leak it.
impl std::fmt::Debug for ForwardConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardConfig")
            .field("dial_addr", &self.dial_addr)
            .field("tls_server_name", &self.tls_server_name)
            .field("upstream_host_header", &self.upstream_host_header)
            .field("cert_pem", &self.cert_pem)
            .field("key_pem", &crate::protocol::Redacted)
            .field("ca_pem", &self.ca_pem)
            .finish()
    }
}

/// Generate the JSON Schema for [`PolicyDocument`].
pub fn generate_json_schema() -> schemars::Schema {
    schemars::schema_for!(PolicyDocument)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graphql_is_a_root_field_pattern_as_a_string_and_an_operation_as_an_object() {
        let line: HttpRule = serde_json::from_str(r#"{"graphql": "mutation.*Token*"}"#).unwrap();
        assert_eq!(
            line.graphql,
            Some(GraphqlRule::RootFields("mutation.*Token*".to_string()))
        );
        let line: HttpRule =
            serde_json::from_str(r#"{"graphql": {"operationType": "query"}}"#).unwrap();
        assert_eq!(
            line.graphql.as_ref().and_then(GraphqlRule::operation),
            Some(&GraphqlMatcher {
                operation_type: GraphqlOperationTypeMatcher::Query,
                operation_name: None,
                fields: Vec::new(),
                arguments: Vec::new(),
            })
        );
        assert_eq!(
            serde_json::to_value(&line).unwrap(),
            serde_json::json!({"graphql": {"operationType": "query"}})
        );
    }

    #[test]
    fn a_misspelt_graphql_object_keeps_its_own_error() {
        let err = serde_json::from_str::<HttpRule>(r#"{"graphql": {"operationTyp": "query"}}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("operationTyp"), "{err}");
        assert!(serde_json::from_str::<HttpRule>(r#"{"graphql": 3}"#).is_err());
    }

    #[test]
    fn unarmed_domain_flags_empty_value_header_and_uri_only() {
        let armed_header = CredentialInjection::Header {
            domain: "api.github.com".into(),
            header: "Authorization".into(),
            value: "Bearer real".into(),
            body_field: None,
            body_value: None,
            rules: vec![],
        };
        let unarmed_header = CredentialInjection::Header {
            domain: "api.github.com".into(),
            header: "Authorization".into(),
            value: String::new(),
            body_field: None,
            body_value: None,
            rules: vec![],
        };
        let unarmed_uri = CredentialInjection::UriPlaceholder {
            domain: "api.telegram.org".into(),
            value: String::new(),
            rules: vec![],
        };
        let aws = CredentialInjection::AwsSigv4 {
            domain: "*.amazonaws.com".into(),
            access_key_id: String::new(),
            secret_access_key: String::new(),
            session_token: String::new(),
        };

        assert_eq!(armed_header.unarmed_domain(), None);
        assert_eq!(unarmed_header.unarmed_domain(), Some("api.github.com"));
        assert_eq!(unarmed_uri.unarmed_domain(), Some("api.telegram.org"));
        // awsSigv4 is resolved out-of-band; empty fields are not a gate trigger.
        assert_eq!(aws.unarmed_domain(), None);
    }

    #[test]
    fn credential_injection_deserializes_oauth_token_answer_variant() {
        let json = r#"{"injectionType":"oauthTokenAnswer","domain":"login.example.com","path":"/oauth2/token","clientId":"client-1","scope":"api://x/.default","accessToken":"placeholder","expiresIn":3600}"#;
        let inj: CredentialInjection = serde_json::from_str(json).unwrap();
        match &inj {
            CredentialInjection::OauthTokenAnswer {
                domain,
                path,
                client_id,
                scope,
                access_token,
                expires_in,
            } => {
                assert_eq!(domain, "login.example.com");
                assert_eq!(path, "/oauth2/token");
                assert_eq!(client_id, "client-1");
                assert_eq!(scope, "api://x/.default");
                assert_eq!(access_token, "placeholder");
                assert_eq!(*expires_in, 3600);
            }
            _ => panic!("expected OauthTokenAnswer variant"),
        }
        // The placeholder token is never a gate trigger.
        assert_eq!(inj.unarmed_domain(), None);
    }

    #[test]
    fn credential_injection_deserializes_oauth_refresh_answer_variant() {
        let json = r#"{"injectionType":"oauthRefreshAnswer","domain":"login.example.com","path":"/oauth2/token","refreshToken":"placeholder-refresh","accessToken":"placeholder","expiresIn":3600}"#;
        let inj: CredentialInjection = serde_json::from_str(json).unwrap();
        match &inj {
            CredentialInjection::OauthRefreshAnswer {
                domain,
                path,
                refresh_token,
                access_token,
                expires_in,
            } => {
                assert_eq!(domain, "login.example.com");
                assert_eq!(path, "/oauth2/token");
                assert_eq!(refresh_token, "placeholder-refresh");
                assert_eq!(access_token, "placeholder");
                assert_eq!(*expires_in, 3600);
            }
            _ => panic!("expected OauthRefreshAnswer variant"),
        }
        // Neither placeholder is ever a gate trigger.
        assert_eq!(inj.unarmed_domain(), None);
    }

    #[test]
    fn credential_injection_deserializes_header_variant() {
        let json = r#"{"injectionType":"header","domain":"api.example.com","header":"Authorization","value":"Bearer x"}"#;
        let inj: CredentialInjection = serde_json::from_str(json).unwrap();
        match inj {
            CredentialInjection::Header {
                domain,
                header,
                value,
                body_field,
                body_value,
                rules,
            } => {
                assert_eq!(domain, "api.example.com");
                assert_eq!(header, "Authorization");
                assert_eq!(value, "Bearer x");
                assert_eq!(body_field, None);
                assert_eq!(body_value, None);
                assert!(rules.is_empty());
            }
            _ => panic!("expected Header variant"),
        }
    }

    #[test]
    fn credential_injection_deserializes_uri_placeholder_variant() {
        let json =
            r#"{"injectionType":"uriPlaceholder","domain":"api.telegram.org","value":"123:ABC"}"#;
        let inj: CredentialInjection = serde_json::from_str(json).unwrap();
        match inj {
            CredentialInjection::UriPlaceholder { domain, value, .. } => {
                assert_eq!(domain, "api.telegram.org");
                assert_eq!(value, "123:ABC");
            }
            _ => panic!("expected UriPlaceholder variant"),
        }
    }

    #[test]
    fn credential_injection_deserializes_aws_sigv4_variant() {
        // `region` is present in the payload for back-compat with older
        // Lens Sandbox versions that still send it — serde drops it silently.
        let json = r#"{
            "injectionType": "awsSigv4",
            "domain": "*.amazonaws.com",
            "accessKeyId": "ASIAEXAMPLE",
            "secretAccessKey": "real-secret",
            "sessionToken": "real-session",
            "region": "us-east-1"
        }"#;
        let inj: CredentialInjection = serde_json::from_str(json).unwrap();
        match inj {
            CredentialInjection::AwsSigv4 {
                domain,
                access_key_id,
                secret_access_key,
                session_token,
                ..
            } => {
                assert_eq!(domain, "*.amazonaws.com");
                assert_eq!(access_key_id, "ASIAEXAMPLE");
                assert_eq!(secret_access_key, "real-secret");
                assert_eq!(session_token, "real-session");
            }
            _ => panic!("expected AwsSigv4 variant"),
        }
    }

    #[test]
    fn credential_injection_rejects_unknown_kind() {
        let json = r#"{"injectionType":"exotic","domain":"x"}"#;
        let result: Result<CredentialInjection, _> = serde_json::from_str(json);
        assert!(result.is_err());
    }

    #[test]
    fn credential_injection_rejects_missing_injection_type() {
        let json = r#"{"domain":"api.example.com","header":"Authorization","value":"Bearer x"}"#;
        let result: Result<CredentialInjection, _> = serde_json::from_str(json);
        assert!(
            result.is_err(),
            "injectionType is required — no implicit default"
        );
    }

    #[test]
    fn credential_injection_aws_sigv4_requires_all_aws_fields() {
        // Missing `sessionToken` must fail.
        let json = r#"{
            "injectionType": "awsSigv4",
            "domain": "*.amazonaws.com",
            "accessKeyId": "ASIA",
            "secretAccessKey": "s"
        }"#;
        let result: Result<CredentialInjection, _> = serde_json::from_str(json);
        assert!(
            result.is_err(),
            "all AWS credential fields must be required"
        );
    }

    #[test]
    fn credential_with_aws_sigv4_injection_parses_inside_policy_document() {
        let json = r#"{
            "credentials": [{
                "id": "aws-prod",
                "placeholder": "LENSFAKE00AABB0000CC",
                "injections": [{
                    "injectionType": "awsSigv4",
                    "domain": "*.amazonaws.com",
                    "accessKeyId": "ASIAEXAMPLE",
                    "secretAccessKey": "s",
                    "sessionToken": "t",
                    "region": "us-east-1"
                }]
            }]
        }"#;
        let doc: PolicyDocument = serde_json::from_str(json).unwrap();
        let creds = doc.credentials.expect("credentials present");
        assert_eq!(creds.len(), 1);
        assert_eq!(
            creds[0].placeholder.as_deref(),
            Some("LENSFAKE00AABB0000CC")
        );
        assert!(matches!(
            creds[0].injections[0],
            CredentialInjection::AwsSigv4 { .. }
        ));
    }

    #[test]
    fn no_debug_of_an_injection_prints_the_value_it_substitutes_or_hands_out() {
        let injections = [
            CredentialInjection::Header {
                domain: "api.example.com".into(),
                header: "Authorization".into(),
                value: "Bearer sk-live".into(),
                body_field: Some("token".into()),
                body_value: Some("sk-live".into()),
                rules: vec![],
            },
            CredentialInjection::UriPlaceholder {
                domain: "api.example.com".into(),
                value: "sk-live".into(),
                rules: vec![],
            },
            CredentialInjection::AwsSigv4 {
                domain: "*.amazonaws.com".into(),
                access_key_id: "ASIA-sk-live".into(),
                secret_access_key: "sk-live".into(),
                session_token: "sk-live".into(),
            },
            CredentialInjection::OauthTokenAnswer {
                domain: "login.example.com".into(),
                path: "/token".into(),
                client_id: "client-1".into(),
                scope: String::new(),
                access_token: "sk-live".into(),
                expires_in: 60,
            },
            CredentialInjection::OauthRefreshAnswer {
                domain: "login.example.com".into(),
                path: "/token".into(),
                refresh_token: "sk-live".into(),
                access_token: "sk-live".into(),
                expires_in: 60,
            },
        ];
        for injection in injections {
            let shown = format!("{injection:?}");
            assert!(
                shown.contains("example.com") || shown.contains("amazonaws.com"),
                "{shown}"
            );
            assert!(shown.contains("<redacted>"), "{shown}");
            assert!(!shown.contains("sk-live"), "{shown}");
        }
    }

    #[test]
    fn the_debug_of_an_unarmed_injection_says_it_is_unarmed() {
        let unarmed = CredentialInjection::UriPlaceholder {
            domain: "api.example.com".into(),
            value: String::new(),
            rules: vec![],
        };
        assert!(format!("{unarmed:?}").contains("<unarmed>"));
    }

    #[test]
    fn no_debug_of_a_credential_or_a_route_prints_its_secret() {
        let credential = Credential {
            id: "github".into(),
            env_var: Some("GITHUB_TOKEN".into()),
            placeholder: Some("ph-1".into()),
            injections: vec![CredentialInjection::UriPlaceholder {
                domain: "api.github.com".into(),
                value: "sk-live".into(),
                rules: vec![],
            }],
        };
        let forward = ForwardConfig {
            dial_addr: "10.0.0.1:443".into(),
            tls_server_name: "svc".into(),
            upstream_host_header: None,
            cert_pem: "CERT".into(),
            key_pem: "sk-live".into(),
            ca_pem: None,
        };
        for shown in [format!("{credential:?}"), format!("{forward:?}")] {
            assert!(!shown.contains("sk-live"), "{shown}");
        }
    }

    #[test]
    fn given_an_authorization_placeholder_when_it_is_printed_then_its_login_is_redacted() {
        let injection = CredentialInjection::AuthorizationPlaceholder {
            domain: "hub.some-hub.example".into(),
            username: "some-user".into(),
            value: "lnshub_pat_live".into(),
        };

        let shown = format!("{injection:?}");

        assert!(!shown.contains("lnshub_pat_live"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }

    #[test]
    fn a_route_and_an_injection_leave_out_what_they_leave_at_its_default() {
        let route: RouteRule = serde_json::from_str(
            r#"{"match":"api.example.com","verdict":"allow","transport":"direct"}"#,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_string(&route).unwrap(),
            r#"{"match":"api.example.com","verdict":"allow","transport":"direct"}"#
        );
        let egress: Egress = serde_json::from_str(r#"{}"#).unwrap();
        assert_eq!(
            serde_json::to_string(&egress).unwrap(),
            r#"{"http":[],"tcp":[]}"#
        );
        let injection = CredentialInjection::UriPlaceholder {
            domain: "api.example.com".into(),
            value: "v".into(),
            rules: vec![],
        };
        assert_eq!(
            serde_json::to_string(&injection).unwrap(),
            r#"{"injectionType":"uriPlaceholder","domain":"api.example.com","value":"v"}"#
        );
    }

    #[test]
    fn committed_schema_is_up_to_date() {
        let generated = serde_json::to_string_pretty(&generate_json_schema()).unwrap();
        let schema_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/policy.schema.json");
        let committed = std::fs::read_to_string(&schema_path).unwrap_or_else(|e| {
            panic!(
                "failed to read {}: {e} — run: npm run schema:policy",
                schema_path.display()
            )
        });
        assert_eq!(
            committed.trim(),
            generated.trim(),
            "schemas/policy.schema.json is stale — run: npm run schema:policy"
        );
    }
}
