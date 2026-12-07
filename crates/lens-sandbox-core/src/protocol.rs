use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::policy_schema::{Credential, LlmPolicy, NetworkPolicy, PackageGatePolicy};

/// The protocol date this sandbox binary was built against (YYYY-MM-DD, zero-padded).
/// Must be >= SANDBOX_MIN_PROTOCOL_DATE in packages/lens-sandbox/src/infra/sandbox-provisioner/types.ts.
/// A branch that changes `policy_schema.rs` or the wire types in this file
/// moves this date in its first such commit — an older sandbox must not accept
/// a policy it cannot enforce. Later such commits on the branch keep the date:
/// the changes of one branch merge together, and only a date on `main` is a
/// version.
///
/// The new date is later than the date on `main`: today's date, or the day
/// after the date on `main` when `main` already holds today or a later date. If
/// `main` gets a protocol change before the branch merges, rebase and move the
/// date again.
///
/// The date is an ordered version, not a calendar date: nothing compares it
/// with the clock, so it can be ahead of today. Keep the YYYY-MM-DD format: a
/// sandbox takes a `minProtocolDate` in any other format as compatible.
pub const SANDBOX_PROTOCOL_DATE: &str = "2026-12-08";

/// A file to write before executing a command.
///
/// Exactly one of [`content`](Self::content) and
/// [`content_b64`](Self::content_b64) must be set; an entry setting both is
/// rejected and the whole batch fails closed.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TempFile {
    /// Path inside the sandbox. Absolute, relative to the primary allowed
    /// root, or `~/`-prefixed to resolve against the sandbox user's home.
    pub path: String,
    /// File content as text. Mutually exclusive with `contentB64`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// File content as standard base64, for bytes that are not valid text.
    /// Mutually exclusive with `content`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_b64: Option<String>,
    /// Unix file mode as integer (e.g. 384 for rw-------).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// Who owns the delivered file. Absent means `workload`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<FileOwner>,
}

impl TempFile {
    /// A file whose content is text, owned by the workload, with the default mode.
    pub fn text(path: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            content: Some(content.into()),
            content_b64: None,
            mode: None,
            owner: None,
        }
    }

    /// A file whose content is arbitrary bytes, sent as `contentB64`.
    pub fn bytes(path: impl Into<String>, content: &[u8]) -> Self {
        use base64::Engine as _;
        Self {
            path: path.into(),
            content: None,
            content_b64: Some(base64::engine::general_purpose::STANDARD.encode(content)),
            mode: None,
            owner: None,
        }
    }
}

impl std::fmt::Debug for TempFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TempFile")
            .field("path", &self.path)
            .field("content", &self.content.as_ref().map(|_| Redacted))
            .field("content_b64", &self.content_b64.as_ref().map(|_| Redacted))
            .field("mode", &self.mode)
            .field("owner", &self.owner)
            .finish()
    }
}

/// Stands in for a value that may be a secret wherever it would be printed.
pub(crate) struct Redacted;

impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Who a [`TempFile`] is chowned to after the root supervisor creates it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FileOwner {
    /// The unprivileged sandbox user — the default, and the only owner that
    /// lets the workload read the file whatever its `mode`.
    Workload,
    /// Left owned by root, so a `mode` that denies other keeps the contents
    /// from the workload. Two things this does not claim: a world-readable
    /// `mode` is still world-readable, and unlink and rename permission comes
    /// from the parent directory, so a workload that owns the parent can still
    /// delete the file or put its own file at that path.
    Root,
}

/// Whether one file a policy frame's `files` asked for landed, keyed by the path as the frame spelled it.
///
/// On the wire it is `{"path": …, "written": true}` or `{"path": …, "error": …}`;
/// the error says why in a short sentence and never carries the content.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(into = "PolicyFileResultWire", try_from = "PolicyFileResultWire")]
pub struct PolicyFileResult {
    pub path: String,
    pub outcome: PolicyFileOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyFileOutcome {
    /// The file holds the content this frame sent.
    Written,
    /// The file was not written; one that was there before keeps its previous content.
    Failed(String),
}

impl PolicyFileResult {
    pub fn written(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            outcome: PolicyFileOutcome::Written,
        }
    }

    pub fn failed(path: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            outcome: PolicyFileOutcome::Failed(reason.into()),
        }
    }

    pub fn is_written(&self) -> bool {
        self.outcome == PolicyFileOutcome::Written
    }
}

#[derive(Deserialize, Serialize)]
struct PolicyFileResultWire {
    path: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    written: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl From<PolicyFileResult> for PolicyFileResultWire {
    fn from(result: PolicyFileResult) -> Self {
        let (written, error) = match result.outcome {
            PolicyFileOutcome::Written => (true, None),
            PolicyFileOutcome::Failed(reason) => (false, Some(reason)),
        };
        Self {
            path: result.path,
            written,
            error,
        }
    }
}

impl TryFrom<PolicyFileResultWire> for PolicyFileResult {
    type Error = String;

    fn try_from(wire: PolicyFileResultWire) -> Result<Self, String> {
        match (wire.written, wire.error) {
            (true, None) => Ok(Self::written(wire.path)),
            (false, Some(reason)) => Ok(Self::failed(wire.path, reason)),
            _ => Err(format!(
                "a policy file result is either written or carries an error: {}",
                wire.path
            )),
        }
    }
}

/// Guest-to-host frame answering a `policy` frame that carried `files`, with one
/// result per file in the frame's order. A frame without `files` gets no answer,
/// and frames are answered in the order they arrived; `filesId` echoes the
/// frame's own when it set one.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(
    tag = "type",
    rename = "policy_files",
    rename_all = "camelCase",
    try_from = "PolicyFilesReportWire"
)]
pub struct PolicyFilesReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_id: Option<String>,
    pub results: Vec<PolicyFileResult>,
}

/// Serde ignores a struct's `tag` when reading, so the type is checked here.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyFilesReportWire {
    #[serde(rename = "type")]
    msg_type: String,
    #[serde(default)]
    files_id: Option<String>,
    results: Vec<PolicyFileResult>,
}

impl TryFrom<PolicyFilesReportWire> for PolicyFilesReport {
    type Error = String;

    fn try_from(wire: PolicyFilesReportWire) -> Result<Self, String> {
        if wire.msg_type != "policy_files" {
            return Err(format!("not a policy_files frame: {}", wire.msg_type));
        }
        Ok(Self {
            files_id: wire.files_id,
            results: wire.results,
        })
    }
}

/// Check strict YYYY-MM-DD format: length 10, dashes at positions 4 and 7, digits elsewhere.
pub fn is_valid_protocol_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, &c)| i == 4 || i == 7 || c.is_ascii_digit())
}

/// Peek at just the `type` field of an incoming JSON message.
#[derive(Deserialize)]
pub struct MessagePeek {
    #[serde(rename = "type")]
    pub msg_type: String,
}

/// Developer's response to a `request_pending` dialog. The four primary
/// variants match the relay-side Go enum (notify.Decision); `Timeout` is
/// synthesised proxy-side when no decision arrives in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    AllowAlways,
    AllowOnce,
    DenyAlways,
    DenyOnce,
    Timeout,
}

impl Decision {
    /// Whether the held request should be forwarded (Allow*) or denied
    /// (Deny* / Timeout).
    pub fn is_allow(self) -> bool {
        matches!(self, Decision::AllowAlways | Decision::AllowOnce)
    }

    /// Reason string for the resolved audit event so the JSONL trail
    /// records why the request ultimately succeeded or failed.
    pub fn audit_reason(self) -> &'static str {
        match self {
            Decision::AllowAlways => "user-allowed-persisted",
            Decision::AllowOnce => "user-allowed-once",
            Decision::DenyAlways => "user-denied-persisted",
            Decision::DenyOnce => "user-denied-once",
            Decision::Timeout => "decision-timeout",
        }
    }
}

/// Outbound frame asking the relay to open a developer dialog for a
/// request the proxy is holding open. Emitted at the gate decision point;
/// the request handler awaits the matching `RequestDecision`.
#[derive(Debug, Clone, Serialize)]
pub struct RequestPending {
    #[serde(rename = "type")]
    pub msg_type: &'static str,
    pub id: String,
    pub host: String,
    pub action: String,
    pub reason: String,
    pub treatment: Treatment,
}

impl RequestPending {
    pub fn new(
        id: String,
        host: String,
        action: String,
        reason: String,
        treatment: Treatment,
    ) -> Self {
        Self {
            msg_type: "request_pending",
            id,
            host,
            action,
            reason,
            treatment,
        }
    }
}

/// What approving a pending request actually permits.
///
/// `action` cannot express this: a raw `egress.tcp` splice and an inspected
/// `egress.http` tunnel both render as `CONNECT host:port`, differing only by a
/// port number the reader would have to map back to the policy. The two are not
/// equally consequential — approving `Raw` accepts that the connection is opaque
/// to the proxy, so no HTTP rules, credential injection, or per-request audit
/// apply to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Treatment {
    /// Bytes are spliced through untouched — an `egress.tcp` rule claimed it.
    Raw,
    /// The proxy terminates and inspects — an `egress.http` route governs it.
    Inspected,
    /// A datagram an `egress.udp` rule claimed. Opaque like `Raw`, and one
    /// thing more: nothing is being held. The datagram that raised the dialog
    /// is already gone, so an approval governs what the workload sends next,
    /// not what it sent. A card for this must not promise to release anything.
    Datagram,
}

/// Inbound frame carrying the developer's answer to a pending request.
#[derive(Debug, Clone, Deserialize)]
pub struct RequestDecision {
    pub id: String,
    pub decision: Decision,
}

/// Developer's response to a `credential_pending` dialog. Unlike
/// [`Decision`] there is no once/always distinction — every credential
/// decision is sticky and recorded host-side (lens-sandbox writes them
/// to `~/.lns-credentials.json`). `Timeout` is synthesised
/// proxy-side when no decision arrives in time.
///
/// On `Allow`, the host arms the matching `Credential.injections` with a
/// `policy` frame that MUST arrive *before* the `credential_decision`: the
/// reader applies frames in order, so the held request re-reads credential
/// state the instant the decision wakes it. Decision-before-policy loses
/// the race and the held request fails closed as `policy-frame-missing`.
/// This enum does NOT carry the real credential value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialDecisionKind {
    Allow,
    Deny,
    Timeout,
}

impl CredentialDecisionKind {
    pub fn is_allow(self) -> bool {
        matches!(self, CredentialDecisionKind::Allow)
    }

    pub fn audit_reason(self) -> &'static str {
        match self {
            CredentialDecisionKind::Allow => "user-allowed",
            CredentialDecisionKind::Deny => "user-denied",
            CredentialDecisionKind::Timeout => "decision-timeout",
        }
    }
}

/// Outbound frame asking the relay to open a developer dialog for an
/// outbound request whose headers carry a value matching a registered
/// [`crate::policy_schema::Credential::placeholder`] whose `injections`
/// are empty. The request handler awaits the matching
/// [`CredentialDecision`]; on `Allow`, the host must arm the credential
/// with a `policy` frame sent *before* the decision, after which the held
/// request is forwarded with the substitution applied.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialPending {
    #[serde(rename = "type")]
    pub msg_type: &'static str,
    pub id: String,
    pub credential_id: String,
    pub action: String,
    pub reason: String,
}

impl CredentialPending {
    pub fn new(id: String, credential_id: String, action: String, reason: String) -> Self {
        Self {
            msg_type: "credential_pending",
            id,
            credential_id,
            action,
            reason,
        }
    }
}

/// Inbound frame carrying the developer's answer to a pending credential
/// dialog. The decision gates whether the held request is forwarded; the
/// real credential value, if any, arrives separately in a `policy` frame
/// the host must send *before* this decision (see [`CredentialDecisionKind`]).
///
/// A sender serializes it as `{"type":"credential_decision","id":…,"decision":…}`.
/// The receiver dispatches on `type` before it reads this frame, so reading
/// does not check it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "type", rename = "credential_decision")]
pub struct CredentialDecision {
    pub id: String,
    pub decision: CredentialDecisionKind,
}

/// Host-to-guest frame that replaces the package gate's list of known-malicious
/// packages: `{"type":"package_blocklist","version":…,"listB64":…}`, the list
/// in the wire format of [`crate::package_gate`], base64-encoded. The list stays
/// until the next list or delta, through policy changes and reconnects. The
/// sandbox reports the version it holds in the [`PACKAGE_BLOCKLIST_VERSION_HEADER`]
/// of each connect. The `version` is 1 to 64 characters of
/// `A-Z a-z 0-9 - . _ ~`, and not `none`; a frame with another version is
/// refused and the held list stays.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "type", rename = "package_blocklist", rename_all = "camelCase")]
pub struct PackageBlocklistFrame {
    pub version: String,
    pub list_b64: String,
}

/// Host-to-guest frame that changes the list of version `base` into version
/// `version`: the keys of `removeB64` go, the keys of `addB64` come, both in the
/// list wire format. A sandbox that holds another version keeps its list and
/// answers with a [`PackageBlocklistStale`]. `version` follows the rule of
/// [`PackageBlocklistFrame`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(
    tag = "type",
    rename = "package_blocklist_delta",
    rename_all = "camelCase"
)]
pub struct PackageBlocklistDeltaFrame {
    pub base: String,
    pub version: String,
    pub add_b64: String,
    pub remove_b64: String,
}

/// Guest-to-host frame that refuses a delta and names the version the sandbox
/// holds, `null` for none, so the host sends the full list.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "type", rename = "package_blocklist_stale")]
pub struct PackageBlocklistStale {
    pub version: Option<String>,
}

/// The connect header that names the list version the sandbox holds, or
/// [`NO_PACKAGE_BLOCKLIST`].
pub const PACKAGE_BLOCKLIST_VERSION_HEADER: &str = "X-Package-Blocklist-Version";
pub const NO_PACKAGE_BLOCKLIST: &str = "none";

/// Host-to-guest frame that installs a policy: `{"type":"policy", …}`.
///
/// Every section is optional, and the receiver replaces each section a frame
/// carries, so a section left out is not the same as an empty one. A sender
/// builds `network` and `llm` from typed values. The receiver reads them
/// loosely, so a bad section fails the policy closed instead of failing the
/// parse and leaving the previous policy installed. The receiver dispatches on
/// `type` before it reads this frame, so reading does not check it.
#[derive(Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename = "policy", rename_all = "camelCase")]
pub struct PolicyFrame {
    /// The oldest protocol date (YYYY-MM-DD) a sandbox must speak to apply
    /// this frame; see [`SANDBOX_PROTOCOL_DATE`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_protocol_date: Option<String>,
    /// URL of the upstream proxy, which may carry credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_upstream: Option<String>,
    /// `"tunnel"` or `"forward"`; kept loose so a bad value falls back to
    /// tunnel instead of dropping the frame.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub proxy_upstream_plain_http: serde_json::Value,
    /// PEM of extra CA certificates the proxy trusts upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_ca_cert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkSection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<Vec<Credential>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm: Option<LlmSection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_gate: Option<PackageGateSection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<TempFile>>,
    /// Echoed in the [`PolicyFilesReport`] that answers a frame with `files`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_id: Option<String>,
}

/// The upstream URL and the env values may be secrets, so neither renders.
impl std::fmt::Debug for PolicyFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyFrame")
            .field("min_protocol_date", &self.min_protocol_date)
            .field(
                "proxy_upstream",
                &self.proxy_upstream.as_ref().map(|_| Redacted),
            )
            .field("proxy_upstream_plain_http", &self.proxy_upstream_plain_http)
            .field("proxy_ca_cert", &self.proxy_ca_cert)
            .field("network", &self.network)
            .field("credentials", &self.credentials)
            .field("env", &self.env.as_ref().map(EnvNames))
            .field("llm", &self.llm)
            .field("package_gate", &self.package_gate)
            .field("files", &self.files)
            .field("files_id", &self.files_id)
            .finish()
    }
}

/// The names of an environment, each with its value redacted.
struct EnvNames<'a>(&'a BTreeMap<String, String>);

impl std::fmt::Debug for EnvNames<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map()
            .entries(self.0.keys().map(|key| (key, Redacted)))
            .finish()
    }
}

/// A frame section as a sender built it, or as the receiver read it.
#[derive(Clone)]
pub(crate) enum Section<T, R> {
    Typed(T),
    Received(R),
}

impl<T: Serialize, R: Serialize> Serialize for Section<T, R> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Typed(typed) => typed.serialize(serializer),
            Self::Received(received) => received.serialize(serializer),
        }
    }
}

/// Two sections are equal when they serialize to the same JSON, whichever side built them.
impl<T: Serialize, R: Serialize> PartialEq for Section<T, R> {
    fn eq(&self, other: &Self) -> bool {
        match (serde_json::to_value(self), serde_json::to_value(other)) {
            (Ok(mine), Ok(theirs)) => mine == theirs,
            _ => false,
        }
    }
}

/// The `network` section of a [`PolicyFrame`].
///
/// The receiver reads it loosely: one bad route, a malformed `egress`, or an
/// unknown default fails the policy closed rather than the frame.
#[derive(Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub struct NetworkSection(pub(crate) Section<NetworkPolicy, NetworkPolicyRaw>);

impl From<NetworkPolicy> for NetworkSection {
    fn from(policy: NetworkPolicy) -> Self {
        Self(Section::Typed(policy))
    }
}

impl<'de> Deserialize<'de> for NetworkSection {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        NetworkPolicyRaw::deserialize(deserializer).map(|raw| Self(Section::Received(raw)))
    }
}

impl NetworkSection {
    /// The section in the loose shape the receiver judges.
    pub(crate) fn into_received(self) -> Result<NetworkPolicyRaw, serde_json::Error> {
        match self.0 {
            Section::Received(raw) => Ok(raw),
            Section::Typed(policy) => serde_json::from_value(serde_json::to_value(policy)?),
        }
    }
}

/// A received section is unchecked JSON: an old sender may still put an mTLS key in a route's
/// removed `forward`, so only its defaults render.
impl std::fmt::Debug for NetworkSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Section::Typed(policy) => policy.fmt(f),
            Section::Received(raw) => f
                .debug_struct("NetworkPolicyRaw")
                .field("default_verdict", &raw.default_verdict)
                .field("default_transport", &raw.default_transport)
                .finish_non_exhaustive(),
        }
    }
}

/// The `network` section as the receiver reads it. Route lists stay JSON, so
/// one bad route fails the policy closed in the route parse instead of the
/// whole frame.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NetworkPolicyRaw {
    /// Deprecated. Read only when there is no `egress` block at all — an
    /// `egress` block supersedes this list entirely.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub(crate) allowed_routes: serde_json::Value,
    /// Kept loose (not a typed egress): a malformed *shape* (a non-object
    /// `egress`) must fail closed, not abort the whole frame parse — which
    /// would silently retain the previous policy.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub(crate) egress: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) default_verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) default_transport: Option<String>,
}

/// The `llm` section of a [`PolicyFrame`].
///
/// The receiver reads it loosely: a block the proxy cannot enforce fails the
/// policy closed rather than the frame.
#[derive(Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub struct LlmSection(pub(crate) Section<LlmPolicy, serde_json::Value>);

impl From<LlmPolicy> for LlmSection {
    fn from(policy: LlmPolicy) -> Self {
        Self(Section::Typed(policy))
    }
}

impl<'de> Deserialize<'de> for LlmSection {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        serde_json::Value::deserialize(deserializer).map(|raw| Self(Section::Received(raw)))
    }
}

impl std::fmt::Debug for LlmSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Section::Typed(policy) => policy.fmt(f),
            Section::Received(raw) => raw.fmt(f),
        }
    }
}

/// The `packageGate` section of a [`PolicyFrame`].
///
/// The receiver reads it loosely: a gate the proxy cannot enforce fails the
/// policy closed rather than the frame.
#[derive(Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub struct PackageGateSection(pub(crate) Section<PackageGatePolicy, serde_json::Value>);

impl From<PackageGatePolicy> for PackageGateSection {
    fn from(policy: PackageGatePolicy) -> Self {
        Self(Section::Typed(policy))
    }
}

impl<'de> Deserialize<'de> for PackageGateSection {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        serde_json::Value::deserialize(deserializer).map(|raw| Self(Section::Received(raw)))
    }
}

impl std::fmt::Debug for PackageGateSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Section::Typed(policy) => policy.fmt(f),
            Section::Received(raw) => raw.fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_dates() {
        assert!(is_valid_protocol_date("2026-04-01"));
        assert!(is_valid_protocol_date("2099-12-31"));
        assert!(is_valid_protocol_date("0000-01-01"));
    }

    #[test]
    fn rejects_wrong_length() {
        assert!(!is_valid_protocol_date("2026-04-01T00:00:00Z"));
        assert!(!is_valid_protocol_date("2026-4-1"));
        assert!(!is_valid_protocol_date(""));
    }

    #[test]
    fn rejects_missing_dashes() {
        assert!(!is_valid_protocol_date("2026/04/01"));
        assert!(!is_valid_protocol_date("2026-04.01"));
        assert!(!is_valid_protocol_date("20260401xx"));
    }

    #[test]
    fn rejects_non_digits() {
        assert!(!is_valid_protocol_date("abcd-ef-gh"));
        assert!(!is_valid_protocol_date("202X-04-01"));
    }

    #[test]
    fn compiled_constant_is_valid() {
        assert!(is_valid_protocol_date(SANDBOX_PROTOCOL_DATE));
    }

    #[test]
    fn decision_serializes_to_snake_case() {
        for (d, want) in [
            (Decision::AllowAlways, "\"allow_always\""),
            (Decision::AllowOnce, "\"allow_once\""),
            (Decision::DenyAlways, "\"deny_always\""),
            (Decision::DenyOnce, "\"deny_once\""),
            (Decision::Timeout, "\"timeout\""),
        ] {
            assert_eq!(serde_json::to_string(&d).unwrap(), want);
        }
    }

    #[test]
    fn decision_deserializes_from_snake_case() {
        let d: Decision = serde_json::from_str("\"deny_always\"").unwrap();
        assert_eq!(d, Decision::DenyAlways);
    }

    #[test]
    fn decision_is_allow_partitions_allow_vs_deny() {
        assert!(Decision::AllowAlways.is_allow());
        assert!(Decision::AllowOnce.is_allow());
        assert!(!Decision::DenyAlways.is_allow());
        assert!(!Decision::DenyOnce.is_allow());
        assert!(!Decision::Timeout.is_allow());
    }

    #[test]
    fn request_pending_serializes_with_envelope_type() {
        let p = RequestPending::new(
            "id-1".into(),
            "evil.example.com".into(),
            "CONNECT evil.example.com:443".into(),
            "policy-ambiguous".into(),
            Treatment::Raw,
        );
        let json = serde_json::to_value(&p).unwrap();
        assert_eq!(json["type"], "request_pending");
        assert_eq!(json["id"], "id-1");
        assert_eq!(json["host"], "evil.example.com");
        assert_eq!(json["treatment"], "raw");
    }

    #[test]
    fn request_decision_deserializes() {
        let raw = r#"{"id":"id-1","decision":"allow_once"}"#;
        let d: RequestDecision = serde_json::from_str(raw).unwrap();
        assert_eq!(d.id, "id-1");
        assert_eq!(d.decision, Decision::AllowOnce);
    }

    #[test]
    fn credential_decision_kind_serializes_to_snake_case() {
        for (k, want) in [
            (CredentialDecisionKind::Allow, "\"allow\""),
            (CredentialDecisionKind::Deny, "\"deny\""),
            (CredentialDecisionKind::Timeout, "\"timeout\""),
        ] {
            assert_eq!(serde_json::to_string(&k).unwrap(), want);
        }
    }

    #[test]
    fn credential_decision_kind_deserializes_from_snake_case() {
        let k: CredentialDecisionKind = serde_json::from_str("\"deny\"").unwrap();
        assert_eq!(k, CredentialDecisionKind::Deny);
    }

    #[test]
    fn credential_decision_kind_is_allow_partitions_allow_vs_deny() {
        assert!(CredentialDecisionKind::Allow.is_allow());
        assert!(!CredentialDecisionKind::Deny.is_allow());
        assert!(!CredentialDecisionKind::Timeout.is_allow());
    }

    #[test]
    fn credential_decision_kind_audit_reason_per_variant() {
        assert_eq!(CredentialDecisionKind::Allow.audit_reason(), "user-allowed");
        assert_eq!(CredentialDecisionKind::Deny.audit_reason(), "user-denied");
        assert_eq!(
            CredentialDecisionKind::Timeout.audit_reason(),
            "decision-timeout"
        );
    }

    #[test]
    fn credential_pending_serializes_with_envelope_type_and_camel_case_credential_id() {
        let p = CredentialPending::new(
            "cred-1".into(),
            "github".into(),
            "POST https://api.github.com/issues".into(),
            "placeholder-unauthorized".into(),
        );
        let json = serde_json::to_value(&p).unwrap();
        assert_eq!(json["type"], "credential_pending");
        assert_eq!(json["id"], "cred-1");
        assert_eq!(json["credentialId"], "github");
        assert_eq!(json["action"], "POST https://api.github.com/issues");
        assert_eq!(json["reason"], "placeholder-unauthorized");
        assert!(
            json.get("credential_id").is_none(),
            "rust ident leaked: {json}"
        );
    }

    #[test]
    fn temp_file_from_an_old_sender_still_parses() {
        let raw = r#"{"path":"/tmp/x.json","content":"hi","mode":384}"#;
        let f: TempFile = serde_json::from_str(raw).unwrap();
        assert_eq!(f.content.as_deref(), Some("hi"));
        assert_eq!(f.content_b64, None);
        assert_eq!(f.mode, Some(384));
        assert_eq!(f.owner, None);
    }

    #[test]
    fn temp_file_reads_camel_case_content_b64_and_owner() {
        let raw = r#"{"path":"~/blob.bin","contentB64":"AAE=","owner":"root"}"#;
        let f: TempFile = serde_json::from_str(raw).unwrap();
        assert_eq!(f.content, None);
        assert_eq!(f.content_b64.as_deref(), Some("AAE="));
        assert_eq!(f.owner, Some(FileOwner::Root));
    }

    #[test]
    fn temp_file_serializes_content_b64_as_camel_case() {
        let f = TempFile {
            path: "/tmp/blob.bin".to_string(),
            content: None,
            content_b64: Some("AAE=".to_string()),
            mode: None,
            owner: Some(FileOwner::Workload),
        };
        let json = serde_json::to_value(&f).unwrap();
        assert_eq!(json["contentB64"], "AAE=");
        assert_eq!(json["owner"], "workload");
        assert!(
            json.get("content_b64").is_none(),
            "rust ident leaked: {json}"
        );
    }

    #[test]
    fn temp_file_debug_names_the_path_and_never_the_content() {
        let f = TempFile {
            path: "/run/secrets/db".to_string(),
            content: Some("hunter2".to_string()),
            content_b64: Some("aHVudGVyMg==".to_string()),
            mode: Some(0o400),
            owner: Some(FileOwner::Workload),
        };
        let shown = format!("{f:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(!shown.contains("aHVudGVyMg=="), "{shown}");
        assert!(shown.contains("/run/secrets/db"), "{shown}");
        assert!(shown.contains("256"), "the mode still shows: {shown}");
    }

    #[test]
    fn a_policy_file_result_is_written_or_carries_an_error() {
        let written = serde_json::to_value(PolicyFileResult::written("/run/secrets/db")).unwrap();
        assert_eq!(
            written,
            serde_json::json!({"path": "/run/secrets/db", "written": true})
        );
        let failed = serde_json::to_value(PolicyFileResult::failed(
            "/run/secrets/x",
            "open root: ENOENT",
        ))
        .unwrap();
        assert_eq!(
            failed,
            serde_json::json!({"path": "/run/secrets/x", "error": "open root: ENOENT"})
        );
    }

    #[test]
    fn a_policy_file_result_reads_back_as_it_was_written() {
        for result in [
            PolicyFileResult::written("~/a"),
            PolicyFileResult::failed("~/b", "why"),
        ] {
            let text = serde_json::to_string(&result).unwrap();
            assert_eq!(
                serde_json::from_str::<PolicyFileResult>(&text).unwrap(),
                result
            );
        }
    }

    #[test]
    fn a_policy_file_result_that_is_both_or_neither_is_refused() {
        for raw in [
            r#"{"path":"/x","written":true,"error":"e"}"#,
            r#"{"path":"/x"}"#,
            r#"{"path":"/x","written":false}"#,
        ] {
            assert!(
                serde_json::from_str::<PolicyFileResult>(raw).is_err(),
                "{raw}"
            );
        }
    }

    #[test]
    fn a_policy_files_report_serializes_with_its_envelope_type() {
        let report = PolicyFilesReport {
            files_id: Some("f-1".to_string()),
            results: vec![
                PolicyFileResult::written("/run/secrets/db"),
                PolicyFileResult::failed("/run/secrets/x", "why"),
            ],
        };
        assert_eq!(
            serde_json::to_value(&report).unwrap(),
            serde_json::json!({
                "type": "policy_files",
                "filesId": "f-1",
                "results": [
                    {"path": "/run/secrets/db", "written": true},
                    {"path": "/run/secrets/x", "error": "why"},
                ],
            })
        );
    }

    #[test]
    fn a_policy_files_report_without_an_id_leaves_it_out() {
        let report = PolicyFilesReport {
            files_id: None,
            results: Vec::new(),
        };
        let text = serde_json::to_string(&report).unwrap();
        assert_eq!(text, r#"{"type":"policy_files","results":[]}"#);
        assert_eq!(
            serde_json::from_str::<PolicyFilesReport>(&text).unwrap(),
            report
        );
    }

    #[test]
    fn a_frame_of_another_type_is_not_a_policy_files_report() {
        let raw = r#"{"type":"audit_event","results":[]}"#;
        assert!(serde_json::from_str::<PolicyFilesReport>(raw).is_err());
    }

    #[test]
    fn credential_decision_deserializes_with_snake_case_decision() {
        let raw = r#"{"id":"cred-1","decision":"allow"}"#;
        let d: CredentialDecision = serde_json::from_str(raw).unwrap();
        assert_eq!(d.id, "cred-1");
        assert_eq!(d.decision, CredentialDecisionKind::Allow);
    }

    #[test]
    fn a_credential_decision_a_sender_writes_carries_its_frame_type_first() {
        let decision = CredentialDecision {
            id: "held-1".into(),
            decision: CredentialDecisionKind::Deny,
        };
        let text = serde_json::to_string(&decision).unwrap();
        assert_eq!(
            text,
            r#"{"type":"credential_decision","id":"held-1","decision":"deny"}"#
        );
        assert_eq!(
            serde_json::from_str::<CredentialDecision>(&text).unwrap(),
            decision
        );
    }

    #[test]
    fn an_empty_policy_frame_is_only_its_type() {
        let text = serde_json::to_string(&PolicyFrame::default()).unwrap();
        assert_eq!(text, r#"{"type":"policy"}"#);
    }

    #[test]
    fn a_policy_frame_reads_without_its_type_as_the_receiver_always_has() {
        let frame: PolicyFrame = serde_json::from_str(r#"{"env":{"A":"1"}}"#).unwrap();
        assert_eq!(
            frame.env,
            Some(BTreeMap::from([("A".to_string(), "1".to_string())]))
        );
    }

    fn header(domain: &str, value: &str) -> crate::policy_schema::CredentialInjection {
        crate::policy_schema::CredentialInjection::Header {
            domain: domain.into(),
            header: "Authorization".into(),
            value: value.into(),
            body_field: None,
            body_value: None,
            rules: Vec::new(),
        }
    }

    fn sender_frame() -> PolicyFrame {
        use crate::policy_schema::{
            CredentialInjection, Egress, RouteRule, TcpEgressRule, Transport, Verdict,
        };
        PolicyFrame {
            proxy_ca_cert: Some("PEM".into()),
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
                        tcp: vec![TcpEgressRule {
                            match_pattern: "db.internal:5432".into(),
                            verdict: Verdict::Allow,
                            binaries: None,
                            description: None,
                        }],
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
                injections: vec![
                    header("api.some-provider.example", "Bearer real"),
                    CredentialInjection::UriPlaceholder {
                        domain: "api.some-provider.example".into(),
                        value: "real".into(),
                        rules: Vec::new(),
                    },
                    CredentialInjection::OauthTokenAnswer {
                        domain: "login.some-provider.example".into(),
                        path: "/token".into(),
                        client_id: "client-1".into(),
                        scope: String::new(),
                        access_token: "ph-access".into(),
                        expires_in: 3600,
                    },
                    CredentialInjection::OauthRefreshAnswer {
                        domain: "login.some-provider.example".into(),
                        path: "/token".into(),
                        refresh_token: "ph-refresh".into(),
                        access_token: "ph-access".into(),
                        expires_in: 3600,
                    },
                ],
            }]),
            env: Some(BTreeMap::from([
                ("B".to_string(), "2".to_string()),
                ("A".to_string(), "1".to_string()),
            ])),
            files: Some(vec![
                TempFile::text("~/.some-provider/config.json", "{}"),
                TempFile {
                    mode: Some(0o600),
                    owner: Some(FileOwner::Root),
                    ..TempFile::bytes("~/.some-provider/seal.bin", &[0, 1])
                },
            ]),
            files_id: Some("3".into()),
            ..PolicyFrame::default()
        }
    }

    #[test]
    fn a_sender_s_policy_frame_has_one_spelling_on_the_wire() {
        let expected = concat!(
            r#"{"type":"policy","proxyCaCert":"PEM","#,
            r#""network":{"egress":{"#,
            r#""http":[{"match":"api.some-provider.example","verdict":"allow","transport":"direct"}],"#,
            r#""tcp":[{"match":"db.internal:5432","verdict":"allow"}]},"#,
            r#""defaultVerdict":"deny","defaultTransport":"direct"},"#,
            r#""credentials":[{"id":"some-provider","envVar":"SOME_TOKEN","placeholder":"ph-1","injections":["#,
            r#"{"injectionType":"header","domain":"api.some-provider.example","header":"Authorization","value":"Bearer real"},"#,
            r#"{"injectionType":"uriPlaceholder","domain":"api.some-provider.example","value":"real"},"#,
            r#"{"injectionType":"oauthTokenAnswer","domain":"login.some-provider.example","path":"/token","clientId":"client-1","scope":"","accessToken":"ph-access","expiresIn":3600},"#,
            r#"{"injectionType":"oauthRefreshAnswer","domain":"login.some-provider.example","path":"/token","refreshToken":"ph-refresh","accessToken":"ph-access","expiresIn":3600}]}],"#,
            r#""env":{"A":"1","B":"2"},"#,
            r#""files":[{"path":"~/.some-provider/config.json","content":"{}"},"#,
            r#"{"path":"~/.some-provider/seal.bin","contentB64":"AAE=","mode":384,"owner":"root"}],"#,
            r#""filesId":"3"}"#
        );
        assert_eq!(serde_json::to_string(&sender_frame()).unwrap(), expected);
    }

    #[test]
    fn a_policy_frame_reads_back_as_the_frame_its_sender_built() {
        let frame = sender_frame();
        let text = serde_json::to_string(&frame).unwrap();
        assert_eq!(serde_json::from_str::<PolicyFrame>(&text).unwrap(), frame);
    }

    #[test]
    fn a_typed_network_section_reads_as_the_loose_shape_the_receiver_judges() {
        let received = sender_frame().network.unwrap().into_received().unwrap();
        assert_eq!(received.default_verdict.as_deref(), Some("deny"));
        assert_eq!(received.default_transport.as_deref(), Some("direct"));
        assert_eq!(
            received.egress["http"][0]["match"],
            "api.some-provider.example"
        );
        assert!(received.allowed_routes.is_null());
    }

    #[test]
    fn a_typed_llm_section_equals_the_same_section_received() {
        let policy: LlmPolicy = serde_json::from_str(r#"{"backends":[],"routes":[]}"#).unwrap();
        let typed = LlmSection::from(policy);
        let received: LlmSection =
            serde_json::from_str(&serde_json::to_string(&typed).unwrap()).unwrap();
        assert_eq!(typed, received);
    }

    #[test]
    fn no_debug_of_a_policy_frame_prints_a_secret() {
        let frame = PolicyFrame {
            proxy_upstream: Some("http://user:upstream-pass@proxy:3128".into()),
            env: Some(BTreeMap::from([(
                "PGPASSWORD".to_string(),
                "hunter2".to_string(),
            )])),
            ..sender_frame()
        };
        let shown = format!("{frame:?}");
        assert!(shown.contains("PGPASSWORD"), "{shown}");
        for secret in [
            "hunter2",
            "upstream-pass",
            "Bearer real",
            "ph-access",
            "AAE=",
        ] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
    }

    #[test]
    fn no_debug_of_a_received_network_section_prints_a_route() {
        let frame: PolicyFrame = serde_json::from_str(
            r#"{"network":{"egress":{"http":[{"match":"x","forward":{"keyPem":"PRIVATE"}}]},"defaultVerdict":"deny"}}"#,
        )
        .unwrap();
        let shown = format!("{frame:?}");
        assert!(shown.contains("deny"), "{shown}");
        assert!(!shown.contains("PRIVATE"), "{shown}");
    }
}
