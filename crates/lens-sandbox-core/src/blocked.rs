//! The response a client gets when sandbox policy refuses its request.
//!
//! A bare `403` reads to an agent as the destination refusing it, so every
//! policy refusal on every door sends this one response instead: a reason
//! phrase, an `X-Sandbox-Blocked` header carrying a fixed reason code, an
//! RFC 9209 `Proxy-Status`, and a one-line plain-text body whose first line is
//! stable enough to match on.
//!
//! The library does not know which product embeds it, so the wording is
//! neutral unless the embedder names its product with
//! [`crate::proxy::ProxyState::set_block_label`].
//!
//! The body names the request and nothing else. It carries no query string, no
//! credential placeholder, no rule or policy name, and none of the free-text
//! detail the log records: whoever reads it is the workload the policy is
//! keeping things from.
//!
//! Most clients never show the answer to a `CONNECT`, so a refused tunnel is
//! accepted and the refusal is given inside it (see [`answer_in_tunnel`]): the
//! sandbox CA is already trusted, and the request the client then sends is
//! answered with this response. The destination is never dialled.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Why policy refused a request. The set is fixed: a consumer matches on
/// [`BlockReason::code`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BlockReason {
    /// A rule, or the default verdict, denies the request.
    PolicyDeny,
    /// A rule names the destination, but not for the binary that asked.
    BinaryNotAllowed,
    /// The developer was asked and did not allow it.
    AskDeclined,
    /// The request carries a credential the developer did not release.
    CredentialGate,
    /// The upstream proxy refused the destination by its own policy.
    UpstreamPolicy,
    /// A rule refuses the destination because a connector the sandbox was
    /// granted serves it, and its connection works only elsewhere; `note`,
    /// from the rule, says which and where (see [`check_note`]).
    ConnectorElsewhere { note: String },
    /// The request carries a granted placeholder to a host its credential
    /// does not name; `note` names the credential and the host.
    PlaceholderOffHost { note: String },
    /// The request carries a value with LNS's placeholder shape that no
    /// current grant holds.
    PlaceholderNoGrant,
    /// The destination is on the metadata floor, a link-local address or an
    /// instance metadata service, which no rule opens.
    InstanceMetadata,
    /// Servers could read the request's target or head in different ways (see
    /// [`crate::decision::ambiguous_target`]), so no rule opens it.
    AmbiguousTarget,
    /// The request is one of a `deny` rule's refused calls (see
    /// [`crate::refused_call`]); `note`, from the rule's refusal, says whose,
    /// `unchecked` why the line that refused it could not check it, and `by`
    /// which line refused it, for the audit alone.
    RefusedCall {
        note: Option<String>,
        unchecked: Option<crate::refused_call::CouldNotCheck>,
        by: Option<RefusingLine>,
        call: CallNames,
    },
}

/// The call names of a refused request: the one the refusal shows, and every
/// name the request carries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CallNames {
    pub(crate) shown: Option<String>,
    pub(crate) all: Vec<String>,
}

/// The line of a refused-calls rule that refused a request: the rule's id when
/// the embedder gave one, and the line's index among the rule's lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RefusingLine {
    pub(crate) rule: Option<String>,
    pub(crate) line: usize,
}

impl BlockReason {
    /// The value of `X-Sandbox-Blocked`, and the one the body names.
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::PolicyDeny => "policy-deny",
            Self::BinaryNotAllowed => "binary-not-allowed",
            Self::AskDeclined => "ask-declined",
            Self::CredentialGate => "credential-gate",
            Self::UpstreamPolicy => "upstream-policy",
            Self::ConnectorElsewhere { .. } => "connector-elsewhere",
            Self::PlaceholderOffHost { .. } => "placeholder-off-host",
            Self::PlaceholderNoGrant => "placeholder-no-grant",
            Self::InstanceMetadata => "instance-metadata",
            Self::AmbiguousTarget => "ambiguous-target",
            Self::RefusedCall { .. } => "refused-call",
        }
    }

    /// The refusal a rule's deny gives: the rule's own, or `policy-deny`.
    pub(crate) fn of_rule(refusal: Option<&crate::policy_schema::Refusal>) -> Self {
        use crate::policy_schema::RefusalReason;
        match refusal {
            None => Self::PolicyDeny,
            Some(refusal) => match refusal.reason {
                RefusalReason::ConnectorElsewhere => Self::ConnectorElsewhere {
                    note: refusal.note.clone(),
                },
                RefusalReason::RefusedCall => {
                    Self::refused_call(Some(refusal), None, None, CallNames::default())
                }
            },
        }
    }

    /// The refusal of a request a refused-calls rule covers, with the note of
    /// the rule's refusal when it gives one, the line that refused it, why
    /// the line could not check the request when it could not, and its call
    /// names.
    pub(crate) fn refused_call(
        refusal: Option<&crate::policy_schema::Refusal>,
        by: Option<RefusingLine>,
        unchecked: Option<crate::refused_call::CouldNotCheck>,
        call: CallNames,
    ) -> Self {
        Self::RefusedCall {
            note: refusal.map(|refusal| refusal.note.clone()),
            unchecked,
            by,
            call,
        }
    }

    /// The audit metadata of this refusal: its code, and for a refused call
    /// the code of why it could not check the request, if so, and the rule id
    /// and line that refused it.
    pub(crate) fn audit_metadata(&self) -> serde_json::Value {
        let mut metadata = serde_json::Map::new();
        metadata.insert("reason".to_string(), self.code().into());
        if let Self::RefusedCall {
            unchecked,
            by,
            call,
            ..
        } = self
        {
            if let Some(unchecked) = unchecked {
                metadata.insert("unchecked".to_string(), unchecked.code().into());
            }
            if let Some(shown) = &call.shown {
                metadata.insert("call".to_string(), shown.as_str().into());
            }
            if !call.all.is_empty() {
                metadata.insert("calls".to_string(), call.all.clone().into());
            }
            if let Some(RefusingLine { rule, line }) = by {
                if let Some(rule) = rule {
                    metadata.insert("rule".to_string(), rule.as_str().into());
                }
                metadata.insert("line".to_string(), (*line).into());
            }
        }
        metadata.into()
    }

    /// The call name a refused call shows in place of the method and path.
    fn call_shown(&self) -> Option<&str> {
        match self {
            Self::RefusedCall { call, .. } => call.shown.as_deref(),
            _ => None,
        }
    }

    /// The sentence the body adds after the reason when a refused call could
    /// not check the request.
    fn could_not_check(&self) -> Option<&'static str> {
        match self {
            Self::RefusedCall { unchecked, .. } => unchecked.map(|reason| reason.words()),
            _ => None,
        }
    }

    /// The refusal of a request that carries the placeholder of `credential`
    /// to `host`. The credential's id comes from the policy and the host from
    /// the client, so each is cut to what a note may carry.
    /// A credential an embedder names by its placeholder is not named, so the
    /// body never repeats a placeholder.
    pub(crate) fn placeholder_off_host(credential: &str, host: &str) -> Self {
        let host = printable_word(&crate::proxy::extract_hostname(host));
        let note = if crate::placeholder_guard::has_placeholder_shape(credential) {
            format!("The placeholder works only on its own hosts, not on {host}")
        } else {
            format!(
                "The placeholder of credential {} works only on its own hosts, not on {host}",
                printable_word(credential),
            )
        };
        Self::PlaceholderOffHost { note }
    }

    /// The clause the body adds after the reason, if any.
    fn note(&self) -> Option<&str> {
        match self {
            Self::ConnectorElsewhere { note } | Self::PlaceholderOffHost { note } => Some(note),
            Self::RefusedCall { note, .. } => note.as_deref(),
            Self::PlaceholderNoGrant => {
                Some("The placeholder it carries matches no current grant: the grant is gone")
            }
            Self::InstanceMetadata => Some(
                "Link-local and instance metadata addresses are never reachable from a sandbox",
            ),
            Self::AmbiguousTarget => Some(
                "Its path has a `..` segment or a `#`, or its request line is not a method, a \
                 target and a version with one space between them, as sent or with its credential, or \
                 its head has a bare CR, a bare LF or a NUL; servers read these in different ways, so \
                 no rule can allow it",
            ),
            _ => None,
        }
    }
}

/// The field that carries the reason code. It is the sandbox's, so an
/// intercepted response loses one the origin sent (see `crate::mitm`).
pub(crate) const BLOCKED_FIELD: &str = "X-Sandbox-Blocked";

/// Longest method, host or path the body repeats. A real one is far shorter,
/// and the client sent it, so the body never has to carry more of it than this.
pub(crate) const MAX_FIELD_BYTES: usize = 256;

/// Longest note a rule's refusal may carry.
pub(crate) const MAX_NOTE_BYTES: usize = 256;

/// Longest product label an embedder may set. It is a product name, and it goes
/// into the status line.
const MAX_LABEL_BYTES: usize = 64;

/// Check a product label for [`response`]: printable ASCII and spaces, not
/// blank, no surrounding spaces, at most [`MAX_LABEL_BYTES`]. Anything else
/// could break the response head it is written into.
pub(crate) fn check_label(label: &str) -> Result<(), String> {
    if label.is_empty() || label.len() > MAX_LABEL_BYTES {
        return Err(format!(
            "a block label must be 1 to {MAX_LABEL_BYTES} bytes long"
        ));
    }
    if label.trim() != label || !label.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
        return Err(
            "a block label must be printable ASCII, with no surrounding spaces".to_string(),
        );
    }
    Ok(())
}

/// Check a rule's note for [`response`]: printable ASCII and spaces, not
/// blank, no surrounding spaces, no final full stop (the body adds one), at
/// most [`MAX_NOTE_BYTES`]. Anything else could break the body line it is
/// written into.
pub(crate) fn check_note(note: &str) -> Result<(), String> {
    if note.is_empty() || note.len() > MAX_NOTE_BYTES {
        return Err(format!(
            "a refusal note must be 1 to {MAX_NOTE_BYTES} bytes long"
        ));
    }
    if note.trim() != note || !note.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
        return Err(
            "a refusal note must be printable ASCII, with no surrounding spaces".to_string(),
        );
    }
    if note.ends_with('.') {
        return Err("a refusal note must not end with a full stop".to_string());
    }
    Ok(())
}

/// The response for a refused request: `method` to `host` at `path`, as the
/// client sent them. `path` may carry a query string; it is dropped. A refused
/// `CONNECT` passes its `host:port` target and an empty path. `label` names the
/// embedding product in the status line and the body; it has passed
/// [`check_label`] on its way in (see `ProxyState::set_block_label`), so it is
/// written verbatim, as a rule's note, which passed [`check_note`], is.
pub(crate) fn response(
    label: Option<&str>,
    reason: BlockReason,
    method: &str,
    host: &str,
    path: &str,
) -> Vec<u8> {
    let method = printable(method);
    let host = printable(host);
    let hostname = crate::proxy::extract_hostname(&host);
    // A request line names the host it was sent to; only a `CONNECT` is about
    // a port.
    let shown = if method == "CONNECT" {
        host.clone()
    } else {
        format!(
            "{hostname}{}",
            printable(&redact_placeholders(without_query(path)))
        )
    };
    let code = reason.code();
    let by = label.map_or_else(String::new, |label| format!("{label} "));
    let unchecked = reason.could_not_check().map_or_else(String::new, |words| {
        format!(" Could not check it: {words}.")
    });
    let note = reason
        .note()
        .map_or_else(String::new, |note| format!(" {note}."));
    let request = match reason.call_shown() {
        Some(name) => format!("{} to {hostname}", printable(name)),
        None => format!("{method} {shown}"),
    };
    let body = format!(
        "Blocked by {by}sandbox egress policy: {request} (reason: {code}).{unchecked}{note} \
         This is not a response from {hostname}.\n"
    );
    // The `Proxy-Status` member names the intermediary with a token, which a
    // product label is not, so it stays the same whatever the label.
    let mut out = format!(
        "HTTP/1.1 403 Forbidden by {by}sandbox policy\r\n\
         {BLOCKED_FIELD}: {code}\r\n\
         Proxy-Status: sandbox; error=http_request_denied; details=\"{code}\"\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    // A response to `HEAD` describes the body it would have had, and has none.
    if method != "HEAD" {
        out.extend_from_slice(body.as_bytes());
    }
    out
}

/// Whether an upstream proxy's answer to a `CONNECT` is a refusal by its own
/// policy: a `403` that carries `X-Sandbox-Blocked: upstream-policy`. Any
/// other refusal it makes is a failure of the upstream, not a block.
pub(crate) fn upstream_blocked(head: &str) -> bool {
    let mut lines = head.lines();
    let status = lines.next().unwrap_or_default();
    status.split_whitespace().nth(1) == Some("403")
        && lines.any(|line| {
            line.split_once(':').is_some_and(|(name, value)| {
                name.trim().eq_ignore_ascii_case(BLOCKED_FIELD)
                    && value.trim() == BlockReason::UpstreamPolicy.code()
            })
        })
}

/// The error an upstream tunnel fails with when the upstream proxy refused the
/// destination by its policy, so the door can say so.
#[derive(Debug)]
pub(crate) struct UpstreamBlocked;

impl std::fmt::Display for UpstreamBlocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Lens Sandbox upstream refused the destination by its policy")
    }
}

impl std::error::Error for UpstreamBlocked {}

/// How long a refused tunnel waits for the client's first byte. A TLS client
/// sends its ClientHello as soon as the tunnel opens; a protocol whose server
/// speaks first never sends one, and is not kept waiting for long.
const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(2);

/// How long a refused TLS session may take, from the ClientHello to the answer.
pub(crate) const DENIED_TUNNEL_TIMEOUT: Duration = Duration::from_secs(10);

/// The request a refused TLS session carried, for its audit event to name.
pub(crate) struct SeenRequest {
    pub(crate) method: String,
    /// The request target, query and all. The event drops the query, redacts
    /// the path and then cuts it to [`MAX_FIELD_BYTES`].
    pub(crate) path: String,
}

impl SeenRequest {
    /// The request whose head is `head`, or `None` when its request line names
    /// no method.
    fn from_head(head: &str) -> Option<Self> {
        let (method, path) = crate::proxy::request_target(head);
        if method.is_empty() {
            return None;
        }
        Some(Self::new(method, path))
    }

    /// The request `method` to `path`.
    pub(crate) fn new(method: &str, path: &str) -> Self {
        Self {
            method: method.to_string(),
            path: path.to_string(),
        }
    }
}

/// Answer the first request on an accepted TLS session to `host` with the
/// refusal, then end the session, and return the request for the caller to
/// audit. The request is read only to name it; its query and headers are not
/// kept. `None` when no request head was read.
pub(crate) async fn answer_tls<S>(
    mut tls: S,
    label: Option<&str>,
    host: &str,
    reason: BlockReason,
) -> Option<SeenRequest>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let head = crate::http_body::read_head(&mut tls).await.ok()?;
    let head = String::from_utf8_lossy(&head);
    tls.write_all(&crate::proxy::refusal_for_head(label, reason, host, &head))
        .await
        .ok();
    tls.shutdown().await.ok();
    SeenRequest::from_head(&head)
}

/// Refuse a `CONNECT` to `target_host` inside the tunnel: open it, and if the
/// client speaks TLS, complete the handshake with `config`, which serves a
/// certificate for the host, and answer the request it sends (see [`answer_tls`]). A client that does not
/// speak TLS is disconnected, and a session that outlasts `session_bound` is
/// dropped. Returns the request it answered, if any.
pub(crate) async fn answer_in_tunnel(
    mut client: TcpStream,
    config: std::sync::Arc<rustls::ServerConfig>,
    label: Option<&str>,
    target_host: &str,
    reason: BlockReason,
    session_bound: Duration,
) -> Result<Option<SeenRequest>, Box<dyn std::error::Error + Send + Sync>> {
    let hostname = crate::proxy::extract_hostname(target_host);
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    // A TLS record starts with its content type, and a ClientHello is a
    // handshake record: 0x16.
    let mut first = [0u8; 1];
    match tokio::time::timeout(FIRST_BYTE_TIMEOUT, client.peek(&mut first)).await {
        Ok(Ok(1)) if first[0] == 0x16 => {}
        _ => return Ok(None),
    }
    let seen = tokio::time::timeout(session_bound, async {
        let tls = tokio_rustls::TlsAcceptor::from(config)
            .accept(client)
            .await
            .ok()?;
        answer_tls(tls, label, &hostname, reason).await
    })
    .await;
    Ok(seen.ok().flatten())
}

fn without_query(path: &str) -> &str {
    path.split(['?', '#']).next().unwrap_or_default()
}

/// Replace every `__lens_cred:<id>__` with `__lens_cred__`. A path may carry a
/// credential's placeholder, and its id names the credential.
fn redact_placeholders(path: &str) -> String {
    const OPEN: &str = "__lens_cred:";
    let mut out = String::with_capacity(path.len());
    let mut rest = path;
    while let Some(start) = rest.find(OPEN) {
        out.push_str(&rest[..start]);
        out.push_str("__lens_cred__");
        let after = &rest[start + OPEN.len()..];
        rest = after.find("__").map_or("", |end| &after[end + 2..]);
    }
    out.push_str(rest);
    out
}

/// Longest credential id or host a note names, so the note stays within
/// [`MAX_NOTE_BYTES`] whatever the policy or the client sent.
const MAX_NOTE_WORD_BYTES: usize = 64;

/// One word for a note: visible ASCII, a final full stop dropped, at most
/// [`MAX_NOTE_WORD_BYTES`].
fn printable_word(word: &str) -> String {
    let word: String = word
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .take(MAX_NOTE_WORD_BYTES)
        .collect();
    word.trim_end_matches('.').to_string()
}

/// Keep visible ASCII and cap the length, so nothing the client sent can break
/// the line or stretch it.
fn printable(field: &str) -> String {
    field
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .take(MAX_FIELD_BYTES)
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The status line, the reason header, and the first body line of a
    /// response, for the tests of every door to assert on.
    pub(crate) fn parse(response: &str) -> (&str, Option<&str>, &str) {
        let (head, body) = response.split_once("\r\n\r\n").unwrap_or((response, ""));
        let status = head.lines().next().unwrap_or_default();
        let reason = head
            .lines()
            .find_map(|line| line.strip_prefix("X-Sandbox-Blocked: "));
        (status, reason, body.lines().next().unwrap_or_default())
    }

    /// Assert `response` is the block response for `reason` with this body line.
    pub(crate) fn assert_blocked(response: &str, reason: BlockReason, first_line: &str) {
        let (status, header, line) = parse(response);
        assert_eq!(
            status, "HTTP/1.1 403 Forbidden by sandbox policy",
            "{response}"
        );
        assert_eq!(header, Some(reason.code()), "{response}");
        assert_eq!(line, first_line, "{response}");
    }

    #[test]
    fn a_refused_request_names_itself_and_its_reason() {
        let response = response(
            None,
            BlockReason::PolicyDeny,
            "GET",
            "api.example.com:443",
            "/v1/foo?token=secret#frag",
        );
        let text = String::from_utf8(response).unwrap();
        assert_blocked(
            &text,
            BlockReason::PolicyDeny,
            "Blocked by sandbox egress policy: GET api.example.com/v1/foo \
             (reason: policy-deny). This is not a response from api.example.com.",
        );
        assert!(!text.contains("secret"), "{text}");
        assert!(text.contains(
            "Proxy-Status: sandbox; error=http_request_denied; details=\"policy-deny\"\r\n"
        ));
        assert!(text.contains("Content-Type: text/plain; charset=utf-8\r\n"));
        assert!(text.contains("Cache-Control: no-store\r\n"));
        assert!(text.contains("Connection: close\r\n"));
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(head.contains(&format!("Content-Length: {}\r\n", body.len())));
    }

    #[test]
    fn a_refused_connect_names_its_target() {
        let text = String::from_utf8(response(
            None,
            BlockReason::AskDeclined,
            "CONNECT",
            "db.example.com:5432",
            "",
        ))
        .unwrap();
        assert_blocked(
            &text,
            BlockReason::AskDeclined,
            "Blocked by sandbox egress policy: CONNECT db.example.com:5432 \
             (reason: ask-declined). This is not a response from db.example.com.",
        );
    }

    #[test]
    fn every_reason_has_its_code() {
        for (reason, code) in [
            (BlockReason::PolicyDeny, "policy-deny"),
            (BlockReason::BinaryNotAllowed, "binary-not-allowed"),
            (BlockReason::AskDeclined, "ask-declined"),
            (BlockReason::CredentialGate, "credential-gate"),
            (BlockReason::UpstreamPolicy, "upstream-policy"),
            (
                BlockReason::ConnectorElsewhere {
                    note: "elsewhere".to_string(),
                },
                "connector-elsewhere",
            ),
            (
                BlockReason::placeholder_off_host("github", "evil.example:443"),
                "placeholder-off-host",
            ),
            (BlockReason::PlaceholderNoGrant, "placeholder-no-grant"),
            (BlockReason::InstanceMetadata, "instance-metadata"),
            (BlockReason::AmbiguousTarget, "ambiguous-target"),
            (
                BlockReason::RefusedCall {
                    note: None,
                    unchecked: None,
                    by: None,
                    call: crate::blocked::CallNames::default(),
                },
                "refused-call",
            ),
        ] {
            let text = String::from_utf8(response(None, reason, "GET", "h.example", "/")).unwrap();
            assert_eq!(parse(&text).1, Some(code));
            assert!(text.contains(&format!("(reason: {code})")));
        }
    }

    #[test]
    fn a_refused_call_names_its_request_and_says_a_note_only_when_given() {
        let bare = String::from_utf8(response(
            None,
            BlockReason::refused_call(None, None, None, CallNames::default()),
            "POST",
            "sts.amazonaws.com:443",
            "/?Action=AssumeRole",
        ))
        .unwrap();
        assert_blocked(
            &bare,
            BlockReason::RefusedCall {
                note: None,
                unchecked: None,
                by: None,
                call: crate::blocked::CallNames::default(),
            },
            "Blocked by sandbox egress policy: POST sts.amazonaws.com/ (reason: refused-call). \
             This is not a response from sts.amazonaws.com.",
        );
        let refusal = crate::policy_schema::Refusal {
            reason: crate::policy_schema::RefusalReason::RefusedCall,
            note: "Refused by connector aws: calls that return real credentials".to_string(),
        };
        let noted = String::from_utf8(response(
            None,
            BlockReason::of_rule(Some(&refusal)),
            "POST",
            "sts.amazonaws.com:443",
            "/",
        ))
        .unwrap();
        assert_eq!(
            parse(&noted).2,
            "Blocked by sandbox egress policy: POST sts.amazonaws.com/ (reason: refused-call). \
             Refused by connector aws: calls that return real credentials. \
             This is not a response from sts.amazonaws.com."
        );
    }

    #[test]
    fn a_refused_call_that_could_not_check_says_why_before_its_note() {
        let refusal = crate::policy_schema::Refusal {
            reason: crate::policy_schema::RefusalReason::RefusedCall,
            note: "Refused by connector github".to_string(),
        };
        let block = BlockReason::refused_call(
            Some(&refusal),
            None,
            Some(crate::refused_call::CouldNotCheck::Body(
                crate::refused_call::UnreadBody::Compressed,
            )),
            CallNames::default(),
        );
        assert_eq!(
            block.audit_metadata(),
            serde_json::json!({ "reason": "refused-call", "unchecked": "body_compressed" })
        );
        let text = String::from_utf8(response(
            None,
            block,
            "POST",
            "api.github.com:443",
            "/graphql",
        ))
        .unwrap();
        assert_eq!(
            parse(&text).2,
            "Blocked by sandbox egress policy: POST api.github.com/graphql (reason: refused-call). \
             Could not check it: the body is compressed. Refused by connector github. \
             This is not a response from api.github.com."
        );
        assert_eq!(
            BlockReason::refused_call(None, None, None, CallNames::default()).audit_metadata(),
            serde_json::json!({ "reason": "refused-call" })
        );
    }

    fn refused_by(rule: Option<&str>, line: usize) -> BlockReason {
        BlockReason::refused_call(
            None,
            Some(RefusingLine {
                rule: rule.map(str::to_string),
                line,
            }),
            None,
            CallNames::default(),
        )
    }

    #[test]
    fn a_refused_call_audit_names_the_rule_id_and_the_line_that_refused_it() {
        assert_eq!(
            refused_by(Some("acme-mint-keys"), 1).audit_metadata(),
            serde_json::json!({ "reason": "refused-call", "rule": "acme-mint-keys", "line": 1 })
        );
    }

    #[test]
    fn a_refused_call_audit_of_a_rule_without_an_id_names_only_the_line() {
        assert_eq!(
            refused_by(None, 0).audit_metadata(),
            serde_json::json!({ "reason": "refused-call", "line": 0 })
        );
    }

    #[test]
    fn a_refused_call_that_could_not_check_names_why_and_its_line() {
        let block = BlockReason::refused_call(
            None,
            Some(RefusingLine {
                rule: Some("acme-mint-keys".to_string()),
                line: 2,
            }),
            Some(crate::refused_call::CouldNotCheck::Body(
                crate::refused_call::UnreadBody::Compressed,
            )),
            CallNames::default(),
        );
        assert_eq!(
            block.audit_metadata(),
            serde_json::json!({
                "reason": "refused-call",
                "unchecked": "body_compressed",
                "rule": "acme-mint-keys",
                "line": 2,
            })
        );
    }

    #[test]
    fn a_refused_call_response_never_carries_its_rule_id() {
        let text = String::from_utf8(response(
            None,
            refused_by(Some("acme-mint-keys"), 1),
            "POST",
            "api.example:443",
            "/v1/keys",
        ))
        .unwrap();
        assert!(!text.contains("acme-mint-keys"), "{text}");
    }

    #[test]
    fn a_placeholder_in_the_path_is_not_repeated() {
        let text = String::from_utf8(response(
            None,
            BlockReason::CredentialGate,
            "POST",
            "api.telegram.org",
            "/bot__lens_cred:telegram-bot-token__/sendMessage",
        ))
        .unwrap();
        assert!(!text.contains("telegram-bot-token"), "{text}");
        assert!(text.contains("POST api.telegram.org/bot__lens_cred__/sendMessage "));
    }

    #[test]
    fn what_the_client_sent_cannot_break_the_line() {
        let text = String::from_utf8(response(
            None,
            BlockReason::PolicyDeny,
            "GET",
            "evil.example\r\nX-Injected: 1",
            &format!("/a b\r\n{}", "x".repeat(1000)),
        ))
        .unwrap();
        assert!(!text.contains("\r\nX-Injected"), "{text}");
        let (_, body) = text.split_once("\r\n\r\n").unwrap();
        assert_eq!(body.lines().count(), 1, "{body}");
        assert!(body.len() < 1000, "{body}");
    }

    #[test]
    fn a_rule_s_note_follows_its_reason() {
        let reason = BlockReason::ConnectorElsewhere {
            note: "Connector github-acme, connection acme/app, works only on the fleets of acme"
                .to_string(),
        };
        let text = String::from_utf8(response(
            None,
            reason.clone(),
            "GET",
            "api.github.com:443",
            "/repos/acme/app?token=secret",
        ))
        .unwrap();
        assert_blocked(
            &text,
            reason,
            "Blocked by sandbox egress policy: GET api.github.com/repos/acme/app \
             (reason: connector-elsewhere). Connector github-acme, connection acme/app, \
             works only on the fleets of acme. This is not a response from api.github.com.",
        );
        assert!(text.contains(
            "Proxy-Status: sandbox; error=http_request_denied; details=\"connector-elsewhere\"\r\n"
        ));
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(head.contains(&format!("Content-Length: {}\r\n", body.len())));
    }

    #[test]
    fn a_placeholder_off_its_hosts_names_its_credential_and_the_host() {
        let reason = BlockReason::placeholder_off_host("github", "evil.example:443");
        let text = String::from_utf8(response(
            None,
            reason.clone(),
            "POST",
            "evil.example:443",
            "/upload",
        ))
        .unwrap();
        assert_blocked(
            &text,
            reason.clone(),
            "Blocked by sandbox egress policy: POST evil.example/upload \
             (reason: placeholder-off-host). The placeholder of credential github works \
             only on its own hosts, not on evil.example. This is not a response from evil.example.",
        );
        assert!(check_note(reason.note().unwrap()).is_ok());
    }

    #[test]
    fn a_placeholder_no_grant_holds_says_the_grant_is_gone() {
        let text = String::from_utf8(response(
            None,
            BlockReason::PlaceholderNoGrant,
            "GET",
            "gitlab.com:443",
            "/api/v4/user",
        ))
        .unwrap();
        assert_blocked(
            &text,
            BlockReason::PlaceholderNoGrant,
            "Blocked by sandbox egress policy: GET gitlab.com/api/v4/user \
             (reason: placeholder-no-grant). The placeholder it carries matches no current \
             grant: the grant is gone. This is not a response from gitlab.com.",
        );
        assert!(check_note(BlockReason::PlaceholderNoGrant.note().unwrap()).is_ok());
    }

    #[test]
    fn a_credential_named_by_its_placeholder_is_not_named() {
        let reason =
            BlockReason::placeholder_off_host("gh_LNSPLACEHOLDER0000000000", "evil.example:443");
        assert_eq!(
            reason.note(),
            Some("The placeholder works only on its own hosts, not on evil.example")
        );
    }

    #[test]
    fn a_credential_or_host_that_could_break_the_note_is_cut_to_one_word() {
        let reason = BlockReason::placeholder_off_host(
            &format!("git hub\r\nX: 1{}.", "x".repeat(300)),
            "evil.example.",
        );
        let note = reason.note().unwrap();
        assert!(check_note(note).is_ok(), "{note}");
        assert!(
            note.starts_with("The placeholder of credential git?hub??X:?1x"),
            "{note}"
        );
        assert!(note.ends_with("not on evil.example"), "{note}");
    }

    #[test]
    fn a_note_that_could_break_the_body_is_refused() {
        assert!(check_note("github-acme (acme/app) works only on the fleets of acme").is_ok());
        assert!(check_note(&"x".repeat(MAX_NOTE_BYTES)).is_ok());
        for bad in [
            "",
            " works elsewhere",
            "works elsewhere ",
            "works elsewhere.",
            "works\r\nX-Injected: 1",
            "works\telsewhere",
            "wörks elsewhere",
            &"x".repeat(MAX_NOTE_BYTES + 1),
        ] {
            assert!(check_note(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn only_a_marked_403_is_an_upstream_block() {
        assert!(upstream_blocked(
            "HTTP/1.1 403 Forbidden\r\nx-sandbox-blocked:  upstream-policy\r\n\r\n"
        ));
        assert!(!upstream_blocked("HTTP/1.1 403 Forbidden\r\n\r\n"));
        assert!(!upstream_blocked(
            "HTTP/1.1 502 Bad Gateway\r\nX-Sandbox-Blocked: upstream-policy\r\n\r\n"
        ));
        assert!(!upstream_blocked(
            "HTTP/1.1 403 Forbidden\r\nX-Sandbox-Blocked: policy-deny\r\n\r\n"
        ));
    }

    #[test]
    fn an_embedder_label_names_its_product() {
        let text = String::from_utf8(response(
            Some("Lens Agents"),
            BlockReason::PolicyDeny,
            "GET",
            "api.example.com",
            "/v1/foo",
        ))
        .unwrap();
        let (status, reason, line) = parse(&text);
        assert_eq!(
            status,
            "HTTP/1.1 403 Forbidden by Lens Agents sandbox policy"
        );
        assert_eq!(reason, Some("policy-deny"));
        assert_eq!(
            line,
            "Blocked by Lens Agents sandbox egress policy: GET api.example.com/v1/foo \
             (reason: policy-deny). This is not a response from api.example.com."
        );
        assert!(text.contains("Proxy-Status: sandbox; error=http_request_denied;"));
    }

    #[test]
    fn a_label_that_could_break_the_head_is_refused() {
        assert!(check_label("Lens Agents").is_ok());
        for bad in [
            "",
            " Lens",
            "Lens ",
            "Lens\r\nX-Injected: 1",
            "Lens\tAgents",
            "Lëns",
            &"x".repeat(MAX_LABEL_BYTES + 1),
        ] {
            assert!(check_label(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_url_in_the_query_is_not_the_path() {
        for (head, path) in [
            (
                "GET /redirect?url=https://example.test/secret HTTP/1.1",
                "/redirect",
            ),
            ("GET /r#https://example.test/secret HTTP/1.1", "/r"),
            (
                "GET https://h/x?url=https://example.test/secret HTTP/1.1",
                "/x",
            ),
            (
                "GET https://h?url=https://example.test/secret HTTP/1.1",
                "/",
            ),
        ] {
            let seen = SeenRequest::from_head(head).unwrap();
            let (state, mut rx) = crate::proxy::tests::test_state();
            crate::proxy::emit_refused_https(
                &state,
                "h:443",
                &BlockReason::PolicyDeny,
                Some(&seen),
                &crate::peer_process::ActorContext::unattributed(),
            );
            let event: serde_json::Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
            assert_eq!(event["path"], path, "{head}");
            let response = String::from_utf8(crate::proxy::refusal_for_head(
                None,
                BlockReason::PolicyDeny,
                "h:443",
                head,
            ))
            .unwrap();
            assert_eq!(
                parse(&response).2,
                format!(
                    "Blocked by sandbox egress policy: GET h{path} \
                     (reason: policy-deny). This is not a response from h."
                ),
                "{head}"
            );
        }
    }

    #[test]
    fn a_refused_head_request_has_no_body() {
        let text = String::from_utf8(response(
            None,
            BlockReason::PolicyDeny,
            "HEAD",
            "h.example",
            "/",
        ))
        .unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(body.is_empty(), "{text}");
        assert!(!head.contains("Content-Length: 0\r\n"), "{head}");
    }

    fn refused_sts(shown: Option<&str>, all: &[&str]) -> BlockReason {
        BlockReason::refused_call(
            None,
            Some(RefusingLine {
                rule: None,
                line: 0,
            }),
            None,
            CallNames {
                shown: shown.map(str::to_string),
                all: all.iter().map(|name| name.to_string()).collect(),
            },
        )
    }

    #[test]
    fn a_refused_call_with_a_name_shows_the_name_in_place_of_the_method_and_path() {
        let text = String::from_utf8(response(
            None,
            refused_sts(
                Some("sts:AssumeRole"),
                &["sts:GetCallerIdentity", "sts:AssumeRole"],
            ),
            "POST",
            "sts.amazonaws.com:443",
            "/",
        ))
        .unwrap();
        assert_eq!(
            parse(&text).2,
            "Blocked by sandbox egress policy: sts:AssumeRole to sts.amazonaws.com (reason: refused-call). \
             This is not a response from sts.amazonaws.com."
        );
    }

    #[test]
    fn a_refused_call_audit_names_the_call_shown_and_every_name() {
        assert_eq!(
            refused_sts(
                Some("sts:AssumeRole"),
                &["sts:GetCallerIdentity", "sts:AssumeRole"]
            )
            .audit_metadata(),
            serde_json::json!({
                "reason": "refused-call",
                "line": 0,
                "call": "sts:AssumeRole",
                "calls": ["sts:GetCallerIdentity", "sts:AssumeRole"],
            })
        );
        assert_eq!(
            refused_sts(None, &[]).audit_metadata(),
            serde_json::json!({ "reason": "refused-call", "line": 0 })
        );
    }
}
