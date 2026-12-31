//! What the proxy decides for one HTTP request, as a pure function of the
//! policy and the request.
//!
//! The doors read a request off a socket in steps, and a step that needs the
//! body reads it only then. [`judge_rules`] is the step every door shares: what
//! a route's HTTP rules make of a request. [`decide`] runs every step on a
//! request already read, so a tool can ask what the proxy would decide without
//! a socket.

use tokio::io::{AsyncRead, AsyncWrite};

use crate::http_body::{BodyFraming, determine_body_framing};
use crate::mcp::RequestInfo as McpCall;
use crate::peer_process::PeerProcess;
use crate::policy_schema::{GraphqlMatcher, GraphqlOperationTypeMatcher, McpMatcher, Verdict};
use crate::proxy::NetworkPolicy;
use crate::routing::{
    CONFLICT_REASON, HttpRule, HttpRuleOutcome, RouteOutcome, Scheme,
    classify_http_request_for_call, find_matching_route, is_ambiguous_path, normalize_path,
};

/// A request as the proxy reads it.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// The destination, `host:port`, with an IPv6 host in brackets.
    pub destination: &'a str,
    pub scheme: Scheme,
    /// The process that opened the connection, for a route's `binaries`.
    pub caller: Option<&'a PeerProcess>,
    /// The request head as sent: the request line and the headers, without the
    /// blank line that ends them.
    pub head: &'a str,
    /// The body, `Transfer-Encoding` undone. It is taken as the whole body,
    /// whatever length the head declares.
    pub body: &'a [u8],
}

/// What the proxy decides for a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow {
        /// The route says `ask`: the request goes only once a person approves.
        needs_approval: bool,
        /// An upgrade goes on as a stream of frames, and each frame must pass
        /// one of these rules. Empty for a request that is not upgraded.
        frames: Vec<GraphqlMatcher>,
    },
    Deny {
        reason: String,
    },
}

/// What the proxy decides for `request` under `policy`.
///
/// It decides what the policy says of the request. What acts on the
/// connection is not part of it: credentials (their injection, their
/// placeholders and the requests they re-sign), `llm` routing, `egress.tcp`
/// claims, and the floor a destination address must clear when it is dialled.
pub fn decide(policy: &NetworkPolicy, request: &Request<'_>) -> Decision {
    let deny = |reason: &str| Decision::Deny {
        reason: reason.to_string(),
    };
    // The target as named is refused before any route, as the doors refuse it;
    // only the address a name resolves to waits for the dial.
    if let Err(reason) = crate::proxy::validate_connect_target(request.destination) {
        return deny(&reason.to_string());
    }
    let (verdict, rules) = match find_matching_route(
        &policy.routes,
        request.destination,
        request.scheme,
        request.caller,
    ) {
        RouteOutcome::Matched(route) => (route.verdict, route.http_rules.as_slice()),
        RouteOutcome::NoMatch {
            binary_filtered: false,
        } => (policy.default_verdict, [].as_slice()),
        RouteOutcome::NoMatch {
            binary_filtered: true,
        } => return deny("the route does not allow this binary"),
    };
    if verdict == Verdict::Deny {
        return deny("the policy denies this destination");
    }

    let read = crate::refused_call::ReadRequest::from_head(request.head);
    let body = crate::refused_call::held_body(request.head, request.body);
    let call = policy.calls.name(request.destination, &read, body);
    if let crate::refused_call::Decision::Refuse { .. } = crate::refused_call::check(
        &policy.routes,
        request.destination,
        request.scheme,
        &read,
        body,
        &call,
    ) {
        return deny("a refused call covers this request");
    }
    // The proxy reads the body for a name a `call` line reads, and refuses a
    // request whose body it could not read whole, whatever else allows it.
    if let crate::refused_call::Body::Unreadable(reason) = body
        && policy
            .calls
            .name(
                request.destination,
                &read,
                crate::refused_call::Body::NotRead,
            )
            .needs_body()
        && crate::refused_call::call_lines_cover(
            &policy.routes,
            request.destination,
            request.scheme,
        )
    {
        return deny(&format!(
            "the body was not read whole to name its call: {}",
            crate::refused_call::CouldNotCheck::Body(reason).words()
        ));
    }

    if request.scheme == Scheme::Http
        && crate::mitm::is_upgrade_request(request.head)
        && judged_per_request(policy, rules, request.destination)
    {
        return deny(PLAIN_UPGRADE_REASON);
    }

    let head = RequestHead::parse(request.head, request.scheme);
    let judged = match judge_rules(rules, &head, &call) {
        Judgment::Decided(decided) => decided,
        Judgment::NeedsBody(needs) => {
            crate::http_body::check_held_body(request.head, request.body.len(), needs.limit)
                .map_err(|reason| Denied {
                    flag: needs.flag,
                    reason,
                })
                .and_then(|()| needs.judge(&head, request.body))
        }
    };
    match judged {
        Ok(admitted) => Decision::Allow {
            needs_approval: verdict == Verdict::Ask,
            frames: admitted.frames.into_iter().cloned().collect(),
        },
        Err(Denied { reason, .. }) => Decision::Deny { reason },
    }
}

/// The audit flag of a request refused for its [`ambiguous_target`].
pub(crate) const AMBIGUOUS_PATH: &str = "ambiguous_path";

/// Why the target of a request `head` could reach another path at its origin than
/// the one the rules judge, if it could. The head goes on as sent, so whitespace
/// that ends the target here, such as a no-break space, may not end it there,
/// and a control character such as a NUL may end it there. A server may skip an
/// empty first line and read the next one as the request line. A server may also
/// end a line at a bare line feed, and so read a second request inside a header.
pub(crate) fn ambiguous_target(head: &str) -> Option<&'static str> {
    if head
        .split("\r\n")
        .any(|line| line.contains(['\r', '\n', '\0']))
    {
        return Some(NOT_CLEAN_LINES);
    }
    let request_line = head.split("\r\n").next().unwrap_or_default();
    let breaks = |c: char| c.is_whitespace() || c.is_control();
    let words: Vec<&str> = request_line.split(' ').collect();
    let &[_, target, _] = words.as_slice() else {
        return Some(NOT_A_REQUEST_LINE);
    };
    if words
        .iter()
        .any(|word| word.is_empty() || word.contains(breaks))
    {
        return Some(NOT_A_REQUEST_LINE);
    }
    let path = target.split('?').next().unwrap_or(target);
    is_ambiguous_path(path)
        .then_some("the path has a `..` or a `#`, which servers read in different ways")
}

const NOT_CLEAN_LINES: &str =
    "the head has a bare CR, a bare LF or a NUL, which servers read in different ways";

const NOT_A_REQUEST_LINE: &str =
    "the request line is not a method, a target and a version with one space between them";

/// Why the plain HTTP door refuses an upgrade on a request it judges.
pub(crate) const PLAIN_UPGRADE_REASON: &str =
    "connection upgrade is not allowed on a route that carries HTTP rules or refused calls";

/// Whether the plain HTTP door judges each request to `destination` on its own:
/// the route carries HTTP rules, or a refused call covers the destination.
pub(crate) fn judged_per_request(
    policy: &NetworkPolicy,
    rules: &[HttpRule],
    destination: &str,
) -> bool {
    !rules.is_empty()
        || crate::refused_call::covers_destination(&policy.routes, destination, Some(Scheme::Http))
}

/// The parts of a request head the HTTP rules read.
pub(crate) struct RequestHead<'a> {
    pub head: &'a str,
    pub method: &'a str,
    /// The request target, query included: a GraphQL `GET` carries its
    /// document there.
    pub target: String,
}

impl<'a> RequestHead<'a> {
    /// A head a proxy client sent, its absolute-form target in origin form as
    /// the door that reads it gives it to the rules: `http://` on the plain
    /// door, `https://` on the door that hands it to the MITM.
    pub(crate) fn parse(head: &'a str, scheme: Scheme) -> Self {
        Self::with_target(head, |target| match scheme {
            Scheme::Http => origin_target(target),
            Scheme::Https => crate::proxy::split_absolute_url(target, "https://")
                .map_or_else(|| target.to_string(), |(_, path)| path),
        })
    }

    /// A head read inside a TLS session, its target judged as sent.
    pub(crate) fn as_sent(head: &'a str) -> Self {
        Self::with_target(head, str::to_string)
    }

    fn with_target(head: &'a str, target: impl FnOnce(&str) -> String) -> Self {
        let mut request_line = head.lines().next().unwrap_or_default().split_whitespace();
        Self {
            head,
            method: request_line.next().unwrap_or("UNKNOWN"),
            target: target(request_line.next().unwrap_or("/")),
        }
    }
}

/// The target of a request line in origin form: `http://host/path` is `/path`,
/// and `http://host?q=1` is `/?q=1`.
pub(crate) fn origin_target(target: &str) -> String {
    let Some(rest) = target.strip_prefix("http://") else {
        return target.to_string();
    };
    match (rest.find('/'), rest.find('?')) {
        (Some(s), _) => rest[s..].to_string(),
        (None, Some(q)) => format!("/{}", &rest[q..]),
        (None, None) => "/".to_string(),
    }
}

/// A request the HTTP rules let through.
#[derive(Debug)]
pub(crate) struct Admitted<'a> {
    /// The rules that judge each frame of an upgrade.
    pub frames: Vec<&'a GraphqlMatcher>,
    /// The MCP call the body carries, when an MCP rule judged it.
    pub mcp: Option<McpCall>,
}

impl Admitted<'_> {
    fn plain() -> Self {
        Self {
            frames: Vec::new(),
            mcp: None,
        }
    }
}

/// A request the HTTP rules refuse: `flag` names the refusal in the audit.
#[derive(Debug)]
pub(crate) struct Denied {
    pub flag: &'static str,
    pub reason: String,
}

impl Denied {
    fn new(flag: &'static str, reason: &str) -> Self {
        Self {
            flag,
            reason: reason.to_string(),
        }
    }
}

/// Rules that need the body to decide: at most `limit` bytes of it. A door that
/// cannot read it denies with `flag`.
#[derive(Debug)]
pub(crate) struct NeedsBody<'a> {
    pub limit: usize,
    pub flag: &'static str,
    rules: BodyRules<'a>,
}

#[derive(Debug)]
enum BodyRules<'a> {
    Graphql(Vec<&'a GraphqlMatcher>),
    Mcp(Vec<&'a McpMatcher>),
}

impl<'a> NeedsBody<'a> {
    /// What the rules make of the request with its `body`.
    pub(crate) fn judge(self, head: &RequestHead<'_>, body: &[u8]) -> Result<Admitted<'a>, Denied> {
        match self.rules {
            BodyRules::Graphql(matchers) => {
                crate::graphql::check_request(head.method, &head.target, body, &matchers)
                    .map(|()| Admitted::plain())
            }
            BodyRules::Mcp(matchers) => {
                crate::mcp::judge(head.head, body, &matchers).map(|call| Admitted {
                    frames: Vec::new(),
                    mcp: Some(call),
                })
            }
        }
        .map_err(|reason| Denied {
            flag: self.flag,
            reason,
        })
    }
}

/// What a route's HTTP rules make of a request head.
#[derive(Debug)]
pub(crate) enum Judgment<'a> {
    Decided(Result<Admitted<'a>, Denied>),
    NeedsBody(NeedsBody<'a>),
}

/// What `rules` make of the request `head`, whose call is `call`, before its
/// body is read.
pub(crate) fn judge_rules<'a>(
    rules: &'a [HttpRule],
    head: &RequestHead<'_>,
    call: &crate::calls::Call,
) -> Judgment<'a> {
    if let Some(reason) = ambiguous_target(head.head) {
        return Judgment::Decided(Err(Denied::new(AMBIGUOUS_PATH, reason)));
    }
    let upgrade = crate::mitm::is_upgrade_request(head.head);
    let framing = determine_body_framing(head.head);
    let path = normalize_path(head.target.split('?').next().unwrap_or(&head.target));
    let decided = match classify_http_request_for_call(rules, head.method, &path, call) {
        // An upgrade replaces the head this rule judged with a raw pipe, and
        // everything the client then sends would reach the origin judged by
        // nothing. Only a GraphQL rule can go on judging an upgraded connection,
        // so any other rule-carrying route refuses one.
        HttpRuleOutcome::Allow if upgrade && !rules.is_empty() => Err(Denied::new(
            "upgrade_denied",
            "connection upgrade is not allowed on a route that carries HTTP rules",
        )),
        HttpRuleOutcome::Allow => Ok(Admitted::plain()),
        HttpRuleOutcome::NoMatch => Err(Denied::new(
            "http_rule_denied",
            "no HTTP rule permits this method and path",
        )),
        HttpRuleOutcome::Conflict => Err(Denied::new("http_rule_denied", CONFLICT_REASON)),
        // The handshake of an upgrade carries no operation — the frames do. The
        // rules that cover this head go on to judge each one of them.
        HttpRuleOutcome::Graphql(matchers) if upgrade => {
            // A handshake declares no body (RFC 6455 §4.1). A declared one would
            // be relayed as a body while the response is awaited, which hands the
            // origin the frames before a rule has read a single one.
            if framing != BodyFraming::None {
                Err(Denied::new(
                    "upgrade_denied",
                    "a connection upgrade must not declare a request body",
                ))
            } else if !grants_an_upgrade(&matchers) {
                Err(Denied::new(
                    "upgrade_denied",
                    "no GraphQL rule here covers a subscription, so no rule grants an upgrade",
                ))
            } else {
                Ok(Admitted {
                    frames: matchers,
                    mcp: None,
                })
            }
        }
        // A GraphQL GET puts its document in the query string. A body on one is
        // a second account of the request that the origin might read instead,
        // and the rule would have judged the wrong one.
        HttpRuleOutcome::Graphql(_)
            if head.method.eq_ignore_ascii_case("GET") && framing != BodyFraming::None =>
        {
            Err(Denied::new(
                "graphql_denied",
                "GraphQL GET request carries a body, which the proxy does not read",
            ))
        }
        HttpRuleOutcome::Graphql(matchers) => {
            return Judgment::NeedsBody(NeedsBody {
                limit: crate::http_body::MAX_INSPECT_BYTES,
                flag: "graphql_denied",
                rules: BodyRules::Graphql(matchers),
            });
        }
        // MCP has no WebSocket: its streams are SSE responses to a `POST`. So no
        // MCP rule can go on judging a raw pipe, and none grants one.
        HttpRuleOutcome::Mcp(_) if upgrade => Err(Denied::new(
            "upgrade_denied",
            "an MCP rule never grants a connection upgrade",
        )),
        HttpRuleOutcome::Mcp(matchers) => {
            match crate::mcp::ensure_carries_an_mcp_message(head.method) {
                Err(reason) => Err(Denied::new("mcp_denied", &reason)),
                Ok(()) => {
                    return Judgment::NeedsBody(NeedsBody {
                        limit: crate::http_body::MAX_JUDGED_BODY_BYTES,
                        flag: "mcp_denied",
                        rules: BodyRules::Mcp(matchers),
                    });
                }
            }
        }
    };
    Judgment::Decided(decided)
}

/// [`judge_rules`] on a request still on `client`, its body read when the rules
/// need it. A body read is kept in `held`, for the door to replay; one an
/// earlier step held is judged in its place.
pub(crate) async fn judge_rules_reading<'a, C>(
    rules: &'a [HttpRule],
    head: &RequestHead<'_>,
    call: &crate::calls::Call,
    client: &mut C,
    held: &mut Option<Vec<u8>>,
) -> Result<Admitted<'a>, Denied>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let needs = match judge_rules(rules, head, call) {
        Judgment::Decided(decided) => return decided,
        Judgment::NeedsBody(needs) => needs,
    };
    let framing = determine_body_framing(head.head);
    let body =
        crate::http_body::read_for_inspection(client, head.head, framing, needs.limit, held.take())
            .await
            .map_err(|reason| Denied {
                flag: needs.flag,
                reason,
            })?;
    let judged = needs.judge(head, &body);
    *held = Some(body);
    judged
}

/// Whether these rules cover a subscription, the operation an upgrade exists to
/// carry.
///
/// A rule written for HTTP queries can match a handshake head as well — the
/// handshake is a `GET`, and a rule may name no method. Granting on that would
/// hand out a long-lived socket its author never asked for, so the grant stays
/// tied to the operation it is documented to enable. What crosses the socket is
/// judged by every rule that covers the head, this one included.
pub(crate) fn grants_an_upgrade(matchers: &[&GraphqlMatcher]) -> bool {
    matchers.iter().any(|matcher| {
        matches!(
            matcher.operation_type,
            GraphqlOperationTypeMatcher::Subscription | GraphqlOperationTypeMatcher::Any
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn policy(routes: Value) -> NetworkPolicy {
        NetworkPolicy {
            routes: crate::routing::parse_proxy_routes(&routes).expect("the routes load"),
            default_verdict: Verdict::Deny,
            ..NetworkPolicy::default()
        }
    }

    #[test]
    fn a_target_that_its_origin_could_read_otherwise_is_denied_with_or_without_rules() {
        let head = |target: &str| format!("GET {target} HTTP/1.1\r\nHost: api.example\r\n\r\n");
        for target in [
            "/llm/a%2fb/../../admin",
            "/llm/x\u{a0}/../admin",
            "/llm/x\u{a0}",
            "/llm/x /admin",
            "/llm/x\t",
            "/llm/x\n",
            "/llm/x/..\0",
            "/llm/x\u{1c}",
            "/admin#/llm",
        ] {
            let sent = head(target);
            for rules in [vec![], vec![HttpRule::default()]] {
                let judged = judge_rules(
                    &rules,
                    &RequestHead::as_sent(&sent),
                    &crate::calls::Call::default(),
                );
                assert!(
                    matches!(&judged, Judgment::Decided(Err(denied)) if denied.flag == "ambiguous_path"),
                    "{target:?}: {judged:?}"
                );
            }
        }
        assert_eq!(ambiguous_target(&head("/llm/x?next=/../a#b")), None);
        for before in ["\r\n", "\n", " \r\n", "x\r\n"] {
            let sent = format!("{before}{}", head("/llm/../admin"));
            assert!(ambiguous_target(&sent).is_some(), "{sent:?}");
        }
    }

    #[test]
    fn a_head_that_its_origin_could_split_in_another_place_is_denied() {
        for field in [
            "X: a\n\nDELETE /admin HTTP/1.1",
            "X: a\nTransfer-Encoding: chunked",
            "X: a\rY: b",
            "X: a\r",
            "X: a\n",
            "\nX: a",
            "X: a\0",
        ] {
            let without_end = format!("GET /llm HTTP/1.1\r\nHost: api.example\r\n{field}");
            let sent = format!("{without_end}\r\n\r\n");
            assert!(ambiguous_target(&without_end).is_some(), "{without_end:?}");
            assert!(ambiguous_target(&sent).is_some(), "{sent:?}");
        }
        let without_end = "GET /llm HTTP/1.1\r\nHost: api.example\r\nX:\ta b\r\nY: \u{e9}";
        assert_eq!(ambiguous_target(without_end), None);
        assert_eq!(ambiguous_target(&format!("{without_end}\r\n\r\n")), None);
    }

    fn route(verdict: &str, rules: Value) -> Value {
        json!({ "match": "api.example", "verdict": verdict, "transport": "direct", "rules": rules })
    }

    fn request<'a>(head: &'a str, body: &'a [u8]) -> Request<'a> {
        Request {
            destination: "api.example:443",
            scheme: Scheme::Https,
            caller: None,
            head,
            body,
        }
    }

    fn allowed(needs_approval: bool) -> Decision {
        Decision::Allow {
            needs_approval,
            frames: Vec::new(),
        }
    }

    fn is_denied(decision: &Decision) -> bool {
        matches!(decision, Decision::Deny { .. })
    }

    #[test]
    fn a_request_a_rule_covers_is_allowed_and_one_no_rule_covers_is_denied() {
        let policy = policy(json!([route(
            "allow",
            json!([{ "method": "GET", "path": "/repos/**" }])
        )]));

        assert_eq!(
            decide(
                &policy,
                &request("GET /repos/a HTTP/1.1\r\nHost: api.example", b"")
            ),
            allowed(false)
        );
        assert!(is_denied(&decide(
            &policy,
            &request("DELETE /repos/a HTTP/1.1\r\nHost: api.example", b"")
        )));
    }

    #[test]
    fn an_ask_route_allows_once_a_person_approves() {
        let policy = policy(json!([route("ask", json!([]))]));

        assert_eq!(
            decide(
                &policy,
                &request("GET / HTTP/1.1\r\nHost: api.example", b"")
            ),
            allowed(true)
        );
    }

    #[test]
    fn the_default_verdict_decides_a_destination_no_route_covers() {
        let mut policy = policy(json!([]));
        let head = "GET / HTTP/1.1\r\nHost: api.example";

        assert!(is_denied(&decide(&policy, &request(head, b""))));
        policy.default_verdict = Verdict::Allow;
        assert_eq!(decide(&policy, &request(head, b"")), allowed(false));
    }

    #[test]
    fn a_route_for_other_binaries_denies_rather_than_fall_back_to_the_default() {
        let mut policy = policy(json!([{
            "match": "api.example", "verdict": "allow", "transport": "direct",
            "binaries": ["/usr/bin/git"],
        }]));
        policy.default_verdict = Verdict::Allow;
        let curl = PeerProcess {
            pid: 1,
            name: "curl".into(),
            exe: Some("/usr/bin/curl".into()),
            ancestors: Vec::new(),
        };

        assert!(is_denied(&decide(
            &policy,
            &Request {
                caller: Some(&curl),
                ..request("GET / HTTP/1.1\r\nHost: api.example", b"")
            }
        )));
    }

    fn refused_close() -> NetworkPolicy {
        policy(json!([
            route(
                "deny",
                json!([{ "method": "POST", "path": "/issues", "json": { "state": "closed" } }])
            ),
            route("allow", json!([])),
        ]))
    }

    fn post_issue(extra: &str, body: &[u8]) -> String {
        format!(
            "POST /issues HTTP/1.1\r\nHost: api.example\r\nContent-Type: application/json\r\n{extra}Content-Length: {}",
            body.len()
        )
    }

    #[test]
    fn a_refused_call_denies_what_the_route_allows() {
        let policy = refused_close();
        let (closed, open) = (br#"{"state":"closed"}"#, br#"{"state":"open"}"#);

        assert!(is_denied(&decide(
            &policy,
            &request(&post_issue("", closed), closed)
        )));
        assert_eq!(
            decide(&policy, &request(&post_issue("", open), open)),
            allowed(false)
        );
    }

    #[test]
    fn a_refused_call_denies_a_body_it_cannot_check() {
        // A door fails closed on a body a refused call cannot read, and so must
        // a decision on a body already read.
        let policy = refused_close();
        let open = br#"{"state":"open"}"#;
        let large = vec![b' '; crate::http_body::MAX_REFUSED_CALL_BODY_BYTES + 1];

        assert!(is_denied(&decide(
            &policy,
            &request(&post_issue("Content-Encoding: gzip\r\n", open), open)
        )));
        assert!(is_denied(&decide(
            &policy,
            &request(&post_issue("", &large), &large)
        )));
        assert!(is_denied(&decide(
            &policy,
            &request(
                &post_issue("Connection: Upgrade\r\nUpgrade: websocket\r\n", b""),
                b""
            )
        )));
    }

    #[test]
    fn a_destination_below_the_floor_is_denied_whatever_the_policy_says() {
        let mut policy = policy(json!([]));
        policy.default_verdict = Verdict::Allow;

        assert!(is_denied(&decide(
            &policy,
            &Request {
                destination: "127.0.0.1:443",
                ..request("GET / HTTP/1.1\r\nHost: 127.0.0.1", b"")
            }
        )));
    }

    #[test]
    fn a_graphql_rule_judges_the_operation_in_the_body() {
        let policy = policy(json!([route(
            "allow",
            json!([{ "method": "POST", "path": "/graphql", "graphql": { "operationType": "query", "fields": ["viewer"] } }])
        )]));
        let graphql = |body: &[u8]| {
            format!(
                "POST /graphql HTTP/1.1\r\nHost: api.example\r\nContent-Type: application/json\r\nContent-Length: {}",
                body.len()
            )
        };
        let (query, mutation) = (
            br#"{"query":"query { viewer }"}"#.as_slice(),
            br#"{"query":"mutation { deleteRepo }"}"#.as_slice(),
        );

        assert_eq!(
            decide(&policy, &request(&graphql(query), query)),
            allowed(false)
        );
        assert!(is_denied(&decide(
            &policy,
            &request(&graphql(mutation), mutation)
        )));
    }

    #[test]
    fn an_upgrade_a_subscription_rule_grants_goes_on_judged_frame_by_frame() {
        let policy = policy(json!([route(
            "allow",
            json!([{ "path": "/graphql", "graphql": { "operationType": "subscription" } }])
        )]));
        let head = "GET /graphql HTTP/1.1\r\nHost: api.example\r\nConnection: Upgrade\r\nUpgrade: websocket";

        let Decision::Allow { frames, .. } = decide(&policy, &request(head, b"")) else {
            panic!("the handshake is allowed");
        };
        assert_eq!(frames.len(), 1);
    }

    #[test]
    fn the_plain_http_door_refuses_an_upgrade_on_a_route_with_rules() {
        let policy = policy(json!([route(
            "allow",
            json!([{ "path": "/graphql", "graphql": { "operationType": "subscription" } }])
        )]));
        let head = "GET http://api.example/graphql HTTP/1.1\r\nHost: api.example\r\nConnection: Upgrade\r\nUpgrade: websocket";

        assert_eq!(
            decide(
                &policy,
                &Request {
                    destination: "api.example:80",
                    scheme: Scheme::Http,
                    ..request(head, b"")
                }
            ),
            Decision::Deny {
                reason: PLAIN_UPGRADE_REASON.to_string()
            }
        );
    }

    #[test]
    fn an_absolute_form_target_is_judged_by_its_path() {
        let policy = policy(json!([route(
            "allow",
            json!([{ "method": "GET", "path": "/repos/**" }])
        )]));

        assert_eq!(
            decide(
                &policy,
                &Request {
                    destination: "api.example:80",
                    scheme: Scheme::Http,
                    ..request(
                        "GET http://api.example/repos/a HTTP/1.1\r\nHost: api.example",
                        b""
                    )
                }
            ),
            allowed(false)
        );
    }

    #[test]
    fn an_absolute_form_https_target_is_judged_by_its_path() {
        let policy = policy(json!([route(
            "allow",
            json!([{ "method": "GET", "path": "/repos/**" }])
        )]));

        assert_eq!(
            decide(
                &policy,
                &request(
                    "GET https://api.example/repos/a HTTP/1.1\r\nHost: api.example",
                    b""
                )
            ),
            allowed(false)
        );
    }

    #[test]
    fn a_body_over_the_limit_is_denied_rather_than_judged_in_part() {
        let policy = policy(json!([route(
            "allow",
            json!([{ "method": "POST", "path": "/mcp", "mcp": { "method": "tools/call" } }])
        )]));
        let body = vec![b'x'; crate::http_body::MAX_JUDGED_BODY_BYTES + 1];
        let head = format!(
            "POST /mcp HTTP/1.1\r\nHost: api.example\r\nContent-Length: {}",
            body.len()
        );

        let Decision::Deny { reason } = decide(&policy, &request(&head, &body)) else {
            panic!("a body over the limit is denied");
        };
        assert!(
            reason.contains(&crate::http_body::MAX_JUDGED_BODY_BYTES.to_string()),
            "the reason names the limit: {reason}"
        );
    }

    #[tokio::test]
    async fn a_door_stops_reading_a_body_at_the_limit() {
        // The limit is what makes the rules affordable, so it has to hold: a body
        // above it is refused rather than truncated, because a rule cannot be
        // judged against bytes the proxy declined to read.
        let policy = policy(json!([route(
            "allow",
            json!([{ "method": "POST", "path": "/mcp", "mcp": { "method": "tools/call" } }])
        )]));
        let oversized = crate::http_body::MAX_JUDGED_BODY_BYTES + 1;
        let head = format!("POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: {oversized}");
        let (mut near, mut far) = tokio::io::duplex(64 * 1024);
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt as _;
            // The reader gives up at the limit, so this write half is expected to
            // break part way through.
            let _ = far.write_all(&vec![b'x'; oversized]).await;
        });

        let Denied { flag, reason } = judge_rules_reading(
            &policy.routes[0].http_rules,
            &RequestHead::as_sent(&head),
            &crate::calls::Call::Unnamed,
            &mut near,
            &mut None,
        )
        .await
        .expect_err("a body over the limit must be refused");
        assert_eq!(flag, "mcp_denied");
        assert!(
            reason.contains(&crate::http_body::MAX_JUDGED_BODY_BYTES.to_string()),
            "the reason must name the limit so the need is visible: {reason}"
        );
        writer.abort();
    }

    const STS: &str = "sts.amazonaws.com:443";
    const AUTH: &str = "Authorization: AWS4-HMAC-SHA256 Credential=LNSPLACEHOLDERAKIDAAAAAAAAAA/20261216/us-east-1/sts/aws4_request, SignedHeaders=host, Signature=abc";
    const FORM: &str = "Content-Type: application/x-www-form-urlencoded";

    /// The AWS classifier, an allow for AWS, and `refused` on it.
    fn aws_policy(allow_rules: Value, refused: Value) -> NetworkPolicy {
        let mut routes = vec![json!({
            "match": "*.amazonaws.com", "verdict": "allow", "transport": "direct", "rules": allow_rules,
        })];
        if refused != json!([]) {
            routes.push(json!({
                "match": "*.amazonaws.com", "verdict": "deny", "transport": "direct", "rules": refused,
            }));
        }
        let classifiers: Vec<crate::policy_schema::CallClassifier> =
            serde_json::from_value(json!([{
                "source": "mixin aws-cli",
                "steps": crate::calls::fixtures::aws_steps("*.amazonaws.com"),
            }]))
            .unwrap();
        NetworkPolicy {
            calls: crate::calls::Classifiers::parse(&classifiers).unwrap(),
            ..policy(Value::Array(routes))
        }
    }

    fn to_sts<'a>(head: &'a str, body: &'a [u8]) -> Request<'a> {
        Request {
            destination: STS,
            ..request(head, body)
        }
    }

    #[test]
    fn a_refused_call_refuses_sts_assume_role_however_it_is_spelled() {
        let policy = aws_policy(json!([]), json!([{ "call": "sts:AssumeRole*" }]));
        let form = format!("POST / HTTP/1.1\r\n{AUTH}\r\n{FORM}");
        let query = format!("GET /?Action=AssumeRole HTTP/1.1\r\n{AUTH}");
        let both = format!(
            "POST / HTTP/1.1\r\n{AUTH}\r\n{FORM}\r\nX-Amz-Target: AWSSecurityTokenServiceV20110615.GetCallerIdentity"
        );
        let target = format!(
            "POST / HTTP/1.1\r\n{AUTH}\r\nX-Amz-Target: AWSSecurityTokenServiceV20110615.AssumeRole"
        );
        for (head, body) in [
            (form.as_str(), &b"Action=AssumeRole&Version=2011-06-15"[..]),
            (query.as_str(), b""),
            (both.as_str(), b"Action=AssumeRole"),
            (target.as_str(), b"{}"),
        ] {
            assert!(is_denied(&decide(&policy, &to_sts(head, body))), "{head}");
        }
        assert_eq!(
            decide(&policy, &to_sts(&form, b"Action=GetCallerIdentity")),
            allowed(false)
        );
    }

    #[test]
    fn a_refused_call_refuses_a_compressed_body_or_a_padded_name_it_could_not_check() {
        let policy = aws_policy(json!([]), json!([{ "call": "sts:AssumeRole*" }]));
        let gzip = format!("POST / HTTP/1.1\r\n{AUTH}\r\n{FORM}\r\nContent-Encoding: gzip");
        assert!(is_denied(&decide(&policy, &to_sts(&gzip, b"\x1f\x8b"))));
        let padded = format!(
            "GET /?Action={} HTTP/1.1\r\n{AUTH}",
            "A".repeat(crate::calls::MAX_CALL_NAME_BYTES)
        );
        assert!(is_denied(&decide(&policy, &to_sts(&padded, b""))));
    }

    #[test]
    fn an_allow_line_that_names_a_call_needs_every_name_to_match() {
        let policy = aws_policy(json!([{ "call": "sts:Get*" }]), json!([]));
        let get = format!("POST / HTTP/1.1\r\n{AUTH}\r\n{FORM}");
        assert_eq!(
            decide(&policy, &to_sts(&get, b"Action=GetCallerIdentity")),
            allowed(false)
        );
        let both =
            format!("{get}\r\nX-Amz-Target: AWSSecurityTokenServiceV20110615.GetCallerIdentity");
        assert!(is_denied(&decide(
            &policy,
            &to_sts(&both, b"Action=AssumeRole")
        )));
        assert!(is_denied(&decide(&policy, &to_sts("GET / HTTP/1.1", b""))));
    }

    #[test]
    fn a_forged_authorization_cannot_name_the_service_the_signer_does_not_use() {
        let policy = aws_policy(json!([]), json!([{ "call": "sts:AssumeRole*" }]));
        for authorization in [
            "Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261216/us-east-1/sts/aws4_request, SignedHeaders=host, Signature=abc/evil/aws4_request",
            "Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261216/us-east-1/sts/aws4_request/x/aws4_request, SignedHeaders=host, Signature=abc",
        ] {
            let head = format!("GET /?Action=AssumeRole HTTP/1.1\r\n{authorization}");
            assert!(is_denied(&decide(&policy, &to_sts(&head, b""))), "{head}");
        }
    }

    #[test]
    fn a_comma_joined_header_names_a_call_for_each_element() {
        let policy = aws_policy(json!([]), json!([{ "call": "sts:AssumeRole*" }]));
        let head =
            format!("POST / HTTP/1.1\r\n{AUTH}\r\nX-Amz-Target: S.AssumeRole, S.GetCallerIdentity");
        assert!(is_denied(&decide(&policy, &to_sts(&head, b"{}"))));
    }

    #[test]
    fn a_form_body_with_more_names_than_the_limit_is_refused_at_once() {
        let policy = aws_policy(json!([]), json!([{ "call": "sts:AssumeRole*" }]));
        let head = format!("POST / HTTP/1.1\r\n{AUTH}\r\n{FORM}");
        let body: Vec<String> = (0..200_000).map(|n| format!("Action=A{n}")).collect();
        let body = body.join("&");
        assert!(body.len() <= crate::http_body::MAX_REFUSED_CALL_BODY_BYTES);
        assert!(is_denied(&decide(&policy, &to_sts(&head, body.as_bytes()))));
    }

    #[test]
    fn the_classifiers_of_two_sources_on_one_destination_refuse_through_a_refused_call() {
        let mut policy = aws_policy(json!([]), json!([{ "call": "sts:AssumeRole*" }]));
        let classifiers: Vec<crate::policy_schema::CallClassifier> = serde_json::from_value(json!([
            { "source": "mixin aws-cli", "steps": crate::calls::fixtures::aws_steps("*.amazonaws.com") },
            { "source": "mixin other", "steps": [{ "match": "sts.amazonaws.com", "name": "sts:GetCallerIdentity" }] },
        ]))
        .unwrap();
        policy.calls = crate::calls::Classifiers::parse(&classifiers).unwrap();
        let head = format!("GET /?Action=GetCallerIdentity HTTP/1.1\r\n{AUTH}");
        assert!(is_denied(&decide(&policy, &to_sts(&head, b""))));
    }

    #[test]
    fn a_body_a_name_needs_that_cannot_be_read_is_denied_whatever_else_allows_it() {
        let policy = aws_policy(
            json!([{ "call": "sts:Get*" }, { "method": "POST" }]),
            json!([]),
        );
        let gzip = format!("POST / HTTP/1.1\r\n{AUTH}\r\n{FORM}\r\nContent-Encoding: gzip");
        assert!(is_denied(&decide(&policy, &to_sts(&gzip, b"\x1f\x8b"))));
        let not_a_form = format!("POST / HTTP/1.1\r\n{AUTH}\r\n{FORM}");
        assert_eq!(
            decide(&policy, &to_sts(&not_a_form, &[0xff, 0xfe])),
            allowed(false)
        );
    }
}
