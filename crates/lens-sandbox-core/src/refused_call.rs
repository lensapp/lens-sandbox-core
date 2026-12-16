//! A `deny` rule's refused calls: the requests its `rules` lines cover.
//!
//! A `deny` route with lines does not decide its destination. It refuses only
//! the requests one of its lines covers, and every request a door reads is
//! checked against every such route before any other rule, so no `allow`, in
//! whatever order, lifts a refused call. The lines read the request as the
//! workload sent it: its method, its path, its headers and its query string.
//!
//! The path is normalized before it is matched, and a path that carries an
//! encoded `/` is matched twice, as written and with each one read as a
//! separator: a service may decode it before it routes, and a refused call one
//! reading could slip past would refuse nothing. The request itself goes
//! upstream unchanged.
//!
//! A line that sets `form`, `json` or `graphql` reads the body too, but only
//! once its other fields match: the door then reads it, at most
//! [`crate::http_body::MAX_REFUSED_CALL_BODY_BYTES`] and never decompressed,
//! and holds it for the rest of the request. A body such a line cannot read
//! does not let the request through: the line refuses it, and says why
//! ([`CouldNotCheck`]).

use crate::routing::{GraphqlRule, HttpRule, RouteRule, Scheme, Verdict, glob_matches};

/// Whether `rule` is a refused-calls route rather than one that decides its
/// destination.
pub(crate) fn is_refused_calls(rule: &RouteRule) -> bool {
    rule.verdict == Verdict::Deny && !rule.http_rules.is_empty()
}

/// Check one line of a refused-calls route whose `match` is `pattern`.
pub(crate) fn check_line(line: &HttpRule, pattern: &str) -> Result<(), String> {
    if line.mcp.is_some() {
        return Err(format!(
            "a refused call on {pattern} sets mcp, which a refused call cannot read yet"
        ));
    }
    if let Some(GraphqlRule::Operation(_)) = &line.graphql {
        return Err(format!(
            "a refused call on {pattern} sets graphql to an object; a refused call names root fields with a string such as \"mutation.createToken\""
        ));
    }
    if line.method.is_none()
        && line.path.is_none()
        && line.headers.is_none()
        && line.query.is_none()
        && line.call.is_none()
        && !reads_body(line)
    {
        return Err(format!(
            "a refused call on {pattern} sets none of method, path, headers, query, form, json, graphql and call, so it would refuse every request"
        ));
    }
    for (field, map) in [
        ("headers", &line.headers),
        ("query", &line.query),
        ("form", &line.form),
        ("json", &line.json),
    ] {
        if map.as_ref().is_some_and(|names| names.is_empty()) {
            return Err(format!(
                "a refused call on {pattern} sets {field} with no name"
            ));
        }
    }
    if let Some(path) = &line.path
        && !path.starts_with('/')
    {
        return Err(format!(
            "a refused call on {pattern} has the path {path:?}, which does not start with '/' and so matches no request"
        ));
    }
    Ok(())
}

/// Check a line of a route that is not a refused-calls route: the fields only
/// a refused call reads are refused on it.
pub(crate) fn check_not_refused_call_line(line: &HttpRule, pattern: &str) -> Result<(), String> {
    if line.headers.is_some()
        || line.query.is_some()
        || line.form.is_some()
        || line.json.is_some()
        || line.ignore_case
    {
        return Err(format!(
            "an HTTP rule on {pattern} sets headers, query, form, json or ignoreCase, which only a deny rule's refused calls read for now"
        ));
    }
    if let Some(GraphqlRule::RootFields(_)) = &line.graphql {
        return Err(format!(
            "an HTTP rule on {pattern} sets graphql to a string, which only a deny rule's refused calls read; an allow line names its operations with an object"
        ));
    }
    Ok(())
}

/// A request head as a refused call reads it.
#[derive(Debug)]
pub(crate) struct ReadRequest<'a> {
    pub(crate) method: &'a str,
    /// The request target in origin form, query included.
    pub(crate) target: &'a str,
    pub(crate) headers: Vec<(&'a str, &'a str)>,
}

impl<'a> ReadRequest<'a> {
    /// The request whose head is `head`, with or without its final blank line.
    /// An absolute-form target is read in origin form.
    pub(crate) fn from_head(head: &'a str) -> Self {
        let mut lines = head.lines();
        let mut request_line = lines.next().unwrap_or_default().split_whitespace();
        let method = request_line.next().unwrap_or_default();
        let target = origin_form(request_line.next().unwrap_or("/"));
        let headers = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim(), value.trim()))
            .collect();
        Self {
            method,
            target,
            headers,
        }
    }

    /// Whether the request labels its body a GraphQL document
    /// (`application/graphql`).
    pub(crate) fn is_graphql_document(&self) -> bool {
        self.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("content-type")
                && value
                    .split(';')
                    .next()
                    .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/graphql"))
        })
    }

    pub(crate) fn path(&self) -> &'a str {
        self.target.split(['?', '#']).next().unwrap_or_default()
    }

    pub(crate) fn query(&self) -> &'a str {
        self.target
            .split('#')
            .next()
            .unwrap_or_default()
            .split_once('?')
            .map_or("", |(_, query)| query)
    }
}

/// `target` without the scheme and authority of an absolute form.
fn origin_form(target: &str) -> &str {
    let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    else {
        return target;
    };
    match rest.find(['/', '?', '#']) {
        Some(at) if rest[at..].starts_with('/') => &rest[at..],
        // `http://host?q` names the root; the query reads the same without it.
        Some(at) => &rest[at..],
        None => "/",
    }
}

/// Whether `line` reads the body: it sets `form`, `json` or `graphql`.
fn reads_body(line: &HttpRule) -> bool {
    line.form.is_some() || line.json.is_some() || line.graphql.is_some()
}

/// Why a refused call could not check a request, which it then refuses. The
/// words are for a person and may change; the code stays, for a script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CouldNotCheck {
    /// A field of the line reads the body, and the body cannot be read.
    Body(UnreadBody),
    /// A step of the classifier made a name that is not a call name.
    NotCallName,
    /// The classifiers of two sources cover the destination.
    TwoSources,
}

/// Why a body cannot be read for a refused call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnreadBody {
    /// It is over [`crate::http_body::MAX_REFUSED_CALL_BODY_BYTES`].
    TooLarge,
    /// It has a `Content-Encoding` other than `identity`.
    Compressed,
    /// It is not in the format a field of the line reads.
    NotFormat(BodyFormat),
    /// The request upgrades its connection, so its body is the stream that
    /// follows.
    Stream,
}

/// The format a body field reads the body in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyFormat {
    Json,
    Graphql,
    Form,
}

impl CouldNotCheck {
    /// The reason in words, for the refusal a person reads.
    pub(crate) fn words(self) -> &'static str {
        match self {
            Self::Body(UnreadBody::TooLarge) => "the body is over the limit",
            Self::Body(UnreadBody::Compressed) => "the body is compressed",
            Self::Body(UnreadBody::NotFormat(BodyFormat::Json)) => "the body is not JSON",
            Self::Body(UnreadBody::NotFormat(BodyFormat::Graphql)) => "the body is not GraphQL",
            Self::Body(UnreadBody::NotFormat(BodyFormat::Form)) => "the body is not a form",
            Self::Body(UnreadBody::Stream) => "the body is a stream",
            Self::NotCallName => "the name is not a call name",
            Self::TwoSources => "two mixins name calls here",
        }
    }

    /// The reason's code, for the audit and a script.
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Body(UnreadBody::TooLarge) => "body_too_large",
            Self::Body(UnreadBody::Compressed) => "body_compressed",
            Self::Body(UnreadBody::NotFormat(_)) => "body_not_format",
            Self::Body(UnreadBody::Stream) => "body_stream",
            Self::NotCallName => "name_not_call_name",
            Self::TwoSources => "two_mixins_name_calls",
        }
    }
}

/// The body of a request, as far as the door has read it.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Body<'a> {
    /// Still on the socket.
    NotRead,
    /// Read in full, `Transfer-Encoding` undone.
    Read(&'a [u8]),
    /// Not read, for this reason.
    Unreadable(UnreadBody),
}

/// What the refused calls decide for a request.
#[derive(Debug)]
pub(crate) enum Decision<'r> {
    /// No refused call covers it.
    Pass,
    /// A line whose other fields match reads the body, which is not read yet.
    NeedsBody,
    /// The line of `rule` at index `line` refuses it; `unchecked` when the
    /// line could not read what it needs, and `name` the call name its `call`
    /// field matched.
    Refuse {
        rule: &'r RouteRule,
        line: usize,
        unchecked: Option<CouldNotCheck>,
        name: Option<String>,
    },
}

/// What the refused-calls routes among `routes` whose destination covers
/// `host` (`host:port`) for `scheme` decide for `request` with `body`, whose
/// call is `call`. A line that covers the request refuses it before any that
/// could not check it.
pub(crate) fn check<'r>(
    routes: &'r [RouteRule],
    host: &str,
    scheme: Scheme,
    request: &ReadRequest<'_>,
    body: Body<'_>,
    call: &crate::calls::Call,
) -> Decision<'r> {
    let mut needs_body = false;
    let mut unchecked = None;
    let covering = routes.iter().filter(|rule| {
        is_refused_calls(rule) && crate::routing::rule_covers_target(rule, host, Some(scheme))
    });
    for rule in covering {
        for (index, line) in rule
            .http_rules
            .iter()
            .enumerate()
            .filter(|(_, line)| line_covers(line, request))
        {
            match fields_cover(line, request, body, call) {
                Covers::Yes(name) => {
                    return Decision::Refuse {
                        rule,
                        line: index,
                        unchecked: None,
                        name,
                    };
                }
                Covers::No => {}
                Covers::NeedsBody => needs_body = true,
                Covers::Unchecked(reason) => {
                    unchecked.get_or_insert((rule, index, reason));
                }
            }
        }
    }
    if needs_body {
        return Decision::NeedsBody;
    }
    match unchecked {
        Some((rule, line, reason)) => Decision::Refuse {
            rule,
            line,
            unchecked: Some(reason),
            name: None,
        },
        None => Decision::Pass,
    }
}

/// Whether a line's call and body fields cover a request whose head it
/// covers; `Yes` with the name its `call` matched.
#[derive(Debug, PartialEq, Eq)]
enum Covers {
    Yes(Option<String>),
    No,
    NeedsBody,
    Unchecked(CouldNotCheck),
}

/// Whether the call and body fields of `line` cover `request` with `body`,
/// whose call is `call`: every field it sets must. A field that does not
/// match decides, whatever another could not read.
fn fields_cover(
    line: &HttpRule,
    request: &ReadRequest<'_>,
    body: Body<'_>,
    call: &crate::calls::Call,
) -> Covers {
    use crate::calls::Call;
    let Some(pattern) = &line.call else {
        return body_covers(line, request, body);
    };
    let by_call = match call {
        Call::Unnamed => Covers::No,
        Call::NeedsBody => Covers::NeedsBody,
        Call::Unknown(reason) => Covers::Unchecked(*reason),
        Call::Named(names) => names
            .iter()
            .find(|name| value_matches(pattern, name, line.ignore_case))
            .map_or(Covers::No, |name| Covers::Yes(Some(name.clone()))),
    };
    let by_body = body_covers(line, request, body);
    match (by_call, by_body) {
        (Covers::No, _) | (_, Covers::No) => Covers::No,
        (Covers::NeedsBody, _) | (_, Covers::NeedsBody) => Covers::NeedsBody,
        (Covers::Unchecked(reason), _) | (_, Covers::Unchecked(reason)) => {
            Covers::Unchecked(reason)
        }
        (Covers::Yes(name), Covers::Yes(_)) => Covers::Yes(name),
    }
}

/// Whether the body fields of `line` cover `request` with `body`: every field
/// it sets must. A field that does not match decides, whatever another could
/// not read.
fn body_covers(line: &HttpRule, request: &ReadRequest<'_>, body: Body<'_>) -> Covers {
    if !reads_body(line) {
        return Covers::Yes(None);
    }
    let bytes = match body {
        Body::NotRead => return Covers::NeedsBody,
        Body::Unreadable(reason) => return Covers::Unchecked(CouldNotCheck::Body(reason)),
        Body::Read(bytes) => bytes,
    };
    let ignore_case = line.ignore_case;
    let mut fields: Vec<Result<bool, CouldNotCheck>> = Vec::new();
    if let Some(form) = &line.form {
        fields.push(
            form_fields(bytes)
                .map(|carried| names_match(form, &carried, ignore_case))
                .ok_or(CouldNotCheck::Body(UnreadBody::NotFormat(BodyFormat::Form))),
        );
    }
    if let Some(json) = &line.json {
        fields.push(
            json_members(bytes)
                .map(|carried| json_matches(json, &carried, ignore_case))
                .ok_or(CouldNotCheck::Body(UnreadBody::NotFormat(BodyFormat::Json))),
        );
    }
    if let Some(GraphqlRule::RootFields(pattern)) = &line.graphql {
        fields.push(
            crate::graphql::root_field_names(request.target, request.is_graphql_document(), bytes)
                .map(|names| {
                    names
                        .iter()
                        .any(|name| value_matches(pattern, name, ignore_case))
                })
                .ok_or(CouldNotCheck::Body(UnreadBody::NotFormat(
                    BodyFormat::Graphql,
                ))),
        );
    }
    if fields.contains(&Ok(false)) {
        return Covers::No;
    }
    match fields.into_iter().find_map(Result::err) {
        Some(reason) => Covers::Unchecked(reason),
        None => Covers::Yes(None),
    }
}

/// Whether every name of `wanted` is carried with a value its pattern matches.
fn names_match(
    wanted: &std::collections::BTreeMap<String, String>,
    carried: &[(String, String)],
    ignore_case: bool,
) -> bool {
    wanted.iter().all(|(name, pattern)| {
        carried
            .iter()
            .any(|(carried, value)| carried == name && value_matches(pattern, value, ignore_case))
    })
}

/// The fields of a body read as a form, decoded as a query string is; `None`
/// when the body is not text.
pub(crate) fn form_fields(body: &[u8]) -> Option<Vec<(String, String)>> {
    std::str::from_utf8(body).ok().map(query_params)
}

/// A member of a top-level JSON object, as a value pattern reads it.
#[derive(Debug)]
pub(crate) enum JsonMember {
    /// A string by its text, or a number, `true`, `false` or `null` as written.
    Text(String),
    /// An object or an array, which only `*` matches.
    Composite,
}

/// The members of a body's top-level JSON object, each one written twice kept
/// twice; none when the body is empty or JSON but not an object; `None` when
/// it is present and not JSON.
pub(crate) fn json_members(body: &[u8]) -> Option<Vec<(String, JsonMember)>> {
    if body.is_empty() {
        return Some(Vec::new());
    }
    use serde::Deserializer as _;
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let members = deserializer.deserialize_any(MembersVisitor).ok()?;
    deserializer.end().ok()?;
    members
        .into_iter()
        .map(|(name, raw)| Some((name, json_member(raw.get())?)))
        .collect()
}

/// One member's value as written.
fn json_member(raw: &str) -> Option<JsonMember> {
    match raw.as_bytes().first()? {
        b'{' | b'[' => Some(JsonMember::Composite),
        b'"' => serde_json::from_str(raw).ok().map(JsonMember::Text),
        _ => Some(JsonMember::Text(raw.to_string())),
    }
}

/// Reads a JSON value into the members of its top-level object, in order and
/// with each member written twice kept twice.
struct MembersVisitor;

type RawMembers = Vec<(String, Box<serde_json::value::RawValue>)>;

impl<'de> serde::de::Visitor<'de> for MembersVisitor {
    type Value = RawMembers;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<RawMembers, A::Error> {
        let mut members = Vec::new();
        while let Some(member) = map.next_entry()? {
            members.push(member);
        }
        Ok(members)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<RawMembers, A::Error> {
        while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
        Ok(Vec::new())
    }

    fn visit_bool<E>(self, _: bool) -> Result<RawMembers, E> {
        Ok(Vec::new())
    }

    fn visit_i64<E>(self, _: i64) -> Result<RawMembers, E> {
        Ok(Vec::new())
    }

    fn visit_u64<E>(self, _: u64) -> Result<RawMembers, E> {
        Ok(Vec::new())
    }

    fn visit_f64<E>(self, _: f64) -> Result<RawMembers, E> {
        Ok(Vec::new())
    }

    fn visit_str<E>(self, _: &str) -> Result<RawMembers, E> {
        Ok(Vec::new())
    }

    fn visit_unit<E>(self) -> Result<RawMembers, E> {
        Ok(Vec::new())
    }
}

/// Whether every name of `wanted` is a member whose value its pattern matches.
fn json_matches(
    wanted: &std::collections::BTreeMap<String, String>,
    members: &[(String, JsonMember)],
    ignore_case: bool,
) -> bool {
    wanted.iter().all(|(name, pattern)| {
        members.iter().any(|(member, value)| {
            member == name
                && match value {
                    JsonMember::Text(text) => value_matches(pattern, text, ignore_case),
                    JsonMember::Composite => pattern == "*",
                }
        })
    })
}

/// A body already read in full, as [`read_body`] would have read it off the
/// socket: an upgrade carries a stream, and a compressed or oversized body is
/// not checked, so a caller without a socket fails closed where a door does.
pub(crate) fn held_body<'a>(head: &str, body: &'a [u8]) -> Body<'a> {
    if crate::mitm::is_upgrade_request(head) {
        Body::Unreadable(UnreadBody::Stream)
    } else if body.is_empty() {
        Body::Read(body)
    } else if crate::http_body::content_coding(head).is_some() {
        Body::Unreadable(UnreadBody::Compressed)
    } else if body.len() > crate::http_body::MAX_REFUSED_CALL_BODY_BYTES {
        Body::Unreadable(UnreadBody::TooLarge)
    } else {
        Body::Read(body)
    }
}

/// Read the body of the request whose head is `head` for a refused call: the
/// bytes with `Transfer-Encoding` undone, or the reason they cannot be read,
/// named before anything is read where the head says it. An absent body is
/// empty whatever its `Content-Encoding`; only a present one is compressed. A
/// client waiting on `Expect: 100-continue` is told to send. `Err` when the
/// body ends early or its framing is broken.
pub(crate) async fn read_body<C>(
    client: &mut C,
    head: &str,
) -> Result<Result<Vec<u8>, UnreadBody>, String>
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use crate::http_body::{BodyFraming, BodyReadError, MAX_REFUSED_CALL_BODY_BYTES};
    if crate::mitm::is_upgrade_request(head) {
        return Ok(Err(UnreadBody::Stream));
    }
    let framing = crate::http_body::determine_body_framing(head);
    if matches!(framing, BodyFraming::None | BodyFraming::Fixed(0)) {
        return Ok(Ok(Vec::new()));
    }
    let compressed = crate::http_body::content_coding(head).is_some();
    if let BodyFraming::Fixed(length) = framing {
        if compressed {
            return Ok(Err(UnreadBody::Compressed));
        }
        if length > MAX_REFUSED_CALL_BODY_BYTES as u64 {
            return Ok(Err(UnreadBody::TooLarge));
        }
    }
    crate::http_body::answer_continue_if_expected(client, head).await?;
    // A chunked body says whether it is empty only once it is read.
    match crate::http_body::read_body(client, framing, MAX_REFUSED_CALL_BODY_BYTES).await {
        Ok(body) if body.is_empty() => Ok(Ok(body)),
        Ok(_) | Err(BodyReadError::TooLarge { .. }) if compressed => {
            Ok(Err(UnreadBody::Compressed))
        }
        Ok(body) => Ok(Ok(body)),
        Err(BodyReadError::TooLarge { .. }) => Ok(Err(UnreadBody::TooLarge)),
        Err(err) => Err(err.to_string()),
    }
}

/// Whether a refused-calls route among `routes` covers `host` (`host:port`),
/// for `scheme`, or for either scheme when it is `None`.
pub(crate) fn covers_destination(routes: &[RouteRule], host: &str, scheme: Option<Scheme>) -> bool {
    routes.iter().any(|rule| {
        is_refused_calls(rule) && crate::routing::rule_covers_target(rule, host, scheme)
    })
}

/// Whether a route among `routes` that covers `host` (`host:port`) for
/// `scheme` has a line that reads `call`.
pub(crate) fn call_lines_cover(routes: &[RouteRule], host: &str, scheme: Scheme) -> bool {
    routes.iter().any(|rule| {
        rule.http_rules.iter().any(|line| line.call.is_some())
            && crate::routing::rule_covers_target(rule, host, Some(scheme))
    })
}

/// Whether one line covers `request`: every field it sets matches.
pub(crate) fn line_covers(line: &HttpRule, request: &ReadRequest<'_>) -> bool {
    let ignore_case = line.ignore_case;
    if let Some(method) = &line.method
        && !method.eq_ignore_ascii_case(request.method)
    {
        return false;
    }
    if let Some(pattern) = &line.path {
        let path = request.path();
        let as_written = path_segments(path, false);
        let decoded = path_segments(path, true);
        if !path_matches(pattern, &as_written, ignore_case)
            && !path_matches(pattern, &decoded, ignore_case)
        {
            return false;
        }
    }
    if let Some(headers) = &line.headers {
        let carried = |name: &str, pattern: &str| {
            request.headers.iter().any(|(carried, value)| {
                carried.eq_ignore_ascii_case(name) && value_matches(pattern, value, ignore_case)
            })
        };
        if !headers.iter().all(|(name, pattern)| carried(name, pattern)) {
            return false;
        }
    }
    if let Some(query) = &line.query {
        let params = query_params(request.query());
        let carried = |name: &str, pattern: &str| {
            params.iter().any(|(carried, value)| {
                carried == name && value_matches(pattern, value, ignore_case)
            })
        };
        if !query.iter().all(|(name, pattern)| carried(name, pattern)) {
            return false;
        }
    }
    true
}

/// Match a value pattern: `*` is any run of characters, the empty one included.
pub(crate) fn value_matches(pattern: &str, value: &str, ignore_case: bool) -> bool {
    if ignore_case {
        glob_matches(&pattern.to_lowercase(), &value.to_lowercase())
    } else {
        glob_matches(pattern, value)
    }
}

/// Match a path pattern against normalized path segments: `*` within a
/// segment is any run of characters, and `**` as a whole segment is zero or
/// more segments.
fn path_matches(pattern: &str, path: &[String], ignore_case: bool) -> bool {
    let fold = |text: &str| {
        if ignore_case {
            text.to_lowercase()
        } else {
            text.to_string()
        }
    };
    let pattern: Vec<String> = normalize_escapes(pattern)
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(fold)
        .collect();
    let path: Vec<String> = path.iter().map(|segment| fold(segment)).collect();
    // `matched[j]`: the pattern read so far matches the first `j` segments.
    let mut matched = vec![false; path.len() + 1];
    matched[0] = true;
    for segment in &pattern {
        let mut next = vec![false; path.len() + 1];
        if segment == "**" {
            let mut reached = false;
            for (j, slot) in next.iter_mut().enumerate() {
                reached |= matched[j];
                *slot = reached;
            }
        } else {
            for j in 0..path.len() {
                next[j + 1] = matched[j] && glob_matches(segment, &path[j]);
            }
        }
        matched = next;
    }
    matched[path.len()]
}

/// The segments of `path`, normalized: escapes as [`normalize_escapes`] writes
/// them, `.` and `..` removed, empty segments dropped. With `decode_slashes`,
/// an encoded `/` or `\`, and a literal `\`, also separate segments.
pub(crate) fn path_segments(path: &str, decode_slashes: bool) -> Vec<String> {
    let mut path = normalize_escapes(path);
    if decode_slashes {
        path = path
            .replace("%2F", "/")
            .replace("%5C", "/")
            .replace('\\', "/");
    }
    let mut segments: Vec<String> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            segment => segments.push(segment.to_string()),
        }
    }
    segments
}

/// Decode every percent-escape of an unreserved character, and write every
/// other one with uppercase hex. A `%` that starts no escape stays as it is.
pub(crate) fn normalize_escapes(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(byte) = escape_at(bytes, i) {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                out.push(byte);
            } else {
                out.extend_from_slice(format!("%{byte:02X}").as_bytes());
            }
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The byte the escape at `at` encodes, when `%` there starts one.
fn escape_at(bytes: &[u8], at: usize) -> Option<u8> {
    if bytes.get(at) != Some(&b'%') {
        return None;
    }
    let hex = std::str::from_utf8(bytes.get(at + 1..at + 3)?).ok()?;
    u8::from_str_radix(hex, 16).ok()
}

/// Decode every percent-escape of `text`.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(byte) = escape_at(bytes, i) {
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Every reading of a query string's parameters, decoded: a `+` is read both
/// as itself and as a space, since a service may read it either way.
pub(crate) fn query_params(query: &str) -> Vec<(String, String)> {
    let readings = |text: &str| {
        let mut read = vec![percent_decode(text)];
        if text.contains('+') {
            read.push(percent_decode(&text.replace('+', " ")));
        }
        read
    };
    let mut params = Vec::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        for name in readings(name) {
            for value in readings(value) {
                params.push((name.clone(), value));
            }
        }
    }
    params
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calls::Call;
    use std::collections::BTreeMap;

    fn line(method: Option<&str>, path: Option<&str>) -> HttpRule {
        HttpRule {
            method: method.map(str::to_string),
            path: path.map(str::to_string),
            ..Default::default()
        }
    }

    fn map(pairs: &[(&str, &str)]) -> Option<BTreeMap<String, String>> {
        Some(
            pairs
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
        )
    }

    fn covers(line: &HttpRule, head: &str) -> bool {
        line_covers(line, &ReadRequest::from_head(head))
    }

    #[test]
    fn a_method_and_a_path_cover_only_that_call() {
        let refused = line(Some("POST"), Some("/v1/keys"));
        assert!(covers(&refused, "POST /v1/keys HTTP/1.1\r\nHost: h"));
        assert!(covers(&refused, "post /v1/keys?x=1 HTTP/1.1"));
        assert!(!covers(&refused, "GET /v1/keys HTTP/1.1"));
        assert!(!covers(&refused, "POST /v1/keys/abc HTTP/1.1"));
        assert!(!covers(&refused, "POST /v1/key HTTP/1.1"));
    }

    #[test]
    fn a_star_matches_within_one_segment_and_a_double_star_any_number() {
        let within = line(None, Some("/v1/projects/*/serviceAccounts/*:generate*"));
        assert!(covers(
            &within,
            "POST /v1/projects/p1/serviceAccounts/sa@x:generateAccessToken HTTP/1.1"
        ));
        assert!(!covers(
            &within,
            "POST /v1/projects/p1/extra/serviceAccounts/sa:generateIdToken HTTP/1.1"
        ));
        let any_depth = line(None, Some("/repos/**/keys"));
        assert!(covers(&any_depth, "POST /repos/keys HTTP/1.1"));
        assert!(covers(&any_depth, "POST /repos/a/b/c/keys HTTP/1.1"));
        assert!(!covers(&any_depth, "POST /repos/a/keys/x HTTP/1.1"));
        assert!(covers(&line(None, Some("/**")), "GET / HTTP/1.1"));
        assert!(covers(&line(None, Some("/")), "GET / HTTP/1.1"));
        assert!(!covers(&line(None, Some("/")), "GET /a HTTP/1.1"));
    }

    #[test]
    fn the_path_is_normalized_before_it_is_matched() {
        let refused = line(None, Some("/v1/keys"));
        for head in [
            "GET /v1/%6Beys HTTP/1.1",
            "GET /v1//keys HTTP/1.1",
            "GET /v1/./keys HTTP/1.1",
            "GET /v1/x/../keys HTTP/1.1",
            "GET /v1/x/%2E%2E/keys HTTP/1.1",
            "GET /v1/keys/ HTTP/1.1",
            "GET https://api.example/v1/keys?x HTTP/1.1",
        ] {
            assert!(covers(&refused, head), "{head}");
        }
        assert_eq!(normalize_escapes("/a%2fb%7e%41%zz%"), "/a%2Fb~A%zz%");
    }

    #[test]
    fn an_encoded_slash_is_read_both_ways() {
        // As written: a GitLab-style name kept in one segment.
        let one_segment = line(None, Some("/api/v4/projects/*/variables"));
        assert!(covers(
            &one_segment,
            "GET /api/v4/projects/group%2Fproject/variables HTTP/1.1"
        ));
        // Decoded: a service that splits it before it routes.
        let split = line(None, Some("/api/v4/projects/group/project/variables"));
        assert!(covers(
            &split,
            "GET /api/v4/projects/group%2fproject/variables HTTP/1.1"
        ));
        let walked = line(None, Some("/admin/keys"));
        assert!(covers(&walked, "GET /public%2F..%2Fadmin/keys HTTP/1.1"));
        assert!(covers(&walked, "GET /public%5C..%5Cadmin/keys HTTP/1.1"));
    }

    #[test]
    fn a_header_name_matches_without_regard_to_case() {
        let refused = HttpRule {
            headers: map(&[("X-Amz-Target", "secretsmanager.GetSecretValue")]),
            ..Default::default()
        };
        assert!(covers(
            &refused,
            "POST / HTTP/1.1\r\nx-amz-target: secretsmanager.GetSecretValue"
        ));
        assert!(!covers(
            &refused,
            "POST / HTTP/1.1\r\nX-Amz-Target: secretsmanager.ListSecrets"
        ));
        assert!(!covers(&refused, "POST / HTTP/1.1\r\nHost: h"));
    }

    #[test]
    fn a_star_alone_matches_any_value_but_never_a_missing_name() {
        let refused = HttpRule {
            headers: map(&[("X-Token", "*")]),
            ..Default::default()
        };
        assert!(covers(&refused, "GET / HTTP/1.1\r\nX-Token:"));
        assert!(covers(&refused, "GET / HTTP/1.1\r\nX-Token: a/b"));
        assert!(!covers(&refused, "GET / HTTP/1.1\r\nHost: h"));
        let query = HttpRule {
            query: map(&[("Action", "*")]),
            ..Default::default()
        };
        assert!(covers(&query, "GET /?Action= HTTP/1.1"));
        assert!(covers(&query, "GET /?Action HTTP/1.1"));
        assert!(!covers(&query, "GET /?Other=1 HTTP/1.1"));
    }

    #[test]
    fn a_value_pattern_spans_slashes_and_without_a_star_is_exact() {
        assert!(value_matches(
            "AssumeRole*",
            "AssumeRoleWithWebIdentity",
            false
        ));
        assert!(value_matches("a*c", "a/b/c", false));
        assert!(value_matches("*", "", false));
        assert!(!value_matches("AssumeRole", "AssumeRoleWithSAML", false));
    }

    #[test]
    fn a_name_carried_twice_is_refused_when_either_value_matches() {
        let header = HttpRule {
            headers: map(&[("X-Amz-Target", "sts.AssumeRole")]),
            ..Default::default()
        };
        assert!(covers(
            &header,
            "POST / HTTP/1.1\r\nX-Amz-Target: harmless\r\nX-Amz-Target: sts.AssumeRole"
        ));
        let query = HttpRule {
            query: map(&[("Action", "AssumeRole*")]),
            ..Default::default()
        };
        assert!(covers(
            &query,
            "GET /?Action=GetCallerIdentity&Action=AssumeRole HTTP/1.1"
        ));
    }

    #[test]
    fn the_query_is_percent_decoded_and_plus_is_read_both_ways() {
        let query = HttpRule {
            query: map(&[("Action", "AssumeRole")]),
            ..Default::default()
        };
        assert!(covers(&query, "GET /?%41ction=Assume%52ole HTTP/1.1"));
        assert!(!covers(&query, "GET /#?Action=AssumeRole HTTP/1.1"));
        let spaced = HttpRule {
            query: map(&[("q", "a b")]),
            ..Default::default()
        };
        assert!(covers(&spaced, "GET /?q=a+b HTTP/1.1"));
        let plus = HttpRule {
            query: map(&[("q", "a+b")]),
            ..Default::default()
        };
        assert!(covers(&plus, "GET /?q=a+b HTTP/1.1"));
    }

    #[test]
    fn ignore_case_folds_the_path_and_every_value() {
        let strict = HttpRule {
            path: Some("/v1/Keys".into()),
            headers: map(&[("X-Op", "Mint")]),
            query: map(&[("a", "B")]),
            ..Default::default()
        };
        let head = "GET /V1/keys?a=b HTTP/1.1\r\nX-Op: MINT";
        assert!(!covers(&strict, head));
        let folded = HttpRule {
            ignore_case: true,
            ..strict
        };
        assert!(covers(&folded, head));
    }

    #[test]
    fn every_field_a_line_sets_must_match() {
        let refused = HttpRule {
            method: Some("POST".into()),
            path: Some("/".into()),
            headers: map(&[("X-Amz-Target", "sts.*")]),
            ..Default::default()
        };
        assert!(covers(
            &refused,
            "POST / HTTP/1.1\r\nX-Amz-Target: sts.AssumeRole"
        ));
        assert!(!covers(
            &refused,
            "GET / HTTP/1.1\r\nX-Amz-Target: sts.AssumeRole"
        ));
        assert!(!covers(
            &refused,
            "POST /x HTTP/1.1\r\nX-Amz-Target: sts.AssumeRole"
        ));
    }

    #[test]
    fn a_line_that_could_refuse_nothing_or_everything_is_refused() {
        let pattern = "api.example";
        assert!(check_line(&line(Some("POST"), None), pattern).is_ok());
        assert!(check_line(&HttpRule::default(), pattern).is_err());
        assert!(
            check_line(
                &HttpRule {
                    ignore_case: true,
                    ..Default::default()
                },
                pattern
            )
            .is_err()
        );
        assert!(
            check_line(
                &HttpRule {
                    headers: Some(BTreeMap::new()),
                    ..Default::default()
                },
                pattern
            )
            .is_err()
        );
        assert!(
            check_line(
                &HttpRule {
                    query: Some(BTreeMap::new()),
                    method: Some("GET".into()),
                    ..Default::default()
                },
                pattern
            )
            .is_err()
        );
        assert!(check_line(&line(None, Some("v1/keys")), pattern).is_err());
        assert!(check_line(&line(None, Some("**")), pattern).is_err());
    }

    #[test]
    fn only_a_refused_call_reads_headers_query_and_ignore_case() {
        assert!(check_not_refused_call_line(&line(Some("GET"), Some("/")), "h").is_ok());
        for allow_line in [
            HttpRule {
                headers: map(&[("a", "b")]),
                ..Default::default()
            },
            HttpRule {
                query: map(&[("a", "b")]),
                ..Default::default()
            },
            HttpRule {
                path: Some("/".into()),
                ignore_case: true,
                ..Default::default()
            },
        ] {
            assert!(check_not_refused_call_line(&allow_line, "h").is_err());
        }
    }

    fn routes(lines: serde_json::Value) -> Vec<RouteRule> {
        crate::routing::parse_proxy_routes(&serde_json::json!([{
            "match": "api.example",
            "verdict": "deny",
            "transport": "direct",
            "rules": lines,
        }]))
        .unwrap()
    }

    /// What the refused calls `lines` decide for `head` with `body`.
    fn decide(lines: serde_json::Value, head: &str, body: Body<'_>) -> Decision<'static> {
        decide_call(lines, head, body, &Call::Unnamed)
    }

    /// What the refused calls `lines` decide for `head` with `body`, whose
    /// call is `call`.
    fn decide_call(
        lines: serde_json::Value,
        head: &str,
        body: Body<'_>,
        call: &Call,
    ) -> Decision<'static> {
        let routes: &'static [RouteRule] = Box::leak(routes(lines).into_boxed_slice());
        check(
            routes,
            "api.example:443",
            Scheme::Https,
            &ReadRequest::from_head(head),
            body,
            call,
        )
    }

    fn named(names: &[&str]) -> Call {
        Call::Named(names.iter().map(|name| name.to_string()).collect())
    }

    /// The name and the reason of a refusal.
    fn refused_as(verdict: &Decision<'_>) -> Option<(Option<String>, Option<CouldNotCheck>)> {
        match verdict {
            Decision::Refuse {
                name, unchecked, ..
            } => Some((name.clone(), *unchecked)),
            _ => None,
        }
    }

    #[test]
    fn a_call_line_refuses_when_any_name_matches_and_names_the_one_that_did() {
        let lines = serde_json::json!([{ "call": "sts:AssumeRole*" }]);
        let call = named(&["sts:GetCallerIdentity", "sts:AssumeRoleWithSAML"]);
        assert_eq!(
            refused_as(&decide_call(
                lines.clone(),
                FORM_POST,
                Body::Read(b""),
                &call
            )),
            Some((Some("sts:AssumeRoleWithSAML".to_string()), None))
        );
        let harmless = named(&["sts:GetCallerIdentity"]);
        assert!(matches!(
            decide_call(lines, FORM_POST, Body::Read(b""), &harmless),
            Decision::Pass
        ));
    }

    #[test]
    fn a_call_line_covers_no_request_no_classifier_names() {
        let lines = serde_json::json!([{ "call": "*" }]);
        assert!(matches!(
            decide_call(lines, FORM_POST, Body::Read(b""), &Call::Unnamed),
            Decision::Pass
        ));
    }

    #[test]
    fn a_call_line_could_not_check_an_unknown_call_and_refuses_it() {
        let lines = serde_json::json!([{ "method": "POST", "call": "sts:AssumeRole" }]);
        for reason in [
            CouldNotCheck::NotCallName,
            CouldNotCheck::TwoSources,
            CouldNotCheck::Body(UnreadBody::Compressed),
        ] {
            assert_eq!(
                refused_as(&decide_call(
                    lines.clone(),
                    FORM_POST,
                    Body::Read(b""),
                    &Call::Unknown(reason)
                )),
                Some((None, Some(reason)))
            );
            assert!(matches!(
                decide_call(
                    lines.clone(),
                    "GET / HTTP/1.1",
                    Body::Read(b""),
                    &Call::Unknown(reason)
                ),
                Decision::Pass
            ));
        }
    }

    #[test]
    fn a_call_line_waits_for_the_body_its_name_needs() {
        let lines = serde_json::json!([{ "method": "POST", "call": "sts:AssumeRole" }]);
        assert!(matches!(
            decide_call(lines.clone(), FORM_POST, Body::NotRead, &Call::NeedsBody),
            Decision::NeedsBody
        ));
        assert!(matches!(
            decide_call(lines, "GET / HTTP/1.1", Body::NotRead, &Call::NeedsBody),
            Decision::Pass
        ));
    }

    #[test]
    fn a_call_line_with_a_body_field_needs_both_to_match() {
        let lines = serde_json::json!([{ "call": "sts:*", "form": { "a": "b" } }]);
        let call = named(&["sts:AssumeRole"]);
        assert!(
            refused_as(&decide_call(
                lines.clone(),
                FORM_POST,
                Body::Read(b"a=b"),
                &call
            ))
            .is_some()
        );
        assert!(matches!(
            decide_call(lines.clone(), FORM_POST, Body::Read(b"a=c"), &call),
            Decision::Pass
        ));
        assert!(matches!(
            decide_call(lines, FORM_POST, Body::Read(b"a=b"), &named(&["s3:Get"])),
            Decision::Pass
        ));
    }

    #[test]
    fn a_line_that_sets_only_call_holds() {
        let line = HttpRule {
            call: Some("sts:AssumeRole*".into()),
            ..Default::default()
        };
        assert!(check_line(&line, "*.amazonaws.com").is_ok());
        assert!(check_not_refused_call_line(&line, "*.amazonaws.com").is_ok());
    }

    fn refused(verdict: &Decision<'_>) -> Option<Option<CouldNotCheck>> {
        match verdict {
            Decision::Refuse { unchecked, .. } => Some(*unchecked),
            _ => None,
        }
    }

    const FORM_POST: &str = "POST /token HTTP/1.1\r\nHost: api.example";

    #[test]
    fn a_body_is_read_only_when_a_line_whose_other_fields_match_needs_it() {
        let lines = serde_json::json!([{ "method": "POST", "form": { "grant_type": "client_credentials" } }]);
        assert!(matches!(
            decide(lines.clone(), FORM_POST, Body::NotRead),
            Decision::NeedsBody
        ));
        assert!(matches!(
            decide(lines.clone(), "GET /token HTTP/1.1", Body::NotRead),
            Decision::Pass
        ));
        // A line with no body field refuses on the head alone, before any body.
        let both = serde_json::json!([
            { "method": "POST", "json": { "a": "b" } },
            { "path": "/token" },
        ]);
        assert_eq!(refused(&decide(both, FORM_POST, Body::NotRead)), Some(None));
    }

    fn refusing_line(verdict: &Decision<'_>) -> Option<usize> {
        match verdict {
            Decision::Refuse { line, .. } => Some(*line),
            _ => None,
        }
    }

    #[test]
    fn a_refused_call_names_the_line_of_its_rule_that_refused_it() {
        let lines = serde_json::json!([
            { "method": "GET" },
            { "path": "/token" },
        ]);
        assert_eq!(
            refusing_line(&decide(lines, FORM_POST, Body::NotRead)),
            Some(1)
        );
    }

    #[test]
    fn a_refused_call_that_could_not_check_names_the_line_that_could_not() {
        let lines = serde_json::json!([
            { "method": "GET" },
            { "path": "/v1" },
            { "method": "POST", "json": { "a": "b" } },
        ]);
        assert_eq!(
            refusing_line(&decide(
                lines,
                FORM_POST,
                Body::Unreadable(UnreadBody::Compressed)
            )),
            Some(2)
        );
    }

    #[test]
    fn a_form_field_is_read_from_the_body_whatever_its_content_type() {
        let lines = serde_json::json!([{ "method": "POST", "form": { "grant_type": "client_credentials" } }]);
        let head = "POST /token HTTP/1.1\r\nContent-Type: application/json";
        let body = b"scope=a+b&grant_type=client%5Fcredentials";
        assert_eq!(
            refused(&decide(lines.clone(), head, Body::Read(body))),
            Some(None)
        );
        assert!(matches!(
            decide(lines.clone(), head, Body::Read(b"grant_type=refresh_token")),
            Decision::Pass
        ));
        assert!(matches!(
            decide(lines, head, Body::Read(b"")),
            Decision::Pass
        ));
        let spaced = serde_json::json!([{ "form": { "scope": "a b" } }]);
        assert!(refused(&decide(spaced, FORM_POST, Body::Read(b"scope=a+b"))).is_some());
        let plus = serde_json::json!([{ "form": { "scope": "a+b" } }]);
        assert!(refused(&decide(plus, FORM_POST, Body::Read(b"scope=a+b"))).is_some());
    }

    #[test]
    fn a_form_field_carried_twice_is_refused_when_either_value_matches() {
        let lines = serde_json::json!([{ "form": { "Action": "AssumeRole*" } }]);
        let body = b"Action=GetCallerIdentity&Action=AssumeRoleWithSAML";
        assert!(refused(&decide(lines, FORM_POST, Body::Read(body))).is_some());
    }

    #[test]
    fn a_body_that_is_not_text_is_not_a_form() {
        let lines = serde_json::json!([{ "form": { "a": "*" } }]);
        assert_eq!(
            refused(&decide(lines, FORM_POST, Body::Read(&[0xff, 0xfe]))),
            Some(Some(CouldNotCheck::Body(UnreadBody::NotFormat(
                BodyFormat::Form
            ))))
        );
    }

    #[test]
    fn a_json_member_matches_a_string_by_its_text_and_a_scalar_as_written() {
        let body: &[u8] =
            br#"{"type":"kubernetes.io/service-account-token","n":1.0,"ok":true,"none":null,"s":"ab"}"#;
        for (name, pattern, covers) in [
            ("type", "kubernetes.io/service-account-*", true),
            ("type", "Opaque", false),
            ("n", "1.0", true),
            ("n", "1", false),
            ("ok", "true", true),
            ("none", "null", true),
            ("s", "ab", true),
            ("missing", "*", false),
        ] {
            let lines = serde_json::json!([{ "json": { name: pattern } }]);
            assert_eq!(
                refused(&decide(lines, FORM_POST, Body::Read(body))).is_some(),
                covers,
                "{name}: {pattern}"
            );
        }
    }

    #[test]
    fn a_json_object_or_array_matches_only_a_star() {
        let body: &[u8] = br#"{"o":{"a":1},"l":[1]}"#;
        for (name, pattern, covers) in [
            ("o", "*", true),
            ("l", "*", true),
            ("o", "{*", false),
            ("l", "[1]", false),
        ] {
            let lines = serde_json::json!([{ "json": { name: pattern } }]);
            assert_eq!(
                refused(&decide(lines, FORM_POST, Body::Read(body))).is_some(),
                covers,
                "{name}: {pattern}"
            );
        }
    }

    #[test]
    fn a_json_member_written_twice_is_refused_when_either_value_matches() {
        let lines = serde_json::json!([{ "json": { "type": "secret" } }]);
        let body: &[u8] = br#"{"type":"secret","type":"harmless"}"#;
        assert!(refused(&decide(lines.clone(), FORM_POST, Body::Read(body))).is_some());
        let body: &[u8] = br#"{"type":"harmless","type":"secret"}"#;
        assert!(refused(&decide(lines, FORM_POST, Body::Read(body))).is_some());
    }

    #[test]
    fn a_body_that_is_json_but_no_object_carries_no_member_and_one_that_is_not_json_is_refused() {
        let lines = serde_json::json!([{ "json": { "type": "*" } }]);
        assert!(matches!(
            decide(lines.clone(), FORM_POST, Body::Read(br#"[{"type":"x"}]"#)),
            Decision::Pass
        ));
        for body in [&b"type=x"[..], br#"{"type":"x"} {}"#] {
            assert_eq!(
                refused(&decide(lines.clone(), FORM_POST, Body::Read(body))),
                Some(Some(CouldNotCheck::Body(UnreadBody::NotFormat(
                    BodyFormat::Json
                )))),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn a_graphql_line_matches_any_root_field_of_any_operation() {
        let lines = serde_json::json!([{ "path": "/graphql", "graphql": "mutation.*Token*" }]);
        let head = "POST /graphql HTTP/1.1";
        let batch: &[u8] = br#"[{"query":"{ viewer }"},{"query":"mutation { t: createToken }"}]"#;
        assert!(refused(&decide(lines.clone(), head, Body::Read(batch))).is_some());
        let read: &[u8] = br#"{"query":"{ viewer }"}"#;
        assert!(matches!(
            decide(lines.clone(), head, Body::Read(read)),
            Decision::Pass
        ));
        let document = "POST /graphql HTTP/1.1\r\ncontent-type: Application/GraphQL; charset=utf-8";
        assert!(
            refused(&decide(
                lines.clone(),
                document,
                Body::Read(b"mutation { createToken }")
            ))
            .is_some()
        );
        let get = "GET /graphql?query=mutation%7BcreateToken%7D HTTP/1.1";
        assert!(refused(&decide(lines.clone(), get, Body::Read(b""))).is_some());
        let hash: &[u8] = br#"{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"abc"}}}"#;
        assert_eq!(
            refused(&decide(lines, head, Body::Read(hash))),
            Some(Some(CouldNotCheck::Body(UnreadBody::NotFormat(
                BodyFormat::Graphql
            ))))
        );
    }

    #[test]
    fn ignore_case_folds_the_values_a_body_field_reads() {
        let lines = serde_json::json!([{ "json": { "type": "SECRET" }, "ignoreCase": true }]);
        assert!(
            refused(&decide(
                lines,
                FORM_POST,
                Body::Read(br#"{"type":"secret"}"#)
            ))
            .is_some()
        );
    }

    #[test]
    fn a_body_that_cannot_be_read_is_refused_with_its_reason_only_where_the_other_fields_match() {
        let lines = serde_json::json!([{ "method": "POST", "json": { "type": "*" } }]);
        for reason in [
            UnreadBody::TooLarge,
            UnreadBody::Compressed,
            UnreadBody::Stream,
        ] {
            assert_eq!(
                refused(&decide(lines.clone(), FORM_POST, Body::Unreadable(reason))),
                Some(Some(CouldNotCheck::Body(reason)))
            );
            assert!(matches!(
                decide(lines.clone(), "GET / HTTP/1.1", Body::Unreadable(reason)),
                Decision::Pass
            ));
        }
    }

    #[test]
    fn a_line_whose_readable_field_does_not_match_passes_whatever_another_could_not_read() {
        let lines = serde_json::json!([{ "form": { "a": "b" }, "graphql": "mutation.*" }]);
        assert!(matches!(
            decide(lines, FORM_POST, Body::Read(b"a=c")),
            Decision::Pass
        ));
    }

    #[test]
    fn a_line_that_matches_wins_over_one_that_could_not_check() {
        let lines = serde_json::json!([
            { "json": { "a": "*" } },
            { "form": { "a": "b" } },
        ]);
        assert_eq!(
            refused(&decide(lines, FORM_POST, Body::Read(b"a=b"))),
            Some(None)
        );
    }

    #[test]
    fn each_reason_a_line_could_not_check_has_its_words_and_its_code() {
        for (reason, words, code) in [
            (
                CouldNotCheck::Body(UnreadBody::TooLarge),
                "the body is over the limit",
                "body_too_large",
            ),
            (
                CouldNotCheck::Body(UnreadBody::Compressed),
                "the body is compressed",
                "body_compressed",
            ),
            (
                CouldNotCheck::Body(UnreadBody::NotFormat(BodyFormat::Json)),
                "the body is not JSON",
                "body_not_format",
            ),
            (
                CouldNotCheck::Body(UnreadBody::NotFormat(BodyFormat::Graphql)),
                "the body is not GraphQL",
                "body_not_format",
            ),
            (
                CouldNotCheck::Body(UnreadBody::NotFormat(BodyFormat::Form)),
                "the body is not a form",
                "body_not_format",
            ),
            (
                CouldNotCheck::Body(UnreadBody::Stream),
                "the body is a stream",
                "body_stream",
            ),
        ] {
            assert_eq!(reason.words(), words);
            assert_eq!(reason.code(), code);
        }
    }

    async fn read(
        head: &str,
        sent: &[u8],
    ) -> (Result<Result<Vec<u8>, UnreadBody>, String>, Vec<u8>) {
        let (mut proxy_side, mut client) = tokio::io::duplex(64 * 1024);
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        client.write_all(sent).await.unwrap();
        client.shutdown().await.unwrap();
        let result = read_body(&mut proxy_side, head).await;
        drop(proxy_side);
        let mut answered = Vec::new();
        client.read_to_end(&mut answered).await.unwrap();
        (result, answered)
    }

    #[tokio::test]
    async fn a_chunked_body_is_read_decoded_and_a_waiting_client_is_told_to_send() {
        let head = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue";
        let (body, answered) = read(head, b"3\r\na=b\r\n2\r\n&c\r\n0\r\n\r\n").await;
        assert_eq!(body, Ok(Ok(b"a=b&c".to_vec())));
        assert_eq!(answered, b"HTTP/1.1 100 Continue\r\n\r\n");
    }

    #[tokio::test]
    async fn a_body_a_refused_call_cannot_read_is_named_before_it_is_read() {
        let compressed = "POST / HTTP/1.1\r\nContent-Encoding: gzip\r\nContent-Length: 3";
        assert_eq!(
            read(compressed, b"abc").await.0,
            Ok(Err(UnreadBody::Compressed))
        );
        let identity = "POST / HTTP/1.1\r\nContent-Encoding: identity\r\nContent-Length: 3";
        assert_eq!(read(identity, b"abc").await.0, Ok(Ok(b"abc".to_vec())));
        let upgrade = "GET / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket";
        assert_eq!(read(upgrade, b"").await.0, Ok(Err(UnreadBody::Stream)));
        let large = format!(
            "POST / HTTP/1.1\r\nContent-Length: {}",
            crate::http_body::MAX_REFUSED_CALL_BODY_BYTES + 1
        );
        assert_eq!(read(&large, b"").await.0, Ok(Err(UnreadBody::TooLarge)));
        let none = "GET / HTTP/1.1\r\nHost: h";
        assert_eq!(read(none, b"").await.0, Ok(Ok(Vec::new())));
    }

    #[tokio::test]
    async fn a_body_cut_short_is_an_error_not_a_reason() {
        let short = "POST / HTTP/1.1\r\nContent-Length: 10";
        assert!(read(short, b"abc").await.0.is_err());
    }

    #[test]
    fn a_body_field_on_a_refused_call_holds_only_with_a_name() {
        let pattern = "api.example";
        for line in [
            r#"{"form": {"a": "b"}}"#,
            r#"{"json": {"a": "b"}}"#,
            r#"{"graphql": "mutation.*"}"#,
        ] {
            let line: HttpRule = serde_json::from_str(line).unwrap();
            assert!(check_line(&line, pattern).is_ok(), "{line:?}");
        }
        for line in [
            r#"{"form": {}}"#,
            r#"{"method": "POST", "json": {}}"#,
            r#"{"graphql": {"operationType": "mutation"}}"#,
            r#"{"path": "/mcp", "mcp": {"method": "tools/call"}}"#,
        ] {
            let line: HttpRule = serde_json::from_str(line).unwrap();
            assert!(check_line(&line, pattern).is_err(), "{line:?}");
        }
        for line in [
            r#"{"path": "/", "form": {"a": "b"}}"#,
            r#"{"path": "/", "json": {"a": "b"}}"#,
        ] {
            let line: HttpRule = serde_json::from_str(line).unwrap();
            assert!(
                check_not_refused_call_line(&line, pattern).is_err(),
                "{line:?}"
            );
        }
    }

    #[test]
    fn an_empty_body_holds_nothing_so_a_body_field_does_not_match() {
        for line in [
            serde_json::json!([{ "json": { "type": "*" } }]),
            serde_json::json!([{ "form": { "a": "*" } }]),
            serde_json::json!([{ "graphql": "*" }]),
        ] {
            for head in [FORM_POST, "GET /graphql HTTP/1.1"] {
                assert!(
                    matches!(decide(line.clone(), head, Body::Read(b"")), Decision::Pass),
                    "{line} {head}"
                );
            }
        }
    }

    #[test]
    fn a_get_that_names_a_persisted_query_alone_is_not_graphql() {
        let lines = serde_json::json!([{ "graphql": "*" }]);
        let head = "GET /graphql?extensions=%7B%22persistedQuery%22%3A%7B%22sha256Hash%22%3A%22abc%22%7D%7D HTTP/1.1";
        assert_eq!(
            refused(&decide(lines, head, Body::Read(b""))),
            Some(Some(CouldNotCheck::Body(UnreadBody::NotFormat(
                BodyFormat::Graphql
            ))))
        );
    }

    #[test]
    fn a_graphql_line_reads_the_query_parameter_of_any_method() {
        let lines = serde_json::json!([{ "path": "/graphql", "graphql": "mutation.createToken" }]);
        let post = "POST /graphql?query=mutation%7BcreateToken%7D HTTP/1.1";
        assert_eq!(
            refused(&decide(lines.clone(), post, Body::Read(b""))),
            Some(None)
        );
        let viewer: &[u8] = br#"{"query":"{ viewer }"}"#;
        assert_eq!(
            refused(&decide(lines.clone(), post, Body::Read(viewer))),
            Some(None)
        );
        let allowed = "POST /graphql?query=%7Bviewer%7D HTTP/1.1";
        assert!(matches!(
            decide(lines.clone(), allowed, Body::Read(viewer)),
            Decision::Pass
        ));
        let malformed = "POST /graphql?query=%zz HTTP/1.1";
        assert_eq!(
            refused(&decide(lines, malformed, Body::Read(viewer))),
            Some(Some(CouldNotCheck::Body(UnreadBody::NotFormat(
                BodyFormat::Graphql
            ))))
        );
    }

    #[tokio::test]
    async fn an_absent_body_is_empty_whatever_its_coding() {
        for (head, sent) in [
            ("GET /v1/items HTTP/1.1\r\nContent-Encoding: gzip", &b""[..]),
            (
                "POST / HTTP/1.1\r\nContent-Encoding: gzip\r\nContent-Length: 0",
                b"",
            ),
            (
                "POST / HTTP/1.1\r\nContent-Encoding: br\r\nTransfer-Encoding: chunked",
                b"0\r\n\r\n",
            ),
        ] {
            assert_eq!(read(head, sent).await.0, Ok(Ok(Vec::new())), "{head}");
        }
        let chunked = "POST / HTTP/1.1\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked";
        assert_eq!(
            read(chunked, b"2\r\nab\r\n0\r\n\r\n").await.0,
            Ok(Err(UnreadBody::Compressed))
        );
    }
}
