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

use crate::routing::{GraphqlRule, HttpRule, RouteRule, Scheme, Verdict, glob_matches};

/// Whether `rule` is a refused-calls route rather than one that decides its
/// destination.
pub(crate) fn is_refused_calls(rule: &RouteRule) -> bool {
    rule.verdict == Verdict::Deny && !rule.http_rules.is_empty()
}

/// Check one line of a refused-calls route whose `match` is `pattern`.
pub(crate) fn check_line(line: &HttpRule, pattern: &str) -> Result<(), String> {
    if line.graphql.is_some() || line.mcp.is_some() {
        return Err(format!(
            "a refused call on {pattern} sets graphql or mcp, which a refused call cannot read yet"
        ));
    }
    if line.method.is_none()
        && line.path.is_none()
        && line.headers.is_none()
        && line.query.is_none()
    {
        return Err(format!(
            "a refused call on {pattern} sets none of method, path, headers and query, so it would refuse every request"
        ));
    }
    for (field, map) in [("headers", &line.headers), ("query", &line.query)] {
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
    if line.headers.is_some() || line.query.is_some() || line.ignore_case {
        return Err(format!(
            "an HTTP rule on {pattern} sets headers, query or ignoreCase, which only a deny rule's refused calls read for now"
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
    method: &'a str,
    /// The request target in origin form, query included.
    target: &'a str,
    headers: Vec<(&'a str, &'a str)>,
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

    fn path(&self) -> &'a str {
        self.target.split(['?', '#']).next().unwrap_or_default()
    }

    fn query(&self) -> &'a str {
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

/// The first refused-calls route among `routes` whose destination covers
/// `host` (`host:port`) for `scheme` and one of whose lines covers `request`.
pub(crate) fn refusing_route<'r>(
    routes: &'r [RouteRule],
    host: &str,
    scheme: Scheme,
    request: &ReadRequest<'_>,
) -> Option<&'r RouteRule> {
    routes
        .iter()
        .filter(|rule| is_refused_calls(rule))
        .find(|rule| {
            crate::routing::rule_covers_target(rule, host, Some(scheme))
                && rule
                    .http_rules
                    .iter()
                    .any(|line| line_covers(line, request))
        })
}

/// Whether a refused-calls route among `routes` covers `host` (`host:port`),
/// for `scheme`, or for either scheme when it is `None`.
pub(crate) fn covers_destination(routes: &[RouteRule], host: &str, scheme: Option<Scheme>) -> bool {
    routes.iter().any(|rule| {
        is_refused_calls(rule) && crate::routing::rule_covers_target(rule, host, scheme)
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
fn value_matches(pattern: &str, value: &str, ignore_case: bool) -> bool {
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
fn path_segments(path: &str, decode_slashes: bool) -> Vec<String> {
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
fn normalize_escapes(text: &str) -> String {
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
fn query_params(query: &str) -> Vec<(String, String)> {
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
}
