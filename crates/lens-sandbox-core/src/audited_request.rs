//! What an audit event, a log line or a question to the developer keeps of a
//! request: its host, its method and its path.
//!
//! The part of the address after `?` or `#` is never kept, nor a name or a
//! password in front of the host. The one exception is the reason a GraphQL
//! `GET` is refused for, which names its root fields
//! ([`crate::graphql::check_request`]). In the path, [`REDACTED`] stands in
//! place of
//!
//! - a value the policy gave the sandbox: a credential the proxy injects, its
//!   placeholder, or the content of a secret file ([`KnownValues`]), also when it is
//!   percent-encoded, up to [`MAX_DECODE_PASSES`] times. A value that is a web
//!   address hides the path it names on its host;
//! - the secret part of an address in [`SECRET_ADDRESSES`].
//!
//! Any other path is kept whole. A value that only looks random may be an id
//! or a commit hash, which whoever reads the audit needs, so nothing is
//! guessed: a secret in a path that neither list knows is kept.
//!
//! Only the record changes. The rules judge the request as it was sent, and it
//! goes on as it was sent.

use std::collections::VecDeque;
use std::ops::Range;

use memchr::memmem;

/// What stands in place of a secret.
pub(crate) const REDACTED: &str = "REDACTED";

/// A service whose address carries a secret in its path.
struct SecretAddress {
    hosts: &'static [&'static str],
    /// The paths that carry one, segment by segment: `*` stands for any run of
    /// characters in a segment, and `{secret}` for the rest of the last one.
    paths: &'static [&'static str],
}

const SECRET_ADDRESSES: &[SecretAddress] = &[
    // https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks
    SecretAddress {
        hosts: &["hooks.slack.com", "hooks.slack-gov.com"],
        paths: &[
            "services/*/*/{secret}",
            "workflows/*/*/*/{secret}",
            "triggers/*/*/{secret}",
        ],
    },
    // https://docs.discord.com/developers/resources/webhook
    SecretAddress {
        hosts: &[
            "discord.com",
            "canary.discord.com",
            "ptb.discord.com",
            "discordapp.com",
            "canary.discordapp.com",
            "ptb.discordapp.com",
        ],
        paths: &["api/webhooks/*/{secret}", "api/v*/webhooks/*/{secret}"],
    },
    // https://core.telegram.org/bots/api#making-requests
    SecretAddress {
        hosts: &["api.telegram.org"],
        paths: &["bot*:{secret}", "file/bot*:{secret}"],
    },
];

/// The shortest value looked for in a path. A shorter one, such as `main` or
/// `admin`, is also an ordinary word of a path, and redacting it everywhere
/// would hide the path and protect nothing: eight characters is the least a
/// password should have (NIST SP 800-63B).
const MIN_VALUE_BYTES: usize = 8;

/// The longest value looked for. Servers take no request line of this length
/// (nginx and Apache stop at 8 KiB by default), so a longer value is a file and
/// not a key somebody puts in an address.
const MAX_VALUE_BYTES: usize = 8 * 1024;

/// The most values kept that the policy has since replaced, and their most
/// bytes: every request's path is searched for each of them.
const MAX_REPLACED_VALUES: usize = 256;
const MAX_REPLACED_BYTES: usize = 1024 * 1024;

/// How often a path is decoded to look for a value encoded more than once.
const MAX_DECODE_PASSES: usize = 8;

/// The values the policy gave the sandbox. It has no `Debug`, so no value is
/// ever printed.
#[derive(Default)]
pub(crate) struct KnownValues {
    credentials: Vec<Vec<u8>>,
    files: Vec<Vec<u8>>,
    /// Values the policy replaced, the latest first. A service may accept a
    /// rotated value for a while, and the workload may still hold it.
    replaced: VecDeque<Vec<u8>>,
}

impl KnownValues {
    /// Know the values of these credentials in place of the last ones.
    pub(crate) fn set_credentials(&mut self, credentials: &[crate::policy_schema::Credential]) {
        let values = distinct(credentials.iter().flat_map(credential_values));
        if values != self.credentials {
            let last = std::mem::replace(&mut self.credentials, values);
            self.replace(last);
        }
    }

    /// Know the content of each of these files that is a secret, in place of the
    /// last ones: one that is written so that only its owner may read it, as one
    /// with no mode is. Any other may hold a version or a name, which is also an
    /// ordinary word of a path.
    pub(crate) fn set_files(&mut self, files: &[crate::protocol::TempFile]) {
        let values = distinct(
            files
                .iter()
                .filter(|file| is_secret(file))
                .filter_map(file_content),
        );
        if values != self.files {
            let last = std::mem::replace(&mut self.files, values);
            self.replace(last);
        }
    }

    /// Keep the values of `last` that are current no longer.
    fn replace(&mut self, last: Vec<Vec<u8>>) {
        self.replaced.retain(|replaced| !last.contains(replaced));
        for value in last {
            if !self.credentials.contains(&value) && !self.files.contains(&value) {
                self.replaced.push_front(value);
            }
        }
        self.replaced.truncate(MAX_REPLACED_VALUES);
        let mut kept = 0;
        self.replaced.retain(|value| {
            kept += value.len();
            kept <= MAX_REPLACED_BYTES
        });
    }

    fn all(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.credentials
            .iter()
            .chain(&self.files)
            .chain(&self.replaced)
    }

    /// `text` with every known value in it redacted.
    pub(crate) fn redact(&self, text: &str) -> String {
        self.redact_path(&[], text, text.len())
    }

    /// The first `kept` bytes of `target`, sent to one of `hosts`, with its
    /// secrets redacted. They are looked for in all of it, as one may go on
    /// after a `?` and must not leave its start.
    fn redact_path(&self, hosts: &[String], target: &str, kept: usize) -> String {
        let mut secret = Marks::new(target.len());
        let addresses: Vec<&[u8]> = self
            .all()
            .filter_map(|value| path_on(hosts, value))
            .collect();
        for reading in readings(target) {
            for value in self.all() {
                for at in occurrences(value, &reading.bytes) {
                    secret.mark(reading.sent_as(at..at + value.len()));
                }
            }
            for path in &addresses {
                if reading.bytes.starts_with(path) {
                    // From after its first `/`, so that it stays a path.
                    secret.mark(reading.sent_as(1..path.len()));
                }
            }
            for found in marked_placeholders(&reading.bytes)
                .into_iter()
                .chain(well_known_secrets(hosts, &reading.bytes))
            {
                secret.mark(reading.sent_as(found));
            }
        }
        let secret = secret.bytes();
        let hidden_at = |at: usize, c: char| secret[at..at + c.len_utf8()].contains(&true);
        let mut out = String::with_capacity(kept);
        let mut rest = target[..kept].char_indices().peekable();
        while let Some((start, c)) = rest.next() {
            if !hidden_at(start, c) {
                out.push(c);
                continue;
            }
            let mut end = start + c.len_utf8();
            while let Some((at, c)) = rest.next_if(|&(at, c)| hidden_at(at, c)) {
                end = at + c.len_utf8();
            }
            out.push_str(&redacted(&target[start..end]));
        }
        out
    }

    /// Redact the known values in the texts of an event's `metadata` that may
    /// quote the request: its call names and the reason it was refused for.
    pub(crate) fn redact_metadata(
        &self,
        metadata: &mut serde_json::Map<String, serde_json::Value>,
    ) {
        let redact = |name: &mut serde_json::Value| {
            if let Some(redacted) = name.as_str().map(|name| self.redact(name)) {
                *name = redacted.into();
            }
        };
        for field in ["call", "reason"] {
            if let Some(text) = metadata.get_mut(field) {
                redact(text);
            }
        }
        if let Some(calls) = metadata
            .get_mut("calls")
            .and_then(serde_json::Value::as_array_mut)
        {
            calls.iter_mut().for_each(redact);
        }
    }

    /// The request `method` `target` to `host`, as a record keeps it. `target`
    /// is as the client sent it, in origin form or in absolute form.
    pub(crate) fn audited(&self, host: &str, method: &str, target: &str) -> AuditedRequest {
        let (origin, rest) = split_origin(target);
        let hosts = hosts_of(host, origin.as_deref());
        let kept = rest.find(['?', '#']).unwrap_or(rest.len());
        AuditedRequest {
            method: audited_method(method).to_string(),
            path: origin.unwrap_or_default() + &self.redact_path(&hosts, rest, kept),
        }
    }

    /// The same, with the path as the rules of an intercepted request judge it.
    /// It is searched before and after: normalizing takes a value apart that
    /// holds an encoded `/` or a `//`, and puts one together that was sent with
    /// more separators than it has.
    pub(crate) fn audited_normalized(
        &self,
        host: &str,
        method: &str,
        target: &str,
    ) -> AuditedRequest {
        let sent = self.audited(host, method, target);
        let path = crate::routing::normalize_path(&sent.path);
        let hosts = hosts_of(host, split_origin(target).0.as_deref());
        AuditedRequest {
            path: self.redact_path(&hosts, &path, path.len()),
            ..sent
        }
    }
}

/// What stands in place of `secret`: [`REDACTED`] in each path segment it has as
/// the rules read a path, so that a rule can be written for as many segments.
fn redacted(secret: &str) -> String {
    crate::routing::decode_path_separators(secret)
        .split('/')
        .map(|segment| match segment {
            "" | "." | ".." => segment,
            _ => REDACTED,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// A request as a record keeps it. Only [`KnownValues`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuditedRequest {
    method: String,
    path: String,
}

impl AuditedRequest {
    pub(crate) fn method(&self) -> &str {
        &self.method
    }

    pub(crate) fn path(&self) -> &str {
        &self.path
    }

    /// The same request with its path cut to `max` bytes.
    pub(crate) fn cut_to(mut self, max: usize) -> Self {
        self.path.truncate(self.path.floor_char_boundary(max));
        self
    }
}

/// `host:port` as a record keeps it, without a name and password in front.
pub(crate) fn audited_authority(authority: &str) -> String {
    // What ends an authority cannot be in one, so this names no host, and
    // which part of it is a secret cannot be told.
    if authority.contains(['/', '?', '#', '\\']) {
        return REDACTED.to_string();
    }
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host_port)| host_port);
    let host_end = host_port.find(']').map_or(0, |at| at + 1);
    match host_port[host_end..].split_once(':') {
        // What is no port is not the one that is dialled, and it may be a
        // password whose host was cut off.
        Some((name, port)) if !is_port(port) => host_port[..host_end + name.len()].to_string(),
        _ => host_port.to_string(),
    }
}

fn is_port(port: &str) -> bool {
    port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

/// A method is one word. Anything else is a request line read wrongly, and may
/// be the address.
fn audited_method(method: &str) -> &str {
    let is_token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    if method.bytes().all(is_token) {
        method
    } else {
        "UNKNOWN"
    }
}

fn hostname(authority: &str) -> String {
    crate::proxy::extract_hostname(&audited_authority(authority))
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// The names a request to `host` is known by: an absolute-form target names one
/// too, in its `origin`.
fn hosts_of(host: &str, origin: Option<&str>) -> Vec<String> {
    let named = origin
        .and_then(|origin| origin.split_once("://"))
        .map(|(_, authority)| hostname(authority));
    std::iter::once(hostname(host)).chain(named).collect()
}

/// The path of `value` when it is a web address on one of `hosts`: a request to
/// it holds the address in two parts, so the whole is found in neither.
fn path_on<'a>(hosts: &[String], value: &'a [u8]) -> Option<&'a [u8]> {
    let value = std::str::from_utf8(value).ok()?;
    let (origin, rest) = split_origin(value);
    let (_, authority) = origin.as_deref()?.split_once("://")?;
    let path = &rest[..rest.find(['?', '#']).unwrap_or(rest.len())];
    (path.len() > 1 && hosts.contains(&hostname(authority))).then_some(path.as_bytes())
}

/// Where `text` holds `value`, also where two of them overlap.
fn occurrences<'a>(value: &'a [u8], text: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    let finder = memmem::Finder::new(value);
    let mut from = 0;
    std::iter::from_fn(move || {
        let at = from + finder.find(text.get(from..)?)?;
        from = at + 1;
        Some(at)
    })
}

/// The bytes of a target that are secret, marked range by range. Marking costs
/// the same however long the range is and however many overlap.
struct Marks(Vec<i64>);

impl Marks {
    fn new(len: usize) -> Self {
        Self(vec![0; len + 1])
    }

    fn mark(&mut self, range: Range<usize>) {
        self.0[range.start] += 1;
        self.0[range.end] -= 1;
    }

    fn bytes(self) -> Vec<bool> {
        self.0
            .into_iter()
            .scan(0, |open, change| {
                *open += change;
                Some(*open > 0)
            })
            .collect()
    }
}

/// An absolute-form target's `scheme://host:port`, as a record keeps it, and
/// the rest of it, from its path on. A target in origin form is all path.
fn split_origin(target: &str) -> (Option<String>, &str) {
    let Some((scheme, rest)) = target
        .split_once("://")
        .filter(|(scheme, _)| !scheme.contains(['/', '\\', '?', '#']))
    else {
        return (None, target);
    };
    let (authority, path) = rest.split_at(rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len()));
    (
        Some(format!("{scheme}://{}", audited_authority(authority))),
        path,
    )
}

/// A path, decoded some number of times.
struct Reading {
    bytes: Vec<u8>,
    /// Where in the path as sent each byte comes from.
    sources: Vec<Range<usize>>,
}

impl Reading {
    /// Where in the path as sent the bytes at `range` come from; it is not empty.
    fn sent_as(&self, range: Range<usize>) -> Range<usize> {
        self.sources[range.start].start..self.sources[range.end - 1].end
    }
}

/// The path as sent, then decoded again and again until nothing is encoded.
fn readings(path: &str) -> Vec<Reading> {
    let mut readings = vec![Reading {
        bytes: path.as_bytes().to_vec(),
        sources: (0..path.len()).map(|at| at..at + 1).collect(),
    }];
    for pass in 0..MAX_DECODE_PASSES {
        match decoded_once(&readings[pass]) {
            Some(decoded) => readings.push(decoded),
            None => break,
        }
    }
    readings
}

/// `reading` with every escape in it decoded, or `None` when it has none. A
/// `%` that starts no escape stays, so a value encoded in part is found too.
fn decoded_once(reading: &Reading) -> Option<Reading> {
    let bytes = &reading.bytes;
    let hex = |at: usize| Some((*bytes.get(at)? as char).to_digit(16)? as u8);
    let mut decoded = Reading {
        bytes: Vec::with_capacity(bytes.len()),
        sources: Vec::with_capacity(bytes.len()),
    };
    let mut at = 0;
    while at < bytes.len() {
        let escaped = (bytes[at] == b'%')
            .then(|| Some(hex(at + 1)? * 16 + hex(at + 2)?))
            .flatten();
        let end = if escaped.is_some() { at + 3 } else { at + 1 };
        decoded.bytes.push(escaped.unwrap_or(bytes[at]));
        decoded.sources.push(reading.sent_as(at..end));
        at = end;
    }
    (decoded.bytes.len() < bytes.len()).then_some(decoded)
}

/// Every `__lens_cred:<id>__` in `path`: a placeholder by its shape, also when
/// no current policy grants it. One that does not end hides the rest.
fn marked_placeholders(path: &[u8]) -> Vec<Range<usize>> {
    const OPEN: &[u8] = b"__lens_cred:";
    let find = |needle: &[u8], from: usize| {
        path[from..]
            .windows(needle.len())
            .position(|window| window == needle)
            .map(|at| from + at)
    };
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(start) = find(OPEN, from) {
        from = find(b"__", start + OPEN.len()).map_or(path.len(), |at| at + 2);
        found.push(start..from);
    }
    found
}

/// The secret parts of `path` when one of `hosts` is in [`SECRET_ADDRESSES`].
/// Each segment is judged as it is reached, so a `..` after a secret does not
/// keep it.
fn well_known_secrets(hosts: &[String], path: &[u8]) -> Vec<Range<usize>> {
    let shapes: Vec<Vec<&str>> = SECRET_ADDRESSES
        .iter()
        .filter(|address| hosts.iter().any(|host| address.hosts.contains(&&**host)))
        .flat_map(|address| address.paths)
        .map(|shape| shape.split('/').collect())
        .collect();
    let mut found = Vec::new();
    if shapes.is_empty() {
        return found;
    }
    let mut segments: Vec<&[u8]> = Vec::new();
    let mut start = 0;
    for segment in path.split(|b| matches!(b, b'/' | b'\\')) {
        let end = start + segment.len();
        match segment {
            b"" | b"." => {}
            b".." => {
                segments.pop();
            }
            segment => {
                segments.push(segment);
                found.extend(
                    shapes
                        .iter()
                        .filter_map(|shape| secret_start(shape, &segments))
                        .map(|at| start + at..end),
                );
            }
        }
        start = end + 1;
    }
    found
}

/// Where the secret starts in the last of `segments`, when they have `shape`.
fn secret_start(shape: &[&str], segments: &[&[u8]]) -> Option<usize> {
    let (secret, above) = shape.split_last()?;
    let (last, segments) = segments.split_last()?;
    let above_matches = above.len() == segments.len()
        && above
            .iter()
            .zip(segments)
            .all(|(shape, segment)| match shape.split_once('*') {
                Some(_) => glob_end(shape, segment).is_some(),
                None => segment.eq_ignore_ascii_case(shape.as_bytes()),
            });
    if !above_matches {
        return None;
    }
    glob_end(secret.strip_suffix("{secret}")?, last).filter(|at| *at < last.len())
}

/// Where the shortest start of `segment` that matches `glob` ends: a `glob` is
/// text, or text with one `*` in it.
fn glob_end(glob: &str, segment: &[u8]) -> Option<usize> {
    let (head, tail) = glob.split_once('*').unwrap_or((glob, ""));
    let starts = |text: &[u8], with: &str| {
        text.get(..with.len())
            .is_some_and(|text| text.eq_ignore_ascii_case(with.as_bytes()))
    };
    if !starts(segment, head) {
        return None;
    }
    (head.len()..=segment.len())
        .find(|at| starts(&segment[*at..], tail))
        .map(|at| at + tail.len())
}

/// The values of `credential` a request could carry.
fn credential_values(credential: &crate::policy_schema::Credential) -> Vec<Vec<u8>> {
    use crate::policy_schema::CredentialInjection;
    let mut values: Vec<Vec<u8>> = credential.placeholder.iter().map(as_bytes).collect();
    for injection in &credential.injections {
        match injection {
            CredentialInjection::Header {
                value, body_value, ..
            } => {
                values.extend(header_values(value));
                values.extend(body_value.iter().map(as_bytes));
            }
            CredentialInjection::UriPlaceholder { value, .. } => values.push(as_bytes(value)),
            CredentialInjection::AwsSigv4 {
                access_key_id,
                secret_access_key,
                session_token,
                ..
            } => {
                values.push(as_bytes(access_key_id));
                values.push(as_bytes(secret_access_key));
                values.push(as_bytes(session_token));
            }
            CredentialInjection::OauthTokenAnswer { access_token, .. } => {
                values.push(as_bytes(access_token));
            }
            CredentialInjection::OauthRefreshAnswer {
                refresh_token,
                access_token,
                ..
            } => {
                values.push(as_bytes(refresh_token));
                values.push(as_bytes(access_token));
            }
        }
    }
    values
}

/// A header's value, what follows its scheme (`Bearer`), and the password of a
/// `Basic` one.
fn header_values(value: &str) -> Vec<Vec<u8>> {
    use base64::Engine as _;
    let mut values = vec![as_bytes(value)];
    if let Some((scheme, rest)) = value.trim().split_once(' ') {
        values.push(as_bytes(rest));
        if scheme.eq_ignore_ascii_case("basic")
            && let Ok(pair) = base64::engine::general_purpose::STANDARD.decode(rest.trim())
            && let Some(colon) = pair.iter().position(|b| *b == b':')
        {
            values.push(pair[colon + 1..].to_vec());
        }
    }
    values
}

fn is_secret(file: &crate::protocol::TempFile) -> bool {
    const OTHERS_READ: u32 = 0o044;
    file.mode.unwrap_or(crate::temp_files::DEFAULT_FILE_MODE) & OTHERS_READ == 0
}

fn file_content(file: &crate::protocol::TempFile) -> Option<Vec<u8>> {
    use base64::Engine as _;
    match (&file.content, &file.content_b64) {
        (Some(content), _) => Some(as_bytes(content)),
        (None, Some(content)) => base64::engine::general_purpose::STANDARD
            .decode(content)
            .ok(),
        (None, None) => None,
    }
}

fn as_bytes(value: impl AsRef<str>) -> Vec<u8> {
    value.as_ref().as_bytes().to_vec()
}

/// The values worth looking for, each once, without the whitespace around it.
/// One the policy gives already encoded for an address is looked for decoded,
/// and one that is not UTF-8 as the lossy read of a request head shows it.
fn distinct(values: impl Iterator<Item = Vec<u8>>) -> Vec<Vec<u8>> {
    let mut distinct: Vec<Vec<u8>> = values
        .map(|value| value.trim_ascii().to_vec())
        .filter(|value| value.len() <= MAX_VALUE_BYTES)
        .flat_map(|value| {
            let decoded = std::str::from_utf8(&value)
                .ok()
                .and_then(|value| readings(value).pop())
                .map(|reading| reading.bytes);
            let lossy = String::from_utf8_lossy(&value).into_owned().into_bytes();
            [value, lossy].into_iter().chain(decoded)
        })
        .filter(|value| value.len() >= MIN_VALUE_BYTES)
        .collect();
    distinct.sort_unstable();
    distinct.dedup();
    distinct
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::TempFile;

    fn secret_file(path: &str, content: impl Into<String>) -> TempFile {
        TempFile {
            mode: Some(0o400),
            ..TempFile::text(path, content)
        }
    }

    fn knowing(values: &[&str]) -> KnownValues {
        let mut known = KnownValues::default();
        let files: Vec<TempFile> = values
            .iter()
            .map(|value| secret_file("/run/secrets/some-secret", *value))
            .collect();
        known.set_files(&files);
        known
    }

    fn path(known: &KnownValues, host: &str, target: &str) -> String {
        known.audited(host, "GET", target).path().to_string()
    }

    fn paths(host: &str, targets: &[&str]) -> Vec<String> {
        let known = KnownValues::default();
        targets
            .iter()
            .map(|target| path(&known, host, target))
            .collect()
    }

    #[test]
    fn a_target_keeps_its_path_and_neither_its_query_nor_its_fragment() {
        assert_eq!(
            paths(
                "api.example.test:443",
                &[
                    "/v1/x?api_key=some-secret",
                    "/v1/x#access_token=some-secret",
                    "/v1/x#a?b",
                    "/v1/x?a#b",
                    "/?q",
                    "?q",
                    "/v1/x",
                    "*",
                    "",
                ]
            ),
            [
                "/v1/x", "/v1/x", "/v1/x", "/v1/x", "/", "", "/v1/x", "*", ""
            ]
        );
    }

    #[test]
    fn a_path_nobody_knows_a_secret_in_is_kept_as_it_was_sent() {
        for kept in [
            "/repos/acme/app/commits/6deb8abd4f9a7a8c3730536e3ef5eb271d41aaae",
            "/v1/users/01890a5d-ac96-774b-bcce-b302099a8057",
            "/a//b/./c%20d/%C3%A9/é/%zz/%",
            "/services/T0001/B0001/some-secret",
            "/bot123456:some-secret/getMe",
        ] {
            let known = knowing(&["another-value"]);
            assert_eq!(path(&known, "api.example.test", kept), kept);
        }
    }

    #[test]
    fn a_name_and_password_in_front_of_a_host_are_not_kept() {
        for (sent, kept) in [
            ("api.example.test", "api.example.test"),
            ("api.example.test:8080", "api.example.test:8080"),
            ("some-user@api.example.test:80", "api.example.test:80"),
            ("some-user:some-secret@api.example.test", "api.example.test"),
            ("a@b:some-secret@api.example.test", "api.example.test"),
            ("some-user:some-secret@[2001:db8::1]:80", "[2001:db8::1]:80"),
            ("[2001:db8::1]", "[2001:db8::1]"),
            ("some-user:some-secret", "some-user"),
            ("api.example.test:99999", "api.example.test"),
            ("api.example.test:+80", "api.example.test"),
            ("api.example.test:", "api.example.test"),
            ("some-user:some#secret@api.example.test", REDACTED),
            ("api.example.test#token=some-secret:80", REDACTED),
        ] {
            assert_eq!(audited_authority(sent), kept, "{sent}");
        }
        assert_eq!(
            paths(
                "api.example.test",
                &[
                    "https://some-user:some-secret@api.example.test/v1/x?q",
                    "https://some-user:some-secret@api.example.test",
                    "/r/https://some-user:kept@api.example.test/v1/x",
                ]
            ),
            [
                "https://api.example.test/v1/x",
                "https://api.example.test",
                "/r/https://some-user:kept@api.example.test/v1/x",
            ]
        );
    }

    #[test]
    fn a_request_line_read_wrongly_does_not_put_its_address_in_the_method() {
        let known = KnownValues::default();
        let method = |method| known.audited("h", method, "/").method().to_string();
        assert_eq!(method("GET"), "GET");
        assert_eq!(method("M-SEARCH"), "M-SEARCH");
        assert_eq!(method("https://h/x?api_key=some-secret"), "UNKNOWN");
    }

    #[test]
    fn a_known_value_is_redacted_however_the_path_encodes_it() {
        let known = knowing(&["some/secret+value"]);
        for target in [
            "/a/some/secret+value/b",
            "/a/some%2Fsecret%2Bvalue/b",
            "/a/some%2fsecret%2bvalue/b",
            "/a/some/%73ecret+value/b",
            "/a/some%252Fsecret%252Bvalue/b",
            "/a/%25%37%33ome/secret+value/b",
            "/a/some/secret+value%2Fb",
        ] {
            let kept = path(&known, "api.example.test", target);
            assert!(kept.starts_with("/a/REDACTED"), "{target}: {kept}");
            assert!(kept.ends_with('b'), "{target}: {kept}");
            assert!(!kept.contains("ecret"), "{target}: {kept}");
        }
        assert_eq!(
            path(&known, "h", "/x-some/secret+value-y/z/some/secret+value"),
            "/x-REDACTED/REDACTED-y/z/REDACTED/REDACTED"
        );
        assert_eq!(
            path(&known, "h", "/Some/Secret+Value"),
            "/Some/Secret+Value",
            "a value is told apart by its case"
        );
    }

    #[test]
    fn a_value_the_policy_encoded_for_an_address_is_redacted_decoded_too() {
        let known = knowing(&["some%2Fsecret"]);
        assert_eq!(
            path(&known, "h", "/a/some%2Fsecret"),
            "/a/REDACTED/REDACTED"
        );
        assert_eq!(path(&known, "h", "/a/some/secret"), "/a/REDACTED/REDACTED");
    }

    #[test]
    fn a_redacted_path_keeps_as_many_segments_as_were_sent() {
        let known = knowing(&[
            "/some/secret+value/",
            "https://hooks.slack.com/services/T/B/x",
        ]);
        assert_eq!(
            path(&known, "h", "/a/some/secret+value/b"),
            "/a/REDACTED/REDACTED/b"
        );
        assert_eq!(
            path(&known, "hooks.slack.com", "/services/T/B/x"),
            "/REDACTED/REDACTED/REDACTED/REDACTED"
        );
    }

    #[test]
    fn overlapping_values_leave_no_part_of_either() {
        let known = knowing(&["some-secret", "some-secret-longer", "secret-longer-still"]);
        assert_eq!(path(&known, "h", "/some-secret-longer/x"), "/REDACTED/x");
        assert_eq!(
            path(&known, "h", "/some-secret-longer-still/x"),
            "/REDACTED/x"
        );
        assert_eq!(path(&known, "h", "/some-secretsome-secret"), "/REDACTED");
    }

    #[test]
    fn a_value_too_short_to_be_a_secret_redacts_nothing() {
        let known = knowing(&["", "  \n", "main", "seven-7", "eight--8"]);
        assert_eq!(
            path(&known, "h", "/main/seven-7/eight--8"),
            "/main/seven-7/REDACTED"
        );
    }

    #[test]
    fn a_file_that_others_may_read_is_no_secret() {
        for mode in [Some(0o644), Some(0o440), Some(0o604)] {
            let mut known = KnownValues::default();
            known.set_files(&[TempFile {
                mode,
                ..TempFile::text("~/.nvmrc", "v20.11.0\n")
            }]);
            assert_eq!(
                path(&known, "nodejs.org", "/dist/v20.11.0/node-v20.11.0.tar.xz"),
                "/dist/v20.11.0/node-v20.11.0.tar.xz",
                "{mode:?}"
            );
        }
    }

    #[test]
    fn a_file_written_so_that_only_its_owner_reads_it_is_a_secret() {
        for mode in [None, Some(0o600), Some(0o400), Some(0o610), Some(0o622)] {
            let mut known = KnownValues::default();
            known.set_files(&[TempFile {
                mode,
                ..TempFile::text("/run/secrets/api-key", "some-secret-value")
            }]);
            assert_eq!(
                path(&known, "h", "/v1/some-secret-value/items"),
                "/v1/REDACTED/items",
                "{mode:?}"
            );
        }
    }

    #[test]
    fn a_value_too_long_for_a_request_is_not_looked_for() {
        let mut known = KnownValues::default();
        known.set_files(&[secret_file("/etc/some-ca", "x".repeat(MAX_VALUE_BYTES + 1))]);
        assert!(known.files.is_empty());
    }

    #[test]
    fn a_value_that_is_not_text_is_redacted() {
        let mut known = KnownValues::default();
        known.set_files(&[TempFile {
            mode: Some(0o600),
            ..TempFile::bytes("/run/secrets/k", b"\xffsome\x00key\xfe")
        }]);
        assert_eq!(path(&known, "h", "/a/%FFsome%00key%FE/b"), "/a/REDACTED/b");
        let read_lossily = String::from_utf8_lossy(b"/a/\xffsome\x00key\xfe/b");
        assert_eq!(path(&known, "h", &read_lossily), "/a/REDACTED/b");
    }

    fn credential(injection: serde_json::Value) -> crate::policy_schema::Credential {
        serde_json::from_value(serde_json::json!({
            "id": "some-credential",
            "placeholder": "some-placeholder",
            "injections": [injection],
        }))
        .unwrap()
    }

    #[test]
    fn every_value_a_credential_holds_is_redacted() {
        for (injection, values) in [
            (
                serde_json::json!({ "injectionType": "header", "domain": "h", "header": "Authorization",
                    "value": "Bearer some-token", "bodyField": "k", "bodyValue": "some-body-token" }),
                vec!["some-token", "some-body-token", "Bearer%20some-token"],
            ),
            (
                serde_json::json!({ "injectionType": "header", "domain": "h", "header": "Authorization",
                    "value": "Basic c29tZS11c2VyOnNvbWUtcGFzc3dvcmQ=" }),
                vec!["some-password", "c29tZS11c2VyOnNvbWUtcGFzc3dvcmQ="],
            ),
            (
                serde_json::json!({ "injectionType": "uriPlaceholder", "domain": "h", "value": "some-uri-value" }),
                vec!["some-uri-value"],
            ),
            (
                serde_json::json!({ "injectionType": "awsSigv4", "domain": "h", "accessKeyId": "some-key-id",
                    "secretAccessKey": "some-secret-key", "sessionToken": "some-session", "region": "r", "service": "s" }),
                vec!["some-key-id", "some-secret-key", "some-session"],
            ),
            (
                serde_json::json!({ "injectionType": "oauthTokenAnswer", "domain": "h", "path": "/t",
                    "clientId": "c", "scope": "s", "accessToken": "some-access-token", "expiresIn": 1 }),
                vec!["some-access-token"],
            ),
            (
                serde_json::json!({ "injectionType": "oauthRefreshAnswer", "domain": "h", "path": "/t",
                    "refreshToken": "some-refresh-token", "accessToken": "some-access-token", "expiresIn": 1 }),
                vec!["some-refresh-token", "some-access-token"],
            ),
        ] {
            let mut known = KnownValues::default();
            known.set_credentials(&[credential(injection)]);
            for value in values.into_iter().chain(["some-placeholder"]) {
                assert_eq!(
                    path(&known, "h", &format!("/a/{value}/b")),
                    "/a/REDACTED/b",
                    "{value}"
                );
            }
        }
    }

    #[test]
    fn a_replaced_value_stays_known_until_newer_ones_take_its_room() {
        let mut known = knowing(&["first-secret"]);
        known.set_files(&[secret_file("/k", "second-secret")]);
        known.set_credentials(&[]);
        known.set_files(&[secret_file("/k", "second-secret")]);
        assert_eq!(
            path(&known, "h", "/first-secret/second-secret"),
            "/REDACTED/REDACTED"
        );
        assert_eq!(known.replaced.len(), 1);
        for filler in 0..MAX_REPLACED_BYTES / MAX_VALUE_BYTES + 2 {
            let value = format!("{filler}-{}", "x".repeat(MAX_VALUE_BYTES - 8));
            known.set_files(&[secret_file("/k", value)]);
        }
        assert_eq!(path(&known, "h", "/first-secret"), "/first-secret");
        let kept: usize = known.replaced.iter().map(Vec::len).sum();
        assert!(kept <= MAX_REPLACED_BYTES, "{kept}");
    }

    #[test]
    fn a_placeholder_no_policy_grants_is_redacted_by_its_shape() {
        assert_eq!(
            paths(
                "h",
                &[
                    "/bot/__lens_cred:some-credential__/send",
                    "/bot/__lens_cred%3Asome-credential__/send",
                    "/bot/__lens_cred:some-credential",
                    "/a__lens_cred:x__b__lens_cred:y__c",
                ]
            ),
            [
                "/bot/REDACTED/send",
                "/bot/REDACTED/send",
                "/bot/REDACTED",
                "/aREDACTEDbREDACTEDc",
            ]
        );
    }

    #[test]
    fn the_secret_of_a_well_known_address_is_redacted_and_the_rest_is_kept() {
        for (host, sent, kept) in [
            (
                "hooks.slack.com:443",
                "/services/T01/B01/some-secret",
                "/services/T01/B01/REDACTED",
            ),
            (
                "hooks.slack.com",
                "/workflows/T01/A01/123/some-secret",
                "/workflows/T01/A01/123/REDACTED",
            ),
            (
                "hooks.slack.com",
                "/triggers/T01/123/some-secret",
                "/triggers/T01/123/REDACTED",
            ),
            (
                "hooks.slack-gov.com",
                "/services/T01/B01/some-secret",
                "/services/T01/B01/REDACTED",
            ),
            (
                "discord.com",
                "/api/webhooks/123/some-secret/messages/456",
                "/api/webhooks/123/REDACTED/messages/456",
            ),
            (
                "ptb.discord.com",
                "/api/v10/webhooks/123/some-secret",
                "/api/v10/webhooks/123/REDACTED",
            ),
            (
                "discordapp.com",
                "/api/webhooks/123/some-secret/slack",
                "/api/webhooks/123/REDACTED/slack",
            ),
            (
                "api.telegram.org",
                "/bot123:some:secret/sendMessage",
                "/bot123:REDACTED/sendMessage",
            ),
            (
                "api.telegram.org",
                "/file/bot123:some-secret/photos/1.jpg",
                "/file/bot123:REDACTED/photos/1.jpg",
            ),
            (
                "api.telegram.org",
                "/bot123%3Asome-secret/getMe",
                "/bot123%3AREDACTED/getMe",
            ),
        ] {
            assert_eq!(
                path(&KnownValues::default(), host, sent),
                kept,
                "{host}{sent}"
            );
        }
    }

    #[test]
    fn a_well_known_address_is_told_however_it_is_written() {
        for (host, sent) in [
            ("HOOKS.Slack.com.:443", "/services/T/B/some-secret"),
            ("hooks.slack.com", "//services//T/./B/some-secret"),
            ("hooks.slack.com", "/%73ervices/T/B/some-secret"),
            ("hooks.slack.com", "/services%2FT%2FB%2Fsome-secret"),
            ("hooks.slack.com", "/services%252FT/B/some-secret"),
            ("hooks.slack.com", "\\services\\T\\B\\some-secret"),
            ("hooks.slack.com", "/SERVICES/T/B/some-secret"),
            ("hooks.slack.com", "/services/T/B/some-secret/.."),
            ("hooks.slack.com", "/x/../services/T/B/some-secret/.."),
            ("hooks.slack.com", "/services/T/B/%73ome-secret;a=b"),
            (
                "192.0.2.1",
                "https://hooks.slack.com/services/T/B/some-secret",
            ),
            (
                "hooks.slack.com",
                "https://some-user@other.example/services/T/B/some-secret",
            ),
        ] {
            let kept = path(&KnownValues::default(), host, sent);
            assert!(kept.contains(REDACTED), "{host} {sent}: {kept}");
            assert!(!kept.contains("ome-secret"), "{host} {sent}: {kept}");
        }
    }

    #[test]
    fn a_secret_with_a_separator_is_redacted_however_normalizing_changes_it() {
        let known = knowing(&["some//secret", "other/secret"]);
        for sent in [
            "/a/./some%2F%2Fsecret/",
            "/a/other%2F%2Fsecret",
            "/a/other/./secret",
            "/a/other//secret",
            "/a/other\\secret",
            "/a/other/x/../secret",
        ] {
            let kept = known.audited_normalized("h", "GET", sent);
            assert_eq!(kept.path(), "/a/REDACTED/REDACTED", "{sent}");
            assert_eq!(
                crate::routing::normalize_path(sent).split('/').count(),
                4,
                "{sent}"
            );
        }
    }

    #[test]
    fn a_value_that_goes_on_after_the_path_leaves_none_of_its_start() {
        let known = knowing(&["some-secret?rest", "other-secret#rest"]);
        assert_eq!(path(&known, "h", "/x/some-secret?rest&a=b"), "/x/REDACTED");
        assert_eq!(path(&known, "h", "/x/other-secret#rest"), "/x/REDACTED");
    }

    #[test]
    fn a_value_that_is_a_web_address_hides_its_path_on_its_own_host_only() {
        let known = knowing(&[
            "https://Hooks.example.test:443/in/some-secret?a=b",
            "https://plain.example.test/",
        ]);
        for (host, sent, kept) in [
            (
                "hooks.example.test:443",
                "/in/some-secret?a=b",
                "/REDACTED/REDACTED",
            ),
            (
                "hooks.example.test",
                "/in/%73ome-secret/x",
                "/REDACTED/REDACTED/x",
            ),
            ("hooks.example.test", "/in/other", "/in/other"),
            ("api.example.test", "/in/some-secret", "/in/some-secret"),
            ("plain.example.test", "/in/x", "/in/x"),
        ] {
            assert_eq!(path(&known, host, sent), kept, "{host}{sent}");
        }
    }

    #[test]
    fn only_the_latest_replaced_values_are_kept_and_a_long_run_of_one_byte_is_redacted() {
        let mut known = KnownValues::default();
        for round in 0..MAX_REPLACED_VALUES + 44 {
            known.set_files(&[secret_file("/k", format!("some-secret-{round}"))]);
        }
        assert_eq!(known.replaced.len(), MAX_REPLACED_VALUES);
        known.set_files(&[secret_file("/k", "a".repeat(MAX_VALUE_BYTES / 2))]);
        let encoded = format!("/%{}41{}", "25".repeat(9), "a".repeat(MAX_VALUE_BYTES));
        assert!(path(&known, "h", &encoded).ends_with(REDACTED));
    }

    #[test]
    fn a_known_value_in_a_call_name_or_a_reason_is_redacted() {
        let known = knowing(&["some-secret"]);
        let mut metadata = serde_json::json!({
            "reason": "no rule permits query some-secret",
            "call": "svc:some-secret",
            "calls": ["svc:some-secret", "svc:other"],
        });
        known.redact_metadata(metadata.as_object_mut().unwrap());
        assert_eq!(
            metadata,
            serde_json::json!({
                "reason": "no rule permits query REDACTED",
                "call": "svc:REDACTED",
                "calls": ["svc:REDACTED", "svc:other"],
            })
        );
    }
}
