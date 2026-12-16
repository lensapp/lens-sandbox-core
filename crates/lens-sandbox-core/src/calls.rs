//! A classifier's call names: what a request calls, named as the service names
//! it (`sts:AssumeRole`), so a line's `call` field can refuse or allow it by
//! name and every record can show it.
//!
//! The steps of the one classifier that covers a destination each name the
//! requests their `when` matches, so a request may carry several names. A name
//! is read from the request as the workload sent it, before any injection, so
//! it never holds a real credential. A step that would make a name over
//! [`MAX_CALL_NAME_BYTES`] or with another character, a body a step needs
//! that cannot be read, or two classifiers covering one destination make the
//! call unknown: it never falls through to another step or to no name, because
//! the workload would then choose what its call is named.

use std::collections::{BTreeMap, HashSet};

use crate::policy_schema::{CallClassifier, CallStep, GraphqlRule, HttpRule};
use crate::refused_call::{Body, CouldNotCheck, ReadRequest};
use crate::refused_call::{BodyFormat, JsonMember, UnreadBody};
use crate::routing::RouteMatcher;

/// Longest call name.
pub(crate) const MAX_CALL_NAME_BYTES: usize = 128;

/// Most names one request may carry; more make its call unknown.
pub(crate) const MAX_CALL_NAMES: usize = 64;

/// What a request calls, as the classifiers name it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum Call {
    /// No classifier covers the destination, or no step names the request.
    #[default]
    Unnamed,
    /// The names, in step order, each once.
    Named(Vec<String>),
    /// A step could not name it, for this reason.
    Unknown(CouldNotCheck),
    /// A step whose head fields match reads the body, not read yet.
    NeedsBody,
}

impl Call {
    /// Every name, none unless the call is named.
    pub(crate) fn names(&self) -> &[String] {
        match self {
            Self::Named(names) => names,
            _ => &[],
        }
    }

    /// The name a record shows when no refused call matched one.
    pub(crate) fn first(&self) -> Option<&str> {
        self.names().first().map(String::as_str)
    }

    /// Whether an `allow` or `ask` line's `call` pattern covers this call:
    /// it is named, and every name matches.
    pub(crate) fn all_match(&self, pattern: &str) -> bool {
        match self {
            Self::Named(names) => names
                .iter()
                .all(|name| crate::routing::glob_matches(pattern, name)),
            _ => false,
        }
    }

    /// Put this call in the audit `metadata` of a request no refused call
    /// refused: `call`, the first name, and `calls`, every name; or
    /// `call_unknown`, the code of why it is unknown.
    pub(crate) fn record(&self, metadata: &mut serde_json::Map<String, serde_json::Value>) {
        match self {
            Self::Named(names) => {
                if let Some(first) = names.first() {
                    metadata.insert("call".into(), first.as_str().into());
                }
                metadata.insert("calls".into(), names.clone().into());
            }
            Self::Unknown(reason) => {
                metadata.insert("call_unknown".into(), reason.code().into());
            }
            Self::Unnamed | Self::NeedsBody => {}
        }
    }

    /// Whether this call is unresolved because a step needs a body not read.
    pub(crate) fn needs_body(&self) -> bool {
        matches!(self, Self::NeedsBody)
    }
}

/// Whether `name` is a call name: letters, digits, `-`, `_`, `.`, `:` and
/// `/`, 1 to [`MAX_CALL_NAME_BYTES`] bytes.
pub(crate) fn is_call_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_CALL_NAME_BYTES && name.bytes().all(is_name_byte)
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'/')
}

/// A byte a value capture takes: a letter, a digit, `-`, `_` or `.`.
fn is_value_capture_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
}

/// A byte a path capture takes: any byte of its segment.
fn is_segment_byte(_: u8) -> bool {
    true
}

/// The classifiers of a policy, checked. Two are equal when they were read
/// from the same [`CallClassifier`]s.
#[derive(Debug, Clone, Default)]
pub struct Classifiers {
    raw: Vec<CallClassifier>,
    parsed: Vec<Classifier>,
}

impl PartialEq for Classifiers {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

#[derive(Debug, Clone)]
struct Classifier {
    steps: Vec<Step>,
}

#[derive(Debug, Clone)]
struct Step {
    matcher: RouteMatcher,
    when: When,
    name: Vec<Part>,
    /// The captures `name` uses.
    used: HashSet<String>,
}

/// A step's `when`, its patterns read for captures.
#[derive(Debug, Clone, Default)]
struct When {
    method: Option<String>,
    path: Option<Vec<Segment>>,
    headers: Vec<(String, Pattern)>,
    query: Vec<(String, Pattern)>,
    form: Vec<(String, Pattern)>,
    json: Vec<(String, Pattern)>,
    graphql: Option<Pattern>,
    ignore_case: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Literal(String),
    Star,
    Capture(String),
}

type Pattern = Vec<Token>;

#[derive(Debug, Clone)]
enum Segment {
    AnyDepth,
    One(Pattern),
}

#[derive(Debug, Clone)]
enum Part {
    Literal(String),
    Capture(String),
}

/// The text each capture of one match took.
type Captures = Vec<(String, String)>;

impl Classifiers {
    /// Check `raw` and read it into classifiers. A step that could name
    /// nothing, reads a field a step cannot, or names with what it does not
    /// capture fails the policy.
    pub fn parse(raw: &[CallClassifier]) -> Result<Self, String> {
        raw.iter()
            .map(|classifier| {
                let source = &classifier.source;
                if classifier.steps.is_empty() {
                    return Err(format!("the calls of {source} have no step"));
                }
                let steps = classifier
                    .steps
                    .iter()
                    .enumerate()
                    .map(|(index, step)| {
                        parse_step(step).map_err(|e| {
                            format!(
                                "the calls of {source}, step {index} on {}: {e}",
                                step.match_pattern
                            )
                        })
                    })
                    .collect::<Result<_, _>>()?;
                Ok(Classifier { steps })
            })
            .collect::<Result<_, _>>()
            .map(|parsed| Self {
                raw: raw.to_vec(),
                parsed,
            })
    }

    /// What `request` with `body` to `host` (`host:port`) calls.
    pub(crate) fn name(&self, host: &str, request: &ReadRequest<'_>, body: Body<'_>) -> Call {
        let mut covering = self
            .parsed
            .iter()
            .filter(|classifier| classifier.covers(host));
        let Some(classifier) = covering.next() else {
            return Call::Unnamed;
        };
        if covering.next().is_some() {
            return Call::Unknown(CouldNotCheck::TwoSources);
        }
        let mut names: Vec<String> = Vec::new();
        let mut needs_body = false;
        for step in classifier
            .steps
            .iter()
            .filter(|step| crate::routing::matcher_covers_target(&step.matcher, host))
        {
            match step.name(request, body) {
                Named::None => {}
                Named::NeedsBody => needs_body = true,
                Named::Unknown(reason) => return Call::Unknown(reason),
                Named::Names(named) => {
                    for name in named {
                        if !names.contains(&name) {
                            names.push(name);
                        }
                    }
                }
            }
        }
        if needs_body {
            Call::NeedsBody
        } else if names.len() > MAX_CALL_NAMES {
            Call::Unknown(CouldNotCheck::NotCallName)
        } else if names.is_empty() {
            Call::Unnamed
        } else {
            Call::Named(names)
        }
    }
}

impl Classifier {
    fn covers(&self, host: &str) -> bool {
        self.steps
            .iter()
            .any(|step| crate::routing::matcher_covers_target(&step.matcher, host))
    }
}

/// What one step names.
enum Named {
    None,
    NeedsBody,
    Unknown(CouldNotCheck),
    Names(Vec<String>),
}

/// More readings of a request than a call may have names, or more work than
/// naming one may take: the call is unknown.
#[derive(Debug)]
struct TooMany;

/// Most steps the matcher takes on one value of one field.
const MAX_MATCH_STEPS: usize = 4096;

/// Most cells of the table that matches a capturing pattern against one value:
/// its length times its tokens. A longer value is unknown rather than held.
const MAX_MATCH_CELLS: usize = 1 << 20;

/// The captures one reading of a field makes that a step's name uses.
type Reading = BTreeMap<String, String>;

/// The distinct readings of one field, and whether it may match in a way it
/// could not read: a capture longer than a call name, a value too long for
/// the match table, or more readings than a call may have names. Such a field
/// makes the call unknown, but only once every other field of the step
/// matches.
struct Readings<'u> {
    used: &'u HashSet<String>,
    seen: HashSet<Reading>,
    list: Vec<Reading>,
    unknown: bool,
}

/// What one field of a step makes of a request.
struct Field {
    readings: Vec<Reading>,
    unknown: bool,
}

impl Field {
    fn matches(&self) -> bool {
        self.unknown || !self.readings.is_empty()
    }
}

impl<'u> Readings<'u> {
    fn new(used: &'u HashSet<String>) -> Self {
        Self {
            used,
            seen: HashSet::new(),
            list: Vec::new(),
            unknown: false,
        }
    }

    fn add(&mut self, captures: &Captures) -> Result<(), TooMany> {
        let reading: Reading = captures
            .iter()
            .filter(|(name, _)| self.used.contains(name))
            .cloned()
            .collect();
        if self.seen.insert(reading.clone()) {
            if self.list.len() >= MAX_CALL_NAMES {
                self.unknown = true;
                return Err(TooMany);
            }
            self.list.push(reading);
        }
        Ok(())
    }

    /// Every way `pattern` matches each of `values`.
    fn add_values<'v>(
        &mut self,
        pattern: &Pattern,
        values: impl Iterator<Item = &'v str>,
        fold: bool,
    ) {
        for value in values {
            let matched = match_tokens(
                pattern,
                value,
                fold,
                is_value_capture_byte,
                &mut |captures| self.add(captures),
            );
            if matched.is_err() {
                self.unknown = true;
                return;
            }
        }
    }

    fn field(self) -> Field {
        Field {
            readings: self.list,
            unknown: self.unknown,
        }
    }
}

impl Step {
    fn name(&self, request: &ReadRequest<'_>, body: Body<'_>) -> Named {
        let when = &self.when;
        let Some(mut fields) = when.head_fields(request, &self.used) else {
            return Named::None;
        };
        if when.reads_body() {
            let bytes = match body {
                Body::NotRead => return Named::NeedsBody,
                Body::Unreadable(reason) => return Named::Unknown(CouldNotCheck::Body(reason)),
                Body::Read(bytes) => bytes,
            };
            match when.body_fields(request, bytes, &self.used) {
                BodyFields::NoMatch => return Named::None,
                BodyFields::Unreadable(reason) => return Named::Unknown(reason),
                BodyFields::Matched(more) => fields.extend(more),
            }
        }
        if fields.iter().any(|field| field.unknown) {
            return Named::Unknown(CouldNotCheck::NotCallName);
        }
        let mut combinations: Vec<Reading> = vec![Reading::new()];
        for field in fields {
            if combinations.len() * field.readings.len() > MAX_CALL_NAMES {
                return Named::Unknown(CouldNotCheck::NotCallName);
            }
            combinations = combinations
                .iter()
                .flat_map(|done| {
                    field.readings.iter().map(move |more| {
                        let mut merged = done.clone();
                        merged.extend(more.clone());
                        merged
                    })
                })
                .collect();
        }
        let mut names = Vec::new();
        for captures in &combinations {
            let name: String = self
                .name
                .iter()
                .map(|part| match part {
                    Part::Literal(text) => text.as_str(),
                    Part::Capture(capture) => captures.get(capture).map_or("", String::as_str),
                })
                .collect();
            if !is_call_name(&name) {
                return Named::Unknown(CouldNotCheck::NotCallName);
            }
            if !names.contains(&name) {
                names.push(name);
            }
        }
        Named::Names(names)
    }
}

/// What a step's body fields make of a body.
enum BodyFields {
    NoMatch,
    Unreadable(CouldNotCheck),
    Matched(Vec<Field>),
}

/// A header's value, and each element of it when it is a comma-separated
/// list, since a service may read either.
fn header_readings(value: &str) -> impl Iterator<Item = &str> {
    let elements = value
        .contains(',')
        .then(|| value.split(',').map(str::trim))
        .into_iter()
        .flatten();
    std::iter::once(value).chain(elements)
}

impl When {
    fn reads_body(&self) -> bool {
        !self.form.is_empty() || !self.json.is_empty() || self.graphql.is_some()
    }

    /// For each field of the head the step sets, what it makes of the request;
    /// `None` when a field matches no value.
    fn head_fields(&self, request: &ReadRequest<'_>, used: &HashSet<String>) -> Option<Vec<Field>> {
        let fold = self.ignore_case;
        if let Some(method) = &self.method
            && !method.eq_ignore_ascii_case(request.method)
        {
            return None;
        }
        let mut fields = Vec::new();
        if let Some(pattern) = &self.path {
            let path = request.path();
            let mut readings = vec![crate::refused_call::path_segments(path, false)];
            let decoded = crate::refused_call::path_segments(path, true);
            if decoded != readings[0] {
                readings.push(decoded);
            }
            let mut found = Readings::new(used);
            for segments in &readings {
                let walked = match_path(pattern, segments, fold, &mut |captures, unread| {
                    if unread {
                        found.unknown = true;
                        Ok(())
                    } else {
                        found.add(captures)
                    }
                });
                if walked.is_err() {
                    found.unknown = true;
                }
            }
            fields.push(found.field());
        }
        for (name, pattern) in &self.headers {
            let values = request
                .headers
                .iter()
                .filter(|(carried, _)| carried.eq_ignore_ascii_case(name))
                .flat_map(|(_, value)| header_readings(value));
            let mut found = Readings::new(used);
            found.add_values(pattern, values, fold);
            fields.push(found.field());
        }
        if !self.query.is_empty() {
            let params = crate::refused_call::query_params(request.query());
            for (name, pattern) in &self.query {
                let mut found = Readings::new(used);
                found.add_values(pattern, named(name, &params), fold);
                fields.push(found.field());
            }
        }
        fields.iter().all(Field::matches).then_some(fields)
    }

    fn body_fields(
        &self,
        request: &ReadRequest<'_>,
        body: &[u8],
        used: &HashSet<String>,
    ) -> BodyFields {
        let fold = self.ignore_case;
        let mut fields: Vec<Result<Field, CouldNotCheck>> = Vec::new();
        if !self.form.is_empty() {
            match crate::refused_call::form_fields(body) {
                None => fields.push(Err(not_format(BodyFormat::Form))),
                Some(carried) => {
                    for (name, pattern) in &self.form {
                        let mut found = Readings::new(used);
                        found.add_values(pattern, named(name, &carried), fold);
                        fields.push(Ok(found.field()));
                    }
                }
            }
        }
        if !self.json.is_empty() {
            match crate::refused_call::json_members(body) {
                None => fields.push(Err(not_format(BodyFormat::Json))),
                Some(members) => {
                    for (name, pattern) in &self.json {
                        let mut found = Readings::new(used);
                        for (_, value) in members.iter().filter(|(member, _)| member == name) {
                            match value {
                                JsonMember::Text(text) => {
                                    found.add_values(pattern, std::iter::once(text.as_str()), fold);
                                }
                                JsonMember::Composite if pattern == &[Token::Star] => {
                                    if found.add(&Vec::new()).is_err() {
                                        found.unknown = true;
                                    }
                                }
                                JsonMember::Composite => {}
                            }
                        }
                        fields.push(Ok(found.field()));
                    }
                }
            }
        }
        if let Some(pattern) = &self.graphql {
            match crate::graphql::root_field_names(
                request.target,
                request.is_graphql_document(),
                body,
            ) {
                None => fields.push(Err(not_format(BodyFormat::Graphql))),
                Some(names) => {
                    let mut found = Readings::new(used);
                    found.add_values(pattern, names.iter().map(String::as_str), fold);
                    fields.push(Ok(found.field()));
                }
            }
        }
        if fields
            .iter()
            .any(|field| field.as_ref().is_ok_and(|field| !field.matches()))
        {
            return BodyFields::NoMatch;
        }
        match fields.into_iter().collect::<Result<Vec<_>, _>>() {
            Ok(matched) => BodyFields::Matched(matched),
            Err(reason) => BodyFields::Unreadable(reason),
        }
    }
}

fn not_format(format: BodyFormat) -> CouldNotCheck {
    CouldNotCheck::Body(UnreadBody::NotFormat(format))
}

/// The values carried under `name`.
fn named<'c>(name: &'c str, carried: &'c [(String, String)]) -> impl Iterator<Item = &'c str> {
    carried
        .iter()
        .filter(move |(carried, _)| carried == name)
        .map(|(_, value)| value.as_str())
}

fn bytes_equal(a: &[u8], b: &[u8], fold: bool) -> bool {
    if fold {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// Hand `sink` the captures of every way `tokens` match the whole of `text`,
/// a capture taking only bytes `takes` accepts, the way where each `*` and
/// capture takes as many bytes as it can first. Every way, because a service
/// may read a value either way, and a refused call reads the way that refuses.
/// More than [`MAX_MATCH_STEPS`] steps are `TooMany`.
fn match_tokens(
    tokens: &[Token],
    text: &str,
    fold: bool,
    takes: fn(u8) -> bool,
    sink: &mut dyn FnMut(&Captures) -> Result<(), TooMany>,
) -> Result<(), TooMany> {
    let bytes = text.as_bytes();
    let n = bytes.len();
    if !tokens
        .iter()
        .any(|token| matches!(token, Token::Capture(_)))
    {
        return if matches_without_captures(tokens, text, fold) {
            sink(&Vec::new())
        } else {
            Ok(())
        };
    }
    if (n + 1).saturating_mul(tokens.len() + 1) > MAX_MATCH_CELLS {
        return Err(TooMany);
    }
    // `run_end[p]`: the end of the run of bytes a capture takes from `p`.
    let mut run_end = vec![n; n + 1];
    for p in (0..n).rev() {
        run_end[p] = if takes(bytes[p]) { run_end[p + 1] } else { p };
    }
    // `feasible[t][p]`: tokens `t..` match `text[p..]`.
    let mut feasible = vec![vec![false; n + 1]; tokens.len() + 1];
    feasible[tokens.len()][n] = true;
    for (t, token) in tokens.iter().enumerate().rev() {
        let (now, next) = feasible.split_at_mut(t + 1);
        let (now, next) = (&mut now[t], &next[0]);
        match token {
            Token::Literal(literal) => {
                let literal = literal.as_bytes();
                for p in 0..=n {
                    now[p] = p + literal.len() <= n
                        && next[p + literal.len()]
                        && bytes_equal(&bytes[p..p + literal.len()], literal, fold);
                }
            }
            Token::Star => {
                let mut reached = false;
                for p in (0..=n).rev() {
                    reached |= next[p];
                    now[p] = reached;
                }
            }
            Token::Capture(_) => {
                // `ahead[p]`: how many ends in `p..=n` the next tokens match from.
                let mut ahead = vec![0usize; n + 2];
                for p in (0..=n).rev() {
                    ahead[p] = ahead[p + 1] + usize::from(next[p]);
                }
                for p in 0..n {
                    now[p] = run_end[p] > p && ahead[p + 1] > ahead[run_end[p] + 1];
                }
            }
        }
    }
    if !feasible[0][0] {
        return Ok(());
    }
    // `ends[t]`: the positions tokens `t..` match from, in order.
    let ends: Vec<Vec<usize>> = feasible
        .iter()
        .map(|row| (0..=n).filter(|&p| row[p]).collect())
        .collect();
    // `captures_from[t]`: whether a capture is among tokens `t..`.
    let mut captures_from = vec![false; tokens.len() + 1];
    for t in (0..tokens.len()).rev() {
        captures_from[t] = captures_from[t + 1] || matches!(tokens[t], Token::Capture(_));
    }
    let walk = Walk {
        tokens,
        bytes,
        ends: &ends,
        run_end: &run_end,
        captures_from: &captures_from,
    };
    walk.from(0, 0, &mut Vec::new(), &mut 0, sink)
}

/// Whether a pattern with no capture matches `text`, without a table.
fn matches_without_captures(tokens: &[Token], text: &str, fold: bool) -> bool {
    let pattern: String = tokens
        .iter()
        .map(|token| match token {
            Token::Literal(literal) => literal.as_str(),
            Token::Star | Token::Capture(_) => "*",
        })
        .collect();
    if fold {
        crate::routing::glob_matches(&pattern.to_ascii_lowercase(), &text.to_ascii_lowercase())
    } else {
        crate::routing::glob_matches(&pattern, text)
    }
}

struct Walk<'w> {
    tokens: &'w [Token],
    bytes: &'w [u8],
    ends: &'w [Vec<usize>],
    run_end: &'w [usize],
    captures_from: &'w [bool],
}

impl Walk<'_> {
    /// The ends in `low..=high` tokens `t..` match from, the last first.
    fn ends_within(&self, t: usize, low: usize, high: usize) -> impl Iterator<Item = usize> + '_ {
        let ends = &self.ends[t];
        let start = ends.partition_point(|&q| q < low);
        let stop = ends.partition_point(|&q| q <= high);
        ends[start..stop.max(start)].iter().rev().copied()
    }

    fn from(
        &self,
        t: usize,
        p: usize,
        captures: &mut Captures,
        steps: &mut usize,
        sink: &mut dyn FnMut(&Captures) -> Result<(), TooMany>,
    ) -> Result<(), TooMany> {
        *steps += 1;
        if *steps > MAX_MATCH_STEPS {
            return Err(TooMany);
        }
        let n = self.bytes.len();
        match self.tokens.get(t) {
            None => sink(captures),
            Some(Token::Literal(literal)) => {
                self.from(t + 1, p + literal.len(), captures, steps, sink)
            }
            Some(Token::Star) => {
                for q in self.ends_within(t + 1, p, n) {
                    self.from(t + 1, q, captures, steps, sink)?;
                    // Without a capture after it, every end reads the same.
                    if !self.captures_from[t + 1] {
                        break;
                    }
                }
                Ok(())
            }
            Some(Token::Capture(name)) => {
                for q in self.ends_within(t + 1, p + 1, self.run_end[p]) {
                    // A capture longer than a call name makes no call name.
                    if q - p > MAX_CALL_NAME_BYTES {
                        return Err(TooMany);
                    }
                    captures.push((
                        name.clone(),
                        String::from_utf8_lossy(&self.bytes[p..q]).into_owned(),
                    ));
                    let walked = self.from(t + 1, q, captures, steps, sink);
                    captures.pop();
                    walked?;
                }
                Ok(())
            }
        }
    }
}

/// Hand `sink` the captures of every way a path pattern matches normalized
/// path segments, `**` taking as many segments as it can first. A segment the
/// matcher could not read (a capture longer than a call name, too much work)
/// is taken as matching, and every way the path matches through it reaches
/// `sink` marked unread, with no captures of its own.
fn match_path(
    pattern: &[Segment],
    path: &[String],
    fold: bool,
    sink: &mut dyn FnMut(&Captures, bool) -> Result<(), TooMany>,
) -> Result<(), TooMany> {
    struct At {
        segment: usize,
        index: usize,
        unread: bool,
    }
    fn walk(
        pattern: &[Segment],
        path: &[String],
        fold: bool,
        at: At,
        captures: &mut Captures,
        steps: &mut usize,
        sink: &mut dyn FnMut(&Captures, bool) -> Result<(), TooMany>,
    ) -> Result<(), TooMany> {
        *steps += 1;
        if *steps > MAX_MATCH_STEPS {
            return Err(TooMany);
        }
        let At {
            segment: i,
            index: j,
            unread,
        } = at;
        let next = |index| At {
            segment: i + 1,
            index,
            unread,
        };
        match pattern.get(i) {
            None if j == path.len() => sink(captures, unread),
            None => Ok(()),
            Some(Segment::AnyDepth) => {
                for k in (j..=path.len()).rev() {
                    walk(pattern, path, fold, next(k), captures, steps, sink)?;
                }
                Ok(())
            }
            Some(Segment::One(tokens)) => {
                let Some(segment) = path.get(j) else {
                    return Ok(());
                };
                let mut readings: Vec<Captures> = Vec::new();
                let read = match_tokens(tokens, segment, fold, is_segment_byte, &mut |found| {
                    if readings.len() >= MAX_CALL_NAMES {
                        return Err(TooMany);
                    }
                    readings.push(found.clone());
                    Ok(())
                });
                if read.is_err() {
                    let at = At {
                        unread: true,
                        ..next(j + 1)
                    };
                    return walk(pattern, path, fold, at, captures, steps, sink);
                }
                for reading in readings {
                    let depth = captures.len();
                    captures.extend(reading);
                    let walked = walk(pattern, path, fold, next(j + 1), captures, steps, sink);
                    captures.truncate(depth);
                    walked?;
                }
                Ok(())
            }
        }
    }
    let start = At {
        segment: 0,
        index: 0,
        unread: false,
    };
    walk(pattern, path, fold, start, &mut Vec::new(), &mut 0, sink)
}

fn parse_step(step: &CallStep) -> Result<Step, String> {
    let matcher = crate::routing::parse_matcher(&step.match_pattern)?;
    let mut captures: Vec<String> = Vec::new();
    let when = match &step.when {
        None => When::default(),
        Some(line) => parse_when(line, &mut captures)?,
    };
    let name = parse_name(&step.name, &captures)?;
    let used = name
        .iter()
        .filter_map(|part| match part {
            Part::Capture(capture) => Some(capture.clone()),
            Part::Literal(_) => None,
        })
        .collect();
    Ok(Step {
        matcher,
        when,
        name,
        used,
    })
}

fn parse_when(line: &HttpRule, captures: &mut Vec<String>) -> Result<When, String> {
    if line.call.is_some() {
        return Err("when sets call, which a step names rather than reads".to_string());
    }
    if line.mcp.is_some() {
        return Err("when sets mcp, which a step cannot read".to_string());
    }
    let graphql = match &line.graphql {
        None => None,
        Some(GraphqlRule::RootFields(pattern)) => Some(parse_value(pattern, captures)?),
        Some(GraphqlRule::Operation(_)) => {
            return Err(
                "when sets graphql to an object; a step names root fields with a string such as \"mutation.{field}\""
                    .to_string(),
            );
        }
    };
    if line.method.is_none()
        && line.path.is_none()
        && line.headers.is_none()
        && line.query.is_none()
        && line.form.is_none()
        && line.json.is_none()
        && graphql.is_none()
    {
        return Err("when sets no field; leave it out to name every request".to_string());
    }
    if let Some(method) = &line.method
        && method.contains(['{', '}', '*'])
    {
        return Err(format!(
            "the method {method:?} is matched exactly, and cannot capture"
        ));
    }
    let path = line
        .path
        .as_deref()
        .map(|path| parse_path(path, captures))
        .transpose()?;
    let mut map = |field: &str, map: &Option<BTreeMap<String, String>>| {
        let Some(map) = map else {
            return Ok(Vec::new());
        };
        if map.is_empty() {
            return Err(format!("when sets {field} with no name"));
        }
        map.iter()
            .map(|(name, pattern)| Ok((name.clone(), parse_value(pattern, captures)?)))
            .collect::<Result<Vec<_>, String>>()
    };
    Ok(When {
        method: line.method.clone(),
        headers: map("headers", &line.headers)?,
        query: map("query", &line.query)?,
        form: map("form", &line.form)?,
        json: map("json", &line.json)?,
        path,
        graphql,
        ignore_case: line.ignore_case,
    })
}

fn parse_path(path: &str, captures: &mut Vec<String>) -> Result<Vec<Segment>, String> {
    if !path.starts_with('/') {
        return Err(format!(
            "the path {path:?} does not start with '/' and so matches no request"
        ));
    }
    crate::refused_call::normalize_escapes(path)
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| match segment {
            "**" => Ok(Segment::AnyDepth),
            segment => parse_value(segment, captures).map(Segment::One),
        })
        .collect()
}

/// Read a pattern with captures. Each capture name is recorded in
/// `captures`, and one seen before fails it.
fn parse_value(pattern: &str, captures: &mut Vec<String>) -> Result<Pattern, String> {
    let mut tokens = Vec::new();
    let mut literal = String::new();
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '*' => {
                if !literal.is_empty() {
                    tokens.push(Token::Literal(std::mem::take(&mut literal)));
                }
                if tokens.last() != Some(&Token::Star) {
                    tokens.push(Token::Star);
                }
            }
            '{' => {
                if !literal.is_empty() {
                    tokens.push(Token::Literal(std::mem::take(&mut literal)));
                }
                let name = read_capture(&mut chars, pattern)?;
                if captures.contains(&name) {
                    return Err(format!("the capture {{{name}}} appears twice"));
                }
                captures.push(name.clone());
                tokens.push(Token::Capture(name));
            }
            '}' => return Err(format!("the pattern {pattern:?} has an unopened '}}'")),
            c => literal.push(c),
        }
    }
    if !literal.is_empty() {
        tokens.push(Token::Literal(literal));
    }
    Ok(tokens)
}

/// The name of a capture whose `{` was just read, up to its `}`.
fn read_capture(chars: &mut std::str::Chars<'_>, pattern: &str) -> Result<String, String> {
    let mut name = String::new();
    for c in chars.by_ref() {
        if c == '}' {
            return if name.is_empty() {
                Err(format!("the pattern {pattern:?} has an empty capture"))
            } else {
                Ok(name)
            };
        }
        if !(c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            return Err(format!(
                "the pattern {pattern:?} has a capture name with {c:?}; a capture is letters, digits, '_' and '-'"
            ));
        }
        name.push(c);
    }
    Err(format!("the pattern {pattern:?} has an unclosed '{{'"))
}

fn parse_name(name: &str, captures: &[String]) -> Result<Vec<Part>, String> {
    let mut parts = Vec::new();
    let mut literal = String::new();
    let mut chars = name.chars();
    while let Some(c) = chars.next() {
        if c == '{' {
            if !literal.is_empty() {
                parts.push(Part::Literal(std::mem::take(&mut literal)));
            }
            let capture = read_capture(&mut chars, name)?;
            if !captures.contains(&capture) {
                return Err(format!(
                    "the name {name:?} uses {{{capture}}}, which its when does not capture"
                ));
            }
            parts.push(Part::Capture(capture));
        } else if c.is_ascii() && is_name_byte(c as u8) {
            literal.push(c);
        } else {
            return Err(format!(
                "the name {name:?} holds {c:?}; a call name is letters, digits, '-', '_', '.', ':' and '/'"
            ));
        }
    }
    if !literal.is_empty() {
        parts.push(Part::Literal(literal));
    }
    let literal_bytes: usize = parts
        .iter()
        .map(|part| match part {
            Part::Literal(text) => text.len(),
            Part::Capture(_) => 1,
        })
        .sum();
    if parts.is_empty() || literal_bytes > MAX_CALL_NAME_BYTES {
        return Err(format!(
            "the name {name:?} is not 1 to {MAX_CALL_NAME_BYTES} bytes long"
        ));
    }
    Ok(parts)
}

#[cfg(test)]
pub(crate) mod fixtures {
    use serde_json::{Value, json};

    /// The AWS classifier of the spec's `calls` section.
    pub(crate) fn aws_steps(destination: &str) -> Value {
        json!([
            {
                "match": destination,
                "when": { "headers": {
                    "Authorization": "*/{service}/aws4_request*",
                    "X-Amz-Target": "*.{action}",
                } },
                "name": "{service}:{action}",
            },
            {
                "match": destination,
                "when": {
                    "headers": { "Authorization": "*/{service}/aws4_request*" },
                    "query": { "Action": "{action}" },
                },
                "name": "{service}:{action}",
            },
            {
                "match": destination,
                "when": {
                    "method": "POST",
                    "headers": {
                        "Authorization": "*/{service}/aws4_request*",
                        "Content-Type": "application/x-www-form-urlencoded*",
                    },
                    "form": { "Action": "{action}" },
                },
                "name": "{service}:{action}",
            },
            {
                "match": destination,
                "when": { "method": "GET", "path": "/federation/credentials" },
                "name": "sso:GetRoleCredentials",
            },
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::aws_steps;
    use super::*;
    use crate::refused_call::{BodyFormat, UnreadBody};
    use serde_json::{Value, json};

    const STS: &str = "sts.amazonaws.com:443";
    const AUTH: &str = "Authorization: AWS4-HMAC-SHA256 Credential=LNSPLACEHOLDERAKIDAAAAAAAAAA/20261216/us-east-1/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc";
    const FORM: &str = "Content-Type: application/x-www-form-urlencoded; charset=utf-8";

    fn classifiers(raw: Value) -> Result<Classifiers, String> {
        Classifiers::parse(&serde_json::from_value::<Vec<CallClassifier>>(raw).unwrap())
    }

    fn aws() -> Classifiers {
        classifiers(json!([{ "source": "mixin aws-cli", "steps": aws_steps("*.amazonaws.com") }]))
            .unwrap()
    }

    fn name(classifiers: &Classifiers, head: &str, body: Body<'_>) -> Call {
        classifiers.name(STS, &ReadRequest::from_head(head), body)
    }

    fn named(names: &[&str]) -> Call {
        Call::Named(names.iter().map(|name| name.to_string()).collect())
    }

    #[test]
    fn the_query_the_form_and_the_header_spellings_of_one_action_all_name_sts_assume_role() {
        let aws = aws();
        let query = format!("GET /?Action=AssumeRole&Version=2011-06-15 HTTP/1.1\r\n{AUTH}");
        assert_eq!(
            name(&aws, &query, Body::Read(b"")),
            named(&["sts:AssumeRole"])
        );
        let form = format!("POST / HTTP/1.1\r\n{AUTH}\r\n{FORM}");
        assert_eq!(
            name(
                &aws,
                &form,
                Body::Read(b"Action=AssumeRole&Version=2011-06-15")
            ),
            named(&["sts:AssumeRole"])
        );
        let header = format!(
            "POST / HTTP/1.1\r\n{AUTH}\r\nX-Amz-Target: AWSSecurityTokenServiceV20110615.AssumeRole"
        );
        assert_eq!(
            name(&aws, &header, Body::Read(b"{}")),
            named(&["sts:AssumeRole"])
        );
    }

    #[test]
    fn a_step_reads_the_body_only_once_its_head_fields_match() {
        let aws = aws();
        let form = format!("POST / HTTP/1.1\r\n{AUTH}\r\n{FORM}");
        assert_eq!(name(&aws, &form, Body::NotRead), Call::NeedsBody);
        let get = format!("GET / HTTP/1.1\r\n{AUTH}");
        assert_eq!(name(&aws, &get, Body::NotRead), Call::Unnamed);
    }

    #[test]
    fn a_header_beside_a_form_body_names_both_calls_the_first_step_first() {
        let head = format!(
            "POST / HTTP/1.1\r\n{AUTH}\r\n{FORM}\r\nX-Amz-Target: AWSSecurityTokenServiceV20110615.GetCallerIdentity"
        );
        assert_eq!(
            name(&aws(), &head, Body::Read(b"Action=AssumeRole")),
            named(&["sts:GetCallerIdentity", "sts:AssumeRole"])
        );
    }

    #[test]
    fn a_header_carried_twice_names_one_call_for_each_value() {
        let head = format!(
            "POST / HTTP/1.1\r\n{AUTH}\r\nX-Amz-Target: S.GetCallerIdentity\r\nX-Amz-Target: S.AssumeRole"
        );
        assert_eq!(
            name(&aws(), &head, Body::Read(b"")),
            named(&["sts:GetCallerIdentity", "sts:AssumeRole"])
        );
    }

    #[test]
    fn a_form_field_written_twice_names_one_call_for_each_value() {
        let head = format!("POST / HTTP/1.1\r\n{AUTH}\r\n{FORM}");
        assert_eq!(
            name(
                &aws(),
                &head,
                Body::Read(b"Action=GetCallerIdentity&Action=AssumeRole")
            ),
            named(&["sts:GetCallerIdentity", "sts:AssumeRole"])
        );
    }

    fn github() -> Classifiers {
        classifiers(json!([{ "source": "mixin github-api", "steps": [{
            "match": "api.github.com",
            "when": { "path": "/graphql", "graphql": "mutation.{field}" },
            "name": "github:{field}",
        }] }]))
        .unwrap()
    }

    #[test]
    fn a_graphql_batch_with_two_root_fields_names_two_calls() {
        let batch: &[u8] =
            br#"[{"query":"mutation { a: createToken }"},{"query":"mutation { deleteRepository }"}]"#;
        let call = github().name(
            "api.github.com:443",
            &ReadRequest::from_head("POST /graphql HTTP/1.1"),
            Body::Read(batch),
        );
        assert_eq!(
            call,
            named(&["github:createToken", "github:deleteRepository"])
        );
    }

    #[test]
    fn a_name_padded_past_128_bytes_is_unknown_and_never_falls_through_to_another_step() {
        let padded = "A".repeat(MAX_CALL_NAME_BYTES);
        let head = format!(
            "POST /?Action=GetCallerIdentity HTTP/1.1\r\n{AUTH}\r\nX-Amz-Target: S.{padded}"
        );
        assert_eq!(
            name(&aws(), &head, Body::Read(b"")),
            Call::Unknown(CouldNotCheck::NotCallName)
        );
        let at_the_limit = "A".repeat(MAX_CALL_NAME_BYTES - "sts:".len());
        let head = format!("POST / HTTP/1.1\r\n{AUTH}\r\nX-Amz-Target: S.{at_the_limit}");
        assert_eq!(
            name(&aws(), &head, Body::Read(b"")),
            Call::Named(vec![format!("sts:{at_the_limit}")])
        );
    }

    #[test]
    fn a_name_with_another_character_is_unknown() {
        let sso = classifiers(json!([{ "source": "mixin sso", "steps": [{
            "match": "*.amazonaws.com",
            "when": { "method": "GET", "path": "/federation/{role}" },
            "name": "sso:{role}",
        }] }]))
        .unwrap();
        assert_eq!(
            name(&sso, "GET /federation/Admin HTTP/1.1", Body::Read(b"")),
            named(&["sso:Admin"])
        );
        for head in [
            "GET /federation/a@b HTTP/1.1",
            "GET /federation/a%20b HTTP/1.1",
            "GET /federation/a%2Fb HTTP/1.1",
        ] {
            assert_eq!(
                name(&sso, head, Body::Read(b"")),
                Call::Unknown(CouldNotCheck::NotCallName),
                "{head}"
            );
        }
    }

    #[test]
    fn a_value_capture_takes_only_name_characters() {
        let head = format!("GET /?Action=Assume%20Role HTTP/1.1\r\n{AUTH}");
        assert_eq!(name(&aws(), &head, Body::Read(b"")), Call::Unnamed);
    }

    #[test]
    fn every_way_a_value_matches_names_a_call_the_longest_star_first() {
        let head = format!("POST / HTTP/1.1\r\n{AUTH}\r\nX-Amz-Target: a.b.c.Get");
        assert_eq!(
            name(&aws(), &head, Body::Read(b"")),
            named(&["sts:Get", "sts:c.Get", "sts:b.c.Get"])
        );
        let forged = "Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261216/us-east-1/sts/aws4_request, SignedHeaders=host, Signature=abc/evil/aws4_request";
        let head = format!("GET /?Action=AssumeRole HTTP/1.1\r\n{forged}");
        assert_eq!(
            name(&aws(), &head, Body::Read(b"")),
            named(&["evil:AssumeRole", "sts:AssumeRole"])
        );
    }

    #[test]
    fn the_classifiers_of_two_sources_covering_one_destination_make_its_call_unknown() {
        let two = classifiers(json!([
            { "source": "mixin aws-cli", "steps": aws_steps("*.amazonaws.com") },
            { "source": "mixin sts", "steps": [{ "match": "sts.amazonaws.com", "name": "sts:Any" }] },
        ]))
        .unwrap();
        let head = format!("GET /?Action=AssumeRole HTTP/1.1\r\n{AUTH}");
        assert_eq!(
            name(&two, &head, Body::Read(b"")),
            Call::Unknown(CouldNotCheck::TwoSources)
        );
        let elsewhere = two.name(
            "s3.amazonaws.com:443",
            &ReadRequest::from_head(&head),
            Body::Read(b""),
        );
        assert_eq!(elsewhere, named(&["sts:AssumeRole"]));
    }

    #[test]
    fn a_body_a_step_needs_that_cannot_be_read_makes_the_call_unknown() {
        let head = format!("POST / HTTP/1.1\r\n{AUTH}\r\n{FORM}");
        for reason in [
            UnreadBody::Compressed,
            UnreadBody::TooLarge,
            UnreadBody::Stream,
        ] {
            assert_eq!(
                name(&aws(), &head, Body::Unreadable(reason)),
                Call::Unknown(CouldNotCheck::Body(reason))
            );
        }
        assert_eq!(
            name(&aws(), &head, Body::Read(&[0xff, 0xfe])),
            Call::Unknown(CouldNotCheck::Body(UnreadBody::NotFormat(BodyFormat::Form)))
        );
    }

    #[test]
    fn a_destination_no_classifier_covers_is_unnamed() {
        let head = format!("GET /?Action=AssumeRole HTTP/1.1\r\n{AUTH}");
        let call = aws().name(
            "api.example.com:443",
            &ReadRequest::from_head(&head),
            Body::Read(b""),
        );
        assert_eq!(call, Call::Unnamed);
    }

    #[test]
    fn a_step_without_when_names_every_request_to_its_destination() {
        let every = classifiers(json!([{ "source": "mixin x", "steps": [
            { "match": "sts.amazonaws.com", "name": "sts:Any" },
        ] }]))
        .unwrap();
        assert_eq!(
            name(&every, "GET / HTTP/1.1", Body::NotRead),
            named(&["sts:Any"])
        );
    }

    #[test]
    fn a_name_two_steps_give_is_kept_once() {
        let twice = classifiers(json!([{ "source": "mixin x", "steps": [
            { "match": "sts.amazonaws.com", "name": "sts:Any" },
            { "match": "*.amazonaws.com", "name": "sts:Any" },
        ] }]))
        .unwrap();
        assert_eq!(
            name(&twice, "GET / HTTP/1.1", Body::NotRead),
            named(&["sts:Any"])
        );
    }

    #[test]
    fn a_value_as_long_as_the_body_is_unknown_without_copying_it() {
        let head = format!("POST / HTTP/1.1\r\n{AUTH}\r\n{FORM}");
        let body = format!(
            "Action={}",
            "a".repeat(crate::http_body::MAX_REFUSED_CALL_BODY_BYTES - 8)
        );
        assert_eq!(
            name(&aws(), &head, Body::Read(body.as_bytes())),
            Call::Unknown(CouldNotCheck::NotCallName)
        );
        let trailing = classifiers(json!([{ "source": "mixin x", "steps": [{
            "match": "sts.amazonaws.com",
            "when": { "form": { "Action": "{x}*" } },
            "name": "x:{x}",
        }] }]))
        .unwrap();
        assert_eq!(
            name(&trailing, &head, Body::Read(body.as_bytes())),
            Call::Unknown(CouldNotCheck::NotCallName)
        );
    }

    #[test]
    fn a_long_value_makes_the_call_unknown_only_when_the_rest_of_the_step_matches() {
        let edit = classifiers(json!([{ "source": "mixin x", "steps": [{
            "match": "sts.amazonaws.com",
            "when": { "method": "GET", "path": "/{id}/edit" },
            "name": "x:edit.{id}",
        }] }]))
        .unwrap();
        let id = "a".repeat(200);
        assert_eq!(
            name(&edit, &format!("GET /{id}/view HTTP/1.1"), Body::NotRead),
            Call::Unnamed
        );
        assert_eq!(
            name(&edit, &format!("GET /{id}/edit HTTP/1.1"), Body::NotRead),
            Call::Unknown(CouldNotCheck::NotCallName)
        );
        let long_target = format!("S.{}", "A".repeat(200));
        let unsigned = format!("POST / HTTP/1.1\r\nX-Amz-Target: {long_target}");
        assert_eq!(name(&aws(), &unsigned, Body::Read(b"")), Call::Unnamed);
        let signed = format!("POST / HTTP/1.1\r\n{AUTH}\r\nX-Amz-Target: {long_target}");
        assert_eq!(
            name(&aws(), &signed, Body::Read(b"")),
            Call::Unknown(CouldNotCheck::NotCallName)
        );
    }

    #[test]
    fn more_names_than_the_limit_make_the_call_unknown() {
        let actions: Vec<String> = (0..=MAX_CALL_NAMES)
            .map(|n| format!("Action=A{n}"))
            .collect();
        let head = format!("GET /?{} HTTP/1.1\r\n{AUTH}", actions.join("&"));
        assert_eq!(
            name(&aws(), &head, Body::Read(b"")),
            Call::Unknown(CouldNotCheck::NotCallName)
        );
    }

    #[test]
    fn ignore_case_folds_the_literals_and_keeps_the_captured_text() {
        let folded = classifiers(json!([{ "source": "mixin x", "steps": [{
            "match": "sts.amazonaws.com",
            "when": { "headers": { "X-Op": "op.{op}" }, "ignoreCase": true },
            "name": "x:{op}",
        }] }]))
        .unwrap();
        assert_eq!(
            name(&folded, "GET / HTTP/1.1\r\nx-op: OP.MintKey", Body::NotRead),
            named(&["x:MintKey"])
        );
    }

    #[test]
    fn a_json_member_names_a_call() {
        let json = classifiers(json!([{ "source": "mixin x", "steps": [{
            "match": "sts.amazonaws.com",
            "when": { "json": { "op": "{op}" } },
            "name": "x:{op}",
        }] }]))
        .unwrap();
        assert_eq!(
            name(
                &json,
                "POST / HTTP/1.1",
                Body::Read(br#"{"op":"mint","op":"read"}"#)
            ),
            named(&["x:mint", "x:read"])
        );
        assert_eq!(
            name(&json, "POST / HTTP/1.1", Body::Read(b"{")),
            Call::Unknown(CouldNotCheck::Body(UnreadBody::NotFormat(BodyFormat::Json)))
        );
        assert_eq!(
            name(&json, "POST / HTTP/1.1", Body::Read(br#"{"op":{"a":1}}"#)),
            Call::Unnamed
        );
    }

    #[test]
    fn a_classifier_that_could_name_nothing_or_names_what_it_does_not_capture_is_refused() {
        let step = |when: Value, name: &str| {
            classifiers(json!([{ "source": "mixin x", "steps": [
                { "match": "api.example", "when": when, "name": name },
            ] }]))
        };
        assert!(step(json!({ "path": "/v1/{op}" }), "x:{op}").is_ok());
        for (when, name) in [
            (json!({ "call": "x:*" }), "x:a"),
            (
                json!({ "path": "/mcp", "mcp": { "method": "tools/call" } }),
                "x:a",
            ),
            (json!({ "graphql": { "operationType": "mutation" } }), "x:a"),
            (json!({}), "x:a"),
            (json!({ "ignoreCase": true }), "x:a"),
            (json!({ "headers": {} }), "x:a"),
            (json!({ "path": "v1/{op}" }), "x:{op}"),
            (json!({ "path": "/{op}/{op}" }), "x:{op}"),
            (json!({ "path": "/{op}" }), "x:{other}"),
            (json!({ "path": "/{op" }), "x:a"),
            (json!({ "path": "/op}" }), "x:a"),
            (json!({ "path": "/{o p}" }), "x:a"),
            (json!({ "path": "/**/{op}/**" }), "x:{op} y"),
            (json!({ "method": "{m}" }), "x:{m}"),
            (json!({ "path": "/" }), ""),
        ] {
            assert!(step(when.clone(), name).is_err(), "{when} {name}");
        }
        let long = "a".repeat(MAX_CALL_NAME_BYTES + 1);
        assert!(step(json!({ "path": "/" }), &long).is_err());
        let no_steps = classifiers(json!([{ "source": "mixin x", "steps": [] }]));
        assert!(no_steps.is_err());
        let bad_match = classifiers(json!([{ "source": "mixin x", "steps": [
            { "match": "[::1", "name": "x:a" },
        ] }]));
        assert!(bad_match.is_err());
    }

    #[test]
    fn a_path_capture_takes_one_segment_and_a_double_star_any_number() {
        let deep = classifiers(json!([{ "source": "mixin x", "steps": [{
            "match": "sts.amazonaws.com",
            "when": { "path": "/**/projects/{project}/*:{verb}" },
            "name": "x:{project}.{verb}",
        }] }]))
        .unwrap();
        assert_eq!(
            name(
                &deep,
                "POST /v1/a/projects/p1/sa:generate HTTP/1.1",
                Body::NotRead
            ),
            named(&["x:p1.generate"])
        );
        assert_eq!(
            name(
                &deep,
                "POST /projects/p1/sa:generate/x HTTP/1.1",
                Body::NotRead
            ),
            Call::Unnamed
        );
    }
}
