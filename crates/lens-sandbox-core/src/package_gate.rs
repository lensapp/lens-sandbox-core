//! The package gate: refuse a download of a known-malicious package.
//!
//! The policy names the registries to check (see
//! [`crate::policy_schema::PackageGatePolicy`]); the embedder supplies the list
//! of known-malicious packages as a [`PackageBlocklist`]. The list holds no
//! names, only the first eight bytes of a SHA-256 of each [`package_key`], so it
//! stays small enough to keep in memory and to check on every download.
//!
//! The list's wire format, all integers big-endian:
//!
//! ```text
//! b"LSPKGBL1"
//! u32 count, then count × u64   keys of packages blocked in every version
//! u32 count, then count × u64   keys of single blocked versions
//! ```

use sha2::{Digest, Sha256};

use crate::policy_schema::{PackageEcosystem, PackageGatePolicy, PackageRegistry};

const BLOCKLIST_MAGIC: &[u8; 8] = b"LSPKGBL1";

/// A package download the gate recognised in a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageDownload {
    pub ecosystem: PackageEcosystem,
    /// The name as [`normalize_name`] gives it.
    pub name: String,
    pub version: String,
}

/// The registries one policy checks.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PackageGate {
    registries: Vec<Registry>,
}

#[derive(Debug, PartialEq, Eq)]
struct Registry {
    host: String,
    ecosystem: PackageEcosystem,
    /// The decoded segments of the `pathPrefix`.
    prefix: Vec<String>,
    /// Normalized as names are.
    exclude: Vec<String>,
}

impl PackageGate {
    pub fn from_policy(policy: &PackageGatePolicy) -> Result<Self, String> {
        let registries = policy
            .registries
            .iter()
            .map(Registry::from_policy)
            .collect::<Result<_, String>>()?;
        Ok(Self { registries })
    }

    pub(crate) fn claims_host(&self, target_host: &str) -> bool {
        let target_host = canonical_authority(target_host);
        self.registries
            .iter()
            .any(|registry| registry.serves(&target_host))
    }

    /// The package download that `method` to `target` on `target_host` is.
    /// `target` is the request target without its query, in origin or
    /// absolute form. Of the registries on the host, the one with the longest
    /// `pathPrefix` that covers the path reads it, so a mirror that serves
    /// several ecosystems under one host is read by the right one.
    pub(crate) fn download(
        &self,
        target_host: &str,
        method: &str,
        target: &str,
    ) -> Option<PackageDownload> {
        if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
            return None;
        }
        let target_host = canonical_authority(target_host);
        let on_host: Vec<&Registry> = self
            .registries
            .iter()
            .filter(|registry| registry.serves(&target_host))
            .collect();
        if on_host.is_empty() {
            return None;
        }
        let segments = decoded_segments(&crate::routing::normalize_path(origin_path(target)))?;
        let registry = on_host
            .into_iter()
            .filter(|registry| segments.starts_with(&registry.prefix))
            .max_by_key(|registry| registry.prefix.len())?;
        let rest: Vec<&str> = segments[registry.prefix.len()..]
            .iter()
            .map(String::as_str)
            .collect();
        let download = parse_download(registry.ecosystem, &rest)?;
        let excluded = registry
            .exclude
            .iter()
            .any(|pattern| crate::routing::glob_matches(pattern, &download.name));
        (!excluded).then_some(download)
    }
}

impl Registry {
    fn from_policy(registry: &PackageRegistry) -> Result<Self, String> {
        check_host(&registry.host)?;
        let prefix = registry.path_prefix.as_deref().unwrap_or("/");
        if !prefix.starts_with('/') {
            return Err(format!(
                "packageGate: the pathPrefix of {} must start with /",
                registry.host
            ));
        }
        let prefix =
            decoded_segments(&crate::routing::normalize_path(prefix)).ok_or_else(|| {
                format!(
                    "packageGate: the pathPrefix of {} has a broken percent-encoding",
                    registry.host
                )
            })?;
        Ok(Self {
            host: registry_authority(&registry.host),
            ecosystem: registry.ecosystem,
            prefix,
            exclude: registry
                .exclude
                .iter()
                .map(|pattern| normalize_name(registry.ecosystem, pattern))
                .collect(),
        })
    }

    fn serves(&self, canonical_target: &str) -> bool {
        crate::routing::injection_matches(&self.host, canonical_target)
    }
}

/// A registry named on a default port matches every port: a client may leave
/// the default out of its target, and checking more connections is safe.
fn registry_authority(host: &str) -> String {
    let canonical = canonical_authority(host);
    match canonical.rsplit_once(':') {
        Some((name, "443" | "80")) => name.to_string(),
        _ => canonical,
    }
}

/// `host[:port]` as one spelling: lower case, no final dot on the name, and the
/// port as a number, so `Registry.NPMJS.org.:0443` is `registry.npmjs.org:443`.
fn canonical_authority(authority: &str) -> String {
    let (name, port) = match authority
        .rsplit_once(':')
        .and_then(|(name, port)| Some((name, port.parse::<u16>().ok()?)))
    {
        Some((name, port)) => (name, Some(port)),
        None => (authority, None),
    };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    match port {
        Some(port) => format!("{name}:{port}"),
        None => name,
    }
}

/// A host the proxy can compare with a destination: a name, with a numeric
/// `:port` when it has one. A URL or a path would never match, and would leave
/// its registry unchecked without a word.
fn check_host(host: &str) -> Result<(), String> {
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    // The matcher reads `*` only as a whole leading label.
    let labels = name.strip_prefix("*.").unwrap_or(name);
    let name_is_valid = !labels.is_empty()
        && labels
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    // A wildcard pattern is matched on the host name alone, so a port on it
    // would never match.
    let port_is_valid = port
        .is_none_or(|port| !name.contains('*') && port.parse::<u16>().is_ok_and(|port| port > 0));
    if name_is_valid && port_is_valid {
        Ok(())
    } else {
        Err(format!(
            "packageGate: registry host {host:?} must be a host name with an optional :port"
        ))
    }
}

fn origin_path(target: &str) -> &str {
    let Some(rest) = target
        .strip_prefix("https://")
        .or_else(|| target.strip_prefix("http://"))
    else {
        return target;
    };
    rest.find('/').map_or("/", |slash| &rest[slash..])
}

/// The path's segments, each percent-decoded as an origin decodes it before it
/// serves the file: `evil%2Dpkg` is `evil-pkg` and `1.0%2Blocal` is `1.0+local`.
fn decoded_segments(path: &str) -> Option<Vec<String>> {
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .map(percent_decode)
        .collect()
}

fn parse_download(ecosystem: PackageEcosystem, segments: &[&str]) -> Option<PackageDownload> {
    let (name, version) = match ecosystem {
        PackageEcosystem::Npm => npm_download(segments)?,
        PackageEcosystem::Pypi => pypi_download(segments.last()?)?,
        PackageEcosystem::Crates => crates_download(segments)?,
    };
    if name.is_empty() || version.is_empty() {
        return None;
    }
    Some(PackageDownload {
        ecosystem,
        name: normalize_name(ecosystem, &name),
        version,
    })
}

fn percent_decode(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            decoded.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

/// `/<name>/-/<name>-<version>.tgz`, or `/@scope/<name>/-/<name>-<version>.tgz`.
fn npm_download(segments: &[&str]) -> Option<(String, String)> {
    let (name, file) = match segments {
        [name, "-", file] => (name.to_string(), *file),
        [scope, name, "-", file] if scope.starts_with('@') => (format!("{scope}/{name}"), *file),
        _ => return None,
    };
    let basename = name.rsplit('/').next()?;
    let version = file
        .strip_prefix(basename)?
        .strip_prefix('-')?
        .strip_suffix(".tgz")?
        .to_string();
    Some((name, version))
}

/// A wheel (`<name>-<version>(-<build>)?-<python>-<abi>-<platform>.whl`) or a
/// source distribution (`<name>-<version>.tar.gz`, `.zip`, …). The name of an
/// old source distribution may hold dashes, so its version is after the last.
fn pypi_download(file: &str) -> Option<(String, String)> {
    if let Some(stem) = file.strip_suffix(".whl") {
        let parts: Vec<&str> = stem.split('-').collect();
        return (parts.len() >= 5).then(|| (parts[0].to_string(), parts[1].to_string()));
    }
    // The source archive suffixes pip accepts; a longer one before its tail.
    let stem = [
        ".tar.gz",
        ".tar.bz2",
        ".tar.xz",
        ".tar.lzma",
        ".tar.lz",
        ".tgz",
        ".tbz",
        ".txz",
        ".tlz",
        ".zip",
        ".tar",
    ]
    .iter()
    .find_map(|extension| file.strip_suffix(extension))?;
    let (name, version) = stem.rsplit_once('-')?;
    Some((name.to_string(), version.to_string()))
}

/// `/crates/<name>/<name>-<version>.crate`, `/crates/<name>/<version>/download`,
/// or `/api/v1/crates/<name>/<version>/download`.
fn crates_download(segments: &[&str]) -> Option<(String, String)> {
    match segments {
        ["crates", name, file] => {
            let version = file
                .strip_prefix(*name)?
                .strip_prefix('-')?
                .strip_suffix(".crate")?;
            Some((name.to_string(), version.to_string()))
        }
        ["crates", name, version, "download"]
        | ["api", "v1", "crates", name, version, "download"] => {
            Some((name.to_string(), version.to_string()))
        }
        _ => None,
    }
}

/// The name a registry treats as the same package: PEP 503 for PyPI, and for
/// crates.io lower case with `_` read as `-`. An npm name is used as it is.
pub fn normalize_name(ecosystem: PackageEcosystem, name: &str) -> String {
    match ecosystem {
        PackageEcosystem::Npm => name.to_string(),
        PackageEcosystem::Pypi => {
            let mut normalized = String::with_capacity(name.len());
            let mut in_separator = false;
            for c in name.chars() {
                if matches!(c, '-' | '_' | '.') {
                    in_separator = true;
                    continue;
                }
                if in_separator && !normalized.is_empty() {
                    normalized.push('-');
                }
                in_separator = false;
                normalized.push(c.to_ascii_lowercase());
            }
            normalized
        }
        PackageEcosystem::Crates => name.to_ascii_lowercase().replace('_', "-"),
    }
}

/// The key of a package in a [`PackageBlocklist`]: the first eight bytes of
/// the SHA-256 of `<ecosystem>\0<name>`, with `\0<version>` added for a single
/// version. `name` is normalized here, so a list builder can pass the name as
/// its advisory spells it. `version` is not: it must be spelled as the file
/// name spells it (PEP 440 reads `1.0` and `1.0.0` as one version; this does
/// not).
pub fn package_key(ecosystem: PackageEcosystem, name: &str, version: Option<&str>) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(ecosystem.as_str());
    hasher.update([0]);
    hasher.update(normalize_name(ecosystem, name));
    if let Some(version) = version {
        hasher.update([0]);
        hasher.update(version);
    }
    let digest = hasher.finalize();
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(prefix)
}

/// The known-malicious packages, as the embedder supplies them.
#[derive(Debug, Default)]
pub struct PackageBlocklist {
    every_version: Vec<u64>,
    single_versions: Vec<u64>,
}

impl PackageBlocklist {
    pub fn from_keys(mut every_version: Vec<u64>, mut single_versions: Vec<u64>) -> Self {
        every_version.sort_unstable();
        every_version.dedup();
        single_versions.sort_unstable();
        single_versions.dedup();
        Self {
            every_version,
            single_versions,
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let rest = bytes
            .strip_prefix(BLOCKLIST_MAGIC.as_slice())
            .ok_or("the package blocklist does not start with LSPKGBL1")?;
        let (every_version, rest) = read_keys(rest)?;
        let (single_versions, rest) = read_keys(rest)?;
        if !rest.is_empty() {
            return Err("the package blocklist has bytes after its last key".to_string());
        }
        Ok(Self::from_keys(every_version, single_versions))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            BLOCKLIST_MAGIC.len() + 8 + 8 * (self.every_version.len() + self.single_versions.len()),
        );
        out.extend_from_slice(BLOCKLIST_MAGIC);
        for keys in [&self.every_version, &self.single_versions] {
            out.extend_from_slice(&(keys.len() as u32).to_be_bytes());
            for key in keys {
                out.extend_from_slice(&key.to_be_bytes());
            }
        }
        out
    }

    pub fn len(&self) -> usize {
        self.every_version.len() + self.single_versions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// This list without the keys of `remove`, and with the keys of `add`.
    pub fn changed_by(&self, add: &PackageBlocklist, remove: &PackageBlocklist) -> Self {
        let keep = |keys: &[u64], removed: &[u64]| -> Vec<u64> {
            keys.iter()
                .copied()
                .filter(|key| removed.binary_search(key).is_err())
                .collect()
        };
        let mut every_version = keep(&self.every_version, &remove.every_version);
        every_version.extend_from_slice(&add.every_version);
        let mut single_versions = keep(&self.single_versions, &remove.single_versions);
        single_versions.extend_from_slice(&add.single_versions);
        Self::from_keys(every_version, single_versions)
    }

    pub(crate) fn blocks(&self, download: &PackageDownload) -> bool {
        let every = package_key(download.ecosystem, &download.name, None);
        let single = package_key(download.ecosystem, &download.name, Some(&download.version));
        self.every_version.binary_search(&every).is_ok()
            || self.single_versions.binary_search(&single).is_ok()
    }
}

/// A blocklist with the version its sender gave it. The version is opaque: a
/// delta names the version it changes, and the sandbox reports the version it
/// holds when it connects, so it must survive a header as is: 1 to 64
/// characters of `A-Z a-z 0-9 - . _ ~`, and never the word for no list.
#[derive(Debug)]
pub struct VersionedBlocklist {
    version: String,
    list: PackageBlocklist,
}

impl VersionedBlocklist {
    pub fn new(version: String, list: PackageBlocklist) -> Result<Self, String> {
        check_version(&version)?;
        Ok(Self { version, list })
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn list(&self) -> &PackageBlocklist {
        &self.list
    }
}

fn check_version(version: &str) -> Result<(), String> {
    let token = |c: char| c.is_ascii_alphanumeric() || "-._~".contains(c);
    if version.is_empty() || version.len() > 64 || !version.chars().all(token) {
        return Err(format!("the list version {version:?} is not a short token"));
    }
    if version == crate::protocol::NO_PACKAGE_BLOCKLIST {
        return Err(format!("the list version cannot be {version:?}"));
    }
    Ok(())
}

fn read_keys(bytes: &[u8]) -> Result<(Vec<u64>, &[u8]), String> {
    let truncated = || "the package blocklist is truncated".to_string();
    let (count, rest) = bytes.split_first_chunk::<4>().ok_or_else(truncated)?;
    let count = u32::from_be_bytes(*count) as usize;
    let length = count.checked_mul(8).ok_or_else(truncated)?;
    if rest.len() < length {
        return Err(truncated());
    }
    let (keys, rest) = rest.split_at(length);
    let keys = keys
        .chunks_exact(8)
        .map(|chunk| {
            let mut key = [0u8; 8];
            key.copy_from_slice(chunk);
            u64::from_be_bytes(key)
        })
        .collect();
    Ok((keys, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry(host: &str, ecosystem: PackageEcosystem) -> PackageRegistry {
        PackageRegistry {
            host: host.to_string(),
            ecosystem,
            path_prefix: None,
            exclude: Vec::new(),
        }
    }

    fn gate(registries: Vec<PackageRegistry>) -> PackageGate {
        PackageGate::from_policy(&PackageGatePolicy { registries }).unwrap()
    }

    fn npm_gate() -> PackageGate {
        gate(vec![registry("registry.npmjs.org", PackageEcosystem::Npm)])
    }

    fn download(ecosystem: PackageEcosystem, name: &str, version: &str) -> PackageDownload {
        PackageDownload {
            ecosystem,
            name: name.to_string(),
            version: version.to_string(),
        }
    }

    #[test]
    fn an_npm_tarball_is_a_download() {
        assert_eq!(
            npm_gate().download(
                "registry.npmjs.org:443",
                "GET",
                "/left-pad/-/left-pad-1.3.0.tgz"
            ),
            Some(download(PackageEcosystem::Npm, "left-pad", "1.3.0"))
        );
    }

    #[test]
    fn a_scoped_npm_tarball_is_a_download() {
        let gate = npm_gate();
        let expected = Some(download(PackageEcosystem::Npm, "@types/node", "20.1.0"));
        assert_eq!(
            gate.download(
                "registry.npmjs.org",
                "GET",
                "/@types/node/-/node-20.1.0.tgz"
            ),
            expected
        );
        assert_eq!(
            gate.download(
                "registry.npmjs.org",
                "GET",
                "/%40types/node/-/node-20.1.0.tgz"
            ),
            expected
        );
    }

    #[test]
    fn an_absolute_form_target_is_read_by_its_path() {
        assert_eq!(
            npm_gate().download(
                "registry.npmjs.org",
                "GET",
                "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"
            ),
            Some(download(PackageEcosystem::Npm, "left-pad", "1.3.0"))
        );
    }

    #[test]
    fn npm_metadata_is_not_a_download() {
        let gate = npm_gate();
        assert_eq!(
            gate.download("registry.npmjs.org", "GET", "/left-pad"),
            None
        );
        assert_eq!(
            gate.download("registry.npmjs.org", "GET", "/@types/node"),
            None
        );
    }

    #[test]
    fn a_tarball_of_another_name_is_not_a_download() {
        assert_eq!(
            npm_gate().download(
                "registry.npmjs.org",
                "GET",
                "/left-pad/-/right-pad-1.0.0.tgz"
            ),
            None
        );
    }

    #[test]
    fn only_a_read_is_a_download() {
        let gate = npm_gate();
        let path = "/left-pad/-/left-pad-1.3.0.tgz";
        assert!(gate.download("registry.npmjs.org", "HEAD", path).is_some());
        assert_eq!(gate.download("registry.npmjs.org", "PUT", path), None);
    }

    #[test]
    fn another_host_is_not_checked() {
        let gate = npm_gate();
        assert!(!gate.claims_host("example.com:443"));
        assert_eq!(
            gate.download("example.com", "GET", "/left-pad/-/left-pad-1.3.0.tgz"),
            None
        );
    }

    #[test]
    fn a_registry_with_a_port_matches_only_that_port() {
        let gate = gate(vec![registry("npm.internal:8081", PackageEcosystem::Npm)]);
        assert!(gate.claims_host("npm.internal:8081"));
        assert!(!gate.claims_host("npm.internal:443"));
    }

    #[test]
    fn a_path_prefix_is_stripped_before_the_layout_is_read() {
        let gate = gate(vec![PackageRegistry {
            path_prefix: Some("/artifactory/api/npm/npm-remote/".to_string()),
            ..registry("artifactory.acme.internal", PackageEcosystem::Npm)
        }]);
        assert_eq!(
            gate.download(
                "artifactory.acme.internal",
                "GET",
                "/artifactory/api/npm/npm-remote/left-pad/-/left-pad-1.3.0.tgz"
            ),
            Some(download(PackageEcosystem::Npm, "left-pad", "1.3.0"))
        );
        assert_eq!(
            gate.download(
                "artifactory.acme.internal",
                "GET",
                "/left-pad/-/left-pad-1.3.0.tgz"
            ),
            None
        );
        assert_eq!(
            gate.download(
                "artifactory.acme.internal",
                "GET",
                "/artifactory/api/npm/npm-remote-other/left-pad/-/left-pad-1.3.0.tgz"
            ),
            None
        );
    }

    #[test]
    fn an_excluded_name_is_not_a_download() {
        let gate = gate(vec![PackageRegistry {
            exclude: vec!["@acme/*".to_string()],
            ..registry("npm.acme.internal", PackageEcosystem::Npm)
        }]);
        assert_eq!(
            gate.download("npm.acme.internal", "GET", "/@acme/utils/-/utils-1.0.0.tgz"),
            None
        );
        assert!(
            gate.download("npm.acme.internal", "GET", "/left-pad/-/left-pad-1.3.0.tgz")
                .is_some()
        );
    }

    #[test]
    fn a_wheel_and_a_source_distribution_are_downloads() {
        let gate = gate(vec![registry(
            "files.pythonhosted.org",
            PackageEcosystem::Pypi,
        )]);
        assert_eq!(
            gate.download(
                "files.pythonhosted.org",
                "GET",
                "/packages/ab/cd/ef/Typing_Extensions-4.12.2-py3-none-any.whl"
            ),
            Some(download(
                PackageEcosystem::Pypi,
                "typing-extensions",
                "4.12.2"
            ))
        );
        assert_eq!(
            gate.download(
                "files.pythonhosted.org",
                "GET",
                "/packages/ab/cd/ef/python-dateutil-2.8.2.tar.gz"
            ),
            Some(download(PackageEcosystem::Pypi, "python-dateutil", "2.8.2"))
        );
        assert_eq!(
            gate.download(
                "files.pythonhosted.org",
                "GET",
                "/packages/ab/cd/ef/requests-2.32.0-py3-none-any.whl.metadata"
            ),
            None
        );
    }

    #[test]
    fn every_crate_download_layout_is_a_download() {
        let gate = gate(vec![
            registry("static.crates.io", PackageEcosystem::Crates),
            registry("crates.io", PackageEcosystem::Crates),
        ]);
        let expected = Some(download(PackageEcosystem::Crates, "serde-json", "1.0.0"));
        assert_eq!(
            gate.download(
                "static.crates.io",
                "GET",
                "/crates/serde_json/serde_json-1.0.0.crate"
            ),
            expected
        );
        assert_eq!(
            gate.download(
                "static.crates.io",
                "GET",
                "/crates/serde_json/1.0.0/download"
            ),
            expected
        );
        assert_eq!(
            gate.download(
                "crates.io",
                "GET",
                "/api/v1/crates/serde_json/1.0.0/download"
            ),
            expected
        );
        assert_eq!(
            gate.download("crates.io", "GET", "/api/v1/crates/serde_json"),
            None
        );
    }

    #[test]
    fn names_are_normalized_the_way_each_registry_reads_them() {
        assert_eq!(
            normalize_name(PackageEcosystem::Pypi, "Foo__Bar.baz"),
            "foo-bar-baz"
        );
        assert_eq!(
            normalize_name(PackageEcosystem::Crates, "Serde_JSON"),
            "serde-json"
        );
        assert_eq!(
            normalize_name(PackageEcosystem::Npm, "JSONStream"),
            "JSONStream"
        );
    }

    #[test]
    fn a_policy_registry_needs_a_host_and_an_absolute_prefix() {
        let no_host = PackageGatePolicy {
            registries: vec![registry(" ", PackageEcosystem::Npm)],
        };
        assert!(PackageGate::from_policy(&no_host).is_err());
        let relative = PackageGatePolicy {
            registries: vec![PackageRegistry {
                path_prefix: Some("artifactory".to_string()),
                ..registry("a.internal", PackageEcosystem::Npm)
            }],
        };
        assert!(PackageGate::from_policy(&relative).is_err());
    }

    #[test]
    fn the_blocklist_blocks_a_package_in_every_version_or_in_one() {
        let list = PackageBlocklist::from_keys(
            vec![package_key(PackageEcosystem::Pypi, "Evil_Pkg", None)],
            vec![package_key(PackageEcosystem::Npm, "chalk", Some("5.6.1"))],
        );
        assert!(list.blocks(&download(PackageEcosystem::Pypi, "evil-pkg", "0.1")));
        assert!(list.blocks(&download(PackageEcosystem::Npm, "chalk", "5.6.1")));
        assert!(!list.blocks(&download(PackageEcosystem::Npm, "chalk", "5.6.0")));
        assert!(!list.blocks(&download(PackageEcosystem::Npm, "evil-pkg", "0.1")));
    }

    #[test]
    fn the_blocklist_survives_its_wire_format() {
        let list = PackageBlocklist::from_keys(vec![3, 1, 2, 2], vec![9]);
        let read = PackageBlocklist::from_bytes(&list.to_bytes()).unwrap();
        assert_eq!(read.every_version, vec![1, 2, 3]);
        assert_eq!(read.single_versions, vec![9]);
    }

    #[test]
    fn a_change_removes_keys_and_adds_keys() {
        let list = PackageBlocklist::from_keys(vec![1, 2, 3], vec![7, 8]);
        let changed = list.changed_by(
            &PackageBlocklist::from_keys(vec![4], vec![9]),
            &PackageBlocklist::from_keys(vec![2], vec![7]),
        );
        assert_eq!(changed.every_version, vec![1, 3, 4]);
        assert_eq!(changed.single_versions, vec![8, 9]);
    }

    #[test]
    fn a_list_version_must_be_a_short_token_other_than_none() {
        let version = |v: &str| VersionedBlocklist::new(v.to_string(), PackageBlocklist::default());
        assert!(version("0123abcd").is_ok());
        for bad in ["", " v1", "v1 ", "none", "a/b", &"a".repeat(65)] {
            assert!(version(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn package_keys_match_the_host_list_builder() {
        assert_eq!(
            package_key(PackageEcosystem::Npm, "left-pad", None),
            0x2a7ab3d563562f66
        );
        assert_eq!(
            package_key(PackageEcosystem::Npm, "@scope/Pkg", Some("1.0.0")),
            0x18b9a4bccf2d4e41
        );
        assert_eq!(
            package_key(PackageEcosystem::Pypi, "Foo.Bar_baz-", Some("2.0")),
            0x98285f44911f8242
        );
        assert_eq!(
            package_key(PackageEcosystem::Crates, "Serde_JSON", None),
            0x776c7d743c350a1b
        );
    }

    #[test]
    fn a_broken_blocklist_is_refused() {
        let bytes = PackageBlocklist::from_keys(vec![1], vec![]).to_bytes();
        assert!(PackageBlocklist::from_bytes(b"NOTALIST").is_err());
        assert!(PackageBlocklist::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(PackageBlocklist::from_bytes(&trailing).is_err());
    }

    #[test]
    fn percent_encoded_segments_are_read_as_the_origin_decodes_them() {
        assert_eq!(
            npm_gate().download(
                "registry.npmjs.org",
                "GET",
                "/evil%2Dpkg/-/evil%2dpkg-1.0.0.tgz"
            ),
            Some(download(PackageEcosystem::Npm, "evil-pkg", "1.0.0"))
        );
        let pypi = gate(vec![registry(
            "files.pythonhosted.org",
            PackageEcosystem::Pypi,
        )]);
        assert_eq!(
            pypi.download(
                "files.pythonhosted.org",
                "GET",
                "/packages/x/torch-2.1.0%2Bcpu-cp311-cp311-linux_x86_64.whl"
            ),
            Some(download(PackageEcosystem::Pypi, "torch", "2.1.0+cpu"))
        );
    }

    #[test]
    fn the_longest_prefix_on_a_shared_host_reads_the_path() {
        let gate = gate(vec![
            registry("mirror.internal", PackageEcosystem::Pypi),
            PackageRegistry {
                path_prefix: Some("/npm".to_string()),
                ..registry("mirror.internal", PackageEcosystem::Npm)
            },
        ]);
        assert_eq!(
            gate.download(
                "mirror.internal",
                "GET",
                "/npm/left-pad/-/left-pad-1.3.0.tgz"
            ),
            Some(download(PackageEcosystem::Npm, "left-pad", "1.3.0"))
        );
    }

    #[test]
    fn a_path_prefix_is_matched_on_the_decoded_path() {
        let gate = gate(vec![PackageRegistry {
            path_prefix: Some("/api/npm/npm-remote".to_string()),
            ..registry("artifactory.acme.internal", PackageEcosystem::Npm)
        }]);
        assert_eq!(
            gate.download(
                "artifactory.acme.internal",
                "GET",
                "/api/npm/npm%2Dremote/left-pad/-/left-pad-1.3.0.tgz"
            ),
            Some(download(PackageEcosystem::Npm, "left-pad", "1.3.0"))
        );
    }

    #[test]
    fn a_registry_is_matched_however_its_authority_is_spelled() {
        let gate = gate(vec![
            registry("registry.npmjs.org", PackageEcosystem::Npm),
            registry("npm.internal:8081", PackageEcosystem::Npm),
        ]);
        assert!(gate.claims_host("Registry.NPMJS.org.:443"));
        assert!(gate.claims_host("npm.internal.:08081"));
        assert!(
            gate.download(
                "registry.npmjs.org.:443",
                "GET",
                "/left-pad/-/left-pad-1.3.0.tgz"
            )
            .is_some()
        );
    }

    #[test]
    fn a_registry_on_a_default_port_matches_a_target_without_one() {
        let gate = gate(vec![registry(
            "registry.npmjs.org:443",
            PackageEcosystem::Npm,
        )]);
        assert!(gate.claims_host("registry.npmjs.org"));
        assert!(gate.claims_host("registry.npmjs.org:443"));
    }

    #[test]
    fn every_source_archive_pip_accepts_is_a_download() {
        let gate = gate(vec![registry(
            "files.pythonhosted.org",
            PackageEcosystem::Pypi,
        )]);
        for file in ["demo-1.0.tar", "demo-1.0.txz", "demo-1.0.tar.lzma"] {
            assert_eq!(
                gate.download(
                    "files.pythonhosted.org",
                    "GET",
                    &format!("/packages/{file}")
                ),
                Some(download(PackageEcosystem::Pypi, "demo", "1.0")),
                "{file}"
            );
        }
    }

    #[test]
    fn an_encoded_path_prefix_matches_its_decoded_requests() {
        let gate = gate(vec![PackageRegistry {
            path_prefix: Some("/npm%20mirror".to_string()),
            ..registry("mirror.internal", PackageEcosystem::Npm)
        }]);
        assert!(
            gate.download(
                "mirror.internal",
                "GET",
                "/npm%20mirror/left-pad/-/left-pad-1.3.0.tgz"
            )
            .is_some()
        );
    }

    #[test]
    fn an_exclude_pattern_is_normalized_as_names_are() {
        let gate = gate(vec![PackageRegistry {
            exclude: vec!["Acme_*".to_string()],
            ..registry("pypi.acme.internal", PackageEcosystem::Pypi)
        }]);
        assert_eq!(
            gate.download(
                "pypi.acme.internal",
                "GET",
                "/packages/acme_utils-1.0.tar.gz"
            ),
            None
        );
    }

    #[test]
    fn a_registry_host_must_be_a_host_name_with_an_optional_port() {
        for host in ["npm.internal", "npm.internal:8081", "*.npm.internal"] {
            assert!(check_host(host).is_ok(), "{host}");
        }
        for host in [
            "https://npm.internal",
            "npm.internal/npm",
            "npm.internal:http",
            "npm.internal:0",
            "*.npm.internal:8081",
            "registry.*",
            "npm.*.internal",
            ":8081",
            " ",
        ] {
            assert!(check_host(host).is_err(), "{host}");
        }
    }

    #[test]
    fn the_key_is_the_one_a_list_builder_computes() {
        // printf 'npm\0left-pad' | sha256sum | cut -c1-16
        assert_eq!(
            package_key(PackageEcosystem::Npm, "left-pad", None),
            0x2a7a_b3d5_6356_2f66
        );
    }
}
