use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ML_DSA_65, SignatureAlgorithm,
};
use rustls::SignatureScheme;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};

const CA_BUNDLE_PATH: &str = "/etc/ssl/certs/ca-certificates.crt";

/// `update-ca-certificates` (Debian, Ubuntu, Alpine) builds the bundle again
/// from this directory, for example when apt upgrades `ca-certificates`. The
/// copy appended to the bundle is lost then; the copy here is not.
const CA_SOURCE_DIR: &str = "/usr/local/share/ca-certificates";
const CA_DROPIN_PREFIX: &str = "lens-sandbox-";

/// Install each certificate of a CA PEM bundle into the host's trust store.
/// Idempotent — same PEM installed twice is a no-op.
pub fn install_ca_cert(pem: &str) {
    TrustStore::host().install(pem);
}

/// Where a CA goes for the workload to trust it, and which CAs went there.
pub(crate) struct TrustStore {
    paths: Option<TrustStorePaths>,
    /// The CAs this store installed, by PEM hash; `None` until its first
    /// install, which sweeps the drop-ins an earlier process left.
    installed: Mutex<Option<HashSet<u64>>>,
}

struct TrustStorePaths {
    bundle: PathBuf,
    source_dir: PathBuf,
}

impl TrustStore {
    /// The host's trust store, one per process, so a process installs each CA,
    /// and sweeps the drop-ins of an earlier one, once.
    pub(crate) fn host() -> Arc<Self> {
        static HOST: OnceLock<Arc<TrustStore>> = OnceLock::new();
        HOST.get_or_init(|| Arc::new(Self::at(CA_BUNDLE_PATH, CA_SOURCE_DIR)))
            .clone()
    }

    fn at(bundle: impl Into<PathBuf>, source_dir: impl Into<PathBuf>) -> Self {
        Self {
            paths: Some(TrustStorePaths {
                bundle: bundle.into(),
                source_dir: source_dir.into(),
            }),
            installed: Mutex::new(None),
        }
    }

    /// A store that writes nowhere: a test's, or a host's whose guest trusts the CA instead.
    pub(crate) fn nowhere() -> Self {
        Self {
            paths: None,
            installed: Mutex::new(None),
        }
    }

    /// One drop-in for each certificate: `openssl rehash` skips a file that
    /// holds more than one.
    pub(crate) fn install(&self, bundle: &str) {
        const END: &str = "-----END CERTIFICATE-----";
        let pems: Vec<&str> = bundle
            .split_inclusive(END)
            .filter(|pem| pem.contains(END))
            .map(str::trim)
            .collect();
        if pems.is_empty() {
            tracing::warn!("the CA PEM holds no certificate, so nothing was installed");
        }
        for pem in pems {
            self.install_one(pem);
        }
    }

    fn install_one(&self, pem: &str) {
        use std::hash::{Hash, Hasher};
        let Some(paths) = &self.paths else {
            return;
        };
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        pem.hash(&mut hasher);
        let hash = hasher.finish();

        let mut guard = self.installed.lock().unwrap();
        if guard.is_none() {
            remove_stale_ca_dropins(&paths.source_dir);
        }
        let set = guard.get_or_insert_with(HashSet::new);
        if !set.insert(hash) {
            tracing::debug!("CA cert already installed, skipping");
            return;
        }
        drop(guard);

        if let Err(e) = write_ca_dropin(pem, hash, &paths.source_dir) {
            tracing::warn!(
                "failed to write CA cert into {}: {e}",
                paths.source_dir.display()
            );
        }
        if write_ca_cert(pem, &paths.bundle).is_err() {
            let mut guard = self.installed.lock().unwrap();
            if let Some(set) = guard.as_mut() {
                set.remove(&hash);
            }
        }
    }
}

fn write_ca_cert(pem: &str, ca_bundle_path: &Path) -> std::io::Result<()> {
    use std::fs::OpenOptions;
    use std::io::Write;

    let shown = ca_bundle_path.display();
    let mut f = OpenOptions::new()
        .append(true)
        .open(ca_bundle_path)
        .map_err(|e| {
            tracing::error!("failed to open {shown} for appending: {e}");
            e
        })?;
    writeln!(f, "\n{pem}").map_err(|e| {
        tracing::error!("failed to append CA cert to {shown}: {e}");
        e
    })?;
    tracing::info!("proxy CA cert installed into {shown}");
    Ok(())
}

fn write_ca_dropin(pem: &str, hash: u64, dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::write(
        dir.join(format!("{CA_DROPIN_PREFIX}{hash:016x}.crt")),
        format!("{pem}\n"),
    )
}

/// A drop-in outlives the process when the rootfs does, and a rebuild of the
/// bundle would trust its CA again. Its key died with that process.
fn remove_stale_ca_dropins(ca_source_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(ca_source_dir) else {
        return;
    };
    for path in entries.flatten().map(|entry| entry.path()) {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if name.starts_with(CA_DROPIN_PREFIX) && name.ends_with(".crt") {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Upper bound on cached per-host MITM certs. A guest under a permissive or
/// wildcard policy can iterate distinct SNIs; without a bound each forces a
/// fresh keygen+sign and a permanent entry, growing RSS without limit. The
/// cap keeps memory flat (a few hundred P-256 and ML-DSA-65 pairs is a few MB) while still
/// covering the working set of any realistic workload.
const CERT_CACHE_CAPACITY: usize = 256;

/// Capacity-bounded LRU of signed domain certs. On overflow the
/// least-recently-used entry is evicted; a subsequent miss regenerates it.
///
/// Recency is tracked with a monotonic logical clock stamped onto each entry,
/// rather than a recency list. A cache hit (the per-handshake hot path) is then
/// O(1) — it just bumps the entry's tick — and the only O(n) scan is the
/// least-recently-used search, which runs solely on an over-capacity insert.
struct DomainCertCache {
    entries: HashMap<String, CacheEntry>,
    /// Logical clock; incremented on every access so the smallest `last_used`
    /// is the least-recently-used entry. u64 is effectively unwrappable here
    /// (2^64 accesses), but `wrapping_add` keeps it panic-free regardless.
    clock: u64,
    capacity: usize,
}

struct CacheEntry {
    keys: DomainKeys,
    last_used: u64,
}

impl DomainCertCache {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            clock: 0,
            capacity,
        }
    }

    fn tick(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    fn get(&mut self, hostname: &str) -> Option<DomainKeys> {
        let tick = self.tick();
        let entry = self.entries.get_mut(hostname)?;
        entry.last_used = tick;
        Some(entry.keys.clone())
    }

    fn insert(&mut self, hostname: String, keys: DomainKeys) {
        let last_used = self.tick();
        let is_new = self
            .entries
            .insert(hostname, CacheEntry { keys, last_used })
            .is_none();
        // Only a genuinely new key can grow the map past capacity; overwriting
        // an existing host just refreshes its certs and recency.
        if is_new && self.entries.len() > self.capacity {
            self.evict_lru();
        }
    }

    /// Drop the entry with the smallest `last_used`. O(n) over the map, but
    /// reached only when an insert overflows capacity — never on a cache hit.
    fn evict_lru(&mut self) {
        if let Some(victim) = self
            .entries
            .iter()
            .min_by_key(|(_host, entry)| entry.last_used)
            .map(|(host, _entry)| host.clone())
        {
            self.entries.remove(&victim);
        }
    }
}

/// Normalize an SNI/hostname for use as a cache key and certificate SAN: DNS
/// names are case-insensitive (RFC 4343) and an absolute name's trailing dot is
/// not significant, so fold both away. Without this, case/trailing-dot
/// permutations of one allowed host (`Host`, `HOST.`, `host`) would each take a
/// distinct cache slot, letting a guest thrash the bounded cache and evict the
/// legitimate working set.
fn normalize_host(hostname: &str) -> String {
    hostname
        .strip_suffix('.')
        .unwrap_or(hostname)
        .to_ascii_lowercase()
}

/// The certificates and private keys of an [`EphemeralCa`]. Whoever reads it
/// can sign for every host that the workload talks to.
#[derive(Serialize, Deserialize)]
pub struct SavedCa {
    classical: SavedAuthority,
    post_quantum: SavedAuthority,
}

#[derive(Serialize, Deserialize)]
struct SavedAuthority {
    cert_pem: String,
    key_pkcs8: Vec<u8>,
}

struct Authority {
    issuer: Issuer<'static, KeyPair>,
    cert: CertificateDer<'static>,
    cert_pem: String,
}

impl Authority {
    fn new(
        algorithm: &'static SignatureAlgorithm,
        common_name: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        // Strict OpenSSL verification (X509_V_FLAG_X509_STRICT) requires a CA to
        // carry keyUsage with keyCertSign; without it the chain is rejected.
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        let key = KeyPair::generate_for(algorithm)?;
        let cert = params.self_signed(&key)?;
        Ok(Self {
            cert: cert.der().clone(),
            cert_pem: cert.pem(),
            issuer: Issuer::new(params, key),
        })
    }

    fn save(&self) -> SavedAuthority {
        SavedAuthority {
            cert_pem: self.cert_pem.clone(),
            key_pkcs8: self.issuer.key().serialize_der(),
        }
    }

    fn restore(
        saved: SavedAuthority,
        algorithm: &'static SignatureAlgorithm,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let key = KeyPair::from_pkcs8_der_and_sign_algo(&saved.key_pkcs8.into(), algorithm)?;
        let cert = CertificateDer::from_pem_slice(saved.cert_pem.as_bytes())?;
        Ok(Self {
            issuer: Issuer::from_ca_cert_der(&cert, key)?,
            cert,
            cert_pem: saved.cert_pem,
        })
    }

    fn certify(
        &self,
        hostname: &str,
    ) -> Result<Arc<rustls::sign::CertifiedKey>, Box<dyn std::error::Error>> {
        let domain_key = KeyPair::generate_for(self.issuer.key().algorithm())?;
        let mut params = CertificateParams::new(vec![hostname.to_string()])?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, hostname);
        // Strict OpenSSL verification (X509_V_FLAG_X509_STRICT, enabled by some
        // Python TLS stacks) rejects a non-self-signed leaf without an AKI; emit
        // one referencing the CA's subject key identifier, plus the keyUsage and
        // serverAuth EKU a TLS server leaf is expected to carry.
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&domain_key, &self.issuer)?;

        let key_der = PrivatePkcs8KeyDer::from(domain_key.serialize_der());
        let signing_key = crate::tls::provider()
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(key_der))?;
        Ok(Arc::new(rustls::sign::CertifiedKey::new(
            vec![cert.der().clone(), self.cert.clone()],
            signing_key,
        )))
    }
}

/// The two chains for one host. A client that offers ML-DSA-65 in its
/// ClientHello gets the ML-DSA chain; every other client gets ECDSA, so a
/// workload whose TLS stack has no ML-DSA works as before.
#[derive(Debug, Clone)]
pub struct DomainKeys {
    classical: Arc<rustls::sign::CertifiedKey>,
    post_quantum: Arc<rustls::sign::CertifiedKey>,
}

impl DomainKeys {
    fn for_client(&self, offered: &[SignatureScheme]) -> Arc<rustls::sign::CertifiedKey> {
        if offered.contains(&SignatureScheme::ML_DSA_65) {
            self.post_quantum.clone()
        } else {
            self.classical.clone()
        }
    }
}

impl rustls::server::ResolvesServerCert for DomainKeys {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.for_client(client_hello.signature_schemes()))
    }
}

/// Ephemeral CA — generates its CA key pairs on construction, signs domain
/// certs on demand. It is two CAs: ECDSA P-256 for every TLS stack, and
/// ML-DSA-65 for the stacks that verify it. The CA private keys live only in
/// process memory and die with the container, unless the host saves them for a
/// workload that continues in another process.
pub struct EphemeralCa {
    classical: Authority,
    post_quantum: Authority,
    /// Both CA certificates, ECDSA first: the bundle a workload trusts.
    ca_cert_pem: String,
    /// Capacity-bounded LRU of signed domain certs (domain -> both chains).
    domain_cache: Mutex<DomainCertCache>,
}

impl EphemeralCa {
    /// Generate a new ephemeral CA. Call once on sandbox startup.
    pub fn new() -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self::of(
            Authority::new(&PKCS_ECDSA_P256_SHA256, "Lens Sandbox CA")?,
            Authority::new(&PKCS_ML_DSA_65, "Lens Sandbox ML-DSA CA")?,
        ))
    }

    /// The CA that `save` gave, for a workload that already trusts it.
    pub fn restore(saved: SavedCa) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self::of(
            Authority::restore(saved.classical, &PKCS_ECDSA_P256_SHA256)?,
            Authority::restore(saved.post_quantum, &PKCS_ML_DSA_65)?,
        ))
    }

    pub fn save(&self) -> SavedCa {
        SavedCa {
            classical: self.classical.save(),
            post_quantum: self.post_quantum.save(),
        }
    }

    fn of(classical: Authority, post_quantum: Authority) -> Self {
        Self {
            ca_cert_pem: format!("{}{}", classical.cert_pem, post_quantum.cert_pem),
            classical,
            post_quantum,
            domain_cache: Mutex::new(DomainCertCache::new(CERT_CACHE_CAPACITY)),
        }
    }

    /// Both CA certificates as one PEM bundle, for the workload to trust.
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Get or generate the TLS certificates for a domain, signed by this CA.
    /// Results are cached in a bounded LRU (see [`CERT_CACHE_CAPACITY`]); an
    /// entry may be evicted under cache pressure and regenerated on a later
    /// request, so callers must not assume a stable `Arc` across calls.
    pub fn certified_keys_for_domain(
        &self,
        hostname: &str,
    ) -> Result<DomainKeys, Box<dyn std::error::Error>> {
        let hostname = normalize_host(hostname);
        if let Some(keys) = self.domain_cache.lock().unwrap().get(&hostname) {
            return Ok(keys);
        }
        let keys = DomainKeys {
            classical: self.classical.certify(&hostname)?,
            post_quantum: self.post_quantum.certify(&hostname)?,
        };
        self.domain_cache
            .lock()
            .unwrap()
            .insert(hostname, keys.clone());
        Ok(keys)
    }

    /// The ECDSA chain for a domain, which every TLS stack verifies.
    pub fn certified_key_for_domain(
        &self,
        hostname: &str,
    ) -> Result<Arc<rustls::sign::CertifiedKey>, Box<dyn std::error::Error>> {
        Ok(self.certified_keys_for_domain(hostname)?.classical)
    }

    #[cfg(test)]
    fn cache_len(&self) -> usize {
        self.domain_cache.lock().unwrap().entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_ca_cert_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca-certificates.crt");
        std::fs::write(&path, "").unwrap();

        let pem = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----";
        let store = TrustStore::at(&path, dir.path().join("source"));

        store.install(pem);
        store.install(pem);

        let contents = std::fs::read_to_string(&path).unwrap();
        assert_eq!(contents.matches("BEGIN CERTIFICATE").count(), 1);
    }

    #[test]
    fn distinct_domains_under_cap_all_cache() {
        // Up to the cap, every distinct domain is retained — a second call
        // for the same domain returns the identical Arc (a cache hit, no
        // regeneration).
        let ca = EphemeralCa::new().unwrap();
        let mut keys = Vec::new();
        for i in 0..CERT_CACHE_CAPACITY {
            keys.push(
                ca.certified_key_for_domain(&format!("h{i}.example"))
                    .unwrap(),
            );
        }
        for (i, first) in keys.iter().enumerate() {
            let again = ca
                .certified_key_for_domain(&format!("h{i}.example"))
                .unwrap();
            assert!(
                Arc::ptr_eq(first, &again),
                "domain h{i} should still be cached (same Arc)"
            );
        }
        assert_eq!(ca.cache_len(), CERT_CACHE_CAPACITY);
    }

    #[test]
    fn cache_evicts_oldest_past_capacity_and_regenerates() {
        // Filling past the cap evicts the least-recently-used entry (the
        // first domain). Re-requesting it is a miss → a freshly generated
        // Arc, not the original.
        let ca = EphemeralCa::new().unwrap();
        let oldest = ca.certified_key_for_domain("oldest.example").unwrap();
        for i in 0..CERT_CACHE_CAPACITY {
            ca.certified_key_for_domain(&format!("h{i}.example"))
                .unwrap();
        }
        assert_eq!(
            ca.cache_len(),
            CERT_CACHE_CAPACITY,
            "cache must not grow past its capacity"
        );
        let regenerated = ca.certified_key_for_domain("oldest.example").unwrap();
        assert!(
            !Arc::ptr_eq(&oldest, &regenerated),
            "evicted domain must be regenerated as a new cert, not the original Arc"
        );
    }

    #[test]
    fn cache_hit_does_not_grow_or_regenerate() {
        // Repeated requests for one domain are hits: the cache stays at one
        // entry and hands back the same Arc every time.
        let ca = EphemeralCa::new().unwrap();
        let first = ca.certified_key_for_domain("repeat.example").unwrap();
        for _ in 0..50 {
            let again = ca.certified_key_for_domain("repeat.example").unwrap();
            assert!(Arc::ptr_eq(&first, &again));
        }
        assert_eq!(ca.cache_len(), 1);
    }

    #[test]
    fn recently_used_entry_survives_eviction() {
        // LRU, not FIFO: touching the oldest entry before overflow makes a
        // different entry the eviction victim.
        let ca = EphemeralCa::new().unwrap();
        let kept = ca.certified_key_for_domain("kept.example").unwrap();
        for i in 0..(CERT_CACHE_CAPACITY - 1) {
            ca.certified_key_for_domain(&format!("h{i}.example"))
                .unwrap();
        }
        // Touch "kept" so it's the most-recently-used, then overflow by one.
        let kept_touch = ca.certified_key_for_domain("kept.example").unwrap();
        assert!(Arc::ptr_eq(&kept, &kept_touch));
        ca.certified_key_for_domain("overflow.example").unwrap();

        let kept_after = ca.certified_key_for_domain("kept.example").unwrap();
        assert!(
            Arc::ptr_eq(&kept, &kept_after),
            "the recently-used entry must survive; h0 should have been evicted instead"
        );
    }

    #[test]
    fn host_normalization_dedups_case_and_trailing_dot() {
        // Case and a trailing dot are not significant in DNS names, so all
        // these variants must resolve to one cache entry and the same Arc —
        // otherwise a guest could thrash the bounded cache with permutations
        // of a single allowed host and evict the legitimate working set.
        let ca = EphemeralCa::new().unwrap();
        let base = ca.certified_key_for_domain("api.example").unwrap();
        for variant in ["API.EXAMPLE", "Api.Example.", "api.example."] {
            let again = ca.certified_key_for_domain(variant).unwrap();
            assert!(
                Arc::ptr_eq(&base, &again),
                "{variant} must hit the same cache entry as api.example"
            );
        }
        assert_eq!(ca.cache_len(), 1);
    }

    fn both_chains(hostname: &str) -> [Arc<rustls::sign::CertifiedKey>; 2] {
        let keys = EphemeralCa::new()
            .unwrap()
            .certified_keys_for_domain(hostname)
            .unwrap();
        [keys.classical, keys.post_quantum]
    }

    fn holds(der: &[u8], oid: &[u8]) -> bool {
        der.windows(oid.len()).any(|w| w == oid)
    }

    // ecdsa-with-SHA256 (1.2.840.10045.4.3.2) and id-ml-dsa-65
    // (2.16.840.1.101.3.4.3.18), DER-encoded.
    const ECDSA_SHA256_OID: [u8; 10] = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
    const ML_DSA_65_OID: [u8; 11] = [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
    ];

    #[test]
    fn each_chain_is_signed_with_its_own_algorithm() {
        let [classical, post_quantum] = both_chains("api.example");
        for cert in &classical.cert {
            assert!(holds(cert, &ECDSA_SHA256_OID) && !holds(cert, &ML_DSA_65_OID));
        }
        for cert in &post_quantum.cert {
            assert!(holds(cert, &ML_DSA_65_OID) && !holds(cert, &ECDSA_SHA256_OID));
        }
    }

    #[test]
    fn only_a_client_that_offers_ml_dsa_gets_the_ml_dsa_chain() {
        let ca = EphemeralCa::new().unwrap();
        let keys = ca.certified_keys_for_domain("api.example").unwrap();
        let ecdsa = [
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
        ];
        assert!(Arc::ptr_eq(&keys.for_client(&ecdsa), &keys.classical));
        assert!(Arc::ptr_eq(&keys.for_client(&[]), &keys.classical));
        let with_ml_dsa = [
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ML_DSA_65,
        ];
        assert!(Arc::ptr_eq(
            &keys.for_client(&with_ml_dsa),
            &keys.post_quantum
        ));
    }

    #[test]
    fn each_ca_of_the_bundle_gets_its_own_drop_in() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("ca-certificates.crt");
        std::fs::write(&bundle, "").unwrap();
        let source_dir = dir.path().join("source");
        let ca = EphemeralCa::new().unwrap();
        assert_eq!(ca.ca_cert_pem().matches("BEGIN CERTIFICATE").count(), 2);

        TrustStore::at(&bundle, &source_dir).install(ca.ca_cert_pem());

        let drop_ins: Vec<String> = std::fs::read_dir(&source_dir)
            .unwrap()
            .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
            .collect();
        assert_eq!(drop_ins.len(), 2);
        for drop_in in &drop_ins {
            assert_eq!(drop_in.matches("BEGIN CERTIFICATE").count(), 1, "{drop_in}");
            assert!(
                drop_in.ends_with("-----END CERTIFICATE-----\n"),
                "{drop_in}"
            );
        }
        let trusted = std::fs::read_to_string(&bundle).unwrap();
        assert_eq!(trusted.matches("BEGIN CERTIFICATE").count(), 2);
    }

    fn without_ml_dsa() -> rustls::crypto::CryptoProvider {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let algorithms = provider.signature_verification_algorithms;
        let mapping: Vec<_> = algorithms
            .mapping
            .iter()
            .filter(|(scheme, _)| {
                !matches!(
                    scheme,
                    SignatureScheme::ML_DSA_44
                        | SignatureScheme::ML_DSA_65
                        | SignatureScheme::ML_DSA_87
                )
            })
            .copied()
            .collect();
        rustls::crypto::CryptoProvider {
            signature_verification_algorithms: rustls::crypto::WebPkiSupportedAlgorithms {
                all: algorithms.all,
                mapping: Box::leak(mapping.into_boxed_slice()),
            },
            ..provider
        }
    }

    /// The leaf a client with `provider` gets, after it verified the chain
    /// against `trusted_pem`.
    fn served_leaf(
        ca: &EphemeralCa,
        trusted_pem: &str,
        provider: rustls::crypto::CryptoProvider,
    ) -> Vec<u8> {
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(trusted_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_config = crate::tls::server_config()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(
                ca.certified_keys_for_domain("api.example").unwrap(),
            ));
        let mut client = rustls::Connection::from(
            rustls::ClientConnection::new(
                Arc::new(client_config),
                "api.example".try_into().unwrap(),
            )
            .unwrap(),
        );
        let mut server = rustls::Connection::from(
            rustls::ServerConnection::new(Arc::new(server_config)).unwrap(),
        );
        while client.is_handshaking() || server.is_handshaking() {
            transfer(&mut client, &mut server);
            transfer(&mut server, &mut client);
        }
        client.peer_certificates().unwrap()[0].to_vec()
    }

    /// `read_tls` takes at most one buffer of records at a time, and an
    /// ML-DSA flight is larger than that.
    fn transfer(from: &mut rustls::Connection, to: &mut rustls::Connection) {
        let mut wire = Vec::new();
        from.write_tls(&mut wire).unwrap();
        let mut rest = wire.as_slice();
        while !rest.is_empty() {
            to.read_tls(&mut rest).unwrap();
            to.process_new_packets().unwrap();
        }
    }

    #[test]
    fn a_client_without_ml_dsa_verifies_the_ecdsa_chain() {
        let ca = EphemeralCa::new().unwrap();
        let keys = ca.certified_keys_for_domain("api.example").unwrap();
        assert_eq!(
            served_leaf(&ca, ca.ca_cert_pem(), without_ml_dsa()),
            keys.classical.cert[0].to_vec()
        );
    }

    #[test]
    fn a_client_with_ml_dsa_verifies_the_ml_dsa_chain() {
        let ca = EphemeralCa::new().unwrap();
        let keys = ca.certified_keys_for_domain("api.example").unwrap();
        assert_eq!(
            served_leaf(
                &ca,
                ca.ca_cert_pem(),
                rustls::crypto::aws_lc_rs::default_provider()
            ),
            keys.post_quantum.cert[0].to_vec()
        );
    }

    #[test]
    fn a_client_that_trusts_a_ca_verifies_both_chains_of_its_restored_copy() {
        let ca = EphemeralCa::new().unwrap();
        let restore = |ca: &EphemeralCa| {
            let saved = serde_json::to_string(&ca.save()).unwrap();
            EphemeralCa::restore(serde_json::from_str(&saved).unwrap()).unwrap()
        };

        // Two times, as a workload may move again.
        let restored = restore(&restore(&ca));

        assert_eq!(restored.ca_cert_pem(), ca.ca_cert_pem());
        let keys = restored.certified_keys_for_domain("api.example").unwrap();
        for (provider, chain) in [
            (without_ml_dsa(), &keys.classical),
            (
                rustls::crypto::aws_lc_rs::default_provider(),
                &keys.post_quantum,
            ),
        ] {
            assert_eq!(
                served_leaf(&restored, ca.ca_cert_pem(), provider),
                chain.cert[0].to_vec()
            );
        }
    }

    #[test]
    fn a_saved_ca_with_keys_of_the_wrong_algorithm_is_refused() {
        let mut saved = EphemeralCa::new().unwrap().save();
        std::mem::swap(
            &mut saved.classical.key_pkcs8,
            &mut saved.post_quantum.key_pkcs8,
        );
        assert!(EphemeralCa::restore(saved).is_err());
    }

    #[test]
    fn domain_leaf_carries_authority_key_identifier() {
        // Strict OpenSSL verification rejects a non-self-signed leaf that lacks
        // an AKI extension (`CERTIFICATE_VERIFY_FAILED: Missing Authority Key
        // Identifier`). The MITM leaf must carry one or those TLS stacks fail.
        for ck in both_chains("api.anthropic.com") {
            let leaf = ck.cert[0].as_ref();
            // authorityKeyIdentifier OID 2.5.29.35, DER-encoded as `06 03 55 1D 23`.
            const AKI_OID: [u8; 5] = [0x06, 0x03, 0x55, 0x1D, 0x23];
            assert!(
                leaf.windows(5).any(|w| w == AKI_OID),
                "leaf cert is missing the authorityKeyIdentifier extension"
            );
        }
    }

    #[test]
    fn ca_carries_subject_key_identifier_for_the_aki_to_reference() {
        // The leaf's AKI points at the CA's SKI; without the SKI the chain
        // identifier linkage strict mode wants is broken.
        for ck in both_chains("api.anthropic.com") {
            let ca_der = ck.cert[1].as_ref();
            // subjectKeyIdentifier OID 2.5.29.14, DER-encoded as `06 03 55 1D 0E`.
            const SKI_OID: [u8; 5] = [0x06, 0x03, 0x55, 0x1D, 0x0E];
            assert!(
                ca_der.windows(5).any(|w| w == SKI_OID),
                "CA cert is missing the subjectKeyIdentifier extension"
            );
        }
    }

    #[test]
    fn ca_carries_key_usage_extension() {
        // Strict OpenSSL fails the chain with "CA cert does not include key
        // usage extension" unless the CA advertises keyUsage (keyCertSign).
        for ck in both_chains("api.anthropic.com") {
            let ca_der = ck.cert[1].as_ref();
            // keyUsage OID 2.5.29.15, DER-encoded as `06 03 55 1D 0F`.
            const KEY_USAGE_OID: [u8; 5] = [0x06, 0x03, 0x55, 0x1D, 0x0F];
            assert!(
                ca_der.windows(5).any(|w| w == KEY_USAGE_OID),
                "CA cert is missing the keyUsage extension"
            );
        }
    }

    #[test]
    fn domain_leaf_carries_extended_key_usage_server_auth() {
        // TLS verifiers expect a server leaf to advertise the serverAuth EKU.
        for ck in both_chains("api.anthropic.com") {
            let leaf = ck.cert[0].as_ref();
            // extendedKeyUsage OID 2.5.29.37, DER-encoded as `06 03 55 1D 25`.
            const EKU_OID: [u8; 5] = [0x06, 0x03, 0x55, 0x1D, 0x25];
            assert!(
                leaf.windows(5).any(|w| w == EKU_OID),
                "leaf cert is missing the extendedKeyUsage extension"
            );
        }
    }

    #[test]
    fn install_ca_cert_allows_multiple_different_certs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca-certificates.crt");
        std::fs::write(&path, "").unwrap();

        let source_dir = dir.path().join("source");
        let store = TrustStore::at(&path, &source_dir);
        store.install("-----BEGIN CERTIFICATE-----\nCA1\n-----END CERTIFICATE-----");
        store.install("-----BEGIN CERTIFICATE-----\nCA2\n-----END CERTIFICATE-----");

        let contents = std::fs::read_to_string(&path).unwrap();
        assert_eq!(contents.matches("BEGIN CERTIFICATE").count(), 2);
        assert!(contents.contains("CA1"));
        assert!(contents.contains("CA2"));
        assert_eq!(std::fs::read_dir(&source_dir).unwrap().count(), 2);
    }

    #[test]
    fn install_ca_cert_writes_a_crt_file_into_the_source_dir() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca-certificates.crt");
        std::fs::write(&path, "").unwrap();
        let source_dir = dir.path().join("usr/local/share/ca-certificates");

        let pem = "-----BEGIN CERTIFICATE-----\nPROXY\n-----END CERTIFICATE-----";
        TrustStore::at(&path, &source_dir).install(pem);

        let sources: Vec<_> = std::fs::read_dir(&source_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(sources.len(), 1);
        assert_eq!(
            sources[0].extension().and_then(|e| e.to_str()),
            Some("crt"),
            "update-ca-certificates reads only *.crt"
        );
        assert_eq!(
            std::fs::read_to_string(&sources[0]).unwrap(),
            format!("{pem}\n")
        );
    }

    #[test]
    fn the_first_install_removes_the_drop_ins_of_an_earlier_process() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca-certificates.crt");
        std::fs::write(&path, "").unwrap();
        let source_dir = dir.path().join("source");
        std::fs::create_dir_all(&source_dir).unwrap();
        std::fs::write(source_dir.join("lens-sandbox-dead.crt"), "dead").unwrap();
        std::fs::write(source_dir.join("corp-root.crt"), "corp").unwrap();

        let store = TrustStore::at(&path, &source_dir);
        store.install("-----BEGIN CERTIFICATE-----\nCA1\n-----END CERTIFICATE-----");
        store.install("-----BEGIN CERTIFICATE-----\nCA2\n-----END CERTIFICATE-----");

        let mut names: Vec<String> = std::fs::read_dir(&source_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names.len(), 3, "{names:?}");
        assert_eq!(names[0], "corp-root.crt");
        assert!(!names.contains(&"lens-sandbox-dead.crt".to_string()));
    }

    #[test]
    fn a_store_sweeps_on_its_own_first_install_whatever_another_store_installed() {
        let other = tempfile::tempdir().unwrap();
        std::fs::write(other.path().join("bundle.crt"), "").unwrap();
        TrustStore::at(other.path().join("bundle.crt"), other.path().join("source"))
            .install("-----BEGIN CERTIFICATE-----\nOTHER\n-----END CERTIFICATE-----");

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("bundle.crt"), "").unwrap();
        let source_dir = dir.path().join("source");
        std::fs::create_dir_all(&source_dir).unwrap();
        std::fs::write(source_dir.join("lens-sandbox-dead.crt"), "dead").unwrap();
        TrustStore::at(dir.path().join("bundle.crt"), &source_dir)
            .install("-----BEGIN CERTIFICATE-----\nMINE\n-----END CERTIFICATE-----");

        assert!(
            !source_dir.join("lens-sandbox-dead.crt").exists(),
            "this store's first install sweeps the drop-in an earlier process left"
        );
    }
}
