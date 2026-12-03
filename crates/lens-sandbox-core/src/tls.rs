//! The rustls crypto of the sandbox: aws-lc-rs, the provider with ML-KEM and
//! ML-DSA. Key exchange offers the hybrid X25519MLKEM768 first, so a session
//! recorded today cannot be decrypted later by a quantum computer, and keeps
//! the classical groups for a peer without ML-KEM.

use std::sync::{Arc, LazyLock};

use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, cipher_suite};
#[cfg(feature = "proxy")]
use rustls::{
    ClientConfig, ConfigBuilder, RootCertStore, ServerConfig, client::WantsClientCert,
    server::WantsServerCert,
};

pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: LazyLock<Arc<CryptoProvider>> =
        LazyLock::new(|| Arc::new(aws_lc_rs::default_provider()));
    PROVIDER.clone()
}

/// tonic and tokio-tungstenite build their TLS from the process default, so a
/// process that embeds this crate calls this once, before it connects.
pub fn install_provider() -> Result<(), Arc<CryptoProvider>> {
    aws_lc_rs::default_provider().install_default()
}

/// Both ends of the channel are ours, so it takes TLS 1.3 with a 256-bit
/// cipher only. The runtime installs it as its process default.
pub fn channel_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        ..aws_lc_rs::default_provider()
    }
}

#[cfg(feature = "proxy")]
pub(crate) fn client_config(
    roots: RootCertStore,
) -> Result<ConfigBuilder<ClientConfig, WantsClientCert>, rustls::Error> {
    Ok(ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots))
}

#[cfg(feature = "proxy")]
pub(crate) fn server_config() -> Result<ConfigBuilder<ServerConfig, WantsServerCert>, rustls::Error>
{
    Ok(ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn key_exchange_offers_the_ml_kem_hybrid_first() {
        let groups: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups[0], NamedGroup::X25519MLKEM768);
        assert!(groups.contains(&NamedGroup::X25519), "{groups:?}");
    }

    #[test]
    fn the_channel_takes_no_128_bit_cipher() {
        let suites: Vec<_> = channel_provider()
            .cipher_suites
            .iter()
            .map(|s| s.suite())
            .collect();
        assert_eq!(
            suites,
            [
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ]
        );
        assert_eq!(
            channel_provider().kx_groups[0].name(),
            NamedGroup::X25519MLKEM768
        );
    }
}
