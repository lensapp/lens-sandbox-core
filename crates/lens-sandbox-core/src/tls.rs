//! The rustls crypto provider of every TLS connection, which offers the hybrid post-quantum key exchange first.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, ConfigBuilder, ServerConfig, WantsVerifier};

/// The aws-lc-rs provider, whose first key exchange group is X25519MLKEM768.
pub fn provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// A client config builder over [`provider`] with the safe default protocol versions.
pub fn client_config() -> Result<ConfigBuilder<ClientConfig, WantsVerifier>, rustls::Error> {
    ClientConfig::builder_with_provider(Arc::new(provider())).with_safe_default_protocol_versions()
}

/// A client config over [`provider`] that trusts `roots` and presents no client certificate.
pub fn client_config_trusting(roots: rustls::RootCertStore) -> Result<ClientConfig, rustls::Error> {
    Ok(client_config()?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// A server config builder over [`provider`] with the safe default protocol versions.
pub fn server_config() -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, rustls::Error> {
    ServerConfig::builder_with_provider(Arc::new(provider())).with_safe_default_protocol_versions()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_the_provider_when_a_handshake_starts_then_the_hybrid_post_quantum_group_comes_first() {
        let groups = provider().kx_groups;

        assert_eq!(groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn given_trusted_roots_when_the_client_config_is_built_then_the_hybrid_post_quantum_group_comes_first()
     {
        let config = client_config_trusting(rustls::RootCertStore::empty()).unwrap();

        assert_eq!(
            config.crypto_provider().kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }
}
