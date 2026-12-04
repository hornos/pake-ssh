//! Post-quantum transport policy for the default protocol v2.
//!
//! Protocol v2 already gets its confidentiality, integrity and peer
//! authentication from ML-KEM-768 + a high-entropy pre-shared code (see
//! `crypto::derive_pq_session_keys` and `framing`). This module hardens the
//! remaining TLS layers so a quantum attacker cannot downgrade them:
//!
//! * iroh QUIC (peer-to-peer and relay) uses rustls with **only** the hybrid
//!   `X25519MLKEM768` key-exchange group and TLS 1.3.
//! * The same policy is applied to the Nostr / Wormhole WebSocket TLS
//!   connections that carry the public handshake transcript.
//! * Only TLS 1.3 AEAD suites are offered, with the 256-bit ones
//!   (AES-256-GCM, ChaCha20-Poly1305) preferred. AES-128-GCM must remain
//!   listed because QUIC derives its initial-packet keys with it; those
//!   packets carry no secret that is not already protected by the v2
//!   app-layer AEAD.
//!
//! The hybrid group is the interoperable way to be post-quantum in TLS
//! today: the classical X25519 share does not weaken the result because an
//! attacker must also recover the ML-KEM secret. This mode fails closed
//! when a peer or relay cannot negotiate it.

use crate::error::{AppError, Result};
use std::sync::Arc;

/// A rustls provider restricted to post-quantum-safe transport primitives.
///
/// Signature algorithms are left at the aws-lc-rs defaults because iroh's
/// node identity is still Ed25519 (an upstream limitation). That signature
/// is not the security root in v2: the ML-KEM + PSK handshake and the
/// app-layer AEAD authenticate every byte that matters.
pub fn strict_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    // QUIC's initial-packet keys are fixed to AES-128-GCM by RFC 9001, so
    // that suite must stay available. Offer the 256-bit AEAD suites first so
    // a peer that follows our preference negotiates them; the relay/TLS
    // layer only ever carries already-encrypted v2 payloads anyway.
    provider.cipher_suites.retain(|suite| {
        matches!(
            suite.suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                | rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
        )
    });
    provider
        .cipher_suites
        .sort_by_key(|suite| match suite.suite() {
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 => 0,
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => 1,
            _ => 2,
        });
    Arc::new(provider)
}

/// Build the rustls client configuration used by the signaling sockets.
///
/// `pqc_only` selects the strict provider and restricts the protocol to TLS
/// 1.3. The legacy mode keeps the pre-v2 ring defaults.
pub fn client_config(pqc_only: bool) -> Result<Arc<rustls::ClientConfig>> {
    let provider = if pqc_only {
        strict_provider()
    } else {
        Arc::new(rustls::crypto::ring::default_provider())
    };
    let builder = rustls::ClientConfig::builder_with_provider(provider);
    let builder = if pqc_only {
        builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| AppError::Runtime(format!("TLS 1.3 setup: {e}")))?
    } else {
        builder
            .with_safe_default_protocol_versions()
            .map_err(|e| AppError::Runtime(format!("TLS setup: {e}")))?
    };
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Ok(Arc::new(
        builder.with_root_certificates(roots).with_no_client_auth(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_provider_is_pq_only() {
        let provider = strict_provider();
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert!(!provider.cipher_suites.is_empty());
        assert_eq!(
            provider.cipher_suites[0].suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        );
        for suite in &provider.cipher_suites {
            assert!(matches!(
                suite.suite(),
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                    | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                    | rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
            ));
        }
    }

    #[test]
    fn client_configs_build() {
        assert!(client_config(false).is_ok());
        assert!(client_config(true).is_ok());
    }
}
