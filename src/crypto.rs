//! Session key schedule, key-confirmation MACs, AEAD envelopes and the
//! QUIC stream-binding token (spec §5.3, §6.1).
//!
//! Both peers run SPAKE2 and derive four keys via HKDF-SHA256:
//!
//! ```text
//! salt = serve_nonce || connect_nonce
//! ikm  = K || transcript_hash        (K = SPAKE2 shared secret)
//! k_confirm_connect  = HKDF(…, "pake-ssh/k/confirm-connect/v1")
//! k_confirm_serve    = HKDF(…, "pake-ssh/k/confirm-serve/v1")
//! k_sig_aead         = HKDF(…, "pake-ssh/k/sig-aead/v1")
//! k_quic_psk         = HKDF(…, "pake-ssh/k/quic-psk/v1")
//! ```

use crate::error::{AppError, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub type Key32 = [u8; 32];
pub type Nonce128 = [u8; 16];

/// HKDF-SHA256 output lengths are fixed at 32 bytes for all derived keys.
const KEY_LEN: usize = 32;

/// All four PAKE-derived session keys.
#[derive(Clone)]
pub struct SessionKeys {
    /// Key-confirmation MAC from `connect` to `serve`.
    pub k_confirm_connect: Key32,
    /// Key-confirmation MAC from `serve` to `connect`.
    pub k_confirm_serve: Key32,
    /// Symmetric key for the ChaCha20-Poly1305 envelopes carrying
    /// `EndpointAddr` descriptors and host metadata.
    pub k_sig_aead: Key32,
    /// Pre-shared secret binding the iroh QUIC session to the PAKE exchange.
    pub k_quic_psk: Key32,
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        // Best-effort scrub of key material on teardown.
        for k in [
            &mut self.k_confirm_connect,
            &mut self.k_confirm_serve,
            &mut self.k_sig_aead,
            &mut self.k_quic_psk,
        ] {
            k.fill(0);
        }
    }
}

/// SHA-256 transcript hash over both nonces and both SPAKE2 blinded points.
pub fn transcript_hash(
    serve_nonce: &Nonce128,
    x_star: &[u8],
    connect_nonce: &Nonce128,
    y_star: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"pake-ssh/transcript/v1");
    h.update(serve_nonce);
    h.update(x_star);
    h.update(connect_nonce);
    h.update(y_star);
    h.finalize().into()
}

/// Derive the four session keys from the SPAKE2 shared secret and transcript.
pub fn derive_session_keys(
    spake_shared: &[u8],
    serve_nonce: &Nonce128,
    connect_nonce: &Nonce128,
    x_star: &[u8],
    y_star: &[u8],
) -> SessionKeys {
    let transcript = transcript_hash(serve_nonce, x_star, connect_nonce, y_star);
    let mut salt = Vec::with_capacity(32);
    salt.extend_from_slice(serve_nonce);
    salt.extend_from_slice(connect_nonce);
    let mut ikm = Vec::with_capacity(spake_shared.len() + 32);
    ikm.extend_from_slice(spake_shared);
    ikm.extend_from_slice(&transcript);

    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let expand = |info: &[u8]| -> Key32 {
        let mut k = [0u8; KEY_LEN];
        hk.expand(info, &mut k).expect("32-byte HKDF output is valid");
        k
    };
    SessionKeys {
        k_confirm_connect: expand(b"pake-ssh/k/confirm-connect/v1"),
        k_confirm_serve: expand(b"pake-ssh/k/confirm-serve/v1"),
        k_sig_aead: expand(b"pake-ssh/k/sig-aead/v1"),
        k_quic_psk: expand(b"pake-ssh/k/quic-psk/v1"),
    }
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .expect("HMAC accepts any key length");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// Key-confirmation MAC sent by `connect` (Msg2). Binds both nonces, both
/// blinded points and a domain label under `k_confirm_connect`.
pub fn mac_connect(
    keys: &SessionKeys,
    serve_nonce: &Nonce128,
    x_star: &[u8],
    connect_nonce: &Nonce128,
    y_star: &[u8],
) -> [u8; 32] {
    hmac_sha256(
        &keys.k_confirm_connect,
        &[b"pake-ssh/mac-connect/v1", serve_nonce, x_star, connect_nonce, y_star],
    )
}

/// Key-confirmation MAC sent by `serve` (Msg3), chained over `mac_connect`.
pub fn mac_serve(keys: &SessionKeys, mac_connect: &[u8]) -> [u8; 32] {
    hmac_sha256(
        &keys.k_confirm_serve,
        &[b"pake-ssh/mac-serve/v1", mac_connect],
    )
}

/// Constant-time comparison — never use `==` on MACs.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Seal `plaintext` with ChaCha20-Poly1305 under a fresh random nonce.
/// Envelope layout: `nonce[12] || ciphertext+tag`.
pub fn aead_seal(key: &Key32, plaintext: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    let nonce_bytes: [u8; 12] = rand::random();
    let nonce = Nonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(&nonce, Payload::from(plaintext))
        .expect("in-memory encryption cannot fail");
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    out
}

/// Open a `nonce || ct || tag` envelope. Any tamper is an authentication
/// failure (exit 4 territory), surfaced as `AppError::Auth`.
pub fn aead_open(key: &Key32, envelope: &[u8]) -> Result<Vec<u8>> {
    if envelope.len() < 12 + 16 {
        return Err(AppError::Auth("truncated AEAD envelope".into()));
    }
    let (nonce_bytes, ct) = envelope.split_at(12);
    let cipher = ChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    cipher
        .decrypt(Nonce::from_slice(nonce_bytes), Payload::from(ct))
        .map_err(|_| AppError::Auth("AEAD envelope failed to decrypt".into()))
}

/// The first 32 bytes on every iroh QUIC stream must equal this token
/// (spec §6.1: `HMAC-SHA256(k_quic_psk, "pake-ssh-stream-bind-v1")`),
/// cryptographically binding the transport to the PAKE exchange.
pub fn stream_bind_token(k_quic_psk: &Key32) -> [u8; 32] {
    hmac_sha256(k_quic_psk, &[b"pake-ssh-stream-bind-v1"])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys_for(shared: &[u8]) -> SessionKeys {
        let (n1, n2, x, y): (Nonce128, Nonce128, Vec<u8>, Vec<u8>) = (
            rand::random(),
            rand::random(),
            vec![0xab; 33],
            vec![0xcd; 33],
        );
        derive_session_keys(shared, &n1, &n2, &x, &y)
    }

    #[test]
    fn aead_roundtrip() {
        let k = keys_for(b"shared").k_sig_aead;
        let pt = b"{\"endpoint_id\":\"..\",\"username\":\"alice\"}";
        let env = aead_seal(&k, pt);
        assert_eq!(aead_open(&k, &env).unwrap(), pt.to_vec());
    }

    #[test]
    fn aead_tamper_fails() {
        let k = keys_for(b"shared").k_sig_aead;
        let mut env = aead_seal(&k, b"hello");
        *env.last_mut().unwrap() ^= 1;
        let err = aead_open(&k, &env).unwrap_err();
        assert_eq!(err.exit_code(), 4);
    }

    #[test]
    fn spake2_handshake_and_confirmation_roundtrip() {
        use spake2::{Ed25519Group, Identity, Password, Spake2};
        const ID_A: &[u8] = b"pake-ssh/connect/v1";
        const ID_B: &[u8] = b"pake-ssh/serve/v1";
        let code = b"4321-amber-falcon-velvet";

        let (serve_state, x_star) =
            Spake2::<Ed25519Group>::start_b(&Password::new(code), &Identity::new(ID_A), &Identity::new(ID_B));
        let (connect_state, y_star) =
            Spake2::<Ed25519Group>::start_a(&Password::new(code), &Identity::new(ID_A), &Identity::new(ID_B));

        let k_serve = serve_state.finish(&y_star).unwrap();
        let k_conn = connect_state.finish(&x_star).unwrap();
        assert_eq!(k_serve, k_conn);

        // full key schedule + key confirmation, both viewpoints
        let (n1, n2): (Nonce128, Nonce128) = (rand::random(), rand::random());
        let keys_s = derive_session_keys(&k_serve, &n1, &n2, &x_star, &y_star);
        let keys_c = derive_session_keys(&k_conn, &n1, &n2, &x_star, &y_star);
        assert_eq!(keys_s.k_quic_psk, keys_c.k_quic_psk);
        let mac_c = mac_connect(&keys_c, &n1, &x_star, &n2, &y_star);
        assert!(ct_eq(&mac_c, &mac_connect(&keys_s, &n1, &x_star, &n2, &y_star)));
        let mac_s = mac_serve(&keys_s, &mac_c);
        assert!(ct_eq(&mac_s, &mac_serve(&keys_c, &mac_c)));

        // AEAD envelopes interop across the two viewpoints
        let env = aead_seal(&keys_c.k_sig_aead, br#"{"username":"alice"}"#);
        assert_eq!(
            aead_open(&keys_s.k_sig_aead, &env).unwrap(),
            br#"{"username":"alice"}"#.to_vec()
        );
        // stream binding token agrees on both sides
        assert_eq!(stream_bind_token(&keys_s.k_quic_psk), stream_bind_token(&keys_c.k_quic_psk));
    }

    #[test]
    fn wrong_code_fails_key_confirmation() {
        use spake2::{Ed25519Group, Identity, Password, Spake2};
        const ID_A: &[u8] = b"pake-ssh/connect/v1";
        const ID_B: &[u8] = b"pake-ssh/serve/v1";
        let (serve_state, x_star) = Spake2::<Ed25519Group>::start_b(
            &Password::new(b"4321-amber-falcon-velvet"),
            &Identity::new(ID_A),
            &Identity::new(ID_B),
        );
        let (connect_state, y_star) = Spake2::<Ed25519Group>::start_a(
            &Password::new(b"4321-amber-falcon-VELVET-typo"),
            &Identity::new(ID_A),
            &Identity::new(ID_B),
        );
        let k_serve = serve_state.finish(&y_star).unwrap();
        let k_conn = connect_state.finish(&x_star).unwrap();
        assert_ne!(k_serve, k_conn);

        // serve derives its keys, then constant-time-compares the
        // connect-side MAC: it must NOT match. This is the single-attempt
        // bailout condition (exit code 4).
        let (n1, n2): (Nonce128, Nonce128) = (rand::random(), rand::random());
        let keys_s = derive_session_keys(&k_serve, &n1, &n2, &x_star, &y_star);
        let keys_c = derive_session_keys(&k_conn, &n1, &n2, &x_star, &y_star);
        let mac_c = mac_connect(&keys_c, &n1, &x_star, &n2, &y_star);
        assert!(!ct_eq(&mac_c, &mac_connect(&keys_s, &n1, &x_star, &n2, &y_star)));
    }

    #[test]
    fn wrong_secret_derives_different_keys() {
        let a = keys_for(b"correct horse");
        let b = keys_for(b"battery staple");
        assert_ne!(a.k_confirm_connect, b.k_confirm_connect);
        assert_ne!(a.k_quic_psk, b.k_quic_psk);
    }

    #[test]
    fn macs_deterministic_and_bound() {
        // Same password → same keys → same MACs; different transcript → different MAC.
        let (n1, n2, x, y): (Nonce128, Nonce128, Vec<u8>, Vec<u8>) =
            (rand::random(), rand::random(), vec![1; 33], vec![2; 33]);
        let k1 = derive_session_keys(b"same secret", &n1, &n2, &x, &y);
        let k2 = derive_session_keys(b"same secret", &n1, &n2, &x, &y);
        let m1 = mac_connect(&k1, &n1, &x, &n2, &y);
        let m2 = mac_connect(&k2, &n1, &x, &n2, &y);
        assert_eq!(m1, m2);
        let m3 = mac_connect(&k1, &n1, &x, &n2, &vec![3; 33]);
        assert_ne!(m1, m3);
        assert!(ct_eq(&m1, &m2));
        assert_eq!(mac_serve(&k1, &m1), mac_serve(&k2, &m1));
    }

    #[test]
    fn stream_bind_token_stable() {
        let k = keys_for(b"psk").k_quic_psk;
        assert_eq!(stream_bind_token(&k), stream_bind_token(&k));
    }
}
