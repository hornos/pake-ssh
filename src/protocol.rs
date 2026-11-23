//! Wire messages of the hardened PAKE & signaling protocol (spec §5.3) and
//! the encrypted peer payloads (spec §6.1).
//!
//! All binary fields are hex-encoded. `Msg1`/`Msg3` are published by `serve`,
//! `Msg2` by `connect`:
//!
//! ```text
//! Msg1 = { role:"serve",   v, serve_nonce,   x_star }
//! Msg2 = { role:"connect", v, connect_nonce, y_star, mac_connect, enc_addr_connect }
//! Msg3 = { role:"serve",   v, mac_serve, enc_payload_serve }
//! ```

use crate::error::{AppError, Result};
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;

/// ALPN protocol identifier for the `iroh` QUIC session.
pub const ALPN: &[u8] = b"pake-ssh/v1";

/// Msg1 — `serve`'s SPAKE2 initiation (spec §5.3 step 1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Msg1 {
    pub v: u32,
    pub role: String,
    /// 128-bit random nonce (hex, 16 bytes).
    pub serve_nonce: String,
    /// SPAKE2 blinded element X* (hex, 33 bytes).
    pub x_star: String,
}

/// Msg2 — `connect`'s response with key confirmation and its encrypted
/// `iroh` `EndpointAddr` (spec §5.3 step 2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Msg2 {
    pub v: u32,
    pub role: String,
    pub connect_nonce: String,
    pub y_star: String,
    pub mac_connect: String,
    pub enc_addr_connect: String,
}

/// Msg3 — `serve`'s verification reply with key confirmation and its
/// encrypted endpoint + host metadata (spec §5.3 step 3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Msg3 {
    pub v: u32,
    pub role: String,
    pub mac_serve: String,
    pub enc_payload_serve: String,
}

/// Anything a signaling room can deliver to us.
#[derive(Debug, Clone)]
pub enum Inbound {
    M1(Msg1),
    M2(Msg2),
    M3(Msg3),
}

fn decode_hex_field(raw: &str, what: &str, want: Option<usize>) -> Result<Vec<u8>> {
    let bytes = hex::decode(raw.trim())
        .map_err(|_| AppError::Runtime(format!("invalid hex in field `{what}`")))?;
    if let Some(want) = want {
        if bytes.len() != want {
            return Err(AppError::Runtime(format!(
                "field `{what}` is {} bytes, expected {want}",
                bytes.len()
            )));
        }
    }
    Ok(bytes)
}

impl Msg1 {
    pub fn nonce_bytes(&self) -> Result<[u8; 16]> {
        let v = decode_hex_field(&self.serve_nonce, "serve_nonce", Some(16))?;
        Ok(v.try_into().unwrap())
    }
    pub fn x_star_bytes(&self) -> Result<Vec<u8>> {
        decode_hex_field(&self.x_star, "x_star", None)
    }
}

impl Msg2 {
    pub fn nonce_bytes(&self) -> Result<[u8; 16]> {
        let v = decode_hex_field(&self.connect_nonce, "connect_nonce", Some(16))?;
        Ok(v.try_into().unwrap())
    }
    pub fn y_star_bytes(&self) -> Result<Vec<u8>> {
        decode_hex_field(&self.y_star, "y_star", None)
    }
    pub fn mac_connect_bytes(&self) -> Result<Vec<u8>> {
        decode_hex_field(&self.mac_connect, "mac_connect", Some(32))
    }
    pub fn enc_addr_connect_bytes(&self) -> Result<Vec<u8>> {
        decode_hex_field(&self.enc_addr_connect, "enc_addr_connect", None)
    }
}

impl Msg3 {
    pub fn mac_serve_bytes(&self) -> Result<Vec<u8>> {
        decode_hex_field(&self.mac_serve, "mac_serve", Some(32))
    }
    pub fn enc_payload_serve_bytes(&self) -> Result<Vec<u8>> {
        decode_hex_field(&self.enc_payload_serve, "enc_payload_serve", None)
    }
}

fn check_role(role: &str, want: &str) -> Result<()> {
    if role != want {
        return Err(AppError::Runtime(format!(
            "expected message role `{want}`, got `{role}`"
        )));
    }
    Ok(())
}

/// Decode a JSON message content received from a signaling room.
pub fn decode_msg(content: &str) -> Result<Inbound> {
    let v: serde_json::Value = serde_json::from_str(content)
        .map_err(|e| AppError::Runtime(format!("undecodable signaling message: {e}")))?;
    let version = v
        .get("v")
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    if version != u64::from(PROTOCOL_VERSION) {
        return Err(AppError::Runtime(format!(
            "unsupported protocol version {version} (want {PROTOCOL_VERSION})"
        )));
    }
    let role = v
        .get("role")
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string();
    match role.as_str() {
        "serve" => {
            // Msg1 has `serve_nonce`; Msg3 has `mac_serve`.
            if v.get("serve_nonce").is_some() {
                let m: Msg1 = serde_json::from_value(v)?;
                check_role(&m.role, "serve")?;
                Ok(Inbound::M1(m))
            } else {
                let m: Msg3 = serde_json::from_value(v)?;
                check_role(&m.role, "serve")?;
                Ok(Inbound::M3(m))
            }
        }
        "connect" => {
            let m: Msg2 = serde_json::from_value(v)?;
            check_role(&m.role, "connect")?;
            Ok(Inbound::M2(m))
        }
        other => Err(AppError::Runtime(format!("unknown message role `{other}`"))),
    }
}

/// Host metadata exchanged inside the `ChaCha20-Poly1305(k_sig_aead)`
/// envelopes. The `EndpointAddr` is `iroh`'s serde-serializable network
/// address descriptor; the rest feeds the GUI/connect UX (auto-populated
/// remote username, backend banner, host key fingerprint).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerPayload {
    pub endpoint_addr: iroh::EndpointAddr,
    pub username: String,
    pub os: String,
    /// "system" | "builtin"
    pub backend: String,
    /// SHA256 host key fingerprint advertised by the builtin backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key_fp: Option<String>,
    /// Full OpenSSH public-key line of the builtin backend's ephemeral
    /// host key, letting the client pin the inner SSH layer to the
    /// PAKE-exchanged key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_pubkey: Option<String>,
}

/// Validate a peer-advertised OpenSSH public-key line before it is trusted
/// anywhere (e.g. written into a pinned `known_hosts` file): exactly one
/// line, `<algo> <base64>` with a sane algorithm name. Returns `None` for
/// anything that could smuggle extra lines or odd bytes.
pub fn validate_host_pubkey(line: &str) -> Option<&str> {
    let line = line.trim();
    if line.contains('\n') || line.contains('\r') || line.len() > 4096 {
        return None;
    }
    let mut parts = line.split_whitespace();
    let algo = parts.next()?;
    let body = parts.next()?;
    if parts.next().is_some() {
        return None; // trailing comment junk — reject to be strict
    }
    if algo.is_empty()
        || !algo
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
    {
        return None;
    }
    if body.is_empty() || !body.chars().all(|c| c.is_ascii_alphanumeric() || c == '=' || c == '+' || c == '/') {
        return None;
    }
    Some(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msg1_roundtrip_and_decode() {
        let m = Msg1 {
            v: PROTOCOL_VERSION,
            role: "serve".into(),
            serve_nonce: hex::encode([0u8; 16]),
            x_star: hex::encode([1u8; 33]),
        };
        let json = serde_json::to_string(&m).unwrap();
        match decode_msg(&json).unwrap() {
            Inbound::M1(m2) => {
                assert_eq!(m2.nonce_bytes().unwrap(), [0u8; 16]);
                assert_eq!(m2.x_star_bytes().unwrap(), vec![1u8; 33]);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn msg3_and_bad_versions() {
        let m = Msg3 {
            v: PROTOCOL_VERSION,
            role: "serve".into(),
            mac_serve: hex::encode([2u8; 32]),
            enc_payload_serve: hex::encode([3u8; 12 + 16]),
        };
        let json = serde_json::to_string(&m).unwrap();
        assert!(matches!(decode_msg(&json).unwrap(), Inbound::M3(_)));
        assert!(matches!(m.mac_serve_bytes().unwrap(), _));

        let bad = json.replace("\"v\":1", "\"v\":2");
        assert!(decode_msg(&bad).is_err());
        assert!(decode_msg("not json").is_err());
    }

    #[test]
    fn mac_connect_wrong_length_rejected() {
        let m = Msg2 {
            v: PROTOCOL_VERSION,
            role: "connect".into(),
            connect_nonce: hex::encode([0u8; 16]),
            y_star: hex::encode([1u8; 33]),
            mac_connect: hex::encode([1u8; 31]),
            enc_addr_connect: hex::encode([]),
        };
        assert!(m.mac_connect_bytes().is_err());
    }
}

#[cfg(test)]
mod host_pubkey_validation_tests {
    use super::validate_host_pubkey;

    #[test]
    fn accepts_normal_openssh_lines() {
        assert!(validate_host_pubkey("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPpJ0mJXy1L2r0Z+7sGv1Hq3Wd1fQ2wS4mR9uK8bI6Yc").is_some());
        assert!(validate_host_pubkey("  ssh-ed25519 AAAAC3Nza=  ").is_some()); // trimmed
    }

    #[test]
    fn rejects_newline_injection() {
        // The classic known_hosts smuggling attempt.
        assert!(validate_host_pubkey(
            "ssh-ed25519 AAAA\n* ssh-ed25519 ATTACKERKEY"
        )
        .is_none());
        assert!(validate_host_pubkey("ssh-ed25519 AAAA\r\n* ssh-ed25519 AAAA").is_none());
    }

    #[test]
    fn rejects_malformed_lines() {
        assert!(validate_host_pubkey("").is_none());
        assert!(validate_host_pubkey("ssh-ed25519").is_none()); // no body
        assert!(validate_host_pubkey("ssh-ed25519 AAAA extra junk here").is_none());
        assert!(validate_host_pubkey("weird;algo AAAA").is_none()); // bad algo charset
        assert!(validate_host_pubkey("ssh-ed25519 n0t!base64").is_none());
        assert!(validate_host_pubkey(&format!("ssh-ed25519 {}", "A".repeat(5000))).is_none());
    }
}
