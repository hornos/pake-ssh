//! pake-ssh — ad-hoc P2P SSH sessions authenticated by a one-time code
//! over untrusted public signaling relays (see SPEC.md).
//!
//! Post-quantum protocol v2 (ML-KEM-768 + a 10-word code, hybrid ML-KEM
//! TLS, app-layer AEAD) is the default; `--no-pqc` selects the classical
//! 3-word SPAKE2 protocol v1 for compatibility.
//!
//! M1 milestone: hardened 3-word SPAKE2 + Nostr signaling + iroh transport +
//! `system` sshd backend, full CLI. M2 (built-in russh backend), M3 (egui
//! QuickSupport GUI) and M4 (release builds) follow.

pub mod backend;
pub mod builtin;
pub mod cli;
pub mod code;
pub mod crypto;
pub mod error;
pub mod framing;
#[cfg(feature = "gui")]
pub mod gui;
pub mod pqc;
pub mod protocol;
pub mod proxy;
pub mod session;
pub mod signaling;
pub mod transport;
pub mod wordlist;
