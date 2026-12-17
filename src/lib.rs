//! pake-ssh — ad-hoc P2P SSH sessions authenticated by a one-time code
//! over untrusted public signaling relays (see SPEC.md).
//!
//! Post-quantum protocol v2 (ML-KEM-768 + a 10-word code, hybrid ML-KEM
//! TLS, app-layer AEAD) is the default; `--no-pqc` selects the classical
//! 3-word SPAKE2 protocol v1 for compatibility.
//!
//! Signaling runs over public Nostr relays, a Magic Wormhole mailbox, or
//! both. The host side bridges the tunnel to the local `sshd` or to a
//! built-in in-memory `russh` server; the client hands it to the system
//! `ssh` client. A QuickSupport-style GUI is available with the `gui`
//! feature. See SPEC.md for the full protocol and threat model.

pub mod auth;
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
