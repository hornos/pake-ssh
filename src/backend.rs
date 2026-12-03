//! Host SSH backend resolution (spec §6.2): `auto` checks whether the local
//! `sshd` is accepting connections and falls back to the built-in ephemeral
//! `russh` server; `system` and `builtin` force one or the other.

use crate::error::{AppError, Result};
use std::net::SocketAddr;
use std::time::Duration;

/// `--backend <MODE>`
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum BackendMode {
    /// Use `127.0.0.1:22` if open, else the built-in `russh` server.
    Auto,
    /// Bridge to the local system `sshd` only.
    System,
    /// Use the built-in ephemeral `russh` server only.
    Builtin,
}

/// The backend a `serve` session will bridge to.
#[derive(Debug, Clone, Copy)]
pub enum Backend {
    /// Bridge the authenticated iroh stream to this local SSH endpoint.
    System(SocketAddr),
    /// Run the built-in in-memory `russh` server bound only to the iroh
    /// stream (milestone M2 — stubbed in this build).
    Builtin,
}

/// Probe timeout for the local `sshd` check.
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);

fn tcp_open(addr: SocketAddr) -> bool {
    std::net::TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).is_ok()
}

/// Parse `--target` and resolve the backend per the requested mode.
pub fn resolve(mode: BackendMode, target: &str) -> Result<Backend> {
    let addr: SocketAddr = target
        .parse()
        .map_err(|_| AppError::Usage(format!("--target `{target}` is not a valid ADDR:PORT")))?;
    match mode {
        BackendMode::System => {
            if tcp_open(addr) {
                Ok(Backend::System(addr))
            } else {
                Err(AppError::Backend(format!(
                    "--backend system was forced but {addr} refused the connection"
                )))
            }
        }
        BackendMode::Builtin => Ok(Backend::Builtin),
        BackendMode::Auto => {
            if tcp_open(addr) {
                Ok(Backend::System(addr))
            } else {
                Ok(Backend::Builtin)
            }
        }
    }
}

/// Human-readable name of the resolved backend for status output.
#[allow(dead_code)]
pub fn describe(b: &Backend) -> String {
    match b {
        Backend::System(addr) => format!("system sshd ({addr})"),
        Backend::Builtin => "built-in ephemeral SSH (russh)".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_target_is_usage_error() {
        let err = resolve(BackendMode::Auto, "not-an-addr").unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn forced_system_on_dead_port_is_backend_error() {
        // Find a port that is genuinely closed right now. Retry a few times
        // so an ephemeral listener grabbed by a concurrent test between our
        // probe and resolve()'s probe can't make this flaky.
        for _ in 0..8 {
            let port: u16 = rand::random_range(30000..=60000);
            let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            if std::net::TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).is_err() {
                match resolve(BackendMode::System, &addr.to_string()) {
                    Err(e) => {
                        assert_eq!(e.exit_code(), 6);
                        return;
                    }
                    // Port got recycled by a concurrent test; try another.
                    Ok(_) => continue,
                }
            }
        }
        panic!("could not find a reliably closed port for the test");
    }

    #[test]
    fn forced_system_on_open_port_ok() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let b = resolve(BackendMode::System, &addr.to_string()).unwrap();
        assert!(matches!(b, Backend::System(a) if a == addr));
    }
}
