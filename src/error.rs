//! Error taxonomy for `pake-ssh` with the spec-mandated process exit codes.
//!
//! | Code | Meaning |
//! |------|---------|
//! | 0    | Clean session termination |
//! | 1    | General runtime or I/O error |
//! | 2    | Invalid CLI arguments or malformed PAKE code |
//! | 3    | Signaling relay connection failure or timeout (TTL expired) |
//! | 4    | PAKE authentication failed (wrong code / KCI mismatch / user rejected) |
//! | 5    | iroh NAT traversal failed |
//! | 6    | Local target (127.0.0.1:22) refused when `--backend system` forced |
//!
//! (clap emits exit code 2 by itself for malformed command lines.)

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    /// Exit 2: invalid CLI arguments or malformed PAKE code.
    #[error("{0}")]
    Usage(String),

    /// Exit 1: general runtime or I/O error.
    #[error("{0}")]
    Runtime(String),

    /// Exit 3: signaling relay connection failure or timeout.
    #[error("signaling: {0}")]
    Signaling(String),

    /// Exit 4: PAKE authentication failed (wrong code, key-confirmation
    /// mismatch, stream-bind mismatch, or user rejected the consent prompt).
    #[error("authentication failed: {0}")]
    Auth(String),

    /// Exit 5: iroh NAT traversal failed (relay unreachable / `--no-relay`).
    #[error("p2p transport: {0}")]
    Traversal(String),

    /// Exit 6: local SSH backend refused the connection.
    #[error("local SSH backend: {0}")]
    Backend(String),
}

impl AppError {
    /// Spec §4.4 exit code for this error.
    pub fn exit_code(&self) -> i32 {
        match self {
            AppError::Usage(_) => 2,
            AppError::Runtime(_) => 1,
            AppError::Signaling(_) => 3,
            AppError::Auth(_) => 4,
            AppError::Traversal(_) => 5,
            AppError::Backend(_) => 6,
        }
    }
}

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        AppError::Runtime(format!("I/O error: {e}"))
    }
}

impl From<serde_json::Error> for AppError {
    fn from(e: serde_json::Error) -> Self {
        AppError::Runtime(format!("serialization error: {e}"))
    }
}

impl From<spake2::Error> for AppError {
    fn from(e: spake2::Error) -> Self {
        // A malformed SPAKE2 message is treated as an active attack and
        // triggers the single-attempt bailout.
        AppError::Auth(format!("bad SPAKE2 message: {e}"))
    }
}

pub type Result<T> = std::result::Result<T, AppError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_spec() {
        assert_eq!(AppError::Usage(String::new()).exit_code(), 2);
        assert_eq!(AppError::Runtime(String::new()).exit_code(), 1);
        assert_eq!(AppError::Signaling(String::new()).exit_code(), 3);
        assert_eq!(AppError::Auth(String::new()).exit_code(), 4);
        assert_eq!(AppError::Traversal(String::new()).exit_code(), 5);
        assert_eq!(AppError::Backend(String::new()).exit_code(), 6);
    }
}
