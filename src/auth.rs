//! SSH-layer access policy for the built-in server.
//!
//! The PAKE code remains the primary authenticator of the *session*. On
//! top of it, `serve` can require the helper to prove ownership of an SSH
//! key listed in an `authorized_keys` file — the same file a stock
//! `sshd` would consult — so that key-based logins work by default and
//! an attacker who somehow obtained the code still needs a listed key.
//!
//! Policy resolution happens once per session (so `--keep-alive` picks
//! up file changes); the actual signature checking is done by `russh`
//! before the built-in handler's `auth_publickey` callback runs.

use crate::error::{AppError, Result};
use russh::keys::PublicKey;
use std::path::{Path, PathBuf};

/// When the built-in server must demand SSH public-key authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum AuthPolicy {
    /// Require keys when an `authorized_keys` file with at least one
    /// usable entry is found (explicit `--authorized-keys`, else
    /// `~/.ssh/authorized_keys`); otherwise fall back to code-only.
    Auto,
    /// Fail closed: keys are mandatory. Startup errors if the file is
    /// missing, unreadable or contains no valid key.
    Keys,
    /// Never require keys: the PAKE code alone authorizes (the original
    /// behavior).
    Code,
}

/// The resolved key gate handed to the built-in SSH server.
#[derive(Debug, Clone)]
pub struct BuiltinAuth {
    /// `true` ⇒ `auth-none` must be rejected; only listed keys pass.
    pub require_keys: bool,
    /// Accepted public keys (empty when `require_keys` is `false`).
    pub keys: Vec<PublicKey>,
    /// Path the keys were loaded from (for banners and errors).
    pub source: Option<PathBuf>,
}

impl BuiltinAuth {
    /// Code-only gate (system backend, or `AuthPolicy::Code`).
    pub fn code_only() -> Self {
        Self {
            require_keys: false,
            keys: Vec::new(),
            source: None,
        }
    }

    /// Whether `key` may authenticate a helper under this gate.
    /// Compared by SHA-256 fingerprint: `PublicKey` equality also covers
    /// the comment field, which the SSH wire format never transmits.
    pub fn accepts(&self, key: &PublicKey) -> bool {
        let offered = key.fingerprint(russh::keys::HashAlg::Sha256);
        self.keys
            .iter()
            .any(|k| k.fingerprint(russh::keys::HashAlg::Sha256) == offered)
    }

    /// Human-readable summary for the ready banner and JSON events.
    pub fn describe(&self) -> String {
        if self.require_keys {
            format!("code + ssh key ({} accepted)", self.keys.len())
        } else {
            "code only".to_string()
        }
    }
}

/// The default per-user authorized_keys path (`$HOME/.ssh/authorized_keys`).
/// Returns `None` when the home directory is unknown.
pub fn default_authorized_keys_path() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| {
            // Windows fallback for shells that do not set HOME.
            std::env::var_os("USERPROFILE")
        })
        .map(|home| Path::new(&home).join(".ssh").join("authorized_keys"))
}

/// Normalize one `authorized_keys` line for the ssh-key parser: when the
/// line starts with an options prefix (`from="…",command="…" ssh-ed25519
/// AAAA…`), drop everything before the algorithm token. Without this,
/// option lines whose key has no comment fall into the parser's
/// "1..=2 spaces = bare key" fast path and fail with an encoding error.
/// Returns `None` for blank/comment/otherwise unusable lines.
fn strip_options(line: &str) -> Option<&str> {
    const ALGO_PREFIXES: [&str; 4] = ["ssh-", "ecdsa-", "sk-", "rsa-sha2"];
    let mut rest = line;
    loop {
        // Does the current token start with a known algorithm name?
        if ALGO_PREFIXES.iter().any(|p| rest.starts_with(p)) {
            let key_start = line.len() - rest.len();
            return Some(&line[key_start..]);
        }
        // Not yet: consume one whitespace-separated option token.
        let (_, tail) = rest.split_once(' ')?;
        rest = tail.trim_start();
        if rest.is_empty() {
            return None;
        }
    }
}

/// Resolve the policy into a concrete key gate. Errors are `Usage` so
/// `serve` fails before touching the network.
///
/// Entries carrying OpenSSH option prefixes (`from=`, `command=`,
/// `no-pty`, …) are accepted for the *key material* only: this build does
/// not enforce those restrictions (documented in README/SPEC §10.2 — use
/// the `system` backend when per-key restrictions are required).
pub fn resolve(policy: AuthPolicy, explicit_path: Option<&Path>) -> Result<BuiltinAuth> {
    let path = match explicit_path {
        Some(p) => Some(p.to_path_buf()),
        None if policy == AuthPolicy::Code => None,
        None => default_authorized_keys_path().filter(|p| p.exists()),
    };

    let Some(path) = path else {
        return match policy {
            AuthPolicy::Keys => Err(AppError::Usage(
                "--auth-policy keys requires an authorized_keys file; pass \
                 --authorized-keys <PATH> (none found under ~/.ssh)"
                    .into(),
            )),
            _ => Ok(BuiltinAuth::code_only()),
        };
    };

    // An explicitly requested file must exist and parse under every
    // policy: silently degrading to code-only would defeat the point of
    // passing it. Only a *discovered* ~/.ssh/authorized_keys may be
    // skipped (it belongs to the local sshd config, not to this request).
    // Parsing is per-line so one junk line in a discovered file does not
    // disable the rest (that is how sshd behaves).
    let input = std::fs::read_to_string(&path)
        .map_err(|e| AppError::Usage(format!("cannot read `{}`: {e}", path.display())))?;
    let sanitized: String = input
        .lines()
        .filter_map(|l| {
            let l = l.split('#').next().unwrap_or("").trim();
            strip_options(l)
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut keys = Vec::new();
    for entry in russh::keys::ssh_key::AuthorizedKeys::new(&sanitized) {
        match entry {
            Ok(e) => keys.push(e.public_key().clone()),
            Err(e) if explicit_path.is_some() => {
                return Err(AppError::Usage(format!(
                    "malformed entry in `{}`: {e}",
                    path.display()
                )))
            }
            Err(_) => continue,
        }
    }

    if keys.is_empty() {
        return match policy {
            AuthPolicy::Keys => Err(AppError::Usage(format!(
                "`{}` contains no usable keys and --auth-policy keys fails closed",
                path.display()
            ))),
            _ => {
                if policy == AuthPolicy::Auto {
                    eprintln!(
                        "pake-ssh: {} is empty; sharing with code-only auth",
                        path.display()
                    );
                }
                Ok(BuiltinAuth::code_only())
            }
        };
    }

    Ok(BuiltinAuth {
        require_keys: true,
        keys,
        source: Some(path),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_tmp(name: &str, content: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("pake-ssh-test-{name}"));
        std::fs::write(&path, content).unwrap();
        path
    }

    fn pub_line() -> String {
        let key =
            russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
                .unwrap();
        key.public_key().to_openssh().unwrap().to_string()
    }

    #[test]
    fn auto_with_file_requires_keys() {
        let path = write_tmp("ak-ok", &format!("{}\n# comment\n\n", pub_line()));
        let gate = resolve(AuthPolicy::Auto, Some(&path)).unwrap();
        assert!(gate.require_keys);
        assert_eq!(gate.keys.len(), 1);
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn options_prefix_parses_and_matches_key_only() {
        let path = write_tmp(
            "ak-opts",
            &format!("from=\"10.0.0.0/8\",no-pty {}\n", pub_line()),
        );
        let gate = resolve(AuthPolicy::Auto, Some(&path)).unwrap();
        assert_eq!(gate.keys.len(), 1);
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn auto_missing_explicit_file_fails_usage() {
        // An *explicitly passed* missing file is a user error even in auto.
        let err = resolve(
            AuthPolicy::Auto,
            Some(Path::new("/nonexistent/authorized_keys")),
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn keys_policy_fails_closed_on_empty_file() {
        let path = write_tmp("ak-empty", "# nothing here\n");
        let err = resolve(AuthPolicy::Keys, Some(&path)).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn code_policy_never_loads() {
        let gate = resolve(AuthPolicy::Code, None).unwrap();
        assert!(!gate.require_keys);
        assert_eq!(gate.describe(), "code only");
    }
}
