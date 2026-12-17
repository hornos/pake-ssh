//! CLI surface (spec §4).

use crate::backend::BackendMode;
use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SignalingMode {
    /// Ephemeral Nostr events (kind 25050) over public TLS WebSocket relays.
    Nostr,
    /// Magic Wormhole mailbox servers (a single mailbox; both peers must
    /// use the same one).
    Wormhole,
    /// Nostr and a Wormhole mailbox at once; whichever delivers first wins.
    Hybrid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum GuiTab {
    Share,
    Connect,
}

/// Ad-hoc P2P SSH sessions authenticated by a one-time 10-word code.
#[derive(Debug, Parser)]
#[command(
    name = "pake-ssh",
    version,
    about = "Ad-hoc P2P SSH over untrusted public relays — share a 10-word code, get an SSH session (post-quantum by default)",
    subcommand_negates_reqs = true
)]
pub struct Cli {
    /// Launch the QuickSupport GUI (default when run without arguments).
    #[arg(long)]
    pub gui: bool,

    /// GUI: opening tab.
    #[arg(long)]
    pub tab: Option<GuiTab>,

    /// GUI: pre-fill the Connect tab with this PAKE code
    /// (also used by `pake-ssh://` URI handlers).
    #[arg(long)]
    pub code: Option<String>,

    #[command(subcommand)]
    pub cmd: Option<Cmd>,
}

#[derive(Debug, Subcommand)]
pub enum Cmd {
    /// Start a headless host listener and share a one-time PAKE code.
    Serve(ServeArgs),

    /// Connect to a waiting `serve` peer and exec the local `ssh` client.
    Connect(ConnectArgs),

    /// Internal: pipe stdin/stdout to the connect session's IPC socket
    /// (used as the ssh ProxyCommand).
    #[command(hide = true)]
    Proxy(ProxyArgs),
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    /// SSH backend selection.
    #[arg(long, value_enum, default_value_t = BackendMode::Auto)]
    pub backend: BackendMode,

    /// Local SSH server endpoint used by the `system` backend.
    #[arg(long, default_value = "127.0.0.1:22")]
    pub target: String,

    /// Number of EFF longlist words appended to the slot id (minimum 3).
    /// Defaults to 10 (the post-quantum minimum), or to 3 with `--no-pqc`.
    #[arg(long)]
    pub words: Option<usize>,

    /// Maximum lifetime of the unclaimed PAKE code, in seconds.
    #[arg(long, default_value_t = 180)]
    pub ttl: u64,

    /// Allow non-post-quantum cryptography (protocol v1): a 3-word code,
    /// SPAKE2 over Curve25519, and the default TLS groups. This mode is
    /// NOT resistant to a quantum computer; it exists for compatibility
    /// with peers that cannot run the post-quantum protocol. Both peers
    /// must use the same mode.
    #[arg(long)]
    pub no_pqc: bool,

    /// Signaling backend (both peers must match).
    #[arg(long, value_enum, default_value_t = SignalingMode::Nostr)]
    pub signaling: SignalingMode,

    /// Custom signaling relay URL; repeatable for multi-relay redundancy.
    #[arg(long = "relay", value_name = "URL")]
    pub relays: Vec<String>,

    /// Custom iroh relay URL for symmetric-NAT fallback.
    #[arg(long = "iroh-relay", value_name = "URL")]
    pub iroh_relay: Option<String>,

    /// Require direct P2P UDP hole-punching; never use the encrypted relay.
    #[arg(long)]
    pub no_relay: bool,

    /// Remain running after a session ends, generating a fresh slot + code.
    #[arg(long)]
    pub keep_alive: bool,

    /// Emit machine-readable JSON events on stdout.
    #[arg(long)]
    pub json: bool,

    /// Prompt for explicit Allow/Reject consent before attaching the shell
    /// (always on in the GUI; CLI `serve` is unattended by default).
    #[arg(long)]
    pub require_consent: bool,

    /// Built-in backend SSH key policy: `auto` (require keys when an
    /// authorized_keys file exists), `keys` (require keys, fail closed) or
    /// `code` (PAKE code alone). Ignored by the system backend.
    #[arg(long, value_enum, default_value_t = crate::auth::AuthPolicy::Auto)]
    pub auth_policy: crate::auth::AuthPolicy,

    /// authorized_keys path (default: ~/.ssh/authorized_keys for auto).
    #[arg(long, value_name = "PATH")]
    pub authorized_keys: Option<std::path::PathBuf>,

    /// Accept an authenticated session without a consent prompt (CLI default).
    #[arg(long)]
    pub auto_accept: bool,
}

#[derive(Debug, Args)]
pub struct ConnectArgs {
    /// The one-time PAKE code, e.g. 4321-amber-falcon-velvet.
    pub code: String,

    /// Allow non-post-quantum cryptography (protocol v1): requires a 3-word
    /// code from `pake-ssh serve --no-pqc` and must match the host's mode.
    #[arg(long)]
    pub no_pqc: bool,

    /// Signaling backend; must match the host's.
    #[arg(long, value_enum, default_value_t = SignalingMode::Nostr)]
    pub signaling: SignalingMode,

    /// Custom signaling relay URL; repeatable.
    #[arg(long = "relay", value_name = "URL")]
    pub relays: Vec<String>,

    /// Custom iroh relay URL if the host uses a private iroh relay.
    #[arg(long = "iroh-relay", value_name = "URL")]
    pub iroh_relay: Option<String>,

    /// Require direct P2P UDP; fail if hole-punching fails.
    #[arg(long)]
    pub no_relay: bool,

    /// OpenSSH client binary to invoke.
    #[arg(long, default_value = "ssh")]
    pub ssh_bin: String,

    /// Bind a loopback TCP port for ssh instead of ProxyCommand IPC mode.
    #[arg(long, default_value_t = 0)]
    pub local_port: u16,

    /// Host key checking policy passed to ssh: no (ephemeral), accept-new, yes.
    #[arg(long, default_value = "no")]
    pub strict_host_key: String,

    /// Username override (defaults to the host's advertised user).
    #[arg(long)]
    pub user: Option<String>,

    /// Extra arguments passed through to ssh after `--`.
    #[arg(last = true)]
    pub ssh_args: Vec<String>,

    /// SSH identity file for the inner ssh client (repeatable, like `ssh
    /// -i`). Key-based login works by default even without this: the ssh
    /// agent and ~/.ssh default identities are used. Ignored by the
    /// built-in backend unless the host enabled key auth (--auth-policy).
    #[arg(short = 'i', long = "identity", value_name = "FILE")]
    pub identity: Vec<String>,

    /// Only use the -i files (and explicitly named keys), never the agent.
    #[arg(long)]
    pub identities_only: bool,

    /// Extra ssh options inserted before the destination (repeatable,
    /// e.g. --ssh-opt=-tt to force a PTY).
    #[arg(
        long = "ssh-opt",
        value_name = "OPT",
        allow_hyphen_values = true,
        global = false
    )]
    pub ssh_opts: Vec<String>,
}

#[derive(Debug, Args)]
pub struct ProxyArgs {
    /// Unix socket path of the connect session's ingress.
    #[arg(long)]
    pub unix: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn serve(args: &[&str]) -> ServeArgs {
        match Cli::try_parse_from(["pake-ssh", "serve"].iter().chain(args))
            .unwrap()
            .cmd
        {
            Some(Cmd::Serve(a)) => a,
            _ => panic!("not serve"),
        }
    }

    fn connect(args: &[&str]) -> ConnectArgs {
        match Cli::try_parse_from(["pake-ssh", "connect"].iter().chain(args))
            .unwrap()
            .cmd
        {
            Some(Cmd::Connect(a)) => a,
            _ => panic!("not connect"),
        }
    }

    #[test]
    fn post_quantum_is_the_default() {
        assert!(!serve(&[]).no_pqc);
        assert!(!connect(&["7777-a-b-c"]).no_pqc);
        assert!(serve(&[]).words.is_none());
    }

    #[test]
    fn no_pqc_is_an_explicit_opt_out() {
        assert!(serve(&["--no-pqc"]).no_pqc);
        assert!(connect(&["7777-a-b-c", "--no-pqc"]).no_pqc);
        assert!(serve(&["--no-pqc", "--words", "5"]).no_pqc);
        assert_eq!(serve(&["--words", "12"]).words, Some(12));
    }

    #[test]
    fn removed_flag_is_rejected() {
        // `--pqc-only` no longer exists: post-quantum cannot be re-requested
        // (it is the default), and the old spelling must not be silently
        // accepted as something else.
        assert!(Cli::try_parse_from(["pake-ssh", "serve", "--pqc-only"]).is_err());
    }
}
