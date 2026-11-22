//! CLI surface (spec §4).

use crate::backend::BackendMode;
use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SignalingMode {
    /// Ephemeral Nostr events (kind 25050) over public TLS WebSocket relays.
    Nostr,
    /// Magic Wormhole mailbox servers (milestone M1b — not yet in this build).
    Wormhole,
    /// Nostr with a Wormhole fallback (milestone M1b).
    Hybrid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum GuiTab {
    Share,
    Connect,
}

/// Ad-hoc P2P SSH sessions authenticated by a one-time 3-word PAKE code.
#[derive(Debug, Parser)]
#[command(
    name = "pake-ssh",
    version,
    about = "Ad-hoc P2P SSH over untrusted public relays — share a 3-word code, get an SSH session",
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
    #[arg(long, default_value_t = 3)]
    pub words: usize,

    /// Maximum lifetime of the unclaimed PAKE code, in seconds.
    #[arg(long, default_value_t = 180)]
    pub ttl: u64,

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

    /// Accept an authenticated session without a consent prompt (CLI default).
    #[arg(long)]
    pub auto_accept: bool,
}

#[derive(Debug, Args)]
pub struct ConnectArgs {
    /// The one-time PAKE code, e.g. 4321-amber-falcon-velvet.
    pub code: String,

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
