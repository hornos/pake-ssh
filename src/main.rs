//! CLI entry point: argument dispatch, exit codes, runtime bootstrap.

use clap::Parser as _;
use pake_ssh::cli::{Cli, Cmd, SignalingMode};
use pake_ssh::error::{AppError, Result};
use pake_ssh::session::{ConnectOpts, ServeOpts, StrictHostKey};
use pake_ssh::signaling::{nostr, SignalingFactory};
use std::time::Duration;

fn main() {
    let cli = Cli::parse();
    let code = if cli.cmd.is_none() {
        // GUI mode owns its own Tokio runtime and drops it when the window
        // closes. It must launch *before* any outer runtime exists: dropping
        // a Tokio runtime inside another runtime's `block_on` context panics
        // with "Cannot drop a runtime in a context where blocking is not
        // allowed" (the outer runtime marks the thread as non-blocking).
        match launch_gui_mode(cli) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("pake-ssh: {e}");
                e.exit_code()
            }
        }
    } else {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
            .block_on(run(cli))
    };
    std::process::exit(code);
}

/// GUI launch happens synchronously, outside every Tokio runtime.
fn launch_gui_mode(cli: Cli) -> Result<()> {
    #[cfg(feature = "gui")]
    {
        let tab = match cli.tab {
            Some(pake_ssh::cli::GuiTab::Share) => pake_ssh::gui::GuiTab::Share,
            Some(pake_ssh::cli::GuiTab::Connect) => pake_ssh::gui::GuiTab::Connect,
            None => match cli.code {
                // `pake-ssh --code X` pre-fills the Connect tab.
                Some(_) => pake_ssh::gui::GuiTab::Connect,
                None => pake_ssh::gui::GuiTab::Share,
            },
        };
        pake_ssh::gui::launch(cli.code.clone(), tab)
    }
    #[cfg(not(feature = "gui"))]
    {
        let _ = (cli.tab, cli.code);
        gui_stub()
    }
}

async fn run(cli: Cli) -> i32 {
    match dispatch(cli).await {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("pake-ssh: {e}");
            e.exit_code()
        }
    }
}

async fn dispatch(cli: Cli) -> Result<()> {
    match cli.cmd {
        // GUI mode is handled in `main()` before the runtime is built, so
        // no async task ever owns/drops the GUI's runtime.
        None => unreachable!("GUI mode is dispatched outside the runtime in main()"),
        Some(Cmd::Serve(args)) => serve_cmd(args).await,
        Some(Cmd::Connect(args)) => connect_cmd(args).await,
        Some(Cmd::Proxy(args)) => pake_ssh::proxy::run(&args.unix),
    }
}

/// Headless builds explain how to get the GUI.
#[cfg(not(feature = "gui"))]
fn gui_stub() -> Result<()> {
    eprintln!("pake-ssh: this build does not include the QuickSupport GUI.");
    eprintln!();
    eprintln!("  to share access:   pake-ssh serve");
    eprintln!("  to connect:        pake-ssh connect <CODE>");
    Err(AppError::Runtime(
        "GUI mode unavailable in this build — use the serve/connect subcommands".into(),
    ))
}

/// Resolve the signaling relay URLs from `--relay` overrides or defaults.
///
/// * Nostr mode: multiple relays for redundancy.
/// * Wormhole mode: a single mailbox server (both peers must agree).
fn relay_urls(overrides: &[String]) -> Result<Vec<String>> {
    if overrides.is_empty() {
        Ok(pake_ssh::signaling::DEFAULT_RELAYS
            .iter()
            .map(|s| s.to_string())
            .collect())
    } else {
        for url in overrides {
            if !url.starts_with("ws://") && !url.starts_with("wss://") {
                return Err(AppError::Usage(format!(
                    "--relay `{url}` must be a ws:// or wss:// URL"
                )));
            }
        }
        Ok(overrides.to_vec())
    }
}

/// Build the signaling factory for the requested mode.
fn signaling_factory(
    mode: SignalingMode,
    relays: &[String],
    pqc_only: bool,
) -> Result<Box<dyn SignalingFactory>> {
    let urls = relay_urls(relays)?;
    match mode {
        SignalingMode::Nostr => Ok(Box::new(nostr::NostrFactory::new(urls, pqc_only))),
        SignalingMode::Wormhole => Ok(Box::new(
            pake_ssh::signaling::wormhole::WormholeFactory::new(
                wormhole_relay_url(relays)?,
                pqc_only,
            ),
        )),
        SignalingMode::Hybrid => Ok(Box::new(pake_ssh::signaling::HybridFactory {
            nostr_factory: Box::new(nostr::NostrFactory::new(relay_urls(relays)?, pqc_only)),
            wormhole_factory: Box::new(pake_ssh::signaling::wormhole::WormholeFactory::new(
                wormhole_relay_url(relays)?,
                pqc_only,
            )),
        })),
    }
}

/// For wormhole mode, `--relay` overrides the mailbox server URL (a single
/// URL: both peers must use the same mailbox server).
fn wormhole_relay_url(overrides: &[String]) -> Result<String> {
    match overrides.len() {
        0 => Ok(pake_ssh::signaling::wormhole::DEFAULT_RELAY.to_string()),
        1 => Ok(overrides[0].clone()),
        _ => Err(AppError::Usage(
            "wormhole signaling accepts a single --relay mailbox URL".into(),
        )),
    }
}

async fn serve_cmd(args: pake_ssh::cli::ServeArgs) -> Result<()> {
    if args.auto_accept && args.require_consent {
        return Err(AppError::Usage(
            "--auto-accept and --require-consent are mutually exclusive".into(),
        ));
    }
    let target = resolve_target(&args.target)?;
    // Post-quantum (protocol v2) is the default; `--no-pqc` is the explicit
    // opt-out to the classical v1 protocol.
    let pqc_only = !args.no_pqc;
    let factory = signaling_factory(args.signaling, &args.relays, pqc_only)?;
    // Default to 10 words (≥128-bit PSK) in post-quantum mode, 3 otherwise.
    let words = args.words.unwrap_or(if pqc_only {
        pake_ssh::code::PQC_MIN_WORDS
    } else {
        3
    });
    let opts = ServeOpts {
        backend: args.backend,
        target,
        words,
        pqc_only,
        ttl: Duration::from_secs(args.ttl),
        no_relay: args.no_relay,
        iroh_relay: args.iroh_relay.clone(),
        keep_alive: args.keep_alive,
        json: args.json,
        // CLI serve is unattended by default; the GUI will default to on.
        require_consent: args.require_consent,
        auth_policy: args.auth_policy,
        authorized_keys: args.authorized_keys,
        fixed_code: None,
        event_tx: None,
        consent_tx: None,
    };
    pake_ssh::session::serve(&opts, factory.as_ref()).await
}

async fn connect_cmd(args: pake_ssh::cli::ConnectArgs) -> Result<()> {
    let strict_host_key = match args.strict_host_key.as_str() {
        "no" => StrictHostKey::No,
        "accept-new" => StrictHostKey::AcceptNew,
        "yes" => StrictHostKey::Yes,
        other => {
            return Err(AppError::Usage(format!(
                "--strict-host-key `{other}` must be one of: no, accept-new, yes"
            )))
        }
    };
    let pqc_only = !args.no_pqc;
    let factory = signaling_factory(args.signaling, &args.relays, pqc_only)?;
    let opts = ConnectOpts {
        code: args.code,
        pqc_only,
        no_relay: args.no_relay,
        iroh_relay: args.iroh_relay.clone(),
        ssh_bin: args.ssh_bin,
        local_port: args.local_port,
        strict_host_key,
        user: args.user,
        ssh_opts: args.ssh_opts,
        ssh_args: args.ssh_args,
        identity_files: args.identity,
        identities_only: args.identities_only,
    };
    pake_ssh::session::connect(&opts, factory.as_ref()).await
}

/// `--target` / default sshd endpoint, resolved to a SocketAddr.
fn resolve_target(target: &str) -> Result<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;

    let candidate = if target.contains(':') {
        target.to_string()
    } else {
        format!("{target}:22")
    };
    candidate
        .to_socket_addrs()
        .map_err(|e| AppError::Usage(format!("--target `{target}`: {e}")))?
        .next()
        .ok_or_else(|| AppError::Usage(format!("--target `{target}` did not resolve")))
}
