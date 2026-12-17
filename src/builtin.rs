//! Built-in ephemeral SSH server (spec §6.2, milestone M2).
//!
//! A full `russh` SSH2 server that runs **entirely in memory**, bound only
//! to the authenticated `iroh` QUIC stream — it never listens on any TCP
//! port. The host key is an ephemeral Ed25519 key generated per session and
//! advertised (fingerprint + OpenSSH public line) inside the PAKE-encrypted
//! `Msg3` envelope so the client can pin it.
//!
//! Authentication follows the resolved `crate::auth` policy: with no
//! `authorized_keys` configured the SSH `none` method is accepted
//! (channel access is already gated by the PAKE exchange — wrong codes
//! never complete the handshake, and the stream-bind token ties the QUIC
//! connection to the session keys). When keys are configured the server
//! requires a verified OpenSSH publickey signature against them, so
//! `ssh -i`-style key login works by default. The server spawns the
//! current user's default login shell with full PTY support
//! (`SIGWINCH` via `portable-pty`, ConPTY on Windows).

use crate::error::{AppError, Result as AppResult};
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize};
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Config as SshConfig, Handle, Handler, Msg, Session};
use russh::{Channel, ChannelId, Error as SshError};
use std::io::{Read, Write as IoWrite};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

/// The `russh::server::Server` factory: one handler per connection —
/// and there is at most ever one connection, on the authenticated stream.
pub struct BuiltinServer {
    pub username: String,
    /// Resolved key gate (see `crate::auth`).
    pub auth: Arc<crate::auth::BuiltinAuth>,
}

impl russh::server::Server for BuiltinServer {
    type Handler = SessionHandler;

    fn new_client(&mut self, _addr: Option<std::net::SocketAddr>) -> Self::Handler {
        SessionHandler {
            username: self.username.clone(),
            auth: self.auth.clone(),
            authenticated_with: None,
            channel: None,
            pty: None,
            env: Vec::new(),
            pty_writer: None,
            pty_master: None,
            exec_stdin: None,
        }
    }

    fn handle_session_error(&mut self, error: SshError) {
        eprintln!("pake-ssh: built-in ssh session error: {error}");
    }
}

/// Per-connection state: the spawned process and its I/O plumbing.
pub struct SessionHandler {
    username: String,
    /// Resolved key gate shared with the server factory.
    auth: Arc<crate::auth::BuiltinAuth>,
    /// Which method completed authentication (`"none"` or `"publickey"`).
    authenticated_with: Option<String>,
    channel: Option<ChannelId>,
    /// (cols, rows) if a PTY was requested before the shell/exec.
    pty: Option<(u16, u16)>,
    /// Environment variables requested by the client (allowlisted).
    env: Vec<(String, String)>,
    /// PTY mode: writer toward the child's terminal.
    pty_writer: Option<Arc<StdMutex<Box<dyn IoWrite + Send>>>>,
    /// PTY mode: master kept around for window resizing.
    pty_master: Option<Box<dyn MasterPty + Send>>,
    /// Exec-without-PTY mode: the child's stdin.
    exec_stdin: Option<Arc<tokio::sync::Mutex<tokio::process::ChildStdin>>>,
}

/// Generate the ephemeral in-memory host key.
pub fn generate_host_key() -> std::result::Result<PrivateKey, String> {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).map_err(|e| e.to_string())
}

/// The host key's advertisement: (OpenSSH public-key line, SHA256 fingerprint).
/// Both travel inside the `ChaCha20-Poly1305(k_sig_aead)` Msg3 envelope.
pub fn host_key_material(key: &PrivateKey) -> (String, String) {
    let pk = key.public_key();
    let line = pk
        .to_openssh()
        .unwrap_or_else(|_| format!("{} <unavailable>", pk.algorithm()));
    let fingerprint = pk.fingerprint(HashAlg::Sha256).to_string();
    (line, fingerprint)
}

/// Run the in-memory SSH server over an already-authenticated stream
/// (the iroh QUIC pair after the binding token was verified). Returns when
/// the SSH session ends.
pub async fn run(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    username: &str,
    host_key: PrivateKey,
    pqc_only: bool,
    auth: Arc<crate::auth::BuiltinAuth>,
) -> AppResult<()> {
    let mut config = SshConfig {
        keys: vec![host_key],
        // Code-only: the "none" probe OpenSSH sends first is accepted
        // because the transport is already PAKE-authenticated. With keys
        // configured, advertise publickey only so the client does not
        // wander into password/keyboard-interactive prompts.
        methods: if auth.require_keys {
            russh::MethodSet::from(&[russh::MethodKind::PublicKey][..])
        } else {
            russh::MethodSet::from(&[russh::MethodKind::None][..])
        },
        auth_rejection_time: Duration::from_secs(1),
        auth_rejection_time_initial: Some(Duration::ZERO),
        inactivity_timeout: None,
        ..Default::default()
    };
    if pqc_only {
        // No classical key exchange or non-AEAD cipher may be negotiated.
        // The host key stays Ed25519 (russh/ssh-key have no ML-DSA yet);
        // v2 authenticates the channel with ML-KEM + PSK and the app-layer
        // AEAD, so that signature is not the trust anchor.
        config.preferred = russh::Preferred {
            kex: std::borrow::Cow::Borrowed(&[russh::kex::MLKEM768X25519_SHA256]),
            cipher: std::borrow::Cow::Borrowed(&[russh::cipher::CHACHA20_POLY1305]),
            mac: std::borrow::Cow::Borrowed(&[
                russh::mac::HMAC_SHA256_ETM,
                russh::mac::HMAC_SHA512_ETM,
            ]),
            ..Default::default()
        };
    }
    let mut server = BuiltinServer {
        username: username.to_string(),
        auth,
    };
    let handler = russh::server::Server::new_client(&mut server, None);
    let running = russh::server::run_stream(Arc::new(config), stream, handler)
        .await
        .map_err(|e| AppError::Runtime(format!("builtin ssh server: {e}")))?;
    match running.await {
        Ok(()) => Ok(()),
        // OpenSSH clients frequently close the transport right after the
        // last channel ends instead of sending SSH_MSG_DISCONNECT (the
        // ProxyCommand can be reaped before the final write flushes). A bare
        // transport EOF is therefore a normal session end, not a failure.
        Err(SshError::IO(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(()),
        Err(e) => Err(AppError::Runtime(format!("builtin ssh session: {e}"))),
    }
}

/// The user's default login shell (`$SHELL`, sane fallbacks).
fn default_shell() -> String {
    std::env::var("SHELL").unwrap_or_else(|_| {
        if cfg!(windows) {
            "cmd.exe".into()
        } else {
            "/bin/sh".into()
        }
    })
}

fn perr(e: impl std::fmt::Display) -> AppError {
    AppError::Runtime(format!("pty: {e}"))
}

impl Handler for SessionHandler {
    type Error = SshError;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        // Code-only policy (spec §6.2): the SSH transport rides on the
        // PAKE-authenticated iroh stream, so `none` is accepted.
        // When keys are configured, `none` must bounce so OpenSSH falls
        // through to the publickey method.
        if self.auth.require_keys {
            return Ok(Auth::Reject {
                proceed_with_methods: Some(russh::MethodSet::from(
                    &[russh::MethodKind::PublicKey][..],
                )),
                partial_success: false,
            });
        }
        self.authenticated_with = Some("none".into());
        Ok(Auth::Accept)
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        // Unsigned probe: answer only for listed keys so the client does
        // not waste signature attempts (and each rejection costs a
        // `auth_rejection_time` second).
        if self.auth.accepts(offer.public_key) {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> std::result::Result<Auth, Self::Error> {
        // russh has already verified the signature over the session blob
        // and confirmed key ownership; the allowlist check is what remains.
        if self.auth.accepts(key.public_key) {
            self.authenticated_with = Some("publickey".into());
            let fp = key
                .public_key
                .fingerprint(russh::keys::HashAlg::Sha256)
                .to_string();
            eprintln!("pake-ssh: helper authenticated with ssh key {fp}");
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channel = Some(channel.id());
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pty = Some((
            col_width.clamp(1, u16::MAX as u32) as u16,
            row_height.clamp(1, u16::MAX as u32) as u16,
        ));
        self.env.push(("TERM".into(), term.to_string()));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Allowlist: locale-ish variables only.
        if variable_name == "TERM" || variable_name == "LANG" || variable_name.starts_with("LC_") {
            self.env
                .push((variable_name.to_string(), variable_value.to_string()));
        }
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let handle = session.handle();
        let mut cmd = CommandBuilder::new_default_prog();
        match self.spawn_pty(channel, handle, &mut cmd).await {
            Ok(()) => Ok(()),
            Err(e) => {
                eprintln!("pake-ssh: spawning shell failed: {e}");
                Err(SshError::Disconnect)
            }
        }
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let cmdline = String::from_utf8_lossy(data).to_string();
        let handle = session.handle();
        let result = if self.pty.is_some() {
            // Forced PTY (`ssh -tt`): run the command on the terminal.
            let shell = default_shell();
            let mut cmd = CommandBuilder::new(shell);
            cmd.arg("-c");
            cmd.arg(cmdline.as_str());
            self.spawn_pty(channel, handle, &mut cmd).await
        } else {
            self.spawn_piped(channel, handle, cmdline).await
        };
        match result {
            Ok(()) => Ok(()),
            Err(e) => {
                eprintln!("pake-ssh: spawning command failed: {e}");
                Err(SshError::Disconnect)
            }
        }
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // sftp lands with russh-sftp integration (tracked in README); fail
        // politely so ssh reports "subsystem request failed".
        if name == "sftp" {
            eprintln!("pake-ssh: the sftp subsystem is not implemented in this build");
        }
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(master) = &mut self.pty_master {
            let _ = master.resize(PtySize {
                rows: row_height.clamp(1, u16::MAX as u32) as u16,
                cols: col_width.clamp(1, u16::MAX as u32) as u16,
                pixel_width: 0,
                pixel_height: 0,
            });
        }
        session.channel_success(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // client keystrokes → child stdin (PTY writer or piped stdin)
        if let Some(writer) = &self.pty_writer {
            let _ = writer.lock().unwrap().write_all(data);
        } else if let Some(stdin) = &self.exec_stdin {
            let _ = stdin.lock().await.write_all(data).await;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // The client closed its stdin: forward EOF to the child.
        self.pty_writer = None;
        self.exec_stdin = None;
        Ok(())
    }
}

impl SessionHandler {
    /// Spawn `cmd` on a PTY and plumb both directions.
    async fn spawn_pty(
        &mut self,
        channel: ChannelId,
        handle: Handle,
        cmd: &mut CommandBuilder,
    ) -> crate::error::Result<()> {
        let (cols, rows) = self.pty.unwrap_or((80, 24));
        for (k, v) in &self.env {
            cmd.env(k, v.clone());
        }
        let pty_system = portable_pty::native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(perr)?;
        let mut child: Box<dyn Child + Send + Sync> =
            pair.slave.spawn_command(cmd.clone()).map_err(perr)?;
        drop(pair.slave);
        let reader = pair.master.try_clone_reader().map_err(perr)?;
        let writer = pair.master.take_writer().map_err(perr)?;
        self.pty_master = Some(pair.master);
        self.pty_writer = Some(Arc::new(StdMutex::new(writer)));

        // pty stdout → SSH channel (blocking reader → async pump)
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        std::thread::spawn(move || {
            let mut reader = reader;
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if out_tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        // child exit watcher → SSH exit-status
        let (exit_tx, exit_rx) = oneshot::channel::<u32>();
        std::thread::spawn(move || {
            let code = child.wait().map(|status| status.exit_code()).unwrap_or(1);
            let _ = exit_tx.send(code as u32);
        });

        let username = self.username.clone();
        let handle = handle;
        tokio::spawn(async move {
            let _ = username;
            let mut exit_rx = exit_rx;
            let mut status_sent = false;
            let mut pipe_open = true;
            while pipe_open && !status_sent {
                tokio::select! {
                    chunk = out_rx.recv() => match chunk {
                        Some(chunk) => {
                            let _ = handle.data(channel, chunk).await;
                        }
                        None => {
                            pipe_open = false;
                        }
                    },
                    code = &mut exit_rx => {
                        let code = code.unwrap_or(1);
                        let _ = handle.exit_status_request(channel, code).await;
                        status_sent = true;
                    }
                }
            }
            // If only the pipe closed first (timing), still report the status.
            if !status_sent {
                if let Ok(code) = (&mut exit_rx).await {
                    let _ = handle.exit_status_request(channel, code).await;
                }
            }
            let _ = handle.eof(channel).await;
            let _ = handle.close(channel).await;
        });
        Ok(())
    }

    /// Spawn `shell -c cmdline` with piped stdio (no PTY) — the path a plain
    /// `ssh host command` takes.
    async fn spawn_piped(
        &mut self,
        channel: ChannelId,
        handle: Handle,
        cmdline: String,
    ) -> crate::error::Result<()> {
        let shell = default_shell();
        let mut cmd = tokio::process::Command::new(shell);
        cmd.arg("-c").arg(&cmdline);
        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        for (k, v) in &self.env {
            cmd.env(k, v.clone());
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| AppError::Runtime(format!("exec `{cmdline}`: {e}")))?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        self.exec_stdin = stdin.map(|s| Arc::new(tokio::sync::Mutex::new(s)));

        let out_handle = handle.clone();
        if let Some(stdout) = stdout {
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut stdout = stdout;
                let mut buf = [0u8; 8192];
                loop {
                    match stdout.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let _ = out_handle.data(channel, buf[..n].to_vec()).await;
                        }
                    }
                }
            });
        }
        let err_handle = handle.clone();
        if let Some(stderr) = stderr {
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut stderr = stderr;
                let mut buf = [0u8; 8192];
                loop {
                    match stderr.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let _ = err_handle
                                .extended_data(channel, 1, buf[..n].to_vec())
                                .await;
                        }
                    }
                }
            });
        }

        let handle = handle;
        tokio::spawn(async move {
            let status = child.wait().await;
            let code = status.map(|s| s.code().unwrap_or(1)).unwrap_or(1);
            let _ = handle.exit_status_request(channel, code as u32).await;
            let _ = handle.eof(channel).await;
            let _ = handle.close(channel).await;
        });
        Ok(())
    }
}
