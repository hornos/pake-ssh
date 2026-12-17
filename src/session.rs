//! `serve` and `connect` session orchestration (spec §4.2, §4.3, §5.3, §6).

use crate::backend::{self, Backend, BackendMode};
use crate::code::{PakeCode, PQC_MIN_WORDS};
use crate::crypto::{
    self, aead_open, aead_seal, ct_eq, derive_pq_session_keys, derive_session_keys, mac_connect,
    mac_connect_pq, mac_serve, mac_serve_pq, pq_transcript_hash, stream_bind_token, Nonce128,
};
use crate::error::{AppError, Result};
use crate::framing::{AeadFrameReader, AeadFrameWriter};
use crate::protocol::{
    alpn, decode_msg, Inbound, Msg1, Msg1Pq, Msg2, Msg2Pq, Msg3, Msg3Pq, PeerPayload,
    PROTOCOL_VERSION, PROTOCOL_VERSION_V2,
};
use crate::signaling::{ReceivedMsg, Signaling, SignalingFactory};
use crate::transport;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, TryKeyInit};
use ml_kem::ml_kem_768::{Ciphertext, EncapsulationKey};
use ml_kem::{KeyExport, MlKem768};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// SPAKE2 identity strings binding the exchange to this protocol
/// (`idA` = connect side, `idB` = serve side).
const ID_A: &[u8] = b"pake-ssh/connect/v1";
const ID_B: &[u8] = b"pake-ssh/serve/v1";

/// How long `serve` waits for at least one signaling relay.
const SIGNALING_READY: Duration = Duration::from_secs(15);
/// Default window the `connect` side waits for Msg1 candidates.
const MSG1_WAIT: Duration = Duration::from_secs(45);
/// Grace period after the first Msg1 to collect fresher candidates.
const MSG1_COLLECT_GRACE: Duration = Duration::from_secs(2);
/// Per-candidate wait for Msg3 (a dead/stale Msg1 times out and we try the
/// next freshest one; a MAC failure instead is a hard bailout).
const MSG3_WAIT: Duration = Duration::from_secs(20);
/// Max Msg1 candidates the client will try (guards against stale rooms).
const MAX_ATTEMPTS: usize = 3;
/// How long the client waits for its local `ssh` to attach to the ingress.
const INGRESS_ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);
/// Per-attempt budget for the QUIC dial.
const DIAL_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(15);
/// QUIC dial attempts on timeout. Each failed attempt still drives iroh's
/// background path discovery (relay handshake, reflexive addresses, hole
/// punch), so a retry seconds later routinely succeeds where the first
/// attempt timed out.
const DIAL_ATTEMPTS: usize = 3;

// ---------------------------------------------------------------------------
// serve
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ServeOpts {
    pub backend: BackendMode,
    pub target: SocketAddr,
    pub words: usize,
    pub ttl: Duration,
    pub no_relay: bool,
    pub iroh_relay: Option<String>,
    pub keep_alive: bool,
    pub json: bool,
    pub require_consent: bool,
    /// Built-in backend SSH key policy (see `crate::auth`). Ignored by the
    /// `system` backend, where sshd authenticates as usual.
    pub auth_policy: crate::auth::AuthPolicy,
    /// Explicit `authorized_keys` path; default discovery is
    /// `~/.ssh/authorized_keys` (auto policy only).
    pub authorized_keys: Option<std::path::PathBuf>,
    /// Protocol v2: ML-KEM-768 + ≥128-bit PSK, strict PQ TLS, app-layer
    /// AEAD over QUIC, PQ-pinned SSH KEX/cipher. Fails closed.
    pub pqc_only: bool,
    /// Test/embedding hook: serve an externally chosen code instead of
    /// generating one (production always passes `None`).
    pub fixed_code: Option<PakeCode>,
    /// Embedded-consumer (GUI) event sink; the CLI passes `None` and gets
    /// the `--json` / human emitters instead.
    pub event_tx: Option<tokio::sync::mpsc::UnboundedSender<SessionEvent>>,
    /// GUI consent queries; the CLI uses the terminal prompt instead.
    pub consent_tx: Option<tokio::sync::mpsc::UnboundedSender<ConsentQuery>>,
}

pub async fn serve(opts: &ServeOpts, factory: &dyn SignalingFactory) -> Result<()> {
    // Validate the v2 code policy before any backend probe, signaling
    // connection or endpoint bind: a usage error must not touch the network.
    if opts.pqc_only {
        match &opts.fixed_code {
            Some(fixed) => fixed.require_pq()?,
            None => {
                if opts.words < PQC_MIN_WORDS {
                    return Err(AppError::Usage(format!(
                        "post-quantum mode needs at least {PQC_MIN_WORDS} EFF words (got {}); \
                         pass --no-pqc for a shorter code that is NOT post-quantum safe",
                        opts.words
                    )));
                }
            }
        }
    }
    // Auto mode re-resolves per session so --keep-alive can pick up an
    // sshd that started (or stopped) between sessions.
    loop {
        let backend = backend::resolve(opts.backend, &opts.target.to_string())?;
        serve_once(opts, factory, &backend).await?;
        if !opts.keep_alive {
            return Ok(());
        }
        // --keep-alive: rotate to a fresh slot + code for the next session
        emit_event(opts, SessionEvent::Rotating);
    }
}

async fn serve_once(
    opts: &ServeOpts,
    factory: &dyn SignalingFactory,
    backend: &Backend,
) -> Result<()> {
    let deadline = Instant::now() + opts.ttl;

    // Builtin backend: ephemeral in-memory host key, advertised (fingerprint
    // + public line) inside the encrypted Msg3 envelope.
    let builtin_host_key = match backend {
        Backend::Builtin => Some(crate::builtin::generate_host_key().map_err(AppError::Runtime)?),
        Backend::System(_) => None,
    };
    // Resolve the SSH key policy per session: --keep-alive should notice an
    // authorized_keys that appeared (or changed) between sessions. Only the
    // builtin backend enforces it; the system backend defers to sshd.
    let builtin_auth = Arc::new(match backend {
        Backend::Builtin => {
            crate::auth::resolve(opts.auth_policy, opts.authorized_keys.as_deref())?
        }
        Backend::System(_) => crate::auth::BuiltinAuth::code_only(),
    });

    // 1. one-time code + signaling room
    let code = match &opts.fixed_code {
        Some(fixed) => fixed.clone(),
        None => PakeCode::generate(opts.words)?,
    };
    // Protocol v2 derives its PSK from the code itself: a short code would
    // be a guessable password, so refuse anything below 128 bits.
    if opts.pqc_only {
        code.require_pq()?;
    }
    let mut sig = factory.make(code.slot);
    sig.wait_ready(SIGNALING_READY).await?;

    // 2. ephemeral iroh endpoint (throwaway key per session)
    let ep =
        transport::make_endpoint(opts.no_relay, opts.iroh_relay.as_deref(), opts.pqc_only).await?;
    let my_addr = transport::endpoint_addr(&ep, !opts.no_relay).await?;

    // 3. Publish Msg1. v1: SPAKE2 (serve plays side B). v2: an ML-KEM-768
    //    encapsulation key; the PSK from the high-entropy code authenticates
    //    the exchange.
    let serve_nonce: Nonce128 = rand::random();
    enum HostHandshake {
        V1 {
            spake: Spake2<Ed25519Group>,
            x_star: Vec<u8>,
        },
        V2 {
            dk: ml_kem::ml_kem_768::DecapsulationKey,
            ek: Vec<u8>,
        },
    }
    let (handshake, msg1_json) = if opts.pqc_only {
        let (dk, ek) = MlKem768::generate_keypair();
        let ek_bytes = ek.to_bytes().as_slice().to_vec();
        let msg1 = Msg1Pq {
            v: PROTOCOL_VERSION_V2,
            role: "serve".into(),
            serve_nonce: hex::encode(serve_nonce),
            ek: hex::encode(&ek_bytes),
        };
        let json = serde_json::to_string(&msg1)?;
        sig.publish(&json).await?;
        (HostHandshake::V2 { dk, ek: ek_bytes }, json)
    } else {
        let (spake_b, x_star) = Spake2::<Ed25519Group>::start_b(
            &Password::new(code.password()),
            &Identity::new(ID_A),
            &Identity::new(ID_B),
        );
        let x_star = AsRef::<[u8]>::as_ref(&x_star).to_vec();
        let msg1 = Msg1 {
            v: PROTOCOL_VERSION,
            role: "serve".into(),
            serve_nonce: hex::encode(serve_nonce),
            x_star: hex::encode(&x_star),
        };
        let json = serde_json::to_string(&msg1)?;
        sig.publish(&json).await?;
        (
            HostHandshake::V1 {
                spake: spake_b,
                x_star,
            },
            json,
        )
    };

    let username = current_username();
    let backend_name = match backend {
        Backend::System(target) => format!("system sshd ({target})"),
        Backend::Builtin => "built-in ephemeral SSH (russh)".to_string(),
    };
    let backend_kind = match backend {
        Backend::System(_) => "system",
        Backend::Builtin => "builtin",
    };
    let ready_event = SessionEvent::Ready {
        code: code.to_string(),
        user: username.clone(),
        backend: backend_name.clone(),
        target: match backend {
            Backend::System(t) => t.to_string(),
            Backend::Builtin => String::new(),
        },
        expires_in: opts.ttl.as_secs(),
        auth: match backend {
            Backend::Builtin => builtin_auth.describe(),
            Backend::System(_) => String::new(),
        },
    };
    emit_event(opts, ready_event);

    // 4. wait for a single Msg2 candidate (spec: hard single-attempt).
    //    Only the message family matching our mode is accepted; the other
    //    protocol version is ignored, never downgraded to.
    enum Offer {
        V1(Msg2),
        V2(Msg2Pq),
    }
    let reannounce = sig.reannounce_interval();
    let offer = loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(AppError::Signaling(format!(
                "TTL of {}s expired before a helper connected",
                opts.ttl.as_secs()
            )));
        };
        // On relays that do not store messages, a helper that subscribes
        // after our first announcement would never find us. Repeat it at a
        // polite interval until someone answers.
        let repeat = async {
            match reannounce {
                Some(interval) => tokio::time::sleep(interval).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = repeat => {
                sig.publish(&msg1_json).await?;
                continue;
            }
            received = tokio::time::timeout(remaining, sig.recv()) => match received {
                Err(_) => {
                    return Err(AppError::Signaling(format!(
                        "TTL of {}s expired before a helper connected",
                        opts.ttl.as_secs()
                    )))
                }
                Ok(None) => {
                    return Err(AppError::Signaling("lost all signaling relays".into()))
                }
                Ok(Some(ReceivedMsg { content, .. })) => match decode_msg(&content) {
                    Ok(Inbound::M2(m2)) if !opts.pqc_only => break Offer::V1(m2),
                    Ok(Inbound::M2Pq(m2)) if opts.pqc_only => break Offer::V2(m2),
                    // Our own Msg1 echoes and unrelated events are ignored.
                    Ok(_) => continue,
                    Err(_) => continue,
                },
            },
        }
    };

    // 5. derive keys, verify key confirmation (constant time, one attempt).
    // Malformed fields still consume the single attempt — the room is
    // single-shot by design, so attacker junk cannot probe-and-retry.
    let fail_attempt = |what: &str| {
        AppError::Auth(format!(
            "Msg2 candidate consumed the single attempt: malformed {what}"
        ))
    };
    let (keys, expected, offered_mac_connect, enc_addr_connect) = match (handshake, offer) {
        (HostHandshake::V1 { spake, x_star }, Offer::V1(m2)) => {
            let connect_nonce = m2
                .nonce_bytes()
                .map_err(|_| fail_attempt("connect_nonce"))?;
            let y_star = m2.y_star_bytes().map_err(|_| fail_attempt("y_star"))?;
            let offered = m2
                .mac_connect_bytes()
                .map_err(|_| fail_attempt("mac_connect"))?;
            let shared = spake.finish(&y_star)?;
            let keys = derive_session_keys(&shared, &serve_nonce, &connect_nonce, &x_star, &y_star);
            let expected = mac_connect(&keys, &serve_nonce, &x_star, &connect_nonce, &y_star);
            let enc = m2
                .enc_addr_connect_bytes()
                .map_err(|_| fail_attempt("enc_addr_connect"))?;
            (keys, expected, offered, enc)
        }
        (HostHandshake::V2 { dk, ek }, Offer::V2(m2)) => {
            let connect_nonce = m2
                .nonce_bytes()
                .map_err(|_| fail_attempt("connect_nonce"))?;
            let ct_bytes = m2.ct_bytes().map_err(|_| fail_attempt("ct"))?;
            let offered = m2
                .mac_connect_bytes()
                .map_err(|_| fail_attempt("mac_connect"))?;
            let ct = Ciphertext::try_from(ct_bytes.as_slice()).map_err(|_| fail_attempt("ct"))?;
            let mlkem_shared = dk.decapsulate(&ct);
            let transcript = pq_transcript_hash(&serve_nonce, &ek, &connect_nonce, &ct_bytes);
            let keys = derive_pq_session_keys(
                mlkem_shared.as_slice(),
                &code.password(),
                &serve_nonce,
                &connect_nonce,
                &transcript,
            );
            let expected = mac_connect_pq(&keys, &transcript);
            let enc = m2
                .enc_addr_connect_bytes()
                .map_err(|_| fail_attempt("enc_addr_connect"))?;
            (keys, expected, offered, enc)
        }
        _ => unreachable!("message family is filtered by the receive loop"),
    };
    if !ct_eq(&expected, &offered_mac_connect) {
        // Hard bailout: wrong code or active MITM guess. Never retry.
        return Err(AppError::Auth(
            "key confirmation failed — wrong code or tampering; aborting (single-attempt bailout)"
                .into(),
        ));
    }
    let peer: PeerPayload =
        serde_json::from_slice(&aead_open(&keys.k_sig_aead, &enc_addr_connect)?)
            .map_err(|e| AppError::Auth(format!("peer payload undecodable: {e}")))?;
    let peer_user = sanitize_display(&peer.username);
    let peer_os = sanitize_display(&peer.os);
    let peer_backend = sanitize_display(&peer.backend);

    emit_event(
        opts,
        SessionEvent::Connecting {
            peer_user: peer_user.clone(),
            peer_os: peer_os.clone(),
            peer_backend,
        },
    );

    // 6. optional explicit consent before attaching the shell (terminal
    // prompt for the CLI, GUI modal via the consent channel).
    if opts.require_consent {
        let allowed = match &opts.consent_tx {
            Some(tx) => {
                let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
                let _ = tx.send(ConsentQuery {
                    peer_user: peer_user.clone(),
                    peer_os: peer_os.clone(),
                    reply: reply_tx,
                });
                reply_rx.await.unwrap_or(false)
            }
            None => consent_prompt(&peer_user, &peer_os).await?,
        };
        if !allowed {
            return Err(AppError::Auth("user rejected the incoming session".into()));
        }
    }

    // 7. Msg3: our confirmation MAC + encrypted endpoint & metadata.
    let (host_key_fp, host_pubkey) = match (&builtin_host_key, backend) {
        (Some(key), Backend::Builtin) => {
            let (line, fp) = crate::builtin::host_key_material(key);
            (Some(fp), Some(line))
        }
        _ => (None, None),
    };
    let my_payload = PeerPayload {
        endpoint_addr: my_addr,
        username: username.clone(),
        os: current_os(),
        backend: backend_kind.to_string(),
        host_key_fp: host_key_fp.clone(),
        host_pubkey,
    };
    let payload_sealed = aead_seal(&keys.k_sig_aead, &serde_json::to_vec(&my_payload)?);
    let msg3_json = if opts.pqc_only {
        serde_json::to_string(&Msg3Pq {
            v: PROTOCOL_VERSION_V2,
            role: "serve".into(),
            mac_serve: hex::encode(mac_serve_pq(&keys, &expected)),
            enc_payload_serve: hex::encode(payload_sealed),
        })?
    } else {
        serde_json::to_string(&Msg3 {
            v: PROTOCOL_VERSION,
            role: "serve".into(),
            mac_serve: hex::encode(mac_serve(&keys, &expected)),
            enc_payload_serve: hex::encode(payload_sealed),
        })?
    };
    sig.publish(&msg3_json).await?;
    sig.close();

    // 8. accept the P2P QUIC connection and verify the stream-binding token.
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return Err(AppError::Signaling(format!(
            "TTL of {}s expired before the P2P connection completed",
            opts.ttl.as_secs()
        )));
    };
    let conn = tokio::time::timeout(remaining, async {
        let incoming = ep
            .accept()
            .await
            .ok_or_else(|| AppError::Traversal("no incoming connection".into()))?;
        let connecting = incoming
            .accept()
            .map_err(|e| AppError::Traversal(format!("accept: {e}")))?;
        connecting
            .await
            .map_err(|e| AppError::Traversal(format!("quic handshake: {e}")))
    })
    .await
    .map_err(|_| {
        AppError::Signaling(format!(
            "TTL of {}s expired before the P2P connection completed",
            opts.ttl.as_secs()
        ))
    })??;

    let (quic_send, quic_recv) = conn
        .accept_bi()
        .await
        .map_err(|e| AppError::Traversal(format!("accept_bi: {e}")))?;

    // Protocol v2 adds an independent AEAD layer over the QUIC stream, so a
    // forged QUIC node identity cannot expose or modify SSH bytes. The bind
    // token is the first authenticated frame in that mode.
    let (mut reader, writer): (BoxedReader, BoxedWriter) = if opts.pqc_only {
        (
            Box::new(AeadFrameReader::new(quic_recv, keys.k_app_c2s)),
            Box::new(AeadFrameWriter::new(quic_send, keys.k_app_s2c)),
        )
    } else {
        (Box::new(quic_recv), Box::new(quic_send))
    };

    let mut bind = [0u8; 32];
    reader
        .read_exact(&mut bind)
        .await
        .map_err(|e| AppError::Auth(format!("stream closed before bind token: {e}")))?;
    if !ct_eq(&bind, &stream_bind_token(&keys.k_quic_psk)) {
        conn.close(1u8.into(), b"pake-ssh: bind token mismatch");
        return Err(AppError::Auth(
            "QUIC stream-binding token mismatch — the peer did not complete the PAKE exchange"
                .into(),
        ));
    }

    let session_start = Instant::now();
    emit_event(
        opts,
        SessionEvent::Connected {
            peer_user: peer_user.clone(),
            direct: opts.no_relay,
        },
    );

    // 9. bridge the authenticated QUIC stream to the SSH backend.
    let res = match backend {
        Backend::System(target) => {
            let tcp = tokio::net::TcpStream::connect(target)
                .await
                .map_err(|e| AppError::Backend(format!("local sshd {target} refused: {e}")))?;
            tcp.set_nodelay(true).ok();
            bridge_bidir(reader, writer, Box::new(tcp)).await
        }
        Backend::Builtin => {
            let host_key =
                builtin_host_key.expect("builtin host key was generated at session start");
            let joined = tokio::io::join(reader, writer);
            crate::builtin::run(joined, &username, host_key, opts.pqc_only, builtin_auth).await
        }
    };

    emit_event(
        opts,
        SessionEvent::Disconnected {
            duration_secs: session_start.elapsed().as_secs(),
        },
    );
    // Gracefully retire the endpoint (also stops iroh's background tasks).
    ep.close().await;
    res
}

// ---------------------------------------------------------------------------
// session events (GUI/JSON/terminal consumers)
// ---------------------------------------------------------------------------

/// High-level session lifecycle events, consumed by the CLI emitters and the
/// QuickSupport GUI (spec §2.2/§2.3).
#[derive(Debug, Clone)]
pub enum SessionEvent {
    /// The one-time code is live: share it with your helper.
    Ready {
        code: String,
        user: String,
        backend: String,
        target: String,
        expires_in: u64,
        /// Built-in backend key policy summary, e.g. `code only` or
        /// `code + ssh key (3 accepted)`; empty for the system backend.
        auth: String,
    },
    /// A helper completed the PAKE handshake (pre-consent).
    Connecting {
        peer_user: String,
        peer_os: String,
        peer_backend: String,
    },
    /// The authenticated P2P SSH session is up.
    Connected { peer_user: String, direct: bool },
    /// The session ended.
    Disconnected { duration_secs: u64 },
    /// `--keep-alive`: rotating to a fresh slot and code.
    Rotating,
}

impl SessionEvent {
    pub fn kind(&self) -> &'static str {
        match self {
            SessionEvent::Ready { .. } => "ready",
            SessionEvent::Connecting { .. } => "connecting",
            SessionEvent::Connected { .. } => "connected",
            SessionEvent::Disconnected { .. } => "disconnected",
            SessionEvent::Rotating => "rotating",
        }
    }

    /// The `--json` machine-readable form (spec §4.2).
    pub fn to_json(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        obj.insert(
            "event".into(),
            serde_json::Value::String(self.kind().into()),
        );
        match self {
            SessionEvent::Ready {
                code,
                user,
                backend,
                target,
                expires_in,
                auth,
            } => {
                obj.insert("code".into(), code.clone().into());
                obj.insert("user".into(), user.clone().into());
                obj.insert("backend".into(), backend.clone().into());
                obj.insert("target".into(), target.clone().into());
                obj.insert("expires_in".into(), (*expires_in).into());
                obj.insert("auth".into(), auth.clone().into());
            }
            SessionEvent::Connecting {
                peer_user,
                peer_os,
                peer_backend,
            } => {
                obj.insert("peer_user".into(), peer_user.clone().into());
                obj.insert("peer_os".into(), peer_os.clone().into());
                obj.insert("peer_backend".into(), peer_backend.clone().into());
            }
            SessionEvent::Connected { peer_user, direct } => {
                obj.insert("peer_user".into(), peer_user.clone().into());
                obj.insert(
                    "transport".into(),
                    if *direct { "direct" } else { "p2p-or-relay" }.into(),
                );
            }
            SessionEvent::Disconnected { duration_secs } => {
                obj.insert("duration_secs".into(), (*duration_secs).into());
            }
            SessionEvent::Rotating => {
                obj.insert("note".into(), "generating a fresh slot and code".into());
            }
        }
        obj.into()
    }

    /// The human-readable terminal line.
    pub fn to_human(&self) -> String {
        match self {
            SessionEvent::Ready {
                code,
                user,
                backend,
                expires_in,
                auth,
                ..
            } => {
                let auth_line = if auth.is_empty() {
                    String::new()
                } else {
                    format!("   auth: {auth}\n    ")
                };
                format!(
                    "pake-ssh {VERSION} — share this one-time code:\n\n    {code}\n\n    \
                     user: {user}   backend: {backend}\n    \
                     {auth_line}expires in {expires_in}s\n\
                     waiting for incoming connection..."
                )
            }
            SessionEvent::Connecting {
                peer_user, peer_os, ..
            } => {
                format!("authenticated helper: {peer_user} ({peer_os})")
            }
            SessionEvent::Connected { peer_user, .. } => {
                format!("session connected with {peer_user}")
            }
            SessionEvent::Disconnected { duration_secs } => {
                format!("session ended after {duration_secs}s")
            }
            SessionEvent::Rotating => {
                "generating a fresh slot and code for the next session...".into()
            }
        }
    }
}

/// A GUI consent query: the modal shows the peer, and the Allow/Reject
/// choice travels back on `reply` (spec §2.3).
#[derive(Debug)]
pub struct ConsentQuery {
    pub peer_user: String,
    pub peer_os: String,
    pub reply: tokio::sync::oneshot::Sender<bool>,
}

/// Terminal consent prompt (spec §2.3): `--require-consent`.
async fn consent_prompt(peer_user: &str, peer_os: &str) -> Result<bool> {
    use tokio::io::AsyncBufReadExt;
    eprintln!();
    eprintln!("=== Incoming SSH Session Request ===");
    eprintln!("A helper has authenticated with your one-time PAKE code.");
    eprintln!("Connection type: Direct P2P (Encrypted QUIC)");
    eprintln!();
    eprintln!("  helper: {} ({})", peer_user, peer_os);
    eprintln!();
    eprintln!("Allow shell access? [y/N]");
    let mut line = String::new();
    tokio::io::BufReader::new(tokio::io::stdin())
        .read_line(&mut line)
        .await?;
    let answer = line.trim().to_lowercase();
    Ok(answer == "y" || answer == "yes")
}

// ---------------------------------------------------------------------------
// connect
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ConnectOpts {
    pub code: String,
    pub no_relay: bool,
    pub iroh_relay: Option<String>,
    /// Must match the host's mode; the default requires a ≥10-word code.
    pub pqc_only: bool,
    /// SSH identity files (`-i`): forwarded verbatim to the local `ssh`
    /// client and inserted before the destination, ahead of `ssh_opts`.
    /// Empty means the client uses its agent and default identities.
    pub identity_files: Vec<String>,
    /// When true, pass `-o IdentitiesOnly=yes` so the agent's other keys
    /// are not tried (use with a non-empty `identity_files`).
    pub identities_only: bool,
    pub ssh_bin: String,
    pub local_port: u16,
    pub strict_host_key: StrictHostKey,
    pub user: Option<String>,
    /// Extra ssh options inserted before the destination (e.g. `-tt`).
    pub ssh_opts: Vec<String>,
    /// Remote command words placed after the destination.
    pub ssh_args: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrictHostKey {
    /// Ephemeral host keys: no checking, nothing recorded.
    No,
    /// Record on first use (`StrictHostKeyChecking=accept-new`).
    AcceptNew,
    /// Fail on unknown host keys (`StrictHostKeyChecking=yes`).
    Yes,
}

pub async fn connect(opts: &ConnectOpts, factory: &dyn SignalingFactory) -> Result<()> {
    let code = PakeCode::parse(&opts.code)?;
    if opts.pqc_only {
        code.require_pq()?;
        // Fail before touching the network: an `ssh` that cannot negotiate
        // the pinned algorithms must not consume the host's one-time code.
        require_pq_ssh(&opts.ssh_bin)?;
    }
    let mut sig = factory.make(code.slot);
    sig.wait_ready(SIGNALING_READY).await?;

    // Ephemeral iroh endpoint (throwaway key per session).
    let ep =
        transport::make_endpoint(opts.no_relay, opts.iroh_relay.as_deref(), opts.pqc_only).await?;
    let my_addr = transport::endpoint_addr(&ep, !opts.no_relay).await?;

    eprintln!("pake-ssh: waiting for a host advertising code {}...", code);

    // 1. Collect Msg1 candidates (freshest first). Msg1s from dead sessions
    //    in the same 10-minute bucket can still be on the relays; we try the
    //    newest first and fall through on timeouts — but a MAC mismatch is a
    //    hard, final bailout per spec.
    let candidates = collect_msg1(&mut sig, MSG1_WAIT, opts.pqc_only).await?;

    let mut last_timeout: Option<AppError> = None;
    for m1 in candidates.iter().take(MAX_ATTEMPTS) {
        match dial(&code, &ep, my_addr.clone(), &mut sig, m1, opts.pqc_only).await {
            Ok((conn, keys, peer)) => {
                // Signaling is done: close all public relay websockets now.
                sig.close();
                let res = client_session(opts, &ep, conn, keys, peer).await;
                ep.close().await;
                return res;
            }
            Err(AppError::Auth(msg)) => return Err(AppError::Auth(msg)),
            Err(e @ AppError::Signaling(_)) => {
                last_timeout = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    ep.close().await;
    Err(last_timeout
        .unwrap_or_else(|| AppError::Signaling("no host answered for this code".into())))
}

/// A Msg1 candidate in either protocol family. Only the family matching the
/// local mode is ever collected, so a v2 client never talks to a v1 host.
pub enum Msg1Candidate {
    V1(Msg1),
    V2(Msg1Pq),
}

/// Gather Msg1 candidates, freshest first, deduplicated by serve nonce.
async fn collect_msg1(
    sig: &mut Box<dyn Signaling>,
    wait: Duration,
    pqc_only: bool,
) -> Result<Vec<Msg1Candidate>> {
    let deadline = Instant::now() + wait;
    let mut first_seen: Option<Instant> = None;
    let mut out: Vec<Candidate> = Vec::new();
    let mut seen_nonces: HashSet<String> = HashSet::new();

    loop {
        let reached_grace = first_seen
            .map(|t| Instant::now() >= t + MSG1_COLLECT_GRACE)
            .unwrap_or(false);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            if out.is_empty() {
                return Err(AppError::Signaling(
                    "no host is advertising this code — is `pake-ssh serve` running?".into(),
                ));
            }
            break;
        }
        if reached_grace {
            break;
        }
        // Short poll so the grace period is honored promptly.
        let poll = remaining.min(MSG1_COLLECT_GRACE);
        match tokio::time::timeout(poll, sig.recv()).await {
            Ok(Some(ReceivedMsg {
                content,
                created_at,
            })) => match decode_msg(&content) {
                Ok(Inbound::M1(m1)) if !pqc_only => {
                    if first_seen.is_none() {
                        first_seen = Some(Instant::now());
                    }
                    if seen_nonces.insert(m1.serve_nonce.clone()) {
                        out.push(Candidate {
                            msg: Msg1Candidate::V1(m1),
                            candidate_created_at: created_at,
                        });
                    }
                }
                Ok(Inbound::M1Pq(m1)) if pqc_only => {
                    if first_seen.is_none() {
                        first_seen = Some(Instant::now());
                    }
                    if seen_nonces.insert(m1.serve_nonce.clone()) {
                        out.push(Candidate {
                            msg: Msg1Candidate::V2(m1),
                            candidate_created_at: created_at,
                        });
                    }
                }
                Ok(_) => {}
                Err(_) => {}
            },
            Ok(None) => {
                if out.is_empty() {
                    return Err(AppError::Signaling("lost all signaling relays".into()));
                }
                break;
            }
            Err(_) => continue,
        }
    }
    // Freshness order: relays deliver roughly in publish order, but trust the
    // event timestamps and try the most recent Msg1 first.
    out.sort_by_key(|c| std::cmp::Reverse(c.candidate_created_at));
    Ok(out.into_iter().map(|c| c.msg).collect())
}

/// A Msg1 candidate with its relay timestamp.
struct Candidate {
    msg: Msg1Candidate,
    candidate_created_at: u64,
}

/// Perform the v1 SPAKE2 or v2 ML-KEM + PSK exchange for one Msg1 candidate
/// and dial the resulting iroh endpoint.
async fn dial(
    code: &PakeCode,
    ep: &iroh::Endpoint,
    my_addr: iroh::EndpointAddr,
    sig: &mut Box<dyn Signaling>,
    candidate: &Msg1Candidate,
    pqc_only: bool,
) -> Result<(iroh::endpoint::Connection, crypto::SessionKeys, PeerPayload)> {
    // Lock onto this single serve_nonce (spec §5.3 step 2). Malformed fields
    // make this a bad candidate (relay junk), not an auth failure.
    let bad_candidate =
        |what: &str| AppError::Signaling(format!("bad Msg1 candidate: malformed {what}"));
    let connect_nonce: Nonce128 = rand::random();
    let my_payload = PeerPayload {
        endpoint_addr: my_addr,
        username: current_username(),
        os: current_os(),
        backend: String::new(),
        host_key_fp: None,
        host_pubkey: None,
    };

    let (keys, mac_connect_v, offer_json) = match candidate {
        Msg1Candidate::V1(m1) => {
            let serve_nonce = m1.nonce_bytes().map_err(|_| bad_candidate("serve_nonce"))?;
            let x_star = m1.x_star_bytes().map_err(|_| bad_candidate("x_star"))?;

            // connect plays SPAKE2 side A; its outbound message is Y*.
            let (spake_a, y_star) = Spake2::<Ed25519Group>::start_a(
                &Password::new(code.password()),
                &Identity::new(ID_A),
                &Identity::new(ID_B),
            );
            let y_star = AsRef::<[u8]>::as_ref(&y_star).to_vec();

            // Shared secret and session keys. A structurally invalid blinded
            // point makes this a *bad candidate* (junk a hostile relay may
            // have flooded the room with), not a failed key confirmation:
            // the single-attempt bailout per spec §5.3 belongs to MAC
            // mismatches, so we skip to the next candidate instead.
            let shared = spake_a
                .finish(&x_star)
                .map_err(|e| AppError::Signaling(format!("bad Msg1 candidate: {e}")))?;
            let keys = derive_session_keys(&shared, &serve_nonce, &connect_nonce, &x_star, &y_star);
            let mac_c = mac_connect(&keys, &serve_nonce, &x_star, &connect_nonce, &y_star);
            let enc_addr = aead_seal(&keys.k_sig_aead, &serde_json::to_vec(&my_payload)?);
            let offer = Msg2 {
                v: PROTOCOL_VERSION,
                role: "connect".into(),
                connect_nonce: hex::encode(connect_nonce),
                y_star: hex::encode(&y_star),
                mac_connect: hex::encode(mac_c),
                enc_addr_connect: hex::encode(enc_addr),
            };
            (keys, mac_c, serde_json::to_string(&offer)?)
        }
        Msg1Candidate::V2(m1) => {
            let serve_nonce = m1.nonce_bytes().map_err(|_| bad_candidate("serve_nonce"))?;
            let ek_bytes = m1.ek_bytes().map_err(|_| bad_candidate("ek"))?;
            let ek =
                EncapsulationKey::new_from_slice(&ek_bytes).map_err(|_| bad_candidate("ek"))?;
            let (ct, mlkem_shared) = ek.encapsulate();
            let ct_bytes = ct.as_slice().to_vec();
            let transcript = pq_transcript_hash(&serve_nonce, &ek_bytes, &connect_nonce, &ct_bytes);
            let keys = derive_pq_session_keys(
                mlkem_shared.as_slice(),
                &code.password(),
                &serve_nonce,
                &connect_nonce,
                &transcript,
            );
            let mac_c = mac_connect_pq(&keys, &transcript);
            let enc_addr = aead_seal(&keys.k_sig_aead, &serde_json::to_vec(&my_payload)?);
            let offer = Msg2Pq {
                v: PROTOCOL_VERSION_V2,
                role: "connect".into(),
                connect_nonce: hex::encode(connect_nonce),
                ct: hex::encode(&ct_bytes),
                mac_connect: hex::encode(mac_c),
                enc_addr_connect: hex::encode(enc_addr),
            };
            (keys, mac_c, serde_json::to_string(&offer)?)
        }
    };
    sig.publish(&offer_json).await?;

    // Wait for Msg3 from the serve peer (ignore unrelated traffic).
    // Verification happens inside the loop: a Msg3 with malformed fields is
    // skipped (relay junk), while a *parseable* Msg3 with a wrong MAC is
    // the hard single-attempt bailout from spec §5.3.
    let deadline = Instant::now() + MSG3_WAIT;
    let expected_serve_mac = if pqc_only {
        mac_serve_pq(&keys, &mac_connect_v)
    } else {
        mac_serve(&keys, &mac_connect_v)
    };
    let enc_payload_serve = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(AppError::Signaling(
                "the host did not answer our handshake in time — it may be a stale code; \
                 trying the next freshest candidate"
                    .into(),
            ));
        }
        let (offered_mac, enc_payload) = match tokio::time::timeout(remaining, sig.recv()).await {
            Ok(Some(ReceivedMsg { content, .. })) => match decode_msg(&content) {
                Ok(Inbound::M3(m3)) if !pqc_only => {
                    // Malformed fields = junk; keep waiting.
                    let (Ok(mac), Ok(enc)) = (m3.mac_serve_bytes(), m3.enc_payload_serve_bytes())
                    else {
                        continue;
                    };
                    (mac, enc)
                }
                Ok(Inbound::M3Pq(m3)) if pqc_only => {
                    let (Ok(mac), Ok(enc)) = (m3.mac_serve_bytes(), m3.enc_payload_serve_bytes())
                    else {
                        continue;
                    };
                    (mac, enc)
                }
                Ok(_) => continue,
                Err(_) => continue,
            },
            Ok(None) => {
                return Err(AppError::Signaling(
                    "lost all signaling relays mid-handshake".into(),
                ))
            }
            Err(_) => {
                return Err(AppError::Signaling(
                    "the host did not answer our handshake in time — it may be a stale code; \
                     trying the next freshest candidate"
                        .into(),
                ))
            }
        };
        if !ct_eq(&expected_serve_mac, &offered_mac) {
            return Err(AppError::Auth(
                "key confirmation from the host failed — wrong code or a relay \
                 attacker (single-attempt bailout)"
                    .into(),
            ));
        }
        break enc_payload;
    };
    // MAC verified above; a payload that still fails to parse is a protocol
    // violation by the authenticated peer.
    let peer: PeerPayload =
        serde_json::from_slice(&aead_open(&keys.k_sig_aead, &enc_payload_serve)?)
            .map_err(|e| AppError::Auth(format!("host payload undecodable: {e}")))?;

    eprintln!(
        "pake-ssh: peer is {}@{} (backend: {})",
        sanitize_display(&peer.username),
        sanitize_display(&peer.os),
        sanitize_display(&peer.backend)
    );
    if let Some(fp) = &peer.host_key_fp {
        eprintln!("pake-ssh: peer host key: {}", sanitize_display(fp));
    }

    // Dial the iroh endpoint over QUIC (hole punch + relay fallback). A dial
    // can time out while iroh is still learning a usable path to the host;
    // every failed attempt advances that discovery, so retry timeouts before
    // giving up. Non-timeout errors (ALPN mismatch, endpoint closed, …) are
    // definitive and surface immediately.
    let mut conn = None;
    let mut last_err = String::new();
    for attempt in 1..=DIAL_ATTEMPTS {
        let dialed = tokio::time::timeout(
            DIAL_ATTEMPT_TIMEOUT,
            ep.connect(peer.endpoint_addr.clone(), alpn(pqc_only)),
        )
        .await;
        match dialed {
            Ok(Ok(c)) => {
                conn = Some(c);
                break;
            }
            Ok(Err(e)) => {
                let timed_out = matches!(
                    &e,
                    iroh::endpoint::ConnectError::Connection {
                        source: iroh::endpoint::ConnectionError::TimedOut,
                        meta: _,
                    }
                );
                last_err = e.to_string();
                if !timed_out {
                    return Err(AppError::Traversal(format!(
                        "connecting to host: {last_err}"
                    )));
                }
            }
            Err(_elapsed) => {
                last_err = format!("timed out after {}s", DIAL_ATTEMPT_TIMEOUT.as_secs())
            }
        }
        if attempt < DIAL_ATTEMPTS {
            eprintln!(
                "pake-ssh: no path to the host yet ({last_err}), retrying {attempt}/{}...",
                DIAL_ATTEMPTS - 1
            );
        }
    }
    let conn = conn.ok_or_else(|| {
        AppError::Traversal(format!(
            "connecting to host: {last_err} — no direct or relay path could be established; \
             check that outbound UDP and TCP/443 are allowed, or try `--no-relay` for a \
             direct-only path"
        ))
    })?;

    Ok((conn, keys, peer))
}

/// After Msg3: open the QUIC stream, send the bind token, stand up the local
/// ingress (loopback TCP port or Unix-socket ProxyCommand IPC — never a
/// network-reachable listener) and hand `ssh` the session.
async fn client_session(
    opts: &ConnectOpts,
    _ep: &iroh::Endpoint,
    conn: iroh::endpoint::Connection,
    keys: crypto::SessionKeys,
    peer: PeerPayload,
) -> Result<()> {
    let (quic_send, quic_recv) = conn
        .open_bi()
        .await
        .map_err(|e| AppError::Traversal(format!("open_bi: {e}")))?;
    // Protocol v2 adds its own AEAD layer over the QUIC stream; the bind
    // token is the first authenticated frame. v1 keeps the raw stream.
    let (reader, mut writer): (BoxedReader, BoxedWriter) = if opts.pqc_only {
        (
            Box::new(AeadFrameReader::new(quic_recv, keys.k_app_s2c)),
            Box::new(AeadFrameWriter::new(quic_send, keys.k_app_c2s)),
        )
    } else {
        (Box::new(quic_recv), Box::new(quic_send))
    };
    // First 32 bytes must be the PAKE stream-binding token (spec §6.1).
    writer
        .write_all(&stream_bind_token(&keys.k_quic_psk))
        .await
        .map_err(|e| AppError::Traversal(format!("sending bind token: {e}")))?;

    let user = match &opts.user {
        Some(u) => {
            if !validate_ssh_username(u) {
                return Err(AppError::Usage(format!(
                    "--user `{}` is not a valid SSH username",
                    sanitize_display(u)
                )));
            }
            u.clone()
        }
        None => {
            if !validate_ssh_username(&peer.username) {
                return Err(AppError::Auth(format!(
                    "peer advertised an invalid SSH username `{}`",
                    sanitize_display(&peer.username)
                )));
            }
            peer.username.clone()
        }
    };

    // Private per-session temporary directory (0o700 on Unix) holding the
    // IPC socket and optional pinned known_hosts file. Cleaned up on drop
    // even when an error or timeout cuts the session short.
    let session_dir = TempDirGuard::create()?;

    // Build the local ingress plus the ssh arguments that point ssh at it.
    let (ingress, mut ssh_extra, ssh_dest): (Ingress, Vec<String>, String) = if opts.local_port != 0
    {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", opts.local_port))
            .await
            .map_err(|e| AppError::Runtime(format!("binding local port: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| AppError::Runtime(e.to_string()))?
            .port();
        (
            Ingress::Tcp(listener),
            vec!["-p".into(), port.to_string()],
            format!("{user}@127.0.0.1"),
        )
    } else {
        #[cfg(unix)]
        {
            let path = session_dir.path().join("ipc.sock");
            let listener = tokio::net::UnixListener::bind(&path)
                .map_err(|e| AppError::Runtime(format!("binding IPC socket: {e}")))?;
            // Allow an explicit override (tests point this at the
            // real CLI binary since current_exe() is the harness).
            let proxy_bin = std::env::var("PAKE_SSH_PROXY_BIN")
                .ok()
                .or_else(|| {
                    std::env::current_exe()
                        .ok()
                        .map(|p| p.to_string_lossy().into_owned())
                })
                .unwrap_or_else(|| "pake-ssh".into());
            let proxy = format!(
                "{} proxy --unix {}",
                shell_quote(&proxy_bin),
                shell_quote(&path.to_string_lossy())
            );
            (
                Ingress::Unix { listener, path },
                vec!["-o".into(), format!("ProxyCommand={proxy}")],
                format!("{user}@pake-ssh-session"),
            )
        }
        #[cfg(not(unix))]
        {
            return Err(AppError::Runtime(
                "ProxyCommand IPC mode requires Unix sockets; pass --local-port on this platform"
                    .into(),
            ));
        }
    };

    // Optional: pin the inner SSH layer to the PAKE-exchanged host key. The
    // builtin backend advertises its ephemeral public key inside the
    // authenticated Msg3 envelope, so a temporary known_hosts entry turns
    // `--strict-host-key accept-new|yes` into genuine end-to-end verification.
    // The advertised line is validated first: it ends up in a file that ssh
    // parses, so a peer cannot smuggle extra entries via newlines.
    let mut pinned_known_hosts: Option<std::path::PathBuf> = None;
    if opts.strict_host_key != StrictHostKey::No {
        if let Some(pubkey) = peer
            .host_pubkey
            .as_deref()
            .and_then(crate::protocol::validate_host_pubkey)
        {
            let kh_path = session_dir.path().join("known_hosts");
            let content = format!(
                // Both destination forms we may present to ssh.
                "pake-ssh-session {pubkey}\n127.0.0.1 {pubkey}\n"
            );
            write_private_file(&kh_path, content.as_bytes())
                .map_err(|e| AppError::Runtime(format!("writing pinned known_hosts: {e}")))?;
            pinned_known_hosts = Some(kh_path);
        }
    }

    // Spawn ssh attached to the ingress.
    let mut cmd = tokio::process::Command::new(&opts.ssh_bin);
    if opts.pqc_only {
        // Inner SSH must not downgrade to a classical key exchange or a
        // 128-bit cipher. Command-line options come first, so they win over
        // any later user-supplied `-o` values (OpenSSH keeps the first).
        for pinned in [
            "KexAlgorithms=mlkem768x25519-sha256",
            "Ciphers=chacha20-poly1305@openssh.com",
            "MACs=hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com",
        ] {
            cmd.arg("-o").arg(pinned);
        }
    }
    if let Some(kh) = &pinned_known_hosts {
        // Real verification against the PAKE-exchanged key.
        cmd.arg("-o")
            .arg(format!("UserKnownHostsFile={}", kh.display()))
            .arg("-o")
            .arg("StrictHostKeyChecking=yes");
    } else {
        cmd.arg("-o").arg(format!(
            "StrictHostKeyChecking={}",
            match opts.strict_host_key {
                StrictHostKey::No => "no",
                StrictHostKey::AcceptNew => "accept-new",
                StrictHostKey::Yes => "yes",
            }
        ));
        if opts.strict_host_key == StrictHostKey::No {
            cmd.arg("-o").arg("UserKnownHostsFile=/dev/null");
        }
    }
    for a in ssh_extra.drain(..) {
        cmd.arg(a);
    }
    // Identity files come before the destination and before user --ssh-opt
    // values (OpenSSH tries -i keys first). A missing file is a usage error
    // caught in main.rs too; we re-check so embedders cannot pass junk.
    if opts.identities_only {
        cmd.arg("-o").arg("IdentitiesOnly=yes");
    }
    for id in &opts.identity_files {
        if !std::path::Path::new(id).exists() {
            return Err(AppError::Usage(format!("identity file `{id}` not found")));
        }
        cmd.arg("-i").arg(id);
    }
    for a in &opts.ssh_opts {
        cmd.arg(a);
    }
    cmd.arg("--").arg(&ssh_dest);
    for a in &opts.ssh_args {
        cmd.arg(a);
    }

    eprintln!(
        "pake-ssh: spawning {} ({})",
        opts.ssh_bin,
        match &ingress {
            Ingress::Tcp(l) => format!(
                "loopback 127.0.0.1:{}",
                l.local_addr().map(|a| a.port()).unwrap_or(0)
            ),
            #[cfg(unix)]
            Ingress::Unix { path, .. } => format!("IPC {}", path.display()),
        },
    );
    let mut child = cmd
        .spawn()
        .map_err(|e| AppError::Runtime(format!("spawning `{}`: {e}", opts.ssh_bin)))?;

    // Accept exactly one local connection (ssh via the ingress) and bridge
    // it to the authenticated QUIC stream.
    let local: BoxedIo = tokio::time::timeout(INGRESS_ACCEPT_TIMEOUT, async {
        match &ingress {
            Ingress::Tcp(listener) => listener
                .accept()
                .await
                .map(|(s, _)| Box::new(s) as BoxedIo)
                .map_err(|e| AppError::Runtime(format!("local accept: {e}"))),
            #[cfg(unix)]
            Ingress::Unix { listener, path } => {
                let res = listener
                    .accept()
                    .await
                    .map(|(s, _)| Box::new(s) as BoxedIo)
                    .map_err(|e| AppError::Runtime(format!("local accept: {e}")));
                let _ = std::fs::remove_file(path);
                res
            }
        }
    })
    .await
    .map_err(|_| AppError::Runtime("ssh did not attach to the ingress in time".into()))??;

    let bridge = tokio::spawn(bridge_bidir(reader, writer, local));

    // The session lives and dies with the ssh child process.
    let status = child
        .wait()
        .await
        .map_err(|e| AppError::Runtime(format!("waiting for ssh: {e}")))?;
    bridge.abort();
    let _ = conn.closed().await;

    let result = match status.code() {
        Some(0) => Ok(()),
        Some(n) => Err(AppError::Runtime(format!("ssh exited with status {n}"))),
        None => Err(AppError::Runtime("ssh was terminated by a signal".into())),
    };
    drop(session_dir);
    result
}

/// Validate an SSH username before passing it to the `ssh` client.
/// Rejects leading `-` (prevents option injection), whitespace, `@`,
/// control characters and overly long names.
pub fn validate_ssh_username(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 128
        && !user.starts_with('-')
        && !user
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '@')
}

/// Strip control characters (including ANSI escape sequences) from
/// peer-supplied metadata before displaying it on a terminal or GUI.
pub fn sanitize_display(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(128).collect()
}

/// Private per-session temporary directory (mode 0700 on Unix), removed
/// recursively when dropped.
struct TempDirGuard {
    path: std::path::PathBuf,
}

impl TempDirGuard {
    fn create() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!(
            "pake-ssh-{}",
            hex::encode::<[u8; 16]>(rand::random())
        ));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&dir)
            .map_err(|e| AppError::Runtime(format!("creating session temp dir: {e}")))?;
        Ok(Self { path: dir })
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Write a new file with owner-only permissions (0600 on Unix) without
/// following an existing symlink.
fn write_private_file(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(data)
}

/// Best-effort POSIX shell quoting for the ProxyCommand argument.
fn shell_quote(s: &str) -> String {
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_./:=,@%+".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

enum Ingress {
    Tcp(tokio::net::TcpListener),
    #[cfg(unix)]
    Unix {
        listener: tokio::net::UnixListener,
        path: std::path::PathBuf,
    },
}

// ---------------------------------------------------------------------------
// shared bridging
// ---------------------------------------------------------------------------

/// Bidirectional byte pipe between a QUIC stream pair and a local I/O
/// object. Ends when either side reaches EOF (SSH-style half-close on the
/// local→QUIC direction via `finish()`).
async fn bridge_bidir<R, W>(mut quic_recv: R, quic_send: W, io: BoxedIo) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (io_r, mut io_w) = tokio::io::split(io);
    let upstream = tokio::spawn(async move {
        let mut quic_send = quic_send;
        let mut io_r = io_r;
        let res = tokio::io::copy(&mut io_r, &mut quic_send).await;
        // Half-close so the peer sees EOF when the local side is done.
        let _ = quic_send.shutdown().await;
        res
    });
    let downstream = tokio::io::copy(&mut quic_recv, &mut io_w).await;
    // Signal EOF toward the local peer as soon as the QUIC side ends —
    // a well-behaved sshd/echo peer finishes up and closes, which then
    // completes the local→QUIC copy below. Awaiting the upstream copy
    // first would deadlock against any half-close-aware peer.
    let _ = io_w.shutdown().await;
    let _ = upstream.await;
    match downstream {
        Ok(_) => Ok(()),
        // The v2 app-layer AEAD reports tampering as InvalidData: that is an
        // authentication failure (exit 4), not a generic I/O error.
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            Err(AppError::Auth(crate::framing::AUTH_FAILURE_MARKER.into()))
        }
        Err(e) => Err(AppError::Runtime(format!("session I/O error: {e}"))),
    }
}

/// Fail closed unless the local OpenSSH client can negotiate the pinned
/// post-quantum key exchange and AEAD cipher.
fn require_pq_ssh(ssh_bin: &str) -> Result<()> {
    let checks: [(&str, &str, &str); 3] = [
        ("kex", "mlkem768x25519-sha256", "key exchange"),
        ("cipher", "chacha20-poly1305@openssh.com", "cipher"),
        ("mac", "hmac-sha2-256-etm@openssh.com", "MAC"),
    ];
    for (what, want, label) in checks {
        let out = std::process::Command::new(ssh_bin)
            .args(["-Q", what])
            .output()
            .map_err(|e| AppError::Usage(format!("cannot run `{ssh_bin} -Q {what}`: {e}")))?;
        let text = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() || !text.lines().any(|l| l.trim() == want) {
            return Err(AppError::Usage(format!(
                "`{ssh_bin}` does not support the post-quantum {label} `{want}` required by post-quantum mode; pass --no-pqc to allow classical algorithms"
            )));
        }
    }
    Ok(())
}

/// A boxed, streaming local I/O object (TCP or Unix socket).
///
/// A dedicated supertrait is needed because `dyn AsyncRead + AsyncWrite`
/// is not a valid trait object.
#[allow(dead_code)]
pub trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIo for T {}
pub type BoxedIo = Box<dyn AsyncIo>;

/// One direction of the QUIC-side stream: raw in v1, AEAD-framed in v2.
pub type BoxedReader = Box<dyn AsyncRead + Unpin + Send>;
pub type BoxedWriter = Box<dyn AsyncWrite + Unpin + Send>;

/// Best-effort local username for session metadata.
fn current_username() -> String {
    whoami::username().unwrap_or_else(|_| "user".into())
}

/// Best-effort local OS description for session metadata.
fn current_os() -> String {
    whoami::distro()
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("OS").ok())
        .unwrap_or_else(|| format!("{:?}", whoami::platform()))
}

// ---------------------------------------------------------------------------
// event output
// ---------------------------------------------------------------------------

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Route a session event to its consumers:
/// * the embedded sink (GUI) if `ServeOpts::event_tx` is set,
/// * else `--json` on stdout (machine-readable, one per line),
/// * else a human-readable line on stderr.
fn emit_event(opts: &ServeOpts, event: SessionEvent) {
    if let Some(tx) = &opts.event_tx {
        let _ = tx.send(event);
        return;
    }
    if opts.json {
        println!("{}", event.to_json());
    } else {
        eprintln!("{}", event.to_human());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_username_validation_blocks_option_injection() {
        assert!(validate_ssh_username("alice"));
        assert!(validate_ssh_username("alice.smith_1-2"));
        assert!(!validate_ssh_username(""));
        assert!(!validate_ssh_username("-oProxyCommand=id"));
        assert!(!validate_ssh_username("-oLocalCommand=id"));
        assert!(!validate_ssh_username("alice bob"));
        assert!(!validate_ssh_username("alice@evil"));
        assert!(!validate_ssh_username("alice\nbob"));
        assert!(!validate_ssh_username("alice\x1b[31m"));
        assert!(!validate_ssh_username(&"a".repeat(129)));
    }

    #[test]
    fn display_sanitization_strips_controls() {
        assert_eq!(sanitize_display("alice"), "alice");
        assert_eq!(sanitize_display("bob\x1b[31m\r\n"), "bob[31m");
        assert_eq!(sanitize_display(&"x".repeat(200)).len(), 128);
    }

    #[test]
    fn shell_quote_handles_spaces_and_quotes() {
        assert_eq!(shell_quote("/usr/bin/pake-ssh"), "/usr/bin/pake-ssh");
        assert_eq!(
            shell_quote("/home/user/My Tools/pake-ssh"),
            "'/home/user/My Tools/pake-ssh'"
        );
        assert_eq!(shell_quote("a'b$(id)"), "'a'\\''b$(id)'");
    }

    #[test]
    fn temp_dir_is_private_and_cleaned_up() {
        let dir_path = {
            let guard = TempDirGuard::create().unwrap();
            let p = guard.path().to_path_buf();
            assert!(p.is_dir());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700);
            }
            let f = p.join("known_hosts");
            write_private_file(&f, b"test").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&f).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
            p
        };
        assert!(!dir_path.exists());
    }
}
