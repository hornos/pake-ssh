//! Magic Wormhole mailbox signaling adapter (spec §3.1, §5.1; milestone M1b).
//!
//! Speaks the mailbox-server WebSocket protocol
//! (`wss://relay.magic-wormhole.io/v1`, appid `pake-ssh.dev/v1`): the slot id
//! doubles as the numeric *nameplate*. Only PAKE-blinded points and AEAD
//! envelopes traverse the mailbox; the secret words never leave the peers.
//!
//! Wire flow per peer:
//! `bind` → `claim {nameplate}` → `claimed {mailbox}` → `open {mailbox}` →
//! `add {phase, body:hex}` / `message {side, phase, body:hex}` → `close`.
//!
//! Deviation from spec §5.1: instead of server-side `allocate`, the serve
//! peer claims a self-made random nameplate (the server creates unknown
//! nameplates and enforces the same crowded/reclaimed rules), which keeps
//! the signaling factory API (`make(slot)`) uniform across adapters.

use super::{ReceivedMsg, Signaling};
use crate::error::{AppError, Result};
use futures_util::stream::StreamExt;
use futures_util::SinkExt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tokio::sync::{oneshot, watch};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::{connect_async_tls_with_config, Connector};

/// Application id isolating pake-ssh from other wormhole apps.
pub const APPID: &str = "pake-ssh.dev/v1";

/// Default public mailbox server.
pub const DEFAULT_RELAY: &str = "wss://relay.magic-wormhole.io/v1";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const PUBLISH_ACK_TIMEOUT: Duration = Duration::from_secs(8);

enum WhCmd {
    /// `add` a message body to the mailbox.
    Add { phase: String, body: String },
    /// `close` the mailbox and drop the connection.
    Close,
}

struct Inner {
    cmd_tx: UnboundedSender<WhCmd>,
    /// Signaled once the mailbox is open.
    ready_tx: watch::Sender<bool>,
    /// Per-publish ack slot.
    current_ack: Mutex<Option<oneshot::Sender<()>>>,
    /// Inbound peer message contents (echo-suppressed).
    incoming_tx: UnboundedSender<ReceivedMsg>,
    /// Stop signal.
    close_tx: watch::Sender<bool>,
    phase_counter: Mutex<u64>,
}

/// A live wormhole mailbox subscription.
pub struct WormholeSignaling {
    inner: Arc<Inner>,
    rx: UnboundedReceiver<ReceivedMsg>,
}

/// Factory building [`WormholeSignaling`] handles for one mailbox URL.
pub struct WormholeFactory {
    pub relay_url: String,
}

impl WormholeFactory {
    pub fn new(relay_url: String) -> Self {
        WormholeFactory { relay_url }
    }
}

impl crate::signaling::SignalingFactory for WormholeFactory {
    fn make(&self, slot: u16) -> Box<dyn Signaling> {
        Box::new(WormholeSignaling::new(self.relay_url.clone(), slot))
    }
}

impl WormholeSignaling {
    pub fn new(relay_url: String, slot: u16) -> Self {
        let (incoming_tx, rx) = unbounded_channel::<ReceivedMsg>();
        let (cmd_tx, cmd_rx) = unbounded_channel::<WhCmd>();
        let (ready_tx, _) = watch::channel(false);
        let (close_tx, _) = watch::channel(false);
        let side = hex::encode::<[u8; 8]>(rand::random());

        let inner = Arc::new(Inner {
            cmd_tx,
            ready_tx,
            current_ack: Mutex::new(None),
            incoming_tx,
            close_tx,
            phase_counter: Mutex::new(0),
        });

        {
            let inner = inner.clone();
            tokio::spawn(mailbox_session(relay_url, slot, side, inner, cmd_rx));
        }

        WormholeSignaling { inner, rx }
    }
}

impl Signaling for WormholeSignaling {
    fn publish(
        &self,
        content: &str,
    ) -> futures_util::future::BoxFuture<'_, Result<()>> {
        // `add` carries the body hex-encoded.
        let body = hex::encode(content.as_bytes());
        let phase = {
            let mut p = self.inner.phase_counter.lock().unwrap();
            *p += 1;
            *p
        };
        Box::pin(async move {
            if !*self.inner.ready_tx.borrow() {
                return Err(AppError::Signaling(
                    "wormhole mailbox is not open yet".into(),
                ));
            }
            let (ack_tx, ack_rx) = oneshot::channel::<()>();
            *self.inner.current_ack.lock().unwrap() = Some(ack_tx);
            self.inner
                .cmd_tx
                .send(WhCmd::Add {
                    phase: phase.to_string(),
                    body,
                })
                .map_err(|_| AppError::Signaling("mailbox connection is gone".into()))?;
            match tokio::time::timeout(PUBLISH_ACK_TIMEOUT, ack_rx).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err(AppError::Signaling(
                    "mailbox dropped our publish (ack channel closed)".into(),
                )),
                Err(_) => Err(AppError::Signaling(format!(
                    "mailbox did not acknowledge our message within {}s",
                    PUBLISH_ACK_TIMEOUT.as_secs()
                ))),
            }
        })
    }

    fn recv(&mut self) -> futures_util::future::BoxFuture<'_, Option<ReceivedMsg>> {
        Box::pin(async move { self.rx.recv().await })
    }

    fn wait_ready(&self, timeout: Duration) -> futures_util::future::BoxFuture<'_, Result<()>> {
        let mut ready = self.inner.ready_tx.subscribe();
        Box::pin(async move {
            if *ready.borrow() {
                return Ok(());
            }
            match tokio::time::timeout(timeout, ready.wait_for(|r| *r)).await {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(_)) => Err(AppError::Signaling(
                    "mailbox connection went away".into(),
                )),
                Err(_) => Err(AppError::Signaling(format!(
                    "mailbox server did not answer within {}s",
                    timeout.as_secs()
                ))),
            }
        })
    }

    fn close(&self) {
        let _ = self.inner.close_tx.send(true);
        let _ = self.inner.cmd_tx.send(WhCmd::Close);
    }
}

impl Drop for WormholeSignaling {
    fn drop(&mut self) {
        self.close();
    }
}

/// What the message handler wants written back to the server.
enum Outbound {
    None,
    Open(String),
}

async fn mailbox_session(
    relay_url: String,
    slot: u16,
    side: String,
    inner: Arc<Inner>,
    cmd_rx: UnboundedReceiver<WhCmd>,
) {
    let result = mailbox_session_inner(relay_url, slot, side, inner.clone(), cmd_rx).await;
    if let Err(e) = result {
        if std::env::var("PAKE_SSH_DEBUG").is_ok() {
            eprintln!("[wormhole] session ended: {e}");
        }
    }
}

async fn mailbox_session_inner(
    relay_url: String,
    slot: u16,
    side: String,
    inner: Arc<Inner>,
    mut cmd_rx: UnboundedReceiver<WhCmd>,
) -> std::result::Result<(), String> {
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let (ws, _resp) = connect_with_retry(&relay_url, deadline).await?;

    let (mut sink, mut stream) = ws.split();
    let mut close_rx = inner.close_tx.subscribe();

    if std::env::var("PAKE_SSH_DEBUG").is_ok() {
        eprintln!("[wormhole] connected, binding as side {side}");
    }
    // bind → claim; `claimed` will trigger `open`.
    let bind = serde_json::json!({
        "type": "bind",
        "appid": APPID,
        "client_version": ["pake-ssh", env!("CARGO_PKG_VERSION")],
        "side": side,
    });
    sink.send(WsMessage::text(bind.to_string()))
        .await
        .map_err(|e| format!("bind: {e}"))?;
    let claim = serde_json::json!({"type": "claim", "nameplate": slot.to_string()});
    sink.send(WsMessage::text(claim.to_string()))
        .await
        .map_err(|e| format!("claim: {e}"))?;

    let mut mailbox: Option<String> = None;

    loop {
        tokio::select! {
            _ = close_rx.changed() => {
                if *close_rx.borrow() {
                    let _ = sink.send(WsMessage::Close(None)).await;
                    return Ok(());
                }
            }
            cmd = cmd_rx.recv() => match cmd {
                Some(WhCmd::Add { phase, body }) => {
                    let Some(mb) = &mailbox else {
                        return Err("add before mailbox was claimed".into());
                    };
                    let msg = serde_json::json!({
                        "type": "add",
                        "mailbox": mb,
                        "phase": phase,
                        "body": body,
                    });
                    sink.send(WsMessage::text(msg.to_string()))
                        .await
                        .map_err(|e| format!("add: {e}"))?;
                }
                Some(WhCmd::Close) | None => {
                    if let Some(mb) = &mailbox {
                        let msg = serde_json::json!({
                            "type": "close",
                            "mailbox": mb,
                            "mood": "happy",
                        });
                        let _ = sink.send(WsMessage::text(msg.to_string())).await;
                    }
                    let _ = sink.send(WsMessage::Close(None)).await;
                    return Ok(());
                }
            },
            msg = stream.next() => match msg {
                None => return Ok(()),
                Some(Err(e)) => return Err(format!("ws: {e}")),
                Some(Ok(WsMessage::Text(text))) => {
                    match handle_mailbox_text(&inner, &side, &text) {
                        Outbound::None => {}
                        Outbound::Open(mb) => {
                            mailbox = Some(mb.clone());
                            sink.send(WsMessage::text(
                                serde_json::json!({"type": "open", "mailbox": mb}).to_string(),
                            ))
                            .await
                            .map_err(|e| format!("open: {e}"))?;
                            // The current mailbox protocol acks `open` but
                            // does not send an `opened` reply — the mailbox
                            // is live as soon as the open is sent.
                            inner.ready_tx.send_replace(true);
                        }
                    }
                }
                Some(Ok(WsMessage::Ping(p))) => {
                    sink.send(WsMessage::Pong(p)).await.map_err(|e| format!("pong: {e}"))?;
                }
                Some(Ok(_)) => {}
            },
        }
    }
}

fn handle_mailbox_text(inner: &Arc<Inner>, side: &str, text: &str) -> Outbound {
    let debug = std::env::var("PAKE_SSH_DEBUG").is_ok();
    if debug {
        eprintln!("[wormhole] <- {text}");
    }
    let v: serde_json::Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(_) => return Outbound::None,
    };
    match v.get("type").and_then(|t| t.as_str()) {
        Some("welcome") => Outbound::None, // optional MOTD; ignored
        Some("claimed") => {
            let mb = v.get("mailbox").and_then(|m| m.as_str()).unwrap_or_default();
            Outbound::Open(mb.to_string())
        }
        Some("opened") => {
            inner.ready_tx.send_replace(true);
            Outbound::None
        }
        Some("message") => {
            let msg_side = v.get("side").and_then(|s| s.as_str()).unwrap_or_default();
            if msg_side == side {
                return Outbound::None; // our own echo
            }
            let body_hex = v.get("body").and_then(|b| b.as_str()).unwrap_or_default();
            let Ok(bytes) = hex::decode(body_hex) else {
                return Outbound::None;
            };
            let Ok(content) = String::from_utf8(bytes) else {
                return Outbound::None;
            };
            let _ = inner.incoming_tx.send(ReceivedMsg {
                content,
                created_at: unix_now(),
            });
            Outbound::None
        }
        Some("ack") => {
            if let Some(ack) = inner.current_ack.lock().unwrap().take() {
                let _ = ack.send(());
            }
            Outbound::None
        }
        Some("error") => {
            let err = v.get("error").and_then(|e| e.as_str()).unwrap_or("unknown");
            if std::env::var("PAKE_SSH_DEBUG").is_ok() {
                eprintln!("[wormhole] server error: {err}");
            }
            Outbound::None
        }
        Some("closed") | Some("released") => Outbound::None,
        Some(other) => {
            if std::env::var("PAKE_SSH_DEBUG").is_ok() {
                eprintln!("[wormhole] ignoring message type `{other}`");
            }
            Outbound::None
        }
        None => Outbound::None,
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after unix epoch")
        .as_secs()
}

type MailboxStream = tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
>;

async fn connect_with_retry(
    url: &str,
    deadline: Instant,
) -> std::result::Result<(MailboxStream, tokio_tungstenite::tungstenite::http::Response<Option<Vec<u8>>>), String> {
    let mut backoff = Duration::from_secs(1);
    loop {
        if Instant::now() >= deadline {
            return Err("mailbox server connect budget expired".into());
        }
        let mut request = url
            .into_client_request()
            .map_err(|e| format!("bad relay url: {e}"))?;
        request.headers_mut().insert(
            "User-Agent",
            "pake-ssh/0.1".parse().expect("valid header value"),
        );
        let connector = tls_connector().map_err(|e| format!("tls setup: {e}"))?;
        match connect_async_tls_with_config(request, None, false, Some(connector)).await {
            Ok(ws) => return Ok(ws),
            Err(e) => {
                if std::env::var("PAKE_SSH_DEBUG").is_ok() {
                    eprintln!("[wormhole] connect failed: {e}");
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(5));
            }
        }
    }
}

fn tls_connector() -> Result<Connector> {
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| AppError::Runtime(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Connector::Rustls(std::sync::Arc::new(config)))
}
