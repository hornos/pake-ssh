//! Nostr signaling adapter (spec §3.1, §5.2).
//!
//! Publishes and subscribes to ephemeral Nostr events (`kind: 25050`) across
//! redundant public TLS WebSocket relays, keyed by the hashed room tag
//! (`#t`). Events are signed with a throwaway per-session secp256k1 key so no
//! persistent identity is leaked to relays, and everything the relay sees is
//! either a hash, a SPAKE2 blinded point, or a ChaCha20-Poly1305 envelope.

use super::Signaling;
use crate::error::{AppError, Result};
use futures_util::stream::StreamExt;
use futures_util::SinkExt;
use secp256k1::schnorr;
use secp256k1::{Keypair, SecretKey, XOnlyPublicKey};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream as TokioTcpStream;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::{connect_async_tls_with_config, Connector};

/// Nostr event kind used by the pake-ssh signaling protocol.
pub const KIND: u64 = 25050;

/// How long a relay task keeps trying to (re)connect before giving up.
const RELAY_CONNECT_BUDGET: Duration = Duration::from_secs(20);
/// Timeout for at least one relay acknowledging an EVENT publish.
const PUBLISH_ACK_TIMEOUT: Duration = Duration::from_secs(8);

/// A Nostr event in wire format (NIP-01).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct NostrEvent {
    id: String,
    pubkey: String,
    created_at: u64,
    kind: u64,
    tags: Vec<Vec<String>>,
    content: String,
    sig: String,
}

/// Compute the NIP-01 event id: SHA-256 over the compact JSON
/// `[0, pubkey, created_at, kind, tags, content]`.
fn event_id(pubkey: &str, created_at: u64, kind: u64, tags: &[Vec<String>], content: &str) -> [u8; 32] {
    let canonical = serde_json::json!([
        0,
        pubkey,
        created_at,
        kind,
        tags,
        content,
    ]);
    let canonical = serde_json::to_string(&canonical).expect("canonical JSON is valid");
    let mut h = Sha256::new();
    h.update(canonical.as_bytes());
    h.finalize().into()
}

/// Generate a fresh secp256k1 secret key from the OS CSPRNG.
fn random_seckey() -> SecretKey {
    loop {
        let bytes: [u8; 32] = rand::random();
        if let Ok(sk) = SecretKey::from_secret_bytes(bytes) {
            return sk;
        }
    }
}

impl NostrEvent {
    /// Build a signed event with a throwaway key.
    fn create(keypair: &Keypair, tags: Vec<Vec<String>>, content: &str, created_at: u64) -> Self {
        // Nostr pubkeys are 32-byte x-only (BIP340) keys.
        let (xonly, _parity) = XOnlyPublicKey::from_keypair(keypair);
        let pubkey = hex::encode(xonly.to_byte_array());
        let id = event_id(&pubkey, created_at, KIND, &tags, content);
        let sig = schnorr::sign(&id, keypair);
        NostrEvent {
            id: hex::encode(id),
            pubkey,
            created_at,
            kind: KIND,
            tags,
            content: content.to_string(),
            sig: hex::encode(sig.to_byte_array()),
        }
    }

    /// Verify id, signature, kind and room tag. Returns false for anything
    /// malformed or off-protocol.
    fn verify(&self, room_tags: &HashSet<String>) -> bool {
        if self.kind != KIND {
            return false;
        }
        let id = match hex::decode(&self.id) {
            Ok(v) if v.len() == 32 => v,
            _ => return false,
        };
        let pubkey = match hex::decode(&self.pubkey) {
            Ok(v) if v.len() == 32 => v,
            _ => return false,
        };
        let sig = match hex::decode(&self.sig) {
            Ok(v) if v.len() == 64 => v,
            _ => return false,
        };
        // id must commit to all wire fields.
        let want = event_id(&self.pubkey, self.created_at, self.kind, &self.tags, &self.content);
        if want != id[..] {
            return false;
        }
        // signature must be valid.
        let pk_bytes: [u8; 32] = match pubkey.as_slice().try_into() {
            Ok(v) => v,
            Err(_) => return false,
        };
        let sig_bytes: [u8; 64] = match sig.as_slice().try_into() {
            Ok(v) => v,
            Err(_) => return false,
        };
        let Ok(pk) = XOnlyPublicKey::from_byte_array(pk_bytes) else {
            return false;
        };
        let sig = schnorr::Signature::from_byte_array(sig_bytes);
        if schnorr::verify(&sig, &id, &pk).is_err() {
            return false;
        }
        // tag must address one of our rooms.
        self.tags
            .iter()
            .any(|t| t.len() == 2 && t[0] == "t" && room_tags.contains(&t[1]))
    }
}

enum RelayCmd {
    Publish(NostrEvent),
    #[allow(dead_code)]
    Shutdown,
}

struct Inner {
    room_tags: HashSet<String>,
    /// The tag we advertise under (current bucket only, spec §5.2).
    current_tag: String,
    keypair: Keypair,
    /// Per-relay command channels (fan-out on publish).
    relay_cmds: Mutex<Vec<UnboundedSender<RelayCmd>>>,
    /// Live relay counter (watch) for `wait_ready`.
    live_tx: watch::Sender<usize>,
    /// Relay "EVENT accepted" acks, shared by all relay tasks per publish.
    current_ack: Mutex<Option<std::sync::Arc<UnboundedSender<bool>>>>,
    /// Signature-verified, deduplicated inbound message contents.
    incoming_tx: UnboundedSender<super::ReceivedMsg>,
    seen: Mutex<HashSet<String>>,
    /// Close signal for all relay tasks.
    close_tx: watch::Sender<bool>,
    sub_id: String,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after unix epoch")
        .as_secs()
}

/// A live multi-relay Nostr room subscription.
pub struct NostrSignaling {
    inner: Arc<Inner>,
    rx: UnboundedReceiver<super::ReceivedMsg>,
}

/// Factory building [`NostrSignaling`] handles for a set of relay URLs.
pub struct NostrFactory {
    pub relay_urls: Vec<String>,
}

impl NostrFactory {
    pub fn new(relay_urls: Vec<String>) -> Self {
        NostrFactory { relay_urls }
    }
}

impl crate::signaling::SignalingFactory for NostrFactory {
    fn make(&self, slot: u16) -> Box<dyn Signaling> {
        Box::new(NostrSignaling::new(self.relay_urls.clone(), slot))
    }
}

impl NostrSignaling {
    pub fn new(relay_urls: Vec<String>, slot: u16) -> Self {
        let room_tags: Vec<String> = crate::signaling::candidate_room_tags(slot);
        let keypair = Keypair::from_secret_key(&random_seckey());
        let (incoming_tx, rx) = unbounded_channel::<super::ReceivedMsg>();
        let (live_tx, _) = watch::channel(0usize);
        let (close_tx, _) = watch::channel(false);
        let sub_id = hex::encode::<[u8; 8]>(rand::random());

        let inner = Arc::new(Inner {
            room_tags: room_tags.iter().cloned().collect(),
            current_tag: crate::signaling::room_tag(slot, crate::signaling::current_bucket()),
            keypair,
            relay_cmds: Mutex::new(Vec::new()),
            live_tx,
            current_ack: Mutex::new(None),
            incoming_tx,
            seen: Mutex::new(HashSet::new()),
            close_tx,
            sub_id,
        });

        for (idx, url) in relay_urls.into_iter().enumerate() {
            let (cmd_tx, cmd_rx) = unbounded_channel::<RelayCmd>();
            inner.relay_cmds.lock().unwrap().push(cmd_tx);
            let inner = inner.clone();
            tokio::spawn(relay_task(idx, url, inner, cmd_rx));
        }

        NostrSignaling { inner, rx }
    }
}

impl Signaling for NostrSignaling {
    fn publish(
        &self,
        content: &str,
    ) -> futures_util::future::BoxFuture<'_, Result<()>> {
        let event = NostrEvent::create(
            &self.inner.keypair,
            vec![vec!["t".to_string(), self.inner.current_tag.clone()]],
            content,
            unix_now(),
        );
        Box::pin(async move {
            // arm the ack slot, then fan out
            let (ack_tx, mut ack_rx) = unbounded_channel::<bool>();
            *self.inner.current_ack.lock().unwrap() = Some(std::sync::Arc::new(ack_tx));
            let cmds: Vec<_> = self
                .inner
                .relay_cmds
                .lock()
                .unwrap()
                .iter()
                .filter(|c| !c.is_closed())
                .cloned()
                .collect();
            if cmds.is_empty() {
                return Err(AppError::Signaling(
                    "no signaling relay is connected".into(),
                ));
            }
            let relay_count = cmds.len();
            for c in cmds {
                let _ = c.send(RelayCmd::Publish(event.clone()));
            }
            // Succeed on the first relay that accepts; fail only when every
            // reachable relay rejected us (or nothing answered in time).
            let mut rejections = 0;
            loop {
                let ack = match tokio::time::timeout(PUBLISH_ACK_TIMEOUT, ack_rx.recv()).await {
                    Ok(ack) => ack,
                    Err(_) => {
                        return Err(AppError::Signaling(format!(
                            "no relay acknowledged the event within {}s",
                            PUBLISH_ACK_TIMEOUT.as_secs()
                        )))
                    }
                };
                match ack {
                    Some(true) => return Ok(()),
                    Some(false) => {
                        rejections += 1;
                        if rejections >= relay_count {
                            return Err(AppError::Signaling(
                                "every signaling relay rejected our event".into(),
                            ));
                        }
                    }
                    None => {
                        return Err(AppError::Signaling(format!(
                            "no relay acknowledged the event within {}s",
                            PUBLISH_ACK_TIMEOUT.as_secs()
                        )))
                    }
                }
            }
        })
    }

    fn recv(
        &mut self,
    ) -> futures_util::future::BoxFuture<'_, Option<super::ReceivedMsg>> {
        Box::pin(async move { self.rx.recv().await })
    }

    fn wait_ready(&self, timeout: Duration) -> futures_util::future::BoxFuture<'_, Result<()>> {
        let mut live = self.inner.live_tx.subscribe();
        Box::pin(async move {
            if *live.borrow() > 0 {
                return Ok(());
            }
            match tokio::time::timeout(timeout, live.wait_for(|live| *live > 0)).await {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(_)) => Err(AppError::Signaling(
                    "all signaling relays went away".into(),
                )),
                Err(_) => Err(AppError::Signaling(format!(
                    "could not reach any signaling relay within {}s",
                    timeout.as_secs()
                ))),
            }
        })
    }

    fn close(&self) {
        let _ = self.inner.close_tx.send(true);
    }
}

impl Drop for NostrSignaling {
    fn drop(&mut self) {
        self.close();
    }
}

async fn relay_task(idx: usize, url: String, inner: Arc<Inner>, cmd_rx: UnboundedReceiver<RelayCmd>) {
    let deadline = Instant::now() + RELAY_CONNECT_BUDGET;
    let mut backoff = Duration::from_secs(1);
    let (ws_stream, _resp) = loop {
        if Instant::now() >= deadline {
            log_debug(idx, &url, "giving up after connect budget");
            return;
        }
        match connect_relay(&url).await {
            Ok(ws) => break ws,
            Err(e) => {
                log_debug(idx, &url, &format!("connect failed: {e}"));
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(5));
            }
        }
    };
    log_debug(idx, &url, "connected");

    let live_tx = inner.live_tx.clone();
    live_tx.send_modify(|v| *v += 1);
    let close_rx = inner.close_tx.subscribe();

    let result = relay_session(idx, url.clone(), inner.clone(), cmd_rx, ws_stream, close_rx).await;

    live_tx.send_modify(|v| *v = v.saturating_sub(1));
    if let Err(e) = result {
        log_debug(idx, &url, &format!("session ended: {e}"));
    }
}

async fn relay_session(
    idx: usize,
    url: String,
    inner: Arc<Inner>,
    mut cmd_rx: UnboundedReceiver<RelayCmd>,
    ws_stream: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<TokioTcpStream>,
    >,
    mut close_rx: watch::Receiver<bool>,
) -> std::result::Result<(), String> {
    let (mut sink, mut stream) = ws_stream.split();

    // Subscribe to the room tags (current + adjacent buckets).
    let req = serde_json::json!([
        "REQ",
        inner.sub_id,
        {
            "kinds": [KIND],
            "#t": inner.room_tags.iter().cloned().collect::<Vec<_>>(),
            "limit": 32,
        }
    ]);
    sink.send(WsMessage::text(req.to_string()))
        .await
        .map_err(|e| e.to_string())?;
    log_debug(idx, &url, "subscribed");

    let mut pending_id: Option<String> = None;

    loop {
        tokio::select! {
            _ = close_rx.changed() => {
                if *close_rx.borrow() {
                    let _ = sink.send(WsMessage::Close(None)).await;
                    return Ok(());
                }
            }
            cmd = cmd_rx.recv() => match cmd {
                Some(RelayCmd::Publish(ev)) => {
                    pending_id = Some(ev.id.clone());
                    let msg = serde_json::json!(["EVENT", ev]);
                    sink.send(WsMessage::text(msg.to_string()))
                        .await
                        .map_err(|e| e.to_string())?;
                }
                Some(RelayCmd::Shutdown) | None => {
                    let _ = sink.send(WsMessage::Close(None)).await;
                    return Ok(());
                }
            },
            msg = stream.next() => match msg {
                None => return Ok(()),
                Some(Err(e)) => return Err(e.to_string()),
                Some(Ok(WsMessage::Text(text))) => {
                    handle_relay_text(idx, &url, &inner, &mut pending_id, &text);
                }
                Some(Ok(WsMessage::Ping(p))) => {
                    sink.send(WsMessage::Pong(p)).await.map_err(|e| e.to_string())?;
                }
                Some(Ok(_)) => {}
            },
        }
    }
}

fn handle_relay_text(
    idx: usize,
    url: &str,
    inner: &Arc<Inner>,
    pending_id: &mut Option<String>,
    text: &str,
) {
    let v: serde_json::Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(_) => return,
    };
    let arr = match v.as_array() {
        Some(a) if !a.is_empty() => a,
        _ => return,
    };
    match arr[0].as_str() {
        Some("EVENT") => {
            let Some(event) = arr.get(2).and_then(|e| serde_json::from_value::<NostrEvent>(e.clone()).ok()) else {
                return;
            };
            if !event.verify(&inner.room_tags) {
                log_debug(idx, url, "dropping invalid event");
                return;
            }
            // dedup across relays
            {
                let mut seen = inner.seen.lock().unwrap();
                if !seen.insert(event.id.clone()) {
                    return;
                }
                if seen.len() > 4096 {
                    seen.clear();
                }
            }
            let _ = inner.incoming_tx.send(super::ReceivedMsg {
                content: event.content,
                created_at: event.created_at,
            });
        }
        Some("OK") => {
            let id = arr.get(1).and_then(|x| x.as_str()).unwrap_or_default();
            let ok = arr.get(2).and_then(|x| x.as_bool()).unwrap_or(false);
            let reason = arr
                .get(3)
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_string();
            if pending_id.as_deref() == Some(id) {
                if std::env::var("PAKE_SSH_DEBUG").is_ok() {
                    eprintln!("[relay {idx} {url}] publish ack ok={ok} reason={reason:?}");
                }
                if let Some(ack) = inner.current_ack.lock().unwrap().clone() {
                    let _ = ack.send(ok);
                }
            } else if !ok {
                log_debug(idx, url, &format!("relay rejected event {id}: {reason}"));
            }
        }
        Some("CLOSED") => {
            log_debug(idx, url, &format!("subscription closed: {}", arr.get(2).and_then(|x| x.as_str()).unwrap_or("?")));
        }
        Some("NOTICE") => {
            log_debug(idx, url, &format!("notice: {}", arr.get(1).and_then(|x| x.as_str()).unwrap_or("?")));
        }
        _ => {}
    }
}

async fn connect_relay(
    url: &str,
) -> std::result::Result<
    (
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<TokioTcpStream>,
        >,
        tokio_tungstenite::tungstenite::http::Response<Option<Vec<u8>>>,
    ),
    String,
> {
    let mut request = url
        .into_client_request()
        .map_err(|e| format!("bad relay url: {e}"))?;
    // Nostr relays are plain relays; a common user agent avoids naive blocks.
    request.headers_mut().insert(
        "User-Agent",
        "pake-ssh/0.1".parse().expect("valid header value"),
    );
    let connector = tls_connector().map_err(|e| format!("tls setup: {e}"))?;
    let (ws, resp) = connect_async_tls_with_config(request, None, false, Some(connector))
        .await
        .map_err(|e| e.to_string())?;
    Ok((ws, resp))
}

fn tls_connector() -> Result<Connector> {
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| AppError::Runtime(format!("tls setup: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Connector::Rustls(std::sync::Arc::new(config)))
}

fn log_debug(idx: usize, url: &str, msg: &str) {
    // Relay chatter is kept on stderr, behind an env var for debugging.
    if std::env::var("PAKE_SSH_DEBUG").is_ok() {
        eprintln!("[relay {idx} {url}] {msg}");
    }
}
