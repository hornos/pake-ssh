//! `iroh` P2P QUIC endpoint lifecycle (spec §6.1).
//!
//! Both peers generate a fresh, throwaway Ed25519 `SecretKey` per session —
//! no long-term node keys are ever written to disk — and rely on `iroh`'s
//! STUN/UDP hole punching with an encrypted TLS 1.3 relay fallback.

use crate::error::{AppError, Result};
use crate::protocol::alpn;
use iroh::endpoint::{presets, RelayMode};
use iroh::{Endpoint, RelayMap, RelayUrl, SecretKey, Watcher};
use std::time::{Duration, Instant};

/// How long to wait for the endpoint's address (relay + direct addresses)
/// to be discovered before sharing it with the peer.
const ADDR_READY_TIMEOUT: Duration = Duration::from_secs(10);
/// Poll interval while waiting for address discovery.
const ADDR_POLL: Duration = Duration::from_millis(200);

/// Build an ephemeral iroh endpoint with a throwaway per-session secret key.
///
/// Deliberately built on the `Minimal` preset rather than `presets::N0`:
/// we do NOT publish the endpoint to the public pkarr DNS discovery
/// service. Per the spec's untrusted-relay security model, `iroh` node ids
/// and addresses travel exclusively inside the PAKE-encrypted
/// `EndpointAddr` envelopes; only the throwaway key ever identifies us to
/// the (encrypted) relay fallback.
///
/// * `no_relay` forbids the encrypted relay fallback (`--no-relay`):
///   the connection must establish a direct UDP path or fail.
/// * `custom_relay` sets a private `iroh` relay URL instead of the n0
///   public relays (`--iroh-relay`).
/// * `pqc_only` advertises the v2 ALPN and forces the hybrid
///   `X25519MLKEM768` TLS group (TLS 1.3) for both the QUIC connection and
///   every relay HTTPS request. A relay that cannot negotiate it fails
///   closed.
pub async fn make_endpoint(
    no_relay: bool,
    custom_relay: Option<&str>,
    pqc_only: bool,
) -> Result<Endpoint> {
    let secret: SecretKey = SecretKey::generate();
    let mut builder = Endpoint::builder(presets::Minimal);
    builder = builder
        .secret_key(secret)
        .alpns(vec![alpn(pqc_only).to_vec()]);
    if pqc_only {
        builder = builder.crypto_provider(crate::pqc::strict_provider());
    }
    if let Some(url) = custom_relay {
        let relay_url: RelayUrl = url
            .parse()
            .map_err(|e| AppError::Usage(format!("--iroh-relay `{url}`: {e}")))?;
        builder = builder.relay_mode(RelayMode::Custom(RelayMap::from_iter(vec![relay_url])));
    } else if no_relay {
        builder = builder.relay_mode(RelayMode::Disabled);
    } else {
        builder = builder.relay_mode(RelayMode::Default);
    }
    builder
        .bind()
        .await
        .map_err(|e| AppError::Traversal(format!("binding iroh endpoint: {e}")))
}

/// The endpoint is shareable once it knows how it can be reached.
///
/// With the relay fallback enabled (the default) we wait for a **relay
/// URL**: an iroh endpoint that has attached to a relay is reachable from
/// anywhere, while a bare reflexive IP learned from STUN is usually behind
/// the same kind of NAT that made us need relays in the first place —
/// announcing it as shareable early is what makes the peer's first dial
/// time out ("no path to the host yet"). In `--no-relay` mode a direct IP
/// is the only possible path, so we wait for that instead.
///
/// If neither appears within [`ADDR_READY_TIMEOUT`] the network has no
/// usable inbound route; that is reported as an error rather than
/// announced as a best-effort address the peer can only fail to dial.
pub async fn endpoint_addr(ep: &Endpoint, relay_expected: bool) -> Result<iroh::EndpointAddr> {
    let deadline = Instant::now() + ADDR_READY_TIMEOUT;
    let mut watcher = ep.watch_addr();
    loop {
        let addr = watcher.get();
        let shareable = if relay_expected {
            addr.relay_urls().next().is_some()
        } else {
            addr.ip_addrs().next().is_some()
        };
        if shareable {
            return Ok(addr);
        }
        if Instant::now() >= deadline {
            let what = if relay_expected {
                "attach to an iroh relay (outbound TCP/443 to the relay URLs)"
            } else {
                "discover a direct address (--no-relay needs a routable UDP path)"
            };
            return Err(AppError::Traversal(format!(
                "the p2p endpoint could not {what} within {}s; check the network \
                 connectivity or pass --iroh-relay with a reachable relay",
                ADDR_READY_TIMEOUT.as_secs()
            )));
        }
        tokio::time::sleep(ADDR_POLL).await;
    }
}
