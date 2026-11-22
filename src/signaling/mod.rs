//! Signaling abstraction: room addressing and the pluggable relay adapters.
//!
//! Spec §5.2: the secret words are never transmitted or hashed into relay
//! tags. Rooms are addressed by a SHA-256 slot tag scoped to a 10-minute
//! time bucket so slot numbers can be reused safely:
//!
//! ```text
//! room_tag = hex(SHA256("pake-ssh:nostr-room:v1:" || slot_id || ":" || bucket))
//! bucket   = floor(unix_time / 600)
//! ```
//!
//! Peers always consider the previous, current and next buckets to tolerate
//! up to ±10 minutes of clock skew.

/// In-memory signaling used by the integration tests; never used by the
/// shipped binary.
#[allow(dead_code)]
pub mod mock;
pub mod nostr;
use crate::error::Result;
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Bucket width in seconds (10 minutes).
pub const BUCKET_SECS: u64 = 600;

/// Hashed, metadata-free room tag for `(slot, bucket)`.
pub fn room_tag(slot: u16, bucket: u64) -> String {
    let mut h = Sha256::new();
    h.update(b"pake-ssh:nostr-room:v1:");
    h.update(slot.to_string());
    h.update(b":");
    h.update(bucket.to_string());
    hex::encode(h.finalize())
}

pub fn current_bucket() -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the unix epoch")
        .as_secs();
    now / BUCKET_SECS
}

/// The buckets a peer subscribes to: `[b-1, b, b+1]` (deduplicated at the
/// edges of time).
pub fn buckets_around(bucket: u64) -> Vec<u64> {
    if bucket == 0 {
        vec![0, 1]
    } else {
        vec![bucket - 1, bucket, bucket + 1]
    }
}

/// The candidate room tags for a slot right now (current and adjacent
/// buckets).
pub fn candidate_room_tags(slot: u16) -> Vec<String> {
    buckets_around(current_bucket())
        .into_iter()
        .map(|b| room_tag(slot, b))
        .collect()
}

/// A message received from a signaling room, with the relay event's
/// timestamp (used by the client to prefer the freshest Msg1 candidate).
#[derive(Debug, Clone)]
pub struct ReceivedMsg {
    pub content: String,
    pub created_at: u64,
}

/// A live connection to one signaling room (however the adapter implements
/// it). Implemented by [`nostr::NostrSignaling`] and [`mock::MockSignaling`].
pub trait Signaling: Send {
    /// Broadcast a message content to the room. Must be delivered to every
    /// subscriber regardless of which relay they are attached to.
    fn publish(
        &self,
        content: &str,
    ) -> futures_util::future::BoxFuture<'_, Result<()>>;

    /// Receive the next matching message content, or `None` once the
    /// underlying transport is gone. Deduplicated and signature-verified.
    fn recv(&mut self) -> futures_util::future::BoxFuture<'_, Option<ReceivedMsg>>;

    /// Wait until at least one signaling relay is ready, or fail with exit
    /// code 3.
    fn wait_ready(&self, timeout: Duration) -> futures_util::future::BoxFuture<'_, Result<()>>;

    /// Close all relay connections immediately (spec §5.3 step 4: the client
    /// closes signaling as soon as Msg3 is verified).
    fn close(&self);
}

/// Creates a [`Signaling`] room handle bound to the given slot.
pub trait SignalingFactory: Send + Sync {
    fn make(&self, slot: u16) -> Box<dyn Signaling>;
}

/// Default public Nostr relays (spec §3.1).
pub const DEFAULT_RELAYS: &[&str] = &[
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.snort.social",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_tag_is_sha256_of_canonical_string() {
        let tag = room_tag(4321, 100);
        let mut h = Sha256::new();
        h.update(b"pake-ssh:nostr-room:v1:4321:100");
        assert_eq!(tag, hex::encode(h.finalize()));
        assert_eq!(tag.len(), 64);
    }

    #[test]
    fn room_tags_differ_per_slot_and_bucket() {
        assert_ne!(room_tag(1, 10), room_tag(2, 10));
        assert_ne!(room_tag(1, 10), room_tag(1, 11));
    }

    #[test]
    fn buckets_wrap_safely() {
        assert_eq!(buckets_around(0), vec![0, 1]);
        assert_eq!(buckets_around(5), vec![4, 5, 6]);
    }
}
