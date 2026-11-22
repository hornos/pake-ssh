//! In-memory signaling used by tests to exercise the full serve/connect
//! protocol without touching public relays.

use super::Signaling;
use crate::error::Result;
use std::collections::HashMap;
use std::future::IntoFuture;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

#[derive(Default)]
struct Registry {
    rooms: HashMap<u16, Room>,
}

struct Room {
    to_serve: UnboundedSender<crate::signaling::ReceivedMsg>,
    to_connect: UnboundedSender<crate::signaling::ReceivedMsg>,
    serve_rx: Option<UnboundedReceiver<crate::signaling::ReceivedMsg>>,
    connect_rx: Option<UnboundedReceiver<crate::signaling::ReceivedMsg>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Serve,
    Connect,
}

/// A pair of factories sharing one in-memory relay network.
pub struct MockNetwork {
    pub serve: MockFactory,
    pub connect: MockFactory,
}

impl MockNetwork {
    pub fn new() -> Self {
        let registry = Arc::new(Mutex::new(Registry::default()));
        MockNetwork {
            serve: MockFactory {
                registry: registry.clone(),
                role: Role::Serve,
            },
            connect: MockFactory {
                registry,
                role: Role::Connect,
            },
        }
    }
}

impl Default for MockNetwork {
    fn default() -> Self {
        Self::new()
    }
}

/// Builds room handles keyed by slot; the two roles find each other through
/// the shared registry.
pub struct MockFactory {
    registry: Arc<Mutex<Registry>>,
    role: Role,
}

impl MockFactory {
    fn make_inner(&self, slot: u16) -> MockSignaling {
        let mut reg = self.registry.lock().unwrap();
        let room = reg.rooms.entry(slot).or_insert_with(|| {
            let (to_serve, serve_rx) = unbounded_channel();
            let (to_connect, connect_rx) = unbounded_channel();
            Room {
                to_serve,
                to_connect,
                serve_rx: Some(serve_rx),
                connect_rx: Some(connect_rx),
            }
        });
        match self.role {
            Role::Serve => MockSignaling {
                publish_into: room.to_connect.clone(),
                rx: room.serve_rx.take(),
            },
            Role::Connect => MockSignaling {
                publish_into: room.to_serve.clone(),
                rx: room.connect_rx.take(),
            },
        }
    }
}

impl crate::signaling::SignalingFactory for MockFactory {
    fn make(&self, slot: u16) -> Box<dyn Signaling> {
        Box::new(self.make_inner(slot))
    }
}

pub struct MockSignaling {
    publish_into: UnboundedSender<crate::signaling::ReceivedMsg>,
    rx: Option<UnboundedReceiver<crate::signaling::ReceivedMsg>>,
}

impl Signaling for MockSignaling {
    fn publish(&self, content: &str) -> futures_util::future::BoxFuture<'_, Result<()>> {
        let res = self
            .publish_into
            .send(super::ReceivedMsg {
                content: content.to_string(),
                created_at: mock_clock(),
            })
            .map_err(|_| crate::error::AppError::Signaling("mock peer is gone".into()));
        Box::pin(std::future::ready(res))
    }

    fn recv(&mut self) -> futures_util::future::BoxFuture<'_, Option<super::ReceivedMsg>> {
        let Some(rx) = self.rx.as_mut() else {
            return Box::pin(std::future::ready(None));
        };
        Box::pin(rx.recv().into_future())
    }

    fn wait_ready(&self, _timeout: Duration) -> futures_util::future::BoxFuture<'_, Result<()>> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn close(&self) {}
}

/// Monotonic fake clock for the in-memory network so message ordering is
/// deterministic in tests.
fn mock_clock() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CLOCK: AtomicU64 = AtomicU64::new(0);
    CLOCK.fetch_add(1, Ordering::Relaxed) + 1
}
