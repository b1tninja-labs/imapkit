//! Connections and failed sign-ins, counted by peer address. No clock is read here: the caller passes the time.
//!
//! An IPv4-mapped IPv6 address is the IPv4 peer it holds, and other IPv6 addresses are counted by their first 64
//! bits, within which one host can usually choose any address. At most [`CAPACITY`] peers are remembered.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Most peers remembered.
pub(crate) const CAPACITY: usize = 10_000;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Bounds {
    pub(crate) connections: usize,
    pub(crate) per_peer: usize,
    pub(crate) failures: u32,
    pub(crate) window: Duration,
    pub(crate) capacity: usize,
}

#[derive(Debug, Clone, Copy)]
struct Peer {
    open: usize,
    /// Sign-ins tried and not successful, since `since`. One under way counts.
    failures: u32,
    since: Instant,
}

impl Peer {
    fn current(&self, now: Instant, window: Duration) -> bool {
        self.failures > 0 && now.saturating_duration_since(self.since) < window
    }
}

#[derive(Debug, Default)]
struct Table {
    open: usize,
    peers: HashMap<IpAddr, Peer>,
}

#[derive(Debug)]
pub(crate) struct Guard {
    bounds: Bounds,
    table: Mutex<Table>,
}

/// One open connection, released when dropped.
#[derive(Debug)]
pub(crate) struct Permit {
    guard: Arc<Guard>,
    key: IpAddr,
}

fn key(peer: IpAddr) -> IpAddr {
    match peer.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64))),
        v4 @ IpAddr::V4(_) => v4,
    }
}

impl Guard {
    pub(crate) fn new(bounds: Bounds) -> Arc<Self> {
        Arc::new(Self {
            bounds,
            table: Mutex::default(),
        })
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        // Every change is complete before the lock is given up.
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Room for one more connection from `peer`, or `None`.
    pub(crate) fn connect(self: &Arc<Self>, peer: IpAddr, now: Instant) -> Option<Permit> {
        let key = key(peer);
        let bounds = self.bounds;
        let mut table = self.table();
        if table.open >= bounds.connections {
            return None;
        }
        if !table.peers.contains_key(&key) && table.peers.len() >= bounds.capacity {
            table
                .peers
                .retain(|_, p| p.open > 0 || p.current(now, bounds.window));
            if table.peers.len() >= bounds.capacity {
                let least = table
                    .peers
                    .iter()
                    .filter(|(_, p)| p.open == 0)
                    .min_by_key(|(_, p)| p.failures)
                    .map(|(k, _)| *k)?;
                table.peers.remove(&least);
            }
        }
        let entry = table.peers.entry(key).or_insert(Peer {
            open: 0,
            failures: 0,
            since: now,
        });
        if entry.open >= bounds.per_peer {
            return None;
        }
        entry.open += 1;
        table.open += 1;
        drop(table);
        Some(Permit {
            guard: Arc::clone(self),
            key,
        })
    }
}

impl Permit {
    /// Count a sign-in about to be tried. `false` when the peer has used up its failures: the password is then not to
    /// be looked at. One that succeeds is given back with [`succeeded`](Self::succeeded).
    #[must_use]
    pub(crate) fn attempt(&self, now: Instant) -> bool {
        let bounds = self.guard.bounds;
        let mut table = self.guard.table();
        let Some(peer) = table.peers.get_mut(&self.key) else {
            return false;
        };
        if !peer.current(now, bounds.window) {
            (peer.failures, peer.since) = (0, now);
        }
        if peer.failures >= bounds.failures {
            return false;
        }
        peer.failures += 1;
        true
    }

    /// The attempt just counted did not fail.
    pub(crate) fn succeeded(&self) {
        if let Some(peer) = self.guard.table().peers.get_mut(&self.key) {
            peer.failures = peer.failures.saturating_sub(1);
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut table = self.guard.table();
        table.open = table.open.saturating_sub(1);
        if let Some(peer) = table.peers.get_mut(&self.key) {
            peer.open = peer.open.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bounds() -> Bounds {
        Bounds {
            connections: 3,
            per_peer: 2,
            failures: 2,
            window: Duration::from_secs(60),
            capacity: 2,
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn connections_are_bounded_for_a_peer_and_in_all() {
        let guard = Guard::new(Bounds {
            capacity: 10,
            ..bounds()
        });
        let now = Instant::now();
        let first = guard.connect(ip("192.0.2.1"), now).unwrap();
        // The mapped form is the same peer, as is another address of one /64.
        let _second = guard.connect(ip("::ffff:192.0.2.1"), now).unwrap();
        assert!(guard.connect(ip("192.0.2.1"), now).is_none());
        let _third = guard.connect(ip("2001:db8::1"), now).unwrap();
        assert!(guard.connect(ip("198.51.100.1"), now).is_none());
        drop(first);
        assert!(guard.connect(ip("2001:db8::2"), now).is_some());
    }

    #[test]
    fn failures_last_a_window_and_successes_do_not_count() {
        let guard = Guard::new(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        for _ in 0..5 {
            assert!(permit.attempt(now));
            permit.succeeded();
        }
        assert!(permit.attempt(now));
        assert!(permit.attempt(now));
        assert!(!permit.attempt(now));
        drop(permit);
        // Reconnecting does not forget them.
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        assert!(!permit.attempt(now + Duration::from_secs(59)));
        assert!(permit.attempt(now + Duration::from_secs(60)));
    }

    #[test]
    fn the_peers_remembered_are_bounded() {
        let guard = Guard::new(bounds());
        let now = Instant::now();
        for text in ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"] {
            let permit = guard.connect(ip(text), now).unwrap();
            assert!(permit.attempt(now));
            drop(permit);
        }
        assert_eq!(guard.table().peers.len(), 2);
    }
}
