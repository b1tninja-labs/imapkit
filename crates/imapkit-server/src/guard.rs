//! Connections and failed sign-ins, counted by peer address. No clock is read here: the caller passes the time.
//!
//! An IPv4-mapped IPv6 address is the IPv4 peer it holds, and other IPv6 addresses are counted by their first 64
//! bits, within which one host can usually choose any address. At most [`CAPACITY`] peers are remembered.
//!
//! # Failed sign-ins slow a peer down; they never lock anybody out
//!
//! Refusing every password from an address that has failed too often hands anyone behind it, a NAT or a /64, the
//! means to lock out everybody else there, the right password included. So no sign-in is refused here. Failures are
//! counted twice, for the pair of the address and the account name tried, and for the address alone. Past a number
//! of them (`failures` for the pair, ten times as many for the address, so that one user's typing, or an attacker's
//! guesses at one account, do not slow the neighbours) the attempts are spaced out: each is told to wait 1 s, 2 s,
//! 4 s and so on after the one before it, up to `max_delay`. The spacing is reserved when an attempt asks, so
//! connections opened in parallel queue behind one another rather than multiplying the rate. A correct password
//! waits like a wrong one, never longer than `max_delay`, and failures are forgotten after the window.
//!
//! The account name is only remembered as a keyed 64-bit hash, so what a client typed into the name field, often a
//! password, is not kept, and the table cannot be made to hold long names. At most `accounts` pairs are remembered.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Most peers remembered.
pub(crate) const CAPACITY: usize = 10_000;
/// Most (address, account) pairs remembered.
pub(crate) const ACCOUNTS: usize = 50_000;
/// The longest a sign-in is made to wait, unless the login timeout is shorter than twice that.
pub(crate) const MAX_DELAY: Duration = Duration::from_secs(30);
/// How many times the failures of one pair an address may fail before it is slowed as a whole.
const ADDRESS_FACTOR: u32 = 10;
/// The first wait, which doubles with each failure past the free ones.
const FIRST_DELAY: Duration = Duration::from_secs(1);
/// The doublings after which the wait stays as it is.
const DOUBLINGS: u32 = 5;
/// The part of the pairs, as one over, that is made room for at once when the table is full.
const EVICT_FRACTION: usize = 16;
/// How many failure counts are told apart when choosing what to forget.
const LEVELS: usize = 65;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Bounds {
    pub(crate) connections: usize,
    pub(crate) per_peer: usize,
    /// Failures of one account from one address within `window` before its attempts are slowed.
    pub(crate) failures: u32,
    pub(crate) window: Duration,
    pub(crate) capacity: usize,
    /// Most (address, account) pairs remembered.
    pub(crate) accounts: usize,
    /// The longest an attempt is made to wait.
    pub(crate) max_delay: Duration,
}

/// What is known of the failures of one address, or of one account at an address.
#[derive(Debug, Clone, Copy)]
struct Throttle {
    /// Sign-ins tried and not successful, since `since`. One under way counts.
    failures: u32,
    since: Instant,
    /// The earliest time the next attempt may start.
    next: Instant,
}

impl Throttle {
    fn new(now: Instant) -> Self {
        Self {
            failures: 0,
            since: now,
            next: now,
        }
    }

    fn current(&self, now: Instant, window: Duration) -> bool {
        self.failures > 0 && now.saturating_duration_since(self.since) < window
    }

    /// Count an attempt, and say when it may begin: not before the ones reserved already, and not later than
    /// `max_delay` from `now`. The attempt after it is held back by what its own number of failures earns.
    fn reserve(&mut self, now: Instant, bounds: &Bounds, free: u32) -> Instant {
        if !self.current(now, bounds.window) {
            (self.failures, self.since) = (0, now);
        }
        let start = self.next.clamp(now, now + bounds.max_delay);
        let gap = if self.failures < free {
            Duration::ZERO
        } else {
            let doublings = (self.failures - free).min(DOUBLINGS);
            (FIRST_DELAY * (1 << doublings)).min(bounds.max_delay)
        };
        self.next = start + gap;
        self.failures = self.failures.saturating_add(1);
        start
    }
}

#[derive(Debug, Clone, Copy)]
struct Peer {
    open: usize,
    failures: Throttle,
}

#[derive(Debug, Default)]
struct Table {
    open: usize,
    peers: HashMap<IpAddr, Peer>,
    accounts: HashMap<(IpAddr, u64), Throttle>,
    /// Full passes over `accounts` made to find room, which tests count.
    #[cfg(test)]
    scans: u32,
}

impl Table {
    /// Room for one more pair. A table that is full is cleared of the pairs whose failures are forgotten, and when
    /// that frees fewer than a sixteenth of it, of the pairs with the fewest failures, which have cost their peers
    /// least, up to a sixteenth of it. So the passes over the whole table, which hold the lock, come once for every
    /// few thousand new names however many are tried, and not once for each.
    fn make_room(&mut self, now: Instant, bounds: &Bounds) {
        if self.accounts.len() < bounds.accounts {
            return;
        }
        #[cfg(test)]
        {
            self.scans += 1;
        }
        let batch = (bounds.accounts / EVICT_FRACTION).max(1);
        self.accounts.retain(|_, t| t.current(now, bounds.window));
        let free = bounds.accounts.saturating_sub(self.accounts.len());
        if free >= batch {
            return;
        }
        let need = batch - free;
        // The failures, counted in buckets of one each up to the last, which is for the rest.
        let bucket = |t: &Throttle| (t.failures as usize).min(LEVELS - 1);
        let mut counts = [0_usize; LEVELS];
        for t in self.accounts.values() {
            counts[bucket(t)] += 1;
        }
        let (mut level, mut below) = (0, 0);
        while level < LEVELS - 1 && below + counts[level] < need {
            below += counts[level];
            level += 1;
        }
        let mut quota = need - below;
        self.accounts.retain(|_, t| match bucket(t).cmp(&level) {
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal if quota > 0 => {
                quota -= 1;
                false
            }
            _ => true,
        });
    }
}

#[derive(Debug)]
pub(crate) struct Guard {
    bounds: Bounds,
    names: RandomState,
    table: Mutex<Table>,
}

/// One open connection, released when dropped.
#[derive(Debug)]
pub(crate) struct Permit {
    guard: Arc<Guard>,
    key: IpAddr,
}

/// A sign-in that was counted. Give it to [`Permit::succeeded`] if it did not fail.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Attempt {
    /// How long to wait before looking at the password.
    pub(crate) wait: Duration,
    name: u64,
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
            names: RandomState::new(),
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
                .retain(|_, p| p.open > 0 || p.failures.current(now, bounds.window));
            if table.peers.len() >= bounds.capacity {
                let least = table
                    .peers
                    .iter()
                    .filter(|(_, p)| p.open == 0)
                    .min_by_key(|(_, p)| p.failures.failures)
                    .map(|(k, _)| *k)?;
                table.peers.remove(&least);
            }
        }
        let entry = table.peers.entry(key).or_insert(Peer {
            open: 0,
            failures: Throttle::new(now),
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
    /// Count a sign-in as `name` about to be tried, and say how long it is to wait. The password is looked at when
    /// it has waited, however many have failed. One that succeeds is given back with
    /// [`succeeded`](Self::succeeded).
    pub(crate) fn attempt(&self, name: &str, now: Instant) -> Attempt {
        let guard = &*self.guard;
        let bounds = guard.bounds;
        // Letter case is not another account.
        let mut hasher = guard.names.build_hasher();
        for octet in name.bytes() {
            hasher.write_u8(octet.to_ascii_lowercase());
        }
        let name = hasher.finish();
        let mut table = guard.table();
        let table = &mut *table;
        let mut start = now;
        if let Some(peer) = table.peers.get_mut(&self.key) {
            let free = bounds.failures.saturating_mul(ADDRESS_FACTOR);
            start = start.max(peer.failures.reserve(now, &bounds, free));
        }
        let pair = (self.key, name);
        if !table.accounts.contains_key(&pair) {
            table.make_room(now, &bounds);
        }
        let throttle = table.accounts.entry(pair).or_insert(Throttle::new(now));
        start = start.max(throttle.reserve(now, &bounds, bounds.failures));
        Attempt {
            wait: start.saturating_duration_since(now),
            name,
        }
    }

    /// The attempt just counted did not fail.
    pub(crate) fn succeeded(&self, attempt: &Attempt) {
        let mut table = self.guard.table();
        if let Some(peer) = table.peers.get_mut(&self.key) {
            peer.failures.failures = peer.failures.failures.saturating_sub(1);
        }
        if let Some(throttle) = table.accounts.get_mut(&(self.key, attempt.name)) {
            throttle.failures = throttle.failures.saturating_sub(1);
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
            accounts: 3,
            max_delay: Duration::from_secs(30),
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// The waits of `names` tried one after the other at `now`, none succeeding.
    fn waits(permit: &Permit, names: &[&str], now: Instant) -> Vec<Duration> {
        names
            .iter()
            .map(|name| permit.attempt(name, now).wait)
            .collect()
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
    fn the_failures_of_one_account_do_not_slow_another_at_the_same_address() {
        let guard = Guard::new(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        // Two failures are free, then each attempt waits twice as long as the one before, up to the greatest wait.
        assert_eq!(
            waits(&permit, &["alice"; 9], now),
            [0, 0, 0, 1, 3, 7, 15, 30, 30].map(secs)
        );
        // Bob is not alice, and the address has not failed so often as to be slowed as a whole.
        assert_eq!(permit.attempt("bob", now).wait, Duration::ZERO);
        assert_eq!(permit.attempt("bob", now).wait, Duration::ZERO);
        // Nor is alice at another address.
        let other = guard.connect(ip("192.0.2.9"), now).unwrap();
        assert_eq!(other.attempt("alice", now).wait, Duration::ZERO);
    }

    #[test]
    fn nothing_is_refused_however_many_fail_and_a_wait_is_bounded() {
        let guard = Guard::new(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        for i in 0..1000 {
            // `attempt` has no way to say no: it only says how long to wait, and never longer than the bound.
            let name = ["alice", "bob", "carol"][i % 3];
            assert!(permit.attempt(name, now).wait <= bounds().max_delay);
        }
        // The right password of anyone waits at most that long, now and at the end of the window.
        assert!(permit.attempt("dave", now).wait <= bounds().max_delay);
        assert_eq!(permit.attempt("dave", now + secs(60)).wait, Duration::ZERO);
    }

    #[test]
    fn making_room_is_amortised_and_keeps_what_failed_most() {
        let guard = Guard::new(Bounds {
            accounts: 160,
            ..bounds()
        });
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        for _ in 0..5 {
            let _ = permit.attempt("alice", now);
        }
        for i in 0..2000 {
            let _ = permit.attempt(&format!("name{i}"), now);
            assert!(guard.table().accounts.len() <= 160);
        }
        // A sixteenth is made room for at once, so there is a pass for each ten new names, not for each.
        let scans = guard.table().scans;
        assert!((1..=2000 / 10 + 1).contains(&scans), "{scans}");
        // The one that failed most is still known.
        assert!(permit.attempt("alice", now).wait > Duration::ZERO);
    }

    #[test]
    fn an_address_that_fails_across_many_accounts_is_slowed_as_a_whole() {
        let guard = Guard::new(Bounds {
            accounts: 100,
            ..bounds()
        });
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        let names: Vec<String> = (0..25).map(|i| format!("user{i}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let waited = waits(&permit, &names, now);
        // Ten times the failures of one account are free to the address; one more is slowed.
        assert!(waited[..21].iter().all(Duration::is_zero), "{waited:?}");
        assert_eq!(waited[21], secs(1));
        assert!(waited[22] > waited[21] && *waited.last().unwrap() <= bounds().max_delay);
        // Another address is not.
        let other = guard.connect(ip("198.51.100.1"), now).unwrap();
        assert_eq!(other.attempt("user0", now).wait, Duration::ZERO);
    }

    #[test]
    fn failures_last_a_window_and_successes_do_not_count() {
        let guard = Guard::new(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        for _ in 0..50 {
            let attempt = permit.attempt("alice", now);
            assert!(attempt.wait.is_zero());
            permit.succeeded(&attempt);
        }
        assert_eq!(waits(&permit, &["alice"; 4], now), [0, 0, 0, 1].map(secs));
        drop(permit);
        // Reconnecting does not forget them.
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        assert_eq!(permit.attempt("alice", now).wait, secs(3));
        // A window later all is forgotten.
        let later = now + secs(60);
        assert_eq!(waits(&permit, &["alice"; 4], later), [0, 0, 0, 1].map(secs));
    }

    #[test]
    fn letter_case_is_not_another_account() {
        let guard = Guard::new(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        let waited = waits(&permit, &["Alice", "ALICE", "alice", "aLiCe"], now);
        assert_eq!(waited, [0, 0, 0, 1].map(secs));
    }

    #[test]
    fn the_peers_remembered_are_bounded() {
        let guard = Guard::new(bounds());
        let now = Instant::now();
        for text in ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"] {
            let permit = guard.connect(ip(text), now).unwrap();
            let _ = permit.attempt("alice", now);
            drop(permit);
        }
        assert_eq!(guard.table().peers.len(), 2);
    }

    #[test]
    fn the_accounts_remembered_are_bounded() {
        let guard = Guard::new(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        // One that has failed a lot keeps its place against names that were tried once.
        for _ in 0..5 {
            let _ = permit.attempt("alice", now);
        }
        for i in 0..100 {
            let _ = permit.attempt(&format!("name{i}"), now);
            assert!(guard.table().accounts.len() <= bounds().accounts);
        }
        assert_eq!(guard.table().accounts.len(), bounds().accounts);
        assert!(waits(&permit, &["alice"], now)[0] > Duration::ZERO);
        // What a client typed as a name is a hash here, however long.
        let long = "x".repeat(100_000);
        let _ = permit.attempt(&long, now);
        assert!(guard.table().accounts.len() <= bounds().accounts);
    }
}
