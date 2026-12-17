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
//! Three things keep a wait from doing harm. A wrong password that the pair has already failed with, among its last
//! [`RECENT`] failures, is a repeat (a client that retries its stored password, a script that hammers one guess): it
//! is not counted again and does not wait, because it gains the guesser nothing and costs the neighbours nothing.
//! A correct password clears its pair. And a peer inside `trusted` networks (a webmail or proxy of the owner's) is
//! neither delayed nor counted.
//!
//! The account name is only remembered as a keyed 64-bit hash, so what a client typed into the name field, often a
//! password, is not kept, and the table cannot be made to hold long names. At most `accounts` pairs are remembered.
//! A password that failed is kept as such a hash too (64 bits, keyed with the per-process [`RandomState`] of this
//! guard, so not comparable across runs and not recoverable from the table), only to tell a repeat; it is never
//! printed, never in `Debug` output and never logged. The hash is not wiped when its entry goes: safe `std` cannot
//! zero memory that the compiler is free to copy, so the entry only leaves the table, and what is left of it in
//! freed memory is a keyed hash of a failed guess.

use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::cidr::{self, Cidr};

/// Most peers remembered.
pub(crate) const CAPACITY: usize = 10_000;
/// Most (address, account) pairs remembered.
pub(crate) const ACCOUNTS: usize = 50_000;
/// The longest a sign-in is made to wait, unless the login timeout is shorter than twice that. Dovecot caps its
/// penalty at the same 15 s, and never refuses.
pub(crate) const MAX_DELAY: Duration = Duration::from_secs(15);
/// How many of the latest failed passwords of a pair are remembered to tell a repeat.
pub(crate) const RECENT: usize = 10;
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

/// The latest failed passwords of one pair, as keyed hashes in a ring. `Debug` shows how many, not what.
#[derive(Clone, Copy, Default)]
struct Recent {
    hashes: [u64; RECENT],
    len: usize,
    next: usize,
}

impl fmt::Debug for Recent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Recent")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl Recent {
    fn contains(&self, hash: u64) -> bool {
        self.hashes[..self.len].contains(&hash)
    }

    /// Remember `hash`, the oldest going when the ring is full. One already there is not entered twice.
    fn push(&mut self, hash: u64) {
        if self.contains(hash) {
            return;
        }
        self.hashes[self.next] = hash;
        self.next = (self.next + 1) % RECENT;
        self.len = (self.len + 1).min(RECENT);
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

/// The failures of one account at one address, and the passwords that were tried.
#[derive(Debug, Clone, Copy)]
struct Pair {
    throttle: Throttle,
    recent: Recent,
}

impl Pair {
    fn new(now: Instant) -> Self {
        Self {
            throttle: Throttle::new(now),
            recent: Recent::default(),
        }
    }

    /// Whether `password` is one this pair failed with, within the window.
    fn repeats(&self, password: Secret, now: Instant, window: Duration) -> bool {
        self.throttle.current(now, window) && self.recent.contains(password.0)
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
    accounts: HashMap<(IpAddr, u64), Pair>,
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
        self.accounts
            .retain(|_, p| p.throttle.current(now, bounds.window));
        let free = bounds.accounts.saturating_sub(self.accounts.len());
        if free >= batch {
            return;
        }
        let need = batch - free;
        // The failures, counted in buckets of one each up to the last, which is for the rest.
        let bucket = |p: &Pair| (p.throttle.failures as usize).min(LEVELS - 1);
        let mut counts = [0_usize; LEVELS];
        for p in self.accounts.values() {
            counts[bucket(p)] += 1;
        }
        let (mut level, mut below) = (0, 0);
        while level < LEVELS - 1 && below + counts[level] < need {
            below += counts[level];
            level += 1;
        }
        let mut quota = need - below;
        self.accounts.retain(|_, p| match bucket(p).cmp(&level) {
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
    /// Keys the hashes of passwords, apart from `names`.
    secrets: RandomState,
    /// Peers that are neither delayed nor counted.
    trusted: Vec<Cidr>,
    table: Mutex<Table>,
}

/// One open connection, released when dropped.
#[derive(Debug)]
pub(crate) struct Permit {
    guard: Arc<Guard>,
    key: IpAddr,
    /// The peer is in a trusted network.
    trusted: bool,
}

/// A keyed hash of a password. It cannot be printed.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Secret(u64);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// A sign-in that was looked at. Say how it ended with [`Permit::failed`], [`Permit::succeeded`] or
/// [`Permit::unchecked`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Attempt {
    /// How long to wait before looking at the password.
    pub(crate) wait: Duration,
    name: u64,
    password: Secret,
    /// What was done with it: counted in the table, or not (a trusted peer, or a repeat).
    counted: bool,
}

fn key(peer: IpAddr) -> IpAddr {
    match peer.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64))),
        v4 @ IpAddr::V4(_) => v4,
    }
}

impl Guard {
    #[cfg(test)]
    pub(crate) fn new(bounds: Bounds) -> Arc<Self> {
        Self::trusting(bounds, Vec::new())
    }

    /// A guard that does not delay or count the peers in `trusted`.
    pub(crate) fn trusting(bounds: Bounds, trusted: Vec<Cidr>) -> Arc<Self> {
        Arc::new(Self {
            bounds,
            names: RandomState::new(),
            secrets: RandomState::new(),
            trusted,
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
            trusted: cidr::any_contains(&self.trusted, peer),
        })
    }
}

impl Permit {
    /// Count a sign-in as `name` with `password` about to be tried, and say how long it is to wait. The password
    /// is looked at when it has waited, however many have failed. Say how it ended: [`failed`](Self::failed),
    /// [`succeeded`](Self::succeeded), or [`unchecked`](Self::unchecked) when the password could not be checked.
    ///
    /// A peer in a trusted network does not wait and is not counted. A password that this pair failed with among
    /// its latest [`RECENT`] failures does not wait and is not counted again either.
    pub(crate) fn attempt(&self, name: &str, password: &[u8], now: Instant) -> Attempt {
        let guard = &*self.guard;
        let bounds = guard.bounds;
        // Letter case is not another account.
        let mut hasher = guard.names.build_hasher();
        for octet in name.bytes() {
            hasher.write_u8(octet.to_ascii_lowercase());
        }
        let name = hasher.finish();
        let mut hasher = guard.secrets.build_hasher();
        hasher.write(password);
        let password = Secret(hasher.finish());
        let free = |counted| Attempt {
            wait: Duration::ZERO,
            name,
            password,
            counted,
        };
        if self.trusted {
            return free(false);
        }
        let mut table = guard.table();
        let table = &mut *table;
        let pair = (self.key, name);
        if table
            .accounts
            .get(&pair)
            .is_some_and(|p| p.repeats(password, now, bounds.window))
        {
            return free(false);
        }
        let mut start = now;
        if let Some(peer) = table.peers.get_mut(&self.key) {
            let free = bounds.failures.saturating_mul(ADDRESS_FACTOR);
            start = start.max(peer.failures.reserve(now, &bounds, free));
        }
        if !table.accounts.contains_key(&pair) {
            table.make_room(now, &bounds);
        }
        let entry = table.accounts.entry(pair).or_insert(Pair::new(now));
        if !entry.throttle.current(now, bounds.window) {
            // Failures that are forgotten take the passwords of them along.
            entry.recent.clear();
        }
        start = start.max(entry.throttle.reserve(now, &bounds, bounds.failures));
        Attempt {
            wait: start.saturating_duration_since(now),
            name,
            password,
            counted: true,
        }
    }

    /// The attempt was a wrong password: it is one of the pair's latest, so that its repeat is told.
    pub(crate) fn failed(&self, attempt: &Attempt) {
        if !attempt.counted {
            return;
        }
        let mut table = self.guard.table();
        if let Some(pair) = table.accounts.get_mut(&(self.key, attempt.name)) {
            pair.recent.push(attempt.password.0);
        }
    }

    /// The attempt was the right password. The pair has no failures from now on, and no latest passwords.
    pub(crate) fn succeeded(&self, attempt: &Attempt, now: Instant) {
        if self.trusted {
            return;
        }
        let mut table = self.guard.table();
        if attempt.counted {
            if let Some(peer) = table.peers.get_mut(&self.key) {
                peer.failures.failures = peer.failures.failures.saturating_sub(1);
            }
        }
        if let Some(pair) = table.accounts.get_mut(&(self.key, attempt.name)) {
            // Nobody queues behind a password that was right.
            pair.throttle.failures = 0;
            pair.throttle.next = pair.throttle.next.min(now);
            pair.recent.clear();
        }
    }

    /// The attempt did not fail and did not succeed: the password could not be checked, so it counts for nothing.
    pub(crate) fn unchecked(&self, attempt: &Attempt) {
        if !attempt.counted {
            return;
        }
        let mut table = self.guard.table();
        if let Some(peer) = table.peers.get_mut(&self.key) {
            peer.failures.failures = peer.failures.failures.saturating_sub(1);
        }
        if let Some(pair) = table.accounts.get_mut(&(self.key, attempt.name)) {
            pair.throttle.failures = pair.throttle.failures.saturating_sub(1);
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
            max_delay: Duration::from_secs(15),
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
            .map(|name| permit.attempt(name, b"pw", now).wait)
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
        // Two failures are free, then each attempt waits twice as long as the one before, up to the greatest wait
        // (15 s, the cap of the host).
        assert_eq!(
            waits(&permit, &["alice"; 9], now),
            [0, 0, 0, 1, 3, 7, 15, 15, 15].map(secs)
        );
        // Bob is not alice, and the address has not failed so often as to be slowed as a whole.
        assert_eq!(permit.attempt("bob", b"pw", now).wait, Duration::ZERO);
        assert_eq!(permit.attempt("bob", b"pw", now).wait, Duration::ZERO);
        // Nor is alice at another address.
        let other = guard.connect(ip("192.0.2.9"), now).unwrap();
        assert_eq!(other.attempt("alice", b"pw", now).wait, Duration::ZERO);
    }

    #[test]
    fn nothing_is_refused_however_many_fail_and_a_wait_is_bounded() {
        let guard = Guard::new(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        for i in 0..1000 {
            // `attempt` has no way to say no: it only says how long to wait, and never longer than the bound.
            let name = ["alice", "bob", "carol"][i % 3];
            assert!(permit.attempt(name, b"pw", now).wait <= bounds().max_delay);
        }
        // The right password of anyone waits at most that long, now and at the end of the window.
        assert!(permit.attempt("dave", b"pw", now).wait <= bounds().max_delay);
        assert_eq!(
            permit.attempt("dave", b"pw", now + secs(60)).wait,
            Duration::ZERO
        );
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
            let _ = permit.attempt("alice", b"pw", now);
        }
        for i in 0..2000 {
            let _ = permit.attempt(&format!("name{i}"), b"pw", now);
            assert!(guard.table().accounts.len() <= 160);
        }
        // A sixteenth is made room for at once, so there is a pass for each ten new names, not for each.
        let scans = guard.table().scans;
        assert!((1..=2000 / 10 + 1).contains(&scans), "{scans}");
        // The one that failed most is still known.
        assert!(permit.attempt("alice", b"pw", now).wait > Duration::ZERO);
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
        assert_eq!(other.attempt("user0", b"pw", now).wait, Duration::ZERO);
    }

    #[test]
    fn failures_last_a_window_and_successes_do_not_count() {
        let guard = Guard::new(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        for _ in 0..50 {
            let attempt = permit.attempt("alice", b"pw", now);
            assert!(attempt.wait.is_zero());
            permit.succeeded(&attempt, now);
        }
        assert_eq!(waits(&permit, &["alice"; 4], now), [0, 0, 0, 1].map(secs));
        drop(permit);
        // Reconnecting does not forget them.
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        assert_eq!(permit.attempt("alice", b"pw", now).wait, secs(3));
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
            let _ = permit.attempt("alice", b"pw", now);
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
            let _ = permit.attempt("alice", b"pw", now);
        }
        for i in 0..100 {
            let _ = permit.attempt(&format!("name{i}"), b"pw", now);
            assert!(guard.table().accounts.len() <= bounds().accounts);
        }
        assert_eq!(guard.table().accounts.len(), bounds().accounts);
        assert!(waits(&permit, &["alice"], now)[0] > Duration::ZERO);
        // What a client typed as a name is a hash here, however long.
        let long = "x".repeat(100_000);
        let _ = permit.attempt(&long, b"pw", now);
        assert!(guard.table().accounts.len() <= bounds().accounts);
    }

    /// A wrong password tried, and counted as failed. Returns how long it waited.
    fn fail(permit: &Permit, name: &str, password: &str, now: Instant) -> Duration {
        let attempt = permit.attempt(name, password.as_bytes(), now);
        permit.failed(&attempt);
        attempt.wait
    }

    /// What the table counts against the pair of `alice` at `192.0.2.1`.
    fn pair_failures(guard: &Guard, name: &str) -> u32 {
        let name = name.to_ascii_lowercase();
        let mut hasher = guard.names.build_hasher();
        name.bytes().for_each(|b| hasher.write_u8(b));
        let table = guard.table();
        table
            .accounts
            .get(&(ip("192.0.2.1"), hasher.finish()))
            .map_or(0, |p| p.throttle.failures)
    }

    #[test]
    fn a_wait_never_passes_the_cap_however_long_the_failures_go_on() {
        // 15 s is the cap of the host, and the guard keeps to what it is given.
        assert_eq!(MAX_DELAY, secs(15));
        let guard = Guard::new(Bounds {
            failures: 1,
            accounts: 1000,
            ..bounds()
        });
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        let mut longest = Duration::ZERO;
        for i in 0..500 {
            let wait = fail(&permit, "alice", &format!("guess{i}"), now);
            assert!(wait <= secs(15), "{wait:?}");
            longest = longest.max(wait);
        }
        // The cap is reached, so the test is not vacuous.
        assert_eq!(longest, secs(15));
    }

    #[test]
    fn repeats_of_one_wrong_password_do_not_escalate() {
        let guard = Guard::new(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        for _ in 0..50 {
            assert_eq!(fail(&permit, "alice", "hunter2", now), Duration::ZERO);
        }
        // One failure was counted, and the fifty repeats were not.
        assert_eq!(pair_failures(&guard, "alice"), 1);
        // The repeats did not use up the free failures either: the next different guesses are as free as the
        // second and third would have been.
        assert_eq!(fail(&permit, "alice", "other", now), Duration::ZERO);
        assert_eq!(pair_failures(&guard, "alice"), 2);
        // The address is not slowed for them: it has counted two failures, not fifty-two.
        let peer = guard.table().peers.get(&ip("192.0.2.1")).unwrap().failures;
        assert_eq!(peer.failures, 2);
        // Letter case of the name does not make a repeat another pair.
        assert_eq!(fail(&permit, "ALICE", "hunter2", now), Duration::ZERO);
        assert_eq!(pair_failures(&guard, "alice"), 2);
    }

    #[test]
    fn different_wrong_passwords_do_escalate() {
        let guard = Guard::new(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        let waited: Vec<Duration> = (0..6)
            .map(|i| fail(&permit, "alice", &format!("guess{i}"), now))
            .collect();
        assert_eq!(waited, [0, 0, 0, 1, 3, 7].map(secs));
        // And a repeat of any of them in between waits for nothing, and counts for nothing.
        assert_eq!(fail(&permit, "alice", "guess3", now), Duration::ZERO);
        assert_eq!(pair_failures(&guard, "alice"), 6);
        assert_eq!(fail(&permit, "alice", "guess6", now), secs(15));
    }

    #[test]
    fn only_the_latest_failed_passwords_are_remembered() {
        let guard = Guard::new(Bounds {
            failures: 1000,
            ..bounds()
        });
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        // Eleven different guesses: the ring holds ten, so the first is forgotten.
        for i in 0..=RECENT {
            let _ = fail(&permit, "alice", &format!("guess{i}"), now);
        }
        assert_eq!(pair_failures(&guard, "alice"), 11);
        let _ = fail(&permit, "alice", &format!("guess{RECENT}"), now);
        assert_eq!(pair_failures(&guard, "alice"), 11, "the latest is a repeat");
        let _ = fail(&permit, "alice", "guess1", now);
        assert_eq!(pair_failures(&guard, "alice"), 11, "the oldest kept is one");
        // Every slot of the ring is looked at, the last as well as the first.
        for i in 1..=RECENT {
            let _ = fail(&permit, "alice", &format!("guess{i}"), now);
        }
        assert_eq!(pair_failures(&guard, "alice"), 11, "all ten are repeats");
        let _ = fail(&permit, "alice", "guess0", now);
        assert_eq!(
            pair_failures(&guard, "alice"),
            12,
            "the first was forgotten"
        );
        // However many are tried, the ring does not grow.
        for i in 0..1000 {
            let _ = fail(&permit, "alice", &format!("more{i}"), now);
        }
        let table = guard.table();
        assert!(table.accounts.values().all(|p| p.recent.len == RECENT));
        assert_eq!(table.accounts.len(), 1);
    }

    #[test]
    fn a_repeat_is_forgotten_with_the_window_and_the_right_password_clears_the_pair() {
        let guard = Guard::new(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        for i in 0..5 {
            let _ = fail(&permit, "alice", &format!("guess{i}"), now);
        }
        assert_eq!(pair_failures(&guard, "alice"), 5);
        // The right password is looked at, and is not a repeat of a wrong one. It has its wait, then clears.
        let attempt = permit.attempt("alice", b"right", now);
        assert!(attempt.wait > Duration::ZERO && attempt.wait <= secs(15));
        permit.succeeded(&attempt, now);
        assert_eq!(pair_failures(&guard, "alice"), 0);
        // The wrong passwords of before are new again, and the pair starts over without a wait.
        for guess in ["guess0", "guess1", "guess2"] {
            assert_eq!(fail(&permit, "alice", guess, now), Duration::ZERO);
        }
        assert_eq!(pair_failures(&guard, "alice"), 3);
        // A window later its failures are forgotten, and with them the passwords of them: a repeat of one is
        // counted, as the first of its pair.
        let later = now + secs(60);
        assert_eq!(fail(&permit, "alice", "guess0", later), Duration::ZERO);
        assert_eq!(pair_failures(&guard, "alice"), 1);
        assert_eq!(fail(&permit, "alice", "guess0", later), Duration::ZERO);
        assert_eq!(pair_failures(&guard, "alice"), 1);
        // The others of before are new too, not repeats of what was forgotten.
        assert_eq!(fail(&permit, "alice", "guess1", later), Duration::ZERO);
        assert_eq!(pair_failures(&guard, "alice"), 2);
    }

    #[test]
    fn a_password_that_could_not_be_checked_counts_for_nothing_and_is_no_repeat() {
        let guard = Guard::new(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        let _ = fail(&permit, "alice", "guess0", now);
        let attempt = permit.attempt("alice", b"unknown", now);
        permit.unchecked(&attempt);
        assert_eq!(pair_failures(&guard, "alice"), 1);
        // It was not entered as a failure, so trying it again is counted like any other.
        let _ = permit.attempt("alice", b"unknown", now);
        assert_eq!(pair_failures(&guard, "alice"), 2);
    }

    #[test]
    fn trusted_networks_are_neither_delayed_nor_counted() {
        let trusted = cidr::parse_list("192.0.2.0/24, 2001:db8::/32").unwrap();
        let guard = Guard::trusting(
            Bounds {
                failures: 1,
                accounts: 1000,
                ..bounds()
            },
            trusted,
        );
        let now = Instant::now();
        for text in ["192.0.2.77", "::ffff:192.0.2.78", "2001:db8:1::5"] {
            let permit = guard.connect(ip(text), now).unwrap();
            for i in 0..200 {
                let attempt = permit.attempt("alice", format!("guess{i}").as_bytes(), now);
                assert!(attempt.wait.is_zero(), "{text}");
                permit.failed(&attempt);
            }
            // A right password has no effect on anything either.
            let attempt = permit.attempt("alice", b"right", now);
            permit.succeeded(&attempt, now);
        }
        // Nothing of them is in the table, and so they cannot slow anyone or fill it.
        assert!(guard.table().accounts.is_empty());
        assert!(
            guard
                .table()
                .peers
                .values()
                .all(|p| p.failures.failures == 0)
        );
        // Another peer is slowed by the same guard, so the exemption is for the network.
        let other = guard.connect(ip("192.0.3.1"), now).unwrap();
        let waited: Vec<Duration> = (0..5)
            .map(|i| fail(&other, "alice", &format!("guess{i}"), now))
            .collect();
        assert!(waited[4] > Duration::ZERO, "{waited:?}");
        // Connections are still limited for them.
        let _one = guard.connect(ip("192.0.2.77"), now).unwrap();
        let _two = guard.connect(ip("192.0.2.77"), now).unwrap();
        assert!(guard.connect(ip("192.0.2.77"), now).is_none());
    }

    #[test]
    fn a_failed_password_is_in_no_debug_output() {
        let guard = Guard::new(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        let attempt = permit.attempt("alice", b"hunter2", now);
        permit.failed(&attempt);
        let hash = attempt.password.0;
        let shown = format!("{attempt:?} {permit:?} {:?} {guard:?}", guard.table());
        assert!(!shown.contains("hunter2"));
        for digits in [hash.to_string(), format!("{hash:x}"), format!("{hash:X}")] {
            assert!(!shown.contains(&digits), "{digits} in {shown}");
        }
        // The ring is there, and says only how many.
        assert!(shown.contains("Recent { len: 1, .. }"), "{shown}");
        // The name hash and the password hash of one text are not the same number: they are keyed apart.
        let again = permit.attempt("hunter2", b"hunter2", now);
        assert_ne!(again.name, again.password.0);
    }
}
