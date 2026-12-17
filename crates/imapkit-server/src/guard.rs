//! Connections and failed sign-ins, counted by peer address. No clock is read here: the caller passes the time.
//!
//! An IPv4-mapped IPv6 address is the IPv4 peer it holds, and other IPv6 addresses are counted by their first 64
//! bits, within which one host can usually choose any address. At most [`CAPACITY`] peers are remembered.
//!
//! # Failed sign-ins slow a peer down; nothing is ever refused
//!
//! Refusing a password because of the failures before it hands anyone behind the same address, a NAT or a /64, the
//! means to lock everybody else out, the right password included. RFC 1939 (POP3) says nothing of it; RFC 9051
//! section 11.7 (IMAP) asks a server to have mechanisms to "limit or delay" failed logins, and NIST SP 800-63B-4
//! section 3.2.2 asks for delays that grow and warns that a lockout can be turned against the user. So this guard
//! only delays. [`Permit::attempt`] never says no: whatever has failed, the password is looked at after the wait it
//! names, and the right one signs in.
//!
//! Failures are counted twice, for the pair of the address and the account name tried, and for the address alone.
//! Past a number of them (`failures` for the pair, ten times as many for the address, so that one user's typing, or
//! an attacker's guesses at one account, do not slow the neighbours) the attempts are spaced out: each is told to
//! wait 1 s, 2 s, 4 s and so on after the one before it, up to `max_delay` ([`MAX_DELAY`], 15 s, or half the login
//! timeout when that is less). The spacing is reserved when an attempt asks, so connections opened in parallel queue
//! behind one another rather than multiplying the rate. Failures are forgotten after the window.
//!
//! A wait is never longer than `max_delay`: an attempt whose turn would come later starts at `max_delay` instead.
//! The queue behind one pair is therefore not bounded by this module but by the connections the address may hold
//! (`max-per-peer`): each connection has at most one attempt waiting, so no more than that many wait for one pair at
//! one address, and those past the spacing are released together at the cap. The address as a whole is bounded the
//! same way. How fast an address can try different accounts is bounded by those connections and by the delays of the
//! address-wide count.
//!
//! # Repeating one wrong password is not guessing
//!
//! Somebody who types the same wrong password again, a mail client that retries it, is not punished like somebody
//! who tries another each time (Dovecot's penalty makes the same exception). Per pair, the last [`RECENT`] failed
//! passwords are remembered as 64-bit hashes keyed with a random key of this process; an attempt with a password
//! among them waits not at all, and is not counted: neither the failures of the pair nor of the address grow, and no
//! turn is reserved, so the spacing is neither used up nor lengthened. Nothing is refused for it either, and a
//! password that has failed and is later right is looked at like any other, and clears the pair when it is. A
//! password costs nothing to repeat but gains no guess by it, and at most [`RECENT`] distinct wrong passwords can be
//! cycled through that way.
//!
//! The hashes are not the passwords, are never printed (they are left out of every `Debug`), logged or compared in
//! time that depends on them beyond a linear scan of ten words, and the key does not leave the process. Safe `std`
//! cannot wipe memory, so the hash values, and the state of the hasher on the stack, are not zeroed when they are
//! done with; a 64-bit keyed hash gives an attacker who reads the process memory a way to confirm a guess, not the
//! password. The passwords themselves are not copied here at all.
//!
//! # Trusted networks
//!
//! Connections from a trusted network, one the operator controls such as a webmail or proxy, are not delayed and
//! not counted. They are still counted as connections, which stay limited. Behind a reverse proxy every client has
//! the address of the proxy: trusting the proxy trusts every client behind it, and not trusting it makes its address,
//! and so all of its users, one address.
//!
//! # Memory
//!
//! The account name is only remembered as a keyed 64-bit hash, so what a client typed into the name field, often a
//! password, is not kept, and the table cannot be made to hold long names. At most `accounts` pairs are remembered,
//! each of a fixed size, room being made a batch at a time.

use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::network::{Network, any_contains};

/// Most peers remembered.
pub(crate) const CAPACITY: usize = 10_000;
/// Most (address, account) pairs remembered.
pub(crate) const ACCOUNTS: usize = 50_000;
/// The longest a sign-in is made to wait, unless the login timeout is shorter than twice that.
pub(crate) const MAX_DELAY: Duration = Duration::from_secs(15);
/// How many wrong passwords of one pair are remembered, to tell a repeat from a new guess.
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

/// The longest one wait may be, given the time a client has to sign in: [`MAX_DELAY`], and half the login time at
/// the most, so that a wait leaves time to sign in in.
pub(crate) fn max_delay(login_timeout: Duration) -> Duration {
    MAX_DELAY.min(login_timeout / 2)
}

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
    /// The earliest time the next attempt may start. It is never more than `max_delay` plus one spacing past the
    /// time of the last attempt, so it cannot run away.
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

    /// Forget the failures when their window is over. Whether it was.
    fn expire(&mut self, now: Instant, window: Duration) -> bool {
        let over = !self.current(now, window);
        if over {
            (self.failures, self.since) = (0, now);
        }
        over
    }

    /// Count an attempt, and say when it may begin: not before the ones reserved already, and not later than
    /// `max_delay` from `now`. The attempt after it is held back by what its own number of failures earns, and by no
    /// more than `max_delay` from when this one starts.
    fn reserve(&mut self, now: Instant, bounds: &Bounds, free: u32) -> Instant {
        self.expire(now, bounds.window);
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

/// The hashes of the last [`RECENT`] wrong passwords of one pair, oldest first. `Debug` shows how many, no more.
#[derive(Clone, Copy, Default)]
struct Recent {
    keys: [u64; RECENT],
    len: usize,
}

impl Recent {
    fn contains(&self, key: u64) -> bool {
        self.keys[..self.len].contains(&key)
    }

    /// Remember `key`, forgetting the oldest when [`RECENT`] are known.
    fn push(&mut self, key: u64) {
        if self.len == RECENT {
            self.keys.copy_within(1.., 0);
            self.len -= 1;
        }
        self.keys[self.len] = key;
        self.len += 1;
    }

    fn remove(&mut self, key: u64) {
        if let Some(at) = self.keys[..self.len].iter().position(|k| *k == key) {
            self.keys.copy_within(at + 1..self.len, at);
            self.len -= 1;
        }
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

impl fmt::Debug for Recent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Recent")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

/// One account at one address.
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

pub(crate) struct Guard {
    bounds: Bounds,
    trusted: Vec<Network>,
    /// Keys the hashes of account names, and, apart, those of passwords.
    names: RandomState,
    secrets: RandomState,
    table: Mutex<Table>,
}

/// The table, the hash keys and the trusted networks are left out: the table holds hashes of what clients typed.
impl fmt::Debug for Guard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Guard")
            .field("bounds", &self.bounds)
            .field("trusted", &self.trusted.len())
            .finish_non_exhaustive()
    }
}

/// One open connection, released when dropped.
#[derive(Debug)]
pub(crate) struct Permit {
    guard: Arc<Guard>,
    key: IpAddr,
    /// The peer is in a trusted network: its sign-ins are not delayed or counted.
    exempt: bool,
}

/// How an attempt was counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Counting {
    /// A new guess: counted for the pair and for the address, and its password remembered.
    Counted,
    /// A wrong password of the pair that was tried lately: does not wait, is not counted, reserves no turn.
    Repeat,
    /// From a trusted network: not waiting and not counted.
    Exempt,
}

/// A sign-in that was asked about. Give it to [`Permit::succeeded`] if it did not fail, or to
/// [`Permit::unchecked`] if the password could not be checked. It holds the hash of the password, which `Debug`
/// leaves out.
#[derive(Clone, Copy)]
pub(crate) struct Attempt {
    /// How long to wait before looking at the password, at most `max_delay`. The password is looked at after it,
    /// however many have failed.
    pub(crate) wait: Duration,
    counting: Counting,
    name: u64,
    secret: u64,
}

impl fmt::Debug for Attempt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attempt")
            .field("wait", &self.wait)
            .field("counting", &self.counting)
            .finish_non_exhaustive()
    }
}

fn key(peer: IpAddr) -> IpAddr {
    match peer.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64))),
        v4 @ IpAddr::V4(_) => v4,
    }
}

impl Guard {
    /// A guard for `bounds`; connections from `trusted` are never delayed or counted for failed sign-ins.
    pub(crate) fn new(bounds: Bounds, trusted: Vec<Network>) -> Arc<Self> {
        Arc::new(Self {
            bounds,
            trusted,
            names: RandomState::new(),
            secrets: RandomState::new(),
            table: Mutex::default(),
        })
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        // Every change is complete before the lock is given up.
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The keyed hash of an account name. Letter case is not another account.
    fn name_key(&self, name: &str) -> u64 {
        let mut hasher = self.names.build_hasher();
        for octet in name.bytes() {
            hasher.write_u8(octet.to_ascii_lowercase());
        }
        hasher.finish()
    }

    /// The keyed hash of a password.
    fn secret_key(&self, password: &[u8]) -> u64 {
        let mut hasher = self.secrets.build_hasher();
        hasher.write(password);
        hasher.finish()
    }

    /// Room for one more connection from `peer`, or `None`.
    pub(crate) fn connect(self: &Arc<Self>, peer: IpAddr, now: Instant) -> Option<Permit> {
        let key = key(peer);
        let exempt = any_contains(&self.trusted, peer);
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
            exempt,
        })
    }
}

impl Permit {
    /// Say how long a sign-in as `name` with `password` is to wait before the password is looked at, and count it.
    /// Never refuses: the password is looked at when it has waited, however many have failed. A repeat of a wrong
    /// password of this account from this address is not counted (see the module); one from a trusted network does
    /// not wait. One that succeeds is given back with [`succeeded`](Self::succeeded), one that was not checked with
    /// [`unchecked`](Self::unchecked).
    pub(crate) fn attempt(&self, name: &str, password: &[u8], now: Instant) -> Attempt {
        let guard = &*self.guard;
        if self.exempt {
            return Attempt {
                wait: Duration::ZERO,
                counting: Counting::Exempt,
                name: 0,
                secret: 0,
            };
        }
        let bounds = guard.bounds;
        let name = guard.name_key(name);
        let secret = guard.secret_key(password);
        let mut table = guard.table();
        let table = &mut *table;
        let pair = (self.key, name);
        if !table.accounts.contains_key(&pair) {
            table.make_room(now, &bounds);
        }
        let entry = table.accounts.entry(pair).or_insert(Pair::new(now));
        if entry.throttle.expire(now, bounds.window) {
            entry.recent.clear();
        }
        if entry.recent.contains(secret) {
            // Not a new guess: no wait, no count, no turn reserved.
            return Attempt {
                wait: Duration::ZERO,
                counting: Counting::Repeat,
                name,
                secret,
            };
        }
        entry.recent.push(secret);
        let mut start = entry.throttle.reserve(now, &bounds, bounds.failures);
        if let Some(peer) = table.peers.get_mut(&self.key) {
            let free = bounds.failures.saturating_mul(ADDRESS_FACTOR);
            start = start.max(peer.failures.reserve(now, &bounds, free));
        }
        Attempt {
            wait: start.saturating_duration_since(now),
            counting: Counting::Counted,
            name,
            secret,
        }
    }

    /// The attempt did not fail: the password was right. The pair is cleared, so that what its user mistyped before
    /// is forgotten, and the attempt is given back to the address.
    pub(crate) fn succeeded(&self, attempt: &Attempt) {
        if attempt.counting == Counting::Exempt {
            return;
        }
        let mut table = self.guard.table();
        table.accounts.remove(&(self.key, attempt.name));
        if attempt.counting == Counting::Counted {
            self.give_back_to_address(&mut table);
        }
    }

    /// The attempt was neither a success nor a failure, the identity source could not say: it is given back, and
    /// its password is not remembered as a wrong one.
    pub(crate) fn unchecked(&self, attempt: &Attempt) {
        if attempt.counting != Counting::Counted {
            return;
        }
        let mut table = self.guard.table();
        if let Some(pair) = table.accounts.get_mut(&(self.key, attempt.name)) {
            pair.throttle.failures = pair.throttle.failures.saturating_sub(1);
            pair.recent.remove(attempt.secret);
        }
        self.give_back_to_address(&mut table);
    }

    fn give_back_to_address(&self, table: &mut Table) {
        if let Some(peer) = table.peers.get_mut(&self.key) {
            peer.failures.failures = peer.failures.failures.saturating_sub(1);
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

    /// A guard with no trusted network.
    fn guard(bounds: Bounds) -> Arc<Guard> {
        Guard::new(bounds, Vec::new())
    }

    /// The `n`th wrong password: each is another guess.
    fn guess(permit: &Permit, name: &str, n: usize, now: Instant) -> Attempt {
        permit.attempt(name, format!("guess{n}").as_bytes(), now)
    }

    /// The waits of guesses `numbers` of `alice`, one after the other.
    fn waits_of_guesses(
        permit: &Permit,
        numbers: std::ops::Range<usize>,
        now: Instant,
    ) -> Vec<Duration> {
        numbers
            .map(|n| guess(permit, "alice", n, now).wait)
            .collect()
    }

    /// The waits of `names` tried one after the other at `now`, each with a password of its own, none succeeding.
    fn waits(permit: &Permit, names: &[&str], now: Instant) -> Vec<Duration> {
        names
            .iter()
            .enumerate()
            .map(|(n, name)| guess(permit, name, n, now).wait)
            .collect()
    }

    /// The failures counted for `name` at `peer`.
    fn pair_failures(guard: &Guard, peer: &str, name: &str) -> u32 {
        let pair = (key(ip(peer)), guard.name_key(name));
        guard
            .table()
            .accounts
            .get(&pair)
            .map_or(0, |p| p.throttle.failures)
    }

    /// The failures counted for `peer` as a whole.
    fn address_failures(guard: &Guard, peer: &str) -> u32 {
        guard
            .table()
            .peers
            .get(&key(ip(peer)))
            .map_or(0, |p| p.failures.failures)
    }

    #[test]
    fn connections_are_bounded_for_a_peer_and_in_all() {
        let guard = guard(Bounds {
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
        let guard = guard(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        // Two failures are free, then each attempt waits twice as long as the one before, up to the cap, and
        // stays there. None is turned away.
        assert_eq!(
            waits(&permit, &["alice"; 9], now),
            [0, 0, 0, 1, 3, 7, 15, 15, 15].map(secs)
        );
        // Bob is not alice, and the address has not failed so often as to be slowed as a whole.
        assert_eq!(guess(&permit, "bob", 0, now).wait, Duration::ZERO);
        assert_eq!(guess(&permit, "bob", 1, now).wait, Duration::ZERO);
        // Nor is alice at another address.
        let other = guard.connect(ip("192.0.2.9"), now).unwrap();
        assert_eq!(guess(&other, "alice", 0, now).wait, Duration::ZERO);
    }

    #[test]
    fn nothing_is_refused_however_many_fail_and_the_right_password_is_looked_at() {
        let guard = guard(Bounds {
            accounts: 1000,
            ..bounds()
        });
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        // Thousands of failures, of three accounts and of many, all at one instant.
        for i in 0..3000 {
            let name = ["alice", "bob", "carol"][i % 3];
            assert!(guess(&permit, name, i, now).wait <= bounds().max_delay);
        }
        for i in 0..500 {
            let name = format!("user{i}");
            assert!(guess(&permit, &name, i, now).wait <= bounds().max_delay);
        }
        // The right password of alice, and of one never tried, wait at most the cap: there is no answer but a wait.
        for name in ["alice", "dave"] {
            let right = permit.attempt(name, b"right", now);
            assert!(right.wait <= bounds().max_delay, "{name}");
            // It was looked at and was right: the pair is clear, and the next attempt is not held up by the past.
            permit.succeeded(&right);
            assert_eq!(pair_failures(&guard, "192.0.2.1", name), 0);
            let again = permit.attempt(name, b"right", now);
            assert!(again.wait <= bounds().max_delay);
        }
        // And a window later all is forgotten, for the address too.
        assert_eq!(
            guess(&permit, "dave", 0, now + secs(120)).wait,
            Duration::ZERO
        );
        assert_eq!(
            guess(&permit, "erin", 0, now + secs(120)).wait,
            Duration::ZERO
        );
    }

    #[test]
    fn the_right_password_after_failures_clears_the_pair() {
        let guard = guard(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        for n in 0..6 {
            guess(&permit, "alice", n, now);
        }
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 6);
        let right = permit.attempt("Alice", b"right", now);
        assert!(right.wait > Duration::ZERO && right.wait <= bounds().max_delay);
        permit.succeeded(&right);
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 0);
        // What came after starts from nothing, and the address has given that attempt back.
        assert_eq!(address_failures(&guard, "192.0.2.1"), 6);
        assert_eq!(waits(&permit, &["alice"; 4], now), [0, 0, 0, 1].map(secs));
    }

    #[test]
    fn many_at_once_queue_behind_each_other_and_none_waits_past_the_cap() {
        let guard = guard(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        // Forty at once, as from many connections: the turns of the spacing, in order, then the cap for the rest,
        // which are not turned away.
        let all: Vec<u64> = (0..40)
            .map(|n| guess(&permit, "alice", n, now).wait.as_secs())
            .collect();
        assert_eq!(all[..8], [0, 0, 0, 1, 3, 7, 15, 15]);
        assert!(all.iter().all(|w| *w <= 15), "{all:?}");
        assert_eq!(all[8..], [15; 32]);
        // The queue runs down: the right password a cap later is looked at after a wait within the cap.
        let later = permit.attempt("alice", b"right", now + secs(15));
        assert!(later.wait <= bounds().max_delay);
        // Nobody else waits for it: not another address. Another account at this one waits for the address, for
        // its failures are many, but no longer than the cap.
        assert!(guess(&permit, "bob", 0, now).wait <= bounds().max_delay);
        let other = guard.connect(ip("192.0.2.9"), now).unwrap();
        assert_eq!(guess(&other, "alice", 0, now).wait, Duration::ZERO);
    }

    #[test]
    fn a_wait_is_the_cap_or_half_the_login_timeout_whichever_is_less() {
        assert_eq!(MAX_DELAY, secs(15));
        assert_eq!(max_delay(secs(3600)), secs(15));
        assert_eq!(max_delay(secs(60)), secs(15));
        assert_eq!(max_delay(secs(30)), secs(15));
        assert_eq!(max_delay(secs(20)), secs(10));
        assert_eq!(max_delay(secs(4)), secs(2));
        assert_eq!(max_delay(secs(1)), Duration::from_millis(500));
        // And the bound is the one the waits keep.
        let guard = guard(Bounds {
            max_delay: max_delay(secs(4)),
            ..bounds()
        });
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        for n in 0..100 {
            assert!(guess(&permit, "alice", n, now).wait <= secs(2));
        }
    }

    #[test]
    fn an_address_only_delays_and_never_waits_past_the_cap() {
        let guard = guard(Bounds {
            accounts: 1000,
            ..bounds()
        });
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        for i in 0..500 {
            let attempt = guess(&permit, &format!("user{i}"), i, now);
            assert!(attempt.wait <= bounds().max_delay);
        }
        // An account never tried waits for the address's spacing at the most, and is looked at.
        assert!(permit.attempt("fresh", b"right", now).wait <= bounds().max_delay);
    }

    #[test]
    fn repeating_one_wrong_password_does_not_escalate() {
        let guard = guard(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        // The same wrong password over and over, as a mail client that retries it: the first is a failure and no
        // other counts, and nothing waits.
        for _ in 0..100 {
            assert_eq!(
                permit.attempt("alice", b"mistyped", now).wait,
                Duration::ZERO
            );
        }
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 1);
        assert_eq!(address_failures(&guard, "192.0.2.1"), 1);
        // Different ones are guesses like any: the first two after it are free, the third waits.
        assert_eq!(guess(&permit, "alice", 0, now).wait, Duration::ZERO);
        assert_eq!(guess(&permit, "alice", 1, now).wait, Duration::ZERO);
        assert_eq!(guess(&permit, "alice", 2, now).wait, secs(1));
        // A repeat is not a new guess: it waits for nothing, however long the queue of the pair and of the address
        // is, it reserves no turn and it does not make the queue longer.
        let repeat = permit.attempt("alice", b"mistyped", now);
        assert_eq!(repeat.wait, Duration::ZERO);
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 4);
        assert_eq!(address_failures(&guard, "192.0.2.1"), 4);
        // Letter case of the name does not make a repeat another pair.
        let shouted = permit.attempt("ALICE", b"mistyped", now);
        assert_eq!(shouted.wait, Duration::ZERO);
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 4);
        assert_eq!(guess(&permit, "alice", 3, now).wait, secs(3));
        // Not even at the longest queue there is.
        let queue = waits_of_guesses(&permit, 4..9, now);
        assert_eq!(queue.last(), Some(&bounds().max_delay));
        assert_eq!(
            permit.attempt("alice", b"mistyped", now).wait,
            Duration::ZERO
        );
    }

    #[test]
    fn different_wrong_passwords_escalate() {
        let guard = guard(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        let waited: Vec<Duration> = (0..9)
            .map(|n| guess(&permit, "alice", n, now).wait)
            .collect();
        assert_eq!(waited, [0, 0, 0, 1, 3, 7, 15, 15, 15].map(secs));
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 9);
        assert_eq!(address_failures(&guard, "192.0.2.1"), 9);
        // The same password for another account is another guess, at that account.
        assert_eq!(permit.attempt("bob", b"guess0", now).wait, Duration::ZERO);
        assert_eq!(pair_failures(&guard, "192.0.2.1", "bob"), 1);
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 9);
        // And from another address.
        let other = guard.connect(ip("192.0.2.9"), now).unwrap();
        other.attempt("alice", b"guess0", now);
        assert_eq!(pair_failures(&guard, "192.0.2.9", "alice"), 1);
    }

    #[test]
    fn only_the_last_ten_wrong_passwords_are_told_from_new_guesses() {
        let guard = guard(Bounds {
            // Nothing waits, so that the count is all that is looked at.
            failures: 1000,
            ..bounds()
        });
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        for n in 0..10 {
            guess(&permit, "alice", n, now);
        }
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 10);
        // All ten are known: none counts.
        for n in 0..10 {
            guess(&permit, "alice", n, now);
        }
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 10);
        // An eleventh makes the first forgotten: it is a guess again, and then known again.
        guess(&permit, "alice", 10, now);
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 11);
        guess(&permit, "alice", 10, now);
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 11);
        guess(&permit, "alice", 0, now);
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 12);
        guess(&permit, "alice", 0, now);
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 12);
    }

    #[test]
    fn a_repeated_password_that_is_right_is_looked_at_and_clears_the_pair() {
        let guard = guard(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        let first = permit.attempt("alice", b"was-wrong", now);
        assert_eq!(first.wait, Duration::ZERO);
        for n in 0..6 {
            guess(&permit, "alice", n, now);
        }
        // The password has been changed, or the account created: the same bytes are now right. It is looked at at
        // once, behind a queue it did not join.
        let repeat = permit.attempt("alice", b"was-wrong", now);
        assert_eq!(repeat.wait, Duration::ZERO);
        permit.succeeded(&repeat);
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 0);
        // It is not remembered as wrong any more: failing with it again is a failure like any.
        permit.attempt("alice", b"was-wrong", now);
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 1);
    }

    #[test]
    fn an_attempt_that_could_not_be_checked_is_given_back_and_not_remembered() {
        let guard = guard(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        permit.attempt("alice", b"other", now);
        let attempt = permit.attempt("alice", b"pw", now);
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 2);
        permit.unchecked(&attempt);
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 1);
        assert_eq!(address_failures(&guard, "192.0.2.1"), 1);
        // Not a repeat of anything: counted again.
        permit.attempt("alice", b"pw", now);
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 2);
    }

    #[test]
    fn the_failures_are_forgotten_with_their_passwords_after_the_window() {
        let guard = guard(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        permit.attempt("alice", b"pw", now);
        // A window later the same password is a guess again.
        permit.attempt("alice", b"pw", now + secs(60));
        assert_eq!(pair_failures(&guard, "192.0.2.1", "alice"), 1);
        assert_eq!(
            guard.table().accounts.values().next().unwrap().recent.len,
            1
        );
    }

    #[test]
    fn the_hashes_of_passwords_are_not_shown() {
        let guard = guard(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        let attempt = permit.attempt("alice", b"hunter2", now);
        let secret = guard.secret_key(b"hunter2");
        let name = guard.name_key("alice");
        let shown = format!("{guard:?} {permit:?} {attempt:?} {:?}", guard.table());
        // What was typed as a name is not shown either, as a hash or in any form, by the guard or the permit.
        let outer = format!("{guard:?} {permit:?} {attempt:?}");
        for digits in [name.to_string(), format!("{name:x}"), format!("{name:X}")] {
            assert!(!outer.contains(&digits), "{outer}");
        }
        assert!(!outer.contains("alice"), "{outer}");
        // The ring is there, and says only how many.
        assert!(shown.contains("Recent { len: 1, .. }"), "{shown}");
        assert!(!shown.contains(&secret.to_string()), "{shown}");
        assert!(!shown.contains(&format!("{secret:x}")), "{shown}");
        assert!(!shown.contains(&format!("{secret:X}")), "{shown}");
        assert!(!shown.contains("hunter2"));
        // The two keys differ, so that the hash of a name is not the hash of the same word as a password.
        assert_ne!(guard.name_key("hunter2"), guard.secret_key(b"hunter2"));
    }

    #[test]
    fn the_recent_passwords_of_a_pair_are_bounded() {
        let guard = guard(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        for n in 0..1000 {
            guess(&permit, "alice", n, now);
            let table = guard.table();
            assert!(table.accounts.values().all(|p| p.recent.len <= RECENT));
        }
        assert_eq!(guard.table().accounts.len(), 1);
        // A pair is of a fixed size, however it was made.
        assert!(std::mem::size_of::<Pair>() <= 160);
        // A password of a million octets is a word of the table, as a name is.
        let long = vec![b'x'; 1_000_000];
        permit.attempt("alice", &long, now);
        permit.attempt("alice", &long, now);
        assert!(
            guard
                .table()
                .accounts
                .values()
                .all(|p| p.recent.len <= RECENT)
        );
    }

    #[test]
    fn trusted_networks_are_not_delayed_and_not_counted() {
        let trusted: Vec<Network> = ["10.0.0.0/8", "2001:db8:1::/48", "198.51.100.7"]
            .iter()
            .map(|n| n.parse().unwrap())
            .collect();
        let guard = Guard::new(
            Bounds {
                connections: 10,
                per_peer: 3,
                ..bounds()
            },
            trusted,
        );
        let now = Instant::now();
        for text in [
            "10.9.8.7",
            "2001:db8:1:5::9",
            "198.51.100.7",
            "::ffff:10.1.1.1",
        ] {
            let permit = guard.connect(ip(text), now).unwrap();
            for n in 0..200 {
                let attempt = guess(&permit, "alice", n, now);
                assert_eq!(attempt.wait, Duration::ZERO, "{text}");
            }
            // Giving an attempt back changes nothing there either.
            let attempt = guess(&permit, "alice", 0, now);
            permit.succeeded(&attempt);
            permit.unchecked(&attempt);
            assert_eq!(address_failures(&guard, text), 0, "{text}");
        }
        assert!(guard.table().accounts.is_empty());
        // Others, next door, are not: not the next address, not another prefix, not another family.
        for text in ["11.0.0.1", "198.51.100.8", "2001:db8:2::1", "192.0.2.1"] {
            let permit = guard.connect(ip(text), now).unwrap();
            let waited = waits(&permit, &["alice"; 6], now);
            assert!(waited[5] > Duration::ZERO, "{text}: {waited:?}");
        }
        // The connections of a trusted network are still bounded.
        let a = guard.connect(ip("10.0.0.1"), now).unwrap();
        let _b = guard.connect(ip("10.0.0.1"), now).unwrap();
        let _c = guard.connect(ip("10.0.0.1"), now).unwrap();
        assert!(guard.connect(ip("10.0.0.1"), now).is_none());
        drop(a);
    }

    #[test]
    fn making_room_is_amortised_and_keeps_what_failed_most() {
        let guard = guard(Bounds {
            accounts: 160,
            ..bounds()
        });
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        for n in 0..5 {
            let _ = guess(&permit, "alice", n, now);
        }
        for i in 0..2000 {
            let _ = guess(&permit, &format!("name{i}"), 0, now);
            assert!(guard.table().accounts.len() <= 160);
        }
        // A sixteenth is made room for at once, so there is a pass for each ten new names, not for each.
        let scans = guard.table().scans;
        assert!((1..=2000 / 10 + 1).contains(&scans), "{scans}");
        // The one that failed most is still known.
        assert!(guess(&permit, "alice", 5, now).wait > Duration::ZERO);
    }

    #[test]
    fn an_address_that_fails_across_many_accounts_is_slowed_as_a_whole() {
        let guard = guard(Bounds {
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
        assert_eq!(guess(&other, "user0", 0, now).wait, Duration::ZERO);
    }

    #[test]
    fn failures_last_a_window_and_successes_do_not_count() {
        let guard = guard(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        for _ in 0..50 {
            let attempt = permit.attempt("alice", b"right", now);
            assert!(attempt.wait.is_zero());
            permit.succeeded(&attempt);
        }
        assert_eq!(waits(&permit, &["alice"; 4], now), [0, 0, 0, 1].map(secs));
        drop(permit);
        // Reconnecting does not forget them.
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        assert_eq!(guess(&permit, "alice", 4, now).wait, secs(3));
        // A window later all is forgotten.
        let later = now + secs(60);
        assert_eq!(waits(&permit, &["alice"; 4], later), [0, 0, 0, 1].map(secs));
    }

    #[test]
    fn letter_case_is_not_another_account() {
        let guard = guard(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        let waited = waits(&permit, &["Alice", "ALICE", "alice", "aLiCe"], now);
        assert_eq!(waited, [0, 0, 0, 1].map(secs));
    }

    #[test]
    fn the_peers_remembered_are_bounded() {
        let guard = guard(bounds());
        let now = Instant::now();
        for text in ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"] {
            let permit = guard.connect(ip(text), now).unwrap();
            let _ = guess(&permit, "alice", 0, now);
            drop(permit);
        }
        assert_eq!(guard.table().peers.len(), 2);
    }

    #[test]
    fn the_accounts_remembered_are_bounded() {
        let guard = guard(bounds());
        let now = Instant::now();
        let permit = guard.connect(ip("192.0.2.1"), now).unwrap();
        // One that has failed a lot keeps its place against names that were tried once.
        for n in 0..5 {
            let _ = guess(&permit, "alice", n, now);
        }
        for i in 0..100 {
            let _ = guess(&permit, &format!("name{i}"), 0, now);
            assert!(guard.table().accounts.len() <= bounds().accounts);
        }
        assert_eq!(guard.table().accounts.len(), bounds().accounts);
        assert!(guess(&permit, "alice", 5, now).wait > Duration::ZERO);
        // What a client typed as a name is a hash here, however long.
        let long = "x".repeat(100_000);
        let _ = guess(&permit, &long, 0, now);
        assert!(guard.table().accounts.len() <= bounds().accounts);
    }
}
