//! The octets of literals that all connections hold at once.
//!
//! Each connection may hold up to twice what `max-append` allows while a literal arrives (the message and the name
//! of the mailbox, which is a literal too), and a server may have thousands of connections: with no limit across
//! them the memory is the product. The budget is one counter that every connection asks before it sends the
//! continuation request of a literal, so that a literal that does not fit is refused before any octet of it is read
//! (`NO [LIMIT]`), and is given back when the command is over.
//!
//! What is counted is the octets of literals. A message that is being stored is held about one and a half times as
//! long while it is copied (see `max-append`), which the budget leaves to the operator: the memory used is a little
//! more than the budget, never a multiple of it.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use imapkit::LiteralGate;

/// A number of octets that may be held at once, shared by every connection.
#[derive(Debug)]
pub(crate) struct LiteralBudget {
    held: AtomicUsize,
    limit: usize,
}

impl LiteralBudget {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            held: AtomicUsize::new(0),
            limit,
        }
    }

    /// The octets held now.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.held.load(Ordering::SeqCst)
    }
}

impl LiteralBudget {
    /// Replace the count with what `change` makes of it, if it makes anything, in one atomic step.
    fn update(&self, change: impl Fn(usize) -> Option<usize>) -> bool {
        let mut seen = self.held.load(Ordering::SeqCst);
        loop {
            let Some(next) = change(seen) else {
                return false;
            };
            match self
                .held
                .compare_exchange_weak(seen, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return true,
                Err(now) => seen = now,
            }
        }
    }
}

impl LiteralGate for LiteralBudget {
    fn admit(&self, len: usize) -> bool {
        self.update(|held| held.checked_add(len).filter(|&n| n <= self.limit))
    }

    fn release(&self, len: usize) {
        // Never below nothing, whatever the caller does.
        self.update(|held| Some(held.saturating_sub(len)));
    }
}

/// The least rate at which a literal must arrive, in octets a second, for as long as its time lasts: about 128
/// kilobits, a slow link and not a stalled one.
pub(crate) const LITERAL_MIN_RATE: u64 = 16 * 1024;
/// The time a literal has however short it is, or the idle time if that is less: it must be long enough for a
/// client that is made to wait for the continuation request, and for a TLS link that has not warmed up.
pub(crate) const LITERAL_FLOOR: Duration = Duration::from_secs(60);

/// The time in which one literal must arrive whole. The idle time is not that: it begins again with every octet, so
/// a client that sends one octet just under it holds the connection, and the memory the literal has taken, for as
/// long as the client likes. The time is the floor and the length at the least rate; a literal that is not there by
/// then ends the session. The clock is a pair of instants, so that a test can say what time it is.
#[derive(Debug)]
pub(crate) struct LiteralClock {
    serial: u64,
    deadline: Instant,
}

impl LiteralClock {
    /// How long a literal of `len` octets has.
    pub(crate) fn allowance(len: usize, idle: Duration) -> Duration {
        let seconds = u64::try_from(len).unwrap_or(u64::MAX) / LITERAL_MIN_RATE;
        idle.min(LITERAL_FLOOR)
            .saturating_add(Duration::from_secs(seconds))
    }

    /// Keep `clock` as the literal in flight says: begun when a literal has come that it was not for, and ended when
    /// none is being read. `seen` is [`imapkit::Server::literal_in_flight`].
    pub(crate) fn follow(
        clock: &mut Option<Self>,
        seen: Option<(u64, usize)>,
        now: Instant,
        idle: Duration,
    ) {
        match seen {
            None => *clock = None,
            Some((serial, len)) => {
                if clock.as_ref().is_none_or(|c| c.serial != serial) {
                    *clock = Some(Self {
                        serial,
                        deadline: now.checked_add(Self::allowance(len, idle)).unwrap_or(now),
                    });
                }
            }
        }
    }

    pub(crate) fn overdue(&self, now: Instant) -> bool {
        now > self.deadline
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use imapkit::LiteralGate;

    use super::{LITERAL_FLOOR, LITERAL_MIN_RATE, LiteralBudget, LiteralClock};
    use std::time::{Duration, Instant};

    #[test]
    fn a_literal_has_a_time_in_proportion_to_its_length_whatever_arrives_in_it() {
        let idle = Duration::from_secs(1800);
        let at = Instant::now();
        let mut clock = None;
        // A literal of 32 MiB: the floor and the time to send it at the least rate.
        LiteralClock::follow(&mut clock, Some((1, 32 << 20)), at, idle);
        let allowed = LITERAL_FLOOR + Duration::from_secs((32 << 20) / LITERAL_MIN_RATE);
        let c = clock.as_ref().unwrap();
        assert!(!c.overdue(at + allowed));
        assert!(c.overdue(at + allowed + Duration::from_millis(1)));
        // Seeing it again, later and with fewer octets to come, does not give it more time.
        LiteralClock::follow(&mut clock, Some((1, 32 << 20)), at + allowed, idle);
        assert!(
            clock
                .as_ref()
                .unwrap()
                .overdue(at + allowed + Duration::from_millis(1))
        );
        // Another literal starts its own clock, and none ends it.
        let later = at + allowed;
        LiteralClock::follow(&mut clock, Some((2, 10)), later, idle);
        assert!(!clock.as_ref().unwrap().overdue(later + LITERAL_FLOOR));
        assert!(
            clock
                .as_ref()
                .unwrap()
                .overdue(later + LITERAL_FLOOR + Duration::from_millis(1))
        );
        LiteralClock::follow(&mut clock, None, later, idle);
        assert!(clock.is_none());
        // Short idle times are the floor: the time is never more than the idle time and the length need.
        assert_eq!(
            LiteralClock::allowance(0, Duration::from_secs(2)),
            Duration::from_secs(2)
        );
        assert!(LiteralClock::allowance(usize::MAX, idle) > LITERAL_FLOOR);
    }

    #[test]
    fn a_literal_that_does_not_fit_is_refused_and_one_given_back_makes_room() {
        let budget = LiteralBudget::new(100);
        assert!(budget.admit(60));
        assert!(!budget.admit(41));
        assert!(budget.admit(40));
        assert_eq!(budget.held(), 100);
        budget.release(60);
        assert!(budget.admit(41));
        // Giving back more than was held leaves nothing held, not a huge number.
        budget.release(1000);
        assert_eq!(budget.held(), 0);
        // A length that would overflow is refused, not wrapped.
        assert!(!budget.admit(usize::MAX));
    }

    #[test]
    fn many_threads_never_hold_more_than_the_limit() {
        let budget = Arc::new(LiteralBudget::new(1000));
        let most = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (budget, most) = (budget.clone(), most.clone());
                std::thread::spawn(move || {
                    for _ in 0..5000 {
                        if budget.admit(300) {
                            most.fetch_max(budget.held(), std::sync::atomic::Ordering::SeqCst);
                            budget.release(300);
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert!(most.load(std::sync::atomic::Ordering::SeqCst) <= 1000);
        assert_eq!(budget.held(), 0);
    }
}
