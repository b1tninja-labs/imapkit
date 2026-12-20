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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use imapkit::LiteralGate;

    use super::LiteralBudget;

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
