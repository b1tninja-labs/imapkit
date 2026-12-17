//! Diagnostics on standard error that cannot take the server down and cannot be used to fill a disk.
//!
//! `eprintln!` panics when standard error cannot be written to, a closed pipe for one; on the accept thread that
//! would end the process. Here a failed write is dropped. What a client can make the server say at will, a refused
//! connection or a failed sign-in, goes through [`limited`], which passes [`BURST`] lines of each [`Kind`] in each
//! [`INTERVAL`] and then counts what it dropped, to be told with the next line of that kind that gets through. Each
//! kind has its own count, so a flood of one cannot hide another: a client can provoke refused sign-ins at will, and
//! the line that says the mail store failed must still be seen. Nothing a client sent is logged.

use std::fmt;
use std::io::{self, Write};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Lines of one kind let through in one interval.
const BURST: u32 = 10;
/// How long the count of a burst lasts.
const INTERVAL: Duration = Duration::from_secs(10);

/// What a line is about. Lines of one kind share a limit; the kinds do not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A sign-in was refused.
    SignInRefused,
    /// A sign-in succeeded.
    SignedIn,
    /// A connection was refused for the limits.
    ConnectionRefused,
    /// A connection ended with an error.
    ConnectionEnded,
    /// The mail store failed or its state could not be read, for a command.
    Store,
    /// The store could not be looked at for the changes others made.
    Sync,
    /// A connection could not be accepted.
    Accept,
    /// A thread could not be started. Keep this last: it sizes the table.
    Thread,
}

/// The number of kinds.
const KINDS: usize = Kind::Thread as usize + 1;

/// What the limiter says about one line.
#[derive(Debug, PartialEq, Eq)]
enum Admit {
    /// Write it.
    Line,
    /// Write it, after saying that this many were dropped in the interval before.
    AfterDropped(u32),
    /// Drop it.
    Drop,
}

#[derive(Debug)]
struct Limiter {
    began: Option<Instant>,
    lines: u32,
    dropped: u32,
}

impl Limiter {
    const fn new() -> Self {
        Self {
            began: None,
            lines: 0,
            dropped: 0,
        }
    }

    fn admit(&mut self, now: Instant) -> Admit {
        let over = self
            .began
            .is_none_or(|began| now.saturating_duration_since(began) >= INTERVAL);
        if over {
            let dropped = std::mem::take(&mut self.dropped);
            (self.began, self.lines) = (Some(now), 1);
            return if dropped > 0 {
                Admit::AfterDropped(dropped)
            } else {
                Admit::Line
            };
        }
        if self.lines < BURST {
            self.lines += 1;
            Admit::Line
        } else {
            self.dropped = self.dropped.saturating_add(1);
            Admit::Drop
        }
    }
}

/// One limiter for each kind.
#[derive(Debug)]
struct Limiters([Limiter; KINDS]);

impl Limiters {
    const fn new() -> Self {
        Self([const { Limiter::new() }; KINDS])
    }

    fn admit(&mut self, kind: Kind, now: Instant) -> Admit {
        self.0[kind as usize].admit(now)
    }
}

static LIMITERS: Mutex<Limiters> = Mutex::new(Limiters::new());

/// One line to `out`, in one write, with errors ignored.
fn emit(out: &mut impl Write, args: fmt::Arguments<'_>) {
    let mut text = args.to_string();
    text.push('\n');
    let _ = out.write_all(text.as_bytes());
}

/// One line on standard error.
pub(crate) fn line(args: fmt::Arguments<'_>) {
    emit(&mut io::stderr().lock(), args);
}

/// One line on standard error, unless too many of its `kind` have been written lately.
pub(crate) fn limited(kind: Kind, args: fmt::Arguments<'_>) {
    let admit = LIMITERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .admit(kind, Instant::now());
    match admit {
        Admit::Drop => {}
        Admit::Line => line(args),
        Admit::AfterDropped(n) => {
            line(format_args!("{n} similar lines were left out"));
            line(args);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A standard error that has been closed.
    struct Closed;

    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    #[test]
    fn a_closed_standard_error_is_not_a_panic() {
        emit(&mut Closed, format_args!("refused {}: limit", 1));
    }

    #[test]
    fn a_line_is_written_whole() {
        let mut out = Vec::new();
        emit(&mut out, format_args!("a {}", "line"));
        assert_eq!(out, b"a line\n");
    }

    #[test]
    fn a_burst_passes_and_the_rest_is_counted_until_the_interval_is_over() {
        let mut limiter = Limiter::new();
        let now = Instant::now();
        for _ in 0..BURST {
            assert_eq!(limiter.admit(now), Admit::Line);
        }
        for _ in 0..1000 {
            assert_eq!(limiter.admit(now + INTERVAL / 2), Admit::Drop);
        }
        assert_eq!(limiter.admit(now + INTERVAL), Admit::AfterDropped(1000));
        // The count is told once.
        assert_eq!(limiter.admit(now + INTERVAL), Admit::Line);
    }

    #[test]
    fn a_flood_of_one_kind_does_not_hide_another() {
        let mut limiters = Limiters::new();
        let now = Instant::now();
        for _ in 0..1000 {
            let _ = limiters.admit(Kind::SignInRefused, now);
        }
        assert_eq!(limiters.admit(Kind::SignInRefused, now), Admit::Drop);
        // Every other kind has its whole burst.
        for kind in [
            Kind::SignedIn,
            Kind::ConnectionRefused,
            Kind::ConnectionEnded,
            Kind::Store,
            Kind::Sync,
            Kind::Accept,
            Kind::Thread,
        ] {
            for _ in 0..BURST {
                assert_eq!(limiters.admit(kind, now), Admit::Line, "{kind:?}");
            }
            assert_eq!(limiters.admit(kind, now), Admit::Drop, "{kind:?}");
        }
    }
}
