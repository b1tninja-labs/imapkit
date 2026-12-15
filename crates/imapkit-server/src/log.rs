//! Diagnostics on standard error that cannot take the server down and cannot be used to fill a disk.
//!
//! `eprintln!` panics when standard error cannot be written to, a closed pipe for one; on the accept thread that
//! would end the process. Here a failed write is dropped. What a client can make the server say at will, a refused
//! connection or a failed sign-in, goes through [`limited`], which passes [`BURST`] lines in each [`INTERVAL`] and
//! then counts what it dropped, to be told with the next line that gets through. Nothing a client sent is logged.

use std::fmt;
use std::io::{self, Write};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Lines of one kind let through in one interval.
const BURST: u32 = 10;
/// How long the count of a burst lasts.
const INTERVAL: Duration = Duration::from_secs(10);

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

static LIMITER: Mutex<Limiter> = Mutex::new(Limiter::new());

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

/// One line on standard error, unless too many like it have been written lately.
pub(crate) fn limited(args: fmt::Arguments<'_>) {
    let admit = LIMITER
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .admit(Instant::now());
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
}
