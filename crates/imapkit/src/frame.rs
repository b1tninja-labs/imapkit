//! Cutting a byte stream into whole commands or responses.
//!
//! RFC 9051 section 2.2: a receiver reads either a line or a known count of octets followed by a line. A
//! line that announces a literal therefore does not end the command or response.

use alloc::vec::Vec;
use core::fmt;
use core::mem;

use mailkit_core::{LineBuffer, LineError};

use crate::error::{Error, Oversize};

/// The bounds a receiver puts on its peer. The defaults suit a client reading responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The longest line, counting its CRLF.
    pub line: usize,
    /// The longest literal.
    pub literal: usize,
    /// The longest whole command or response: its lines and literals together.
    pub total: usize,
    /// The longest non-synchronizing literal accepted in a command (RFC 9051 section 4.3 gives 4096).
    pub non_sync_literal: usize,
    /// The most values, and the most literals, in one command or response.
    pub nodes: usize,
    /// The deepest nesting of parenthesized lists.
    pub depth: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            line: 1 << 20,
            literal: 32 << 20,
            total: 64 << 20,
            non_sync_literal: 4096,
            nodes: 100_000,
            depth: 32,
        }
    }
}

/// One run of line text and the literal that its end announced, if any.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Segment {
    /// The line without its CRLF and without the literal marker.
    pub(crate) text: Vec<u8>,
    pub(crate) literal: Option<Literal>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Literal {
    pub(crate) data: Vec<u8>,
    /// Whether it was written as `~{n}`, the form that may hold NUL.
    pub(crate) binary: bool,
}

/// One whole command or response as received. `Debug` shows only its shape: it may hold a password.
#[derive(Clone, PartialEq, Eq)]
pub struct Frame {
    pub(crate) segments: Vec<Segment>,
}

impl Frame {
    /// The first line, without CRLF and without a literal marker.
    #[must_use]
    pub fn line(&self) -> &[u8] {
        self.segments.first().map_or(&[], |s| &s.text)
    }

    /// How many literals it holds.
    #[must_use]
    pub fn literals(&self) -> usize {
        self.segments.iter().filter(|s| s.literal.is_some()).count()
    }
}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Frame")
            .field("literals", &self.literals())
            .finish_non_exhaustive()
    }
}

/// What [`Framer::next_event`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameEvent {
    /// A whole command or response.
    Frame(Frame),
    /// Only for commands: a synchronizing literal was announced, and the client is waiting for a command
    /// continuation request before it sends the octets.
    Continue,
}

#[derive(Clone)]
struct Pending {
    text: Vec<u8>,
    data: Vec<u8>,
    remaining: usize,
    binary: bool,
}

/// An incremental reader of commands or of responses.
///
/// Push what the transport delivered, then call [`next_event`](Self::next_event) until it returns `Ok(None)`.
/// An error is permanent, because there is no safe place to resume.
#[derive(Clone)]
pub struct Framer {
    buf: LineBuffer,
    commands: bool,
    limits: Limits,
    segments: Vec<Segment>,
    pending: Option<Pending>,
    /// Octets of the command or response being read.
    total: usize,
    failed: Option<Error>,
}

impl fmt::Debug for Framer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Framer")
            .field("commands", &self.commands)
            .field("buffered", &self.buf.len())
            .finish_non_exhaustive()
    }
}

impl Framer {
    /// A reader of what a server sends.
    #[must_use]
    pub fn responses(limits: Limits) -> Self {
        Self::new(false, limits)
    }

    /// A reader of what a client sends.
    #[must_use]
    pub fn commands(limits: Limits) -> Self {
        Self::new(true, limits)
    }

    fn new(commands: bool, limits: Limits) -> Self {
        Self {
            buf: LineBuffer::new(),
            commands,
            limits,
            segments: Vec::new(),
            pending: None,
            total: 0,
            failed: None,
        }
    }

    /// Append octets received from the transport.
    pub fn push(&mut self, data: &[u8]) {
        if self.failed.is_none() {
            self.buf.push(data);
        }
    }

    /// How many received octets have not been consumed. See RFC 9051 section 6.2.1: after STARTTLS is
    /// accepted this must be zero.
    #[must_use]
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// The next whole command or response, or `Ok(None)` when more octets are needed.
    ///
    /// # Errors
    ///
    /// [`Error`] when the peer broke the line rules, a limit or the literal grammar. The error is permanent.
    pub fn next_event(&mut self) -> Result<Option<FrameEvent>, Error> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        self.advance().inspect_err(|&e| {
            self.failed = Some(e);
            self.buf = LineBuffer::new();
            self.segments = Vec::new();
            self.pending = None;
        })
    }

    /// Fill the announced literal. `Ok(false)` when more octets are needed.
    fn fill(&mut self) -> Result<bool, Error> {
        let Some(p) = &mut self.pending else {
            return Ok(true);
        };
        while p.remaining > 0 {
            let got = self.buf.take(p.remaining);
            if got.is_empty() {
                return Ok(false);
            }
            // RFC 9051 section 9: a CHAR8 is never NUL. A server that sends one anyway cannot smuggle
            // anything inside a counted block, so only commands are refused.
            if self.commands && !p.binary && got.contains(&0) {
                return Err(Error::Syntax("NUL in a literal"));
            }
            p.remaining -= got.len();
            p.data.extend_from_slice(&got);
        }
        if let Some(p) = self.pending.take() {
            self.segments.push(Segment {
                text: p.text,
                literal: Some(Literal {
                    data: p.data,
                    binary: p.binary,
                }),
            });
        }
        Ok(true)
    }

    fn line(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let left = self.limits.total.saturating_sub(self.total);
        let limit = self.limits.line.min(left);
        self.buf.next_line(limit).map_err(|e| {
            if left < self.limits.line && matches!(e, LineError::TooLong { .. }) {
                Error::TooLarge(Oversize::Total)
            } else {
                Error::Line(e)
            }
        })
    }

    fn advance(&mut self) -> Result<Option<FrameEvent>, Error> {
        loop {
            if !self.fill()? {
                return Ok(None);
            }
            let Some(mut line) = self.line()? else {
                return Ok(None);
            };
            self.total += line.len() + 2;
            if line.contains(&0) {
                return Err(Error::Syntax("NUL in a line"));
            }
            let may_hold_literal =
                self.commands || !self.segments.is_empty() || is_data_line(&line);
            let found = if may_hold_literal {
                marker(&line)?
            } else {
                None
            };
            let Some(m) = found else {
                self.segments.push(Segment {
                    text: line,
                    literal: None,
                });
                self.total = 0;
                return Ok(Some(FrameEvent::Frame(Frame {
                    segments: mem::take(&mut self.segments),
                })));
            };
            if m.non_sync && !self.commands {
                return Err(Error::Syntax("non-synchronizing literal from a server"));
            }
            if m.len > self.limits.literal || (m.non_sync && m.len > self.limits.non_sync_literal) {
                return Err(Error::TooLarge(Oversize::Literal));
            }
            if m.len > self.limits.total.saturating_sub(self.total) {
                return Err(Error::TooLarge(Oversize::Total));
            }
            if self.segments.len() >= self.limits.nodes {
                return Err(Error::TooLarge(Oversize::Nodes));
            }
            self.total += m.len;
            line.truncate(m.start);
            // The announced length is the peer's word: grow as the octets arrive.
            self.pending = Some(Pending {
                text: line,
                data: Vec::new(),
                remaining: m.len,
                binary: m.binary,
            });
            if self.commands && !m.non_sync {
                return Ok(Some(FrameEvent::Continue));
            }
        }
    }
}

/// Whether a response line is untagged data. Status responses, tagged responses and continuation requests end
/// in human-readable text, where a trailing `{5}` is just text and must not swallow what follows.
fn is_data_line(line: &[u8]) -> bool {
    let Some(rest) = line.strip_prefix(b"* ") else {
        return false;
    };
    let word = rest.split(|&b| b == b' ').next().unwrap_or(&[]);
    !["OK", "NO", "BAD", "PREAUTH", "BYE"]
        .iter()
        .any(|s| word.eq_ignore_ascii_case(s.as_bytes()))
}

struct Marker {
    /// Where the marker begins in the line.
    start: usize,
    len: usize,
    non_sync: bool,
    binary: bool,
}

/// The literal marker that ends `line`: `{n}`, `{n+}` or `~{n}`.
fn marker(line: &[u8]) -> Result<Option<Marker>, Error> {
    let Some(body) = line.strip_suffix(b"}") else {
        return Ok(None);
    };
    let Some(open) = body.iter().rposition(|&b| b == b'{') else {
        return Ok(None);
    };
    let inside = body.get(open + 1..).unwrap_or(&[]);
    let (digits, non_sync) = match inside.strip_suffix(b"+") {
        Some(d) => (d, true),
        None => (inside, false),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Ok(None);
    }
    let len = digits
        .iter()
        .try_fold(0usize, |n, &d| {
            n.checked_mul(10)?.checked_add(usize::from(d - b'0'))
        })
        .ok_or(Error::TooLarge(Oversize::Literal))?;
    let binary = open > 0 && body.get(open - 1) == Some(&b'~');
    Ok(Some(Marker {
        start: open - usize::from(binary),
        len,
        non_sync,
        binary,
    }))
}
