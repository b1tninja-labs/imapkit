//! Cutting a byte stream into whole commands or responses.
//!
//! RFC 9051 section 2.2: a receiver reads either a line or a known count of octets followed by a line. A
//! line that announces a literal therefore does not end the command or response.

use alloc::vec::Vec;
use core::fmt;
use core::mem;

use mxkit_core::{LineBuffer, LineError};

use crate::error::{Error, Oversize};
use crate::value::number;

/// The bounds a receiver puts on its peer. The defaults suit a client reading responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The longest line, counting its CRLF.
    pub line: usize,
    /// The longest literal.
    pub literal: usize,
    /// In a reader of commands, the longest literal of any command but `APPEND`'s message, and the most octets of
    /// literals in all of one such command. RFC 7888 section 4 says an implementation can generally impose much
    /// lower limits on literals for every command other than `APPEND`. Not above [`literal`](Self::literal).
    pub command_literal: usize,
    /// The longest whole command or response: its lines and literals together.
    pub total: usize,
    /// The longest non-synchronizing literal accepted in a command (RFC 9051 section 4.3 gives 4096).
    pub non_sync_literal: usize,
    /// The most values, and the most literals, in one command or response.
    pub nodes: usize,
    /// The deepest nesting of parenthesized lists.
    pub depth: usize,
    /// The longest literal that is delivered in pieces (see [`Framer::stream_sections_over`]). Such a literal is
    /// not held, so it counts against neither [`literal`](Self::literal) nor [`total`](Self::total).
    pub streamed: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            line: 1 << 20,
            literal: 32 << 20,
            command_literal: 32 << 20,
            total: 64 << 20,
            non_sync_literal: 4096,
            nodes: 100_000,
            depth: 32,
            streamed: 1 << 30,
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
    /// The length of a literal that was delivered in pieces, so that `data` is empty.
    pub(crate) streamed: Option<u64>,
}

/// One whole command or response as received. `Debug` shows only its shape: it may hold a password.
#[derive(Clone, PartialEq, Eq)]
pub struct Frame {
    pub(crate) segments: Vec<Segment>,
}

impl Frame {
    /// A frame of one line without a literal.
    pub(crate) fn of_line(text: Vec<u8>) -> Self {
        Self {
            segments: alloc::vec![Segment {
                text,
                literal: None,
            }],
        }
    }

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

/// What [`Framer::next_event`] found. `Debug` shows no content.
#[derive(Clone, PartialEq, Eq)]
pub enum FrameEvent {
    /// A whole command or response.
    Frame(Frame),
    /// Only for commands: a synchronizing literal was announced, and the client is waiting for a command
    /// continuation request before it sends the octets.
    Continue,
    /// A body section of a `FETCH` response follows in pieces: `len` octets as [`LiteralData`](Self::LiteralData),
    /// and then the [`Frame`](Self::Frame) of the whole response, which holds only the length in its place.
    LiteralBegin {
        /// The message sequence number.
        sequence: u32,
        /// The item name, such as `BODY[]` or `BINARY[2]<0>`.
        item: Vec<u8>,
        /// The octets to come.
        len: u64,
    },
    /// The next piece of the literal that [`LiteralBegin`](Self::LiteralBegin) announced.
    LiteralData(Vec<u8>),
    /// Only for commands, after [`Framer::reject_oversized_literals`]: a synchronizing literal over a limit
    /// was announced. The command is dropped. Answer it with a tagged `BAD` instead of a continuation request,
    /// and the client does not send the octets (RFC 7888 section 4).
    Refused {
        /// The command's first line, which begins with its tag. It may hold a password.
        line: Vec<u8>,
    },
    /// Only for commands: a literal that is not a `literal8` held a NUL (RFC 9051 section 4.3.1). The octets were
    /// counted, so the command ended where the client said, and the session can go on: answer a tagged `BAD`. The
    /// content was not kept.
    NulInLiteral {
        /// The command's first line, which begins with its tag. It may hold a password.
        line: Vec<u8>,
    },
}

impl fmt::Debug for FrameEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(frame) => f.debug_tuple("Frame").field(frame).finish(),
            Self::Continue => f.write_str("Continue"),
            Self::LiteralBegin { sequence, len, .. } => f
                .debug_struct("LiteralBegin")
                .field("sequence", sequence)
                .field("len", len)
                .finish_non_exhaustive(),
            Self::LiteralData(data) => write!(f, "LiteralData({} octets)", data.len()),
            Self::Refused { .. } => f.write_str("Refused"),
            Self::NulInLiteral { .. } => f.write_str("NulInLiteral"),
        }
    }
}

/// The largest piece of a streamed literal.
const PIECE: usize = 64 * 1024;

#[derive(Clone)]
struct Pending {
    text: Vec<u8>,
    data: Vec<u8>,
    remaining: usize,
    /// The length that was announced.
    announced: usize,
    binary: bool,
    streamed: Option<u64>,
    /// A command's literal that holds NUL, and is not `literal8`: what arrives is counted and dropped.
    nul: bool,
}

/// An incremental reader of commands or of responses.
///
/// Push what the transport delivered, then call [`next_event`](Self::next_event) until it returns `Ok(None)`.
/// An error is permanent, because there is no safe place to resume.
// The flags are facts about the stream that arrive independently of one another.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone)]
pub struct Framer {
    buf: LineBuffer,
    commands: bool,
    limits: Limits,
    segments: Vec<Segment>,
    pending: Option<Pending>,
    /// Octets of the command or response being read.
    total: usize,
    /// Octets of the literals of the command being read that [`Limits::command_literal`] counts.
    small_literals: usize,
    /// The command being read is `APPEND`.
    append_command: bool,
    /// A literal of the command being read held NUL.
    nul: bool,
    /// How many literals have been announced.
    announced: u64,
    /// Literals longer than this that hold a body section are delivered in pieces.
    stream_over: Option<usize>,
    refuse_oversized: bool,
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
            small_literals: 0,
            append_command: false,
            nul: false,
            announced: 0,
            stream_over: None,
            refuse_oversized: false,
            failed: None,
        }
    }

    /// Deliver the body sections of `FETCH` responses that are longer than `over` octets in pieces, as
    /// [`FrameEvent::LiteralBegin`] and [`FrameEvent::LiteralData`], instead of holding them whole. Up to
    /// [`Limits::streamed`] octets each; other literals are unaffected. A reader of commands ignores this.
    #[must_use]
    pub fn stream_sections_over(mut self, over: usize) -> Self {
        self.stream_over = Some(over);
        self
    }

    /// Report a synchronizing literal that exceeds a limit as [`FrameEvent::Refused`] and go on with the next
    /// command, rather than fail. A non-synchronizing literal is already on its way and stays an error. A
    /// reader of responses ignores this.
    #[must_use]
    pub fn reject_oversized_literals(mut self) -> Self {
        self.refuse_oversized = true;
        self
    }

    /// The literal whose octets are being read: how many literals have been announced, counting this one, and the
    /// length it announced. `None` between literals.
    pub(crate) fn literal_in_flight(&self) -> Option<(u64, usize)> {
        self.pending.as_ref().map(|p| (self.announced, p.announced))
    }

    /// The octets that the literal being waited for is still to bring.
    pub(crate) fn pending_len(&self) -> usize {
        self.pending.as_ref().map_or(0, |p| p.remaining)
    }

    pub(crate) fn limits(&self) -> Limits {
        self.limits
    }

    /// Change the limits. Only between commands.
    pub(crate) fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    /// The first line of the command being read, for one that waits for a continuation request.
    pub(crate) fn first_line(&self) -> &[u8] {
        self.segments
            .first()
            .map(|s| s.text.as_slice())
            .or_else(|| self.pending.as_ref().map(|p| p.text.as_slice()))
            .unwrap_or(&[])
    }

    /// Drop the command being read: the answer to its literal is not a continuation request.
    pub(crate) fn abandon(&mut self) {
        self.segments = Vec::new();
        self.pending = None;
        self.total = 0;
        self.small_literals = 0;
        self.nul = false;
    }

    /// The next line as it is, for the continuation lines of `AUTHENTICATE` and `IDLE`, which are not commands.
    /// Only between commands.
    pub(crate) fn raw_line(&mut self) -> Result<Option<Vec<u8>>, Error> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        self.line().inspect_err(|&e| {
            self.failed = Some(e);
            self.buf = LineBuffer::new();
        })
    }

    /// Append octets received from the transport.
    pub fn push(&mut self, data: &[u8]) {
        if self.failed.is_none() {
            self.buf.push(data);
        }
    }

    /// Hand back the octets that have not been consumed: what follows the response that turned compression on.
    pub(crate) fn take_buffered(&mut self) -> Vec<u8> {
        self.buf.take(self.buf.len())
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

    /// Fill the announced literal, or hand over the next piece of a streamed one.
    fn fill(&mut self) -> Fill {
        let Some(p) = &mut self.pending else {
            return Fill::Done;
        };
        while p.remaining > 0 {
            let got = self.buf.take(p.remaining.min(PIECE));
            if got.is_empty() {
                return Fill::More;
            }
            // RFC 9051 section 9: a CHAR8 is never NUL. A server that sends one anyway cannot smuggle
            // anything inside a counted block, so only commands are refused.
            // The octets are counted, so the command can be read to its end and answered; none are kept.
            if self.commands && !p.binary && got.contains(&0) {
                p.nul = true;
                p.data = Vec::new();
            }
            p.remaining -= got.len();
            if p.streamed.is_some() {
                return Fill::Piece(got);
            }
            if !p.nul {
                p.data.extend_from_slice(&got);
            }
        }
        if let Some(p) = self.pending.take() {
            self.nul |= p.nul;
            self.segments.push(Segment {
                text: p.text,
                literal: Some(Literal {
                    data: p.data,
                    binary: p.binary,
                    streamed: p.streamed,
                }),
            });
        }
        Fill::Done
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

    /// Whether the literal that ends `text`, a line of the command being read, is one that
    /// [`Limits::command_literal`] limits: any but the message of an `APPEND`.
    fn counts_small(&mut self, text: &[u8]) -> bool {
        if !self.commands {
            return false;
        }
        let first = self.segments.is_empty();
        // Read once for a command: its first line can be as long as a line may be.
        if first {
            self.append_command = is_append(text);
        }
        !(self.append_command && (!first || has_argument(text)))
    }

    /// The end of a command or response: its segments, or the report of a NUL in one of its literals.
    fn finish(&mut self) -> FrameEvent {
        self.total = 0;
        self.small_literals = 0;
        let segments = mem::take(&mut self.segments);
        if mem::take(&mut self.nul) {
            let line = segments
                .into_iter()
                .next()
                .map(|s| s.text)
                .unwrap_or_default();
            return FrameEvent::NulInLiteral { line };
        }
        FrameEvent::Frame(Frame { segments })
    }

    fn advance(&mut self) -> Result<Option<FrameEvent>, Error> {
        loop {
            match self.fill() {
                Fill::Done => {}
                Fill::More => return Ok(None),
                Fill::Piece(data) => return Ok(Some(FrameEvent::LiteralData(data))),
            }
            let Some(mut line) = self.line()? else {
                return Ok(None);
            };
            self.total = self.total.saturating_add(line.len() + 2);
            if line.contains(&0) {
                return Err(Error::Syntax("NUL in a line"));
            }
            let may_hold_literal =
                self.commands || !self.segments.is_empty() || is_data_line(&line);
            let found = if may_hold_literal {
                marker(&line)
            } else {
                None
            };
            let Some(m) = found else {
                self.segments.push(Segment {
                    text: line,
                    literal: None,
                });
                return Ok(Some(self.finish()));
            };
            if m.non_sync && !self.commands {
                return Err(Error::Syntax("non-synchronizing literal from a server"));
            }
            let section = if self.commands || self.stream_over.is_none_or(|over| m.len <= over) {
                None
            } else {
                let first = self.segments.first().map_or(&line[..], |s| &s.text);
                fetch_sequence(first).zip(section_item(line.get(..m.start).unwrap_or(&[])))
            };
            let small = self.counts_small(&line[..m.start]);
            let limit = if section.is_some() {
                self.limits.streamed
            } else if small {
                self.limits.literal.min(self.limits.command_literal)
            } else {
                self.limits.literal
            };
            let over = if m.len > limit
                || (m.non_sync && m.len > self.limits.non_sync_literal)
                || (small
                    && m.len
                        > self
                            .limits
                            .command_literal
                            .saturating_sub(self.small_literals))
            {
                Some(Oversize::Literal)
            } else if section.is_none() && m.len > self.limits.total.saturating_sub(self.total) {
                Some(Oversize::Total)
            } else {
                (self.segments.len() >= self.limits.nodes).then_some(Oversize::Nodes)
            };
            if let Some(over) = over {
                if !(self.refuse_oversized && self.commands && !m.non_sync) {
                    return Err(Error::TooLarge(over));
                }
                let segments = mem::take(&mut self.segments);
                self.total = 0;
                self.small_literals = 0;
                return Ok(Some(FrameEvent::Refused {
                    line: segments.into_iter().next().map_or(line, |s| s.text),
                }));
            }
            let begin = section.map(|(sequence, item)| FrameEvent::LiteralBegin {
                sequence,
                item: item.to_vec(),
                len: m.len as u64,
            });
            if begin.is_none() {
                self.total = self.total.saturating_add(m.len);
            }
            if small {
                self.small_literals = self.small_literals.saturating_add(m.len);
            }
            line.truncate(m.start);
            self.announced = self.announced.wrapping_add(1);
            // The announced length is the peer's word: grow as the octets arrive.
            self.pending = Some(Pending {
                text: line,
                data: Vec::new(),
                remaining: m.len,
                announced: m.len,
                binary: m.binary,
                streamed: begin.is_some().then_some(m.len as u64),
                nul: false,
            });
            if begin.is_some() {
                return Ok(begin);
            }
            if self.commands && !m.non_sync {
                return Ok(Some(FrameEvent::Continue));
            }
        }
    }
}

/// Whether the command whose first line is `line` is `APPEND`.
fn is_append(line: &[u8]) -> bool {
    // The tag can be long, and the name of the command is the second word.
    line.split(|&b| b == b' ')
        .nth(1)
        .is_some_and(|w| w.eq_ignore_ascii_case(b"APPEND"))
}

/// Whether the first line of a command has an argument after the name of the command. For `APPEND`, a literal that
/// follows none is the mailbox name, and the one that follows the name is the message.
fn has_argument(text: &[u8]) -> bool {
    text.split(|&b| b == b' ').skip(2).any(|w| !w.is_empty())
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

enum Fill {
    Done,
    More,
    Piece(Vec<u8>),
}

/// The message sequence number of a line that starts `* n FETCH `.
fn fetch_sequence(line: &[u8]) -> Option<u32> {
    // `* 4294967295 FETCH ` fits well within this. The line is read again for each of its literals, so the
    // peer's length may not set the cost.
    let head = line.get(..line.len().min(32))?;
    let mut words = head.strip_prefix(b"* ")?.split(|&b| b == b' ');
    let sequence = u32::try_from(number(words.next()?)?).ok()?;
    words
        .next()?
        .eq_ignore_ascii_case(b"FETCH")
        .then_some(sequence)
}

/// The item name when `text`, the line before a literal, ends with `BODY[...]` or `BINARY[...]`, an optional
/// origin and one space: only those are body content. Anything else, such as an envelope member, is held.
fn section_item(text: &[u8]) -> Option<&[u8]> {
    let item = text.strip_suffix(b" ")?;
    let starts = |at: usize, name: &[u8]| {
        item.get(at..at + name.len())
            .is_some_and(|w| w.eq_ignore_ascii_case(name))
    };
    let start = (0..item.len())
        .rev()
        .find(|&at| starts(at, b"BODY[") || starts(at, b"BINARY["))?;
    let item = item.get(start..)?;
    let close = item.iter().rposition(|&b| b == b']')?;
    match item.get(close + 1..)? {
        [] => Some(item),
        [b'<', digits @ .., b'>'] if number(digits).is_some() => Some(item),
        _ => None,
    }
}

struct Marker {
    /// Where the marker begins in the line.
    start: usize,
    len: usize,
    non_sync: bool,
    binary: bool,
}

/// The literal marker that ends `line`: `{n}`, `{n+}` or `~{n}`.
fn marker(line: &[u8]) -> Option<Marker> {
    let body = line.strip_suffix(b"}")?;
    let open = body.iter().rposition(|&b| b == b'{')?;
    let inside = body.get(open + 1..).unwrap_or(&[]);
    let (digits, non_sync) = match inside.strip_suffix(b"+") {
        Some(d) => (d, true),
        None => (inside, false),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    // A count past `usize` is past every limit.
    let len = digits.iter().fold(0usize, |n, &d| {
        n.saturating_mul(10).saturating_add(usize::from(d - b'0'))
    });
    let binary = open > 0 && body.get(open - 1) == Some(&b'~');
    Some(Marker {
        start: open - usize::from(binary),
        len,
        non_sync,
        binary,
    })
}
