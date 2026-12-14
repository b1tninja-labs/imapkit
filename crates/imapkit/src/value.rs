//! The generic data tree: atoms, strings and parenthesized lists (RFC 9051 section 4).

use alloc::vec::Vec;
use core::fmt;

use crate::error::{Error, Oversize};
use crate::frame::{Frame, Limits};

/// One value of a command or response.
///
/// Numbers and `NIL` arrive as atoms, because which of them is meant depends on the position: a mailbox named
/// `NIL` is a mailbox (RFC 9051 section 4.5). Ask with the accessor that matches the grammar.
///
/// `Debug` shows which kind each value is and none of its content: an argument of `LOGIN` is a password. Read the
/// content with the accessors.
#[derive(Clone, PartialEq, Eq)]
pub enum Value {
    /// An unquoted word, such as `FLAGS`, `\Seen`, `42` or `BODY[HEADER.FIELDS (DATE)]<0>`.
    Atom(Vec<u8>),
    /// A quoted string, unescaped.
    Quoted(Vec<u8>),
    /// A literal.
    Literal {
        /// The octets.
        data: Vec<u8>,
        /// Whether it was a `~{n}` literal, which may hold NUL.
        binary: bool,
    },
    /// A literal that was delivered in pieces as it arrived, and is not held.
    Streamed {
        /// How many octets it had.
        len: u64,
        /// Whether it was a `~{n}` literal.
        binary: bool,
    },
    /// A parenthesized list.
    List(Vec<Value>),
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Atom(_) => f.write_str("Atom(..)"),
            Self::Quoted(_) => f.write_str("Quoted(..)"),
            Self::Literal { binary, .. } => f
                .debug_struct("Literal")
                .field("binary", binary)
                .finish_non_exhaustive(),
            Self::Streamed { len, binary } => f
                .debug_struct("Streamed")
                .field("len", len)
                .field("binary", binary)
                .finish(),
            Self::List(list) => f.debug_tuple("List").field(list).finish(),
        }
    }
}

impl Value {
    /// Whether this is the atom `NIL`.
    #[must_use]
    pub fn is_nil(&self) -> bool {
        matches!(self, Self::Atom(a) if a.eq_ignore_ascii_case(b"NIL"))
    }

    /// The value read as an `astring`: an atom or a string.
    #[must_use]
    pub fn as_astring(&self) -> Option<&[u8]> {
        match self {
            Self::Atom(s) | Self::Quoted(s) | Self::Literal { data: s, .. } => Some(s),
            Self::Streamed { .. } | Self::List(_) => None,
        }
    }

    /// The value read as an `nstring`: `Some(None)` for `NIL`, `None` for another atom or a list.
    #[must_use]
    pub fn as_nstring(&self) -> Option<Option<&[u8]>> {
        match self {
            Self::Quoted(s) | Self::Literal { data: s, .. } => Some(Some(s)),
            _ if self.is_nil() => Some(None),
            _ => None,
        }
    }

    /// The value read as a number of at most 63 bits (RFC 9051 section 9, `number64`).
    #[must_use]
    pub fn as_number(&self) -> Option<u64> {
        match self {
            Self::Atom(a) => number(a).filter(|&n| i64::try_from(n).is_ok()),
            _ => None,
        }
    }

    /// The members of a list.
    #[must_use]
    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Self::List(l) => Some(l),
            _ => None,
        }
    }
}

/// The `FETCH` item names that a section follows (RFC 9051 section 9, `fetch-att` and `msg-att-static`).
fn names_a_section(name: &[u8]) -> bool {
    ["BODY", "BODY.PEEK", "BINARY", "BINARY.PEEK", "BINARY.SIZE"]
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n.as_bytes()))
}

/// Decimal digits and nothing else, without overflow.
pub(crate) fn number(text: &[u8]) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    text.iter().try_fold(0u64, |n, &b| {
        if b.is_ascii_digit() {
            n.checked_mul(10)?.checked_add(u64::from(b - b'0'))
        } else {
            None
        }
    })
}

/// A position in a [`Frame`].
pub(crate) struct Cursor<'a> {
    frame: &'a Frame,
    seg: usize,
    pos: usize,
    /// Commands: exactly one SP between values, ASCII atoms (RFC 9051 section 2.2.2).
    strict: bool,
    limits: &'a Limits,
    nodes: usize,
    /// Whether the values being read are `FETCH` items, whose names may carry a `[...]` section.
    pub(crate) sections: bool,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(frame: &'a Frame, pos: usize, strict: bool, limits: &'a Limits) -> Self {
        Self {
            frame,
            seg: 0,
            pos,
            strict,
            limits,
            nodes: 0,
            sections: false,
        }
    }

    fn text(&self) -> &'a [u8] {
        self.frame.segments.get(self.seg).map_or(&[], |s| &s.text)
    }

    fn peek(&self) -> Option<u8> {
        self.text().get(self.pos).copied()
    }

    fn at_literal(&self) -> bool {
        self.pos >= self.text().len()
            && self
                .frame
                .segments
                .get(self.seg)
                .is_some_and(|s| s.literal.is_some())
    }

    pub(crate) fn at_end(&self) -> bool {
        self.pos >= self.text().len() && !self.at_literal()
    }

    fn eat(&mut self, b: u8) -> bool {
        let found = self.peek() == Some(b);
        self.pos += usize::from(found);
        found
    }

    fn spaces(&mut self) -> usize {
        let start = self.pos;
        while self.eat(b' ') {}
        self.pos - start
    }

    /// The SP between two values. In responses, a run of them or a trailing one is tolerated.
    pub(crate) fn separator(&mut self) -> Result<(), Error> {
        let n = self.spaces();
        if n == 0 || (self.strict && (n > 1 || self.at_end())) {
            return Err(Error::Syntax("expected one space"));
        }
        Ok(())
    }

    /// Whether another value follows, consuming the SP before it.
    pub(crate) fn more(&mut self) -> Result<bool, Error> {
        if self.at_end() {
            return Ok(false);
        }
        self.separator()?;
        Ok(!self.at_end())
    }

    pub(crate) fn atom(&mut self) -> Result<&'a [u8], Error> {
        self.word(false)
    }

    /// An atom, or with `item` a `FETCH` item name, whose `[...]` section belongs to it.
    pub(crate) fn word(&mut self, item: bool) -> Result<&'a [u8], Error> {
        let text = self.text();
        let start = self.pos;
        while let Some(b) = self.peek() {
            match b {
                b' ' | b'(' | b')' | b'"' | b'{' | 0..=0x1f | 0x7f => break,
                0x80.. if self.strict => return Err(Error::Syntax("8-bit octet in an atom")),
                // `[` is an `ATOM-CHAR` too: only in an item, after these names, does it open a section.
                b'[' if item && names_a_section(text.get(start..self.pos).unwrap_or(&[])) => {
                    self.section()?;
                }
                _ => self.pos += 1,
            }
        }
        match text.get(start..self.pos) {
            Some(a) if !a.is_empty() => Ok(a),
            _ => Err(Error::Syntax("expected an atom")),
        }
    }

    /// Skip a `[...]` section, which may hold spaces and a header list, as part of one atom.
    fn section(&mut self) -> Result<(), Error> {
        let mut quoted = false;
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => quoted = !quoted,
                b'\\' if quoted => self.pos += 1,
                b']' if !quoted => return Ok(()),
                _ => {}
            }
        }
        Err(Error::Syntax("unterminated section"))
    }

    /// The rest of a quoted string whose opening quote was consumed.
    fn quoted(&mut self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        loop {
            let mut b = self.peek().ok_or(Error::Syntax("unterminated string"))?;
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    b = self
                        .peek()
                        .filter(|&c| c == b'"' || c == b'\\')
                        .ok_or(Error::Syntax("bad escape in a string"))?;
                    self.pos += 1;
                }
                _ => {}
            }
            out.push(b);
        }
    }

    fn literal(&mut self) -> Result<Value, Error> {
        let lit = self
            .frame
            .segments
            .get(self.seg)
            .and_then(|s| s.literal.as_ref())
            .filter(|_| self.pos >= self.text().len())
            .ok_or(Error::Syntax("expected a value"))?;
        self.seg += 1;
        self.pos = 0;
        Ok(match lit.streamed {
            Some(len) => Value::Streamed {
                len,
                binary: lit.binary,
            },
            None => Value::Literal {
                data: lit.data.clone(),
                binary: lit.binary,
            },
        })
    }

    /// Read one value. Nesting uses a heap stack bounded by [`Limits::depth`], not recursion.
    pub(crate) fn value(&mut self) -> Result<Value, Error> {
        let mut stack: Vec<Vec<Value>> = Vec::new();
        loop {
            self.nodes += 1;
            if self.nodes > self.limits.nodes {
                return Err(Error::TooLarge(Oversize::Nodes));
            }
            let mut done = match self.peek() {
                Some(b'(') => {
                    if stack.len() >= self.limits.depth {
                        return Err(Error::TooLarge(Oversize::Depth));
                    }
                    self.pos += 1;
                    if !self.strict {
                        self.spaces();
                    }
                    if !self.eat(b')') {
                        stack.push(Vec::new());
                        continue;
                    }
                    Value::List(Vec::new())
                }
                Some(b'"') => {
                    self.pos += 1;
                    Value::Quoted(self.quoted()?)
                }
                // An item stands alone or directly in the one list of items.
                Some(_) => {
                    let item = self.sections && stack.len() <= 1;
                    Value::Atom(self.word(item)?.to_vec())
                }
                None => self.literal()?,
            };
            loop {
                let Some(top) = stack.last_mut() else {
                    return Ok(done);
                };
                let was_list = matches!(done, Value::List(_));
                top.push(done);
                let spaces = self.spaces();
                if self.strict && spaces > 1 {
                    return Err(Error::Syntax("expected one space"));
                }
                if self.eat(b')') {
                    if self.strict && spaces > 0 {
                        return Err(Error::Syntax("space before a closing parenthesis"));
                    }
                    done = Value::List(stack.pop().unwrap_or_default());
                    continue;
                }
                // Lists may abut, as in the address lists of an envelope and the parts of a multipart body.
                if spaces == 0 && !(was_list && self.peek() == Some(b'(')) {
                    return Err(Error::Syntax("expected a space or a closing parenthesis"));
                }
                break;
            }
        }
    }

    /// Every remaining value.
    pub(crate) fn rest(&mut self) -> Result<Vec<Value>, Error> {
        let mut out = Vec::new();
        while self.more()? {
            out.push(self.value()?);
        }
        Ok(out)
    }

    /// Nothing but, in a response, trailing spaces may remain.
    pub(crate) fn finish(&mut self) -> Result<(), Error> {
        if !self.strict {
            self.spaces();
        }
        if self.at_end() {
            Ok(())
        } else {
            Err(Error::Syntax("unexpected octets at the end"))
        }
    }
}
