//! Writing commands, and reading them on the other end.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::error::Error;
use crate::frame::{Frame, Limits};
use crate::response::valid_tag;
use crate::value::{Cursor, Value};

/// The longest value written as a quoted string; longer ones go as literals (RFC 7162 section 4 asks a client
/// to keep command lines short).
const QUOTED_MAX: usize = 1024;

/// Why a command was not written. It carries none of the value, which may be a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandError {
    /// A value holds CR, LF or NUL where it must not.
    ForbiddenOctet,
    /// A name, atom, sequence set or tag holds an octet its grammar does not allow, or is empty.
    BadToken,
    /// Parentheses do not balance.
    Unbalanced,
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ForbiddenOctet => "CR, LF or NUL in a command value",
            Self::BadToken => "not a valid token",
            Self::Unbalanced => "unbalanced parentheses",
        })
    }
}

impl core::error::Error for CommandError {}

/// Which non-synchronizing literals the server accepts (RFC 7888).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NonSync {
    /// None: wait for a continuation request before every literal.
    #[default]
    Never,
    /// Up to 4096 octets: `LITERAL-`, or `IMAP4rev2` (RFC 9051 section 4.3).
    Small,
    /// Any size: `LITERAL+`.
    Any,
}

/// What the peer has said it accepts. The default is what every `IMAP4rev1` server accepts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Encoding {
    /// Non-synchronizing literals.
    pub non_sync: NonSync,
    /// Whether UTF-8 may be written in a quoted string (`IMAP4rev2`, RFC 9051 section 4.3.1).
    pub utf8_quoted: bool,
}

#[derive(Clone, PartialEq, Eq)]
enum Part {
    /// Written as it is; already checked.
    Token(Vec<u8>),
    /// An `astring`: atom, quoted or literal.
    String(Vec<u8>),
    /// A `string`: quoted or literal, never an atom.
    Text(Vec<u8>),
    Literal(Vec<u8>),
    Open,
    Close,
}

/// A command without its tag. `Debug` shows the name and not the arguments.
#[derive(Clone, PartialEq, Eq)]
pub struct Command {
    name: String,
    parts: Vec<Part>,
}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Command")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// `ATOM-CHAR` of RFC 9051 section 9.
pub(crate) fn is_atom_char(b: u8) -> bool {
    b.is_ascii_graphic() && !b"(){%*\"\\]".contains(&b)
}

fn check_token(text: &str, ok: impl Fn(u8) -> bool) -> Result<Vec<u8>, CommandError> {
    if text.is_empty() || !text.bytes().all(ok) {
        return Err(CommandError::BadToken);
    }
    Ok(text.as_bytes().to_vec())
}

fn is_sequence_set(set: &str) -> bool {
    let number = |n: &str| {
        n == "*"
            || (n.starts_with(|c: char| ('1'..='9').contains(&c))
                && n.bytes().all(|b| b.is_ascii_digit())
                && n.parse::<u32>().is_ok())
    };
    set == "$"
        || set.split(',').all(|element| {
            let mut ends = element.splitn(2, ':');
            ends.next().is_some_and(number) && ends.next().is_none_or(number)
        })
}

impl Command {
    /// Start a command. The name may be two words, such as `UID FETCH`.
    ///
    /// # Errors
    ///
    /// [`CommandError::BadToken`] unless every word of the name is an atom.
    pub fn new(name: &str) -> Result<Self, CommandError> {
        for word in name.split(' ') {
            check_token(word, is_atom_char)?;
        }
        Ok(Self {
            name: name.into(),
            parts: Vec::new(),
        })
    }

    fn with(mut self, part: Part) -> Self {
        self.parts.push(part);
        self
    }

    /// Add an atom. A leading `\` is allowed, for system flags.
    ///
    /// # Errors
    ///
    /// [`CommandError::BadToken`] unless it is an atom.
    pub fn atom(self, atom: &str) -> Result<Self, CommandError> {
        check_token(atom.strip_prefix('\\').unwrap_or(atom), is_atom_char)?;
        Ok(self.with(Part::Token(atom.as_bytes().to_vec())))
    }

    /// Add a sequence set such as `1:4,7,9:*`, or `$` (RFC 9051 section 9, `sequence-set`).
    ///
    /// # Errors
    ///
    /// [`CommandError::BadToken`] for anything else, zero and numbers past 32 bits included.
    pub fn sequence_set(self, set: &str) -> Result<Self, CommandError> {
        if !is_sequence_set(set) {
            return Err(CommandError::BadToken);
        }
        Ok(self.with(Part::Token(set.as_bytes().to_vec())))
    }

    /// Add octets that a builder of this crate has already checked.
    pub(crate) fn checked(self, token: Vec<u8>) -> Self {
        self.with(Part::Token(token))
    }

    /// Add a string value. It is written as an atom, a quoted string or a literal, whichever it needs.
    ///
    /// # Errors
    ///
    /// [`CommandError::ForbiddenOctet`] for CR, LF or NUL.
    pub fn astring(self, value: &[u8]) -> Result<Self, CommandError> {
        if value.iter().any(|&b| matches!(b, b'\r' | b'\n' | 0)) {
            return Err(CommandError::ForbiddenOctet);
        }
        Ok(self.with(Part::String(value.to_vec())))
    }

    /// Add a `string` value, where the grammar has no atom form: quoted or a literal.
    ///
    /// # Errors
    ///
    /// [`CommandError::ForbiddenOctet`] for CR, LF or NUL.
    pub fn string(self, value: &[u8]) -> Result<Self, CommandError> {
        if value.iter().any(|&b| matches!(b, b'\r' | b'\n' | 0)) {
            return Err(CommandError::ForbiddenOctet);
        }
        Ok(self.with(Part::Text(value.to_vec())))
    }

    /// Add message content as a literal. CR and LF are content here: the octet count protects them.
    ///
    /// # Errors
    ///
    /// [`CommandError::ForbiddenOctet`] for NUL, which only a `literal8` may hold (RFC 9051 section 9).
    pub fn literal(self, data: &[u8]) -> Result<Self, CommandError> {
        if data.contains(&0) {
            return Err(CommandError::ForbiddenOctet);
        }
        Ok(self.with(Part::Literal(data.to_vec())))
    }

    /// Open a parenthesized list.
    #[must_use]
    pub fn open(self) -> Self {
        self.with(Part::Open)
    }

    /// Close a parenthesized list.
    #[must_use]
    pub fn close(self) -> Self {
        self.with(Part::Close)
    }

    /// Write the command under `tag`.
    ///
    /// The result is one or more chunks. Send the first; send each following one only after the server's
    /// command continuation request (RFC 9051 section 4.3).
    ///
    /// # Errors
    ///
    /// [`CommandError::BadToken`] for a bad tag, [`CommandError::Unbalanced`] for bad parentheses.
    pub fn encode(&self, tag: &str, encoding: Encoding) -> Result<Vec<Vec<u8>>, CommandError> {
        if !valid_tag(tag.as_bytes()) {
            return Err(CommandError::BadToken);
        }
        let mut chunks = Vec::new();
        let mut out = Vec::new();
        out.extend_from_slice(tag.as_bytes());
        out.push(b' ');
        out.extend_from_slice(self.name.as_bytes());
        let mut depth = 0usize;
        let mut space = true;
        for part in &self.parts {
            if *part == Part::Close {
                depth = depth.checked_sub(1).ok_or(CommandError::Unbalanced)?;
                out.push(b')');
                space = true;
                continue;
            }
            if space {
                out.push(b' ');
            }
            space = true;
            match part {
                Part::Token(t) => out.extend_from_slice(t),
                Part::Open => {
                    depth += 1;
                    out.push(b'(');
                    space = false;
                }
                Part::String(s) => string(&mut chunks, &mut out, s, encoding, true),
                Part::Text(s) => string(&mut chunks, &mut out, s, encoding, false),
                Part::Literal(data) => literal(&mut chunks, &mut out, data, encoding.non_sync),
                Part::Close => {}
            }
        }
        if depth != 0 {
            return Err(CommandError::Unbalanced);
        }
        out.extend_from_slice(b"\r\n");
        chunks.push(out);
        Ok(chunks)
    }
}

/// Write an `astring`, or without `atoms` a `string`, in the shortest form that carries it.
fn string(chunks: &mut Vec<Vec<u8>>, out: &mut Vec<u8>, s: &[u8], encoding: Encoding, atoms: bool) {
    let short = s.len() <= QUOTED_MAX;
    let atom = atoms
        && !s.is_empty()
        && !s.eq_ignore_ascii_case(b"NIL")
        && s.iter().all(|&b| is_atom_char(b) || b == b']');
    let quotable = s.is_ascii() || (encoding.utf8_quoted && core::str::from_utf8(s).is_ok());
    if short && atom {
        out.extend_from_slice(s);
    } else if short && quotable {
        out.push(b'"');
        for &b in s {
            if b == b'"' || b == b'\\' {
                out.push(b'\\');
            }
            out.push(b);
        }
        out.push(b'"');
    } else {
        literal(chunks, out, s, encoding.non_sync);
    }
}

fn literal(chunks: &mut Vec<Vec<u8>>, out: &mut Vec<u8>, data: &[u8], non_sync: NonSync) {
    let plus = match non_sync {
        NonSync::Never => false,
        NonSync::Small => data.len() <= 4096,
        NonSync::Any => true,
    };
    let marker = alloc::format!("{{{}{}}}\r\n", data.len(), if plus { "+" } else { "" });
    out.extend_from_slice(marker.as_bytes());
    if !plus {
        chunks.push(core::mem::take(out));
    }
    out.extend_from_slice(data);
}

/// A command as a server reads it. `Debug` shows the tag, the name and the number of arguments.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandLine {
    /// The client's tag.
    pub tag: String,
    /// The command name, upper-cased. For `UID FETCH` this is `UID` and `FETCH` is the first argument.
    pub name: String,
    /// The arguments as a generic tree. A password may be among them: the `Debug` of a [`Value`] shows none of
    /// its content.
    pub arguments: Vec<Value>,
}

impl fmt::Debug for CommandLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandLine")
            .field("tag", &self.tag)
            .field("name", &self.name)
            .field("arguments", &self.arguments.len())
            .finish()
    }
}

impl CommandLine {
    /// Read one command framed by [`Framer::commands`](crate::Framer::commands). Spacing is held to the
    /// grammar, as RFC 9051 section 2.2.2 asks of a server.
    ///
    /// # Errors
    ///
    /// [`Error`] when the frame is not a command or exceeds a limit.
    pub fn parse(frame: &Frame, limits: &Limits) -> Result<Self, Error> {
        let line = frame.line();
        let tag = line.split(|&b| b == b' ').next().unwrap_or(&[]);
        if !valid_tag(tag) {
            return Err(Error::Syntax("bad tag"));
        }
        let mut cursor = Cursor::new(frame, tag.len(), true, limits);
        cursor.separator()?;
        let name = cursor.atom()?;
        if !name.iter().all(|&b| is_atom_char(b)) {
            return Err(Error::Syntax("bad command name"));
        }
        let name = String::from_utf8_lossy(name).to_ascii_uppercase();
        // Only `FETCH` and `UID FETCH` name items with sections; anywhere else `body[` is a mailbox.
        cursor.sections = name == "FETCH";
        let mut arguments = Vec::new();
        while cursor.more()? {
            arguments.push(cursor.value()?);
            if name == "UID" && arguments.len() == 1 {
                cursor.sections = matches!(
                    arguments.first(),
                    Some(Value::Atom(a)) if a.eq_ignore_ascii_case(b"FETCH")
                );
            }
        }
        cursor.finish()?;
        Ok(Self {
            tag: String::from_utf8_lossy(tag).into_owned(),
            name,
            arguments,
        })
    }
}
