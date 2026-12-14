//! Writing responses: the server's side of the grammar (RFC 9051 sections 7 and 9).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::command::is_atom_char;
use crate::frame::{Frame, Limits};
use crate::response::{
    Code, Data, Esearch, IdField, MailboxList, MailboxStatus, Namespace, Response, Status,
    StatusLine, Tagged, uid_set, valid_tag, within_id_limits,
};
use crate::value::{Cursor, Value};

/// The deepest nesting of lists that is written.
const DEPTH: usize = 64;

/// The longest string written quoted; longer ones go as literals.
const QUOTED_MAX: usize = 1024;

/// Why a response was not written. It carries none of the content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseError {
    /// A text or string holds CR, LF or NUL, or a literal that is not binary holds NUL.
    ForbiddenOctet,
    /// A name, atom, set, number or tag is not what the grammar allows in its place.
    BadToken,
    /// A value this crate cannot write: a [`Value::Streamed`], or lists nested past 64.
    Unsupported,
}

impl fmt::Display for ResponseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ForbiddenOctet => "CR, LF or NUL in a response value",
            Self::BadToken => "not valid in a response",
            Self::Unsupported => "a value that cannot be written",
        })
    }
}

impl core::error::Error for ResponseError {}

type Written = Result<(), ResponseError>;

impl Response {
    /// Write the response, CRLF included. Every literal in it is synchronizing, which from a server means the
    /// octets simply follow.
    ///
    /// Strings and texts that are not US-ASCII are written as they are: send them only to a client that
    /// enabled `IMAP4rev2` (RFC 9051 section 9, `text`).
    ///
    /// # Errors
    ///
    /// [`ResponseError`] rather than write anything that would read back as something else: CR, LF or NUL in a
    /// text, a tag or name that is not one, a set or number out of its range.
    pub fn encode(&self) -> Result<Vec<u8>, ResponseError> {
        let mut out = Vec::new();
        match self {
            Self::Continue(text) => {
                out.extend_from_slice(b"+ ");
                out.extend_from_slice(no_line_break(text)?);
            }
            Self::Tagged(tagged) => write_tagged(&mut out, tagged)?,
            Self::Untagged(data) => {
                out.extend_from_slice(b"* ");
                write_data(&mut out, data)?;
            }
        }
        out.extend_from_slice(b"\r\n");
        Ok(out)
    }
}

fn no_line_break(text: &[u8]) -> Result<&[u8], ResponseError> {
    if text.iter().any(|&b| matches!(b, b'\r' | b'\n' | 0)) {
        return Err(ResponseError::ForbiddenOctet);
    }
    Ok(text)
}

fn require(ok: bool) -> Written {
    if ok {
        Ok(())
    } else {
        Err(ResponseError::BadToken)
    }
}

fn atom(out: &mut Vec<u8>, text: &str) -> Written {
    no_line_break(text.as_bytes())?;
    require(!text.is_empty() && text.bytes().all(is_atom_char))?;
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

/// A flag or name attribute: an atom with an optional leading `\`.
fn flag(out: &mut Vec<u8>, text: &str) -> Written {
    let name = match text.strip_prefix('\\') {
        Some(name) => {
            out.push(b'\\');
            name
        }
        None => text,
    };
    atom(out, name)
}

fn flags(out: &mut Vec<u8>, list: &[String]) -> Written {
    out.push(b'(');
    for (i, f) in list.iter().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        // `\*` of PERMANENTFLAGS.
        if f == "\\*" {
            out.extend_from_slice(b"\\*");
        } else {
            flag(out, f)?;
        }
    }
    out.push(b')');
    Ok(())
}

fn literal(out: &mut Vec<u8>, data: &[u8], binary: bool) {
    let marker = format!("{}{{{}}}\r\n", if binary { "~" } else { "" }, data.len());
    out.extend_from_slice(marker.as_bytes());
    out.extend_from_slice(data);
}

/// A `string`: quoted, or a literal when it is long or not UTF-8.
fn string(out: &mut Vec<u8>, s: &[u8]) -> Written {
    no_line_break(s)?;
    if s.len() > QUOTED_MAX || core::str::from_utf8(s).is_err() {
        literal(out, s, false);
        return Ok(());
    }
    out.push(b'"');
    for &b in s {
        if b == b'"' || b == b'\\' {
            out.push(b'\\');
        }
        out.push(b);
    }
    out.push(b'"');
    Ok(())
}

fn nstring(out: &mut Vec<u8>, s: Option<&[u8]>) -> Written {
    if let Some(s) = s {
        return string(out, s);
    }
    out.extend_from_slice(b"NIL");
    Ok(())
}

/// An `astring`: bare where a reader cannot mistake it.
fn astring(out: &mut Vec<u8>, s: &[u8]) -> Written {
    // `[` is an ATOM-CHAR, but readers of FETCH names take it to open a section, so it is quoted here.
    let bare = !s.is_empty()
        && !s.eq_ignore_ascii_case(b"NIL")
        && s.len() <= QUOTED_MAX
        && s.iter()
            .all(|&b| (is_atom_char(b) && b != b'[') || b == b']');
    if bare {
        out.extend_from_slice(s);
        Ok(())
    } else {
        string(out, s)
    }
}

/// Octets that a reader takes as exactly one atom, such as `\Seen` or, with `item` where a `FETCH` response's
/// items stand, `BODY[HEADER.FIELDS (DATE)]<0>`.
fn raw_atom(out: &mut Vec<u8>, a: &[u8], item: bool) -> Written {
    no_line_break(a)?;
    let frame = Frame::of_line(a.to_vec());
    let limits = Limits::default();
    let mut cursor = Cursor::new(&frame, 0, false, &limits);
    require(cursor.word(item).is_ok() && cursor.at_end())?;
    out.extend_from_slice(a);
    Ok(())
}

fn value(out: &mut Vec<u8>, v: &Value, depth: usize) -> Written {
    match v {
        Value::Atom(a) => raw_atom(out, a, false),
        Value::Quoted(s) => string(out, s),
        Value::Literal { data, binary } => {
            if !binary && data.contains(&0) {
                return Err(ResponseError::ForbiddenOctet);
            }
            literal(out, data, *binary);
            Ok(())
        }
        Value::Streamed { .. } => Err(ResponseError::Unsupported),
        Value::List(list) => {
            if depth >= DEPTH {
                return Err(ResponseError::Unsupported);
            }
            out.push(b'(');
            for (i, v) in list.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                value(out, v, depth + 1)?;
            }
            out.push(b')');
            Ok(())
        }
    }
}

/// An `envelope`, whose address lists are `"(" 1*address ")"` with nothing between the addresses
/// (RFC 9051 section 9). What has another shape is written as any value.
fn envelope(out: &mut Vec<u8>, v: &Value, depth: usize) -> Written {
    let members = match v {
        Value::List(members) if members.len() == 10 && depth < DEPTH => members,
        _ => return value(out, v, depth),
    };
    out.push(b'(');
    for (i, member) in members.iter().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        match member {
            // `From`, `Sender`, `Reply-To`, `To`, `Cc` and `Bcc`.
            Value::List(addresses) if (2..8).contains(&i) => {
                out.push(b'(');
                for address in addresses {
                    value(out, address, depth + 2)?;
                }
                out.push(b')');
            }
            _ => value(out, member, depth + 1)?,
        }
    }
    out.push(b')');
    Ok(())
}

/// A `body`: the parts of a multipart are `1*body`, with nothing between them, and a `message/rfc822` part
/// holds an envelope and a body of its own (RFC 9051 section 9). What has another shape is written as any
/// value.
fn body(out: &mut Vec<u8>, v: &Value, depth: usize) -> Written {
    let fields = match v {
        Value::List(fields) if depth < DEPTH => fields,
        _ => return value(out, v, depth),
    };
    let parts = fields
        .iter()
        .take_while(|field| matches!(field, Value::List(_)))
        .count();
    let is = |i: usize, names: &[&[u8]]| {
        fields
            .get(i)
            .and_then(Value::as_astring)
            .is_some_and(|got| names.iter().any(|n| got.eq_ignore_ascii_case(n)))
    };
    let message = parts == 0 && is(0, &[b"MESSAGE"]) && is(1, &[b"RFC822", b"GLOBAL"]);
    out.push(b'(');
    for (i, field) in fields.iter().enumerate() {
        // Only between the parts of a multipart is there no space.
        if i > 0 && i >= parts {
            out.push(b' ');
        }
        if i < parts {
            body(out, field, depth + 1)?;
        } else if message && i == 7 {
            envelope(out, field, depth + 1)?;
        } else if message && i == 8 {
            body(out, field, depth + 1)?;
        } else {
            value(out, field, depth + 1)?;
        }
    }
    out.push(b')');
    Ok(())
}

fn number(out: &mut Vec<u8>, n: u64) -> Written {
    require(i64::try_from(n).is_ok())?;
    out.extend_from_slice(format!(" {n}").as_bytes());
    Ok(())
}

fn nonzero(out: &mut Vec<u8>, n: u64) -> Written {
    require(n > 0)?;
    number(out, n)
}

/// A set such as `1,3:5`, without `*`.
fn set(out: &mut Vec<u8>, text: &str) -> Written {
    require(uid_set(text.as_bytes()).is_ok())?;
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

fn status_word(status: Status) -> &'static str {
    match status {
        Status::Ok => "OK",
        Status::No => "NO",
        Status::Bad => "BAD",
        Status::PreAuth => "PREAUTH",
        Status::Bye => "BYE",
    }
}

fn status_line(out: &mut Vec<u8>, line: &StatusLine) -> Written {
    out.extend_from_slice(status_word(line.status).as_bytes());
    out.push(b' ');
    match &line.code {
        Some(c) => {
            out.push(b'[');
            code(out, c)?;
            out.extend_from_slice(b"] ");
        }
        // Text that starts like a code would be read as one.
        None => require(!line.text.starts_with('['))?,
    }
    out.extend_from_slice(no_line_break(line.text.as_bytes())?);
    Ok(())
}

fn atom_list(out: &mut Vec<u8>, list: &[String]) -> Written {
    for a in list {
        out.push(b' ');
        atom(out, a)?;
    }
    Ok(())
}

fn code(out: &mut Vec<u8>, code: &Code) -> Written {
    let mut word = |w: &str| {
        out.extend_from_slice(w.as_bytes());
        Ok(())
    };
    match code {
        Code::Alert => word("ALERT"),
        Code::Parse => word("PARSE"),
        Code::ReadOnly => word("READ-ONLY"),
        Code::ReadWrite => word("READ-WRITE"),
        Code::TryCreate => word("TRYCREATE"),
        Code::Closed => word("CLOSED"),
        Code::NoModSeq => word("NOMODSEQ"),
        Code::BadCharset(charsets) => {
            out.extend_from_slice(b"BADCHARSET");
            if !charsets.is_empty() {
                out.extend_from_slice(b" (");
                for (i, c) in charsets.iter().enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    atom(out, c)?;
                }
                out.push(b')');
            }
            Ok(())
        }
        Code::Capability(list) => {
            out.extend_from_slice(b"CAPABILITY");
            atom_list(out, list)
        }
        Code::PermanentFlags(list) => {
            out.extend_from_slice(b"PERMANENTFLAGS ");
            flags(out, list)
        }
        Code::UidNext(n) => {
            out.extend_from_slice(b"UIDNEXT");
            nonzero(out, u64::from(*n))
        }
        Code::UidValidity(n) => {
            out.extend_from_slice(b"UIDVALIDITY");
            nonzero(out, u64::from(*n))
        }
        Code::Unseen(n) => {
            out.extend_from_slice(b"UNSEEN");
            nonzero(out, u64::from(*n))
        }
        Code::HighestModSeq(n) => {
            out.extend_from_slice(b"HIGHESTMODSEQ");
            nonzero(out, *n)
        }
        Code::Modified(uids) => {
            out.extend_from_slice(b"MODIFIED ");
            set(out, uids)
        }
        Code::AppendUid { validity, uids } => {
            out.extend_from_slice(b"APPENDUID");
            nonzero(out, u64::from(*validity))?;
            out.push(b' ');
            set(out, uids)
        }
        Code::CopyUid {
            validity,
            source,
            destination,
        } => {
            out.extend_from_slice(b"COPYUID");
            nonzero(out, u64::from(*validity))?;
            out.push(b' ');
            set(out, source)?;
            out.push(b' ');
            set(out, destination)
        }
        Code::Other { name, arguments } => {
            atom(out, name)?;
            if let Some(arguments) = arguments {
                require(!arguments.is_empty() && !arguments.contains(']'))?;
                out.push(b' ');
                out.extend_from_slice(no_line_break(arguments.as_bytes())?);
            }
            Ok(())
        }
    }
}

fn write_tagged(out: &mut Vec<u8>, tagged: &Tagged) -> Written {
    no_line_break(tagged.tag.as_bytes())?;
    require(valid_tag(tagged.tag.as_bytes()))?;
    require(matches!(
        tagged.line.status,
        Status::Ok | Status::No | Status::Bad
    ))?;
    out.extend_from_slice(tagged.tag.as_bytes());
    out.push(b' ');
    status_line(out, &tagged.line)
}

/// The response names that have a typed form, which [`Data::Other`] may not imitate.
const TYPED: [&str; 17] = [
    "OK",
    "NO",
    "BAD",
    "PREAUTH",
    "BYE",
    "CAPABILITY",
    "ENABLED",
    "FLAGS",
    "LIST",
    "LSUB",
    "SEARCH",
    "ESEARCH",
    "NAMESPACE",
    "VANISHED",
    "ID",
    "STATUS",
    "FETCH",
];

fn write_data(out: &mut Vec<u8>, data: &Data) -> Written {
    match data {
        Data::Status(line) => status_line(out, line),
        Data::Capability(list) => {
            out.extend_from_slice(b"CAPABILITY");
            atom_list(out, list)
        }
        Data::Enabled(list) => {
            out.extend_from_slice(b"ENABLED");
            atom_list(out, list)
        }
        Data::Flags(list) => {
            out.extend_from_slice(b"FLAGS ");
            flags(out, list)
        }
        Data::List(entry) => mailbox_list(out, "LIST", entry),
        Data::Lsub(entry) => mailbox_list(out, "LSUB", entry),
        Data::Search { ids, modseq } => {
            out.extend_from_slice(b"SEARCH");
            for &id in ids {
                nonzero(out, u64::from(id))?;
            }
            if let Some(n) = modseq {
                // RFC 7162 section 7: only with at least one match.
                require(!ids.is_empty())?;
                out.extend_from_slice(b" (MODSEQ");
                nonzero(out, *n)?;
                out.push(b')');
            }
            Ok(())
        }
        Data::Esearch(e) => esearch(out, e),
        Data::Namespace(n) => {
            out.extend_from_slice(b"NAMESPACE");
            for class in [&n.personal, &n.other_users, &n.shared] {
                out.push(b' ');
                namespace_class(out, class)?;
            }
            Ok(())
        }
        Data::Id(fields) => id(out, fields),
        Data::MailboxStatus(status) => mailbox_status(out, status),
        Data::Exists(n) => {
            numbered(out, *n, "EXISTS");
            Ok(())
        }
        Data::Recent(n) => {
            numbered(out, *n, "RECENT");
            Ok(())
        }
        Data::Expunge(n) => {
            require(*n > 0)?;
            numbered(out, *n, "EXPUNGE");
            Ok(())
        }
        Data::Vanished { earlier, uids } => vanished(out, *earlier, uids),
        Data::Fetch { sequence, items } => {
            require(*sequence > 0 && !items.is_empty())?;
            numbered(out, *sequence, "FETCH (");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                raw_atom(out, &item.name, true)?;
                out.push(b' ');
                if item.name.eq_ignore_ascii_case(b"ENVELOPE") {
                    envelope(out, &item.value, 1)?;
                } else if item.name.eq_ignore_ascii_case(b"BODY")
                    || item.name.eq_ignore_ascii_case(b"BODYSTRUCTURE")
                {
                    body(out, &item.value, 1)?;
                } else if let Value::Atom(a) = &item.value {
                    raw_atom(out, a, true)?;
                } else {
                    value(out, &item.value, 1)?;
                }
            }
            out.push(b')');
            Ok(())
        }
        Data::Other { name, values } => {
            require(
                !name.bytes().all(|b| b.is_ascii_digit())
                    && !TYPED.iter().any(|t| name.eq_ignore_ascii_case(t)),
            )?;
            atom(out, name)?;
            for v in values {
                out.push(b' ');
                value(out, v, 0)?;
            }
            Ok(())
        }
    }
}

fn numbered(out: &mut Vec<u8>, n: u32, word: &str) {
    out.extend_from_slice(format!("{n} {word}").as_bytes());
}

fn mailbox_list(out: &mut Vec<u8>, word: &str, entry: &MailboxList) -> Written {
    out.extend_from_slice(word.as_bytes());
    out.push(b' ');
    flags(out, &entry.attributes)?;
    out.push(b' ');
    delimiter(out, entry.delimiter)?;
    out.push(b' ');
    astring(out, &entry.name)?;
    if let Some(extended) = &entry.extended {
        require(matches!(extended, Value::List(_)))?;
        out.push(b' ');
        value(out, extended, 0)?;
    }
    Ok(())
}

/// A quoted hierarchy delimiter, which is one US-ASCII character, or `NIL`.
fn delimiter(out: &mut Vec<u8>, delimiter: Option<u8>) -> Written {
    match delimiter {
        Some(d) => {
            require(d.is_ascii())?;
            string(out, &[d])
        }
        None => nstring(out, None),
    }
}

fn namespace_class(out: &mut Vec<u8>, class: &[Namespace]) -> Written {
    if class.is_empty() {
        return nstring(out, None);
    }
    out.push(b'(');
    for namespace in class {
        out.push(b'(');
        string(out, &namespace.prefix)?;
        out.push(b' ');
        delimiter(out, namespace.delimiter)?;
        for (name, values) in &namespace.extensions {
            require(!values.is_empty())?;
            out.push(b' ');
            string(out, name)?;
            out.extend_from_slice(b" (");
            for (i, v) in values.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                string(out, v)?;
            }
            out.push(b')');
        }
        out.push(b')');
    }
    out.push(b')');
    Ok(())
}

fn id(out: &mut Vec<u8>, fields: &[IdField]) -> Written {
    out.extend_from_slice(b"ID ");
    if fields.is_empty() {
        return nstring(out, None);
    }
    require(within_id_limits(fields))?;
    out.push(b'(');
    for (i, (name, v)) in fields.iter().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        string(out, name)?;
        out.push(b' ');
        nstring(out, v.as_deref())?;
    }
    out.push(b')');
    Ok(())
}

fn mailbox_status(out: &mut Vec<u8>, status: &MailboxStatus) -> Written {
    out.extend_from_slice(b"STATUS ");
    astring(out, &status.name)?;
    out.extend_from_slice(b" (");
    let counts = [
        ("MESSAGES", status.messages.map(u64::from)),
        ("RECENT", status.recent.map(u64::from)),
        ("UIDNEXT", status.uid_next.map(u64::from)),
        ("UIDVALIDITY", status.uid_validity.map(u64::from)),
        ("UNSEEN", status.unseen.map(u64::from)),
        ("DELETED", status.deleted.map(u64::from)),
        ("SIZE", status.size),
        ("HIGHESTMODSEQ", status.highest_mod_seq),
    ];
    let mut first = true;
    let mut space = |out: &mut Vec<u8>| {
        if !core::mem::take(&mut first) {
            out.push(b' ');
        }
    };
    for (name, n) in counts {
        if let Some(n) = n {
            space(out);
            out.extend_from_slice(name.as_bytes());
            number(out, n)?;
        }
    }
    for (name, v) in &status.other {
        space(out);
        atom(out, name)?;
        out.push(b' ');
        value(out, v, 1)?;
    }
    out.push(b')');
    Ok(())
}

fn esearch(out: &mut Vec<u8>, e: &Esearch) -> Written {
    out.extend_from_slice(b"ESEARCH");
    if let Some(tag) = &e.tag {
        no_line_break(tag)?;
        require(valid_tag(tag))?;
        out.extend_from_slice(b" (TAG ");
        string(out, tag)?;
        out.push(b')');
    }
    if e.uid {
        out.extend_from_slice(b" UID");
    }
    for (name, n) in [("MIN", e.min), ("MAX", e.max), ("COUNT", e.count)] {
        if let Some(n) = n {
            out.push(b' ');
            out.extend_from_slice(name.as_bytes());
            number(out, u64::from(n))?;
        }
    }
    if let Some(all) = &e.all {
        out.extend_from_slice(b" ALL ");
        set(out, all)?;
    }
    if let Some(n) = e.modseq {
        out.extend_from_slice(b" MODSEQ");
        nonzero(out, n)?;
    }
    for (name, v) in &e.other {
        out.push(b' ');
        atom(out, name)?;
        out.push(b' ');
        value(out, v, 0)?;
    }
    Ok(())
}

fn vanished(out: &mut Vec<u8>, earlier: bool, uids: &[(u32, u32)]) -> Written {
    require(!uids.is_empty())?;
    out.extend_from_slice(if earlier {
        b"VANISHED (EARLIER) "
    } else {
        b"VANISHED "
    });
    for (i, &(a, b)) in uids.iter().enumerate() {
        require(a > 0 && a <= b)?;
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(format!("{a}").as_bytes());
        if a != b {
            out.extend_from_slice(format!(":{b}").as_bytes());
        }
    }
    Ok(())
}
