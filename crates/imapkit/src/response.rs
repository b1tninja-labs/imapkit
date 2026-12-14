//! Typed server responses (RFC 9051 section 7, and the RFC 3501 responses a rev1 server still sends).

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::Error;
use crate::frame::{Frame, Limits};
use crate::value::{Cursor, Value, number};

/// The condition of a status response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// `OK`.
    Ok,
    /// `NO`: the operation failed.
    No,
    /// `BAD`: the peer says the command was not the protocol.
    Bad,
    /// `PREAUTH`: already authenticated; only as a greeting.
    PreAuth,
    /// `BYE`: the server is closing the connection.
    Bye,
}

impl Status {
    fn parse(word: &[u8]) -> Option<Self> {
        [
            ("OK", Self::Ok),
            ("NO", Self::No),
            ("BAD", Self::Bad),
            ("PREAUTH", Self::PreAuth),
            ("BYE", Self::Bye),
        ]
        .into_iter()
        .find(|(name, _)| word.eq_ignore_ascii_case(name.as_bytes()))
        .map(|(_, s)| s)
    }
}

/// A response code, the bracketed part of a status response (RFC 9051 section 7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Code {
    /// `ALERT`: the text is to be shown to the user.
    Alert,
    /// `BADCHARSET`, with the charsets the server supports.
    BadCharset(Vec<String>),
    /// `CAPABILITY`.
    Capability(Vec<String>),
    /// `PARSE`.
    Parse,
    /// `PERMANENTFLAGS`.
    PermanentFlags(Vec<String>),
    /// `READ-ONLY`.
    ReadOnly,
    /// `READ-WRITE`.
    ReadWrite,
    /// `TRYCREATE`.
    TryCreate,
    /// `UIDNEXT`.
    UidNext(u32),
    /// `UIDVALIDITY`.
    UidValidity(u32),
    /// `UNSEEN` (RFC 3501; deprecated by RFC 9051).
    Unseen(u32),
    /// `APPENDUID`.
    AppendUid {
        /// The destination's UIDVALIDITY.
        validity: u32,
        /// The UID set assigned.
        uids: String,
    },
    /// `COPYUID`.
    CopyUid {
        /// The destination's UIDVALIDITY.
        validity: u32,
        /// The UIDs copied.
        source: String,
        /// The UIDs they became.
        destination: String,
    },
    /// `CLOSED`: what follows belongs to the newly selected mailbox.
    Closed,
    /// `HIGHESTMODSEQ` (RFC 7162 section 3.1.2.1).
    HighestModSeq(u64),
    /// `NOMODSEQ`: the mailbox keeps no mod-sequences.
    NoModSeq,
    /// `MODIFIED`: the set of messages a conditional `STORE` left alone, because they had changed.
    Modified(String),
    /// Any other code, or a known one that did not parse. RFC 9051 section 7.1: a client ignores what it does
    /// not recognize.
    Other {
        /// The code's name, upper-cased.
        name: String,
        /// What followed the name, if anything.
        arguments: Option<String>,
    },
}

/// A status response's condition, code and text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusLine {
    /// The condition.
    pub status: Status,
    /// The response code.
    pub code: Option<Code>,
    /// The human-readable text, which may be empty.
    pub text: String,
}

/// The completion of a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tagged {
    /// The tag of the command that ended.
    pub tag: String,
    /// `OK`, `NO` or `BAD`, with code and text.
    pub line: StatusLine,
}

/// A `LIST` or `LSUB` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxList {
    /// Name attributes such as `\Noselect` or `\Sent`.
    pub attributes: Vec<String>,
    /// The hierarchy delimiter; `None` when the name is flat.
    pub delimiter: Option<u8>,
    /// The name as it is on the wire: modified UTF-7 from a rev1 server.
    pub name: Vec<u8>,
    /// The extended data items, unread (RFC 5258).
    pub extended: Option<Value>,
}

/// A `STATUS` response: what is known of a mailbox that need not be selected.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MailboxStatus {
    /// The name as it is on the wire: modified UTF-7 from a rev1 server.
    pub name: Vec<u8>,
    /// `MESSAGES`.
    pub messages: Option<u32>,
    /// `RECENT` (RFC 3501).
    pub recent: Option<u32>,
    /// `UIDNEXT`.
    pub uid_next: Option<u32>,
    /// `UIDVALIDITY`.
    pub uid_validity: Option<u32>,
    /// `UNSEEN`.
    pub unseen: Option<u32>,
    /// `DELETED`.
    pub deleted: Option<u32>,
    /// `SIZE`, in octets.
    pub size: Option<u64>,
    /// `HIGHESTMODSEQ`; zero for a mailbox that keeps no mod-sequences (RFC 7162 section 3.1.7).
    pub highest_mod_seq: Option<u64>,
    /// Items of extensions.
    pub other: Vec<(String, Value)>,
}

/// One namespace of a `NAMESPACE` response (RFC 2342 section 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Namespace {
    /// The prefix of its mailbox names as it is on the wire, which may be empty.
    pub prefix: Vec<u8>,
    /// Its hierarchy delimiter; `None` when its names are flat.
    pub delimiter: Option<u8>,
    /// Extensions: a name and its values.
    pub extensions: Vec<(Vec<u8>, Vec<Vec<u8>>)>,
}

/// A `NAMESPACE` response. A class the server has none of (`NIL`) is empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Namespaces {
    /// The user's own namespaces.
    pub personal: Vec<Namespace>,
    /// Other users' namespaces.
    pub other_users: Vec<Namespace>,
    /// Shared namespaces.
    pub shared: Vec<Namespace>,
}

/// One field of an `ID` response (RFC 2971): its name and its value, which may be `NIL`.
pub type IdField = (Vec<u8>, Option<Vec<u8>>);

/// The most fields of an `ID` list, and the longest field name and value (RFC 2971 section 3.3).
pub(crate) const ID_FIELDS: usize = 30;
pub(crate) const ID_NAME: usize = 30;
pub(crate) const ID_VALUE: usize = 1024;

/// A special use of a mailbox, named by a `LIST` attribute (RFC 6154 section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecialUse {
    /// `\All`: all messages.
    All,
    /// `\Archive`.
    Archive,
    /// `\Drafts`.
    Drafts,
    /// `\Flagged`: the messages marked as important.
    Flagged,
    /// `\Junk`.
    Junk,
    /// `\Sent`.
    Sent,
    /// `\Trash`.
    Trash,
}

impl SpecialUse {
    fn parse(attribute: &str) -> Option<Self> {
        [
            ("\\All", Self::All),
            ("\\Archive", Self::Archive),
            ("\\Drafts", Self::Drafts),
            ("\\Flagged", Self::Flagged),
            ("\\Junk", Self::Junk),
            ("\\Sent", Self::Sent),
            ("\\Trash", Self::Trash),
        ]
        .into_iter()
        .find(|(name, _)| attribute.eq_ignore_ascii_case(name))
        .map(|(_, special)| special)
    }
}

impl MailboxList {
    /// The special uses among the attributes. A server may give them on any `LIST` (RFC 6154 section 2).
    pub fn special_uses(&self) -> impl Iterator<Item = SpecialUse> + '_ {
        self.attributes.iter().filter_map(|a| SpecialUse::parse(a))
    }
}

/// An `ESEARCH` response (RFC 9051 section 7.3.4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Esearch {
    /// The tag of the search that caused it.
    pub tag: Option<Vec<u8>>,
    /// Whether the numbers are UIDs.
    pub uid: bool,
    /// `MIN`.
    pub min: Option<u32>,
    /// `MAX`.
    pub max: Option<u32>,
    /// `COUNT`.
    pub count: Option<u32>,
    /// `ALL`, as a sequence set.
    pub all: Option<String>,
    /// `MODSEQ`: the highest mod-sequence of the matches (RFC 7162 section 3.1.10).
    pub modseq: Option<u64>,
    /// Return items of extensions.
    pub other: Vec<(String, Value)>,
}

/// One data item of a `FETCH` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchItem {
    /// The name, section and origin included, such as `BODY[HEADER]<0>`.
    pub name: Vec<u8>,
    /// The value as a generic tree.
    pub value: Value,
}

/// An untagged response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    /// `* OK`, `* NO`, `* BAD`, `* PREAUTH` or `* BYE`.
    Status(StatusLine),
    /// `CAPABILITY`.
    Capability(Vec<String>),
    /// `ENABLED`.
    Enabled(Vec<String>),
    /// `FLAGS`.
    Flags(Vec<String>),
    /// `LIST`.
    List(MailboxList),
    /// `LSUB` (RFC 3501).
    Lsub(MailboxList),
    /// `SEARCH` (RFC 3501).
    Search {
        /// Message numbers or UIDs.
        ids: Vec<u32>,
        /// The `MODSEQ` suffix of RFC 7162.
        modseq: Option<u64>,
    },
    /// `ESEARCH`.
    Esearch(Esearch),
    /// `NAMESPACE`.
    Namespace(Namespaces),
    /// `ID` (RFC 2971): the fields, empty for `NIL`. A list that breaks the limits of the RFC is left as
    /// [`Other`](Self::Other).
    Id(Vec<IdField>),
    /// `STATUS`.
    MailboxStatus(MailboxStatus),
    /// The number of messages in the mailbox.
    Exists(u32),
    /// `RECENT` (RFC 3501).
    Recent(u32),
    /// The message with this sequence number was removed.
    Expunge(u32),
    /// `VANISHED` (RFC 7162 section 3.2.10): the messages with these UIDs are gone.
    Vanished {
        /// Whether it answers a `QRESYNC` `SELECT` or a `UID FETCH (VANISHED)` about messages removed earlier,
        /// which were never counted in this session.
        earlier: bool,
        /// Inclusive UID ranges. The server chose them, so a single range may cover billions.
        uids: Vec<(u32, u32)>,
    },
    /// Data about one message.
    Fetch {
        /// The message sequence number.
        sequence: u32,
        /// The data items in the order received.
        items: Vec<FetchItem>,
    },
    /// Anything else, as a generic tree.
    Other {
        /// The response name, upper-cased.
        name: String,
        /// Its values.
        values: Vec<Value>,
    },
}

/// One server response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// A command continuation request, with the text after `+ `.
    Continue(Vec<u8>),
    /// A command ended.
    Tagged(Tagged),
    /// Untagged data.
    Untagged(Data),
}

impl Response {
    /// Read one response framed by [`Framer::responses`](crate::Framer::responses).
    ///
    /// # Errors
    ///
    /// [`Error`] when the frame is not a response or exceeds a limit.
    pub fn parse(frame: &Frame, limits: &Limits) -> Result<Self, Error> {
        let line = frame.line();
        if let Some(rest) = line.strip_prefix(b"+") {
            // A bare `+` is not the grammar, but servers send it.
            let text = match rest {
                [] => rest,
                [b' ', text @ ..] => text,
                _ => return Err(Error::Syntax("continuation without a space")),
            };
            return Ok(Self::Continue(text.to_vec()));
        }
        if let Some(rest) = line.strip_prefix(b"* ") {
            let (word, tail) = split_word(rest);
            if let Some(status) = Status::parse(word) {
                return Ok(Self::Untagged(Data::Status(status_line(status, tail))));
            }
            let mut cursor = Cursor::new(frame, 2, false, limits);
            let data = data(&mut cursor)?;
            cursor.finish()?;
            return Ok(Self::Untagged(data));
        }
        let (tag, rest) = split_word(line);
        if !valid_tag(tag) {
            return Err(Error::Syntax("bad tag"));
        }
        let (word, tail) = split_word(rest);
        match Status::parse(word) {
            Some(status @ (Status::Ok | Status::No | Status::Bad)) => Ok(Self::Tagged(Tagged {
                tag: lossy(tag),
                line: status_line(status, tail),
            })),
            _ => Err(Error::Syntax("expected OK, NO or BAD")),
        }
    }
}

/// `tag = 1*<any ASTRING-CHAR except "+">` (RFC 9051 section 9).
pub(crate) fn valid_tag(tag: &[u8]) -> bool {
    !tag.is_empty()
        && tag
            .iter()
            .all(|&b| b.is_ascii_graphic() && !b"(){%*\"\\+".contains(&b))
}

fn split_word(line: &[u8]) -> (&[u8], &[u8]) {
    let mut parts = line.splitn(2, |&b| b == b' ');
    let word = parts.next().unwrap_or(&[]);
    (word, parts.next().unwrap_or(&[]))
}

pub(crate) fn lossy(text: &[u8]) -> String {
    String::from_utf8_lossy(text).into_owned()
}

fn words(text: &[u8]) -> Vec<String> {
    text.split(|&b| b == b' ')
        .filter(|w| !w.is_empty())
        .map(lossy)
        .collect()
}

fn status_line(status: Status, rest: &[u8]) -> StatusLine {
    let bracketed = rest.strip_prefix(b"[").and_then(|r| {
        let close = r.iter().position(|&b| b == b']')?;
        Some((r.get(..close)?, r.get(close + 1..)?))
    });
    let (code, text) = match bracketed {
        // RFC 9051 makes the text optional; the SP before an empty one is tolerated as missing.
        Some((inside, after)) => (
            Some(code(inside)),
            after.strip_prefix(b" ").unwrap_or(after),
        ),
        None => (None, rest),
    };
    StatusLine {
        status,
        code,
        text: lossy(text),
    }
}

/// The contents of a parenthesized list inside a response code.
fn parenthesized(args: &[u8]) -> Option<&[u8]> {
    args.strip_prefix(b"(")?.strip_suffix(b")")
}

fn code(inside: &[u8]) -> Code {
    let (name, args) = split_word(inside);
    let name = lossy(name).to_ascii_uppercase();
    let nz = || {
        number(args)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n > 0)
    };
    let known = match name.as_str() {
        "ALERT" => Some(Code::Alert),
        "PARSE" => Some(Code::Parse),
        "READ-ONLY" => Some(Code::ReadOnly),
        "READ-WRITE" => Some(Code::ReadWrite),
        "TRYCREATE" => Some(Code::TryCreate),
        "CLOSED" => Some(Code::Closed),
        "HIGHESTMODSEQ" => number(args)
            .filter(|&n| n > 0 && i64::try_from(n).is_ok())
            .map(Code::HighestModSeq),
        "NOMODSEQ" => Some(Code::NoModSeq),
        "MODIFIED" => uid_set(args).ok().map(|_| Code::Modified(lossy(args))),
        "CAPABILITY" => Some(Code::Capability(words(args))),
        "UIDNEXT" => nz().map(Code::UidNext),
        "UIDVALIDITY" => nz().map(Code::UidValidity),
        "UNSEEN" => nz().map(Code::Unseen),
        "BADCHARSET" => Some(Code::BadCharset(
            words(parenthesized(args).unwrap_or(&[]))
                .iter()
                .map(|w| w.trim_matches('"').into())
                .collect(),
        )),
        "PERMANENTFLAGS" => parenthesized(args).map(|list| Code::PermanentFlags(words(list))),
        "APPENDUID" => uid_code(args, 1).and_then(|(validity, mut sets)| {
            Some(Code::AppendUid {
                validity,
                uids: sets.pop()?,
            })
        }),
        "COPYUID" => uid_code(args, 2).and_then(|(validity, mut sets)| {
            let destination = sets.pop()?;
            Some(Code::CopyUid {
                validity,
                source: sets.pop()?,
                destination,
            })
        }),
        _ => None,
    };
    known.unwrap_or_else(|| Code::Other {
        arguments: (!args.is_empty()).then(|| lossy(args)),
        name,
    })
}

/// The ranges of a set of numbers, which holds no `*`.
pub(crate) fn uid_set(set: &[u8]) -> Result<Vec<(u32, u32)>, Error> {
    let id = |text: &[u8]| {
        number(text)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n > 0)
            .ok_or(Error::Syntax("bad set of numbers"))
    };
    set.split(|&b| b == b',')
        .map(|element| {
            let mut ends = element.splitn(2, |&b| b == b':');
            let a = id(ends.next().unwrap_or(&[]))?;
            let b = ends.next().map_or(Ok(a), id)?;
            Ok((a.min(b), a.max(b)))
        })
        .collect()
}

/// A UIDVALIDITY followed by exactly `sets` UID sets.
fn uid_code(args: &[u8], sets: usize) -> Option<(u32, Vec<String>)> {
    let parts = words(args);
    let (validity, rest) = parts.split_first()?;
    let validity = validity.parse().ok().filter(|&n| n > 0)?;
    let is_set = |s: &String| {
        s.bytes()
            .all(|b| b.is_ascii_digit() || b == b':' || b == b',')
    };
    (rest.len() == sets && rest.iter().all(is_set)).then(|| (validity, rest.to_vec()))
}

fn num32(a: &[u8]) -> Result<u32, Error> {
    number(a)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(Error::Syntax("expected a number"))
}

fn atoms(values: Vec<Value>) -> Result<Vec<String>, Error> {
    values
        .into_iter()
        .map(|v| match v {
            Value::Atom(a) => Ok(lossy(&a)),
            _ => Err(Error::Syntax("expected an atom")),
        })
        .collect()
}

fn list_of(value: Value) -> Result<Vec<Value>, Error> {
    match value {
        Value::List(l) => Ok(l),
        _ => Err(Error::Syntax("expected a list")),
    }
}

fn next_value(c: &mut Cursor<'_>) -> Result<Value, Error> {
    c.separator()?;
    c.value()
}

fn data(c: &mut Cursor<'_>) -> Result<Data, Error> {
    let first = c.atom()?;
    if first.iter().all(u8::is_ascii_digit) {
        let n = num32(first)?;
        c.separator()?;
        let word = c.atom()?.to_ascii_uppercase();
        return match word.as_slice() {
            b"EXISTS" => Ok(Data::Exists(n)),
            b"RECENT" => Ok(Data::Recent(n)),
            b"EXPUNGE" if n > 0 => Ok(Data::Expunge(n)),
            b"FETCH" if n > 0 => fetch(c, n),
            _ => Err(Error::Syntax("unknown numbered response")),
        };
    }
    let name = lossy(first).to_ascii_uppercase();
    Ok(match name.as_str() {
        "CAPABILITY" => Data::Capability(atoms(c.rest()?)?),
        "ENABLED" => Data::Enabled(atoms(c.rest()?)?),
        "FLAGS" => Data::Flags(atoms(list_of(next_value(c)?)?)?),
        "LIST" => Data::List(mailbox_list(c)?),
        "LSUB" => Data::Lsub(mailbox_list(c)?),
        "SEARCH" => search(c)?,
        "ESEARCH" => Data::Esearch(esearch(c)?),
        "NAMESPACE" => Data::Namespace(namespaces(c)?),
        "VANISHED" => vanished(c)?,
        "ID" => id(c)?,
        "STATUS" => Data::MailboxStatus(mailbox_status(c)?),
        _ => Data::Other {
            values: c.rest()?,
            name,
        },
    })
}

fn fetch(c: &mut Cursor<'_>, sequence: u32) -> Result<Data, Error> {
    c.sections = true;
    let mut parts = list_of(next_value(c)?)?.into_iter();
    let mut items = Vec::new();
    while let Some(name) = parts.next() {
        let Value::Atom(name) = name else {
            return Err(Error::Syntax("expected a FETCH item name"));
        };
        let value = parts
            .next()
            .ok_or(Error::Syntax("FETCH item without a value"))?;
        items.push(FetchItem { name, value });
    }
    Ok(Data::Fetch { sequence, items })
}

fn vanished(c: &mut Cursor<'_>) -> Result<Data, Error> {
    let mut value = next_value(c)?;
    let mut earlier = false;
    if let Value::List(tag) = &value {
        if !matches!(tag.as_slice(), [Value::Atom(a)] if a.eq_ignore_ascii_case(b"EARLIER")) {
            return Err(Error::Syntax("bad VANISHED tag"));
        }
        earlier = true;
        value = next_value(c)?;
    }
    let Value::Atom(set) = value else {
        return Err(Error::Syntax("expected a UID set"));
    };
    Ok(Data::Vanished {
        earlier,
        uids: uid_set(&set)?,
    })
}

/// Nothing may depend on what an `ID` response says (RFC 2971 section 3), so one that does not fit its grammar
/// and limits is kept as a tree and not refused.
fn id(c: &mut Cursor<'_>) -> Result<Data, Error> {
    let values = c.rest()?;
    let fields = match values.as_slice() {
        [v] if v.is_nil() => Some(Vec::new()),
        [Value::List(list)] => id_fields(list),
        _ => None,
    };
    Ok(fields.map_or_else(
        || Data::Other {
            name: "ID".into(),
            values,
        },
        Data::Id,
    ))
}

fn id_fields(list: &[Value]) -> Option<Vec<IdField>> {
    if list.len() % 2 != 0 || list.len() > 2 * ID_FIELDS {
        return None;
    }
    let mut fields: Vec<IdField> = Vec::new();
    for pair in list.chunks_exact(2) {
        let [name, value] = pair else {
            return None;
        };
        let (Value::Quoted(name) | Value::Literal { data: name, .. }) = name else {
            return None;
        };
        let value = value.as_nstring()?;
        fields.push((name.clone(), value.map(<[u8]>::to_vec)));
    }
    within_id_limits(&fields).then_some(fields)
}

/// At most 30 fields, each name at most 30 octets and given once, each value at most 1024.
pub(crate) fn within_id_limits(fields: &[IdField]) -> bool {
    fields.len() <= ID_FIELDS
        && fields.iter().enumerate().all(|(i, (name, value))| {
            name.len() <= ID_NAME
                && value.as_ref().is_none_or(|v| v.len() <= ID_VALUE)
                && !fields
                    .iter()
                    .take(i)
                    .any(|(n, _)| n.eq_ignore_ascii_case(name))
        })
}

/// A quoted hierarchy delimiter or `NIL`.
fn hierarchy_delimiter(value: &Value) -> Result<Option<u8>, Error> {
    match value {
        Value::Quoted(d) if d.len() == 1 => Ok(d.first().copied()),
        v if v.is_nil() => Ok(None),
        _ => Err(Error::Syntax("bad hierarchy delimiter")),
    }
}

/// A `string`: quoted or a literal.
fn string(value: Value) -> Result<Vec<u8>, Error> {
    match value {
        Value::Quoted(s) | Value::Literal { data: s, .. } => Ok(s),
        _ => Err(Error::Syntax("expected a string")),
    }
}

fn namespaces(c: &mut Cursor<'_>) -> Result<Namespaces, Error> {
    Ok(Namespaces {
        personal: namespace_class(next_value(c)?)?,
        other_users: namespace_class(next_value(c)?)?,
        shared: namespace_class(next_value(c)?)?,
    })
}

/// `nil / "(" 1*namespace-descr ")"` (RFC 9051 section 9).
fn namespace_class(value: Value) -> Result<Vec<Namespace>, Error> {
    if value.is_nil() {
        return Ok(Vec::new());
    }
    let descriptions = list_of(value)?;
    if descriptions.is_empty() {
        return Err(Error::Syntax("an empty namespace list"));
    }
    descriptions.into_iter().map(namespace).collect()
}

fn namespace(value: Value) -> Result<Namespace, Error> {
    let short = Error::Syntax("a namespace needs a prefix and a delimiter");
    let mut parts = list_of(value)?.into_iter();
    let prefix = string(parts.next().ok_or(short)?)?;
    let delimiter = hierarchy_delimiter(&parts.next().ok_or(short)?)?;
    let mut extensions = Vec::new();
    while let Some(name) = parts.next() {
        let name = string(name)?;
        let values = parts
            .next()
            .ok_or(Error::Syntax("namespace extension without values"))?;
        let values: Vec<_> = list_of(values)?
            .into_iter()
            .map(string)
            .collect::<Result<_, _>>()?;
        extensions.push((name, values));
    }
    Ok(Namespace {
        prefix,
        delimiter,
        extensions,
    })
}

fn mailbox_list(c: &mut Cursor<'_>) -> Result<MailboxList, Error> {
    let attributes = atoms(list_of(next_value(c)?)?)?;
    let delimiter = hierarchy_delimiter(&next_value(c)?)?;
    let name = next_value(c)?
        .as_astring()
        .ok_or(Error::Syntax("expected a mailbox name"))?
        .to_vec();
    let extended = if c.more()? { Some(c.value()?) } else { None };
    Ok(MailboxList {
        attributes,
        delimiter,
        name,
        extended,
    })
}

fn mailbox_status(c: &mut Cursor<'_>) -> Result<MailboxStatus, Error> {
    let mut out = MailboxStatus {
        name: next_value(c)?
            .as_astring()
            .ok_or(Error::Syntax("expected a mailbox name"))?
            .to_vec(),
        ..MailboxStatus::default()
    };
    let mut items = list_of(next_value(c)?)?.into_iter();
    while let Some(key) = items.next() {
        let Value::Atom(key) = key else {
            return Err(Error::Syntax("expected a status item"));
        };
        let key = lossy(&key).to_ascii_uppercase();
        let value = items
            .next()
            .ok_or(Error::Syntax("status item without a value"))?;
        let number = || value.as_number().ok_or(Error::Syntax("expected a number"));
        let number32 =
            || u32::try_from(number()?).map_err(|_| Error::Syntax("status number out of range"));
        match key.as_str() {
            "MESSAGES" => out.messages = Some(number32()?),
            "RECENT" => out.recent = Some(number32()?),
            "UIDNEXT" => out.uid_next = Some(number32()?),
            "UIDVALIDITY" => out.uid_validity = Some(number32()?),
            "UNSEEN" => out.unseen = Some(number32()?),
            "DELETED" => out.deleted = Some(number32()?),
            "SIZE" => out.size = Some(number()?),
            "HIGHESTMODSEQ" => out.highest_mod_seq = Some(number()?),
            _ => out.other.push((key, value)),
        }
    }
    Ok(out)
}

fn search(c: &mut Cursor<'_>) -> Result<Data, Error> {
    let mut ids = Vec::new();
    let mut modseq = None;
    // Read atom by atom: a large result is one long line, bounded by the line limit, and needs no tree.
    while c.more()? {
        if let Ok(a) = c.atom() {
            ids.push(num32(a)?);
        } else {
            let tail = list_of(c.value()?)?;
            match tail.as_slice() {
                [Value::Atom(k), n] if k.eq_ignore_ascii_case(b"MODSEQ") => {
                    modseq = n.as_number();
                }
                _ => return Err(Error::Syntax("bad SEARCH suffix")),
            }
        }
    }
    Ok(Data::Search { ids, modseq })
}

fn esearch(c: &mut Cursor<'_>) -> Result<Esearch, Error> {
    let mut out = Esearch::default();
    let mut more = c.more()?;
    // Nothing but the correlator is a list here, and every return item name is an atom.
    let mut key = None;
    if more {
        match c.value()? {
            Value::List(correlator) => {
                match correlator.as_slice() {
                    [Value::Atom(k), tag] if k.eq_ignore_ascii_case(b"TAG") => {
                        out.tag = tag.as_astring().map(<[u8]>::to_vec);
                    }
                    _ => return Err(Error::Syntax("bad search correlator")),
                }
                more = c.more()?;
            }
            first => key = Some(first),
        }
    }
    while more {
        let item = match key.take() {
            Some(first) => first,
            None => c.value()?,
        };
        let Value::Atom(name) = item else {
            return Err(Error::Syntax("expected a search return item"));
        };
        let name = lossy(&name).to_ascii_uppercase();
        if name == "UID" {
            out.uid = true;
            more = c.more()?;
            continue;
        }
        if !c.more()? {
            return Err(Error::Syntax("search return item without a value"));
        }
        if name == "ALL" {
            // A `sequence-set` is never a string. Refusing one here, before it is copied, leaves the set bounded
            // by the line limit.
            out.all = Some(lossy(c.atom()?));
            more = c.more()?;
            continue;
        }
        let value = c.value()?;
        more = c.more()?;
        let count = || {
            value
                .as_number()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or(Error::Syntax("expected a number"))
        };
        match name.as_str() {
            "MIN" => out.min = Some(count()?),
            "MAX" => out.max = Some(count()?),
            "COUNT" => out.count = Some(count()?),
            "MODSEQ" => {
                out.modseq = Some(
                    value
                        .as_number()
                        .ok_or(Error::Syntax("expected a number"))?,
                );
            }
            _ => out.other.push((name, value)),
        }
    }
    Ok(out)
}
