//! Typed message attributes: what the items of a `FETCH` response mean (RFC 9051 section 7.5.2).
//!
//! A [`FetchItem`] holds the generic tree as received. [`FetchItem::data`] reads it on demand, so that one
//! message with a broken envelope is an error for that item and not for the session.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::{Error, Oversize};
use crate::response::{FetchItem, lossy};
use crate::value::{Value, number};

/// The deepest nesting of body parts that is read.
const MAX_DEPTH: usize = 64;

/// The octets of a body section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content<'a> {
    /// `NIL`: there is no such section.
    Nil,
    /// The octets.
    Octets(&'a [u8]),
    /// This many octets, already delivered in pieces.
    Streamed(u64),
}

/// One mailbox of an address list. A member the server sent as `NIL` is `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    /// The display name, still encoded as in the message header.
    pub name: Option<Vec<u8>>,
    /// The source route, which is obsolete.
    pub route: Option<Vec<u8>>,
    /// The local part.
    pub mailbox: Option<Vec<u8>>,
    /// The domain.
    pub host: Option<Vec<u8>>,
}

/// An entry of an address list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressEntry {
    /// One mailbox.
    Mailbox(Address),
    /// A group, which may be empty.
    Group {
        /// The group's name.
        name: Vec<u8>,
        /// Its mailboxes.
        members: Vec<Address>,
    },
}

/// The envelope of a message: its header as the server parsed it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Envelope {
    /// The `Date` field.
    pub date: Option<Vec<u8>>,
    /// The `Subject` field.
    pub subject: Option<Vec<u8>>,
    /// The `From` field.
    pub from: Vec<AddressEntry>,
    /// The `Sender` field.
    pub sender: Vec<AddressEntry>,
    /// The `Reply-To` field.
    pub reply_to: Vec<AddressEntry>,
    /// The `To` field.
    pub to: Vec<AddressEntry>,
    /// The `Cc` field.
    pub cc: Vec<AddressEntry>,
    /// The `Bcc` field.
    pub bcc: Vec<AddressEntry>,
    /// The `In-Reply-To` field.
    pub in_reply_to: Option<Vec<u8>>,
    /// The `Message-ID` field.
    pub message_id: Option<Vec<u8>>,
}

/// The attribute and value pairs of a content type or disposition, in the order received.
pub type Parameters = Vec<(String, Vec<u8>)>;

/// A content disposition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disposition {
    /// The disposition type, such as `attachment`.
    pub kind: String,
    /// Its parameters.
    pub parameters: Parameters,
}

/// The extension data of a `BODYSTRUCTURE`, which `BODY` does not carry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extensions {
    /// The disposition.
    pub disposition: Option<Disposition>,
    /// The body language tags.
    pub language: Vec<Vec<u8>>,
    /// The body content URI.
    pub location: Option<Vec<u8>>,
    /// Data that no revision of the protocol has defined yet, as a generic tree.
    pub unknown: Vec<Value>,
}

/// What is particular to the media type of a body part that is not multipart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartKind {
    /// Nothing more.
    Basic,
    /// `text/*`.
    Text {
        /// The size in lines, as transfer encoded.
        lines: u64,
    },
    /// `message/rfc822` or `message/global`.
    Message {
        /// The envelope of the enclosed message.
        envelope: Box<Envelope>,
        /// Its structure.
        body: Box<BodyStructure>,
        /// The size in lines.
        lines: u64,
    },
}

/// A body part that is not multipart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinglePart {
    /// The media type as sent, such as `TEXT`.
    pub media_type: String,
    /// The subtype as sent.
    pub subtype: String,
    /// The content type parameters.
    pub parameters: Parameters,
    /// The `Content-ID`.
    pub id: Option<Vec<u8>>,
    /// The `Content-Description`.
    pub description: Option<Vec<u8>>,
    /// The content transfer encoding; `7BIT` when the server sent `NIL`.
    pub encoding: String,
    /// The size in octets, as transfer encoded.
    pub size: u64,
    /// What the media type adds.
    pub kind: PartKind,
    /// The body MD5.
    pub md5: Option<Vec<u8>>,
    /// The extension data.
    pub extensions: Extensions,
}

/// A multipart body part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Multipart {
    /// The parts, numbered from 1 in section specifications.
    pub parts: Vec<BodyStructure>,
    /// The multipart subtype.
    pub subtype: String,
    /// The content type parameters.
    pub parameters: Parameters,
    /// The extension data.
    pub extensions: Extensions,
}

/// The MIME structure of a message or of one of its parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyStructure {
    /// A part with content of its own.
    Single(Box<SinglePart>),
    /// A part that holds parts.
    Multipart(Box<Multipart>),
}

/// One `FETCH` item, typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageData<'a> {
    /// `FLAGS`.
    Flags(Vec<String>),
    /// `INTERNALDATE`, as sent.
    InternalDate(&'a [u8]),
    /// `RFC822.SIZE`.
    Size(u64),
    /// `UID`.
    Uid(u32),
    /// `MODSEQ` (RFC 7162 section 3.1.4.2).
    ModSeq(u64),
    /// `ENVELOPE`.
    Envelope(Box<Envelope>),
    /// `BODY`: the structure without extension data.
    Body(BodyStructure),
    /// `BODYSTRUCTURE`.
    BodyStructure(BodyStructure),
    /// `BODY[section]<origin>`.
    Section {
        /// What was between the brackets; empty for the whole message.
        section: &'a [u8],
        /// Where a partial fetch starts.
        origin: Option<u64>,
        /// The octets.
        content: Content<'a>,
    },
    /// `BINARY[part]<origin>`: a section with its transfer encoding removed.
    Binary {
        /// The part number; empty for the whole message.
        part: Vec<u32>,
        /// Where a partial fetch starts.
        origin: Option<u64>,
        /// The octets.
        content: Content<'a>,
        /// Whether it came as a `~{n}` literal, which may hold NUL.
        literal8: bool,
    },
    /// `BINARY.SIZE[part]`.
    BinarySize {
        /// The part number.
        part: Vec<u32>,
        /// The decoded size in octets.
        size: u64,
    },
    /// An item this crate does not type; its tree is in [`FetchItem::value`].
    Other,
}

impl FetchItem {
    /// The item's value by what its name says it is.
    ///
    /// # Errors
    ///
    /// [`Error`] when the value does not have the shape the name calls for, or body parts nest too deeply.
    pub fn data(&self) -> Result<MessageData<'_>, Error> {
        let name = self.name.as_slice();
        let open = name.iter().position(|&b| b == b'[');
        let word = name
            .get(..open.unwrap_or(name.len()))
            .unwrap_or(name)
            .to_ascii_uppercase();
        let value = &self.value;
        if let Some(open) = open {
            let (section, origin) = bracketed(name.get(open + 1..).unwrap_or(&[]))?;
            return Ok(match word.as_slice() {
                b"BODY" => MessageData::Section {
                    section,
                    origin,
                    content: content(value)?,
                },
                b"BINARY" => MessageData::Binary {
                    part: part_number(section)?,
                    origin,
                    content: content(value)?,
                    literal8: matches!(
                        value,
                        Value::Literal { binary: true, .. } | Value::Streamed { binary: true, .. }
                    ),
                },
                b"BINARY.SIZE" if origin.is_none() => MessageData::BinarySize {
                    part: part_number(section)?,
                    size: num(value)?,
                },
                _ => MessageData::Other,
            });
        }
        Ok(match word.as_slice() {
            b"FLAGS" => MessageData::Flags(
                list(value)?
                    .iter()
                    .map(|v| match v {
                        Value::Atom(a) => Ok(lossy(a)),
                        _ => Err(Error::Syntax("expected a flag")),
                    })
                    .collect::<Result<_, _>>()?,
            ),
            b"INTERNALDATE" => {
                MessageData::InternalDate(string(value)?.ok_or(Error::Syntax("expected a date"))?)
            }
            b"RFC822.SIZE" => MessageData::Size(num(value)?),
            b"MODSEQ" => match list(value)? {
                [n] => MessageData::ModSeq(num(n)?),
                _ => return Err(Error::Syntax("expected one mod-sequence")),
            },
            b"UID" => MessageData::Uid(
                u32::try_from(num(value)?)
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or(Error::Syntax("expected a UID"))?,
            ),
            b"ENVELOPE" => MessageData::Envelope(Box::new(envelope(value)?)),
            b"BODY" => MessageData::Body(body(value, 0)?),
            b"BODYSTRUCTURE" => MessageData::BodyStructure(body(value, 0)?),
            _ => MessageData::Other,
        })
    }
}

/// Split `section]<origin>`, what follows the `[` of an item name.
fn bracketed(rest: &[u8]) -> Result<(&[u8], Option<u64>), Error> {
    let bad = Error::Syntax("bad section in a FETCH item name");
    let close = rest.iter().rposition(|&b| b == b']').ok_or(bad)?;
    let (section, tail) = rest.split_at(close);
    let origin = match tail.get(1..).unwrap_or(&[]) {
        [] => None,
        [b'<', digits @ .., b'>'] => Some(number(digits).ok_or(bad)?),
        _ => return Err(bad),
    };
    Ok((section, origin))
}

/// `section-part = nz-number *("." nz-number)`, or nothing.
fn part_number(section: &[u8]) -> Result<Vec<u32>, Error> {
    if section.is_empty() {
        return Ok(Vec::new());
    }
    section
        .split(|&b| b == b'.')
        .map(|n| {
            number(n)
                .and_then(|n| u32::try_from(n).ok())
                .filter(|&n| n > 0)
                .ok_or(Error::Syntax("bad part number"))
        })
        .collect()
}

fn content(value: &Value) -> Result<Content<'_>, Error> {
    if let &Value::Streamed { len, .. } = value {
        return Ok(Content::Streamed(len));
    }
    Ok(string(value)?.map_or(Content::Nil, Content::Octets))
}

fn string(value: &Value) -> Result<Option<&[u8]>, Error> {
    value
        .as_nstring()
        .ok_or(Error::Syntax("expected a string or NIL"))
}

fn owned(value: &Value) -> Result<Option<Vec<u8>>, Error> {
    Ok(string(value)?.map(<[u8]>::to_vec))
}

fn text(value: &Value) -> Result<String, Error> {
    string(value)?
        .map(lossy)
        .ok_or(Error::Syntax("expected a string"))
}

fn num(value: &Value) -> Result<u64, Error> {
    value.as_number().ok_or(Error::Syntax("expected a number"))
}

fn list(value: &Value) -> Result<&[Value], Error> {
    value.as_list().ok_or(Error::Syntax("expected a list"))
}

/// A list, or `NIL` for none.
fn nlist(value: &Value) -> Result<&[Value], Error> {
    if value.is_nil() { Ok(&[]) } else { list(value) }
}

fn envelope(value: &Value) -> Result<Envelope, Error> {
    let [
        date,
        subject,
        from,
        sender,
        reply_to,
        to,
        cc,
        bcc,
        in_reply_to,
        message_id,
    ] = list(value)?
    else {
        return Err(Error::Syntax("an envelope has ten members"));
    };
    Ok(Envelope {
        date: owned(date)?,
        subject: owned(subject)?,
        from: addresses(from)?,
        sender: addresses(sender)?,
        reply_to: addresses(reply_to)?,
        to: addresses(to)?,
        cc: addresses(cc)?,
        bcc: addresses(bcc)?,
        in_reply_to: owned(in_reply_to)?,
        message_id: owned(message_id)?,
    })
}

/// An address list. A `NIL` host marks group syntax: with a mailbox name it starts a group of that name, and
/// without one it ends the group. A group left open ends with the list, and a stray end marker is skipped.
fn addresses(value: &Value) -> Result<Vec<AddressEntry>, Error> {
    let mut out = Vec::new();
    let mut group: Option<(Vec<u8>, Vec<Address>)> = None;
    let close = |group: &mut Option<(Vec<u8>, Vec<Address>)>, out: &mut Vec<AddressEntry>| {
        if let Some((name, members)) = group.take() {
            out.push(AddressEntry::Group { name, members });
        }
    };
    for entry in nlist(value)? {
        let [name, route, mailbox, host] = list(entry)? else {
            return Err(Error::Syntax("an address has four members"));
        };
        let address = Address {
            name: owned(name)?,
            route: owned(route)?,
            mailbox: owned(mailbox)?,
            host: owned(host)?,
        };
        match (address.host.is_some(), &address.mailbox) {
            (false, Some(name)) => {
                close(&mut group, &mut out);
                group = Some((name.clone(), Vec::new()));
            }
            (false, None) => close(&mut group, &mut out),
            (true, _) => match &mut group {
                Some((_, members)) => members.push(address),
                None => out.push(AddressEntry::Mailbox(address)),
            },
        }
    }
    close(&mut group, &mut out);
    Ok(out)
}

fn parameters(value: &Value) -> Result<Parameters, Error> {
    let pairs = nlist(value)?;
    if pairs.len() % 2 != 0 {
        return Err(Error::Syntax("a parameter without a value"));
    }
    pairs
        .chunks_exact(2)
        .map(|pair| match pair {
            [name, value] => Ok((text(name)?, owned(value)?.unwrap_or_default())),
            _ => Err(Error::Syntax("a parameter without a value")),
        })
        .collect()
}

fn disposition(value: &Value) -> Result<Option<Disposition>, Error> {
    if value.is_nil() {
        return Ok(None);
    }
    let [kind, params] = list(value)? else {
        return Err(Error::Syntax("bad disposition"));
    };
    Ok(Some(Disposition {
        kind: text(kind)?,
        parameters: parameters(params)?,
    }))
}

/// `body-fld-dsp [SP body-fld-lang [SP body-fld-loc *(SP body-extension)]]`, each optional after the one before.
fn extensions(rest: &[Value]) -> Result<Extensions, Error> {
    let mut rest = rest.iter();
    let mut out = Extensions::default();
    if let Some(v) = rest.next() {
        out.disposition = disposition(v)?;
    }
    if let Some(v) = rest.next() {
        out.language = match v {
            Value::List(tags) => tags
                .iter()
                .map(|t| owned(t).map(Option::unwrap_or_default))
                .collect::<Result<_, _>>()?,
            v => owned(v)?.into_iter().collect(),
        };
    }
    if let Some(v) = rest.next() {
        out.location = owned(v)?;
    }
    out.unknown = rest.cloned().collect();
    Ok(out)
}

fn body(value: &Value, depth: usize) -> Result<BodyStructure, Error> {
    if depth >= MAX_DEPTH {
        return Err(Error::TooLarge(Oversize::Depth));
    }
    let fields = list(value)?;
    if matches!(fields.first(), Some(Value::List(_))) {
        multipart(fields, depth)
    } else {
        single(fields, depth)
    }
}

fn multipart(fields: &[Value], depth: usize) -> Result<BodyStructure, Error> {
    let count = fields
        .iter()
        .take_while(|v| matches!(v, Value::List(_)))
        .count();
    let (parts, rest) = fields.split_at(count);
    let [subtype, rest @ ..] = rest else {
        return Err(Error::Syntax("multipart without a subtype"));
    };
    let parts = parts
        .iter()
        .map(|p| body(p, depth + 1))
        .collect::<Result<_, _>>()?;
    let (params, rest) = match rest {
        [params, rest @ ..] => (parameters(params)?, rest),
        [] => (Vec::new(), rest),
    };
    Ok(BodyStructure::Multipart(Box::new(Multipart {
        parts,
        subtype: text(subtype)?,
        parameters: params,
        extensions: extensions(rest)?,
    })))
}

fn single(fields: &[Value], depth: usize) -> Result<BodyStructure, Error> {
    let [
        media_type,
        subtype,
        params,
        id,
        description,
        encoding,
        size,
        rest @ ..,
    ] = fields
    else {
        return Err(Error::Syntax("a body part has too few members"));
    };
    let media_type = text(media_type)?;
    let subtype = text(subtype)?;
    let is =
        |t: &str, s: &str| media_type.eq_ignore_ascii_case(t) && subtype.eq_ignore_ascii_case(s);
    let (kind, rest) = if (is("message", "rfc822") || is("message", "global"))
        && matches!(rest.first(), Some(Value::List(_)))
    {
        let [env, inner, lines, rest @ ..] = rest else {
            return Err(Error::Syntax("a message part lacks its body or lines"));
        };
        let kind = PartKind::Message {
            envelope: Box::new(envelope(env)?),
            body: Box::new(body(inner, depth + 1)?),
            lines: num(lines)?,
        };
        (kind, rest)
    } else if media_type.eq_ignore_ascii_case("text") {
        let [lines, rest @ ..] = rest else {
            return Err(Error::Syntax("a text part lacks its lines"));
        };
        (PartKind::Text { lines: num(lines)? }, rest)
    } else {
        (PartKind::Basic, rest)
    };
    let (md5, rest) = match rest {
        [md5, rest @ ..] => (owned(md5)?, rest),
        [] => (None, rest),
    };
    Ok(BodyStructure::Single(Box::new(SinglePart {
        media_type,
        subtype,
        parameters: parameters(params)?,
        id: owned(id)?,
        description: owned(description)?,
        encoding: string(encoding)?.map_or_else(|| "7BIT".into(), lossy),
        size: num(size)?,
        kind,
        md5,
        extensions: extensions(rest)?,
    })))
}
