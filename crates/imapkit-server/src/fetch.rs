//! The data items of `FETCH` (RFC 9051 section 6.4.5): reading what a client asked for, and answering each item.

use imapkit::{FetchItem, Value};
use mxkit_host::Flags;
use mxkit_message::header;

use crate::mail::{self, Section, header_len};
use crate::mailbox::{Entry, flag_names, internal_date};

/// Most items one `FETCH` may name.
const MAX_ITEMS: usize = 64;

/// A body section, as `BODY[...]` or `RFC822` names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SectionItem {
    /// The name the answer carries, such as `BODY[HEADER]<0>` or `RFC822.TEXT`.
    pub(crate) name: String,
    pub(crate) section: Section,
    /// Whether asking leaves `\Seen` alone.
    pub(crate) peek: bool,
    /// The first octet and the most octets wanted.
    pub(crate) partial: Option<(u64, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Item {
    Uid,
    Flags,
    InternalDate,
    Size,
    Envelope,
    Body,
    BodyStructure,
    Section(SectionItem),
}

impl Item {
    /// Whether the answer needs the message itself.
    pub(crate) fn needs_content(&self) -> bool {
        matches!(
            self,
            Self::Envelope | Self::Body | Self::BodyStructure | Self::Section(_)
        )
    }

    /// Whether asking marks the message seen.
    pub(crate) fn marks_seen(&self) -> bool {
        matches!(self, Self::Section(s) if !s.peek)
    }
}

/// `<0.1024>`: the first octet and how many.
fn partial(text: &str) -> Option<(u64, u64)> {
    let inner = text.strip_prefix('<')?.strip_suffix('>')?;
    let (start, len) = inner.split_once('.')?;
    let number = |s: &str| {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u64>().ok())
            .flatten()
            .filter(|&n| i64::try_from(n).is_ok())
    };
    let len = number(len).filter(|&n| n > 0)?;
    Some((number(start)?, len))
}

/// One item of the request. `None` when it is not one this server answers: `BINARY` is not announced.
fn item(atom: &[u8]) -> Option<Vec<Item>> {
    let text = std::str::from_utf8(atom).ok()?;
    let upper = text.to_ascii_uppercase();
    let single = |i| Some(vec![i]);
    match upper.as_str() {
        "UID" => return single(Item::Uid),
        "FLAGS" => return single(Item::Flags),
        "INTERNALDATE" => return single(Item::InternalDate),
        "RFC822.SIZE" => return single(Item::Size),
        "ENVELOPE" => return single(Item::Envelope),
        "BODY" => return single(Item::Body),
        "BODYSTRUCTURE" => return single(Item::BodyStructure),
        "FAST" => return Some(vec![Item::Flags, Item::InternalDate, Item::Size]),
        "ALL" => {
            return Some(vec![
                Item::Flags,
                Item::InternalDate,
                Item::Size,
                Item::Envelope,
            ]);
        }
        "FULL" => {
            return Some(vec![
                Item::Flags,
                Item::InternalDate,
                Item::Size,
                Item::Envelope,
                Item::Body,
            ]);
        }
        "RFC822" | "RFC822.HEADER" | "RFC822.TEXT" => {
            let (part, peek) = match upper.as_str() {
                "RFC822" => (mail::Part::Full, false),
                "RFC822.HEADER" => (mail::Part::Header, true),
                _ => (mail::Part::Text, false),
            };
            return single(Item::Section(SectionItem {
                name: upper,
                section: Section {
                    path: Vec::new(),
                    part,
                },
                peek,
                partial: None,
            }));
        }
        _ => {}
    }
    let (peek, rest) = if let Some(rest) = strip_name(text, "BODY.PEEK[") {
        (true, rest)
    } else {
        (false, strip_name(text, "BODY[")?)
    };
    let close = rest.rfind(']')?;
    let spec = &rest[..close];
    let after = &rest[close + 1..];
    let partial = if after.is_empty() {
        None
    } else {
        Some(partial(after)?)
    };
    let section = mail::parse_section(spec.as_bytes())?;
    let mut name = format!("BODY[{spec}]");
    if let Some((start, _)) = partial {
        name = format!("{name}<{start}>");
    }
    single(Item::Section(SectionItem {
        name,
        section,
        peek,
        partial,
    }))
}

fn strip_name<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// The items named after the message set: an atom, or a list of them.
pub(crate) fn parse_items(value: &Value) -> Option<Vec<Item>> {
    let mut items = Vec::new();
    match value {
        Value::Atom(atom) => items.extend(item(atom)?),
        Value::List(list) => {
            for v in list {
                let Value::Atom(atom) = v else { return None };
                items.extend(item(atom)?);
            }
        }
        _ => return None,
    }
    (!items.is_empty() && items.len() <= MAX_ITEMS).then_some(items)
}

/// Why an item was not answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unsendable {
    /// The text holds NUL, which a literal of this kind may not (RFC 9051 section 9).
    Nul,
    /// The answers of this message have used up what one message may be answered with.
    Limit,
}

/// What stands for an item that is withheld: `NIL`, which the grammar allows for a body section (`nstring`, RFC 9051
/// section 9). The other items of a message have no such form, and are left out.
pub(crate) fn withheld(item: &Item) -> Option<FetchItem> {
    match item {
        Item::Section(s) => Some(named(&s.name, Value::Atom(b"NIL".to_vec()))),
        _ => None,
    }
}

fn number(n: u64) -> Value {
    Value::Atom(n.to_string().into_bytes())
}

fn named(name: &str, value: Value) -> FetchItem {
    FetchItem {
        name: name.as_bytes().to_vec(),
        value,
    }
}

/// The flags as the list a response carries.
pub(crate) fn flags_value(flags: Flags) -> Value {
    Value::List(
        flag_names(flags)
            .into_iter()
            .map(|f| Value::Atom(f.into_bytes()))
            .collect(),
    )
}

fn envelope_of(message: &[u8]) -> Value {
    match header::parse(&message[..header_len(message)], &header::Limits::default()) {
        Ok((header, _)) => mail::envelope(&header),
        Err(_) => Value::List(vec![Value::Atom(b"NIL".to_vec()); 10]),
    }
}

fn structure_of(message: &[u8], extended: bool) -> Value {
    mail::parse(message).map_or_else(
        || mail::plain_structure(message),
        |entity| mail::structure(&entity, extended),
    )
}

/// The answer to one item. `content` is the message, present when [`Item::needs_content`] said it is needed.
/// `budget` is what is left of the octets of body sections that one message may be answered with: a section is
/// taken from it before it is copied, so a client that names the whole message 64 times holds it once and is refused
/// the rest.
///
/// # Errors
///
/// [`Unsendable`].
pub(crate) fn answer(
    item: &Item,
    entry: &Entry,
    flags: Flags,
    content: Option<&[u8]>,
    budget: &mut u64,
) -> Result<FetchItem, Unsendable> {
    let message = content.unwrap_or_default();
    Ok(match item {
        Item::Uid => named("UID", number(u64::from(entry.uid))),
        Item::Flags => named("FLAGS", flags_value(flags)),
        Item::InternalDate => named(
            "INTERNALDATE",
            Value::Quoted(internal_date(entry.arrived).into_bytes()),
        ),
        Item::Size => named("RFC822.SIZE", number(entry.size)),
        Item::Envelope => named("ENVELOPE", envelope_of(message)),
        Item::Body => named("BODY", structure_of(message, false)),
        Item::BodyStructure => named("BODYSTRUCTURE", structure_of(message, true)),
        Item::Section(s) => {
            let text = mail::extract(message, &s.section).unwrap_or_default();
            let mut text: &[u8] = &text;
            if let Some((start, len)) = s.partial {
                let from = usize::try_from(start).map_or(text.len(), |n| n.min(text.len()));
                let to = usize::try_from(len)
                    .map_or(text.len(), |n| from.saturating_add(n).min(text.len()));
                text = &text[from..to];
            }
            if text.contains(&0) {
                return Err(Unsendable::Nul);
            }
            let size = u64::try_from(text.len()).unwrap_or(u64::MAX);
            if size > *budget {
                return Err(Unsendable::Limit);
            }
            *budget -= size;
            let text = text.to_vec();
            named(
                &s.name,
                Value::Literal {
                    data: text,
                    binary: false,
                },
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;
    use std::time::{Duration, SystemTime};

    use mxkit_host::MessageId;

    use super::*;

    fn atom(text: &str) -> Value {
        Value::Atom(text.as_bytes().to_vec())
    }

    fn section(item: &Item) -> &SectionItem {
        match item {
            Item::Section(s) => s,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn items_macros_and_sections_are_read() {
        let items = parse_items(&Value::List(vec![
            atom("uid"),
            atom("FLAGS"),
            atom("BODY.PEEK[HEADER.FIELDS (DATE FROM)]<0.100>"),
            atom("BODY[1.2]"),
            atom("RFC822.SIZE"),
        ]))
        .unwrap();
        assert_eq!(items.len(), 5);
        let s = section(&items[2]);
        assert!(s.peek);
        assert_eq!(s.name, "BODY[HEADER.FIELDS (DATE FROM)]<0>");
        assert_eq!(s.partial, Some((0, 100)));
        assert!(!section(&items[3]).peek);
        assert!(items[3].marks_seen() && !items[2].marks_seen());
        assert_eq!(parse_items(&atom("FAST")).unwrap().len(), 3);
        assert_eq!(parse_items(&atom("FULL")).unwrap().len(), 5);
        let rfc = parse_items(&atom("rfc822.header")).unwrap();
        assert!(section(&rfc[0]).peek);
        assert_eq!(section(&rfc[0]).name, "RFC822.HEADER");
    }

    #[test]
    fn what_is_not_answered_is_refused() {
        for bad in [
            "BINARY[1]",
            "BINARY.PEEK[1]",
            "BINARY.SIZE[1]",
            "BODY[",
            "BODY[MIME]",
            "BODY[]<5>",
            "BODY[]<0.0>",
            "BODY[]<a.1>",
            "NOPE",
            "BODYS",
        ] {
            assert_eq!(parse_items(&atom(bad)), None, "{bad}");
        }
        assert_eq!(parse_items(&Value::List(vec![])), None);
        assert_eq!(parse_items(&Value::List(vec![Value::List(vec![])])), None);
        let many = Value::List(vec![atom("UID"); MAX_ITEMS + 1]);
        assert_eq!(parse_items(&many), None);
    }

    fn entry() -> Entry {
        Entry {
            uid: 4,
            id: MessageId::from_str(&format!("{:016x}-4", 1)).unwrap(),
            size: 42,
            arrived: SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000),
            flags: Flags::SEEN,
        }
    }

    #[test]
    fn items_are_answered() {
        let e = entry();
        let message = b"Subject: s\r\nFrom: a@b.test\r\n\r\nhello\r\n";
        let get = |text: &str| {
            let item = &parse_items(&atom(text)).unwrap()[0];
            answer(item, &e, e.flags, Some(message), &mut 1_000_000).unwrap()
        };
        assert_eq!(get("UID").value, atom("4"));
        assert_eq!(get("RFC822.SIZE").value, atom("42"));
        assert_eq!(get("FLAGS").value, Value::List(vec![atom("\\Seen")]));
        assert_eq!(
            get("INTERNALDATE").value,
            Value::Quoted(b" 9-Sep-2001 01:46:40 +0000".to_vec())
        );
        let body = get("BODY.PEEK[TEXT]<1.3>");
        assert_eq!(body.name, b"BODY[TEXT]<1>");
        assert_eq!(
            body.value,
            Value::Literal {
                data: b"ell".to_vec(),
                binary: false
            }
        );
        // Beyond the end is empty, and a section the message has not is empty too.
        let past = get("BODY[TEXT]<99.5>");
        assert_eq!(
            past.value,
            Value::Literal {
                data: vec![],
                binary: false
            }
        );
        assert_eq!(
            get("BODY[5]").value,
            Value::Literal {
                data: vec![],
                binary: false
            }
        );
        let Value::List(envelope) = get("ENVELOPE").value else {
            panic!()
        };
        assert_eq!(envelope[1], Value::Quoted(b"s".to_vec()));
        let Value::List(structure) = get("BODYSTRUCTURE").value else {
            panic!()
        };
        // text plain, parameters, id, description, encoding, size, lines, then the extension data.
        assert_eq!(structure.len(), 12);
        assert_eq!(structure[6], atom("7"));
        assert_eq!(structure[7], atom("1"));
    }

    #[test]
    fn nul_in_a_section_is_not_sent() {
        let e = entry();
        let item = &parse_items(&atom("BODY.PEEK[]")).unwrap()[0];
        assert_eq!(
            answer(item, &e, e.flags, Some(b"a\0b\r\n"), &mut 1_000_000),
            Err(Unsendable::Nul)
        );
    }

    #[test]
    fn a_message_is_answered_within_its_budget() {
        let e = entry();
        let message = vec![b'x'; 1000];
        let item = &parse_items(&atom("BODY.PEEK[]")).unwrap()[0];
        let mut budget = 1500;
        assert!(answer(item, &e, e.flags, Some(&message), &mut budget).is_ok());
        assert_eq!(budget, 500);
        // The second whole message does not fit, and what is left is not touched.
        assert_eq!(
            answer(item, &e, e.flags, Some(&message), &mut budget),
            Err(Unsendable::Limit)
        );
        assert_eq!(budget, 500);
        let part = &parse_items(&atom("BODY.PEEK[]<0.400>")).unwrap()[0];
        assert!(answer(part, &e, e.flags, Some(&message), &mut budget).is_ok());
        assert_eq!(budget, 100);
    }
}
