//! What a stored message answers: sections, `ENVELOPE` and `BODYSTRUCTURE`, from the message held in memory.
//!
//! The content is whatever a stranger sent. Every parse here is bounded by `mxkit-message`'s limits, and one that
//! fails is answered as a plain message rather than refused.

use std::borrow::Cow;
use std::io::{self, Read};

use imapkit::Value;
use mxkit_message::address::{self, Address, Mailbox};
use mxkit_message::charset::Charset;
use mxkit_message::encoded_word;
use mxkit_message::header::{Field, Header};
use mxkit_message::mime::{Disposition, DispositionType, Parameters};
use mxkit_message::multipart::{Entity, EntityLimits};
use mxkit_message::structured::ListLimits;

/// Read a message into memory. `None` when it is longer than `max`. `size` is what the store says the message
/// holds, so that the buffer is made once and does not double its way there.
pub(crate) fn read_all(reader: impl Read, max: u64, size: u64) -> io::Result<Option<Vec<u8>>> {
    let mut data =
        Vec::with_capacity(usize::try_from(size.min(max).saturating_add(1)).unwrap_or(0));
    reader.take(max.saturating_add(1)).read_to_end(&mut data)?;
    Ok((data.len() as u64 <= max).then_some(data))
}

/// The length of the header section with its blank line, or all of the message when it has no blank line.
pub(crate) fn header_len(message: &[u8]) -> usize {
    if message.starts_with(b"\r\n") {
        return 2;
    }
    message
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(message.len(), |at| at + 4)
}

pub(crate) fn parse(message: &[u8]) -> Option<Entity<'_>> {
    Entity::parse_with_messages(message, &EntityLimits::default()).ok()
}

// ---- sections -------------------------------------------------------------------------------------------------

/// Which text of a part a section asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Part {
    /// The part, or with no part number the whole message.
    Full,
    Header,
    HeaderFields(Vec<Vec<u8>>),
    HeaderFieldsNot(Vec<Vec<u8>>),
    Text,
    Mime,
}

/// What is between the brackets of `BODY[...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Section {
    pub(crate) path: Vec<u32>,
    pub(crate) part: Part,
}

/// Read `1.2.HEADER.FIELDS (DATE FROM)` (RFC 9051 section 6.4.5.1). `None` when it is not a section.
pub(crate) fn parse_section(spec: &[u8]) -> Option<Section> {
    let spec = std::str::from_utf8(spec).ok()?;
    let (head, names) = match spec.find('(') {
        Some(open) => {
            let rest = spec[open + 1..].strip_suffix(')')?;
            let names: Vec<Vec<u8>> = rest
                .split_ascii_whitespace()
                .map(|n| n.trim_matches('"').as_bytes().to_vec())
                .collect();
            if names.is_empty() {
                return None;
            }
            (spec[..open].trim_end(), Some(names))
        }
        None => (spec, None),
    };
    let mut path = Vec::new();
    let mut words = Vec::new();
    for token in head.split('.').filter(|_| !head.is_empty()) {
        if words.is_empty() && token.bytes().all(|b| b.is_ascii_digit()) && !token.is_empty() {
            let n: u32 = token.parse().ok().filter(|&n| n > 0)?;
            path.push(n);
        } else {
            words.push(token.to_ascii_uppercase());
        }
    }
    let part = match (words.join(".").as_str(), names) {
        ("", None) => Part::Full,
        ("HEADER", None) => Part::Header,
        ("TEXT", None) => Part::Text,
        ("MIME", None) if !path.is_empty() => Part::Mime,
        ("HEADER.FIELDS", Some(names)) => Part::HeaderFields(names),
        ("HEADER.FIELDS.NOT", Some(names)) => Part::HeaderFieldsNot(names),
        _ => return None,
    };
    if path.len() > 32 {
        return None;
    }
    Some(Section { path, part })
}

fn is_message(entity: &Entity<'_>) -> bool {
    entity.content_type.main == "message"
        && matches!(entity.content_type.sub.as_str(), "rfc822" | "global")
}

fn is_multipart(entity: &Entity<'_>) -> bool {
    entity.content_type.main == "multipart"
}

/// The part a path names (RFC 9051 section 6.4.5.1).
fn descend<'a, 'm>(root: &'a Entity<'m>, path: &[u32]) -> Option<&'a Entity<'m>> {
    let mut at = root;
    for (depth, &n) in path.iter().enumerate() {
        let index = usize::try_from(n).ok()?.checked_sub(1)?;
        at = if is_message(at) {
            // Inside an encapsulated message the numbers are those of its own body.
            let inner = at.parts.first()?;
            if is_multipart(inner) {
                inner.parts.get(index)?
            } else if index == 0 {
                inner
            } else {
                return None;
            }
        } else if is_multipart(at) {
            at.parts.get(index)?
        } else if depth == 0 && index == 0 {
            // A message that is one part has a part 1, which is itself.
            at
        } else {
            return None;
        };
    }
    Some(at)
}

/// The fields of a header section, each with its folded lines and its CRLF.
fn header_fields(block: &[u8]) -> Vec<&[u8]> {
    let mut fields: Vec<&[u8]> = Vec::new();
    let mut start = 0;
    let mut field_start = None;
    while start < block.len() {
        let end = block[start..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(block.len(), |i| start + i + 1);
        let line = &block[start..end];
        if line == b"\r\n" || line == b"\n" {
            break;
        }
        if !matches!(line.first(), Some(b' ' | b'\t')) {
            if let Some(from) = field_start.replace(start) {
                fields.push(&block[from..start]);
            }
        }
        start = end;
    }
    if let Some(from) = field_start {
        fields.push(&block[from..start]);
    }
    fields
}

fn field_name(field: &[u8]) -> &[u8] {
    let colon = field.iter().position(|&b| b == b':').unwrap_or(field.len());
    field[..colon].trim_ascii_end()
}

/// The text of a section, or `None` when the message has no such part. What is a stretch of the message is not
/// copied: a client can ask for the same large section many times, and a caller takes only what it is to send.
pub(crate) fn extract<'a>(message: &'a [u8], section: &Section) -> Option<Cow<'a, [u8]>> {
    // Whose header and text are meant: the message itself, or the one a part encapsulates.
    let root = parse(message);
    let text: &[u8] = if section.path.is_empty() {
        message
    } else {
        let part = descend(root.as_ref()?, &section.path)?;
        match section.part {
            Part::Full => return Some(Cow::Borrowed(part.body)),
            Part::Mime => {
                let mut out: Vec<u8> = part
                    .header
                    .fields()
                    .iter()
                    .flat_map(Field::raw)
                    .copied()
                    .collect();
                out.extend_from_slice(b"\r\n");
                return Some(Cow::Owned(out));
            }
            _ if is_message(part) => part.body,
            _ => return None,
        }
    };
    let split = header_len(text);
    let header = &text[..split];
    Some(match &section.part {
        Part::Full => Cow::Borrowed(text),
        Part::Header => Cow::Borrowed(header),
        Part::Text => Cow::Borrowed(&text[split..]),
        Part::Mime => return None,
        Part::HeaderFields(names) | Part::HeaderFieldsNot(names) => {
            let keep = matches!(section.part, Part::HeaderFields(_));
            let mut out = Vec::new();
            for field in header_fields(header) {
                let listed = names
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(field_name(field)));
                if listed == keep {
                    out.extend_from_slice(field);
                }
            }
            out.extend_from_slice(b"\r\n");
            Cow::Owned(out)
        }
    })
}

// ---- envelope -------------------------------------------------------------------------------------------------

fn nil() -> Value {
    Value::Atom(b"NIL".to_vec())
}

fn number(n: u64) -> Value {
    Value::Atom(n.to_string().into_bytes())
}

/// A string that holds no octet a response may not.
fn string(bytes: &[u8]) -> Value {
    Value::Quoted(
        bytes
            .iter()
            .map(|&b| {
                if matches!(b, 0 | b'\r' | b'\n') {
                    b' '
                } else {
                    b
                }
            })
            .collect(),
    )
}

fn text_value(bytes: &[u8]) -> Value {
    string(bytes.trim_ascii())
}

fn field_value(header: &Header, name: &str) -> Option<Vec<u8>> {
    header.get_all(name).next().map(Field::value)
}

fn nstring(header: &Header, name: &str) -> Value {
    field_value(header, name).map_or_else(nil, |v| text_value(&v))
}

/// A display name as it would have been in the header: US-ASCII, in encoded words where it is not.
fn name_value(name: &str) -> Value {
    if name.is_ascii() {
        return string(name.as_bytes());
    }
    match encoded_word::encode(name, Charset::Utf8) {
        Ok(encoded) => string(encoded.as_bytes()),
        Err(_) => string(name.as_bytes()),
    }
}

fn address_value(name: Option<&str>, mailbox: Option<&str>, host: Option<&str>) -> Value {
    let part = |s: Option<&str>| s.map_or_else(nil, |s| string(s.as_bytes()));
    Value::List(vec![
        name.map_or_else(nil, name_value),
        nil(),
        part(mailbox),
        part(host),
    ])
}

fn mailbox_value(mailbox: &Mailbox) -> Value {
    let name = mailbox.display_name.as_ref().map(|t| t.text.as_str());
    address_value(
        name,
        Some(mailbox.address.local_part()),
        Some(mailbox.address.domain()),
    )
}

/// An address list as `ENVELOPE` has it: `NIL` when the field is missing, empty or not an address list.
fn addresses(header: &Header, name: &str) -> Value {
    let Some(value) = field_value(header, name) else {
        return nil();
    };
    let Ok(list) = address::parse_address_list(&value, &ListLimits::default()) else {
        return nil();
    };
    let mut out = Vec::new();
    for entry in &list {
        match entry {
            Address::Mailbox(mailbox) => out.push(mailbox_value(mailbox)),
            Address::Group { name, mailboxes } => {
                // A group starts with its name and ends with an address of nothing (RFC 9051 section 7.5.2).
                out.push(address_value(None, Some(&name.text), None));
                out.extend(mailboxes.iter().map(mailbox_value));
                out.push(address_value(None, None, None));
            }
            // A kind of address this does not know is left out.
            _ => {}
        }
    }
    if out.is_empty() {
        nil()
    } else {
        Value::List(out)
    }
}

/// The envelope structure of the message whose header this is (RFC 9051 section 7.5.2).
pub(crate) fn envelope(header: &Header) -> Value {
    let from = addresses(header, "from");
    // Sender and Reply-To stand for From when they are not there.
    let or_from = |name: &str| match addresses(header, name) {
        Value::Atom(_) => from.clone(),
        found => found,
    };
    Value::List(vec![
        nstring(header, "date"),
        nstring(header, "subject"),
        from.clone(),
        or_from("sender"),
        or_from("reply-to"),
        addresses(header, "to"),
        addresses(header, "cc"),
        addresses(header, "bcc"),
        nstring(header, "in-reply-to"),
        nstring(header, "message-id"),
    ])
}

// ---- body structure -------------------------------------------------------------------------------------------

fn parameters(parameters: &Parameters) -> Value {
    let list: Vec<Value> = parameters
        .iter()
        .flat_map(|p| {
            [
                string(p.name.to_ascii_uppercase().as_bytes()),
                string(&p.value),
            ]
        })
        .collect();
    if list.is_empty() {
        nil()
    } else {
        Value::List(list)
    }
}

fn disposition(header: &Header) -> Value {
    let parsed =
        field_value(header, "content-disposition").and_then(|v| Disposition::parse(&v).ok());
    let Some(parsed) = parsed else {
        return nil();
    };
    let kind = match &parsed.kind {
        DispositionType::Inline => "INLINE".to_owned(),
        DispositionType::Attachment => "ATTACHMENT".to_owned(),
        DispositionType::Other(other) => other.to_ascii_uppercase(),
    };
    Value::List(vec![
        string(kind.as_bytes()),
        parameters(&parsed.parameters),
    ])
}

/// The lines of a body: those that end, and a last one that does not (the line break before a boundary is the
/// boundary's).
fn lines(body: &[u8]) -> u64 {
    let ended = (body.split(|&b| b == b'\n').count() - 1) as u64;
    ended + u64::from(!body.is_empty() && !body.ends_with(b"\n"))
}

/// The `BODYSTRUCTURE` of a part, or its `BODY` without the extension data.
pub(crate) fn structure(entity: &Entity<'_>, extended: bool) -> Value {
    let kind = &entity.content_type;
    let sub = string(kind.sub.to_ascii_uppercase().as_bytes());
    if is_multipart(entity) && !entity.parts.is_empty() {
        let mut out: Vec<Value> = entity
            .parts
            .iter()
            .map(|p| structure(p, extended))
            .collect();
        out.push(sub);
        if extended {
            out.extend([
                parameters(&kind.parameters),
                disposition(&entity.header),
                nil(),
                nil(),
            ]);
        }
        return Value::List(out);
    }
    let encoding = field_value(&entity.header, "content-transfer-encoding")
        .map(|v| v.trim_ascii().to_ascii_uppercase())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| b"7BIT".to_vec());
    let mut out = vec![
        string(kind.main.to_ascii_uppercase().as_bytes()),
        sub,
        parameters(&kind.parameters),
        nstring(&entity.header, "content-id"),
        nstring(&entity.header, "content-description"),
        string(&encoding),
        number(entity.body.len() as u64),
    ];
    if is_message(entity) {
        if let Some(inner) = entity.parts.first() {
            out.push(envelope(&inner.header));
            out.push(structure(inner, extended));
            out.push(number(lines(entity.body)));
        }
    } else if kind.main == "text" {
        out.push(number(lines(entity.body)));
    }
    if extended {
        out.extend([nil(), disposition(&entity.header), nil(), nil()]);
    }
    Value::List(out)
}

/// What stands for a message that could not be parsed: one plain text part.
pub(crate) fn plain_structure(message: &[u8]) -> Value {
    let body = &message[header_len(message)..];
    Value::List(vec![
        string(b"TEXT"),
        string(b"PLAIN"),
        Value::List(vec![string(b"CHARSET"), string(b"US-ASCII")]),
        nil(),
        nil(),
        string(b"7BIT"),
        number(body.len() as u64),
        number(lines(body)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESSAGE: &[u8] = b"From: A <a@x.test>\r\nSubject: hi\r\n there\r\nTo: b@y.test\r\nContent-Type: multipart/mixed; boundary=zz\r\n\r\n--zz\r\nContent-Type: text/plain\r\n\r\nfirst\r\n--zz\r\nContent-Type: message/rfc822\r\n\r\nSubject: inner\r\n\r\ninner body\r\n--zz--\r\n";

    fn section(spec: &str) -> Option<Vec<u8>> {
        extract(MESSAGE, &parse_section(spec.as_bytes()).unwrap()).map(Cow::into_owned)
    }

    #[test]
    fn sections_are_read() {
        let s = |path: &[u32], part| {
            Some(Section {
                path: path.to_vec(),
                part,
            })
        };
        assert_eq!(parse_section(b""), s(&[], Part::Full));
        assert_eq!(parse_section(b"1.2"), s(&[1, 2], Part::Full));
        assert_eq!(parse_section(b"2.HEADER"), s(&[2], Part::Header));
        assert_eq!(parse_section(b"2.mime"), s(&[2], Part::Mime));
        assert_eq!(
            parse_section(b"HEADER.FIELDS (Date \"From\")"),
            s(
                &[],
                Part::HeaderFields(vec![b"Date".to_vec(), b"From".to_vec()])
            )
        );
        for bad in [
            "MIME",
            "0",
            "HEADER.FIELDS",
            "HEADER.FIELDS ()",
            "TEXT (a)",
            "x",
            "1..2",
            "1.HEADER.1",
        ] {
            assert_eq!(parse_section(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn a_message_answers_its_header_text_and_fields() {
        let header_end = header_len(MESSAGE);
        assert_eq!(section("HEADER").unwrap(), &MESSAGE[..header_end]);
        assert_eq!(section("TEXT").unwrap(), &MESSAGE[header_end..]);
        assert_eq!(section("").unwrap(), MESSAGE);
        // A folded field is kept whole, and the list's case does not matter.
        assert_eq!(
            section("HEADER.FIELDS (subject)").unwrap(),
            b"Subject: hi\r\n there\r\n\r\n"
        );
        let not = section("HEADER.FIELDS.NOT (subject from content-type)").unwrap();
        assert_eq!(not, b"To: b@y.test\r\n\r\n");
    }

    #[test]
    fn parts_are_numbered_through_multiparts_and_messages() {
        assert_eq!(section("1").unwrap(), b"first");
        assert_eq!(
            section("1.MIME").unwrap(),
            b"Content-Type: text/plain\r\n\r\n"
        );
        assert_eq!(section("2").unwrap(), b"Subject: inner\r\n\r\ninner body");
        assert_eq!(section("2.HEADER").unwrap(), b"Subject: inner\r\n\r\n");
        assert_eq!(section("2.TEXT").unwrap(), b"inner body");
        // The inner message is not multipart: its part 1 is its body, and there is no part 2.
        assert_eq!(section("2.1").unwrap(), b"inner body");
        assert_eq!(section("2.2"), None);
        assert_eq!(section("3"), None);
        // A plain part has no header of an encapsulated message.
        assert_eq!(section("1.HEADER"), None);
    }

    #[test]
    fn a_single_part_message_has_a_part_one() {
        let message = b"Subject: s\r\n\r\nbody\r\n";
        let one = extract(message, &parse_section(b"1").unwrap()).unwrap();
        assert_eq!(&*one, b"body\r\n");
        assert_eq!(extract(message, &parse_section(b"2").unwrap()), None);
    }

    #[test]
    fn a_message_without_a_blank_line_is_all_header() {
        assert_eq!(header_len(b"A: b\r\n"), 6);
        assert_eq!(header_len(b"\r\nbody"), 2);
        assert_eq!(header_len(b""), 0);
    }

    #[test]
    fn the_envelope_has_its_ten_fields_and_defaults() {
        let entity = parse(
            b"Date: Mon, 7 Feb 1994 21:52:25 -0800\r\nFrom: Fred <f@x.test>\r\nTo: g: a@b.test, c@d.test;\r\nSubject: s\r\n\r\n",
        )
        .unwrap();
        let Value::List(fields) = envelope(&entity.header) else {
            panic!()
        };
        assert_eq!(fields.len(), 10);
        // Sender and Reply-To stand for From.
        assert_eq!(fields[2], fields[3]);
        assert_eq!(fields[2], fields[4]);
        // A group is its name, its members and an end mark.
        let Value::List(to) = &fields[5] else {
            panic!()
        };
        assert_eq!(to.len(), 4);
        assert_eq!(fields[6], nil());
        assert_eq!(fields[9], nil());
    }

    #[test]
    fn the_structure_of_a_multipart_lists_its_parts_first() {
        let entity = parse(MESSAGE).unwrap();
        let Value::List(parts) = structure(&entity, true) else {
            panic!()
        };
        // Two parts, the subtype, then parameters, disposition, language and location.
        assert!(matches!(parts[0], Value::List(_)) && matches!(parts[1], Value::List(_)));
        assert_eq!(parts[2], Value::Quoted(b"MIXED".to_vec()));
        assert_eq!(parts.len(), 7);
        let Value::List(second) = &parts[1] else {
            panic!()
        };
        // The encapsulated message has its envelope and structure and its lines.
        assert_eq!(second.len(), 7 + 3 + 4);
        let Value::List(body) = structure(&entity, false) else {
            panic!()
        };
        assert_eq!(body.len(), 3);
    }
}
