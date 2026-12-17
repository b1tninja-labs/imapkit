//! `SEARCH` keys (RFC 9051 section 6.4.4), read from the command's values and tested against a message.

use std::cell::OnceCell;

use imapkit::Value;
use mxkit_host::Flags;
use mxkit_message::date::parse_date_time;
use mxkit_message::encoded_word::decode_unstructured;
use mxkit_message::header::{self, Field};

use crate::mail::header_len;
use crate::mailbox::{Entry, civil, month_number};
use crate::sets::Set;

/// The deepest nesting of `NOT`, `OR` and parentheses taken.
const MAX_DEPTH: usize = 16;
/// Most keys in one search.
const MAX_KEYS: usize = 256;

/// A calendar day: year, month, day.
type Day = (i64, u8, u8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Order {
    Before,
    On,
    Since,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Query {
    All,
    Never,
    /// The flags are all set, or all clear.
    Flags(Flags, bool),
    Larger(u64),
    Smaller(u64),
    Uid(Set),
    Sequence(Set),
    Not(Box<Query>),
    Or(Box<Query>, Box<Query>),
    And(Vec<Query>),
    /// The internal date.
    Arrived(Order, Day),
    /// The date of the `Date` field.
    Sent(Order, Day),
    /// A field of this name holds the text; empty text asks only that the field is there.
    Header(Vec<u8>, Vec<u8>),
    Body(Vec<u8>),
    Text(Vec<u8>),
}

/// The longest text a search key may look for, in octets. A search reads every message for each such key, so the
/// work of one command grows with it.
pub(crate) const MAX_NEEDLE: usize = 1024;

/// Why the keys were not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SearchError {
    /// A charset other than the two supported.
    Charset,
    Syntax,
    /// A text to look for longer than [`MAX_NEEDLE`].
    Limit,
}

fn date(value: &Value) -> Option<Day> {
    let text = std::str::from_utf8(value.as_astring()?).ok()?;
    let mut parts = text.split('-');
    let day: u8 = parts
        .next()?
        .parse()
        .ok()
        .filter(|d| (1..=31).contains(d))?;
    let month = month_number(parts.next()?)?;
    let year: i64 = parts
        .next()?
        .parse()
        .ok()
        .filter(|y| (1900..=9999).contains(y))?;
    parts.next().is_none().then_some((year, month, day))
}

struct Reader<'a> {
    values: &'a [Value],
    at: usize,
    keys: usize,
}

impl<'a> Reader<'a> {
    fn next(&mut self) -> Result<&'a Value, SearchError> {
        let value = self.values.get(self.at).ok_or(SearchError::Syntax)?;
        self.at += 1;
        Ok(value)
    }

    fn text(&mut self) -> Result<Vec<u8>, SearchError> {
        self.next()?
            .as_astring()
            .map(<[u8]>::to_vec)
            .ok_or(SearchError::Syntax)
    }

    /// A text to look for in messages, which is bounded: the work of a search grows with it.
    fn needle(&mut self) -> Result<Vec<u8>, SearchError> {
        let text = self.text()?;
        if text.len() > MAX_NEEDLE {
            return Err(SearchError::Limit);
        }
        Ok(text)
    }

    fn number(&mut self) -> Result<u64, SearchError> {
        self.next()?.as_number().ok_or(SearchError::Syntax)
    }

    fn day(&mut self) -> Result<Day, SearchError> {
        date(self.next()?).ok_or(SearchError::Syntax)
    }

    fn all(&mut self, depth: usize) -> Result<Query, SearchError> {
        let mut keys = Vec::new();
        while self.at < self.values.len() {
            keys.push(self.key(depth)?);
        }
        Ok(Query::And(keys))
    }

    fn key(&mut self, depth: usize) -> Result<Query, SearchError> {
        self.keys += 1;
        if depth > MAX_DEPTH || self.keys > MAX_KEYS {
            return Err(SearchError::Syntax);
        }
        let value = self.next()?;
        if let Value::List(list) = value {
            let mut inner = Reader {
                values: list,
                at: 0,
                keys: self.keys,
            };
            let query = inner.all(depth + 1)?;
            self.keys = inner.keys;
            return Ok(query);
        }
        let Value::Atom(atom) = value else {
            return Err(SearchError::Syntax);
        };
        let name = String::from_utf8_lossy(atom).to_ascii_uppercase();
        let flag = |f: Flags, set: bool| Ok(Query::Flags(f, set));
        match name.as_str() {
            "ANSWERED" => flag(Flags::ANSWERED, true),
            "DELETED" => flag(Flags::DELETED, true),
            "DRAFT" => flag(Flags::DRAFT, true),
            "FLAGGED" => flag(Flags::FLAGGED, true),
            "SEEN" => flag(Flags::SEEN, true),
            "UNANSWERED" => flag(Flags::ANSWERED, false),
            "UNDELETED" => flag(Flags::DELETED, false),
            "UNDRAFT" => flag(Flags::DRAFT, false),
            "UNFLAGGED" => flag(Flags::FLAGGED, false),
            "UNSEEN" => flag(Flags::SEEN, false),
            // Nothing is recent here, and the store keeps no keyword.
            "NEW" | "RECENT" => Ok(Query::Never),
            "ALL" | "OLD" => Ok(Query::All),
            "KEYWORD" => {
                self.text()?;
                Ok(Query::Never)
            }
            "UNKEYWORD" => {
                self.text()?;
                Ok(Query::All)
            }
            "LARGER" => Ok(Query::Larger(self.number()?)),
            "SMALLER" => Ok(Query::Smaller(self.number()?)),
            "UID" => {
                let text = self.text()?;
                Set::parse(&text).map(Query::Uid).ok_or(SearchError::Syntax)
            }
            "BEFORE" => Ok(Query::Arrived(Order::Before, self.day()?)),
            "ON" => Ok(Query::Arrived(Order::On, self.day()?)),
            "SINCE" => Ok(Query::Arrived(Order::Since, self.day()?)),
            "SENTBEFORE" => Ok(Query::Sent(Order::Before, self.day()?)),
            "SENTON" => Ok(Query::Sent(Order::On, self.day()?)),
            "SENTSINCE" => Ok(Query::Sent(Order::Since, self.day()?)),
            "BCC" | "CC" | "FROM" | "SUBJECT" | "TO" => {
                let text = self.needle()?;
                Ok(Query::Header(name.to_ascii_lowercase().into_bytes(), text))
            }
            "HEADER" => {
                let field = self.needle()?;
                let text = self.needle()?;
                Ok(Query::Header(field, text))
            }
            "BODY" => Ok(Query::Body(self.needle()?)),
            "TEXT" => Ok(Query::Text(self.needle()?)),
            "NOT" => Ok(Query::Not(Box::new(self.key(depth + 1)?))),
            "OR" => {
                let first = self.key(depth + 1)?;
                let second = self.key(depth + 1)?;
                Ok(Query::Or(Box::new(first), Box::new(second)))
            }
            _ => Set::parse(atom)
                .map(Query::Sequence)
                .ok_or(SearchError::Syntax),
        }
    }
}

/// Read the arguments of `SEARCH` that follow `RETURN (...)`: an optional `CHARSET`, then keys.
///
/// # Errors
///
/// [`SearchError`].
pub(crate) fn parse(values: &[Value]) -> Result<Query, SearchError> {
    let mut reader = Reader {
        values,
        at: 0,
        keys: 0,
    };
    if matches!(values.first(), Some(Value::Atom(a)) if a.eq_ignore_ascii_case(b"CHARSET")) {
        reader.at = 1;
        let charset = reader.text()?;
        // A query is compared as UTF-8 octets, which US-ASCII is a part of.
        if !charset.eq_ignore_ascii_case(b"UTF-8") && !charset.eq_ignore_ascii_case(b"US-ASCII") {
            return Err(SearchError::Charset);
        }
    }
    if reader.at >= values.len() {
        return Err(SearchError::Syntax);
    }
    reader.all(0)
}

/// Whether `haystack` holds `needle`, ignoring the case of ASCII letters. Knuth-Morris-Pratt: one pass over the
/// haystack whatever the needle is, where comparing at every offset costs the product of the two lengths.
pub(crate) fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    let wanted = needle.to_ascii_lowercase();
    // `fail[i]`: the length of the longest proper prefix of `wanted[..=i]` that is also its suffix.
    let mut fail = vec![0_usize; wanted.len()];
    let mut k = 0;
    for i in 1..wanted.len() {
        while k > 0 && wanted[i] != wanted[k] {
            k = fail[k - 1];
        }
        if wanted[i] == wanted[k] {
            k += 1;
        }
        fail[i] = k;
    }
    let mut matched = 0;
    for &byte in haystack {
        let byte = byte.to_ascii_lowercase();
        while matched > 0 && byte != wanted[matched] {
            matched = fail[matched - 1];
        }
        if byte == wanted[matched] {
            matched += 1;
            if matched == wanted.len() {
                return true;
            }
        }
    }
    false
}

/// One message, and what is needed to test it.
pub(crate) struct Target<'a> {
    pub(crate) number: u32,
    pub(crate) entry: &'a Entry,
    /// The number of messages: what `*` is in a sequence set.
    pub(crate) count: u32,
    /// The UID `*` is in a UID set.
    pub(crate) star_uid: u32,
    /// The message, read on first use. `None` when it cannot be.
    pub(crate) content: &'a Lazy<'a>,
}

/// The octets of a message, loaded when a key first needs them and no sooner.
pub(crate) struct Lazy<'a> {
    load: Box<dyn Fn() -> Option<Vec<u8>> + 'a>,
    data: OnceCell<Option<Vec<u8>>>,
}

impl<'a> Lazy<'a> {
    pub(crate) fn new(load: impl Fn() -> Option<Vec<u8>> + 'a) -> Self {
        Self {
            load: Box::new(load),
            data: OnceCell::new(),
        }
    }

    pub(crate) fn get(&self) -> Option<&[u8]> {
        self.data.get_or_init(|| (self.load)()).as_deref()
    }
}

fn order(found: Day, wanted: Day, how: Order) -> bool {
    match how {
        Order::Before => found < wanted,
        Order::On => found == wanted,
        Order::Since => found >= wanted,
    }
}

fn header_matches(message: &[u8], name: &[u8], needle: &[u8]) -> bool {
    let Ok((header, _)) =
        header::parse(&message[..header_len(message)], &header::Limits::default())
    else {
        return false;
    };
    let name = String::from_utf8_lossy(name);
    header.get_all(&name).any(|field: &Field| {
        let value = field.value();
        contains(&value, needle) || contains(decode_unstructured(&value).text.as_bytes(), needle)
    })
}

impl Query {
    /// Whether the message satisfies the query.
    pub(crate) fn matches(&self, t: &Target<'_>) -> bool {
        match self {
            Self::All => true,
            Self::Never => false,
            Self::Flags(flags, set) => t.entry.flags.contains(*flags) == *set,
            Self::Larger(n) => t.entry.size > *n,
            Self::Smaller(n) => t.entry.size < *n,
            Self::Uid(set) => set.contains(t.entry.uid, t.star_uid),
            Self::Sequence(set) => set.contains(t.number, t.count),
            Self::Not(q) => !q.matches(t),
            Self::Or(a, b) => a.matches(t) || b.matches(t),
            Self::And(keys) => keys.iter().all(|q| q.matches(t)),
            Self::Arrived(how, wanted) => {
                let (y, m, d, ..) = civil(t.entry.arrived);
                order((y, m, d), *wanted, *how)
            }
            Self::Sent(how, wanted) => {
                let found = t.content.get().and_then(|message| {
                    let (header, _) =
                        header::parse(&message[..header_len(message)], &header::Limits::default())
                            .ok()?;
                    let value = header.get_all("date").next()?.value();
                    let sent = parse_date_time(&value).ok()?;
                    Some((i64::from(sent.year()), sent.month(), sent.day()))
                });
                found.is_some_and(|f| order(f, *wanted, *how))
            }
            Self::Header(name, needle) => t
                .content
                .get()
                .is_some_and(|message| header_matches(message, name, needle)),
            Self::Body(needle) => t
                .content
                .get()
                .is_some_and(|message| contains(&message[header_len(message)..], needle)),
            Self::Text(needle) => t.content.get().is_some_and(|message| {
                contains(message, needle) || {
                    let end = header_len(message);
                    header::parse(&message[..end], &header::Limits::default()).is_ok_and(
                        |(h, _)| {
                            h.fields().iter().any(|f| {
                                contains(decode_unstructured(&f.value()).text.as_bytes(), needle)
                            })
                        },
                    )
                }
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;
    use std::time::{Duration, SystemTime};

    use mxkit_host::MessageId;

    use super::*;

    fn naive(haystack: &[u8], needle: &[u8]) -> bool {
        needle.is_empty()
            || haystack
                .windows(needle.len())
                .any(|w| w.eq_ignore_ascii_case(needle))
    }

    #[test]
    fn contains_agrees_with_the_plain_comparison() {
        // Small alphabets make partial matches and borders common, which is where a prefix table goes wrong.
        let mut seed = 0x2545_f491_u32;
        let mut next = move |modulus: u32| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed % modulus
        };
        let alphabet = b"aAbB\0";
        for _ in 0..20_000 {
            let (mut haystack, mut needle) = (Vec::new(), Vec::new());
            let spread = 4 + next(2);
            for _ in 0..next(30) {
                haystack.push(alphabet[next(spread) as usize]);
            }
            for _ in 0..next(7) {
                needle.push(alphabet[next(spread) as usize]);
            }
            assert_eq!(
                contains(&haystack, &needle),
                naive(&haystack, &needle),
                "{haystack:?} {needle:?}"
            );
        }
        assert!(contains(b"xx ABCabc", b"cAbC") && !contains(b"abc", b"abcd"));
        assert!(contains(b"", b""));
    }

    /// A needle that matches almost everywhere and nowhere used to cost the product of the two lengths: minutes for
    /// a large message. The margin is wide, for a slow machine, and the cost now is one pass.
    #[test]
    fn a_long_needle_over_a_long_text_is_one_pass() {
        let haystack = vec![b'a'; 4 << 20];
        let mut needle = vec![b'a'; MAX_NEEDLE - 1];
        needle.push(b'b');
        let start = std::time::Instant::now();
        assert!(!contains(&haystack, &needle));
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
    }

    fn values(text: &str) -> Vec<Value> {
        // One list, as a client writes it, read back through the framer's own reader is not needed here: build it.
        text.split(' ')
            .map(|w| Value::Atom(w.as_bytes().to_vec()))
            .collect()
    }

    fn entry(uid: u32, size: u64, flags: Flags, seconds: u64) -> Entry {
        Entry {
            uid,
            id: MessageId::from_str(&format!("{:016x}-{uid:x}", 1)).unwrap(),
            size,
            arrived: SystemTime::UNIX_EPOCH + Duration::from_secs(seconds),
            flags,
        }
    }

    fn run(query: &str, entry: &Entry, message: &[u8]) -> bool {
        let q = parse(&values(query)).unwrap();
        let content = Lazy::new(|| Some(message.to_vec()));
        q.matches(&Target {
            number: 2,
            entry,
            count: 5,
            star_uid: 9,
            content: &content,
        })
    }

    const MESSAGE: &[u8] = b"Date: Mon, 7 Feb 1994 21:52:25 -0800\r\nSubject: Quarterly Report\r\nFrom: ann@x.test\r\n\r\nthe numbers are down\r\n";

    #[test]
    fn flags_sizes_numbers_and_uids() {
        let e = entry(7, 100, Flags::SEEN | Flags::DELETED, 0);
        for (query, expected) in [
            ("ALL", true),
            ("SEEN", true),
            ("UNSEEN", false),
            ("DELETED SEEN", true),
            ("DELETED UNDELETED", false),
            ("LARGER 99", true),
            ("LARGER 100", false),
            ("SMALLER 101", true),
            ("UID 5:*", true),
            ("UID 8:9", false),
            ("2", true),
            ("3:*", false),
            ("1:*", true),
            ("NEW", false),
            ("OLD", true),
            ("KEYWORD $x", false),
            ("UNKEYWORD $x", true),
        ] {
            assert_eq!(run(query, &e, MESSAGE), expected, "{query}");
        }
    }

    #[test]
    fn not_and_or_combine() {
        let e = entry(1, 10, Flags::NONE, 0);
        for (query, expected) in [
            ("NOT SEEN", true),
            ("NOT NOT SEEN", false),
            ("OR SEEN FLAGGED", false),
            ("OR SEEN UNFLAGGED", true),
            ("OR OR SEEN FLAGGED DRAFT", false),
            ("NOT OR SEEN FLAGGED", true),
        ] {
            assert_eq!(run(query, &e, MESSAGE), expected, "{query}");
        }
        // A parenthesized list is one key.
        let list = vec![
            Value::Atom(b"NOT".to_vec()),
            Value::List(vec![
                Value::Atom(b"SEEN".to_vec()),
                Value::Atom(b"FLAGGED".to_vec()),
            ]),
        ];
        let q = parse(&list).unwrap();
        let content = Lazy::new(|| None);
        let target = Target {
            number: 1,
            entry: &e,
            count: 1,
            star_uid: 1,
            content: &content,
        };
        assert!(q.matches(&target));
    }

    #[test]
    fn text_is_searched_without_regard_to_case() {
        let e = entry(1, 10, Flags::NONE, 0);
        for (query, expected) in [
            ("SUBJECT quarterly", true),
            ("SUBJECT annual", false),
            ("FROM ANN@X.TEST", true),
            ("HEADER Subject report", true),
            ("HEADER X-Missing a", false),
            ("BODY NUMBERS", true),
            ("BODY quarterly", false),
            ("TEXT quarterly", true),
            ("TEXT down", true),
            ("TEXT absent", false),
        ] {
            assert_eq!(run(query, &e, MESSAGE), expected, "{query}");
        }
    }

    #[test]
    fn an_empty_needle_asks_only_that_the_field_is_there() {
        let e = entry(1, 10, Flags::NONE, 0);
        let keys = |name: &str| {
            vec![
                Value::Atom(b"HEADER".to_vec()),
                Value::Atom(name.as_bytes().to_vec()),
                Value::Quoted(Vec::new()),
            ]
        };
        let content = Lazy::new(|| Some(MESSAGE.to_vec()));
        let target = Target {
            number: 1,
            entry: &e,
            count: 1,
            star_uid: 1,
            content: &content,
        };
        assert!(parse(&keys("From")).unwrap().matches(&target));
        assert!(!parse(&keys("X-Missing")).unwrap().matches(&target));
    }

    #[test]
    fn dates_compare_by_day() {
        // 1994-02-08 00:00:00 UTC arrived; the message says 7 Feb.
        let e = entry(1, 10, Flags::NONE, 760_665_600);
        for (query, expected) in [
            ("SINCE 8-Feb-1994", true),
            ("SINCE 9-Feb-1994", false),
            ("ON 8-Feb-1994", true),
            ("BEFORE 8-Feb-1994", false),
            ("BEFORE 9-feb-1994", true),
            ("SENTON 7-Feb-1994", true),
            ("SENTBEFORE 7-Feb-1994", false),
            ("SENTSINCE 1-Jan-1994", true),
        ] {
            assert_eq!(run(query, &e, MESSAGE), expected, "{query}");
        }
    }

    #[test]
    fn bad_keys_and_charsets_are_refused() {
        for query in [
            "",
            "FROM",
            "LARGER x",
            "SINCE 32-Jan-1994",
            "SINCE 1-Foo-1994",
            "BOGUS",
            "OR SEEN",
            "UID x",
        ] {
            let result = if query.is_empty() {
                parse(&[])
            } else {
                parse(&values(query))
            };
            assert_eq!(result, Err(SearchError::Syntax), "{query}");
        }
        assert_eq!(
            parse(&values("CHARSET KOI8-R ALL")),
            Err(SearchError::Charset)
        );
        assert!(parse(&values("CHARSET utf-8 ALL")).is_ok());
        assert_eq!(parse(&values("CHARSET UTF-8")), Err(SearchError::Syntax));
    }

    #[test]
    fn nesting_is_bounded() {
        let mut deep = Value::Atom(b"ALL".to_vec());
        for _ in 0..40 {
            deep = Value::List(vec![deep]);
        }
        assert_eq!(parse(&[deep]), Err(SearchError::Syntax));
        let nots: Vec<Value> = std::iter::repeat_n(Value::Atom(b"NOT".to_vec()), 40)
            .chain([Value::Atom(b"ALL".to_vec())])
            .collect();
        assert_eq!(parse(&nots), Err(SearchError::Syntax));
    }
}
