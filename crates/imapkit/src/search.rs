//! `SEARCH` keys, and the dates they and `APPEND` take (RFC 9051 sections 6.4.4 and 9).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::command::{Command, CommandError};

/// The deepest nesting of `NOT`, `OR` and parenthesized keys that is written.
const MAX_DEPTH: usize = 32;

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// A calendar day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Date {
    /// The year, four digits.
    pub year: u16,
    /// The month, 1 to 12.
    pub month: u8,
    /// The day of the month.
    pub day: u8,
}

/// A date, a time of day and the offset from UTC, as `APPEND` takes for the internal date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DateTime {
    /// The day.
    pub date: Date,
    /// 0 to 23.
    pub hour: u8,
    /// 0 to 59.
    pub minute: u8,
    /// 0 to 60, for a leap second.
    pub second: u8,
    /// Minutes east of Greenwich.
    pub zone: i16,
}

impl Date {
    fn month_name(self) -> Result<&'static str, CommandError> {
        let leap = self.year % 4 == 0 && (self.year % 100 != 0 || self.year % 400 == 0);
        let days = match self.month {
            2 => 28 + u8::from(leap),
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        if self.year > 9999 || self.day == 0 || self.day > days {
            return Err(CommandError::BadToken);
        }
        usize::from(self.month)
            .checked_sub(1)
            .and_then(|m| MONTHS.get(m).copied())
            .ok_or(CommandError::BadToken)
    }

    /// `date-text`, such as `1-Feb-1994`.
    fn text(self) -> Result<String, CommandError> {
        let month = self.month_name()?;
        Ok(format!("{}-{month}-{:04}", self.day, self.year))
    }
}

impl DateTime {
    /// `date-time`, quotes included, the day padded with a space.
    pub(crate) fn wire(self) -> Result<String, CommandError> {
        let month = self.date.month_name()?;
        let zone = self.zone.unsigned_abs();
        if self.hour > 23 || self.minute > 59 || self.second > 60 || zone >= 100 * 60 {
            return Err(CommandError::BadToken);
        }
        let sign = if self.zone < 0 { '-' } else { '+' };
        Ok(format!(
            "\"{:>2}-{month}-{:04} {:02}:{:02}:{:02} {sign}{:02}{:02}\"",
            self.date.day,
            self.date.year,
            self.hour,
            self.minute,
            self.second,
            zone / 60,
            zone % 60
        ))
    }
}

/// One search key. Several keys given together must all match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchKey {
    /// `ALL`.
    All,
    /// `ANSWERED`.
    Answered,
    /// `BCC`: the string is in the field.
    Bcc(String),
    /// `BEFORE`: the internal date is earlier.
    Before(Date),
    /// `BODY`: the string is in the body.
    Body(String),
    /// `CC`.
    Cc(String),
    /// `DELETED`.
    Deleted,
    /// `DRAFT`.
    Draft,
    /// `FLAGGED`.
    Flagged,
    /// `FROM`.
    From(String),
    /// `HEADER`: the named field holds the string, which may be empty.
    Header(String, String),
    /// `KEYWORD`.
    Keyword(String),
    /// `LARGER` than this many octets.
    Larger(u64),
    /// `MODSEQ` (RFC 7162 section 3.1.5): changed at or after this mod-sequence.
    ModSeq(u64),
    /// `NOT`.
    Not(Box<SearchKey>),
    /// `ON`.
    On(Date),
    /// `OR`.
    Or(Box<SearchKey>, Box<SearchKey>),
    /// `SEEN`.
    Seen,
    /// `SENTBEFORE`: by the `Date` header.
    SentBefore(Date),
    /// `SENTON`.
    SentOn(Date),
    /// `SENTSINCE`.
    SentSince(Date),
    /// `SINCE`.
    Since(Date),
    /// `SMALLER` than this many octets.
    Smaller(u64),
    /// `SUBJECT`.
    Subject(String),
    /// `TEXT`: the string is in the header or the body.
    Text(String),
    /// `TO`.
    To(String),
    /// `UID`: the message has one of these UIDs.
    Uid(String),
    /// Message sequence numbers.
    Sequence(String),
    /// `UNANSWERED`.
    Unanswered,
    /// `UNDELETED`.
    Undeleted,
    /// `UNDRAFT`.
    Undraft,
    /// `UNFLAGGED`.
    Unflagged,
    /// `UNKEYWORD`.
    Unkeyword(String),
    /// `UNSEEN`.
    Unseen,
    /// A parenthesized list of keys that must all match, at least one.
    And(Vec<SearchKey>),
}

/// What the keys of one search need from the session.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Needs {
    /// A string is not US-ASCII, so its charset has to be named.
    pub(crate) charset: bool,
    /// A key holds message sequence numbers.
    pub(crate) sequence: bool,
    /// A set is the saved result `$`.
    pub(crate) saved: bool,
}

impl SearchKey {
    pub(crate) fn needs(&self, depth: usize, needs: &mut Needs) -> Result<(), CommandError> {
        if depth >= MAX_DEPTH {
            return Err(CommandError::Unbalanced);
        }
        match self {
            Self::Bcc(s)
            | Self::Body(s)
            | Self::Cc(s)
            | Self::From(s)
            | Self::Subject(s)
            | Self::Text(s)
            | Self::To(s)
            | Self::Header(_, s) => needs.charset |= !s.is_ascii(),
            Self::Sequence(set) => {
                needs.sequence = true;
                needs.saved |= set == "$";
            }
            Self::Uid(set) => needs.saved |= set == "$",
            Self::Not(key) => key.needs(depth + 1, needs)?,
            Self::Or(a, b) => {
                a.needs(depth + 1, needs)?;
                b.needs(depth + 1, needs)?;
            }
            Self::And(keys) => {
                for key in keys {
                    key.needs(depth + 1, needs)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Whether it tests mod-sequences. Nesting was bounded by [`needs`](Self::needs).
    pub(crate) fn tests_mod_sequences(&self) -> bool {
        match self {
            Self::ModSeq(_) => true,
            Self::Not(key) => key.tests_mod_sequences(),
            Self::Or(a, b) => a.tests_mod_sequences() || b.tests_mod_sequences(),
            Self::And(keys) => keys.iter().any(Self::tests_mod_sequences),
            _ => false,
        }
    }

    /// Add the key to `command`. Nesting was bounded by [`needs`](Self::needs).
    pub(crate) fn write(&self, command: Command) -> Result<Command, CommandError> {
        let name = |name: &str| command.clone().atom(name);
        let string = |key: &str, s: &str| name(key)?.astring(s.as_bytes());
        let date = |key: &str, d: Date| Ok::<_, CommandError>(name(key)?.checked(d.text()?.into()));
        let flag = |key: &str, flag: &str| {
            // `flag-keyword` is an atom: no backslash.
            if flag.starts_with('\\') {
                return Err(CommandError::BadToken);
            }
            name(key)?.atom(flag)
        };
        match self {
            Self::All => name("ALL"),
            Self::Answered => name("ANSWERED"),
            Self::Bcc(s) => string("BCC", s),
            Self::Before(d) => date("BEFORE", *d),
            Self::Body(s) => string("BODY", s),
            Self::Cc(s) => string("CC", s),
            Self::Deleted => name("DELETED"),
            Self::Draft => name("DRAFT"),
            Self::Flagged => name("FLAGGED"),
            Self::From(s) => string("FROM", s),
            Self::Header(field, s) => name("HEADER")?
                .astring(field.as_bytes())?
                .astring(s.as_bytes()),
            Self::Keyword(f) => flag("KEYWORD", f),
            Self::Larger(n) => Ok(name("LARGER")?.checked(number64(*n)?)),
            Self::ModSeq(n) => Ok(name("MODSEQ")?.checked(number64(*n)?)),
            Self::Not(key) => key.write(name("NOT")?),
            Self::On(d) => date("ON", *d),
            Self::Or(a, b) => b.write(a.write(name("OR")?)?),
            Self::Seen => name("SEEN"),
            Self::SentBefore(d) => date("SENTBEFORE", *d),
            Self::SentOn(d) => date("SENTON", *d),
            Self::SentSince(d) => date("SENTSINCE", *d),
            Self::Since(d) => date("SINCE", *d),
            Self::Smaller(n) => Ok(name("SMALLER")?.checked(number64(*n)?)),
            Self::Subject(s) => string("SUBJECT", s),
            Self::Text(s) => string("TEXT", s),
            Self::To(s) => string("TO", s),
            Self::Uid(set) => name("UID")?.sequence_set(set),
            Self::Sequence(set) => command.sequence_set(set),
            Self::Unanswered => name("UNANSWERED"),
            Self::Undeleted => name("UNDELETED"),
            Self::Undraft => name("UNDRAFT"),
            Self::Unflagged => name("UNFLAGGED"),
            Self::Unkeyword(f) => flag("UNKEYWORD", f),
            Self::Unseen => name("UNSEEN"),
            Self::And(keys) => {
                if keys.is_empty() {
                    return Err(CommandError::BadToken);
                }
                keys.iter()
                    .try_fold(command.open(), |c, k| k.write(c))
                    .map(Command::close)
            }
        }
    }
}

fn number64(n: u64) -> Result<Vec<u8>, CommandError> {
    i64::try_from(n).map_err(|_| CommandError::BadToken)?;
    Ok(format!("{n}").into_bytes())
}
