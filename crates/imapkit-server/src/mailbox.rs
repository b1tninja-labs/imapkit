//! The selected mailbox as a session sees it: the messages in the order the client numbers them, and what changed
//! since it last looked.

use std::collections::HashMap;
use std::time::SystemTime;

use mxkit_host::{Flags, Message, MessageId};

/// The flags the store keeps, with their names (RFC 9051 section 2.3.2). The store has no room for keywords.
pub(crate) const SYSTEM_FLAGS: [(&str, Flags); 5] = [
    ("\\Seen", Flags::SEEN),
    ("\\Answered", Flags::ANSWERED),
    ("\\Flagged", Flags::FLAGGED),
    ("\\Deleted", Flags::DELETED),
    ("\\Draft", Flags::DRAFT),
];

/// The names of the flags that are set.
pub(crate) fn flag_names(flags: Flags) -> Vec<String> {
    SYSTEM_FLAGS
        .iter()
        .filter(|(_, f)| flags.contains(*f))
        .map(|(name, _)| (*name).to_owned())
        .collect()
}

/// What a flag named by a client stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlagArg {
    /// A flag the store keeps.
    System(Flags),
    /// A keyword or a flag the store does not keep: not stored, and not an error.
    Ignored,
    /// `\Recent`, which only the server sets.
    Recent,
    /// Not a flag.
    Invalid,
}

pub(crate) fn parse_flag(name: &[u8]) -> FlagArg {
    let Ok(text) = std::str::from_utf8(name) else {
        return FlagArg::Invalid;
    };
    let body = text.strip_prefix('\\').unwrap_or(text);
    let atom = |c: char| c.is_ascii_graphic() && !"(){%*\"\\]".contains(c);
    if body.is_empty() || !body.chars().all(atom) {
        return FlagArg::Invalid;
    }
    if text.eq_ignore_ascii_case("\\Recent") {
        return FlagArg::Recent;
    }
    SYSTEM_FLAGS
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(text))
        .map_or(FlagArg::Ignored, |(_, f)| FlagArg::System(*f))
}

/// One message of the selected mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) uid: u32,
    pub(crate) id: MessageId,
    pub(crate) size: u64,
    pub(crate) arrived: SystemTime,
    pub(crate) flags: Flags,
}

impl From<&Message> for Entry {
    fn from(m: &Message) -> Self {
        Self {
            uid: m.uid,
            id: m.id,
            size: m.size,
            arrived: m.arrived,
            flags: m.flags,
        }
    }
}

/// The mailbox a session has selected: message number `n` is `entries[n - 1]`.
#[derive(Debug)]
pub(crate) struct Selected {
    pub(crate) read_only: bool,
    pub(crate) uid_next: u32,
    pub(crate) entries: Vec<Entry>,
}

impl Selected {
    /// The number the client gives the last message, and the UID `*` stands for: the last one's, or `UIDNEXT` of
    /// an empty mailbox (RFC 9051 section 9, `seq-number`).
    pub(crate) fn star_uid(&self) -> u32 {
        self.entries.last().map_or(self.uid_next, |e| e.uid)
    }
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// The month number, 1 to 12, of a three-letter name in any case.
pub(crate) fn month_number(name: &str) -> Option<u8> {
    let at = MONTHS.iter().position(|m| m.eq_ignore_ascii_case(name))?;
    u8::try_from(at + 1).ok()
}

/// The UTC calendar day and time of a moment: year, month, day, hour, minute, second. A moment before 1970 reads as
/// 1970.
pub(crate) fn civil(time: SystemTime) -> (i64, u8, u8, u8, u8, u8) {
    let seconds = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX / 2));
    // Days since 1970-01-01 to a civil date, by the era arithmetic of the proleptic Gregorian calendar.
    let z = seconds.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let rest = seconds.rem_euclid(86_400);
    let small = |n: i64| u8::try_from(n).unwrap_or(0);
    (
        year,
        small(month),
        small(day),
        small(rest / 3600),
        small(rest / 60 % 60),
        small(rest % 60),
    )
}

/// `date-time` of INTERNALDATE, in UTC (RFC 9051 section 9).
pub(crate) fn internal_date(time: SystemTime) -> String {
    let (y, mo, d, h, mi, s) = civil(time);
    let month = MONTHS[usize::from(mo.clamp(1, 12)) - 1];
    format!("{d:2}-{month}-{y:04} {h:02}:{mi:02}:{s:02} +0000")
}

/// What a client has to be told after the mailbox moved on.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Changes {
    /// Message numbers, each as they stand after the ones before it were removed.
    pub(crate) expunged: Vec<u32>,
    /// The new count, when messages arrived.
    pub(crate) exists: Option<u32>,
    /// Message number, UID and flags of the ones whose flags another session changed.
    pub(crate) flags: Vec<(u32, u32, Flags)>,
}

/// Compare what a client was told with what the store holds now. `new` is in ascending order of UID. The result is
/// the entries to keep and what to tell.
pub(crate) fn reconcile(old: &[Entry], new: Vec<Entry>) -> (Vec<Entry>, Changes) {
    let present: HashMap<u32, usize> = new.iter().enumerate().map(|(i, e)| (e.uid, i)).collect();
    let before: HashMap<u32, Entry> = old.iter().map(|e| (e.uid, *e)).collect();
    let mut changes = Changes::default();
    let mut removed = 0usize;
    for (i, entry) in old.iter().enumerate() {
        if !present.contains_key(&entry.uid) {
            // The numbers of the messages after it have dropped by the ones removed before.
            let number = u32::try_from(i + 1 - removed).unwrap_or(u32::MAX);
            changes.expunged.push(number);
            removed += 1;
        }
    }
    if new.len() > old.len() - removed {
        changes.exists = u32::try_from(new.len()).ok();
    }
    for (i, entry) in new.iter().enumerate() {
        if before
            .get(&entry.uid)
            .is_some_and(|b| b.flags != entry.flags)
        {
            let number = u32::try_from(i + 1).unwrap_or(u32::MAX);
            changes.flags.push((number, entry.uid, entry.flags));
        }
    }
    (new, changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn entry(uid: u32, flags: Flags) -> Entry {
        Entry {
            uid,
            id: MessageId::from_str(&format!("{:016x}-{uid:x}", 1)).unwrap(),
            size: 1,
            arrived: SystemTime::UNIX_EPOCH,
            flags,
        }
    }

    #[test]
    fn removals_are_numbered_as_the_client_sees_them() {
        let old: Vec<Entry> = (1..=6).map(|u| entry(u, Flags::NONE)).collect();
        // Messages 2, 3 and 6 went and one came.
        let new = vec![
            entry(1, Flags::NONE),
            entry(4, Flags::NONE),
            entry(5, Flags::NONE),
            entry(7, Flags::NONE),
        ];
        let (kept, changes) = reconcile(&old, new);
        assert_eq!(kept.len(), 4);
        // Removing 2 makes the old 3 the new 2: the RFC's example of 3, 3, 5, 8 is the same arithmetic.
        assert_eq!(changes.expunged, [2, 2, 4]);
        assert_eq!(changes.exists, Some(4));
        assert_eq!(changes.flags.len(), 0);
    }

    #[test]
    fn a_flag_changed_elsewhere_is_reported_with_its_new_number() {
        let old = vec![entry(1, Flags::NONE), entry(2, Flags::NONE)];
        let new = vec![entry(2, Flags::SEEN)];
        let (_, changes) = reconcile(&old, new);
        assert_eq!(changes.expunged, [1]);
        assert_eq!(changes.exists, None);
        assert_eq!(changes.flags, [(1, 2, Flags::SEEN)]);
    }

    #[test]
    fn a_moment_is_a_calendar_date() {
        let at = |seconds| SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds);
        assert_eq!(civil(at(0)), (1970, 1, 1, 0, 0, 0));
        assert_eq!(civil(at(1_000_000_000)), (2001, 9, 9, 1, 46, 40));
        // The day after a leap day, and the last second of a year.
        assert_eq!(civil(at(951_868_800)), (2000, 3, 1, 0, 0, 0));
        assert_eq!(civil(at(1_230_767_999)), (2008, 12, 31, 23, 59, 59));
        assert_eq!(
            internal_date(at(1_000_000_000)),
            " 9-Sep-2001 01:46:40 +0000"
        );
        assert_eq!(
            internal_date(at(1_230_767_999)),
            "31-Dec-2008 23:59:59 +0000"
        );
        assert_eq!(month_number("sEp"), Some(9));
        assert_eq!(month_number("Sept"), None);
    }

    #[test]
    fn nothing_changed_tells_nothing() {
        let old = vec![entry(1, Flags::SEEN)];
        let (_, changes) = reconcile(&old, old.clone());
        assert_eq!(changes, Changes::default());
    }

    #[test]
    fn flags_are_named_and_read_back() {
        let all = flag_names(Flags::ALL);
        assert_eq!(
            all,
            ["\\Seen", "\\Answered", "\\Flagged", "\\Deleted", "\\Draft"]
        );
        assert_eq!(parse_flag(b"\\deleted"), FlagArg::System(Flags::DELETED));
        assert_eq!(parse_flag(b"$Junk"), FlagArg::Ignored);
        assert_eq!(parse_flag(b"\\Recent"), FlagArg::Recent);
        assert_eq!(parse_flag(b"\\*"), FlagArg::Invalid);
        assert_eq!(parse_flag(b"a b"), FlagArg::Invalid);
        assert_eq!(parse_flag(b""), FlagArg::Invalid);
    }
}
