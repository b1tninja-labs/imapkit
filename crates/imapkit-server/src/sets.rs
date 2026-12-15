//! Sequence sets and UID sets (RFC 9051 section 9, `sequence-set`).

use std::fmt::Write;

/// Most ranges one set may name: a client that names more is refused.
const MAX_RANGES: usize = 4096;

/// One end of a range: a number, or `*` for the largest in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Number(u32),
    Star,
}

/// A parsed set. Nothing here depends on the mailbox until it is resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Set(Vec<(End, End)>);

fn end(text: &[u8]) -> Option<End> {
    if text == b"*" {
        return Some(End::Star);
    }
    if text.is_empty() || !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n: u32 = std::str::from_utf8(text).ok()?.parse().ok()?;
    // 0 is not a number of a message, and the largest value is kept free.
    (n > 0 && n < u32::MAX).then_some(End::Number(n))
}

impl Set {
    /// Read `1:3,7,9:*`. `None` when it is not a set, or names too many ranges.
    pub(crate) fn parse(text: &[u8]) -> Option<Self> {
        let mut ranges = Vec::new();
        for part in text.split(|&b| b == b',') {
            if ranges.len() >= MAX_RANGES {
                return None;
            }
            let (from, to) = if let Some(colon) = part.iter().position(|&b| b == b':') {
                (end(&part[..colon])?, end(&part[colon + 1..])?)
            } else {
                let one = end(part)?;
                (one, one)
            };
            ranges.push((from, to));
        }
        Some(Self(ranges))
    }

    /// The largest number the set names outright. A sequence set that names one above the number of messages is
    /// refused (RFC 9051 section 9, `seq-number`).
    pub(crate) fn highest(&self) -> u32 {
        self.0
            .iter()
            .flat_map(|&(a, b)| [a, b])
            .filter_map(|e| match e {
                End::Number(n) => Some(n),
                End::Star => None,
            })
            .max()
            .unwrap_or(0)
    }

    /// Whether `n` is in the set, `*` standing for `star`.
    pub(crate) fn contains(&self, n: u32, star: u32) -> bool {
        let value = |e: End| match e {
            End::Number(n) => n,
            End::Star => star,
        };
        self.0.iter().any(|&(a, b)| {
            let (a, b) = (value(a), value(b));
            (a.min(b)..=a.max(b)).contains(&n)
        })
    }
}

/// `1:3,5` for numbers in ascending order.
pub(crate) fn render(numbers: &[u32]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < numbers.len() {
        let mut j = i;
        while j + 1 < numbers.len() && numbers[j + 1] == numbers[j] + 1 {
            j += 1;
        }
        if !out.is_empty() {
            out.push(',');
        }
        if j > i {
            let _ = write!(out, "{}:{}", numbers[i], numbers[j]);
        } else {
            let _ = write!(out, "{}", numbers[i]);
        }
        i = j + 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sets_are_read_and_matched() {
        let set = Set::parse(b"1:3,7,9:*").unwrap();
        let hits: Vec<u32> = (1..=12).filter(|&n| set.contains(n, 11)).collect();
        assert_eq!(hits, [1, 2, 3, 7, 9, 10, 11]);
        // Either order of a range is the same range.
        let set = Set::parse(b"4:2").unwrap();
        assert!(set.contains(3, 9));
        assert_eq!(set.highest(), 4);
        assert_eq!(Set::parse(b"*").unwrap().highest(), 0);
    }

    #[test]
    fn what_is_not_a_set_is_refused() {
        for text in [
            &b""[..],
            b"0",
            b"1,",
            b",1",
            b"1:",
            b"a",
            b"1:2:3",
            b"-1",
            b"4294967295",
            b"99999999999",
        ] {
            assert_eq!(Set::parse(text), None, "{text:?}");
        }
        let many = vec!["1"; MAX_RANGES + 1].join(",");
        assert_eq!(Set::parse(many.as_bytes()), None);
    }

    #[test]
    fn numbers_are_written_as_a_set() {
        assert_eq!(render(&[]), "");
        assert_eq!(render(&[1, 2, 3, 5, 7, 8]), "1:3,5,7:8");
    }
}
