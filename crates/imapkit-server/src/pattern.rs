//! The wildcards of a `LIST` pattern, matched in time linear in the pattern plus the name, and the budget of work
//! that one connection may ask for with them.
//!
//! A pattern is cut at its wildcards (`*` and `%` are alike here: the namespace has no hierarchy) into the runs of
//! octets between them. The first run is tied to the start of the name unless the pattern begins with a wildcard,
//! the last to its end unless the pattern ends with one, and each run in between is searched for, leftmost, after
//! the end of the one before it. Taking the leftmost place for each run is enough: a later place for a run never
//! leaves more room for the runs after it. Each search is a Knuth-Morris-Pratt scan with a failure table that is
//! made once for the command, so a folder costs at most its name's length in steps, plus one for each run, and
//! the pattern costs its own length (twice: one table is for `INBOX`, which is matched in any case).
//!
//! Steps are counted: a comparison of two octets is one step. The count is what [`Work`] is charged, and what the
//! tests assert, rather than any time.

use std::time::{Duration, Instant};

/// One run of octets between wildcards, with its failure table.
struct Run {
    octets: Vec<u8>,
    /// `fail[i]` is the length of the longest proper prefix of `octets[..=i]` that is also its suffix.
    fail: Vec<usize>,
}

/// The pattern for one way of comparing: exactly, or ignoring ASCII case.
// The flags are the facts about the pattern, which are independent.
#[allow(clippy::struct_excessive_bools)]
struct Compiled {
    fold: bool,
    runs: Vec<Run>,
    /// The pattern does not begin with a wildcard: its first run starts the name.
    tied_to_start: bool,
    /// The pattern does not end with a wildcard: its last run ends the name.
    tied_to_end: bool,
    /// The pattern has a wildcard.
    wild: bool,
}

fn is_wild(octet: u8) -> bool {
    matches!(octet, b'*' | b'%')
}

impl Compiled {
    fn new(pattern: &[u8], fold: bool, steps: &mut u64) -> Self {
        let mut runs = Vec::new();
        for part in pattern.split(|&o| is_wild(o)).filter(|p| !p.is_empty()) {
            let octets: Vec<u8> = if fold {
                part.to_ascii_lowercase()
            } else {
                part.to_vec()
            };
            let mut fail = vec![0; octets.len()];
            let mut k = 0;
            for i in 1..octets.len() {
                while k > 0 && octets[i] != octets[k] {
                    k = fail[k - 1];
                    *steps += 1;
                }
                *steps += 1;
                if octets[i] == octets[k] {
                    k += 1;
                }
                fail[i] = k;
            }
            *steps += 1;
            runs.push(Run { octets, fail });
        }
        Self {
            fold,
            runs,
            tied_to_start: pattern.first().is_some_and(|&o| !is_wild(o)),
            tied_to_end: pattern.last().is_some_and(|&o| !is_wild(o)),
            wild: pattern.iter().any(|&o| is_wild(o)),
        }
    }

    fn same(&self, run: u8, name: u8) -> bool {
        run == if self.fold {
            name.to_ascii_lowercase()
        } else {
            name
        }
    }

    fn is_prefix(&self, run: &Run, name: &[u8], steps: &mut u64) -> bool {
        run.octets.len() <= name.len()
            && run.octets.iter().zip(name).all(|(&r, &n)| {
                *steps += 1;
                self.same(r, n)
            })
    }

    fn is_suffix(&self, run: &Run, name: &[u8], steps: &mut u64) -> bool {
        run.octets.len() <= name.len()
            && self.is_prefix(run, &name[name.len() - run.octets.len()..], steps)
    }

    /// Where `run` ends in `name`, at its leftmost place.
    fn find(&self, run: &Run, name: &[u8], steps: &mut u64) -> Option<usize> {
        let mut k = 0;
        for (at, &n) in name.iter().enumerate() {
            loop {
                *steps += 1;
                if self.same(run.octets[k], n) {
                    k += 1;
                    break;
                }
                if k == 0 {
                    break;
                }
                k = run.fail[k - 1];
            }
            if k == run.octets.len() {
                return Some(at + 1);
            }
        }
        None
    }

    fn matches(&self, name: &[u8], steps: &mut u64) -> bool {
        *steps += 1;
        let runs = &self.runs;
        let Some(first) = runs.first() else {
            // Only wildcards match anything; no octet at all matches nothing but the empty name.
            return self.wild || name.is_empty();
        };
        if !self.wild {
            return first.octets.len() == name.len() && self.is_prefix(first, name, steps);
        }
        // The runs that float, and the part of the name they are searched in, once the tied ends are taken off.
        let (mut a, mut b) = (0, runs.len());
        let (mut from, mut to) = (0, name.len());
        if self.tied_to_start {
            if !self.is_prefix(first, name, steps) {
                return false;
            }
            from = first.octets.len();
            a = 1;
        }
        if self.tied_to_end && b > a {
            let last = &runs[b - 1];
            if name.len() - from < last.octets.len() || !self.is_suffix(last, name, steps) {
                return false;
            }
            to = name.len() - last.octets.len();
            b -= 1;
        }
        for run in &runs[a..b] {
            *steps += 1;
            match self.find(run, &name[from..to], steps) {
                Some(end) => from += end,
                None => return false,
            }
        }
        true
    }
}

/// A `LIST` pattern, made once for a command and matched against each folder.
pub(crate) struct Pattern {
    exact: Compiled,
    folded: Compiled,
    /// What making it cost, in steps.
    pub(crate) built: u64,
}

impl Pattern {
    pub(crate) fn new(pattern: &[u8]) -> Self {
        let mut built = 0;
        let exact = Compiled::new(pattern, false, &mut built);
        let folded = Compiled::new(pattern, true, &mut built);
        Self {
            exact,
            folded,
            built,
        }
    }

    /// Whether the pattern matches `name`, with octets compared exactly, or in any ASCII case when `fold` is set
    /// (the name `INBOX`). Adds what it cost to `steps`.
    pub(crate) fn matches(&self, name: &[u8], fold: bool, steps: &mut u64) -> bool {
        let compiled = if fold { &self.folded } else { &self.exact };
        compiled.matches(name, steps)
    }
}

/// What one connection may ask of the server in matching: a bucket that holds [`Work::BURST`] steps and takes back
/// [`Work::RATE`] each second. A command that finds it empty is answered late, by as long as it takes the bucket
/// to cover what the command used, and the next command is not read until then, so a client that pipelines `LIST`
/// commands is slowed to that rate. The bound is on the work and not on the octets sent: one command may be
/// cheap or dear, and the bucket does not guess which.
pub(crate) struct Work {
    /// Steps to spare, below zero when the connection owes.
    level: i64,
    at: Instant,
}

impl Work {
    /// The most steps that may be used at once after a rest.
    pub(crate) const BURST: i64 = 4_000_000;
    /// The steps given back each second: well under a hundredth of a core's time at a few nanoseconds a step.
    pub(crate) const RATE: i64 = 4_000_000;

    pub(crate) fn new(now: Instant) -> Self {
        Self {
            level: Self::BURST,
            at: now,
        }
    }

    /// Use `steps` at `now`, and say how long the answer is to wait for the bucket to cover them.
    pub(crate) fn charge(&mut self, steps: u64, now: Instant) -> Duration {
        let rested = now.saturating_duration_since(self.at);
        self.at = self.at.max(now);
        let back = i64::try_from(rested.as_micros().saturating_mul(Self::RATE as u128) / 1_000_000)
            .unwrap_or(i64::MAX);
        let used = i64::try_from(steps).unwrap_or(i64::MAX);
        self.level = self.level.saturating_add(back).min(Self::BURST);
        self.level = self.level.saturating_sub(used);
        if self.level >= 0 {
            return Duration::ZERO;
        }
        let owed = u64::try_from(-self.level).unwrap_or(u64::MAX);
        Duration::from_micros(owed.saturating_mul(1_000_000) / Self::RATE.unsigned_abs())
    }
}

#[cfg(test)]
mod tests {
    use super::{Pattern, Work};
    use std::time::{Duration, Instant};

    /// The plain dynamic program that the matcher replaces: a set of reachable positions in the name.
    fn reference(pattern: &[u8], name: &[u8], fold: bool) -> bool {
        let mut reach = vec![false; name.len() + 1];
        reach[0] = true;
        for &c in pattern {
            let mut next = vec![false; name.len() + 1];
            for from in (0..=name.len()).filter(|&j| reach[j]) {
                if matches!(c, b'*' | b'%') {
                    next[from..].fill(true);
                } else if name.get(from).is_some_and(|&n| {
                    if fold {
                        n.eq_ignore_ascii_case(&c)
                    } else {
                        n == c
                    }
                }) {
                    next[from + 1] = true;
                }
            }
            reach = next;
        }
        reach[name.len()]
    }

    fn found(pattern: &str, name: &str, fold: bool) -> bool {
        Pattern::new(pattern.as_bytes()).matches(name.as_bytes(), fold, &mut 0)
    }

    #[test]
    fn the_matcher_agrees_with_the_dynamic_program_on_every_short_string() {
        // Every pattern and name of up to six octets over a small alphabet, wildcards and case included.
        let alphabet = *b"abA*%";
        let mut strings: Vec<Vec<u8>> = vec![Vec::new()];
        let mut at = 0;
        for _ in 0..6 {
            let end = strings.len();
            for i in at..end {
                for &o in &alphabet {
                    let mut s = strings[i].clone();
                    s.push(o);
                    strings.push(s);
                }
            }
            at = end;
        }
        let names: Vec<&Vec<u8>> = strings
            .iter()
            .filter(|s| s.iter().all(|o| !matches!(o, b'*' | b'%')) && s.len() <= 5)
            .collect();
        let mut checked = 0;
        for pattern in strings.iter().filter(|s| s.len() <= 5) {
            let compiled = Pattern::new(pattern);
            for name in &names {
                for fold in [false, true] {
                    assert_eq!(
                        compiled.matches(name, fold, &mut 0),
                        reference(pattern, name, fold),
                        "{:?} on {:?} (fold {fold})",
                        String::from_utf8_lossy(pattern),
                        String::from_utf8_lossy(name)
                    );
                    checked += 1;
                }
            }
        }
        assert!(checked > 100_000, "{checked}");
    }

    #[test]
    fn a_run_is_found_where_the_first_try_fails() {
        // The leftmost place of a run is the one that leaves most room: a partial match must not hide it.
        assert!(found("*aab*", "aaaab", false));
        assert!(found("a*aab", "aaaab", false));
        assert!(found("*abab*c", "xababab-c", false));
        assert!(!found("*abab*c", "xababab-d", false));
        // The tied ends do not overlap.
        assert!(!found("ab*ba", "aba", false));
        assert!(found("ab*ba", "abba", false));
        assert!(found("ab%ba", "ab-ba", false));
        assert!(found("*", "", false));
        assert!(!found("a", "", false));
        assert!(found("", "", false));
    }

    /// The steps a pattern and one name cost.
    fn cost(pattern: &[u8], name: &[u8]) -> (u64, u64) {
        let compiled = Pattern::new(pattern);
        let mut steps = 0;
        compiled.matches(name, false, &mut steps);
        (compiled.built, steps)
    }

    #[test]
    fn a_pattern_costs_its_length_and_a_name_costs_its_own_whatever_the_pattern() {
        // The worst of the old matcher: 255 octets of name, and 512 of pattern that are runs of `a` and wildcards.
        let name = vec![b'a'; 255];
        let mut pattern = Vec::new();
        while pattern.len() + 2 <= 510 {
            pattern.extend_from_slice(b"a*");
        }
        pattern.push(b'b');
        let (built, steps) = cost(&pattern, &name);
        assert!(built <= 4 * pattern.len() as u64 + 8, "built in {built}");
        // Each octet of the name is looked at about once, and each run is begun once.
        assert!(
            steps <= 2 * name.len() as u64 + pattern.len() as u64,
            "matched in {steps}"
        );
        // One long run that nearly matches everywhere is the worst for a search that restarts.
        let mut pattern = vec![b'*'];
        pattern.extend(std::iter::repeat_n(b'a', 100));
        pattern.extend_from_slice(b"b*");
        let (built, steps) = cost(&pattern, &name);
        assert!(built <= 4 * pattern.len() as u64 + 8, "built in {built}");
        assert!(steps <= 2 * name.len() as u64 + 8, "matched in {steps}");
        // And the same for a name that is not a run of one octet.
        let name: Vec<u8> = (0..255u32)
            .map(|i| b'a' + u8::try_from(i % 2).unwrap())
            .collect();
        let (_, steps) = cost(&pattern, &name);
        assert!(steps <= 2 * name.len() as u64 + 8, "matched in {steps}");
    }

    #[test]
    fn the_work_bucket_lets_a_burst_through_and_then_slows_to_its_rate() {
        let start = Instant::now();
        let mut work = Work::new(start);
        // A whole burst at once costs no wait.
        assert_eq!(work.charge(Work::BURST as u64, start), Duration::ZERO);
        // The next step is owed: the wait is the time to take back what was used, no more.
        let wait = work.charge(Work::RATE as u64 / 2, start);
        assert_eq!(wait, Duration::from_millis(500));
        // A client that keeps asking at once owes more each time, in proportion.
        let wait = work.charge(Work::RATE as u64 / 2, start);
        assert_eq!(wait, Duration::from_secs(1));
        // A rest of that long pays the debt, and no more than a burst is ever kept.
        let later = start + Duration::from_secs(1);
        assert_eq!(work.charge(0, later), Duration::ZERO);
        let much_later = later + Duration::from_secs(3600);
        assert_eq!(work.charge(Work::BURST as u64, much_later), Duration::ZERO);
        assert_eq!(
            work.charge(Work::RATE as u64 / 4, much_later),
            Duration::from_millis(250)
        );
    }
}
