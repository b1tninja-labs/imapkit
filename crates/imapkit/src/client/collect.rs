//! What a command collects from untagged responses until it completes.

use alloc::vec::Vec;

use super::{Client, ClientError, CommandKind, Pending};
use crate::error::{Error, Oversize};
use crate::response::{Data, MailboxList, MailboxStatus, Namespaces};
use crate::value::{Value, number};

/// What the server sent in answer to the command that completed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Reply {
    /// The command collects nothing, or the server sent nothing for it.
    #[default]
    None,
    /// The mailboxes a `LIST` named, in the order received.
    List(Vec<MailboxList>),
    /// The answer to a `STATUS`.
    Status(MailboxStatus),
    /// What a `SEARCH` or `UID SEARCH` matched.
    Search(SearchResult),
    /// The answer to a `NAMESPACE`.
    Namespace(Namespaces),
}

impl Reply {
    pub(super) fn for_command(kind: CommandKind) -> Self {
        match kind {
            CommandKind::List => Self::List(Vec::new()),
            CommandKind::Search => Self::Search(SearchResult::default()),
            CommandKind::UidSearch => Self::Search(SearchResult {
                uid: true,
                ..SearchResult::default()
            }),
            _ => Self::None,
        }
    }
}

/// The messages a search matched, from a `SEARCH` or an `ESEARCH` response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchResult {
    /// Whether the numbers are UIDs, which the command decides.
    pub uid: bool,
    /// Inclusive ranges, in the order received. The server chose them, so a single range may cover billions.
    pub ranges: Vec<(u32, u32)>,
    /// The highest mod-sequence of the matches, when the server said.
    pub modseq: Option<u64>,
}

impl SearchResult {
    /// The numbers matched, one at a time.
    pub fn ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.ranges.iter().flat_map(|&(a, b)| a..=b)
    }

    /// Add a range, joining it to the last one when it continues it.
    fn add(&mut self, a: u32, b: u32) {
        match self.ranges.last_mut() {
            Some((_, end)) if end.checked_add(1) == Some(a) => *end = b,
            _ => self.ranges.push((a, b)),
        }
    }
}

/// Read the `ALL` set of an `ESEARCH` response, which holds no `*`.
fn ranges(set: &str, out: &mut SearchResult) -> Result<(), Error> {
    let id = |text: &str| {
        number(text.as_bytes())
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n > 0)
            .ok_or(Error::Syntax("bad set in ESEARCH"))
    };
    for element in set.split(',') {
        let (a, b) = element.split_once(':').unwrap_or((element, element));
        let (a, b) = (id(a)?, id(b)?);
        out.add(a.min(b), a.max(b));
    }
    Ok(())
}

/// Roughly the memory a tree takes, to bound what is retained. The tree's depth was bounded when it was read.
fn weight(value: &Value) -> usize {
    32 + match value {
        Value::Atom(s) | Value::Quoted(s) | Value::Literal { data: s, .. } => s.len(),
        Value::Streamed { .. } => 0,
        Value::List(l) => l.iter().map(weight).sum(),
    }
}

/// Whether two wire names are the same mailbox; `INBOX` has no case (RFC 9051 section 5.1).
fn same_mailbox(a: &[u8], b: &[u8]) -> bool {
    a == b || (a.eq_ignore_ascii_case(b"INBOX") && b.eq_ignore_ascii_case(b"INBOX"))
}

/// Count `octets` more as held for a command.
fn hold(p: &mut Pending, octets: usize, limit: usize) -> Result<(), ClientError> {
    p.held = p.held.saturating_add(octets);
    if p.held > limit {
        return Err(Error::TooLarge(Oversize::Total).into());
    }
    Ok(())
}

impl Client {
    /// Keep `data` for the command in progress that asked for it, and give it back when none did.
    pub(super) fn collect(&mut self, data: Data) -> Result<Option<Data>, ClientError> {
        let (limit, entries) = (self.limits.total, self.limits.nodes);
        match data {
            Data::List(list) => {
                for p in &mut self.pending {
                    let Reply::List(all) = &mut p.reply else {
                        continue;
                    };
                    if all.len() >= entries {
                        return Err(Error::TooLarge(Oversize::Nodes).into());
                    }
                    let octets = 64
                        + list.name.len()
                        + list.attributes.iter().map(|a| 32 + a.len()).sum::<usize>()
                        + list.extended.as_ref().map_or(0, weight);
                    all.push(list);
                    hold(p, octets, limit)?;
                    return Ok(None);
                }
                Ok(Some(Data::List(list)))
            }
            Data::MailboxStatus(status) => {
                let asked = self.pending.iter_mut().find(|p| {
                    p.kind == CommandKind::Status && same_mailbox(&p.mailbox, &status.name)
                });
                match asked {
                    Some(p) => {
                        p.reply = Reply::Status(status);
                        Ok(None)
                    }
                    None => Ok(Some(Data::MailboxStatus(status))),
                }
            }
            Data::Namespace(namespaces) => {
                let asked = self
                    .pending
                    .iter_mut()
                    .find(|p| p.kind == CommandKind::Namespace);
                match asked {
                    Some(p) => {
                        p.reply = Reply::Namespace(namespaces);
                        Ok(None)
                    }
                    None => Ok(Some(Data::Namespace(namespaces))),
                }
            }
            Data::Search { ids, modseq } => {
                for p in &mut self.pending {
                    let Reply::Search(result) = &mut p.reply else {
                        continue;
                    };
                    let before = result.ranges.len();
                    for &id in &ids {
                        result.add(id, id);
                    }
                    result.modseq = modseq.or(result.modseq);
                    let added = result.ranges.len() - before;
                    hold(p, added * 8, limit)?;
                    return Ok(None);
                }
                Ok(Some(Data::Search { ids, modseq }))
            }
            Data::Esearch(esearch) => {
                for p in &mut self.pending {
                    let ours = alloc::format!("{}", p.tag);
                    let Reply::Search(result) = &mut p.reply else {
                        continue;
                    };
                    // RFC 9051 section 7.3.4: the correlator names the command that asked.
                    if esearch.tag.as_ref().is_some_and(|t| *t != ours.as_bytes()) {
                        continue;
                    }
                    let before = result.ranges.len();
                    if let Some(all) = &esearch.all {
                        ranges(all, result)?;
                    }
                    let added = result.ranges.len() - before;
                    hold(p, added * 8, limit)?;
                    return Ok(None);
                }
                Ok(Some(Data::Esearch(esearch)))
            }
            Data::Enabled(names) => {
                if names.iter().any(|n| n.eq_ignore_ascii_case("IMAP4rev2")) {
                    for p in &mut self.pending {
                        p.enabled |= p.kind == CommandKind::Enable;
                    }
                }
                Ok(Some(Data::Enabled(names)))
            }
            other => Ok(Some(other)),
        }
    }
}
