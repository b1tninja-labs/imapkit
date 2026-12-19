//! The commands about mailboxes as a whole: `NAMESPACE`, `LIST`, `LSUB`, `STATUS`, `CREATE`, `DELETE`, `RENAME`,
//! `SUBSCRIBE` and `UNSUBSCRIBE`.
//!
//! The namespace is flat. The store gives no meaning to any character of a folder name (a `/` is an ordinary
//! character, and renaming `a` does not rename `a/b`), so the hierarchy delimiter is `NIL` (RFC 9051 sections 6.3.9
//! and 6.3.10): no name has children, `%` and `*` match alike, and `RENAME` has no inferior names to rename.
//! Every mailbox is subscribed: the server keeps no list of its own.

use mxkit_host::Folder;

use imapkit::{MailboxStatus, Namespace, Namespaces};

use super::{Connection, Data, Flags, MailboxList, Next, Status, StoreError, Value, io};

/// The longest pattern of a `LIST` that is matched. A pattern is matched against every folder, a step for each
/// octet of it and each octet of the name; one longer than this is silently ignored (RFC 9051 section 6.3.9: a
/// pattern the server does not accept gives no responses and an `OK`).
const MAX_PATTERN: usize = 512;

/// Whether `pattern` matches `name`: `*` and `%` match any run of octets, `%` too as there is no delimiter. Octets
/// are compared exactly, except that `INBOX` is `INBOX` in any case (`fold`).
fn wildcard(pattern: &[u8], name: &[u8], fold: bool) -> bool {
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

impl Connection<'_> {
    /// The folder an argument names. `Err` holds the answer that was sent for a name that is no folder's: `BAD` for
    /// one that is not a mailbox name, and `NO` with `code` and `text` for one a folder cannot have.
    pub(super) fn named(
        &mut self,
        value: Option<&Value>,
        code: &str,
        text: &str,
    ) -> io::Result<Result<Folder, Next>> {
        let Some(name) = self.mailbox_name(value) else {
            return self.bad("mailbox name expected").map(Err);
        };
        match Folder::new(&name) {
            Ok(folder) => Ok(Ok(folder)),
            Err(_) => self.no(code, text).map(Err),
        }
    }

    /// The `LIST` response of a folder. It has no children and no delimiter. `None` for a name that cannot be written
    /// to this client.
    pub(super) fn list_entry(&self, folder: &Folder) -> Option<MailboxList> {
        Some(MailboxList {
            attributes: vec!["\\HasNoChildren".into()],
            delimiter: None,
            name: self.wire_name(folder.name())?,
            extended: None,
        })
    }

    pub(super) fn namespace(&mut self) -> io::Result<Next> {
        let personal = Namespace {
            prefix: Vec::new(),
            delimiter: None,
            extensions: Vec::new(),
        };
        self.say(&Data::Namespace(Namespaces {
            personal: vec![personal],
            ..Namespaces::default()
        }))?;
        self.ok("NAMESPACE completed")
    }

    /// `LIST` and `LSUB`, in their plain form. Every folder is subscribed, so they answer alike.
    pub(super) fn list(&mut self, args: &[Value], subscribed: bool) -> io::Result<Next> {
        let text = |i: usize| match args.get(i) {
            Some(v) => v.as_astring().map(<[u8]>::to_vec),
            None => None,
        };
        let (Some(reference), Some(pattern), 2) = (text(0), text(1), args.len()) else {
            return self.no("CANNOT", "only the plain form of LIST is offered");
        };
        let word = |entry| {
            if subscribed {
                Data::Lsub(entry)
            } else {
                Data::List(entry)
            }
        };
        if pattern.is_empty() {
            // The hierarchy delimiter of the reference, which is `NIL`: there is no hierarchy (RFC 9051 section
            // 6.3.9).
            let root = MailboxList {
                attributes: vec!["\\Noselect".into()],
                delimiter: None,
                name: Vec::new(),
                extended: None,
            };
            self.say(&word(root))?;
            return self.ok("completed");
        }
        let (Some(reference), Some(pattern)) =
            (self.name_text(&reference), self.name_text(&pattern))
        else {
            return self.bad("mailbox name expected");
        };
        let full = reference + &pattern;
        if full.len() > MAX_PATTERN {
            return self.ok("completed");
        }
        let account = self.who()?;
        let folders = match self.shared.store.folders(&account) {
            Ok(folders) => folders,
            Err(e) => return self.failed(e),
        };
        for folder in folders {
            if let Some(next) = self.interrupted() {
                return Ok(next);
            }
            let fold = folder == Folder::inbox();
            if !wildcard(full.as_bytes(), folder.name().as_bytes(), fold) {
                continue;
            }
            if let Some(entry) = self.list_entry(&folder) {
                self.say(&word(entry))?;
            }
        }
        self.ok("completed")
    }

    /// Every folder is subscribed and none can be unsubscribed: the server keeps no subscriptions of its own. A name
    /// that is no folder is not subscribed to and is no error to unsubscribe from (RFC 9051 section 6.3.8).
    pub(super) fn subscribe(&mut self, args: &[Value], subscribe: bool) -> io::Result<Next> {
        if args.len() != 1 {
            return self.bad("mailbox name expected");
        }
        let Some(name) = self.mailbox_name(args.first()) else {
            return self.bad("mailbox name expected");
        };
        let account = self.who()?;
        let exists = match self.shared.store.folders(&account) {
            Ok(folders) => Folder::new(&name).is_ok_and(|f| folders.contains(&f)),
            Err(e) => return self.failed(e),
        };
        match (exists, subscribe) {
            (true, true) | (false, false) => self.ok("completed"),
            (false, true) => self.no("NONEXISTENT", "no such mailbox"),
            (true, false) => self.no("CANNOT", "every mailbox stays subscribed"),
        }
    }

    pub(super) fn status(&mut self, args: &[Value]) -> io::Result<Next> {
        let (Some(Value::List(items)), 2) = (args.get(1), args.len()) else {
            return self.bad("mailbox name and items expected");
        };
        let folder = match self.named(args.first(), "NONEXISTENT", "no such mailbox")? {
            Ok(folder) => folder,
            Err(next) => return Ok(next),
        };
        let account = self.who()?;
        let listing = match self.shared.store.list(&account, &folder) {
            Ok(listing) => listing,
            Err(e) => return self.failed(e),
        };
        let count = |keep: &dyn Fn(Flags) -> bool| {
            u32::try_from(listing.messages.iter().filter(|m| keep(m.flags)).count())
                .unwrap_or(u32::MAX)
        };
        let Some(name) = self.wire_name(folder.name()) else {
            return self.no("NONEXISTENT", "no such mailbox");
        };
        let mut status = MailboxStatus {
            name,
            ..MailboxStatus::default()
        };
        for item in items {
            let Some(word) = item.as_astring().map(<[u8]>::to_ascii_uppercase) else {
                return self.bad("unknown status item");
            };
            match word.as_slice() {
                b"MESSAGES" => status.messages = Some(count(&|_| true)),
                b"RECENT" => status.recent = Some(0),
                b"UIDNEXT" => status.uid_next = Some(listing.uid_next),
                b"UIDVALIDITY" => status.uid_validity = Some(listing.uid_validity),
                b"UNSEEN" => status.unseen = Some(count(&|f| !f.contains(Flags::SEEN))),
                b"DELETED" => status.deleted = Some(count(&|f| f.contains(Flags::DELETED))),
                b"SIZE" => status.size = Some(listing.messages.iter().map(|m| m.size).sum()),
                _ => return self.bad("unknown status item"),
            }
        }
        self.say(&Data::MailboxStatus(status))?;
        self.ok("completed")
    }

    pub(super) fn create(&mut self, args: &[Value]) -> io::Result<Next> {
        let [one] = args else {
            return self.bad("mailbox name expected");
        };
        let folder = match self.named(Some(one), "CANNOT", "not a usable mailbox name")? {
            Ok(folder) => folder,
            Err(next) => return Ok(next),
        };
        if folder == Folder::inbox() {
            return self.no("ALREADYEXISTS", "the mailbox exists");
        }
        let account = self.who()?;
        match self.shared.store.create_folder(&account, &folder) {
            Ok(()) => self.ok("CREATE completed"),
            Err(e) => self.failed(e),
        }
    }

    /// `DELETE`. The store removes a folder that holds no message; one that does is refused, and the client is told
    /// to empty it first, so that no message is lost to a command that did not say so. The folder this session has
    /// selected is in use.
    pub(super) fn delete(&mut self, args: &[Value]) -> io::Result<Next> {
        let [one] = args else {
            return self.bad("mailbox name expected");
        };
        let folder = match self.named(Some(one), "NONEXISTENT", "no such mailbox")? {
            Ok(folder) => folder,
            Err(next) => return Ok(next),
        };
        if folder == Folder::inbox() {
            return self.no("CANNOT", "INBOX cannot be deleted");
        }
        if self.selected.as_ref().is_some_and(|s| s.folder == folder) {
            return self.no("INUSE", "the mailbox is selected");
        }
        let account = self.who()?;
        match self.shared.store.remove_folder(&account, &folder) {
            Ok(()) => self.ok("DELETE completed"),
            Err(StoreError::FolderNotEmpty) => self.done(
                Status::No,
                None,
                "the mailbox holds messages: move or delete them first",
            ),
            Err(e) => self.failed(e),
        }
    }

    /// `RENAME`. `INBOX` is not renamed: RFC 9051 section 6.3.6 has a rename of it move the messages to a new
    /// mailbox and leave it empty, which the store cannot do as one step, and allows a server to answer `NO`.
    pub(super) fn rename(&mut self, args: &[Value]) -> io::Result<Next> {
        let [from, to] = args else {
            return self.bad("two mailbox names expected");
        };
        let from = match self.named(Some(from), "NONEXISTENT", "no such mailbox")? {
            Ok(folder) => folder,
            Err(next) => return Ok(next),
        };
        let to = match self.named(Some(to), "CANNOT", "not a usable mailbox name")? {
            Ok(folder) => folder,
            Err(next) => return Ok(next),
        };
        if from == Folder::inbox() {
            return self.no("CANNOT", "INBOX cannot be renamed");
        }
        if to == Folder::inbox() {
            return self.no("ALREADYEXISTS", "the mailbox exists");
        }
        if self.selected.as_ref().is_some_and(|s| s.folder == from) {
            return self.no("INUSE", "the mailbox is selected");
        }
        let account = self.who()?;
        match self.shared.store.rename_folder(&account, &from, &to) {
            Ok(()) => self.ok("RENAME completed"),
            Err(e) => self.failed(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::wildcard;

    #[test]
    fn list_patterns_match_names_and_inbox_in_any_case() {
        for (pattern, name, fold, matches) in [
            ("*", "INBOX", true, true),
            ("%", "INBOX", true, true),
            ("INBOX", "INBOX", true, true),
            ("inbox", "INBOX", true, true),
            ("IN%", "INBOX", true, true),
            ("I*X", "INBOX", true, true),
            ("INBOX/*", "INBOX", true, false),
            ("INBOX%", "INBOX", true, true),
            ("Sent", "INBOX", true, false),
            ("", "INBOX", true, false),
            ("INBO", "INBOX", true, false),
            // No hierarchy: a `/` is a character, and `%` matches it.
            ("a/%", "a/b/c", false, true),
            ("%/c", "a/b/c", false, true),
            ("a/b", "a/b/c", false, false),
            // Other names are matched exactly.
            ("sent", "Sent", false, false),
            ("Sent", "Sent", false, true),
            ("S%t", "Sent", false, true),
            ("**", "", false, true),
        ] {
            assert_eq!(
                wildcard(pattern.as_bytes(), name.as_bytes(), fold),
                matches,
                "{pattern} on {name}"
            );
        }
    }
}
