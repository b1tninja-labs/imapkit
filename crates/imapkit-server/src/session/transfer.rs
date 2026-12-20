//! The commands that put messages into a folder: `APPEND`, `COPY` and `MOVE`, and their `UID` forms.
//!
//! What a command leaves behind is the store's to keep whole: `APPEND` is one call that writes aside and publishes
//! at the end, `COPY` is one call for each message and is undone if a later one fails, and `MOVE` is one call for
//! each message that is either done or not (RFC 9051 section 6.4.8 allows a `MOVE` to stop part way).
//!
//! Every call that names a message names the selected folder too (`copy_to_from`, `move_to_from`): the session's view
//! of the folder may be old, and a message another session has taken out of it is not this command's to touch. The
//! store checks under its lock, and answers [`StoreError::NoSuchMessage`] for it.

use std::collections::HashMap;

use imapkit::StatusLine;
use mxkit_host::Folder;

use crate::mailbox::valid_date_time;
use crate::sets;

use super::{
    Account, Code, Connection, Data, Entry, Expiry, FlagArg, Flags, HashSet, MessageId, Next,
    Status, StoreError, Value, code, io, log, parse_flag,
};

/// What became of a message that was moved.
enum Placed {
    /// It is in the folder, and has this UID there.
    Uid(u32),
    /// A copy of it was made in the folder it is in, which has this identifier; its UID is looked up.
    Copy(MessageId),
}

impl Connection<'_> {
    /// `APPEND`: one message, from the literal, into any folder. The store reads at most the bound of `max-append`
    /// (and `max-message`) octets, and the framer refused a longer literal before it was sent. The flags are kept
    /// as far as the store has room for them; keywords are not, as in `STORE`. The date is read and checked and not
    /// kept: the store gives a message the time it arrived (RFC 9051 section 6.3.12 says the date SHOULD be set).
    pub(super) fn append(&mut self, args: &[Value]) -> io::Result<Next> {
        let Some((Value::Literal { data, binary }, head)) = args.split_last() else {
            return self.bad("a message literal expected");
        };
        if *binary {
            return self.bad("BINARY is not offered");
        }
        let Some((mailbox, rest)) = head.split_first() else {
            return self.bad("a mailbox name and a message expected");
        };
        if data.is_empty() {
            return self.no("CANNOT", "an empty message is not a message");
        }
        let (list, date) = match rest {
            [] => (None, None),
            [Value::List(list)] => (Some(list), None),
            [Value::Quoted(date)] => (None, Some(date)),
            [Value::List(list), Value::Quoted(date)] => (Some(list), Some(date)),
            _ => return self.bad("flags, a date and a message expected"),
        };
        if date.is_some_and(|d| !valid_date_time(d)) {
            return self.bad("not a date-time");
        }
        let mut flags = Flags::NONE;
        for name in list.into_iter().flatten() {
            match name.as_astring().map(parse_flag) {
                Some(FlagArg::System(f)) => flags |= f,
                // A keyword cannot be kept, and `\Recent` is the server's alone: neither is an error.
                Some(FlagArg::Ignored | FlagArg::Recent) => {}
                Some(FlagArg::Invalid) | None => return self.bad("not a flag"),
            }
        }
        let folder = match self.named(Some(mailbox), "CANNOT", "not a usable mailbox name")? {
            Ok(folder) => folder,
            Err(next) => return Ok(next),
        };
        let account = self.who()?;
        let bound = self.shared.settings.append_bound();
        let mut reader: &[u8] = data;
        let id = match self
            .shared
            .store
            .append(&account, &folder, flags, &mut reader, bound)
        {
            Ok(id) => id,
            Err(StoreError::NoSuchFolder) => {
                return self.no("TRYCREATE", "no such mailbox");
            }
            Err(e) => return self.failed(e),
        };
        // The UID the message has, to say so (RFC 4315 section 3). A store that cannot be asked, or no longer lists
        // the message, leaves the plain `OK`.
        let placed = self.uid_of(&account, &folder, &[id]);
        if self.selected.as_ref().is_some_and(|s| s.folder == folder) && self.sync()? == Next::Close
        {
            return Ok(Next::Close);
        }
        match placed {
            Some((validity, uids)) if matches!(uids[..], [Some(_)]) => self.done(
                Status::Ok,
                Some(Code::AppendUid {
                    validity,
                    uids: sets::render(&uids.into_iter().flatten().collect::<Vec<_>>()),
                }),
                "APPEND completed",
            ),
            _ => self.ok("APPEND completed"),
        }
    }

    /// The UIDVALIDITY of a folder and the UID of each of the messages `ids` there, in the order of `ids`: `None` for
    /// one that is not listed (it has gone, or the store lists fewer than it holds).
    fn uid_of(
        &self,
        account: &Account,
        folder: &Folder,
        ids: &[MessageId],
    ) -> Option<(u32, Vec<Option<u32>>)> {
        let listing = self.shared.store.list(account, folder).ok()?;
        let uids: HashMap<MessageId, u32> =
            listing.messages.iter().map(|m| (m.id, m.uid)).collect();
        Some((
            listing.uid_validity,
            ids.iter().map(|id| uids.get(id).copied()).collect(),
        ))
    }

    /// The answer to a copy or a move that stopped on `error`, with what could not be undone, if anything.
    fn transfer_failed(&mut self, error: StoreError, left: usize) -> io::Result<Next> {
        if left > 0 {
            log::limited(
                log::Kind::Store,
                format_args!("a failed copy left {left} messages"),
            );
            return self.done(
                Status::No,
                Some(code("SERVERBUG")),
                &format!("the copy failed and {left} copies could not be removed"),
            );
        }
        match error {
            StoreError::NoSuchFolder => self.no("TRYCREATE", "no such mailbox"),
            other => self.failed(other),
        }
    }

    /// Remove the copies of a command that did not finish, newest first. A copy that is gone already is not left.
    /// Returns how many could not be removed.
    fn undo(&self, account: &Account, made: &[MessageId]) -> usize {
        made.iter()
            .rev()
            .filter(|id| {
                !matches!(
                    self.shared.store.remove(account, **id),
                    Ok(()) | Err(StoreError::NoSuchMessage)
                )
            })
            .count()
    }

    /// `COPY` and `MOVE` with sequence numbers or, with `by_uid`, with UIDs.
    ///
    /// `COPY` is all or nothing (RFC 9051 section 6.4.7 forbids a partial copy): each message is one call of the
    /// store, and if one fails, or a stop comes, the copies made are removed again. That is the best the store
    /// allows, as it has no call for a batch; if a copy cannot be removed the answer says how many remain. A message
    /// that another session removed meanwhile is not copied and is no failure.
    ///
    /// `MOVE` is one call of the store for each message, which either moves it or leaves it. It may stop part way,
    /// as the RFC allows: what was moved is told (`COPYUID`, then `EXPUNGE`), and the command ends `NO`.
    pub(super) fn transfer(
        &mut self,
        args: &[Value],
        by_uid: bool,
        moving: bool,
    ) -> io::Result<Next> {
        let [set, target] = args else {
            return self.bad("a message set and a mailbox expected");
        };
        let dest = match self.named(Some(target), "CANNOT", "not a usable mailbox name")? {
            Ok(folder) => folder,
            Err(next) => return Ok(next),
        };
        let indices = match self.indices(Some(set), by_uid) {
            Ok(indices) => indices,
            Err(text) => return self.bad(text),
        };
        if moving && self.selected.as_ref().is_none_or(|s| s.read_only) {
            return self.no("READ-ONLY", "the mailbox is read-only");
        }
        let account = self.who()?;
        // A folder that is not there is the same answer whether or not the set names a message (RFC 9051 section
        // 6.4.7: `TRYCREATE`).
        match self.shared.store.folders(&account) {
            Ok(folders) if folders.contains(&dest) => {}
            Ok(_) => return self.no("TRYCREATE", "no such mailbox"),
            Err(e) => return self.failed(e),
        }
        let wanted: Vec<(usize, Entry)> = indices
            .into_iter()
            .filter_map(|i| Some((i, self.selected.as_ref()?.entries.get(i).copied()?)))
            .collect();
        if moving {
            self.move_all(&account, &dest, &wanted)
        } else {
            self.copy_all(&account, &dest, &wanted)
        }
    }

    fn copy_all(
        &mut self,
        account: &Account,
        dest: &Folder,
        wanted: &[(usize, Entry)],
    ) -> io::Result<Next> {
        let from = self.selected_folder()?;
        let (mut sources, mut made) = (Vec::new(), Vec::new());
        // Messages of the view that are no longer in the folder.
        let mut gone = 0usize;
        for (_, entry) in wanted {
            if let Some(next) = self.interrupted() {
                // The connection is going: no copy is left behind.
                self.undo(account, &made);
                return Ok(next);
            }
            match self
                .shared
                .store
                .copy_to_from(account, &from, entry.id, dest)
            {
                Ok(copy) => {
                    sources.push(entry.uid);
                    made.push(copy);
                }
                // Removed, or moved to another folder, by another session since the client last heard: there is
                // nothing in this folder to copy.
                Err(StoreError::NoSuchMessage) => gone += 1,
                // Either folder: the one the session holds, or the destination, which was there a moment ago.
                Err(StoreError::NoSuchFolder) if self.selected_gone(account) => {
                    self.undo(account, &made);
                    return Ok(self.gone());
                }
                Err(e) => {
                    let left = self.undo(account, &made);
                    return self.transfer_failed(e, left);
                }
            }
        }
        let copied = if made.is_empty() {
            None
        } else {
            self.uid_of(account, dest, &made)
        };
        // What is said of the messages that went is said before the answer: RFC 2180 section 4.4 lets `COPY` carry
        // the `EXPUNGE`s, and the numbers they have are those of the view the command was given.
        let into_selected = self.selected.as_ref().is_some_and(|s| s.folder == *dest);
        if (into_selected || gone > 0) && self.sync()? == Next::Close {
            return Ok(Next::Close);
        }
        if gone > 0 && made.is_empty() {
            return self.expunge_issued(Status::No, "the messages are no longer in the mailbox");
        }
        // Each source UID with the UID of its copy, for those copies that are listed.
        let pairs: Vec<(u32, u32)> = copied
            .iter()
            .flat_map(|(_, uids)| sources.iter().zip(uids))
            .filter_map(|(&source, &uid)| Some((source, uid?)))
            .collect();
        match copied {
            Some((validity, _)) if !pairs.is_empty() => self.done(
                Status::Ok,
                Some(Code::CopyUid {
                    validity,
                    source: sets::render(&pairs.iter().map(|p| p.0).collect::<Vec<_>>()),
                    destination: sets::render(&pairs.iter().map(|p| p.1).collect::<Vec<_>>()),
                }),
                "COPY completed",
            ),
            _ => self.ok("COPY completed"),
        }
    }

    fn move_all(
        &mut self,
        account: &Account,
        dest: &Folder,
        wanted: &[(usize, Entry)],
    ) -> io::Result<Next> {
        let from = self.selected_folder()?;
        let same = from == *dest;
        let mut moved: Vec<(usize, Entry, Placed)> = Vec::new();
        let mut failure = None;
        let mut interrupted = None;
        // Messages of the view that are no longer in the folder, and whether the folder itself is.
        let mut missing = 0usize;
        let mut lost = false;
        for &(index, entry) in wanted {
            // Not told yet: what was moved is said first, and the `BYE` after it.
            match self.stopping() {
                Expiry::No => {}
                stop => {
                    interrupted = Some(stop);
                    break;
                }
            }
            let result = if same {
                self.move_within(account, dest, &entry)
            } else {
                self.shared
                    .store
                    .move_to_from(account, &from, entry.id, dest)
                    .map(Placed::Uid)
            };
            match result {
                Ok(placed) => moved.push((index, entry, placed)),
                // Removed, or moved to another folder, by another session since the client last heard.
                Err(StoreError::NoSuchMessage) => missing += 1,
                // Either folder: the one the session holds, or the destination, which was there a moment ago.
                Err(StoreError::NoSuchFolder) if self.selected_gone(account) => {
                    lost = true;
                    break;
                }
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            }
        }
        // The UIDVALIDITY of the folder, and the UIDs of the copies made in the folder itself.
        let copies: Vec<MessageId> = moved
            .iter()
            .filter_map(|(_, _, p)| match p {
                Placed::Copy(id) => Some(*id),
                Placed::Uid(_) => None,
            })
            .collect();
        let looked = self.uid_of(account, dest, &copies);
        let mut found = looked.iter().flat_map(|(_, uids)| uids.iter());
        let pairs: Vec<(u32, u32)> = moved
            .iter()
            .filter_map(|(_, entry, placed)| {
                let uid = match placed {
                    Placed::Uid(uid) => Some(*uid),
                    Placed::Copy(_) => found.next().copied().flatten(),
                };
                Some((entry.uid, uid?))
            })
            .collect();
        // `COPYUID` comes before the `EXPUNGE`s, in an untagged `OK` (RFC 9051 section 6.4.8).
        if let (Some((validity, _)), false) = (&looked, pairs.is_empty()) {
            self.say(&Data::Status(StatusLine {
                status: Status::Ok,
                code: Some(Code::CopyUid {
                    validity: *validity,
                    source: sets::render(&pairs.iter().map(|p| p.0).collect::<Vec<_>>()),
                    destination: sets::render(&pairs.iter().map(|p| p.1).collect::<Vec<_>>()),
                }),
                text: "moved".into(),
            }))?;
        }
        let gone: HashSet<MessageId> = moved.iter().map(|(_, entry, _)| entry.id).collect();
        self.drop_entries(&gone, false)?;
        if let Some(stop) = interrupted {
            // The client knows what moved, and why the link ends.
            return Ok(self.say_bye(stop));
        }
        if lost {
            // What moved is told above; a folder that is gone ends the session.
            return Ok(self.gone());
        }
        // RFC 9051 section 6.4.8: a `MOVE` may carry `EXPUNGE`s that are not its own.
        if (same || missing > 0) && self.sync()? == Next::Close {
            return Ok(Next::Close);
        }
        match failure {
            Some(e) => self.transfer_failed(e, 0),
            None if missing > 0 && moved.is_empty() => {
                self.expunge_issued(Status::No, "the messages are no longer in the mailbox")
            }
            None => self.ok("MOVE completed"),
        }
    }

    /// Whether the folder the session has selected is gone, or is a new one under the old name: what a store means
    /// by [`StoreError::NoSuchFolder`] for a call that names two folders.
    fn selected_gone(&self, account: &Account) -> bool {
        let Some(selected) = self.selected.as_ref() else {
            return true;
        };
        match self.shared.store.list(account, &selected.folder) {
            Ok(listing) => listing.uid_validity != selected.uid_validity,
            Err(StoreError::NoSuchFolder) => true,
            Err(_) => false,
        }
    }

    /// Move a message into the folder it is in: a copy at the end, and the original removed.
    ///
    /// The store has no removal that names a folder, and `remove` follows an identifier into whatever folder the
    /// message is in by then, which is another session's to have put it in. The original is removed the way that
    /// only touches this folder: it is marked `\Deleted` and [`expunge`](mxkit_host::MailStore::expunge) is asked for
    /// that one identifier, which removes it only if it is still in the folder, and still marked, under the store's
    /// lock. A copy that cannot be followed by the removal is removed again, by the identifier the copy was given,
    /// and the mark this command made is taken off.
    fn move_within(
        &self,
        account: &Account,
        folder: &Folder,
        entry: &Entry,
    ) -> Result<Placed, StoreError> {
        let store = &self.shared.store;
        // What the original has now, and whether it is in this folder at all; nothing is changed, or made, if not.
        let before = store.update_flags_in(account, folder, entry.id, Flags::NONE, Flags::NONE)?;
        let copy = store.copy_to_from(account, folder, entry.id, folder)?;
        // Undo what this command made: the copy, and the mark if it was this command's.
        let unmark = || {
            if !before.contains(Flags::DELETED) {
                // The only call by identifier alone that this command makes besides the removal of its own copy:
                // the mark is its own, wherever the message is now.
                let _ = store.update_flags(account, entry.id, Flags::NONE, Flags::DELETED);
            }
        };
        let undo = |error: StoreError| {
            let _ = store.remove(account, copy);
            unmark();
            error
        };
        if let Err(e) =
            store.update_flags_in(account, folder, entry.id, Flags::DELETED, Flags::NONE)
        {
            // Nothing was marked.
            let _ = store.remove(account, copy);
            return Err(e);
        }
        match store.expunge(account, folder, Some(&[entry.id])) {
            Ok(removed) if removed.contains(&entry.id) => Ok(Placed::Copy(copy)),
            // Somebody cleared the mark: the original is there still, and nothing was moved.
            Ok(_) => {
                match store.update_flags_in(account, folder, entry.id, Flags::NONE, Flags::NONE) {
                    Ok(_) => Err(undo(StoreError::Locked)),
                    Err(e) => Err(undo(e)),
                }
            }
            Err(e) => Err(undo(e)),
        }
    }
}
