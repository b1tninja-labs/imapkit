//! `COPY`, `MOVE` and their `UID` forms (RFC 9051 sections 6.4.7 and 6.4.8), and `EXPUNGE`, `UID EXPUNGE`, `CLOSE`
//! and `UNSELECT` over a store that removes only what is still flagged.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::{Running, Scratch, Spy, alice, mail, put, serving};
use mxkit_host::{Flags, Folder, MailStore, StoreError};

fn folder(name: &str) -> Folder {
    Folder::new(name).unwrap()
}

fn listed(store: &impl MailStore, name: &str) -> Vec<(u32, Flags)> {
    store
        .list(&alice(), &folder(name))
        .unwrap()
        .messages
        .iter()
        .map(|m| (m.uid, m.flags))
        .collect()
}

/// An inbox with `n` delivered messages and the folder `Archive`.
fn setup(n: u64) -> (Scratch, Running, mxkit_host::DirMailStore) {
    let scratch = Scratch::new();
    for i in 0..n {
        scratch.deliver(1000 + i, &mail(&format!("m{i}"), "body"));
    }
    let (server, store) = serving(&scratch, "");
    store.create_folder(&alice(), &folder("Archive")).unwrap();
    (scratch, server, store)
}

#[test]
fn copy_leaves_the_original_and_answers_the_uids() {
    let (_scratch, server, store) = setup(3);
    let mut peer = server.selected();
    peer.ok("STORE 2 +FLAGS (\\Flagged)");
    let reply = peer.ok("COPY 1:2 Archive");
    assert!(reply.contains("[COPYUID "), "{reply}");
    assert!(reply.contains(" 1:2 1:2]"), "{reply}");
    assert_eq!(listed(&store, "INBOX").len(), 3);
    let copies = listed(&store, "Archive");
    assert_eq!(copies.iter().map(|c| c.0).collect::<Vec<_>>(), [1, 2]);
    // The flags go with the copy.
    assert!(copies[1].1.contains(Flags::FLAGGED));
    // `UID COPY` names UIDs, and a second copy has the next UIDs.
    let reply = peer.ok("UID COPY 3 Archive");
    assert!(reply.contains(" 3 3]"), "{reply}");
    let reply = peer.ok("UID COPY 1,3 Archive");
    assert!(reply.contains(" 1,3 4:5]"), "{reply}");
    // A message that is not there is not copied, and that is no failure; nothing named, nothing answered.
    let reply = peer.ok("UID COPY 99 Archive");
    assert!(!reply.contains("COPYUID"), "{reply}");
    assert!(
        peer.run("COPY 9 Archive").contains(" BAD ") || peer.run("COPY 9 Archive").contains(" OK ")
    );
    assert_eq!(listed(&store, "Archive").len(), 5);
    // `EXAMINE` allows a copy, which changes only the destination.
    peer.ok("UNSELECT");
    peer.ok("EXAMINE INBOX");
    peer.ok("COPY 1 Archive");
    assert_eq!(listed(&store, "Archive").len(), 6);
}

#[test]
fn copy_to_a_folder_that_is_not_there_or_not_a_name_is_refused() {
    let (_scratch, server, store) = setup(2);
    let mut peer = server.selected();
    assert!(peer.run("COPY 1 Nowhere").contains("NO [TRYCREATE]"));
    assert!(peer.run("UID COPY 1 Nowhere").contains("NO [TRYCREATE]"));
    // The same whether or not the set names a message.
    assert!(peer.run("UID COPY 99 Nowhere").contains("NO [TRYCREATE]"));
    assert!(peer.run("COPY 1 \"\"").contains("NO [CANNOT]"));
    assert!(peer.run("COPY 1 &AOk").contains(" BAD "));
    assert!(peer.run("COPY 1").contains(" BAD "));
    assert!(peer.run("COPY 0 Archive").contains(" BAD "));
    assert!(peer.run("COPY a Archive").contains(" BAD "));
    assert!(peer.run("UID COPY 0 Archive").contains(" BAD "));
    assert_eq!(listed(&store, "Archive").len(), 0);
    // Nothing selected: not allowed.
    let mut idle = server.signed_in();
    assert!(idle.run("COPY 1 Archive").contains(" BAD "));
    assert!(idle.run("MOVE 1 Archive").contains(" BAD "));
    assert!(idle.run("EXPUNGE").contains(" BAD "));
}

#[test]
fn copy_to_the_selected_folder_announces_the_new_messages() {
    let (_scratch, server, store) = setup(2);
    let mut peer = server.selected();
    let reply = peer.ok("COPY 1 INBOX");
    let exists = reply.find("* 3 EXISTS").expect("EXISTS");
    assert!(exists < reply.find("COPYUID").expect("COPYUID"), "{reply}");
    assert_eq!(listed(&store, "INBOX").len(), 3);
}

#[test]
fn a_copy_that_fails_part_way_leaves_nothing_behind() {
    let scratch = Scratch::new();
    for i in 0..4 {
        scratch.deliver(1000 + i, &mail(&format!("m{i}"), "body"));
    }
    let spy = Spy::new(scratch.store());
    spy.create_folder(&alice(), &folder("Archive")).unwrap();
    let server = Running::with(scratch.settings(""), scratch.users(), spy.clone());
    let mut peer = server.selected();
    for (error, text) in [
        (StoreError::TooManyMessages, "NO [OVERQUOTA]"),
        (
            StoreError::Io(std::io::ErrorKind::Other),
            "NO [UNAVAILABLE]",
        ),
        (StoreError::NoSuchFolder, "NO [TRYCREATE]"),
    ] {
        let at = spy.copies.load(Ordering::SeqCst) + 3;
        *spy.fail_copy.lock().unwrap() = Some((error, at));
        let reply = peer.run("COPY 1:4 Archive");
        assert!(reply.contains(text), "{text}: {reply}");
        assert!(!reply.contains("COPYUID"), "{reply}");
        // The two copies made before the failure are removed again.
        assert_eq!(listed(&*spy, "Archive").len(), 0, "{text}");
    }
    assert_eq!(spy.removes.load(Ordering::SeqCst), 6);
    // And with no failure the whole set goes.
    peer.ok("COPY 1:4 Archive");
    assert_eq!(listed(&*spy, "Archive").len(), 4);
}

#[test]
fn a_copy_that_cannot_be_undone_says_how_many_copies_are_left() {
    let scratch = Scratch::new();
    for i in 0..4 {
        scratch.deliver(1000 + i, &mail(&format!("m{i}"), "body"));
    }
    let spy = Spy::new(scratch.store());
    spy.create_folder(&alice(), &folder("Archive")).unwrap();
    let server = Running::with(scratch.settings(""), scratch.users(), spy.clone());
    let mut peer = server.selected();
    *spy.fail_copy.lock().unwrap() = Some((StoreError::TooManyMessages, 3));
    // The first removal of an undo fails and the second works: one copy is left.
    *spy.fail_remove.lock().unwrap() = Some((StoreError::Io(std::io::ErrorKind::Other), 1));
    let reply = peer.run("COPY 1:4 Archive");
    assert!(
        reply.contains("NO [SERVERBUG] the copy failed and 1 copies could not be removed"),
        "{reply}"
    );
    assert_eq!(listed(&*spy, "Archive").len(), 1);
    // Nothing of the store's own text is in the answer.
    assert!(!reply.to_lowercase().contains("io"), "{reply}");
}

#[test]
fn a_stop_during_a_copy_removes_the_copies_made() {
    let scratch = Scratch::new();
    for i in 0..4 {
        scratch.deliver(1000 + i, &mail(&format!("m{i}"), "body"));
    }
    let spy = Spy::new(scratch.store());
    spy.create_folder(&alice(), &folder("Archive")).unwrap();
    let server = Running::with(scratch.settings(""), scratch.users(), spy.clone());
    let mut peer = server.selected();
    let stop = server.stop.clone();
    *spy.on_copy.lock().unwrap() = Some(Arc::new(move |n| {
        if n == 2 {
            stop.stop();
        }
    }));
    peer.write(b"c COPY 1:4 Archive\r\n");
    let text = common::wait_for_bye(&mut peer);
    assert!(!text.contains("c OK"), "{text}");
    assert_eq!(spy.copies.load(Ordering::SeqCst), 2);
    assert_eq!(listed(&*spy, "Archive").len(), 0);
}

#[test]
fn a_stop_during_a_move_tells_the_client_what_moved_and_then_says_bye() {
    let scratch = Scratch::new();
    for i in 0..4 {
        scratch.deliver(1000 + i, &mail(&format!("m{i}"), "body"));
    }
    let spy = Spy::new(scratch.store());
    spy.create_folder(&alice(), &folder("Archive")).unwrap();
    let server = Running::with(scratch.settings(""), scratch.users(), spy.clone());
    let mut peer = server.selected();
    let stop = server.stop.clone();
    *spy.on_move.lock().unwrap() = Some(Arc::new(move |n| {
        if n == 2 {
            stop.stop();
        }
    }));
    peer.write(b"m MOVE 1:4 Archive\r\n");
    let text = common::wait_for_bye(&mut peer);
    assert_eq!(spy.moves.load(Ordering::SeqCst), 2);
    assert!(!text.contains("m OK"), "{text}");
    // Two moved, and the client is told so: COPYUID, the two EXPUNGEs, then the BYE, in that order.
    let copyuid = text.find("* OK [COPYUID ").expect("COPYUID");
    assert!(text.contains(" 1:2 1:2] moved"), "{text}");
    let first = text.find("* 1 EXPUNGE").expect("EXPUNGE");
    assert_eq!(text.matches("* 1 EXPUNGE").count(), 2, "{text}");
    let bye = text.find("* BYE").expect("BYE");
    assert!(copyuid < first && first < bye, "{text}");
    assert_eq!(listed(&*spy, "Archive").len(), 2);
    assert_eq!(listed(&*spy, "INBOX").len(), 2);
}

#[test]
fn move_moves_and_answers_copyuid_before_the_expunges() {
    let (_scratch, server, store) = setup(3);
    let mut peer = server.selected();
    peer.ok("STORE 3 +FLAGS (\\Seen)");
    let reply = peer.ok("MOVE 1:2 Archive");
    let copyuid = reply.find("* OK [COPYUID ").expect("COPYUID");
    let first = reply.find("* 1 EXPUNGE").expect("EXPUNGE");
    assert!(copyuid < first, "{reply}");
    // Both moved messages are announced with the numbers they had, one after the other.
    assert_eq!(reply.matches("* 1 EXPUNGE").count(), 2, "{reply}");
    assert!(reply.contains(" 1:2 1:2] moved"), "{reply}");
    assert_eq!(listed(&store, "INBOX").len(), 1);
    assert_eq!(listed(&store, "Archive").len(), 2);
    // The one that stays is now number 1, with its flags.
    assert!(
        peer.ok("FETCH 1 FLAGS")
            .contains("* 1 FETCH (FLAGS (\\Seen))")
    );
    let reply = peer.ok("UID MOVE 3 Archive");
    assert!(
        reply.contains("[COPYUID ") && reply.contains(" 3 3]"),
        "{reply}"
    );
    assert!(reply.contains("* 1 EXPUNGE"), "{reply}");
    assert_eq!(listed(&store, "INBOX").len(), 0);
    // The flags go with it.
    assert!(listed(&store, "Archive")[2].1.contains(Flags::SEEN));
    // A folder that is not there; a read-only selection.
    assert!(peer.run("UID MOVE 99 Nowhere").contains("NO [TRYCREATE]"));
    let mut view = server.signed_in();
    view.ok("EXAMINE Archive");
    assert!(view.run("MOVE 1 INBOX").contains("NO [READ-ONLY]"));
    assert_eq!(listed(&store, "Archive").len(), 3);
}

#[test]
fn a_move_into_the_selected_folder_is_a_copy_at_the_end_and_the_original_gone() {
    let (_scratch, server, store) = setup(3);
    let mut peer = server.selected();
    let reply = peer.ok("MOVE 1 INBOX");
    let copyuid = reply.find("* OK [COPYUID ").expect("COPYUID");
    assert!(
        copyuid < reply.find("* 1 EXPUNGE").expect("EXPUNGE"),
        "{reply}"
    );
    assert!(reply.contains(" 1 4] moved"), "{reply}");
    assert!(reply.contains("* 3 EXISTS"), "{reply}");
    assert_eq!(
        listed(&store, "INBOX")
            .iter()
            .map(|m| m.0)
            .collect::<Vec<_>>(),
        [2, 3, 4]
    );
}

#[test]
fn a_move_that_fails_part_way_says_what_moved_and_ends_no() {
    let scratch = Scratch::new();
    for i in 0..4 {
        scratch.deliver(1000 + i, &mail(&format!("m{i}"), "body"));
    }
    let spy = Spy::new(scratch.store());
    spy.create_folder(&alice(), &folder("Archive")).unwrap();
    let server = Running::with(scratch.settings(""), scratch.users(), spy.clone());
    let mut peer = server.selected();
    *spy.fail_move.lock().unwrap() = Some((StoreError::TooManyMessages, 3));
    let reply = peer.run("MOVE 1:4 Archive");
    // Two moved and are told; the third was not moved and stays, and so does the fourth.
    assert!(reply.contains("* OK [COPYUID "), "{reply}");
    assert_eq!(reply.matches("* 1 EXPUNGE").count(), 2, "{reply}");
    assert!(reply.contains("NO [OVERQUOTA]"), "{reply}");
    assert_eq!(listed(&*spy, "INBOX").len(), 2);
    assert_eq!(listed(&*spy, "Archive").len(), 2);
    // A failure before anything moved is `NO` with nothing before it.
    *spy.fail_move.lock().unwrap() = Some((StoreError::NotSupported, 4));
    let reply = peer.run("MOVE 1 Archive");
    assert!(
        reply.contains("NO [CANNOT]") && !reply.contains("EXPUNGE"),
        "{reply}"
    );
    assert_eq!(listed(&*spy, "INBOX").len(), 2);
}

#[test]
fn a_message_removed_by_another_session_is_not_copied_or_moved() {
    let (_scratch, server, store) = setup(2);
    let mut peer = server.selected();
    let mut other = server.selected();
    other.ok("STORE 1 +FLAGS (\\Deleted)");
    other.ok("EXPUNGE");
    // `peer` has not heard yet: its `COPY` of the message that is gone copies the other and is no error.
    let reply = peer.ok("COPY 1:2 Archive");
    assert!(
        reply.contains("* 1 EXPUNGE") || reply.contains("COPYUID"),
        "{reply}"
    );
    assert_eq!(listed(&store, "Archive").len(), 1);
}

#[test]
fn expunge_removes_what_is_deleted_and_numbers_the_responses_as_it_goes() {
    let (_scratch, server, store) = setup(5);
    let mut peer = server.selected();
    peer.ok("STORE 2 +FLAGS (\\Deleted)");
    peer.ok("STORE 4:5 +FLAGS (\\Deleted)");
    let reply = peer.ok("EXPUNGE");
    // Each number is where the message stood once the ones before it were gone (RFC 9051 section 7.5.1).
    assert_eq!(
        reply
            .lines()
            .filter(|l| l.ends_with("EXPUNGE"))
            .collect::<Vec<_>>(),
        ["* 2 EXPUNGE", "* 3 EXPUNGE", "* 3 EXPUNGE"]
    );
    assert_eq!(
        listed(&store, "INBOX")
            .iter()
            .map(|m| m.0)
            .collect::<Vec<_>>(),
        [1, 3]
    );
    // Nothing flagged, nothing to say.
    assert!(!peer.ok("EXPUNGE").contains("EXPUNGE\r\n* "));
    // In a folder other than the inbox.
    put(&store, "Archive", Flags::DELETED, &mail("d1", "x"));
    put(&store, "Archive", Flags::NONE, &mail("k", "x"));
    put(
        &store,
        "Archive",
        Flags::DELETED | Flags::SEEN,
        &mail("d2", "x"),
    );
    peer.ok("SELECT Archive");
    let reply = peer.ok("EXPUNGE");
    assert!(
        reply.contains("* 1 EXPUNGE") && reply.contains("* 2 EXPUNGE"),
        "{reply}"
    );
    assert_eq!(
        listed(&store, "Archive")
            .iter()
            .map(|m| m.0)
            .collect::<Vec<_>>(),
        [2]
    );
    // An examined folder cannot be expunged.
    peer.ok("UNSELECT");
    peer.ok("EXAMINE Archive");
    assert!(peer.run("EXPUNGE").contains("NO [READ-ONLY]"));
    assert!(peer.run("UID EXPUNGE 2").contains("NO [READ-ONLY]"));
}

#[test]
fn uid_expunge_removes_only_the_uids_named_that_are_deleted() {
    let (_scratch, server, store) = setup(4);
    let mut peer = server.selected();
    peer.ok("STORE 1:3 +FLAGS (\\Deleted)");
    let reply = peer.ok("UID EXPUNGE 2:4");
    // 4 is not deleted and 1 is not named: only 2 and 3 go.
    assert_eq!(
        reply
            .lines()
            .filter(|l| l.ends_with("EXPUNGE"))
            .collect::<Vec<_>>(),
        ["* 2 EXPUNGE", "* 2 EXPUNGE"]
    );
    assert_eq!(
        listed(&store, "INBOX")
            .iter()
            .map(|m| m.0)
            .collect::<Vec<_>>(),
        [1, 4]
    );
    assert!(peer.run("UID EXPUNGE").contains(" BAD "));
    assert!(peer.run("UID EXPUNGE 0").contains(" BAD "));
    assert!(peer.run("UID NOPE 1").contains("BAD unknown UID command"));
}

#[test]
fn close_removes_what_is_deleted_without_a_word_and_unselect_does_not() {
    let (_scratch, server, store) = setup(3);
    let mut peer = server.selected();
    peer.ok("STORE 1:2 +FLAGS (\\Deleted)");
    peer.ok("UNSELECT");
    assert_eq!(listed(&store, "INBOX").len(), 3);
    peer.ok("SELECT INBOX");
    let reply = peer.ok("CLOSE");
    assert!(!reply.contains("EXPUNGE"), "{reply}");
    assert_eq!(
        listed(&store, "INBOX")
            .iter()
            .map(|m| m.0)
            .collect::<Vec<_>>(),
        [3]
    );
    // After `CLOSE` nothing is selected; and a read-only selection removes nothing when closed.
    assert!(peer.run("EXPUNGE").contains(" BAD "));
    let _ = store.update_flags(
        &alice(),
        store.list(&alice(), &folder("INBOX")).unwrap().messages[0].id,
        Flags::DELETED,
        Flags::NONE,
    );
    peer.ok("EXAMINE INBOX");
    peer.ok("CLOSE");
    assert_eq!(listed(&store, "INBOX").len(), 1);
}

/// The race of finding 2 of the review: a message that is not `\Deleted` when the store looks must stay, however
/// the session saw it a moment before.
#[test]
fn expunge_cannot_remove_a_message_whose_flag_was_cleared_after_the_session_looked() {
    let scratch = Scratch::new();
    for i in 0..3 {
        scratch.deliver(1000 + i, &mail(&format!("m{i}"), "body"));
    }
    let spy = Spy::new(scratch.store());
    let server = Running::with(scratch.settings(""), scratch.users(), spy.clone());
    let mut peer = server.selected();
    peer.ok("STORE 1:2 +FLAGS (\\Deleted)");
    // Another session un-deletes the first message between the session's look and the store's removal.
    *spy.before_expunge.lock().unwrap() = Some(Arc::new(|store| {
        let first = store.list(&alice(), &folder("INBOX")).unwrap().messages[0].id;
        store
            .update_flags(&alice(), first, Flags::NONE, Flags::DELETED)
            .unwrap();
    }));
    let reply = peer.ok("EXPUNGE");
    assert_eq!(
        reply.lines().filter(|l| l.ends_with("EXPUNGE")).count(),
        1,
        "{reply}"
    );
    assert_eq!(listed(&*spy, "INBOX").len(), 2);
    assert_eq!(spy.expunges.load(Ordering::SeqCst), 1);
    // The message is in the session's view still, without its flag; the next command says so.
    let noop = peer.ok("NOOP");
    assert!(noop.contains("* 1 FETCH (UID 1 FLAGS ())"), "{noop}");
}

#[test]
fn a_message_flagged_after_the_session_looked_is_not_removed_by_it() {
    let scratch = Scratch::new();
    for i in 0..3 {
        scratch.deliver(1000 + i, &mail(&format!("m{i}"), "body"));
    }
    let spy = Spy::new(scratch.store());
    let server = Running::with(scratch.settings(""), scratch.users(), spy.clone());
    let mut peer = server.selected();
    peer.ok("STORE 1 +FLAGS (\\Deleted)");
    // Another session marks the third message: it is not in what this session asked to remove.
    *spy.before_expunge.lock().unwrap() = Some(Arc::new(|store| {
        let third = store.list(&alice(), &folder("INBOX")).unwrap().messages[2].id;
        store
            .update_flags(&alice(), third, Flags::DELETED, Flags::NONE)
            .unwrap();
    }));
    let reply = peer.ok("EXPUNGE");
    assert_eq!(
        reply.lines().filter(|l| l.ends_with("EXPUNGE")).count(),
        1,
        "{reply}"
    );
    assert_eq!(
        listed(&*spy, "INBOX")
            .iter()
            .map(|m| m.0)
            .collect::<Vec<_>>(),
        [2, 3]
    );
}

#[test]
fn uid_expunge_hands_the_store_only_the_messages_it_names() {
    let scratch = Scratch::new();
    for i in 0..4 {
        scratch.deliver(1000 + i, &mail(&format!("m{i}"), "body"));
    }
    let spy = Spy::new(scratch.store());
    let server = Running::with(scratch.settings(""), scratch.users(), spy.clone());
    let mut peer = server.selected();
    peer.ok("STORE 1:4 +FLAGS (\\Deleted)");
    peer.ok("UID EXPUNGE 2:3");
    assert_eq!(spy.expunges.load(Ordering::SeqCst), 1);
    assert_eq!(spy.expunge_ids.load(Ordering::SeqCst), 2);
    assert_eq!(spy.expunges_of_all.load(Ordering::SeqCst), 0);
    assert_eq!(
        listed(&*spy, "INBOX")
            .iter()
            .map(|m| m.0)
            .collect::<Vec<_>>(),
        [1, 4]
    );
}

#[test]
fn a_store_that_cannot_expunge_is_a_refusal() {
    let scratch = Scratch::new();
    scratch.deliver(1000, &mail("a", "b"));
    let store = scratch.store();
    let server = Running::with(
        scratch.settings(""),
        scratch.users(),
        Arc::new(NoExpunge(store.clone())),
    );
    let mut peer = server.selected();
    peer.ok("STORE 1 +FLAGS (\\Deleted)");
    assert!(peer.run("EXPUNGE").contains("NO [CANNOT]"));
    assert_eq!(listed(&store, "INBOX").len(), 1);
}

/// A store with everything but `expunge`, which it leaves to the trait's default.
struct NoExpunge(mxkit_host::DirMailStore);

impl MailStore for NoExpunge {
    fn folders(&self, a: &mxkit_host::Account) -> Result<Vec<Folder>, StoreError> {
        self.0.folders(a)
    }
    fn create_folder(&self, a: &mxkit_host::Account, f: &Folder) -> Result<(), StoreError> {
        self.0.create_folder(a, f)
    }
    fn remove_folder(&self, a: &mxkit_host::Account, f: &Folder) -> Result<(), StoreError> {
        self.0.remove_folder(a, f)
    }
    fn list(&self, a: &mxkit_host::Account, f: &Folder) -> Result<mxkit_host::Listing, StoreError> {
        self.0.list(a, f)
    }
    fn open(
        &self,
        a: &mxkit_host::Account,
        id: mxkit_host::MessageId,
    ) -> Result<Box<dyn std::io::Read + Send>, StoreError> {
        self.0.open(a, id)
    }
    fn update_flags(
        &self,
        a: &mxkit_host::Account,
        id: mxkit_host::MessageId,
        add: Flags,
        remove: Flags,
    ) -> Result<Flags, StoreError> {
        self.0.update_flags(a, id, add, remove)
    }
    fn update_flags_many_in(
        &self,
        a: &mxkit_host::Account,
        f: &Folder,
        changes: &[(mxkit_host::MessageId, Flags, Flags)],
    ) -> Result<Vec<Result<Flags, StoreError>>, StoreError> {
        self.0.update_flags_many_in(a, f, changes)
    }
    fn move_to(
        &self,
        a: &mxkit_host::Account,
        id: mxkit_host::MessageId,
        f: &Folder,
    ) -> Result<u32, StoreError> {
        self.0.move_to(a, id, f)
    }
    fn remove(&self, a: &mxkit_host::Account, id: mxkit_host::MessageId) -> Result<(), StoreError> {
        self.0.remove(a, id)
    }
    fn lock_maildrop(
        &self,
        a: &mxkit_host::Account,
    ) -> Result<Box<dyn mxkit_host::Maildrop>, StoreError> {
        self.0.lock_maildrop(a)
    }
}
