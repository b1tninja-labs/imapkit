//! A session whose view of its folder is old: another session moved a message out of it, and this one has not been told.
//! Every command that names the message must fail or resynchronize and must leave the message where it is now, in the
//! other folder (RFC 9051 section 7.5.1: `EXPUNGE` is never sent during `FETCH`, `STORE` or `SEARCH`, and may be during
//! the `UID` forms, `COPY` and `MOVE`; RFC 2180 section 4 and RFC 5530 section 3 for what is answered).

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::{Bare, Running, Scratch, Spy, alice, mail, put};
use mxkit_host::{DirMailStore, Flags, Folder, MailStore, MessageId, StoreError};

type Rows = Vec<(MessageId, u32, Flags)>;

fn folder(name: &str) -> Folder {
    Folder::new(name).unwrap()
}

fn rows(store: &impl MailStore, name: &str) -> Rows {
    store
        .list(&alice(), &folder(name))
        .unwrap()
        .messages
        .iter()
        .map(|m| (m.id, m.uid, m.flags))
        .collect()
}

/// Every folder of the account, as listed.
fn snapshot(store: &impl MailStore) -> Vec<Rows> {
    ["INBOX", "Archive", "Trash"]
        .iter()
        .map(|name| rows(store, name))
        .collect()
}

/// Three messages in the inbox, the folders `Archive` and `Trash`, and a server over a spy of the store.
fn setup() -> (Scratch, Arc<Spy>, Running) {
    let scratch = Scratch::new();
    for i in 0..3 {
        scratch.deliver(1000 + i, &mail(&format!("m{i}"), &format!("body{i}")));
    }
    let spy = Spy::new(scratch.store());
    spy.create_folder(&alice(), &folder("Archive")).unwrap();
    spy.create_folder(&alice(), &folder("Trash")).unwrap();
    let server = Running::with(scratch.settings(""), scratch.users(), spy.clone());
    (scratch, spy, server)
}

/// What another session does: move the second message of the inbox to `Archive`. Returns its identifier.
fn steal(store: &DirMailStore) -> MessageId {
    let (id, uid, _) = rows(store, "INBOX")[1];
    assert_eq!(uid, 2);
    store
        .move_to(&alice(), id, &folder("Archive"))
        .expect("the move");
    id
}

fn last_line(reply: &str) -> &str {
    reply.trim_end().rsplit("\r\n").next().unwrap()
}

fn has_line(reply: &str, line: &str) -> bool {
    reply.lines().any(|l| l == line)
}

/// The state every test of a stale view must find at its end: the message is in `Archive`, as it was left, and nothing
/// else moved or changed.
fn assert_kept(store: &impl MailStore, moved: MessageId, before: &[Rows]) {
    assert_eq!(snapshot(store), before, "the folders changed");
    let archive = rows(store, "Archive");
    assert_eq!(archive.len(), 1);
    assert_eq!(archive[0].0, moved);
    assert_eq!(archive[0].2, Flags::NONE, "its flags changed");
}

#[test]
fn the_sequence_of_a_session_that_was_not_told_never_touches_the_message_in_archive() {
    let (_scratch, spy, server) = setup();
    let mut a = server.selected();
    let mut b = server.selected();
    let moved = rows(&*spy, "INBOX")[1].0;
    b.ok("MOVE 2 Archive");
    let before = snapshot(&*spy);

    // `FETCH` and `STORE` cannot be answered with an `EXPUNGE`: they fail and say what to do.
    let reply = a.run("FETCH 2 (UID FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT)])");
    assert!(
        last_line(&reply).contains(" NO [EXPUNGEISSUED] "),
        "{reply}"
    );
    assert!(
        !reply.contains("EXPUNGE\r\n") && !reply.contains("m1"),
        "{reply}"
    );
    let reply = a.run("STORE 2 +FLAGS (\\Deleted)");
    assert!(
        last_line(&reply).contains(" NO [EXPUNGEISSUED] "),
        "{reply}"
    );
    assert!(!reply.contains("* 2 FETCH") && !reply.contains("* 2 EXPUNGE"));
    assert_kept(&*spy, moved, &before);

    // `COPY` may carry the `EXPUNGE`: the session learns at once, and the copy is not made.
    let reply = a.run("COPY 2 Trash");
    assert!(has_line(&reply, "* 2 EXPUNGE"), "{reply}");
    assert!(
        last_line(&reply).contains(" NO [EXPUNGEISSUED] "),
        "{reply}"
    );
    assert_kept(&*spy, moved, &before);

    // The session knows now: sequence number 2 is what was the third message, and it is that one that moves.
    let third = rows(&*spy, "INBOX")[1].0;
    let reply = a.ok("MOVE 2 Trash");
    assert!(reply.contains("COPYUID"), "{reply}");
    assert_eq!(rows(&*spy, "Trash")[0].0, third);
    assert_eq!(rows(&*spy, "Archive").len(), 1);
    assert_eq!(rows(&*spy, "Archive")[0].0, moved);
    assert_eq!(rows(&*spy, "Archive")[0].2, Flags::NONE);
    // And the session that did the move had been told by the move itself.
    assert!(!b.ok("NOOP").contains("EXPUNGE\r\n* 2 EXPUNGE"));
}

#[test]
fn each_command_on_a_message_that_has_left_the_folder_fails_or_resynchronizes() {
    // The command, whether `EXPUNGE` comes before the answer, and the answer.
    let cases = [
        (
            "FETCH 2 (UID FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT)])",
            false,
            "NO",
        ),
        ("FETCH 2 BODY[]", false, "NO"),
        ("FETCH 2 BODY.PEEK[]", false, "NO"),
        ("STORE 2 +FLAGS (\\Deleted)", false, "NO"),
        ("STORE 2 FLAGS (\\Seen)", false, "NO"),
        ("STORE 2 +FLAGS.SILENT (\\Deleted)", false, "NO"),
        ("COPY 2 Trash", true, "NO"),
        ("MOVE 2 Trash", true, "NO"),
        ("COPY 2 INBOX", true, "NO"),
        ("MOVE 2 INBOX", true, "NO"),
        ("SEARCH TEXT zzz", false, "OK"),
        ("UID FETCH 2 BODY.PEEK[]", true, "NO"),
        ("UID FETCH 2 (FLAGS BODY[])", true, "NO"),
        ("UID STORE 2 +FLAGS (\\Deleted)", true, "NO"),
        ("UID STORE 2 +FLAGS.SILENT (\\Deleted)", true, "NO"),
        ("UID COPY 2 Trash", true, "NO"),
        ("UID MOVE 2 Trash", true, "NO"),
        ("UID COPY 2 INBOX", true, "NO"),
        ("UID MOVE 2 INBOX", true, "NO"),
        ("UID SEARCH TEXT zzz", true, "OK"),
    ];
    for (command, expunge, status) in cases {
        let (_scratch, spy, server) = setup();
        let mut a = server.selected();
        let moved = steal(&spy.inner);
        let before = snapshot(&*spy);
        let reply = a.run(command);
        assert_eq!(
            has_line(&reply, "* 2 EXPUNGE"),
            expunge,
            "{command}: {reply}"
        );
        assert!(
            last_line(&reply).contains(&format!(" {status} [EXPUNGEISSUED] ")),
            "{command}: {reply}"
        );
        assert!(
            !reply.contains("m1") && !reply.contains("body1"),
            "{command}: {reply}"
        );
        assert_kept(&*spy, moved, &before);
        assert_eq!(
            spy.unscoped.load(Ordering::SeqCst),
            0,
            "{command}: a call that follows the identifier into any folder"
        );
        // What was not said is said at the next look, and once.
        let noop = a.ok("NOOP");
        assert_eq!(
            has_line(&noop, "* 2 EXPUNGE"),
            !expunge,
            "{command}: {noop}"
        );
    }
}

#[test]
fn a_set_with_one_message_gone_is_done_for_the_others() {
    for command in [
        "COPY 1:3 Trash",
        "MOVE 1:3 Trash",
        "UID COPY 1:3 Trash",
        "UID MOVE 1:3 Trash",
    ] {
        let (_scratch, spy, server) = setup();
        let mut a = server.selected();
        let moved = steal(&spy.inner);
        let reply = a.ok(command);
        assert!(reply.contains("COPYUID"), "{command}: {reply}");
        assert!(has_line(&reply, "* 2 EXPUNGE"), "{command}: {reply}");
        assert_eq!(rows(&*spy, "Trash").len(), 2, "{command}");
        assert_eq!(rows(&*spy, "Archive")[0].0, moved);
        assert_eq!(rows(&*spy, "Archive")[0].2, Flags::NONE);
    }
    // `STORE` and `FETCH` answer for what is there and say `NO` for the rest.
    let (_scratch, spy, server) = setup();
    let mut a = server.selected();
    let moved = steal(&spy.inner);
    let reply = a.run("STORE 1:3 +FLAGS (\\Flagged)");
    assert!(reply.contains("* 1 FETCH (FLAGS (\\Flagged))"), "{reply}");
    assert!(reply.contains("* 3 FETCH (FLAGS (\\Flagged))"), "{reply}");
    assert!(!reply.contains("* 2 FETCH"), "{reply}");
    assert!(
        last_line(&reply).contains(" NO [EXPUNGEISSUED] "),
        "{reply}"
    );
    assert_eq!(rows(&*spy, "Archive")[0].0, moved);
    assert_eq!(rows(&*spy, "Archive")[0].2, Flags::NONE);
    let reply = a.run("FETCH 1:3 (UID BODY.PEEK[HEADER.FIELDS (SUBJECT)])");
    assert!(reply.contains("* 1 FETCH") && reply.contains("* 3 FETCH"));
    assert!(!reply.contains("* 2 FETCH") && !reply.contains("m1"));
    assert!(
        last_line(&reply).contains(" NO [EXPUNGEISSUED] "),
        "{reply}"
    );
    // A silent store that did what it could is `OK` (RFC 2180 section 4.2.1).
    let reply = a.run("STORE 1:3 +FLAGS.SILENT (\\Answered)");
    assert!(
        last_line(&reply).contains(" OK [EXPUNGEISSUED] "),
        "{reply}"
    );
    assert_eq!(rows(&*spy, "Archive")[0].2, Flags::NONE);
}

/// Where in a command the other session acts: just before the store call that names the message.
enum At {
    Copy,
    Move,
    Batch,
    Open,
    /// The nth call that changes a flag of one message (a read of them is one).
    Update(usize),
    Expunge,
}

/// Make the store move the second message of the inbox to `Archive` at `at`, once.
fn arm(spy: &Spy, at: &At) {
    let other = spy.inner.clone();
    let once = Arc::new(std::sync::Once::new());
    let act = {
        let once = once.clone();
        move || {
            once.call_once(|| {
                let _ = steal(&other);
            });
        }
    };
    match at {
        At::Copy => *spy.on_copy.lock().unwrap() = Some(Arc::new(move |_| act())),
        At::Move => *spy.on_move.lock().unwrap() = Some(Arc::new(move |_| act())),
        At::Batch => *spy.on_batch.lock().unwrap() = Some(Arc::new(move |_| act())),
        At::Open => *spy.on_open.lock().unwrap() = Some(Arc::new(move |_| act())),
        At::Update(n) => {
            let n = *n;
            *spy.on_update.lock().unwrap() = Some(Arc::new(move |k| {
                if k == n {
                    act();
                }
            }));
        }
        At::Expunge => {
            let other = spy.inner.clone();
            *spy.before_expunge.lock().unwrap() = Some(Arc::new(move |_| {
                once.call_once(|| {
                    let _ = steal(&other);
                });
            }));
        }
    }
}

#[test]
fn a_message_that_leaves_between_the_listing_and_the_store_call_is_not_acted_on() {
    // The session is up to date; the other session acts inside the command, after the session chose the message.
    let cases = [
        ("COPY 2 Trash", At::Copy, true),
        ("MOVE 2 Trash", At::Move, true),
        ("COPY 2 INBOX", At::Copy, true),
        // The mark and the removal of the original: before the copy, at the mark, and between the mark and the removal.
        ("MOVE 2 INBOX", At::Update(1), true),
        ("MOVE 2 INBOX", At::Copy, true),
        ("MOVE 2 INBOX", At::Update(2), true),
        ("MOVE 2 INBOX", At::Expunge, true),
        ("STORE 2 +FLAGS (\\Deleted)", At::Batch, false),
        ("FETCH 2 BODY.PEEK[]", At::Open, false),
        ("FETCH 2 BODY[]", At::Update(1), false),
        ("UID COPY 2 Trash", At::Copy, true),
        ("UID MOVE 2 Trash", At::Move, true),
        ("UID MOVE 2 INBOX", At::Update(2), true),
        ("UID STORE 2 +FLAGS (\\Deleted)", At::Batch, true),
        ("UID FETCH 2 BODY[]", At::Update(1), true),
    ];
    for (command, at, expunge) in cases {
        let (_scratch, spy, server) = setup();
        let mut a = server.selected();
        let inbox = rows(&*spy, "INBOX");
        arm(&spy, &at);
        let reply = a.run(command);
        assert!(
            last_line(&reply).contains(" NO [EXPUNGEISSUED] "),
            "{command}: {reply}"
        );
        assert_eq!(
            has_line(&reply, "* 2 EXPUNGE"),
            expunge,
            "{command}: {reply}"
        );
        // Where nothing was made, nothing was undone either, and no call followed the identifier into another folder.
        if !matches!(at, At::Expunge) {
            assert_eq!(spy.unscoped.load(Ordering::SeqCst), 0, "{command}");
        }
        let archive = rows(&*spy, "Archive");
        assert_eq!(archive.len(), 1, "{command}");
        assert_eq!(archive[0].0, inbox[1].0, "{command}");
        assert_eq!(
            archive[0].2,
            Flags::NONE,
            "{command}: the message was changed"
        );
        assert!(rows(&*spy, "Trash").is_empty(), "{command}");
        // The inbox is what it was less the message that was moved: no copy of it, and the others untouched.
        assert_eq!(rows(&*spy, "INBOX"), vec![inbox[0], inbox[2]], "{command}");
    }
}

#[test]
fn a_copy_that_fails_removes_only_the_copies_it_made() {
    let (_scratch, spy, server) = setup();
    let mut a = server.selected();
    let theirs = put(&spy.inner, "Archive", Flags::SEEN, &mail("theirs", "x"));
    let moved = {
        let (id, _, _) = rows(&*spy, "INBOX")[1];
        spy.inner
            .move_to(&alice(), id, &folder("Trash"))
            .expect("the move");
        id
    };
    let before = rows(&*spy, "INBOX");
    // The first copy is made, the second is of the message that is gone, and the third fails.
    *spy.fail_copy.lock().unwrap() = Some((StoreError::TooManyMessages, 3));
    let reply = a.run("COPY 1:3 Archive");
    assert!(last_line(&reply).contains(" NO [OVERQUOTA]"), "{reply}");
    assert_eq!(spy.removes.load(Ordering::SeqCst), 1, "{reply}");
    assert_eq!(rows(&*spy, "INBOX"), before);
    let archive = rows(&*spy, "Archive");
    assert_eq!(archive.len(), 1, "{archive:?}");
    assert_eq!(archive[0].0, theirs);
    assert_eq!(archive[0].2, Flags::SEEN);
    let trash = rows(&*spy, "Trash");
    assert_eq!(
        (trash.len(), trash[0].0, trash[0].2),
        (1, moved, Flags::NONE)
    );
}

#[test]
fn a_folder_that_goes_during_a_command_is_a_bye_and_a_destination_that_goes_is_trycreate() {
    // The destination goes after the session looked for it: the session's folder is there, so it is the name that is wrong.
    for (command, at) in [
        ("COPY 1 Trash", At::Copy),
        ("MOVE 1 Trash", At::Move),
        ("UID COPY 1 Trash", At::Copy),
    ] {
        let (_scratch, spy, server) = setup();
        let mut a = server.selected();
        let inner = spy.inner.clone();
        let hook: Arc<dyn Fn(usize) + Send + Sync> = Arc::new(move |_| {
            let _ = inner.remove_folder(&alice(), &folder("Trash"));
        });
        match at {
            At::Copy => *spy.on_copy.lock().unwrap() = Some(hook),
            _ => *spy.on_move.lock().unwrap() = Some(hook),
        }
        let before = rows(&*spy, "INBOX");
        let reply = a.run(command);
        assert!(
            last_line(&reply).contains(" NO [TRYCREATE] "),
            "{command}: {reply}"
        );
        assert!(!reply.contains("BYE"), "{command}: {reply}");
        assert_eq!(rows(&*spy, "INBOX"), before, "{command}");
    }
    // The session's own folder goes: nothing it holds is true, and it is told so.
    for (command, at) in [
        ("COPY 1 Trash", At::Copy),
        ("MOVE 1 Trash", At::Move),
        ("UID COPY 1 Trash", At::Copy),
        ("UID MOVE 1 Trash", At::Move),
        ("FETCH 1 BODY[]", At::Open),
        ("UID FETCH 1 BODY[]", At::Open),
        ("STORE 1 +FLAGS (\\Seen)", At::Batch),
        ("UID STORE 1 +FLAGS (\\Seen)", At::Batch),
        ("SEARCH TEXT body", At::Open),
    ] {
        let (_scratch, spy, server) = setup();
        for i in 0..2 {
            put(
                &spy.inner,
                "Archive",
                Flags::NONE,
                &mail(&format!("a{i}"), "body"),
            );
        }
        let mut a = server.signed_in();
        a.ok("SELECT Archive");
        let inner = spy.inner.clone();
        let once = std::sync::Once::new();
        let hook: Arc<dyn Fn(usize) + Send + Sync> = Arc::new(move |_| {
            once.call_once(|| {
                for (id, _, _) in rows(&inner, "Archive") {
                    let _ = inner.remove(&alice(), id);
                }
                let _ = inner.remove_folder(&alice(), &folder("Archive"));
            });
        });
        match at {
            At::Copy => *spy.on_copy.lock().unwrap() = Some(hook),
            At::Move => *spy.on_move.lock().unwrap() = Some(hook),
            At::Batch => *spy.on_batch.lock().unwrap() = Some(hook),
            _ => *spy.on_open.lock().unwrap() = Some(hook),
        }
        a.write(format!("x1 {command}\r\n").as_bytes());
        let reply = common::wait_for_bye(&mut a);
        assert!(
            !reply.contains("x1 OK") && !reply.contains("x1 NO"),
            "{command}: {reply}"
        );
        assert!(a.closed(std::time::Duration::from_secs(10)), "{command}");
        assert!(rows(&*spy, "Trash").is_empty(), "{command}");
    }
}

#[test]
fn a_store_without_the_scoped_calls_is_refused_and_nothing_changes() {
    let scratch = Scratch::new();
    for i in 0..3 {
        scratch.deliver(1000 + i, &mail(&format!("m{i}"), "body"));
    }
    let store = scratch.store();
    store.create_folder(&alice(), &folder("Archive")).unwrap();
    store.create_folder(&alice(), &folder("Trash")).unwrap();
    let server = Running::with(
        scratch.settings(""),
        scratch.users(),
        Arc::new(Bare(store.clone())),
    );
    let before = snapshot(&store);
    for command in [
        "FETCH 2 BODY[]",
        "FETCH 1:3 (BODY.PEEK[HEADER])",
        "STORE 2 +FLAGS (\\Deleted)",
        "STORE 1:3 FLAGS.SILENT (\\Seen)",
        "COPY 2 Trash",
        "MOVE 2 Trash",
        "COPY 2 INBOX",
        "MOVE 1:3 INBOX",
        "SEARCH TEXT body",
        "UID FETCH 2 BODY.PEEK[]",
        "UID STORE 2 +FLAGS (\\Deleted)",
        "UID COPY 2 Trash",
        "UID MOVE 2 Trash",
        "UID MOVE 2 INBOX",
        "UID SEARCH TEXT body",
    ] {
        let mut a = server.selected();
        let reply = a.run(command);
        assert!(
            last_line(&reply).contains(" NO [CANNOT] "),
            "{command}: {reply}"
        );
        assert!(
            !reply.contains("FETCH (") && !reply.contains("EXPUNGE") && !reply.contains("SEARCH"),
            "{command}: {reply}"
        );
        assert_eq!(snapshot(&store), before, "{command}");
    }
    // What needs no call of the store still works.
    let mut a = server.selected();
    assert!(a.ok("FETCH 1:3 (UID FLAGS)").contains("* 3 FETCH"));
}

#[test]
fn a_selected_folder_that_goes_part_way_through_a_copy_leaves_no_copy_behind() {
    let (_scratch, spy, server) = setup();
    for i in 0..3 {
        put(
            &spy.inner,
            "Archive",
            Flags::NONE,
            &mail(&format!("a{i}"), "body"),
        );
    }
    let mut a = server.signed_in();
    a.ok("SELECT Archive");
    let inner = spy.inner.clone();
    // The second copy finds the folder gone; the first has been made.
    *spy.on_copy.lock().unwrap() = Some(Arc::new(move |n| {
        if n == 2 {
            for (id, _, _) in rows(&inner, "Archive") {
                let _ = inner.remove(&alice(), id);
            }
            let _ = inner.remove_folder(&alice(), &folder("Archive"));
        }
    }));
    a.write(b"x1 COPY 1:3 Trash\r\n");
    let reply = common::wait_for_bye(&mut a);
    assert!(!reply.contains("x1 OK"), "{reply}");
    assert!(a.closed(std::time::Duration::from_secs(10)));
    assert!(
        rows(&*spy, "Trash").is_empty(),
        "the copy that was made stays"
    );
}
