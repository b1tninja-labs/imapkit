//! `APPEND` (RFC 9051 section 6.3.12): what it stores, what it answers, and the bound on what it takes.

mod common;

use std::sync::atomic::Ordering;

use std::time::Duration;

use common::{Running, Scratch, Spy, alice, mail, serving, validity};
use mxkit_host::{Folder, MailStore, StoreError};

fn count(store: &impl MailStore, folder: &str) -> usize {
    store
        .list(&alice(), &Folder::new(folder).unwrap())
        .unwrap()
        .messages
        .len()
}

#[test]
fn a_message_is_appended_with_its_flags_and_the_uid_is_answered() {
    let scratch = Scratch::new();
    let (server, store) = serving(&scratch, "");
    store
        .create_folder(&alice(), &Folder::new("Sent").unwrap())
        .unwrap();
    let mut peer = server.signed_in();
    let body = mail("hello", "text");
    let reply = peer.append("Sent (\\Seen \\Flagged)", &body);
    let validity_now = validity(&peer.ok("EXAMINE Sent"));
    peer.ok("UNSELECT");
    assert!(
        reply.contains(&format!("[APPENDUID {validity_now} 1]")),
        "{reply}"
    );
    // The second message has the next UID, and a date is accepted with the flags or without them.
    let reply = peer.append("Sent \"17-Jul-1996 02:44:25 -0700\"", &body);
    assert!(
        reply.contains(&format!("[APPENDUID {validity_now} 2]")),
        "{reply}"
    );
    let reply = peer.append("Sent (\\Draft) \" 5-Jan-2020 23:59:59 +0000\"", &body);
    assert!(
        reply.contains(&format!("[APPENDUID {validity_now} 3]")),
        "{reply}"
    );
    peer.ok("SELECT Sent");
    let flags = peer.ok("FETCH 1:3 (FLAGS)");
    assert!(
        flags.contains("* 1 FETCH (FLAGS (\\Seen \\Flagged))"),
        "{flags}"
    );
    assert!(flags.contains("* 2 FETCH (FLAGS ())"), "{flags}");
    assert!(flags.contains("* 3 FETCH (FLAGS (\\Draft))"), "{flags}");
    // What was stored is what was sent.
    let fetched = peer.ok("FETCH 1 (BODY[])");
    assert!(
        fetched.contains(&format!("BODY[] {{{}}}", body.len())),
        "{fetched}"
    );
    // Not a keyword, nor `\Recent`: ignored, as `STORE` ignores them; a name that is no flag at all is an error.
    peer.ok("UNSELECT");
    let reply = peer.append("Sent (\\Seen $Junk \\Recent)", &body);
    assert!(reply.contains("APPENDUID"), "{reply}");
    assert_eq!(count(&store, "Sent"), 4);
    let reply = peer.append("Sent (\\Seen \\)", &body);
    assert!(reply.contains(" BAD "), "{reply}");
    assert_eq!(count(&store, "Sent"), 4);
}

#[test]
fn an_appended_message_to_the_selected_folder_is_announced_before_the_answer() {
    let scratch = Scratch::new();
    scratch.deliver(1000, &mail("one", "a"));
    let (server, store) = serving(&scratch, "");
    let mut peer = server.selected();
    let reply = peer.append("INBOX (\\Seen)", &mail("two", "b"));
    let exists = reply.find("* 2 EXISTS").expect("EXISTS");
    let done = reply.find("APPENDUID").expect("APPENDUID");
    assert!(exists < done, "{reply}");
    assert_eq!(count(&store, "INBOX"), 2);
    // `inbox` is the inbox, in any case.
    let reply = peer.append("inbox", &mail("three", "c"));
    assert!(reply.contains("* 3 EXISTS"), "{reply}");
}

#[test]
fn a_literal_that_is_not_waited_for_is_taken_and_one_that_is_too_large_is_refused() {
    let scratch = Scratch::new();
    let (server, store) = serving(&scratch, "max-append 4096\nmax-message 1048576");
    store
        .create_folder(&alice(), &Folder::new("Sent").unwrap())
        .unwrap();
    let mut peer = server.signed_in();
    let capabilities = peer.ok("CAPABILITY");
    assert!(capabilities.contains("LITERAL-"), "{capabilities}");
    assert!(!capabilities.contains("LITERAL+"), "{capabilities}");
    assert!(
        capabilities.contains("UIDPLUS") && capabilities.contains("MOVE"),
        "{capabilities}"
    );
    assert!(!capabilities.contains("MULTIAPPEND") && !capabilities.contains("APPENDLIMIT"));
    // A message at the bound goes in, with a literal sent at once (RFC 7888 allows 4096 octets of them).
    let at_bound = vec![b'a'; 4096];
    let reply = peer.append_at_once("Sent", &at_bound);
    assert!(reply.contains("APPENDUID"), "{reply}");
    assert_eq!(count(&store, "Sent"), 1);
    // One octet more: refused before it is read, whether the client waits or not, and nothing is stored.
    let over = vec![b'a'; 4097];
    let reply = peer.append("Sent", &over);
    assert!(
        reply.contains(" BAD ") && reply.contains("literal too large"),
        "{reply}"
    );
    assert_eq!(count(&store, "Sent"), 1);
    // The session is still there.
    peer.ok("NOOP");
}

#[test]
fn the_bound_on_an_append_is_the_smaller_of_the_two_settings() {
    for (extra, bound) in [
        ("max-append 8192\nmax-message 5000", 5000usize),
        ("max-append 5000\nmax-message 8192", 5000),
    ] {
        let scratch = Scratch::new();
        let (server, store) = serving(&scratch, extra);
        store
            .create_folder(&alice(), &Folder::new("Sent").unwrap())
            .unwrap();
        let mut peer = server.signed_in();
        let reply = peer.append("Sent", &vec![b'x'; bound]);
        assert!(reply.contains("APPENDUID"), "{extra}: {reply}");
        let reply = peer.append("Sent", &vec![b'x'; bound + 1]);
        assert!(reply.contains(" BAD "), "{extra}: {reply}");
        assert_eq!(count(&store, "Sent"), 1, "{extra}");
    }
}

#[test]
fn append_is_refused_for_what_cannot_be_stored() {
    let scratch = Scratch::new();
    let (server, store) = serving(&scratch, "");
    let mut peer = server.signed_in();
    let body = mail("x", "y");
    // A folder that is not there: the client may create it and try again (RFC 9051 section 6.3.12).
    let reply = peer.append("Nowhere", &body);
    assert!(reply.contains("NO [TRYCREATE]"), "{reply}");
    // A name no folder has.
    let reply = peer.append("\"\"", &body);
    assert!(reply.contains("NO [CANNOT]"), "{reply}");
    let reply = peer.append("&AOk", &body);
    assert!(reply.contains(" BAD "), "{reply}");
    // A date that is not one, and a date with a flag list after it.
    store
        .create_folder(&alice(), &Folder::new("Sent").unwrap())
        .unwrap();
    for date in [
        "\"17-Jul-1996\"",
        "\"17-Jul-1996 02:44:25\"",
        "\"17-Jux-1996 02:44:25 -0700\"",
        "\"17-Jul-1996 02:44:25 -07\"",
        "\"17/Jul/1996 02:44:25 -0700\"",
        "\"17-Jul-1996 25:44:25 -0700\"",
        "\"\"",
    ] {
        let reply = peer.append(&format!("Sent {date}"), &body);
        assert!(reply.contains(" BAD "), "{date}: {reply}");
    }
    let reply = peer.append("Sent \"17-Jul-1996 02:44:25 -0700\" (\\Seen)", &body);
    assert!(reply.contains(" BAD "), "{reply}");
    // A NUL in the message is a BAD command (RFC 9051 section 4.3.1: a binary string needs `literal8`, which is not
    // offered), answered where the literal ends; the session goes on and the store is not asked.
    let mut nul = server.signed_in();
    nul.write(b"n APPEND Sent {5+}\r\nb\0c\r\n\r\n");
    assert!(nul.until("n").contains("n BAD NUL in a literal"));
    nul.ok("NOOP");
    assert_eq!(count(&store, "Sent"), 0);
    // A message that is no message at all, and an empty one.
    let reply = peer.append("Sent", b"");
    assert!(reply.contains("NO [CANNOT]"), "{reply}");
    assert_eq!(count(&store, "Sent"), 0);
    // A binary literal is not offered, and a literal is what a message has to be.
    peer.write(b"b1 APPEND Sent ~{3}\r\n");
    assert!(peer.line(Duration::from_secs(10)).unwrap().starts_with('+'));
    peer.write(b"abc\r\n");
    assert!(peer.until("b1").contains(" BAD "));
    assert!(peer.run("APPEND Sent").contains(" BAD "));
    assert!(peer.run("APPEND Sent \"text\"").contains(" BAD "));
    assert!(peer.run("APPEND").contains(" BAD "));
    assert_eq!(count(&store, "Sent"), 0);
}

#[test]
fn what_the_store_refuses_is_said_with_the_code_that_fits() {
    let scratch = Scratch::new();
    let spy = Spy::new(scratch.store());
    spy.create_folder(&alice(), &Folder::new("Sent").unwrap())
        .unwrap();
    let server = Running::with(scratch.settings(""), scratch.users(), spy.clone());
    let mut peer = server.signed_in();
    let body = mail("x", "y");
    for (error, text) in [
        (StoreError::TooLarge, "NO [LIMIT]"),
        (StoreError::TooManyMessages, "NO [OVERQUOTA]"),
        (StoreError::InvalidMessage, "NO [CANNOT]"),
        (StoreError::NotSupported, "NO [CANNOT]"),
        (StoreError::NoSuchFolder, "NO [TRYCREATE]"),
        (
            StoreError::Io(std::io::ErrorKind::Other),
            "NO [UNAVAILABLE]",
        ),
    ] {
        *spy.fail_append.lock().unwrap() = Some((error, spy.appends.load(Ordering::SeqCst) + 1));
        let reply = peer.append("Sent", &body);
        assert!(reply.contains(text), "{text}: {reply}");
    }
    assert_eq!(count(&*spy, "Sent"), 0);
    let reply = peer.append("Sent", &body);
    assert!(reply.contains("APPENDUID"), "{reply}");
}

/// What `APPEND` has to wait for, as `append` does, up to the continuation request. `None` when the answer is not one.
fn begin(peer: &mut common::Peer, tag: &str, size: usize) -> String {
    peer.write(format!("{tag} APPEND INBOX {{{size}}}\r\n").as_bytes());
    peer.line(Duration::from_secs(30)).expect("an answer")
}

#[test]
fn the_literals_held_by_all_connections_are_bounded_by_a_budget() {
    let scratch = Scratch::new();
    // The bound of an APPEND is 8192 octets, and 30000 are held at most by all: three of them, not four.
    let server = Running::start(&scratch, "max-append 8192\nmax-literal-memory 30000\n");
    let size = 8192;
    let mut holders: Vec<_> = (0..3).map(|_| server.signed_in()).collect();
    for (i, peer) in holders.iter_mut().enumerate() {
        assert_eq!(begin(peer, "h", size), "+ Ready", "holder {i}");
        // Part of it arrives and the rest does not: the literal is in flight.
        peer.write(&[b'x'; 100]);
    }
    let mut fourth = server.signed_in();
    let refused = begin(&mut fourth, "f", size);
    assert!(refused.starts_with("f NO [LIMIT] "), "{refused}");
    // The refusal is a completion: the connection goes on, and nothing of the literal was asked for.
    fourth.ok("NOOP");
    // A small command is not held up by the budget's being spent: its literals are small, and the fourth one
    // is not the one that would not fit.
    let mut other = server.signed_in();
    assert!(other.run("LIST \"\" {1}\r\n*").contains("OK"));
    // One finishes (stored or refused, either gives the octets back).
    let first = &mut holders[0];
    first.write(&vec![b'y'; size - 100]);
    first.write(b"\r\n");
    first.until("h");
    // Now the fourth fits.
    assert_eq!(begin(&mut fourth, "g", size), "+ Ready");
    // A connection that goes away in the middle of a literal gives its octets back too.
    drop(holders);
    // The server notices the closed connections as it reads, which is soon and not at once: ask again.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while begin(&mut other, "o", size) != "+ Ready" {
        assert!(
            std::time::Instant::now() < deadline,
            "the budget stayed spent"
        );
    }
}

#[test]
fn a_literal_of_a_command_other_than_append_is_small() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "");
    let mut peer = server.signed_in();
    // 8192 octets and no more, before the continuation request is sent.
    for command in ["SELECT", "CREATE", "STATUS", "LIST \"\""] {
        peer.write(format!("p {command} {{8193}}\r\n").as_bytes());
        let reply = peer.line(Duration::from_secs(30)).expect("an answer");
        assert_eq!(reply, "p BAD literal too large", "{command}");
    }
    peer.write(b"p CREATE {8192}\r\n");
    assert_eq!(peer.line(Duration::from_secs(30)).unwrap(), "+ Ready");
    peer.write(&vec![b'a'; 8192]);
    peer.write(b"\r\n");
    // 8192 octets is more than a name may be (255): refused as a name, not as a literal.
    let reply = peer.until("p");
    assert!(reply.contains("p NO [CANNOT]"), "{reply}");
    // The message of an APPEND has the large limit.
    let body = mail("big", &"b".repeat(100_000));
    let reply = peer.append("INBOX", &body);
    assert!(reply.contains("APPENDUID"), "{reply}");
}

#[test]
fn a_client_that_drips_a_literal_is_cut_at_the_time_the_literal_has() {
    let scratch = Scratch::new();
    // The idle time is 2 s, and so is the time of a literal of this length: the floor, the idle time if less.
    let server = Running::start(&scratch, "idle-timeout 2\n");
    let mut peer = server.signed_in();
    assert_eq!(begin(&mut peer, "d", 100), "+ Ready");
    let began = std::time::Instant::now();
    // One octet every 0.7 s is never idle for 2 s, and would take over a minute to be the literal.
    let mut sent = 0;
    let bye = loop {
        assert!(
            sent < 10,
            "the connection was kept for {:?}",
            began.elapsed()
        );
        peer.write(b"x");
        sent += 1;
        if let Some(line) = peer.line(Duration::from_millis(700)) {
            break line;
        }
    };
    assert!(bye.starts_with("* BYE "), "{bye}");
    assert!(bye.contains("too slowly"), "{bye}");
    assert!(
        began.elapsed() < Duration::from_secs(5),
        "{:?}",
        began.elapsed()
    );
    // A literal that arrives in its time is not troubled, however slowly it comes at first.
    let mut peer = server.signed_in();
    let message = mail("late", "body");
    assert_eq!(begin(&mut peer, "e", message.len()), "+ Ready");
    for piece in message.chunks(message.len() / 3 + 1) {
        peer.write(piece);
        peer.fill(Duration::from_millis(300));
    }
    peer.write(b"\r\n");
    assert!(peer.until("e").contains("e OK"));
}
