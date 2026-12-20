//! Every folder of the account: `LIST`, `LSUB`, `STATUS`, `SELECT`, `EXAMINE`, `CREATE`, `DELETE`, `RENAME`,
//! `SUBSCRIBE` and `NAMESPACE`, with the flat namespace the server has.

mod common;

use std::fmt::Write as _;
use std::time::Duration;

use common::{Running, Scratch, Spy, alice, mail, put, serving, validity, wait_for_bye};
use mxkit_host::{Flags, Folder, MailStore, StoreError};

fn make(store: &impl MailStore, name: &str) {
    store
        .create_folder(&alice(), &Folder::new(name).unwrap())
        .unwrap();
}

/// What `LIST` answered, one name for each line, as written.
fn names(reply: &str) -> Vec<String> {
    reply
        .lines()
        .filter_map(|l| {
            l.strip_prefix("* LIST ")
                .or_else(|| l.strip_prefix("* LSUB "))
        })
        .map(|l| l.rsplit_once(" NIL ").unwrap().1.to_owned())
        .collect()
}

fn listed_len(store: &impl MailStore, name: &str) -> usize {
    store
        .list(&alice(), &Folder::new(name).unwrap())
        .unwrap()
        .messages
        .len()
}

fn sorted(reply: &str) -> Vec<String> {
    let mut all = names(reply);
    all.sort();
    all
}

#[test]
fn folders_are_made_listed_selected_and_removed() {
    let scratch = Scratch::new();
    scratch.deliver(1000, &mail("one", "a"));
    let (server, store) = serving(&scratch, "");
    let mut peer = server.signed_in();
    peer.ok("CREATE Sent");
    peer.ok("CREATE Archive/2020");
    peer.ok("CREATE \"Drafts &- Notes\"");
    assert!(peer.run("CREATE Sent").contains("NO [ALREADYEXISTS]"));
    assert!(peer.run("CREATE inbox").contains("NO [ALREADYEXISTS]"));
    // The store's own name for the inbox, whatever its case.
    assert!(peer.run("CREATE INBOX").contains("NO [ALREADYEXISTS]"));

    // The namespace has no hierarchy: the delimiter is NIL, a `/` is a character of a name, and nothing has children.
    let list = peer.ok("LIST \"\" \"*\"");
    assert!(
        list.contains("* LIST (\\HasNoChildren) NIL INBOX\r\n"),
        "{list}"
    );
    assert_eq!(
        names(&list),
        ["INBOX", "Sent", "Archive/2020", "\"Drafts &- Notes\""]
    );
    assert!(!list.contains("\\HasChildren"), "{list}");
    assert_eq!(
        names(&peer.ok("LIST \"\" \"%\"")),
        ["INBOX", "Sent", "Archive/2020", "\"Drafts &- Notes\""]
    );
    assert_eq!(names(&peer.ok("LIST \"\" \"Archive/*\"")), ["Archive/2020"]);
    assert_eq!(names(&peer.ok("LIST \"Archive/\" \"%\"")), ["Archive/2020"]);
    assert_eq!(names(&peer.ok("LIST \"\" \"S%t\"")), ["Sent"]);
    // Names are exact, and the inbox is the inbox in any case.
    assert_eq!(names(&peer.ok("LIST \"\" \"sent\"")), Vec::<String>::new());
    assert_eq!(names(&peer.ok("LIST \"\" \"inbox\"")), ["INBOX"]);
    assert_eq!(names(&peer.ok("LIST \"\" \"IN%\"")), ["INBOX"]);
    assert_eq!(
        names(&peer.ok("LIST \"\" \"Archive\"")),
        Vec::<String>::new()
    );
    assert!(
        peer.ok("LIST \"\" \"\"")
            .contains("* LIST (\\Noselect) NIL \"\"\r\n")
    );
    // A pattern too long to be matched is no answer, and no error (RFC 9051 section 6.3.9).
    let long = "a".repeat(600);
    assert_eq!(
        names(&peer.ok(&format!("LIST \"\" {long}"))),
        Vec::<String>::new()
    );
    assert!(
        peer.ok("NAMESPACE")
            .contains("* NAMESPACE ((\"\" NIL)) NIL NIL")
    );
    // Every folder is subscribed.
    assert_eq!(names(&peer.ok("LSUB \"\" \"*\"")).len(), 4);
    assert!(peer.run("LIST \"\"").contains("NO [CANNOT]"));

    // STATUS and SELECT of a folder other than the inbox, and of the inbox.
    let status = peer.ok("STATUS Sent (MESSAGES UIDNEXT UIDVALIDITY UNSEEN DELETED SIZE)");
    assert!(
        status.contains("* STATUS Sent (MESSAGES 0 UIDNEXT 1 UIDVALIDITY "),
        "{status}"
    );
    assert!(
        peer.ok("STATUS INBOX (MESSAGES UNSEEN)")
            .contains("* STATUS INBOX (MESSAGES 1 UNSEEN 1)")
    );
    assert!(
        peer.ok("STATUS \"Drafts &- Notes\" (MESSAGES)")
            .contains("* STATUS \"Drafts &- Notes\" (MESSAGES 0)")
    );
    assert!(
        peer.run("STATUS Nowhere (MESSAGES)")
            .contains("NO [NONEXISTENT]")
    );
    assert!(peer.run("STATUS Sent (BOGUS)").contains(" BAD "));
    // `status-att-list` is not empty (RFC 9051 section 9), and nothing is answered for it.
    let reply = peer.run("STATUS INBOX ()");
    assert!(
        reply.contains(" BAD ") && !reply.contains("* STATUS"),
        "{reply}"
    );
    put(&store, "Sent", Flags::SEEN, &mail("sent", "b"));
    put(&store, "Sent", Flags::NONE, &mail("sent2", "c"));
    let selected = peer.ok("SELECT Sent");
    assert!(selected.contains("* 2 EXISTS"), "{selected}");
    assert!(selected.contains("[UIDNEXT 3]"), "{selected}");
    assert!(selected.contains("[READ-WRITE]"), "{selected}");
    assert!(
        peer.ok("FETCH 1:2 FLAGS")
            .contains("* 1 FETCH (FLAGS (\\Seen))")
    );
    // `EXAMINE` of another folder, which a change does not reach.
    assert!(peer.ok("EXAMINE Sent").contains("[READ-ONLY]"));
    assert!(
        peer.run("STORE 2 +FLAGS (\\Seen)")
            .contains("NO [READ-ONLY]")
    );
    assert!(peer.run("EXPUNGE").contains("NO [READ-ONLY]"));
    // A failed `SELECT` leaves nothing selected.
    assert!(peer.run("SELECT Nowhere").contains("NO [NONEXISTENT]"));
    assert!(peer.run("FETCH 1 FLAGS").contains(" BAD "));
    assert!(peer.run("SELECT").contains(" BAD "));
    assert!(peer.run("UNSELECT").contains(" BAD "));

    // Only an empty folder is removed; the inbox never is.
    assert!(
        peer.run("DELETE Sent")
            .contains("NO the mailbox holds messages")
    );
    assert_eq!(listed_len(&store, "Sent"), 2);
    assert!(
        peer.run("DELETE INBOX")
            .contains("NO [CANNOT] INBOX cannot be deleted")
    );
    assert!(peer.run("DELETE inbox").contains("NO [CANNOT]"));
    let before = validity(&peer.ok("EXAMINE Archive/2020"));
    peer.ok("UNSELECT");
    peer.ok("DELETE Archive/2020");
    assert!(peer.run("DELETE Archive/2020").contains("NO [NONEXISTENT]"));
    assert!(peer.run("SELECT Archive/2020").contains("NO [NONEXISTENT]"));
    // Made again, it is a new folder: another UIDVALIDITY.
    peer.ok("CREATE Archive/2020");
    let after = validity(&peer.ok("EXAMINE Archive/2020"));
    assert_ne!(before, after);
}

#[test]
fn mailbox_names_are_checked() {
    let scratch = Scratch::new();
    let (server, _store) = serving(&scratch, "");
    let mut peer = server.signed_in();
    // A name a folder cannot have.
    assert!(peer.run("CREATE \"\"").contains("NO [CANNOT]"));
    let long = "x".repeat(300);
    assert!(peer.run(&format!("CREATE {long}")).contains("NO [CANNOT]"));
    assert!(peer.run("RENAME INBOX \"\"").contains("NO [CANNOT]"));
    // Modified UTF-7 that is not (RFC 9051 appendix A.1) is no mailbox name.
    for bad in ["&AOk", "&AGE-", "&-&-&", "&AOkA-"] {
        let reply = peer.run(&format!("CREATE {bad}"));
        assert!(reply.contains(" BAD "), "{bad}: {reply}");
    }
    // A CR cannot come in a name, as a literal either.
    peer.write(b"n2 CREATE {3+}\r\nc\rd\r\n");
    assert!(peer.until("n2").contains(" BAD "));
    assert!(peer.run("SELECT &AOk").contains(" BAD "));
    assert!(peer.run("DELETE &AOk").contains(" BAD "));
    assert!(peer.run("STATUS &AOk (MESSAGES)").contains(" BAD "));
    assert!(peer.run("LIST \"\" &AOk").contains(" BAD "));
    // A name of one argument; a command without one.
    assert!(peer.run("CREATE").contains(" BAD "));
    assert!(peer.run("CREATE a b").contains(" BAD "));
    assert!(peer.run("RENAME a").contains(" BAD "));
    assert!(peer.run("DELETE").contains(" BAD "));
    // A NUL in a literal is a BAD command, in any command that is not `APPEND`'s too, and the session goes on.
    let mut nul = server.signed_in();
    nul.write(b"n1 CREATE {3}\r\n");
    assert!(nul.line(Duration::from_secs(10)).unwrap().starts_with('+'));
    nul.write(b"a\0b\r\n");
    assert!(nul.until("n1").contains("n1 BAD NUL in a literal"));
    nul.ok("NOOP");
    // Nothing of that was made.
    assert_eq!(names(&peer.ok("LIST \"\" \"*\"")), ["INBOX"]);

    // `é` is `&AOk-` to a client of the old revision and UTF-8 to one that enabled the new.
    peer.ok("CREATE &AOk-");
    assert!(peer.run("CREATE &AOk-").contains("NO [ALREADYEXISTS]"));
    assert_eq!(names(&peer.ok("LIST \"\" \"*\"")), ["INBOX", "&AOk-"]);
    assert!(
        peer.ok("STATUS &AOk- (MESSAGES)")
            .contains("* STATUS &AOk- (MESSAGES 0)")
    );
    peer.ok("ENABLE IMAP4rev2");
    assert_eq!(names(&peer.ok("LIST \"\" \"*\"")), ["INBOX", "\"é\""]);
    assert!(peer.run("CREATE \"é\"").contains("NO [ALREADYEXISTS]"));
    // UTF-8 that is not a name: invalid, or a character that reverses the direction of text.
    peer.write(b"u1 CREATE {2}\r\n");
    assert!(peer.line(Duration::from_secs(10)).unwrap().starts_with('+'));
    peer.write(&[0xc3, 0x28, b'\r', b'\n']);
    assert!(peer.until("u1").contains(" BAD "));
    assert!(peer.run("CREATE \"a\u{202e}b\"").contains("NO [CANNOT]"));
    assert!(
        peer.run("SELECT \"a\u{202e}b\"")
            .contains("NO [NONEXISTENT]")
    );
    assert_eq!(names(&peer.ok("LIST \"\" \"*\"")), ["INBOX", "\"é\""]);
}

#[test]
fn a_folder_is_renamed_with_its_messages_uids_and_validity() {
    let scratch = Scratch::new();
    let (server, store) = serving(&scratch, "");
    make(&store, "Work");
    make(&store, "Work/old");
    put(&store, "Work", Flags::SEEN, &mail("a", "1"));
    put(&store, "Work", Flags::NONE, &mail("b", "2"));
    put(&store, "Work/old", Flags::NONE, &mail("c", "3"));
    let mut peer = server.signed_in();
    let first = peer.ok("SELECT Work");
    peer.ok("UNSELECT");
    peer.ok("RENAME Work Done");
    // Not found under the old name, and the same folder under the new one.
    assert!(peer.run("SELECT Work").contains("NO [NONEXISTENT]"));
    let second = peer.ok("SELECT Done");
    assert_eq!(validity(&first), validity(&second));
    assert!(
        second.contains("* 2 EXISTS") && second.contains("[UIDNEXT 3]"),
        "{second}"
    );
    assert!(
        peer.ok("FETCH 1:2 (UID FLAGS)")
            .contains("* 1 FETCH (UID 1 FLAGS (\\Seen))")
    );
    peer.ok("UNSELECT");
    // The namespace is flat: `Work/old` is another folder, which stays.
    assert_eq!(
        sorted(&peer.ok("LIST \"\" \"*\"")),
        ["Done", "INBOX", "Work/old"]
    );
    assert!(
        peer.ok("STATUS Work/old (MESSAGES)")
            .contains("(MESSAGES 1)")
    );
    // A folder made under the old name is a new one.
    peer.ok("CREATE Work");
    let third = peer.ok("EXAMINE Work");
    assert_ne!(validity(&third), validity(&first));
    peer.ok("UNSELECT");

    // What cannot be renamed, and what cannot be renamed to.
    assert!(peer.run("RENAME Done Work").contains("NO [ALREADYEXISTS]"));
    assert!(peer.run("RENAME Done Done").contains("NO [ALREADYEXISTS]"));
    assert!(peer.run("RENAME Nowhere Else").contains("NO [NONEXISTENT]"));
    assert!(peer.run("RENAME INBOX Old").contains("NO [CANNOT]"));
    assert!(peer.run("RENAME inbox Old").contains("NO [CANNOT]"));
    assert!(peer.run("RENAME Done INBOX").contains("NO [ALREADYEXISTS]"));
    assert!(peer.run("RENAME Done inbox").contains("NO [ALREADYEXISTS]"));
    assert!(peer.run("RENAME Done \"\"").contains("NO [CANNOT]"));
    assert!(peer.run("RENAME Done &AOk").contains(" BAD "));
    assert_eq!(
        sorted(&peer.ok("LIST \"\" \"*\"")),
        ["Done", "INBOX", "Work", "Work/old"]
    );
    // The folder a session has selected is in use, for a rename and for a delete.
    peer.ok("SELECT Done");
    assert!(peer.run("RENAME Done Elsewhere").contains("NO [INUSE]"));
    assert!(peer.run("DELETE Done").contains("NO [INUSE]"));
    peer.ok("RENAME Work Other");
    peer.ok("UNSELECT");
    peer.ok("RENAME Done Elsewhere");
    assert!(
        peer.ok("STATUS Elsewhere (MESSAGES)")
            .contains("MESSAGES 2")
    );
}

#[test]
fn a_store_that_cannot_rename_is_a_refusal_not_a_failure() {
    let scratch = Scratch::new();
    let spy = Spy::new(scratch.store());
    make(&*spy, "A");
    let server = Running::with(scratch.settings(""), scratch.users(), spy.clone());
    let mut peer = server.signed_in();
    *spy.fail_rename.lock().unwrap() = Some((StoreError::NotSupported, 1));
    assert!(peer.run("RENAME A B").contains("NO [CANNOT]"));
    *spy.fail_rename.lock().unwrap() = Some((StoreError::Io(std::io::ErrorKind::Other), 1));
    let reply = peer.run("RENAME A B");
    assert!(reply.contains("NO [UNAVAILABLE]"), "{reply}");
    // Nothing of the store's own text, which may say where a file is.
    assert!(!reply.to_lowercase().contains("other"), "{reply}");
}

#[test]
fn every_folder_is_subscribed_and_none_can_be_unsubscribed() {
    let scratch = Scratch::new();
    let (server, store) = serving(&scratch, "");
    make(&store, "Sent");
    let mut peer = server.signed_in();
    peer.ok("SUBSCRIBE Sent");
    peer.ok("SUBSCRIBE INBOX");
    peer.ok("SUBSCRIBE inbox");
    assert!(peer.run("SUBSCRIBE Nowhere").contains("NO [NONEXISTENT]"));
    assert!(peer.run("SUBSCRIBE").contains(" BAD "));
    assert!(peer.run("SUBSCRIBE &AOk").contains(" BAD "));
    assert!(peer.run("UNSUBSCRIBE Sent").contains("NO [CANNOT]"));
    assert!(peer.run("UNSUBSCRIBE INBOX").contains("NO [CANNOT]"));
    // A name that is not subscribed to is not subscribed to (RFC 9051 section 6.3.8).
    peer.ok("UNSUBSCRIBE Nowhere");
    assert_eq!(names(&peer.ok("LSUB \"\" \"*\"")), ["INBOX", "Sent"]);
    assert_eq!(names(&peer.ok("LSUB \"\" \"S*\"")), ["Sent"]);
}

#[test]
fn a_session_that_has_a_folder_selected_is_told_when_it_goes() {
    for how in ["delete", "rename", "delete and make again"] {
        let scratch = Scratch::new();
        let (server, store) = serving(&scratch, "");
        make(&store, "Temp");
        let mut watcher = server.signed_in();
        watcher.ok("SELECT Temp");
        let mut other = server.signed_in();
        match how {
            "delete" => {
                other.ok("DELETE Temp");
            }
            "rename" => {
                other.ok("RENAME Temp Elsewhere");
            }
            _ => {
                other.ok("DELETE Temp");
                other.ok("CREATE Temp");
            }
        }
        // The next look at the store finds that what was selected is not what the session holds.
        watcher.write(b"w NOOP\r\n");
        let text = wait_for_bye(&mut watcher);
        assert!(
            text.contains("* BYE the selected mailbox was deleted or renamed"),
            "{how}: {text}"
        );
        assert!(!text.contains("w OK"), "{how}: {text}");
        // The other session is not troubled by it.
        other.ok("NOOP");
    }
}

#[test]
fn another_session_sees_what_one_does_to_a_folder_at_its_next_command() {
    let scratch = Scratch::new();
    scratch.deliver(1000, &mail("one", "a"));
    scratch.deliver(2000, &mail("two", "b"));
    let (server, store) = serving(&scratch, "");
    make(&store, "Archive");
    let mut a = server.selected();
    let mut b = server.signed_in();
    let mut c = server.signed_in();
    c.ok("SELECT Archive");
    // `b` moves a message away; `a` is told with its next command, as RFC 9051 section 7.5.1 has it, and `c` hears
    // of what came.
    b.ok("SELECT INBOX");
    b.ok("MOVE 1 Archive");
    assert!(a.ok("NOOP").contains("* 1 EXPUNGE\r\n"));
    let noop = c.ok("NOOP");
    assert!(noop.contains("* 1 EXISTS"), "{noop}");
    // A folder made by another session is listed at once.
    b.ok("CREATE Later");
    assert!(names(&a.ok("LIST \"\" \"*\"")).contains(&"Later".to_owned()));
}

#[test]
fn a_pipelining_client_is_slowed_to_the_work_budget_of_its_connection() {
    let scratch = Scratch::new();
    let (server, store) = serving(&scratch, "");
    // 90 names of 255 octets that a pattern of 254 runs and a letter that is not there goes through to the end.
    for i in 0..90 {
        make(&store, &format!("{}{i:03}", "a".repeat(252)));
    }
    let mut pattern = String::from("*");
    for _ in 0..254 {
        pattern.push_str("a*");
    }
    pattern.push_str("b*");
    assert!(pattern.len() <= 512);
    let mut peer = server.signed_in();
    // 200 commands in one write. Each costs about 90 names of 500 steps: about nine million steps in all, of which
    // the bucket holds four million at the start and gives back four million a second. No answer is cut short.
    let mut wire = String::new();
    for i in 0..200 {
        writeln!(wire, "p{i} LIST \"\" \"{pattern}\"\r").unwrap();
    }
    let began = std::time::Instant::now();
    peer.write(wire.as_bytes());
    let last = peer.until("p199");
    assert!(last.contains("p199 OK"), "{last}");
    assert!(
        began.elapsed() >= Duration::from_millis(900),
        "{:?}",
        began.elapsed()
    );
}
