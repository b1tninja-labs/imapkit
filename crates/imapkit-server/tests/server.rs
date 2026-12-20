//! The server on loopback, over the delivery store's layout. Clients are a TLS peer written for these tests that
//! accepts any certificate (the transcript is what is tried, not the trust) and, in a few tests, the sans-I/O
//! `imapkit` client, which reads what the server wrote with the strict reader of the library.

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use imapkit::{Client, Data, Event, Limits, MessageData, Status, Tag, Transport};
use imapkit_server::{Host, Settings, StartError};
use mxkit_core::base64;
use mxkit_host::{
    Account, DirMailStore, Flags, Folder, Identity, MailStore, Mechanisms, UsersFile, Verdict,
};
mod common;
use common::{
    ALICE, Counter, PASSWORD, Peer, Running, Scratch, Wire, alice, mail, wait_for_bye, watched,
};

// ---- the transcript tests -----------------------------------------------------------------------------------

#[test]
fn a_clear_connection_offers_starttls_and_no_password_until_tls() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "");
    let mut peer = server.clear();
    let greeting = peer.greeting();
    assert!(
        greeting.starts_with("* OK [CAPABILITY IMAP4rev2 IMAP4rev1"),
        "{greeting}"
    );
    let caps = peer.run("CAPABILITY");
    assert!(
        caps.contains(" STARTTLS") && caps.contains(" LOGINDISABLED"),
        "{caps}"
    );
    assert!(!caps.contains("AUTH=PLAIN"), "{caps}");
    let login = peer.run(&format!("LOGIN {ALICE} {PASSWORD}"));
    assert!(login.contains("NO [PRIVACYREQUIRED]"), "{login}");
    let auth = peer.run("AUTHENTICATE PLAIN");
    assert!(auth.contains("NO [PRIVACYREQUIRED]"), "{auth}");
    assert!(peer.ok("STARTTLS").contains("OK"));
    peer.upgrade();
    let caps = peer.run("CAPABILITY");
    assert!(
        caps.contains("AUTH=PLAIN") && caps.contains("SASL-IR"),
        "{caps}"
    );
    assert!(
        !caps.contains("STARTTLS") && !caps.contains("LOGINDISABLED"),
        "{caps}"
    );
    peer.ok(&format!("LOGIN {ALICE} {PASSWORD}"));
    let state = peer.run("SELECT INBOX");
    assert!(state.contains("t7 OK [READ-WRITE]"), "{state}");
}

#[test]
fn what_is_piped_behind_starttls_is_never_run() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "");
    let mut peer = server.clear();
    peer.greeting();
    peer.write(format!("a STARTTLS\r\nb LOGIN {ALICE} {PASSWORD}\r\n").as_bytes());
    let reply = peer.until("a");
    assert!(reply.contains("a OK"), "{reply}");
    peer.upgrade();
    // Had the login run, this would be answered in the selected state of a signed-in user.
    let reply = peer.run("SELECT INBOX");
    assert!(
        reply.contains("t1 BAD") || reply.contains("t1 NO"),
        "{reply}"
    );
    assert!(!peer.text().contains("b OK"), "{}", peer.text());
}

#[test]
fn a_password_in_clear_needs_the_setting_and_a_loopback_peer() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "allow-cleartext-auth on\n");
    let mut peer = server.clear();
    let greeting = peer.greeting();
    assert!(
        greeting.contains("AUTH=PLAIN") && !greeting.contains("LOGINDISABLED"),
        "{greeting}"
    );
    peer.ok(&format!("LOGIN {ALICE} {PASSWORD}"));
    // The setting is held to loopback listeners.
    let text = "listen 0.0.0.0:0\ntls-certificate x\ntls-key y\nusers u\nstore s\nstate t\nallow-cleartext-auth on\n";
    assert!(Settings::parse(text).is_err());
    let settings = Settings::parse(&text.replace("0.0.0.0:0", "127.0.0.1:0")).unwrap();
    assert!(settings.allow_cleartext_auth);
}

#[test]
fn signing_in_with_login_and_authenticate_plain() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "");
    // The initial response in the command, then the empty-challenge form.
    let plain = base64::encode(format!("\0{ALICE}\0{PASSWORD}").as_bytes());
    let mut peer = server.implicit();
    peer.greeting();
    let reply = peer.run(&format!("AUTHENTICATE PLAIN {plain}"));
    assert!(reply.contains("OK [CAPABILITY IMAP4rev2"), "{reply}");
    assert!(!reply.contains("AUTH=PLAIN"), "{reply}");
    let mut peer = server.implicit();
    peer.greeting();
    peer.write(b"a AUTHENTICATE PLAIN\r\n");
    assert_eq!(peer.line(Duration::from_secs(10)).unwrap(), "+ ");
    peer.write(format!("{plain}\r\n").as_bytes());
    assert!(peer.until("a").contains("a OK"));
    // A wrong password, the right one for someone else as authorization identity, and a cancelled exchange.
    let mut peer = server.implicit();
    peer.greeting();
    let wrong = base64::encode(format!("\0{ALICE}\0nope").as_bytes());
    assert!(
        peer.run(&format!("AUTHENTICATE PLAIN {wrong}"))
            .contains("NO [AUTHENTICATIONFAILED]")
    );
    let other = base64::encode(format!("bob@example.org\0{ALICE}\0{PASSWORD}").as_bytes());
    assert!(
        peer.run(&format!("AUTHENTICATE PLAIN {other}"))
            .contains("NO [AUTHENTICATIONFAILED]")
    );
    peer.write(b"c AUTHENTICATE PLAIN\r\n");
    peer.line(Duration::from_secs(10)).unwrap();
    peer.write(b"*\r\n");
    assert!(peer.until("c").contains("c BAD"));
    // Neither the mechanism nor the password in LOGIN is taken for other forms.
    assert!(peer.run("AUTHENTICATE SCRAM-SHA-256").contains("NO"));
    assert!(peer.run(&format!("LOGIN {ALICE}")).contains("BAD"));
    peer.ok(&format!("LOGIN {ALICE} {PASSWORD}"));
}

#[test]
fn failed_sign_ins_end_the_connection() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "auth-failures 2\n");
    let mut peer = server.implicit();
    peer.greeting();
    assert!(
        peer.run(&format!("LOGIN {ALICE} wrong"))
            .contains("NO [AUTHENTICATIONFAILED]")
    );
    // An unknown name is told the same way.
    let reply = peer.run("LOGIN nobody@example.org wrong");
    assert!(reply.contains("NO [AUTHENTICATIONFAILED]"), "{reply}");
    assert!(peer.closed(Duration::from_secs(5)));
    assert!(
        peer.text().contains("* BYE too many failed sign-ins"),
        "{}",
        peer.text()
    );
}

#[test]
fn delivered_mail_is_read_flagged_and_expunged() {
    let scratch = Scratch::new();
    let first = scratch.deliver(1000, &mail("one", "first body"));
    let second = scratch.deliver(2000, &mail("two", "second body"));
    let third = scratch.deliver(3000, &mail("three", "third body"));
    let server = Running::start(&scratch, "");
    let mut peer = server.implicit();
    assert!(peer.greeting().starts_with("* OK"));
    peer.ok(&format!("LOGIN {ALICE} {PASSWORD}"));
    let select = peer.ok("SELECT INBOX");
    for want in [
        "* FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)",
        "* 3 EXISTS",
        "* 0 RECENT",
        "* OK [UNSEEN 1]",
        "* OK [UIDVALIDITY ",
        "* OK [UIDNEXT 4]",
        "* OK [PERMANENTFLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)]",
        "t2 OK [READ-WRITE]",
    ] {
        assert!(select.contains(want), "{want} not in {select}");
    }
    let fetch = peer.ok("FETCH 1:2 (UID FLAGS RFC822.SIZE INTERNALDATE)");
    assert!(
        fetch.contains("* 1 FETCH (UID 1 FLAGS () RFC822.SIZE "),
        "{fetch}"
    );
    assert!(
        fetch.contains("INTERNALDATE \"") && fetch.contains("* 2 FETCH (UID 2 "),
        "{fetch}"
    );
    // BODY[] sets \Seen and says so; BODY.PEEK[] does not.
    let quiet = peer.ok("FETCH 1 BODY.PEEK[TEXT]");
    assert!(
        quiet.contains("BODY[TEXT] {12}\r\nfirst body\r\n)"),
        "{quiet}"
    );
    assert!(!quiet.contains("FLAGS"), "{quiet}");
    let seen = peer.ok("FETCH 1 BODY[TEXT]<0.5>");
    assert!(seen.contains("BODY[TEXT]<0> {5}\r\nfirst"), "{seen}");
    assert!(seen.contains("FLAGS (\\Seen)"), "{seen}");
    // The flag is the store's: another session sees it.
    let mut other = server.selected();
    assert!(other.ok("FETCH 1 FLAGS").contains("FLAGS (\\Seen)"));
    // STORE, with and without .SILENT, by number and by UID.
    assert!(
        peer.ok("STORE 2 +FLAGS (\\Deleted \\Flagged)")
            .contains("* 2 FETCH (FLAGS (\\Flagged \\Deleted))")
    );
    assert_eq!(
        peer.ok("STORE 3 +FLAGS.SILENT \\Deleted")
            .matches("FETCH")
            .count(),
        0
    );
    assert!(
        peer.ok("UID STORE 3 -FLAGS (\\Deleted)")
            .contains("* 3 FETCH (UID 3 FLAGS ())")
    );
    assert!(peer.ok("STORE 2 FLAGS (\\Seen)").contains("FLAGS (\\Seen)"));
    peer.ok("STORE 2 +FLAGS.SILENT \\Deleted");
    // Nothing leaves the store before EXPUNGE.
    assert!(second.exists());
    let expunge = peer.ok("EXPUNGE");
    assert!(expunge.contains("* 2 EXPUNGE\r\n"), "{expunge}");
    assert!(!second.exists() && first.exists() && third.exists());
    let check = peer.ok("SEARCH ALL");
    assert!(check.contains("* SEARCH 1 2\r\n"), "{check}");
    assert!(peer.ok("UID SEARCH ALL").contains("* SEARCH 1 3\r\n"));
    // CLOSE removes what is marked, without a word.
    peer.ok("UID STORE 3 +FLAGS.SILENT \\Deleted");
    let close = peer.ok("CLOSE");
    assert!(!close.contains("EXPUNGE"), "{close}");
    assert!(!third.exists() && first.exists());
    assert!(peer.run("FETCH 1 FLAGS").contains("BAD"));
    assert!(peer.ok("LOGOUT").contains("* BYE"));
    assert!(peer.closed(Duration::from_secs(5)));
}

#[test]
fn an_examined_mailbox_cannot_be_changed() {
    let scratch = Scratch::new();
    let message = scratch.deliver(1000, &mail("one", "body"));
    let server = Running::start(&scratch, "");
    let mut peer = server.implicit();
    peer.greeting();
    peer.ok(&format!("LOGIN {ALICE} {PASSWORD}"));
    let examine = peer.ok("EXAMINE INBOX");
    assert!(
        examine.contains("[READ-ONLY]") && examine.contains("PERMANENTFLAGS ()"),
        "{examine}"
    );
    assert!(
        peer.run("STORE 1 +FLAGS (\\Deleted)")
            .contains("NO [READ-ONLY]")
    );
    assert!(peer.run("EXPUNGE").contains("NO [READ-ONLY]"));
    // Reading does not mark it seen, and CLOSE removes nothing.
    assert!(!peer.ok("FETCH 1 BODY[]").contains("\\Seen"));
    peer.ok("CLOSE");
    assert!(message.exists());
}

#[test]
fn uids_and_their_validity_last_across_restarts() {
    let scratch = Scratch::new();
    scratch.deliver(1000, &mail("one", "a"));
    scratch.deliver(2000, &mail("two", "b"));
    let mut server = Running::start(&scratch, "");
    let mut peer = server.selected();
    peer.ok("STORE 1 +FLAGS.SILENT \\Flagged");
    let before = peer.ok("UID FETCH 1:* (UID FLAGS)");
    peer.ok("STORE 2 +FLAGS.SILENT \\Deleted");
    peer.ok("EXPUNGE");
    let status = peer.ok("STATUS INBOX (UIDVALIDITY UIDNEXT MESSAGES)");
    let validity = status
        .split("UIDVALIDITY ")
        .nth(1)
        .unwrap()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>();
    assert!(
        status.contains("UIDNEXT 3") && status.contains("MESSAGES 1"),
        "{status}"
    );
    drop(peer);
    server.halt();
    // A new process, and mail that came meanwhile.
    scratch.deliver(3000, &mail("three", "c"));
    let server = Running::start(&scratch, "");
    let mut peer = server.selected();
    let status = peer.ok("STATUS INBOX (UIDVALIDITY UIDNEXT MESSAGES)");
    assert!(
        status.contains(&format!("UIDVALIDITY {validity}")) && status.contains("UIDNEXT 4"),
        "{status}"
    );
    let after = peer.ok("UID FETCH 1:* (UID FLAGS)");
    assert!(
        before.contains("* 1 FETCH (UID 1 FLAGS (\\Flagged))"),
        "{before}"
    );
    assert!(
        after.contains("* 1 FETCH (UID 1 FLAGS (\\Flagged))"),
        "{after}"
    );
    // The removed message's UID is not given to the new one.
    assert!(after.contains("* 2 FETCH (UID 3 "), "{after}");
}

#[test]
fn search_finds_by_flag_header_body_and_date() {
    let scratch = Scratch::new();
    scratch.deliver(1000, &mail("Quarterly report", "the numbers are down"));
    scratch.deliver(2000, &mail("Lunch", "pizza at noon"));
    scratch.deliver(3000, &mail("report two", "pizza again"));
    let server = Running::start(&scratch, "");
    let mut peer = server.selected();
    peer.ok("STORE 2 +FLAGS.SILENT \\Seen");
    for (query, expected) in [
        ("SEARCH UNSEEN", "* SEARCH 1 3\r\n"),
        ("SEARCH SEEN", "* SEARCH 2\r\n"),
        ("SEARCH SUBJECT report", "* SEARCH 1 3\r\n"),
        ("SEARCH BODY PIZZA", "* SEARCH 2 3\r\n"),
        ("SEARCH OR SUBJECT lunch BODY down", "* SEARCH 1 2\r\n"),
        ("SEARCH NOT SUBJECT report", "* SEARCH 2\r\n"),
        ("SEARCH FROM ann@sender.test UNSEEN", "* SEARCH 1 3\r\n"),
        ("SEARCH HEADER Message-ID lunch@", "* SEARCH 2\r\n"),
        ("SEARCH SENTON 7-Feb-1994", "* SEARCH 1 2 3\r\n"),
        ("SEARCH SENTBEFORE 7-Feb-1994", "* SEARCH\r\n"),
        ("SEARCH SINCE 1-Jan-1971", "* SEARCH\r\n"),
        ("SEARCH BEFORE 1-Jan-1971", "* SEARCH 1 2 3\r\n"),
        ("SEARCH 2:3 (BODY pizza)", "* SEARCH 2 3\r\n"),
        ("SEARCH CHARSET UTF-8 TEXT numbers", "* SEARCH 1\r\n"),
        ("UID SEARCH UID 2:*", "* SEARCH 2 3\r\n"),
        ("SEARCH LARGER 1", "* SEARCH 1 2 3\r\n"),
    ] {
        let reply = peer.ok(query);
        assert!(reply.contains(expected), "{query}: {reply}");
    }
    assert!(
        peer.run("SEARCH CHARSET KOI8-R ALL")
            .contains("NO [BADCHARSET")
    );
    assert!(peer.run("SEARCH SINCE 31-Foo-1994").contains("BAD"));
    assert!(peer.run("SEARCH").contains("BAD"));
    assert!(peer.run("FETCH 4 FLAGS").contains("BAD"));
    assert!(peer.run("UID FETCH 9 FLAGS").contains("OK"));
    // Once the client enabled rev2, the answer is ESEARCH.
    peer.ok("UNSELECT");
    let enabled = peer.ok("ENABLE IMAP4rev2");
    peer.ok("SELECT INBOX");
    assert!(enabled.contains("* ENABLED IMAP4rev2"), "{enabled}");
    let reply = peer.ok("SEARCH SUBJECT report");
    assert!(
        reply.contains("* ESEARCH (TAG \"t") && reply.contains("ALL 1,3"),
        "{reply}"
    );
    let reply = peer.ok("UID SEARCH RETURN (COUNT MIN MAX) ALL");
    assert!(
        reply.contains("UID") && reply.contains("COUNT 3 MIN 1 MAX 3")
            || reply.contains("MIN 1 MAX 3 COUNT 3"),
        "{reply}"
    );
}

#[test]
fn sections_reach_into_a_multipart_message() {
    let scratch = Scratch::new();
    let multipart = b"From: a@x.test\r\nSubject: parts\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=zz\r\n\r\n\
--zz\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\nhello there\r\n--zz\r\nContent-Type: application/octet-stream\r\n\
Content-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=a.bin\r\n\r\nAAEC\r\n--zz--\r\n";
    scratch.deliver(1000, multipart);
    let server = Running::start(&scratch, "");
    let mut peer = server.selected();
    let reply =
        peer.ok("FETCH 1 (BODY.PEEK[1] BODY.PEEK[2.MIME] BODY.PEEK[HEADER.FIELDS (Subject)])");
    assert!(reply.contains("BODY[1] {11}\r\nhello there"), "{reply}");
    assert!(reply.contains("BODY[2.MIME] {"), "{reply}");
    assert!(
        reply.contains("Content-Disposition: attachment; filename=a.bin"),
        "{reply}"
    );
    assert!(
        reply.contains("BODY[HEADER.FIELDS (Subject)] {18}\r\nSubject: parts\r\n\r\n"),
        "{reply}"
    );
    let structure = peer.ok("FETCH 1 BODYSTRUCTURE");
    assert!(
        structure.contains("((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"us-ascii\") NIL NIL \"7BIT\" 11 1"),
        "{structure}"
    );
    assert!(
        structure.contains("\"APPLICATION\" \"OCTET-STREAM\" NIL NIL NIL \"BASE64\" 4"),
        "{structure}"
    );
    assert!(
        structure.contains("\"MIXED\" (\"BOUNDARY\" \"zz\")"),
        "{structure}"
    );
    let body = peer.ok("FETCH 1 BODY");
    assert!(
        body.contains("\"MIXED\")") && !body.contains("BOUNDARY"),
        "{body}"
    );
    assert!(peer.ok("FETCH 1 BODY.PEEK[3]").contains("BODY[3] {0}"));
    assert!(peer.run("FETCH 1 BINARY[1]").contains("BAD"));
}

#[test]
fn the_imapkit_client_reads_what_the_server_writes() {
    let scratch = Scratch::new();
    scratch.deliver(
        1000,
        b"Date: Mon, 7 Feb 1994 21:52:25 -0800\r\nFrom: Fred Foo <foo@example.com>\r\nTo: mary@example.net, Joe <joe@example.org>\r\n\
Subject: afternoon meeting\r\nMessage-ID: <B27397-0100000@example.com>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello Joe.\r\n",
    );
    let server = Running::start(&scratch, "");
    let mut peer = server.implicit();
    let mut client = Client::new(Transport::Tls, Limits::default());
    // The greeting, then each command to its completion.
    let take = |peer: &mut Peer, client: &mut Client, tag: Option<Tag>| -> Vec<Data> {
        peer.write(&client.take_output());
        let mut seen = Vec::new();
        loop {
            while let Some(event) = client.poll().unwrap() {
                match event {
                    Event::Greeting(_) if tag.is_none() => return seen,
                    Event::Data(d) => seen.push(d),
                    Event::Completed { tag: t, line, .. } if Some(t) == tag => {
                        assert_eq!(line.status, Status::Ok, "{line:?}");
                        return seen;
                    }
                    _ => {}
                }
            }
            let bytes = peer.chunk();
            client.receive(&bytes).unwrap();
        }
    };
    take(&mut peer, &mut client, None);
    let tag = client.login(ALICE.as_bytes(), PASSWORD.as_bytes()).unwrap();
    take(&mut peer, &mut client, Some(tag));
    let tag = client.select("INBOX").unwrap();
    let selected = take(&mut peer, &mut client, Some(tag));
    assert!(selected.contains(&Data::Exists(1)), "{selected:?}");
    let attributes = [
        imapkit::FetchAttribute::Uid,
        imapkit::FetchAttribute::Flags,
        imapkit::FetchAttribute::InternalDate,
        imapkit::FetchAttribute::Size,
        imapkit::FetchAttribute::Envelope,
        imapkit::FetchAttribute::BodyStructure,
    ];
    let tag = client.uid_fetch("1:*", &attributes).unwrap();
    let fetched = take(&mut peer, &mut client, Some(tag));
    let Some(Data::Fetch { sequence: 1, items }) = fetched.first() else {
        panic!("{fetched:?}");
    };
    let mut envelope = None;
    let mut structure = None;
    for item in items {
        match item.data() {
            Ok(MessageData::Envelope(e)) => envelope = Some(e),
            Ok(MessageData::BodyStructure(b)) => structure = Some(b),
            _ => {}
        }
    }
    let envelope = envelope.expect("an envelope");
    assert_eq!(envelope.subject.as_deref(), Some(&b"afternoon meeting"[..]));
    assert_eq!(envelope.to.len(), 2);
    assert_eq!(envelope.from.len(), 1);
    assert_eq!(
        envelope.message_id.as_deref(),
        Some(&b"<B27397-0100000@example.com>"[..])
    );
    assert!(structure.is_some());
    let tag = client.logout().unwrap();
    peer.write(&client.take_output());
    let _ = tag;
}

#[test]
fn another_sessions_expunge_is_reported_with_the_right_numbers() {
    let scratch = Scratch::new();
    for (i, subject) in ["one", "two", "three", "four"].iter().enumerate() {
        scratch.deliver(1000 * (i as u64 + 1), &mail(subject, subject));
    }
    let server = Running::start(&scratch, "");
    let mut a = server.selected();
    let mut b = server.selected();
    b.ok("STORE 1 +FLAGS.SILENT \\Deleted");
    b.ok("STORE 3 +FLAGS.SILENT \\Deleted");
    // Each number is as it stands once the ones before it have gone: 1, then what was 3 and is now 2.
    let expunged = b.ok("EXPUNGE");
    assert!(
        expunged.contains("* 1 EXPUNGE\r\n* 2 EXPUNGE\r\n"),
        "{expunged}"
    );
    // `a` hears it with its next command, as RFC 9051 section 7.5.1 has it, and flags too.
    a.ok("STORE 4 +FLAGS.SILENT \\Flagged");
    scratch.deliver(9000, &mail("five", "five"));
    let noop = a.ok("NOOP");
    assert!(noop.contains("* 1 EXPUNGE\r\n* 2 EXPUNGE\r\n"), "{noop}");
    assert!(noop.contains("* 3 EXISTS"), "{noop}");
    // What remains is numbered afresh.
    let fetch = a.ok("FETCH 1:3 (UID)");
    assert!(
        fetch.contains("* 1 FETCH (UID 2)")
            && fetch.contains("* 2 FETCH (UID 4)")
            && fetch.contains("* 3 FETCH (UID 5)"),
        "{fetch}"
    );
    // A flag set elsewhere is reported.
    b.ok("NOOP");
    b.ok("UID STORE 5 +FLAGS.SILENT \\Answered");
    let noop = a.ok("NOOP");
    assert!(
        noop.contains("* 3 FETCH (UID 5 FLAGS (\\Answered))"),
        "{noop}"
    );
}

#[test]
fn expunge_waits_for_nobody_but_reports_a_held_maildrop() {
    let scratch = Scratch::new();
    let message = scratch.deliver(1000, &mail("one", "a"));
    let store = scratch.store();
    let server = Running::with(
        scratch.settings(""),
        scratch.users(),
        Arc::new(store.clone()),
    );
    let mut peer = server.selected();
    peer.ok("STORE 1 +FLAGS.SILENT \\Deleted");
    let account = Account::new("alice", "example.org").unwrap();
    // A session of another kind holds the maildrop: the answer is that it is in use, and nothing is lost.
    let lock = store.lock_maildrop(&account).unwrap();
    assert!(peer.run("EXPUNGE").contains("NO [INUSE]"));
    assert!(peer.run("CLOSE").contains("NO [INUSE]"));
    assert!(message.exists());
    drop(lock);
    assert!(peer.ok("EXPUNGE").contains("* 1 EXPUNGE"));
    assert!(!message.exists());
    // The lock is not held between commands.
    assert!(store.lock_maildrop(&account).is_ok());
}

#[test]
fn idle_reports_mail_that_arrives() {
    let scratch = Scratch::new();
    scratch.deliver(1000, &mail("one", "a"));
    let server = Running::start(&scratch, "");
    let mut peer = server.selected();
    peer.write(b"i IDLE\r\n");
    assert_eq!(peer.line(Duration::from_secs(10)).unwrap(), "+ idling");
    scratch.deliver(2000, &mail("two", "b"));
    assert_eq!(peer.line(Duration::from_secs(10)).unwrap(), "* 2 EXISTS");
    peer.write(b"DONE\r\n");
    assert!(peer.until("i").contains("i OK"));
    assert!(peer.ok("FETCH 2 (UID)").contains("UID 2"));
}

#[test]
fn a_message_that_cannot_be_sent_is_refused_and_the_session_goes_on() {
    let scratch = Scratch::new();
    scratch.deliver(1000, b"Subject: nul\r\n\r\na\0b\r\n");
    scratch.deliver(2000, &mail("big", &"x".repeat(4000)));
    let server = Running::start(&scratch, "max-message 1024\n");
    let mut peer = server.selected();
    assert!(peer.run("FETCH 1 BODY.PEEK[]").contains("NO [CANNOT]"));
    assert!(peer.run("FETCH 2 BODY.PEEK[]").contains("NO [LIMIT]"));
    // Neither ends the range: the answer for the message that was not sent is `NIL`, and the next one follows.
    let range = peer.run("FETCH 1:2 (UID BODY.PEEK[])");
    assert!(range.contains("* 1 FETCH (UID 1 BODY[] NIL)"), "{range}");
    assert!(range.contains("* 2 FETCH (UID 2 BODY[] NIL)"), "{range}");
    assert!(range.contains("NO [CANNOT]"), "{range}");
    // What does not need the message is still answered, and the flags of the one that was not sent are unchanged.
    assert!(
        peer.ok("FETCH 1:2 (FLAGS RFC822.SIZE)")
            .contains("* 2 FETCH (FLAGS () RFC822.SIZE ")
    );
    peer.ok("NOOP");
}

#[test]
fn a_wrong_line_ends_the_connection() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "");
    let mut peer = server.implicit();
    peer.greeting();
    peer.write(b"a NOOP\n");
    let text = {
        assert!(peer.closed(Duration::from_secs(10)));
        peer.text()
    };
    assert!(text.contains("* BYE"), "{text}");
    let mut peer = server.implicit();
    peer.greeting();
    // The server closes at the first octet past its limit, which may be before the client is done writing.
    peer.write_into_a_closing_server(&vec![b'a'; 1_300_000]);
    assert!(peer.closed(Duration::from_secs(20)));
    // An unknown command and an untagged line are answered, not fatal.
    let mut peer = server.implicit();
    peer.greeting();
    assert!(peer.run("FROBNICATE").contains("BAD"));
    peer.write(b"NOOP\r\n");
    // The word is taken for a tag, and nothing follows it.
    assert!(
        peer.line(Duration::from_secs(5))
            .unwrap()
            .starts_with("NOOP BAD")
    );
    assert!(peer.run("NOOP").contains("OK"));
}

#[test]
fn a_client_that_does_not_sign_in_is_closed() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "login-timeout 1\n");
    let mut peer = server.implicit();
    peer.greeting();
    let line = peer.line(Duration::from_secs(10)).unwrap();
    assert_eq!(line, "* BYE login timeout");
    assert!(peer.closed(Duration::from_secs(5)));
    // One that has signed in is not held to it.
    let mut peer = server.implicit();
    peer.greeting();
    peer.ok(&format!("LOGIN {ALICE} {PASSWORD}"));
    thread::sleep(Duration::from_millis(2500));
    peer.ok("NOOP");
}

#[test]
fn a_silent_session_gets_a_bye_after_the_idle_time() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "idle-timeout 1\n");
    let mut peer = server.selected();
    let line = peer.line(Duration::from_secs(10)).unwrap();
    assert!(line.starts_with("* BYE autologout"), "{line}");
    assert!(peer.closed(Duration::from_secs(5)));
}

#[test]
fn connections_are_bounded() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "max-per-peer 2\n");
    let mut first = server.implicit();
    first.greeting();
    let mut second = server.clear();
    second.greeting();
    let mut third = server.clear();
    let line = third.line(Duration::from_secs(10)).unwrap();
    assert_eq!(line, "* BYE too many connections");
    drop(first);
}

#[test]
fn the_server_does_not_start_without_passwords_or_with_a_bad_certificate() {
    struct Tokens;
    impl Identity for Tokens {
        fn mechanisms(&self) -> Mechanisms {
            Mechanisms {
                password: false,
                scram: &[],
                token: true,
            }
        }
        fn check_password(&self, _: &str, _: &[u8]) -> Verdict {
            Verdict::Refused
        }
    }
    let scratch = Scratch::new();
    let settings = scratch.settings("");
    let result = Host::bind(settings, Arc::new(Tokens), Arc::new(scratch.store()));
    assert!(matches!(result, Err(StartError::NoPasswords)));
    let text = scratch.settings("").tls_key.display().to_string();
    let broken = Settings::parse(&format!(
        "tls-certificate {text}\ntls-key {text}\nusers u\nstore s\nstate t\n"
    ))
    .unwrap();
    let result = Host::bind(broken, scratch.users(), Arc::new(scratch.store()));
    assert!(matches!(result, Err(StartError::Tls(_))));
}

#[test]
fn the_settings_are_read_strictly_and_listen_on_loopback_by_default() {
    let base = "tls-certificate c\ntls-key k\nusers u\nstore s\nstate t\n";
    let settings = Settings::parse(base).unwrap();
    assert_eq!(
        settings.listen_tls,
        ["127.0.0.1:993".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(settings.listen.len(), 0);
    assert_eq!(settings.idle_timeout, Duration::from_secs(1800));
    assert_eq!(settings.login_timeout, Duration::from_secs(60));
    assert_eq!(settings.auth_failures, 3);
    let bad = |extra: &str| Settings::parse(&format!("{base}{extra}")).unwrap_err();
    assert_eq!(bad("nonsense 1\n").reason, "an unknown key");
    assert_eq!(
        bad("idle-timeout 0\n").reason,
        "a number out of range, or not a number"
    );
    assert_eq!(
        bad("idle-timeout 5\nidle-timeout 6\n").reason,
        "a key given twice"
    );
    assert_eq!(
        bad("allow-cleartext-auth maybe\n").reason,
        "neither on nor off"
    );
    assert_eq!(bad("utf8 on\n").reason, "an unknown key");
    assert_eq!(
        bad("max-message 10\n").reason,
        "a number out of range, or not a number"
    );
    assert_eq!(bad("listen 127.0.0.1:143\nlisten 127.0.0.1:143\n").line, 7);
    assert_eq!(bad("listen elsewhere\n").line, 6);
    let missing = Settings::parse("tls-key k\nusers u\nstore s\nstate t\n").unwrap_err();
    assert_eq!((missing.line, missing.reason), (0, "no tls-certificate"));
    // A password is never in a message about the file.
    assert!(!bad("listen hunter2\n").to_string().contains("hunter2"));
}

#[test]
fn stopping_the_server_says_bye() {
    let scratch = Scratch::new();
    scratch.deliver(1000, &mail("one", "a"));
    let mut server = Running::start(&scratch, "");
    let mut peer = server.selected();
    peer.ok("STORE 1 +FLAGS.SILENT \\Deleted");
    server.halt();
    assert!(peer.text().contains("* BYE") || peer.closed(Duration::from_secs(5)));
    // A session that is stopped removes nothing.
    assert_eq!(scratch.mailbox().read_dir().unwrap().count(), 1);
}

/// An identity source that says how often it was asked.
struct Counted(Arc<UsersFile>, AtomicUsize);

impl Identity for Counted {
    fn mechanisms(&self) -> Mechanisms {
        self.0.mechanisms()
    }

    fn check_password(&self, username: &str, password: &[u8]) -> Verdict {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.check_password(username, password)
    }
}

/// Failures close a connection, and slow an account at an address; they refuse no password, and the failures of one
/// account are no hindrance to another at the same address.
#[test]
fn failed_sign_ins_slow_an_account_and_close_a_connection_but_refuse_nobody() {
    let scratch = Scratch::new();
    let identity = Arc::new(Counted(scratch.users(), AtomicUsize::new(0)));
    let settings =
        scratch.settings("auth-failures 2\nauth-failures-per-window 1\nallow-cleartext-auth on\n");
    let server = Running::with(settings, identity.clone(), Arc::new(scratch.store()));
    let mut peer = server.clear();
    peer.greeting();
    assert!(
        peer.run(&format!("LOGIN {ALICE} wrong"))
            .contains("NO [AUTHENTICATIONFAILED]")
    );
    assert!(
        peer.run("LOGIN nobody@example.org wrong")
            .contains("NO [AUTHENTICATIONFAILED]")
    );
    // The connection is closed after the second.
    assert!(peer.closed(Duration::from_secs(5)));

    // Alice has failed once, which is her limit. Bob, at the same address, signs in with his password, at once.
    let mut bob = server.clear();
    bob.greeting();
    let start = Instant::now();
    bob.ok(&format!("LOGIN bob@example.org {PASSWORD}"));
    assert!(start.elapsed() < Duration::from_millis(900));

    let mut peer = server.clear();
    peer.greeting();
    assert!(
        peer.run(&format!("LOGIN {ALICE} wrong-again"))
            .contains("NO [AUTHENTICATIONFAILED]")
    );
    // Now alice is made to wait, and the right password is looked at all the same, under its own tag.
    let start = Instant::now();
    let reply = peer.run(&format!("LOGIN {ALICE} {PASSWORD}"));
    assert!(reply.contains(" OK"), "{reply}");
    assert!(start.elapsed() >= Duration::from_millis(900));
    assert_eq!(identity.1.load(Ordering::SeqCst), 5);
}

/// The wait the server imposes is not taken out of the time to sign in: four wrong passwords make the fifth wait, and
/// the right one is looked at though the whole takes longer than the login timeout.
#[test]
fn a_correct_password_is_not_lost_to_the_login_timeout_for_a_throttle() {
    let scratch = Scratch::new();
    // The greatest wait is half the login timeout, 2 s. Waits of 0, 0, 1, 2 and 2 s add up to 5 s.
    let server = Running::start(
        &scratch,
        "login-timeout 4\nauth-failures 5\nauth-failures-per-window 1\nallow-cleartext-auth on\n",
    );
    let mut peer = server.clear();
    peer.greeting();
    let start = Instant::now();
    // Different wrong passwords: a repeat of one would not be counted.
    for i in 0..4 {
        assert!(
            peer.run(&format!("LOGIN {ALICE} wrong{i}"))
                .contains("NO [AUTHENTICATIONFAILED]")
        );
    }
    let reply = peer.run(&format!("LOGIN {ALICE} {PASSWORD}"));
    assert!(reply.contains(" OK"), "{reply}");
    assert!(start.elapsed() > Duration::from_secs(4));
}

/// One `LOGIN` with `password`, and how long it took to be answered.
fn timed_login(peer: &mut Peer, password: &str) -> (String, Duration) {
    let start = Instant::now();
    let reply = peer.run(&format!("LOGIN {ALICE} {password}"));
    (reply, start.elapsed())
}

/// A wrong password tried again and again is one failure, not many; different wrong passwords are many; the right
/// one is looked at all the same, and nothing is ever refused.
#[test]
fn a_repeated_wrong_password_does_not_escalate_but_different_ones_do() {
    let scratch = Scratch::new();
    // One failure is free. The connection is not closed for failures before the sixteenth.
    let server = Running::start(
        &scratch,
        "auth-failures 100\nauth-failures-per-window 1\nallow-cleartext-auth on\n",
    );
    let mut peer = server.clear();
    peer.greeting();
    let start = Instant::now();
    for _ in 0..8 {
        let reply = peer.run(&format!("LOGIN {ALICE} wrong"));
        assert!(reply.contains("NO [AUTHENTICATIONFAILED]"), "{reply}");
    }
    // Eight failures with one password. Counted one by one they would be told to wait 1, 3, 7 ... s.
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "{:?}",
        start.elapsed()
    );
    // Different passwords are different guesses: the second of them waits a second.
    let mut longest = Duration::ZERO;
    for i in 0..2 {
        let (reply, took) = timed_login(&mut peer, &format!("guess{i}"));
        assert!(reply.contains("NO [AUTHENTICATIONFAILED]"), "{reply}");
        longest = longest.max(took);
    }
    assert!(longest >= Duration::from_millis(900), "{longest:?}");
    // The queue of the account is now seconds long, and a repeat of a wrong password in the ring does not join it:
    // it is not a new guess, and waits for nothing.
    for password in ["wrong", "guess0", "guess1"] {
        let (reply, took) = timed_login(&mut peer, password);
        assert!(reply.contains("NO [AUTHENTICATIONFAILED]"), "{reply}");
        assert!(took < Duration::from_millis(900), "{password}: {took:?}");
    }
    // Nothing was refused: the right password is looked at, after its wait, and the repeat of the wrong one is
    // answered as it always was.
    let (reply, took) = timed_login(&mut peer, PASSWORD);
    assert!(reply.contains(" OK"), "{reply}");
    assert!(took < Duration::from_secs(11), "{took:?}");
}

/// However many fail, one wait is at most the cap, which is half the login timeout when that is less than 15 s, and
/// the right password signs in after it.
#[test]
fn no_wait_passes_the_cap_and_the_right_password_is_always_taken() {
    let scratch = Scratch::new();
    // The cap is 2 s here (half of 4 s).
    let server = Running::start(
        &scratch,
        "login-timeout 4\nauth-failures 100\nauth-failures-per-window 1\nallow-cleartext-auth on\n",
    );
    let mut peer = server.clear();
    peer.greeting();
    for i in 0..5 {
        let (reply, took) = timed_login(&mut peer, &format!("guess{i}"));
        assert!(reply.contains("NO [AUTHENTICATIONFAILED]"), "{reply}");
        // A little over the cap for the tick of the wait and the check of the password.
        assert!(took < Duration::from_millis(3500), "{i}: {took:?}");
    }
    // A second connection, queued behind the first one's failures at once, is no longer than the cap either.
    let mut second = server.clear();
    second.greeting();
    let (reply, took) = timed_login(&mut second, PASSWORD);
    assert!(reply.contains(" OK"), "{reply}");
    assert!(took < Duration::from_millis(3500), "{took:?}");
    assert!(took >= Duration::from_millis(1500), "{took:?}");
}

/// A trusted network is not delayed and not counted, however many fail, and others at the same server are.
#[test]
fn trusted_networks_are_exempt_from_the_delay() {
    let scratch = Scratch::new();
    let trusted = "trusted-networks 10.0.0.0/8, 127.0.0.0/8 ::1\nauth-failures 100\nauth-failures-per-window 1\nallow-cleartext-auth on\n";
    let server = Running::start(&scratch, trusted);
    let mut peer = server.clear();
    peer.greeting();
    let start = Instant::now();
    for i in 0..8 {
        let reply = peer.run(&format!("LOGIN {ALICE} guess{i}"));
        assert!(reply.contains("NO [AUTHENTICATIONFAILED]"), "{reply}");
    }
    let (reply, _) = timed_login(&mut peer, PASSWORD);
    assert!(reply.contains(" OK"), "{reply}");
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "{:?}",
        start.elapsed()
    );

    // The same failures from a network that is not trusted are slowed (loopback is not in this list).
    let scratch = Scratch::new();
    let server = Running::start(
        &scratch,
        "trusted-networks 10.0.0.0/8 2001:db8::/32\nauth-failures 100\nauth-failures-per-window 1\nallow-cleartext-auth on\n",
    );
    let mut peer = server.clear();
    peer.greeting();
    let start = Instant::now();
    for i in 0..4 {
        let reply = peer.run(&format!("LOGIN {ALICE} guess{i}"));
        assert!(reply.contains("NO [AUTHENTICATIONFAILED]"), "{reply}");
    }
    assert!(
        start.elapsed() >= Duration::from_millis(2500),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn trusted_networks_are_checked_when_the_settings_are_read() {
    let base = "tls-certificate c\ntls-key k\nusers u\nstore s\nstate t\n";
    let bad =
        |value: &str| Settings::parse(&format!("{base}trusted-networks {value}\n")).unwrap_err();
    assert!(
        Settings::parse(&format!(
            "{base}trusted-networks 10.0.0.0/8, 2001:db8::/32 ::1\n"
        ))
        .is_ok()
    );
    for value in [
        "10.0.0.0/33",
        "10.0.0.0/0",
        "::/0",
        "10.0.0.1/8",
        "10.0.0.0/+8",
        "10.0.0.0/",
        "mail.example.org",
        "10.0.0.0/8 nonsense",
        "2001:db8::/129",
        "::ffff:10.0.0.0/64",
    ] {
        let error = bad(value);
        assert_eq!(error.line, 6, "{value}");
        let shown = error.to_string();
        assert!(
            !shown.contains("10.0.0") && !shown.contains("example"),
            "{shown}"
        );
    }
    // Twice is an error as for every key, and an empty list is no list.
    assert_eq!(
        Settings::parse(&format!(
            "{base}trusted-networks ::1\ntrusted-networks ::1\n"
        ))
        .unwrap_err()
        .reason,
        "a key given twice"
    );
    assert!(Settings::parse(&format!("{base}trusted-networks ,\n")).is_err());
}

/// Pipeline `CAPABILITY` and read nothing, until the server can take no more.
fn flood_without_reading(peer: &mut Peer) {
    let Wire::Clear(stream) = &mut peer.wire else {
        panic!("not in clear text");
    };
    stream
        .set_write_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let chunk = "a CAPABILITY\r\n".repeat(10_000);
    let start = Instant::now();
    // The buffers of both ends fill, or the server has given up on the client; either ends the writes.
    while stream.write(chunk.as_bytes()).is_ok() {
        assert!(start.elapsed() < Duration::from_secs(60), "never filled");
    }
}

/// A new connection that is greeted, once the one slot of an address is free.
fn wait_for_slot(server: &Running) -> Peer {
    let start = Instant::now();
    loop {
        let mut peer = server.clear();
        if peer
            .line(Duration::from_secs(1))
            .is_some_and(|line| line.starts_with("* OK"))
        {
            return peer;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "the slot is still held"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

/// The timeouts hold for a client that stops reading, which blocks the server in a write.
#[test]
fn a_client_that_reads_nothing_does_not_hold_its_slot_past_the_login_timeout() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "login-timeout 2\nmax-per-peer 1\n");
    let mut stalled = server.clear();
    stalled.greeting();
    flood_without_reading(&mut stalled);
    // `stalled` is still open: it is the server that let go.
    let free = wait_for_slot(&server);
    drop((free, stalled));
}

#[test]
fn a_signed_in_client_that_reads_nothing_does_not_hold_its_slot_past_the_idle_timeout() {
    let scratch = Scratch::new();
    let server = Running::start(
        &scratch,
        "idle-timeout 2\nmax-per-peer 1\nallow-cleartext-auth on\n",
    );
    let mut stalled = server.clear();
    stalled.greeting();
    stalled.ok(&format!("LOGIN {ALICE} {PASSWORD}"));
    flood_without_reading(&mut stalled);
    let mut free = wait_for_slot(&server);
    free.ok(&format!("LOGIN {ALICE} {PASSWORD}"));
    drop(stalled);
}

/// A stop reaches a connection that is blocked writing to a client that reads nothing, at once, and not when the
/// idle time or a write timeout runs out.
#[test]
fn a_stop_ends_a_connection_that_is_writing_to_a_client_that_reads_nothing() {
    let scratch = Scratch::new();
    let mut server = Running::start(&scratch, "allow-cleartext-auth on\n");
    let mut stalled = server.clear();
    stalled.greeting();
    stalled.ok(&format!("LOGIN {ALICE} {PASSWORD}"));
    flood_without_reading(&mut stalled);
    // The server is held in a write now: its idle time is half an hour away.
    let start = Instant::now();
    server.halt();
    assert!(
        start.elapsed() < Duration::from_secs(15),
        "{:?}",
        start.elapsed()
    );
    drop(stalled);
}

// ---- bounds on one command ------------------------------------------------------------------------------------

/// The octets a command may have used, as the operating system counts the high-water mark of this process, or `None`
/// where this test cannot ask. There is no counting allocator here: the workspace forbids `unsafe`.
fn peak_memory() -> Option<u64> {
    if cfg!(target_os = "linux") {
        let status = fs::read_to_string("/proc/self/status").ok()?;
        let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
        let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
        return Some(kib * 1024);
    }
    if cfg!(windows) {
        let command = format!("(Get-Process -Id {}).PeakWorkingSet64", std::process::id());
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &command])
            .output()
            .ok()?;
        return String::from_utf8_lossy(&out.stdout).trim().parse().ok();
    }
    None
}

/// Send `command` on a signed-in clear connection and read the answer without keeping it, up to the tagged line.
/// The octets and the tagged line are returned.
fn discard_answer(peer: &mut Peer, command: &str) -> (u64, String) {
    peer.count += 1;
    let tag = format!("m{}", peer.count);
    peer.write(format!("{tag} {command}\r\n").as_bytes());
    let Wire::Clear(stream) = &mut peer.wire else {
        panic!("clear text expected");
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let marker = format!("\r\n{tag} ").into_bytes();
    let (mut total, mut tail) = (0_u64, Vec::new());
    let mut chunk = vec![0u8; 1 << 16];
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        assert!(Instant::now() < deadline, "no answer");
        let n = match stream.read(&mut chunk) {
            Ok(0) => panic!("the server closed"),
            Ok(n) => n,
            Err(_) => continue,
        };
        total += n as u64;
        tail.extend_from_slice(&chunk[..n]);
        if let Some(at) = tail
            .windows(marker.len())
            .position(|w| w == marker.as_slice())
        {
            let rest = &tail[at + 2..];
            if let Some(end) = rest.windows(2).position(|w| w == b"\r\n") {
                return (total, String::from_utf8_lossy(&rest[..end]).into_owned());
            }
        }
        // Only what could hold the marker or the line after it is kept.
        if tail.len() > 4096 {
            tail.drain(..tail.len() - 4096);
        }
    }
}

/// One `FETCH` that names an 8 MiB message 64 times used to make the server hold about 190 times the message. What a
/// command holds is bounded by `max-message` now, whatever the client names.
#[test]
fn one_fetch_holds_a_bounded_amount_of_memory_whatever_it_names() {
    const MESSAGE: usize = 8 << 20;
    const MAX: u64 = 10 << 20;
    let scratch = Scratch::new();
    // Written in pieces, so that this process does not hold the message itself: its peak is what is measured.
    fs::create_dir_all(scratch.mailbox()).unwrap();
    let mut file = fs::File::create(scratch.mailbox().join("000000001000.000000000.7.0")).unwrap();
    file.write_all(&mail("big", "")[..mail("big", "").len() - 2])
        .unwrap();
    let piece = vec![b'x'; 1 << 20];
    for _ in 0..MESSAGE >> 20 {
        file.write_all(&piece).unwrap();
    }
    file.write_all(b"\r\n").unwrap();
    drop((file, piece));
    let server = Running::start(
        &scratch,
        &format!("allow-cleartext-auth on\nmax-message {MAX}\n"),
    );
    let mut peer = server.clear();
    peer.greeting();
    peer.ok(&format!("LOGIN {ALICE} {PASSWORD}"));
    peer.ok("SELECT INBOX");
    // The first command has paid for what the server sets up once: threads, buffers, the state of the account.
    let (_, warm) = discard_answer(&mut peer, "FETCH 1 (UID FLAGS)");
    assert!(warm.contains(" OK"), "{warm}");
    let Some(before) = peak_memory() else {
        eprintln!("no way to read the peak memory here");
        return;
    };
    let items = vec!["BODY.PEEK[]"; 64].join(" ");
    let (octets, last) = discard_answer(&mut peer, &format!("FETCH 1 ({items})"));
    let after = peak_memory().unwrap();
    let grew = after.saturating_sub(before);
    eprintln!("the command raised the peak by {} MiB", grew >> 20);
    // The message as read, the section as copied for the answer, and the answer as encoded: three copies, not 190.
    assert!(
        grew < 3 * MESSAGE as u64 + (4 << 20),
        "the command raised the peak by {} MiB",
        grew >> 20
    );
    // One copy is sent, `NIL` for the rest, and the command says that it did not answer all.
    assert!(last.contains("NO [LIMIT]"), "{last}");
    assert!(octets < 2 * MESSAGE as u64, "{octets}");
}

#[test]
fn what_one_message_is_answered_with_is_limited_and_the_rest_is_nil() {
    let scratch = Scratch::new();
    scratch.deliver(1000, &mail("m", &"y".repeat(3000)));
    let server = Running::start(&scratch, "max-message 4096\n");
    let mut peer = server.selected();
    let reply = peer.run("FETCH 1 (BODY.PEEK[TEXT] BODY.PEEK[TEXT] BODY.PEEK[1.MIME] FLAGS)");
    assert!(reply.contains("BODY[TEXT] {3002}"), "{reply}");
    assert!(reply.contains(" BODY[TEXT] NIL"), "{reply}");
    assert!(reply.contains("FLAGS ()"), "{reply}");
    assert!(reply.contains(" NO [LIMIT]"), "{reply}");
    // A message that was not answered whole is not marked seen.
    let reply = peer.run("FETCH 1 (BODY[TEXT] BODY[TEXT] FLAGS)");
    assert!(
        reply.contains("NO [LIMIT]") && !reply.contains("\\Seen"),
        "{reply}"
    );
    assert!(peer.ok("FETCH 1 FLAGS").contains("FLAGS ()"));
}

/// A message that cannot be sent no longer ends the range.
#[test]
fn one_unsendable_message_does_not_end_the_range() {
    let scratch = Scratch::new();
    scratch.deliver(1000, &mail("one", "first"));
    scratch.deliver(2000, b"Subject: nul\r\n\r\na\0b\r\n");
    scratch.deliver(3000, &mail("three", "third"));
    scratch.deliver(4000, &mail("four", &"x".repeat(4000)));
    scratch.deliver(5000, &mail("five", "fifth"));
    let server = Running::start(&scratch, "max-message 1024\n");
    let mut peer = server.selected();
    let reply = peer.run("FETCH 1:5 BODY[TEXT]");
    for (number, text) in [(1, "first"), (3, "third"), (5, "fifth")] {
        assert!(
            reply.contains(&format!("* {number} FETCH (BODY[TEXT] {{")),
            "{reply}"
        );
        assert!(reply.contains(text), "{reply}");
    }
    assert!(reply.contains("* 2 FETCH (BODY[TEXT] NIL)"), "{reply}");
    assert!(reply.contains("* 4 FETCH (BODY[TEXT] NIL)"), "{reply}");
    // The tagged answer comes once, after the range, and names the cause that cannot be cured.
    assert!(
        reply
            .trim_end()
            .ends_with("some messages could not be sent whole"),
        "{reply}"
    );
    assert!(reply.contains(" NO [CANNOT]"), "{reply}");
    // The ones that were sent whole are seen; the others are not.
    let flags = peer.ok("FETCH 1:5 FLAGS");
    for (number, seen) in [(1, true), (2, false), (3, true), (4, false), (5, true)] {
        assert_eq!(
            flags.contains(&format!("* {number} FETCH (FLAGS (\\Seen))")),
            seen,
            "{flags}"
        );
    }
    // Only the size limit: the code is LIMIT. Items that need the message have no `NIL` form and are left out.
    let reply = peer.run("FETCH 4 (UID ENVELOPE)");
    assert!(
        reply.contains("* 4 FETCH (UID 4)") && reply.contains(" NO [LIMIT]"),
        "{reply}"
    );
    let reply = peer.run("FETCH 4 ENVELOPE");
    assert!(
        !reply.contains("FETCH") && reply.contains(" NO [LIMIT]"),
        "{reply}"
    );
}

/// Another session of the account clears `\Deleted` on every message, after this one has read the flags and before it
/// has the lock. The message the user kept must stay: this used to remove it.
#[test]
fn expunge_close_and_uid_expunge_leave_a_message_that_is_no_longer_deleted() {
    for command in ["EXPUNGE", "UID EXPUNGE 1:*", "CLOSE"] {
        let scratch = Scratch::new();
        for n in 1..=3 {
            scratch.deliver(1000 * n, &mail(&format!("m{n}"), "text"));
        }
        let (_server, spy, mut peer) = watched(&scratch, "");
        peer.ok("STORE 2 +FLAGS (\\Deleted)");
        *spy.before_expunge.lock().unwrap() = Some(Arc::new(|store: &DirMailStore| {
            let listing = store.list(&alice(), &Folder::inbox()).unwrap();
            for m in &listing.messages {
                store
                    .update_flags(&alice(), m.id, Flags::NONE, Flags::DELETED)
                    .unwrap();
            }
        }));
        let reply = peer.ok(command);
        let announced = reply
            .lines()
            .any(|l| l.starts_with("* ") && l.ends_with(" EXPUNGE"));
        assert!(!announced, "{command}: {reply}");
        assert_eq!(
            scratch.mailbox().read_dir().unwrap().count(),
            3,
            "{command}"
        );
    }
}

/// All of the messages go in one call to the store, not one call for each.
#[test]
fn expunge_removes_all_in_one_call() {
    let scratch = Scratch::new();
    for n in 1..=12 {
        scratch.deliver(1000 * n, &mail(&format!("m{n}"), "text"));
    }
    let (_server, spy, mut peer) = watched(&scratch, "");
    peer.ok("STORE 1:10 +FLAGS (\\Deleted)");
    let reply = peer.ok("EXPUNGE");
    assert_eq!(reply.matches("* 1 EXPUNGE").count(), 10, "{reply}");
    assert_eq!(spy.expunges.load(Ordering::SeqCst), 1);
    assert_eq!(spy.expunge_ids.load(Ordering::SeqCst), 10);
    assert_eq!(spy.removes.load(Ordering::SeqCst), 0);
    assert_eq!(scratch.mailbox().read_dir().unwrap().count(), 2);
    // Only the ones that a UID set names.
    peer.ok("STORE 1:2 +FLAGS (\\Deleted)");
    let reply = peer.ok("UID EXPUNGE 12");
    assert_eq!(reply.trim_end().lines().count(), 2, "{reply}");
    assert_eq!(scratch.mailbox().read_dir().unwrap().count(), 1);
    peer.ok("UID EXPUNGE 11");
    assert_eq!(scratch.mailbox().read_dir().unwrap().count(), 0);
}

/// A stop reaches a command that is under way, not only the next one: the loop over the messages looks at the flag.
#[test]
fn a_stop_ends_a_long_command_between_messages() {
    const MESSAGES: u64 = 150;
    for command in [
        "FETCH 1:* BODY.PEEK[]",
        "SEARCH BODY needle",
        "STORE 1:* +FLAGS (\\Flagged)",
    ] {
        let scratch = Scratch::new();
        for n in 1..=MESSAGES {
            scratch.deliver(1000 * n, &mail(&format!("m{n}"), "text"));
        }
        let (server, spy, mut peer) = watched(&scratch, "");
        let stop = server.stop.clone();
        let at_three: Counter = Arc::new(move |nth| {
            if nth == 3 {
                stop.stop();
            }
        });
        // A `STORE` is by batches, of which the second is where the stop comes.
        let at_second: Counter = {
            let stop = server.stop.clone();
            Arc::new(move |nth| {
                if nth == 2 {
                    stop.stop();
                }
            })
        };
        *spy.on_open.lock().unwrap() = Some(at_three.clone());
        *spy.on_update.lock().unwrap() = Some(at_three);
        *spy.on_batch.lock().unwrap() = Some(at_second);
        peer.write(format!("x {command}\r\n").as_bytes());
        let text = wait_for_bye(&mut peer);
        assert!(
            text.contains("* BYE server shutting down"),
            "{command}: {text}"
        );
        assert!(!text.contains("x OK"), "{command}: {text}");
        let calls = spy.opens.load(Ordering::SeqCst) + spy.updates.load(Ordering::SeqCst);
        assert!(calls < 10, "{command}: {calls} calls");
        // STORE goes by chunks of 64, and the chunk it had begun is finished: the third is never begun.
        let batches = spy.batches.load(Ordering::SeqCst);
        assert!(batches <= 2, "{command}: {batches} batches");
    }
}

/// `STORE` hands the store a chunk at a time, one call for each, and not one call for each message: a store that saves
/// its state for every change saves it once for a chunk.
#[test]
fn store_changes_a_chunk_of_messages_in_one_call_of_the_store() {
    const MESSAGES: u64 = 150;
    let scratch = Scratch::new();
    for n in 1..=MESSAGES {
        scratch.deliver(1000 * n, &mail(&format!("m{n}"), "text"));
    }
    let (_server, spy, mut peer) = watched(&scratch, "");
    let reply = peer.ok("STORE 1:* +FLAGS (\\Flagged)");
    assert_eq!(reply.matches("(\\Flagged)").count(), 150, "{reply}");
    // Chunks of 64, 64 and 22; no call for a single message.
    assert_eq!(spy.batches.load(Ordering::SeqCst), 3);
    assert_eq!(spy.batch_changes.load(Ordering::SeqCst), 150);
    assert_eq!(spy.updates.load(Ordering::SeqCst), 0);
    // The store has them, and the session knows what it did not hear about from others.
    let reply = peer.ok("UID STORE 1:* -FLAGS.SILENT (\\Flagged)");
    assert_eq!(reply.matches("* ").count(), 150, "{reply}");
    assert_eq!(spy.batches.load(Ordering::SeqCst), 6);
    let flags = peer.ok("FETCH 1:* FLAGS");
    assert!(!flags.contains("Flagged"), "{flags}");
}

/// A stop reaches `EXPUNGE` before it removes anything.
#[test]
fn a_stop_during_expunge_removes_nothing() {
    let scratch = Scratch::new();
    for n in 1..=5 {
        scratch.deliver(1000 * n, &mail(&format!("m{n}"), "text"));
    }
    let (server, spy, mut peer) = watched(&scratch, "");
    peer.ok("STORE 1:5 +FLAGS (\\Deleted)");
    let stop = server.stop.clone();
    // The look at the store that `EXPUNGE` begins with is the last thing before it calls the store to remove.
    *spy.on_list.lock().unwrap() = Some(Arc::new(move |_| stop.stop()));
    peer.write(b"x EXPUNGE\r\n");
    let text = wait_for_bye(&mut peer);
    assert!(text.contains("* BYE server shutting down"), "{text}");
    assert_eq!(spy.expunges.load(Ordering::SeqCst), 0);
    assert_eq!(scratch.mailbox().read_dir().unwrap().count(), 5);
}

/// The idle time keeps running while a command works: a command that outlasts it ends the session.
#[test]
fn a_command_that_outlasts_the_idle_timeout_ends_the_session() {
    const MESSAGES: u64 = 40;
    let scratch = Scratch::new();
    for n in 1..=MESSAGES {
        scratch.deliver(1000 * n, &mail(&format!("m{n}"), "text"));
    }
    let (_server, spy, mut peer) = watched(&scratch, "idle-timeout 1\n");
    *spy.on_open.lock().unwrap() = Some(Arc::new(|_| thread::sleep(Duration::from_millis(250))));
    peer.write(b"x FETCH 1:* BODY.PEEK[]\r\n");
    let text = wait_for_bye(&mut peer);
    assert!(text.contains("* BYE autologout"), "{text}");
    assert!(spy.opens.load(Ordering::SeqCst) < 20);
}

#[test]
fn a_search_text_is_bounded() {
    let scratch = Scratch::new();
    scratch.deliver(1000, &mail("m", &format!("{}b", "a".repeat(2_000_000))));
    let server = Running::start(&scratch, "");
    let mut peer = server.selected();
    let long = "a".repeat(1025);
    for key in ["BODY", "TEXT", "SUBJECT", "HEADER X-Y"] {
        let reply = peer.run(&format!("SEARCH {key} {long}"));
        assert!(
            reply.contains(" NO [LIMIT]") && !reply.contains("* SEARCH"),
            "{key}: {reply}"
        );
    }
    // At the limit, and over a large body, the answer comes at once.
    let needle = format!("{}b", "a".repeat(1023));
    let start = Instant::now();
    let reply = peer.ok(&format!("SEARCH BODY {needle}"));
    assert!(reply.contains("* SEARCH 1"), "{reply}");
    assert!(
        start.elapsed() < Duration::from_secs(20),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn the_budget_of_literals_has_a_default_and_never_starves_a_message() {
    let base = "tls-certificate c\ntls-key k\nusers u\nstore s\nstate t\n";
    let memory =
        |extra: &str| Settings::parse(&format!("{base}{extra}")).map(|s| s.max_literal_memory);
    assert_eq!(memory(""), Ok(256 << 20));
    // It follows a larger `max-append` (and `max-message`) when it is not set: room for two messages.
    assert_eq!(
        memory("max-append 268435456\nmax-message 1073741824\n"),
        Ok(512 << 20)
    );
    assert_eq!(
        memory("max-literal-memory 100000\nmax-append 4096\n"),
        Ok(100_000)
    );
    // A budget that a message of the bound and its mailbox name could not fit in is refused, whatever the order.
    for extra in [
        "max-literal-memory 4096\n",
        "max-append 8192\nmax-literal-memory 20000\n",
        "max-literal-memory 20000\nmax-append 8192\n",
    ] {
        let error = Settings::parse(&format!("{base}{extra}")).unwrap_err();
        assert_eq!(
            error.reason, "max-literal-memory is less than a message and its mailbox name take",
            "{extra}"
        );
    }
    assert!(Settings::parse(&format!("{base}max-literal-memory 4095\n")).is_err());
}
