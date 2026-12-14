//! The client session against scripted transcripts, mostly the RFCs' examples.

use core::time::Duration;
use imapkit::sasl::{
    self, ClientMechanism, ExternalClient, MIN_ITERATIONS, PlainClient, ScramClient,
    ScramCredentials, ScramHash, ScramMechanism, ScramServer,
};

use imapkit::{
    AppendOptions, Client, ClientError, Code, CommandError, CommandKind, Data, Date, DateTime,
    Error, Event, FetchAttribute, IDLE_RENEW_AFTER, Limits, ListReturn, ListSelect, MailboxName,
    MessageData, Namespace, Namespaces, Partial, Qresync, Reply, SearchKey, Section, SectionText,
    SelectOptions, SpecialUse, State, Status, StatusItem, StoreAction, Tag, Transport,
};
use mxkit_core::base64;

/// Hand the client `server` and collect what it reports.
fn feed(client: &mut Client, server: &str) -> Vec<Event> {
    client.receive(server.as_bytes()).unwrap();
    let mut out = Vec::new();
    while let Some(e) = client.poll().unwrap() {
        out.push(e);
    }
    out
}

fn sent(client: &mut Client) -> String {
    String::from_utf8(client.take_output()).unwrap()
}

fn fails(client: &mut Client, server: &str) -> ClientError {
    client.receive(server.as_bytes()).unwrap();
    loop {
        match client.poll() {
            Ok(Some(_)) => {}
            Ok(None) => panic!("accepted {server:?}"),
            Err(e) => return e,
        }
    }
}

fn completed(events: &[Event]) -> (CommandKind, Status) {
    match events.last() {
        Some(Event::Completed { command, line, .. }) => (*command, line.status),
        other => panic!("{other:?}"),
    }
}

fn client(transport: Transport, greeting: &str) -> Client {
    let mut c = Client::new(transport, Limits::default());
    feed(&mut c, greeting);
    c
}

fn tls(caps: &str) -> Client {
    client(
        Transport::Tls,
        &format!("* OK [CAPABILITY {caps}] ready\r\n"),
    )
}

fn authenticated(caps: &str) -> Client {
    let mut c = client(
        Transport::Tls,
        &format!("* PREAUTH [CAPABILITY {caps}] hi\r\n"),
    );
    assert_eq!(c.state(), State::Authenticated);
    assert_eq!(sent(&mut c), "");
    c
}

#[test]
fn login_select_logout_as_in_rfc_3501_section_8() {
    let mut c = client(Transport::Tls, "* OK IMAP4rev1 Service Ready\r\n");
    assert_eq!(c.state(), State::NotAuthenticated);
    c.capability().unwrap();
    assert_eq!(sent(&mut c), "A1 CAPABILITY\r\n");
    feed(&mut c, "* CAPABILITY IMAP4rev1\r\nA1 OK done\r\n");

    c.login(b"mrc", b"secret").unwrap();
    assert_eq!(sent(&mut c), "A2 LOGIN mrc secret\r\n");
    let events = feed(&mut c, "A2 OK LOGIN completed\r\n");
    assert_eq!(completed(&events), (CommandKind::Login, Status::Ok));
    assert_eq!(c.state(), State::Authenticated);
    assert_eq!(c.capabilities(), None);

    c.select(b"inbox").unwrap();
    assert_eq!(sent(&mut c), "A3 SELECT inbox\r\n");
    let events = feed(
        &mut c,
        "* 18 EXISTS\r\n\
         * FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n\
         * 2 RECENT\r\n\
         * OK [UNSEEN 17] Message 17 is the first unseen message\r\n\
         * OK [UIDVALIDITY 3857529045] UIDs valid\r\n\
         A3 OK [READ-WRITE] SELECT completed\r\n",
    );
    assert_eq!(events.len(), 6);
    assert_eq!(c.state(), State::Selected);
    let m = c.mailbox().unwrap();
    assert_eq!((m.exists, m.flags.len(), m.read_only), (18, 5, false));
    assert_eq!(m.uid_validity, Some(3_857_529_045));

    c.logout().unwrap();
    assert_eq!(sent(&mut c), "A4 LOGOUT\r\n");
    let events = feed(
        &mut c,
        "* BYE IMAP4rev1 server terminating connection\r\nA4 OK LOGOUT completed\r\n",
    );
    assert!(matches!(events[0], Event::Bye(_)));
    assert_eq!(completed(&events), (CommandKind::Logout, Status::Ok));
    assert_eq!(c.state(), State::Logout);
    assert_eq!(c.capability(), Err(ClientError::State("logged out")));
}

#[test]
fn a_transcript_fed_one_octet_at_a_time() {
    let header = "Date: Wed, 17 Jul 1996 02:23:25 -0700 (PDT)\r\n\
        From: Terry Gray <gray@cac.washington.edu>\r\n\
        Subject: IMAP4rev2 WG mtg summary and minutes\r\n\
        To: imap@cac.washington.edu\r\n\
        cc: minutes@CNRI.Reston.VA.US, John Klensin <KLENSIN@MIT.EDU>\r\n\
        Message-Id: <B27397-0100000@cac.washington.edu>\r\n\
        MIME-Version: 1.0\r\n\
        Content-Type: TEXT/PLAIN; CHARSET=US-ASCII\r\n\r\n";
    // The literal of RFC 9051 section 8.
    assert_eq!(header.len(), 342);
    let server = format!(
        "* 18 EXISTS\r\n* OK [UIDVALIDITY 3857529045] UIDs valid\r\n* LIST () \"/\" INBOX\r\n\
         * 12 FETCH (BODY[HEADER] {{342}}\r\n{header})\r\nA1 OK [READ-WRITE] SELECT completed\r\n"
    );
    let mut c = authenticated("IMAP4rev2");
    c.select(b"INBOX").unwrap();
    let mut events = Vec::new();
    for &b in server.as_bytes() {
        c.receive(&[b]).unwrap();
        while let Some(e) = c.poll().unwrap() {
            events.push(e);
        }
    }
    assert_eq!(events.len(), 5);
    let Event::Data(Data::Fetch { items, .. }) = &events[3] else {
        panic!("{:?}", events[3]);
    };
    assert_eq!(items[0].value.as_astring(), Some(header.as_bytes()));
    assert_eq!(c.state(), State::Selected);
}

#[test]
fn starttls_discards_what_clear_text_said() {
    // RFC 9051 section 6.2.1.
    let mut c = client(Transport::Cleartext, "* OK ready\r\n");
    c.capability().unwrap();
    feed(
        &mut c,
        "* CAPABILITY IMAP4rev2 STARTTLS LOGINDISABLED\r\nA1 OK CAPABILITY completed\r\n",
    );
    assert_eq!(c.login(b"joe", b"password"), Err(ClientError::Cleartext));
    let _ = sent(&mut c);
    c.starttls().unwrap();
    assert_eq!(sent(&mut c), "A2 STARTTLS\r\n");
    assert_eq!(
        feed(&mut c, "A2 OK Begin TLS negotiation now\r\n"),
        [Event::StartTls]
    );
    assert_eq!(c.capabilities(), None);
    assert_eq!(c.capability(), Err(ClientError::State("TLS negotiation")));
    c.tls_established().unwrap();
    assert_eq!(
        c.login(b"joe", b"password"),
        Err(ClientError::State("ask for CAPABILITY before LOGIN"))
    );
    c.capability().unwrap();
    feed(
        &mut c,
        "* CAPABILITY IMAP4rev2 AUTH=PLAIN\r\nA3 OK CAPABILITY completed\r\n",
    );
    let _ = sent(&mut c);
    c.login(b"joe", b"password").unwrap();
    assert_eq!(sent(&mut c), "A4 LOGIN joe password\r\n");
    assert_eq!(
        c.starttls(),
        Err(ClientError::State("a command is in progress"))
    );
}

fn starting_tls() -> Client {
    let mut c = client(
        Transport::Cleartext,
        "* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n",
    );
    c.starttls().unwrap();
    c
}

#[test]
fn clear_text_after_starttls_ends_the_session() {
    // Injected behind the OK in the same segment.
    let mut c = starting_tls();
    assert_eq!(
        fails(
            &mut c,
            "A1 OK begin\r\n* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n"
        ),
        ClientError::PlaintextAfterStartTls
    );
    assert_eq!(
        c.tls_established(),
        Err(ClientError::PlaintextAfterStartTls)
    );
    // Even a fragment of a line.
    let mut c = starting_tls();
    assert_eq!(
        fails(&mut c, "A1 OK begin\r\n*"),
        ClientError::PlaintextAfterStartTls
    );
    // Or in a later read before TLS is up.
    let mut c = starting_tls();
    feed(&mut c, "A1 OK begin\r\n");
    assert_eq!(
        c.receive(b"* OK x\r\n"),
        Err(ClientError::PlaintextAfterStartTls)
    );
}

#[test]
fn starttls_needs_clear_text_and_the_capability() {
    let mut c = client(Transport::Cleartext, "* OK [CAPABILITY IMAP4rev1] x\r\n");
    assert_eq!(
        c.starttls(),
        Err(ClientError::State("STARTTLS is not advertised"))
    );
    let mut c = tls("IMAP4rev1 STARTTLS");
    assert_eq!(c.starttls(), Err(ClientError::State("STARTTLS")));
    let mut c = starting_tls();
    let events = feed(&mut c, "A1 NO not now\r\n");
    assert_eq!(completed(&events), (CommandKind::StartTls, Status::No));
    assert!(c.tls_established().is_err());
}

#[test]
fn preauth_in_clear_text_is_refused() {
    let mut c = Client::new(Transport::Cleartext, Limits::default());
    assert_eq!(
        fails(&mut c, "* PREAUTH logged in as Smith\r\n"),
        ClientError::Cleartext
    );
    let mut c = Client::new(Transport::Cleartext, Limits::default()).allow_cleartext();
    feed(&mut c, "* PREAUTH logged in as Smith\r\n");
    assert_eq!(c.state(), State::Authenticated);
}

#[test]
fn greetings() {
    let mut c = Client::new(Transport::Tls, Limits::default());
    assert_eq!(c.capability(), Err(ClientError::State("no greeting yet")));
    let events = feed(&mut c, "* BYE too busy\r\n");
    assert!(matches!(events[0], Event::Bye(_)));
    assert_eq!(c.state(), State::Logout);
    for bad in ["* NO x\r\n", "* 1 EXISTS\r\n", "A1 OK x\r\n", "+ x\r\n"] {
        let mut c = Client::new(Transport::Tls, Limits::default());
        assert!(
            matches!(fails(&mut c, bad), ClientError::Protocol(_)),
            "{bad:?}"
        );
    }
}

#[test]
fn a_completion_after_bye_does_not_revive_the_session() {
    let mut c = authenticated("IMAP4rev2");
    c.select(b"INBOX").unwrap();
    let events = feed(&mut c, "* BYE shutting down\r\nA1 OK done\r\n");
    assert_eq!(completed(&events), (CommandKind::Select, Status::Ok));
    assert_eq!(c.state(), State::Logout);
}

#[test]
fn login_disabled_and_injection_send_nothing() {
    let mut c = tls("IMAP4rev1 LOGINDISABLED");
    assert_eq!(c.login(b"a", b"b"), Err(ClientError::LoginDisabled));
    let mut c = tls("IMAP4rev1");
    assert_eq!(
        c.login(b"a", b"b\r\nA9 DELETE x"),
        Err(ClientError::Command(CommandError::ForbiddenOctet))
    );
    assert_eq!(sent(&mut c), "");
    // The failed call used no tag and left the session usable.
    c.login(b"a", b"b").unwrap();
    assert_eq!(sent(&mut c), "A1 LOGIN a b\r\n");
}

#[test]
fn a_synchronizing_literal_waits_for_the_server() {
    let mut c = tls("IMAP4rev1");
    c.login(b"FRED\xc3\x89", b"fat man").unwrap();
    assert_eq!(sent(&mut c), "A1 LOGIN {6}\r\n");
    assert_eq!(feed(&mut c, "+ Ready for additional command text\r\n"), []);
    assert_eq!(sent(&mut c), "FRED\u{c9} \"fat man\"\r\n");
    let events = feed(&mut c, "A1 OK LOGIN completed\r\n");
    assert_eq!(completed(&events), (CommandKind::Login, Status::Ok));
    // With nothing left to send, a further continuation is an error.
    c.select(b"x").unwrap();
    assert_eq!(
        fails(&mut c, "+ more\r\n"),
        ClientError::Protocol("unexpected continuation")
    );
}

#[test]
fn a_refused_literal_is_never_sent() {
    let mut c = tls("IMAP4rev1");
    c.login(b"\xff", b"secret").unwrap();
    let _ = sent(&mut c);
    feed(&mut c, "A1 NO too long\r\n");
    assert_eq!(sent(&mut c), "");
}

#[test]
fn literal_minus_and_rev2_skip_the_wait() {
    for caps in ["IMAP4rev1 LITERAL-", "IMAP4rev2", "IMAP4rev1 LITERAL+"] {
        let mut c = tls(caps);
        c.login(b"\xff", b"b").unwrap();
        assert_eq!(c.take_output(), b"A1 LOGIN {1+}\r\n\xff b\r\n", "{caps}");
    }
    // Both revisions advertised: rev1 rules until ENABLE.
    let mut c = tls("IMAP4rev1 IMAP4rev2");
    c.login(b"\xff", b"b").unwrap();
    assert_eq!(c.take_output(), b"A1 LOGIN {1}\r\n");
}

#[test]
fn completions_must_match_the_tag() {
    let mut c = tls("IMAP4rev2");
    assert!(matches!(
        fails(&mut c, "A1 OK spontaneous\r\n"),
        ClientError::Protocol(_)
    ));
    let mut c = tls("IMAP4rev2");
    c.capability().unwrap();
    assert!(matches!(
        fails(&mut c, "A2 OK other\r\n"),
        ClientError::Protocol(_)
    ));
    assert!(matches!(c.poll(), Err(ClientError::Protocol(_))));
    assert_eq!(c.take_output(), b"");
}

#[test]
fn select_again_and_failing_select() {
    // RFC 9051 section 6.3.2.
    let mut c = authenticated("IMAP4rev2");
    c.select(b"INBOX").unwrap();
    feed(
        &mut c,
        "* 172 EXISTS\r\n* OK [UIDNEXT 4392] n\r\nA1 OK [READ-ONLY] done\r\n",
    );
    assert!(c.mailbox().unwrap().read_only);
    feed(&mut c, "* 172 EXPUNGE\r\n* 180 EXISTS\r\n* 3 EXPUNGE\r\n");
    assert_eq!(c.mailbox().unwrap().exists, 179);

    c.select(b"Drafts").unwrap();
    feed(
        &mut c,
        "* 3 EXPUNGE\r\n* OK [CLOSED] Previous mailbox is now closed\r\n* 5 EXISTS\r\n\
         * OK [PERMANENTFLAGS (\\Deleted \\*)] ok\r\nA2 OK [READ-WRITE] done\r\n",
    );
    let m = c.mailbox().unwrap();
    assert_eq!((m.exists, m.uid_next, m.read_only), (5, None, false));
    assert_eq!(m.permanent_flags.as_ref().unwrap().len(), 2);

    c.select(b"nope").unwrap();
    feed(&mut c, "A3 NO no such mailbox\r\n");
    assert_eq!(c.state(), State::Authenticated);
    assert_eq!(c.mailbox(), None);
}

#[test]
fn select_names_follow_the_revision() {
    let mut c = authenticated("IMAP4rev1");
    assert_eq!(
        c.select("é".as_bytes()),
        Err(ClientError::State("non-ASCII mailbox name for IMAP4rev1"))
    );
    let mut c = authenticated("IMAP4rev2");
    c.select("é".as_bytes()).unwrap();
    assert_eq!(c.take_output(), "A1 SELECT \"é\"\r\n".as_bytes());
    let mut c = tls("IMAP4rev2");
    assert_eq!(
        c.select(b"INBOX"),
        Err(ClientError::State("not authenticated"))
    );
}

#[test]
fn unsolicited_data_out_of_state_is_ignored() {
    // RFC 9051 section 11.3.
    let mut c = client(Transport::Cleartext, "* OK hi\r\n");
    let events = feed(
        &mut c,
        "* LIST () \"/\" evil\r\n* 3 EXISTS\r\n* 1 FETCH (UID 1)\r\n",
    );
    assert_eq!(events, []);
    let events = feed(&mut c, "* OK [ALERT] click here\r\n* OK [UIDNEXT 9] x\r\n");
    for e in events {
        assert!(matches!(e, Event::Data(Data::Status(l)) if l.code.is_none()));
    }
    let mut c = authenticated("IMAP4rev2");
    assert_eq!(feed(&mut c, "* 3 EXISTS\r\n* 1 EXPUNGE\r\n"), []);
    // Under TLS an ALERT is kept once authenticated.
    let events = feed(&mut c, "* OK [ALERT] shutdown in 10 minutes\r\n");
    assert!(matches!(&events[0], Event::Data(Data::Status(l)) if l.code == Some(Code::Alert)));
}

#[test]
fn capabilities_after_login_come_from_the_server() {
    let mut c = tls("IMAP4rev1 AUTH=PLAIN");
    c.login(b"a", b"b").unwrap();
    feed(&mut c, "A1 OK [CAPABILITY IMAP4rev1 IDLE] in\r\n");
    assert!(c.has_capability("idle"));
    let mut c = tls("IMAP4rev1");
    c.login(b"a", b"b").unwrap();
    feed(&mut c, "* CAPABILITY IMAP4rev1 MOVE\r\nA1 OK in\r\n");
    assert!(c.has_capability("MOVE"));
}

/// The test credentials of RFC 9051 section 6.2.2.
const PLAIN: &[u8] = b"dGVzdAB0ZXN0AHRlc3Q=";

#[test]
fn authenticate_with_an_initial_response() {
    let mut c = tls("IMAP4rev1 SASL-IR AUTH=PLAIN");
    c.authenticate("PLAIN", Some(PLAIN)).unwrap();
    assert_eq!(
        sent(&mut c),
        "A1 AUTHENTICATE PLAIN dGVzdAB0ZXN0AHRlc3Q=\r\n"
    );
    assert!(!format!("{c:?}").contains("dGVz"));
    feed(&mut c, "A1 OK Success (tls protection)\r\n");
    assert_eq!(c.state(), State::Authenticated);

    let mut c = tls("IMAP4rev2");
    c.authenticate("EXTERNAL", Some(b"=")).unwrap();
    assert_eq!(sent(&mut c), "A1 AUTHENTICATE EXTERNAL =\r\n");
}

#[test]
fn authenticate_without_sasl_ir_waits_for_the_challenge() {
    let mut c = tls("IMAP4rev1 AUTH=PLAIN");
    c.authenticate("PLAIN", Some(PLAIN)).unwrap();
    assert_eq!(sent(&mut c), "A1 AUTHENTICATE PLAIN\r\n");
    assert_eq!(feed(&mut c, "+ \r\n"), []);
    assert_eq!(sent(&mut c), "dGVzdAB0ZXN0AHRlc3Q=\r\n");
}

#[test]
fn authenticate_challenges_and_cancel() {
    let mut c = tls("IMAP4rev2");
    c.authenticate("SCRAM-SHA-256", None).unwrap();
    let _ = sent(&mut c);
    assert_eq!(
        c.respond(b"YWI="),
        Err(ClientError::State("no challenge to answer"))
    );
    assert_eq!(
        feed(&mut c, "+ cj1y\r\n"),
        [Event::Challenge(b"cj1y".to_vec())]
    );
    assert_eq!(
        c.respond(b"x\r\nA9 NOOP"),
        Err(ClientError::Command(CommandError::BadToken))
    );
    c.respond(b"YWI=").unwrap();
    assert_eq!(sent(&mut c), "YWI=\r\n");
    feed(&mut c, "+ \r\n");
    c.cancel().unwrap();
    assert_eq!(sent(&mut c), "*\r\n");
    let events = feed(&mut c, "A1 BAD canceled\r\n");
    assert_eq!(completed(&events), (CommandKind::Authenticate, Status::Bad));
    assert_eq!(c.state(), State::NotAuthenticated);
}

#[test]
fn authenticate_refuses_plaintext_mechanisms_and_bad_input() {
    let mut c = client(Transport::Cleartext, "* OK hi\r\n");
    assert_eq!(
        c.authenticate("plain", Some(PLAIN)),
        Err(ClientError::Cleartext)
    );
    let mut c = tls("IMAP4rev2");
    for (mechanism, initial) in [
        ("A B", None),
        ("PLAIN", Some(&b"a b"[..])),
        ("PLAIN", Some(b"")),
        ("PLAIN", Some(b"AAA=BBB")),
    ] {
        assert_eq!(
            c.authenticate(mechanism, initial),
            Err(ClientError::Command(CommandError::BadToken))
        );
    }
    assert_eq!(sent(&mut c), "");
}

#[test]
fn a_wire_error_ends_the_session() {
    let mut c = tls("IMAP4rev2");
    let e = fails(&mut c, "* OK a\nb\r\n");
    assert!(matches!(e, ClientError::Wire(Error::Line(_))));
    assert_eq!(c.receive(b"x"), Err(e));
    assert_eq!(c.capability(), Err(e));
}

#[test]
fn streamed_sections_reach_the_caller_only_with_a_mailbox() {
    let response = "* 1 FETCH (BODY[] {5}\r\nhello)\r\n";
    let mut c = authenticated("IMAP4rev2").stream_sections_over(2);
    assert_eq!(feed(&mut c, response), []);
    c.select(b"INBOX").unwrap();
    feed(&mut c, "A1 OK done\r\n");
    let events = feed(&mut c, response);
    assert_eq!(
        events[..2],
        [
            Event::LiteralBegin {
                sequence: 1,
                item: b"BODY[]".to_vec(),
                len: 5
            },
            Event::LiteralData(b"hello".to_vec()),
        ]
    );
    assert!(matches!(
        events[2],
        Event::Data(Data::Fetch { sequence: 1, .. })
    ));
}

/// An authenticated session with `INBOX` selected, its `SELECT` being `A1`.
fn selected(caps: &str) -> Client {
    let mut c = authenticated(caps);
    c.select(b"INBOX").unwrap();
    feed(&mut c, "* 10 EXISTS\r\nA1 OK [READ-WRITE] done\r\n");
    let _ = sent(&mut c);
    c
}

/// The reply of the completion that ends `events`.
fn reply(events: &[Event]) -> (Tag, &Reply) {
    match events.last() {
        Some(Event::Completed { tag, reply, .. }) => (*tag, reply),
        other => panic!("{other:?}"),
    }
}

const BUSY: ClientError = ClientError::State("a command is in progress");
const NUMBERS: ClientError =
    ClientError::State("message sequence numbers are ambiguous while that command is in progress");
const MIXED: ClientError =
    ClientError::State("its responses could not be told from those of the command in progress");

#[test]
fn several_commands_are_in_flight_and_ambiguous_ones_are_refused() {
    // RFC 9051 section 5.5: FETCH + STORE + SEARCH + NOOP is valid.
    let mut c = selected("IMAP4rev2");
    let fetch = c.fetch("1", &[FetchAttribute::Flags]).unwrap();
    let store = c.store("2", StoreAction::Add, true, &["\\Seen"]).unwrap();
    let search = c.search(&[SearchKey::All]).unwrap();
    let noop = c.noop().unwrap();
    assert_eq!(
        sent(&mut c),
        "A2 FETCH 1 (FLAGS)\r\nA3 STORE 2 +FLAGS.SILENT (\\Seen)\r\nA4 SEARCH ALL\r\nA5 NOOP\r\n"
    );
    // FETCH + NOOP + STORE is not.
    assert_eq!(c.store("1", StoreAction::Add, true, &["x"]), Err(NUMBERS));
    assert_eq!(c.fetch("1", &[FetchAttribute::Flags]), Err(NUMBERS));
    // Commands without sequence numbers may still follow, but not one that changes the state.
    c.uid_fetch("7", &[FetchAttribute::Flags]).unwrap();
    assert_eq!(c.select(b"x"), Err(BUSY));
    assert_eq!(c.close(), Err(BUSY));
    assert_eq!(c.logout(), Err(BUSY));
    // Completions may come in any order; each names its command.
    for tag in [noop, fetch, search, store] {
        let events = feed(&mut c, &format!("{tag} OK done\r\n"));
        assert_eq!(reply(&events).0, tag);
    }

    // STORE + COPY + EXPUNGE is valid; STORE + COPY + FETCH and COPY + COPY are not.
    let mut c = selected("IMAP4rev2");
    c.store("1", StoreAction::Replace, false, &[]).unwrap();
    c.copy("1", b"a").unwrap();
    assert_eq!(c.fetch("1", &[FetchAttribute::Uid]), Err(NUMBERS));
    assert_eq!(c.copy("2", b"a"), Err(NUMBERS));
    c.expunge().unwrap();
    // A UID command may let EXPUNGE through, so a sequence set in a UID SEARCH waits too.
    assert_eq!(
        c.uid_search(&[SearchKey::Sequence("1:3".into())]),
        Err(NUMBERS)
    );
    // Two searches, or two lists, could not be told apart.
    let mut c = selected("IMAP4rev2");
    c.uid_search(&[SearchKey::All]).unwrap();
    assert_eq!(c.uid_search(&[SearchKey::Seen]), Err(MIXED));
    assert_eq!(c.search(&[SearchKey::Seen]), Err(NUMBERS));
    c.list("", "*").unwrap();
    assert_eq!(c.list("", "%"), Err(MIXED));

    // A command that changes the state travels alone.
    let mut c = authenticated("IMAP4rev2");
    c.examine(b"a").unwrap();
    assert_eq!(c.noop(), Err(BUSY));

    // Nothing is sent while a literal waits for the server.
    let mut c = authenticated("IMAP4rev1");
    c.status(&"x".repeat(2000), &[StatusItem::Messages])
        .unwrap();
    assert_eq!(
        c.noop(),
        Err(ClientError::State("a literal is waiting to be sent"))
    );
    feed(&mut c, "+ go\r\n");
    c.noop().unwrap();
    // The continuation belonged to the literal; another one belongs to nothing.
    assert_eq!(
        fails(&mut c, "+ more\r\n"),
        ClientError::Protocol("unexpected continuation")
    );
}

#[test]
fn enable_rev2_is_sent_to_a_server_of_both_revisions_and_names_become_utf8() {
    // RFC 9051 section 6.3.1.
    let mut c = authenticated("IMAP4rev1 IMAP4rev2 LITERAL+");
    assert!(!c.is_rev2());
    let tag = c.enable_rev2().unwrap().unwrap();
    assert_eq!(sent(&mut c), "A1 ENABLE IMAP4rev2\r\n");
    assert_eq!(c.noop(), Err(BUSY));
    let events = feed(&mut c, &format!("* ENABLED IMAP4rev2\r\n{tag} OK done\r\n"));
    assert_eq!(completed(&events), (CommandKind::Enable, Status::Ok));
    assert!(c.is_rev2());
    assert_eq!(c.enable_rev2(), Ok(None));
    c.examine("Entw\u{fc}rfe & mehr").unwrap();
    assert_eq!(sent(&mut c), "A2 EXAMINE \"Entw\u{fc}rfe & mehr\"\r\n");
    assert_eq!(c.mailbox_name("\u{fc}".as_bytes()).unwrap(), "\u{fc}");

    // Until then, and if the server enables nothing, names are modified UTF-7.
    for enabled in ["", " CONDSTORE"] {
        let mut c = authenticated("IMAP4rev1 IMAP4rev2");
        c.enable_rev2().unwrap();
        feed(&mut c, &format!("* ENABLED{enabled}\r\nA1 OK done\r\n"));
        assert!(!c.is_rev2());
        let _ = sent(&mut c);
        c.select("Entw\u{fc}rfe").unwrap();
        assert_eq!(sent(&mut c), "A2 SELECT Entw&APw-rfe\r\n");
        assert_eq!(c.mailbox_name(b"Entw&APw-rfe").unwrap(), "Entw\u{fc}rfe");
        // Once a mailbox was selected ENABLE may not be sent.
        feed(&mut c, "A2 NO nope\r\n");
        assert_eq!(c.enable_rev2(), Err(ClientError::State("ENABLE")));
    }
    // A refused ENABLE changes nothing either.
    let mut c = authenticated("IMAP4rev1 IMAP4rev2");
    c.enable_rev2().unwrap();
    feed(&mut c, "* ENABLED IMAP4rev2\r\nA1 BAD no\r\n");
    assert!(!c.is_rev2());
    // One revision only: there is nothing to choose.
    for caps in ["IMAP4rev1", "IMAP4rev2"] {
        let mut c = authenticated(caps);
        assert_eq!(c.enable_rev2(), Ok(None));
        assert_eq!(sent(&mut c), "");
    }
    // A name whose wire form is unknown is not guessed.
    let mut c = tls("IMAP4rev1");
    c.login(b"a", b"b").unwrap();
    feed(&mut c, "A1 OK in\r\n");
    assert_eq!(
        c.select("a&b"),
        Err(ClientError::State(
            "ask for CAPABILITY before using that name"
        ))
    );
    assert_eq!(
        c.select("a\r\nA9 DELETE x"),
        Err(ClientError::Command(CommandError::ForbiddenOctet))
    );
}

#[test]
fn list_is_sent_and_its_responses_collected() {
    let mut c = authenticated("IMAP4rev1");
    let tag = c.list("", "Entw\u{fc}rfe/%").unwrap();
    assert_eq!(sent(&mut c), "A1 LIST \"\" \"Entw&APw-rfe/%\"\r\n");
    let events = feed(
        &mut c,
        "* LIST (\\HasNoChildren) \"/\" Entw&APw-rfe/a\r\n* LIST () \"/\" {3}\r\nb c\r\nA1 OK done\r\n",
    );
    // Collected, not reported one by one.
    assert_eq!(events.len(), 1);
    let (got, Reply::List(list)) = reply(&events) else {
        panic!("{events:?}");
    };
    assert_eq!((got, list.len()), (tag, 2));
    assert_eq!(c.mailbox_name(&list[0].name).unwrap(), "Entw\u{fc}rfe/a");
    assert_eq!(list[1].name, b"b c");
    // A listed name goes back as it came.
    let _ = sent(&mut c);
    c.select(&list[0].name).unwrap();
    assert_eq!(sent(&mut c), "A2 SELECT Entw&APw-rfe/a\r\n");
    // With no LIST in progress the response is reported.
    let events = feed(&mut c, "* LIST () \"/\" x\r\nA2 OK done\r\n");
    assert!(matches!(events[0], Event::Data(Data::List(_))));
    // An empty result is an empty list.
    c.list(b"ref/", b"*").unwrap();
    let events = feed(&mut c, "A3 OK done\r\n");
    assert_eq!(reply(&events).1, &Reply::List(Vec::new()));

    // A server cannot make the client keep responses without end.
    for limits in [
        Limits {
            nodes: 8,
            ..Limits::default()
        },
        Limits {
            total: 500,
            ..Limits::default()
        },
    ] {
        let mut c = Client::new(Transport::Tls, limits);
        feed(&mut c, "* PREAUTH [CAPABILITY IMAP4rev2] x\r\n");
        c.list("", "*").unwrap();
        let flood = "* LIST () \"/\" mailbox\r\n".repeat(100);
        assert!(matches!(
            fails(&mut c, &flood),
            ClientError::Wire(Error::TooLarge(_))
        ));
    }
}

#[test]
fn status_is_sent_and_its_answer_typed() {
    // The example of RFC 9051 section 6.3.11.
    let mut c = authenticated("IMAP4rev2");
    c.status("blurdybloop", &[StatusItem::UidNext, StatusItem::Messages])
        .unwrap();
    assert_eq!(sent(&mut c), "A1 STATUS blurdybloop (UIDNEXT MESSAGES)\r\n");
    c.status(b"inbox", &[StatusItem::Size, StatusItem::Deleted])
        .unwrap();
    assert_eq!(
        c.status("blurdybloop", &[StatusItem::Unseen]),
        Err(ClientError::State("STATUS of that mailbox is in progress"))
    );
    let events = feed(
        &mut c,
        "* STATUS INBOX (SIZE 9000000000 DELETED 0 X-Y 4)\r\n\
         * STATUS blurdybloop (MESSAGES 231 UIDNEXT 44292)\r\nA1 OK done\r\n",
    );
    let (_, Reply::Status(first)) = reply(&events) else {
        panic!("{events:?}");
    };
    assert_eq!(
        (first.messages, first.uid_next, first.size),
        (Some(231), Some(44292), None)
    );
    let events = feed(&mut c, "A2 OK done\r\n");
    let (_, Reply::Status(second)) = reply(&events) else {
        panic!("{events:?}");
    };
    assert_eq!(
        (second.size, second.deleted, second.other.len()),
        (Some(9_000_000_000), Some(0), 1)
    );
    // Another mailbox's answer is not taken for this one.
    c.status("a", &[StatusItem::Messages]).unwrap();
    let events = feed(&mut c, "* STATUS b (MESSAGES 1)\r\nA3 NO no\r\n");
    assert!(matches!(events[0], Event::Data(Data::MailboxStatus(_))));
    assert_eq!(reply(&events).1, &Reply::None);
    assert_eq!(
        c.status("a", &[]),
        Err(ClientError::Command(CommandError::BadToken))
    );
    let refused = ClientError::State("STATUS item not offered by the server");
    assert_eq!(c.status("a", &[StatusItem::Recent]), Err(refused));
    let mut c = authenticated("IMAP4rev1");
    for item in [StatusItem::Size, StatusItem::Deleted] {
        assert_eq!(c.status("a", &[item]), Err(refused));
    }
    c.status("a", &[StatusItem::Recent]).unwrap();
    for bad in [
        "* STATUS a (MESSAGES)\r\n",
        "* STATUS a (MESSAGES 4294967296)\r\n",
        "* STATUS a MESSAGES\r\n",
        "* STATUS (a) (MESSAGES 1)\r\n",
    ] {
        let mut c = authenticated("IMAP4rev1");
        assert!(
            matches!(fails(&mut c, bad), ClientError::Wire(_)),
            "{bad:?}"
        );
    }
}

fn section(part: &[u32], text: Option<SectionText>) -> Section {
    Section {
        part: part.to_vec(),
        text,
    }
}

#[test]
fn fetch_is_written_with_sections_and_partial_ranges() {
    let mut c = selected("IMAP4rev2");
    c.fetch(
        "2:4",
        &[
            FetchAttribute::Flags,
            FetchAttribute::Section {
                section: section(
                    &[],
                    Some(SectionText::HeaderFields(vec![
                        "DATE".into(),
                        "FROM".into(),
                    ])),
                ),
                partial: None,
                peek: false,
            },
            FetchAttribute::Section {
                section: section(&[4, 2], Some(SectionText::Mime)),
                partial: Some(Partial {
                    offset: 0,
                    length: 2048,
                }),
                peek: true,
            },
            FetchAttribute::Section {
                section: Section::default(),
                partial: None,
                peek: true,
            },
            FetchAttribute::Binary {
                part: vec![1],
                partial: Some(Partial {
                    offset: 5,
                    length: 1,
                }),
                peek: true,
            },
            FetchAttribute::BinarySize(vec![1, 2]),
            FetchAttribute::Envelope,
            FetchAttribute::BodyStructure,
        ],
    )
    .unwrap();
    assert_eq!(
        sent(&mut c),
        "A2 FETCH 2:4 (FLAGS BODY[HEADER.FIELDS (DATE FROM)] BODY.PEEK[4.2.MIME]<0.2048> BODY.PEEK[] \
         BINARY.PEEK[1]<5.1> BINARY.SIZE[1.2] ENVELOPE BODYSTRUCTURE)\r\n"
    );
    // The data is reported as it arrives.
    let events = feed(&mut c, "* 2 FETCH (UID 9)\r\nA2 OK done\r\n");
    assert!(matches!(
        events[0],
        Event::Data(Data::Fetch { sequence: 2, .. })
    ));
    c.uid_fetch(
        "4827313:4828442",
        &[FetchAttribute::Section {
            section: section(&[3], Some(SectionText::HeaderFieldsNot(vec!["To".into()]))),
            partial: None,
            peek: false,
        }],
    )
    .unwrap();
    assert_eq!(
        sent(&mut c),
        "A3 UID FETCH 4827313:4828442 (BODY[3.HEADER.FIELDS.NOT (To)])\r\n"
    );
}

#[test]
fn nothing_a_caller_supplies_breaks_out_of_a_fetch() {
    let mut c = selected("IMAP4rev2");
    let bad = |section, partial| FetchAttribute::Section {
        section,
        partial,
        peek: false,
    };
    let fields = |f: &str| section(&[], Some(SectionText::HeaderFields(vec![f.into()])));
    for attribute in [
        bad(fields("A)]\r\nA9 DELETE x"), None),
        bad(fields("A B"), None),
        bad(fields("A:"), None),
        bad(fields(""), None),
        bad(section(&[], Some(SectionText::HeaderFields(vec![]))), None),
        bad(section(&[0], None), None),
        bad(section(&[], Some(SectionText::Mime)), None),
        bad(
            Section::default(),
            Some(Partial {
                offset: 0,
                length: 0,
            }),
        ),
        bad(
            Section::default(),
            Some(Partial {
                offset: u64::MAX,
                length: 1,
            }),
        ),
        FetchAttribute::BinarySize(vec![0]),
    ] {
        assert_eq!(
            c.uid_fetch("1", std::slice::from_ref(&attribute)),
            Err(ClientError::Command(CommandError::BadToken)),
            "{attribute:?}"
        );
    }
    for set in [
        "",
        "0",
        "1:",
        "1,,2",
        "1:2:3",
        "a",
        "1 2",
        "4294967296",
        "01",
        "$,1",
    ] {
        assert_eq!(
            c.uid_fetch(set, &[FetchAttribute::Uid]),
            Err(ClientError::Command(CommandError::BadToken)),
            "{set:?}"
        );
    }
    assert_eq!(
        c.uid_fetch("1", &[]),
        Err(ClientError::Command(CommandError::BadToken))
    );
    assert_eq!(sent(&mut c), "");
    // BINARY and the saved result need the server's support.
    let mut c = selected("IMAP4rev1");
    assert_eq!(
        c.fetch("1", &[FetchAttribute::BinarySize(vec![1])]),
        Err(ClientError::State("BINARY is not advertised"))
    );
    assert_eq!(
        c.fetch("$", &[FetchAttribute::Uid]),
        Err(ClientError::State("SEARCHRES is not advertised"))
    );
    let mut c = authenticated("IMAP4rev2");
    assert_eq!(
        c.fetch("1", &[FetchAttribute::Uid]),
        Err(ClientError::State("no mailbox is selected"))
    );
}

#[test]
fn the_uid_forms_of_the_message_commands_are_written() {
    // RFC 9051 section 6.4.9.
    let mut c = selected("IMAP4rev2");
    c.uid_fetch("4827313:4828442", &[FetchAttribute::Flags])
        .unwrap();
    c.uid_store(
        "304,319:320",
        StoreAction::Remove,
        false,
        &["\\Flagged", "$Junk"],
    )
    .unwrap();
    c.uid_copy("305:*", "Sent Items").unwrap();
    c.uid_search(&[SearchKey::Uid("443:557".into())]).unwrap();
    assert_eq!(
        sent(&mut c),
        "A2 UID FETCH 4827313:4828442 (FLAGS)\r\n\
         A3 UID STORE 304,319:320 -FLAGS (\\Flagged $Junk)\r\n\
         A4 UID COPY 305:* \"Sent Items\"\r\n\
         A5 UID SEARCH UID 443:557\r\n"
    );
    let events = feed(
        &mut c,
        "A4 OK [COPYUID 38505 304,319:320 3956:3958] done\r\n",
    );
    let Some(Event::Completed { command, line, .. }) = events.last() else {
        panic!("{events:?}");
    };
    assert_eq!(*command, CommandKind::UidCopy);
    assert!(matches!(
        line.code,
        Some(Code::CopyUid {
            validity: 38505,
            ..
        })
    ));
    let mut c = selected("IMAP4rev2");
    for flag in ["\\Recent", "a b", "x)\r\n"] {
        assert_eq!(
            c.uid_store("1", StoreAction::Add, false, &[flag]),
            Err(ClientError::Command(CommandError::BadToken))
        );
    }
}

const fn date(year: u16, month: u8, day: u8) -> Date {
    Date { year, month, day }
}

#[test]
fn search_is_written_with_its_charset_and_its_matches_collected() {
    // The first example of RFC 9051 section 6.4.4, without the result options.
    let mut c = selected("IMAP4rev1");
    let keys = [
        SearchKey::Flagged,
        SearchKey::Since(date(1994, 2, 1)),
        SearchKey::Not(Box::new(SearchKey::From("Smith".into()))),
        SearchKey::Or(
            Box::new(SearchKey::And(vec![SearchKey::Seen, SearchKey::Larger(5)])),
            Box::new(SearchKey::Header("Message-ID".into(), String::new())),
        ),
    ];
    c.search(&keys).unwrap();
    assert_eq!(
        sent(&mut c),
        "A2 SEARCH FLAGGED SINCE 1-Feb-1994 NOT FROM Smith OR (SEEN LARGER 5) HEADER Message-ID \"\"\r\n"
    );
    let events = feed(&mut c, "* SEARCH 2 3 4 9\r\nA2 OK done\r\n");
    let (_, Reply::Search(result)) = reply(&events) else {
        panic!("{events:?}");
    };
    assert_eq!(result.ranges, [(2, 4), (9, 9)]);
    assert_eq!(result.ids().collect::<Vec<_>>(), [2, 3, 4, 9]);
    assert!(!result.uid);

    // A string beyond US-ASCII names its charset and goes as a literal to a rev1 server.
    c.uid_search(&[SearchKey::Text("\u{43e}\u{442}".into())])
        .unwrap();
    assert_eq!(sent(&mut c), "A3 UID SEARCH CHARSET UTF-8 TEXT {4}\r\n");
    feed(&mut c, "+ Ready\r\n");
    assert_eq!(sent(&mut c), "\u{43e}\u{442}\r\n");
    let events = feed(&mut c, "A3 NO [BADCHARSET (US-ASCII)] no\r\n");
    assert_eq!(completed(&events), (CommandKind::UidSearch, Status::No));

    // A rev2 server reads UTF-8 and answers with ESEARCH.
    let mut c = selected("IMAP4rev2");
    c.uid_search(&[SearchKey::Subject("\u{e9}".into())])
        .unwrap();
    assert_eq!(sent(&mut c), "A2 UID SEARCH SUBJECT \"\u{e9}\"\r\n");
    let events = feed(
        &mut c,
        "* ESEARCH (TAG \"A9\") UID ALL 7\r\n* ESEARCH (TAG \"A2\") UID ALL 2,10:11,14:13\r\nA2 OK done\r\n",
    );
    // Another command's correlator is not this one's answer.
    assert!(matches!(events[0], Event::Data(Data::Esearch(_))));
    let (_, Reply::Search(result)) = reply(&events) else {
        panic!("{events:?}");
    };
    assert_eq!(result.ranges, [(2, 2), (10, 11), (13, 14)]);
    assert!(result.uid);
    for set in ["1:*", "0", "1,,2", "x"] {
        let mut c = selected("IMAP4rev2");
        c.search(&[SearchKey::All]).unwrap();
        let line = format!("* ESEARCH (TAG \"A2\") ALL {set}\r\n");
        assert!(
            matches!(fails(&mut c, &line), ClientError::Wire(_)),
            "{set}"
        );
    }

    // Keys that cannot be written send nothing.
    let mut c = selected("IMAP4rev2");
    let mut deep = SearchKey::All;
    for _ in 0..1000 {
        deep = SearchKey::Not(Box::new(deep));
    }
    for keys in [
        vec![],
        vec![SearchKey::And(vec![])],
        vec![SearchKey::Before(date(1994, 2, 29))],
        vec![SearchKey::On(date(1994, 13, 1))],
        vec![SearchKey::Keyword("\\Seen".into())],
        vec![SearchKey::Uid("1)".into())],
        vec![SearchKey::Larger(u64::MAX)],
        vec![deep],
    ] {
        assert!(matches!(c.search(&keys), Err(ClientError::Command(_))));
    }
    assert_eq!(
        c.search(&[SearchKey::To("a\r\nA9 LOGOUT".into())]),
        Err(ClientError::Command(CommandError::ForbiddenOctet))
    );
    assert_eq!(sent(&mut c), "");
}

#[test]
fn close_unselect_examine_and_expunge_move_the_state() {
    let mut c = selected("IMAP4rev2");
    c.expunge().unwrap();
    // The example of RFC 9051 section 6.4.3.
    let events = feed(
        &mut c,
        "* 3 EXPUNGE\r\n* 3 EXPUNGE\r\n* 5 EXPUNGE\r\n* 8 EXPUNGE\r\nA2 OK done\r\n",
    );
    assert_eq!(events.len(), 5);
    assert_eq!(c.state(), State::Selected);
    assert_eq!(c.mailbox().unwrap().exists, 6);
    c.close().unwrap();
    assert_eq!(c.state(), State::Selected);
    feed(&mut c, "A3 OK done\r\n");
    assert_eq!((c.state(), c.mailbox()), (State::Authenticated, None));
    for refused in [c.close(), c.unselect(), c.expunge()] {
        assert_eq!(refused, Err(ClientError::State("no mailbox is selected")));
    }
    let _ = sent(&mut c);
    c.examine(b"INBOX").unwrap();
    assert_eq!(sent(&mut c), "A4 EXAMINE INBOX\r\n");
    feed(&mut c, "* 1 EXISTS\r\nA4 OK done\r\n");
    assert!(c.mailbox().unwrap().read_only);
    // A refused command leaves the mailbox selected.
    c.unselect().unwrap();
    feed(&mut c, "A5 BAD no\r\n");
    assert_eq!(c.state(), State::Selected);
    let _ = sent(&mut c);
    c.unselect().unwrap();
    assert_eq!(sent(&mut c), "A6 UNSELECT\r\n");
    feed(&mut c, "A6 OK done\r\n");
    assert_eq!(c.state(), State::Authenticated);
    // A failing EXAMINE leaves nothing selected.
    c.examine(b"no").unwrap();
    feed(&mut c, "A7 NO no\r\n");
    assert_eq!((c.state(), c.mailbox()), (State::Authenticated, None));
    // A rev1 server has UNSELECT only when it says so.
    let mut c = selected("IMAP4rev1");
    assert_eq!(
        c.unselect(),
        Err(ClientError::State("UNSELECT is not advertised"))
    );
    let mut c = selected("IMAP4rev1 UNSELECT");
    c.unselect().unwrap();
}

#[test]
fn append_streams_the_message_and_reads_appenduid() {
    let options = AppendOptions {
        flags: vec!["\\Seen".into()],
        date: Some(DateTime {
            date: date(1994, 2, 7),
            hour: 21,
            minute: 52,
            second: 25,
            zone: -8 * 60,
        }),
    };
    let mut c = authenticated("IMAP4rev1");
    let tag = c.append("saved-messages", &options, 10).unwrap();
    assert_eq!(
        sent(&mut c),
        "A1 APPEND saved-messages (\\Seen) \" 7-Feb-1994 21:52:25 -0800\" {10}\r\n"
    );
    let not_yet = ClientError::State("the server is not waiting for a message");
    assert_eq!(c.append_data(b"ab"), Err(not_yet));
    assert_eq!(feed(&mut c, "+ Ready\r\n"), [Event::AppendReady { tag }]);
    assert_eq!(c.append_remaining(), Some(10));
    c.append_data(b"a\r\n\r\n").unwrap();
    assert_eq!(sent(&mut c), "a\r\n\r\n");
    assert_eq!(
        c.noop(),
        Err(ClientError::State("a literal is waiting to be sent"))
    );
    assert_eq!(
        c.append_data(b"123456"),
        Err(ClientError::State("more octets than APPEND announced"))
    );
    assert_eq!(
        c.append_data(b"a\0"),
        Err(ClientError::Command(CommandError::ForbiddenOctet))
    );
    c.append_data(b"hello").unwrap();
    assert_eq!(sent(&mut c), "hello\r\n");
    assert_eq!(
        (c.append_remaining(), c.append_data(b"")),
        (None, Err(not_yet))
    );
    let events = feed(&mut c, "A1 OK [APPENDUID 38505 3955] APPEND completed\r\n");
    let Some(Event::Completed { line, .. }) = events.last() else {
        panic!("{events:?}");
    };
    assert_eq!(
        line.code,
        Some(Code::AppendUid {
            validity: 38505,
            uids: "3955".into()
        })
    );

    // LITERAL+ needs no continuation; a name that needs a synchronizing literal still waits for one.
    let mut c = authenticated("IMAP4rev1 LITERAL+");
    let tag = c.append("a", &AppendOptions::default(), 3).unwrap();
    assert_eq!(sent(&mut c), "A1 APPEND a {3+}\r\n");
    assert_eq!(c.poll().unwrap(), Some(Event::AppendReady { tag }));
    c.append_data(b"abc").unwrap();
    assert_eq!(sent(&mut c), "abc\r\n");
    let mut c = authenticated("IMAP4rev2");
    let name = "n".repeat(5000);
    let tag = c.append(&name, &AppendOptions::default(), 3).unwrap();
    assert_eq!(sent(&mut c), "A1 APPEND {5000}\r\n");
    assert_eq!(c.poll().unwrap(), None);
    assert_eq!(feed(&mut c, "+ go\r\n"), [Event::AppendReady { tag }]);
    assert_eq!(sent(&mut c), format!("{name} {{3+}}\r\n"));

    // Refused before the message was asked for: nothing of it is sent, and the session goes on.
    let mut c = authenticated("IMAP4rev1");
    c.append("a", &AppendOptions::default(), 3).unwrap();
    let events = feed(&mut c, "A1 NO [TRYCREATE] no such mailbox\r\n");
    assert_eq!(completed(&events), (CommandKind::Append, Status::No));
    assert!(c.append_data(b"abc").is_err());
    c.noop().unwrap();
    // Answered while the message is owed, the two ends no longer agree where it ends.
    for (caps, server) in [
        ("IMAP4rev1", "+ go\r\nA1 NO stop\r\n"),
        ("IMAP4rev1", "A1 OK done\r\n"),
        ("IMAP4rev1 LITERAL+", "A1 NO too big\r\n"),
    ] {
        let mut c = authenticated(caps);
        c.append("a", &AppendOptions::default(), 3).unwrap();
        assert!(matches!(fails(&mut c, server), ClientError::Protocol(_)));
        assert!(c.append_data(b"abc").is_err());
    }
    let mut c = authenticated("IMAP4rev1");
    let bad = ClientError::Command(CommandError::BadToken);
    assert_eq!(c.append("a", &AppendOptions::default(), 0), Err(bad));
    for flags in [vec!["\\Recent".to_string()], vec!["a)\r\n".to_string()]] {
        let options = AppendOptions { flags, date: None };
        assert_eq!(c.append("a", &options, 1), Err(bad));
    }
    let mut late = options.clone();
    late.date.as_mut().unwrap().hour = 24;
    assert_eq!(c.append("a", &late, 1), Err(bad));
    assert_eq!(sent(&mut c), "");
}

/// A SCRAM server in memory, for user `user` with password `pencil`.
struct Peer(ScramServer);

impl Peer {
    fn new() -> Self {
        Self(
            ScramServer::new(
                ScramMechanism::from_name("SCRAM-SHA-256").unwrap(),
                "servernonce0123456789",
            )
            .unwrap(),
        )
    }

    /// Run the exchange from the client's first message to the server's last, which is returned.
    fn exchange(&mut self, c: &mut Client, first: &str) -> String {
        self.0
            .client_first(&base64::decode(first.as_bytes()).unwrap())
            .unwrap();
        let salt = b"0123456789abcdef";
        let keys =
            ScramCredentials::derive(ScramHash::Sha256, "pencil", salt, MIN_ITERATIONS).unwrap();
        let challenge = base64::encode(&self.0.server_first(&keys).unwrap());
        assert_eq!(feed(c, &format!("+ {challenge}\r\n")), []);
        let last = sent(c);
        let last = base64::decode(last.trim_end().as_bytes()).unwrap();
        base64::encode(&self.0.client_final(&last).unwrap())
    }
}

fn scram() -> ScramClient {
    ScramClient::new(ScramHash::Sha256, "user", "pencil", "clientnonce0123456789").unwrap()
}

#[test]
fn sasl_mechanisms_drive_authenticate_and_check_the_success_data() {
    // With SASL-IR the first message travels with the command; without, it answers an empty challenge.
    for ir in [true, false] {
        let caps = if ir { "IMAP4rev1 SASL-IR" } else { "IMAP4rev1" };
        let mut c = tls(caps);
        let tag = c.authenticate_sasl(scram()).unwrap();
        let mut line = sent(&mut c);
        if !ir {
            assert_eq!(line, "A1 AUTHENTICATE SCRAM-SHA-256\r\n");
            feed(&mut c, "+ \r\n");
            line = sent(&mut c);
        }
        let first = line.trim_end().rsplit(' ').next().unwrap();
        let proof = Peer::new().exchange(&mut c, first);
        // The success data is a challenge in IMAP, answered with an empty line.
        assert_eq!(feed(&mut c, &format!("+ {proof}\r\n")), []);
        assert_eq!(sent(&mut c), "\r\n");
        let events = feed(&mut c, &format!("{tag} OK done\r\n"));
        assert_eq!(completed(&events), (CommandKind::Authenticate, Status::Ok));
        assert_eq!(c.state(), State::Authenticated);
        assert_eq!(c.sasl_error(), None);
    }
    // PLAIN and an empty EXTERNAL identity.
    let mut c = tls("IMAP4rev2");
    c.authenticate_sasl(PlainClient::new("", "user", "pencil").unwrap())
        .unwrap();
    assert_eq!(sent(&mut c), "A1 AUTHENTICATE PLAIN AHVzZXIAcGVuY2ls\r\n");
    feed(&mut c, "A1 NO [AUTHENTICATIONFAILED] no\r\n");
    assert_eq!(c.state(), State::NotAuthenticated);
    c.authenticate_sasl(ExternalClient::new("").unwrap())
        .unwrap();
    assert_eq!(sent(&mut c), "A2 AUTHENTICATE EXTERNAL =\r\n");
    feed(&mut c, "A2 OK in\r\n");
    assert_eq!(c.state(), State::Authenticated);

    let mut c = client(Transport::Cleartext, "* OK hi\r\n");
    assert_eq!(
        c.authenticate_sasl(PlainClient::new("", "user", "pencil").unwrap()),
        Err(ClientError::Cleartext)
    );
    assert_eq!(sent(&mut c), "");
}

#[test]
fn a_server_that_cannot_prove_itself_is_not_believed() {
    // RFC 5802 section 5: an OK without the server's signature, or with a wrong one, is a failure.
    let started = || {
        let mut c = tls("IMAP4rev2");
        c.authenticate_sasl(scram()).unwrap();
        let line = sent(&mut c);
        let first = line.trim_end().rsplit(' ').next().unwrap().to_string();
        let proof = Peer::new().exchange(&mut c, &first);
        (c, proof)
    };
    let (mut c, _) = started();
    let signature = ClientError::Sasl(sasl::Error::ServerSignature);
    assert_eq!(fails(&mut c, "A1 OK trust me\r\n"), signature);
    assert_eq!(c.state(), State::NotAuthenticated);
    assert_eq!(c.noop(), Err(signature));

    let forged = base64::encode(format!("v={}", base64::encode(&[0; 32])).as_bytes());
    let (mut c, _) = started();
    feed(&mut c, &format!("+ {forged}\r\n"));
    assert_eq!(sent(&mut c), "*\r\n");
    assert_eq!(c.sasl_error(), Some(sasl::Error::ServerSignature));
    assert_eq!(fails(&mut c, "A1 OK anyway\r\n"), signature);

    // A server that accepts the cancellation leaves a session that can try again.
    let (mut c, _) = started();
    feed(&mut c, &format!("+ {forged}\r\n"));
    let _ = sent(&mut c);
    let events = feed(&mut c, "A1 BAD cancelled\r\n");
    assert_eq!(completed(&events), (CommandKind::Authenticate, Status::Bad));
    assert_eq!(c.sasl_error(), Some(sasl::Error::ServerSignature));
    c.authenticate_sasl(scram()).unwrap();
    assert_eq!(c.sasl_error(), None);

    // Challenges that are no base64, or that never end.
    for challenge in ["@@@@", "AAA", "cj14"] {
        let mut c = tls("IMAP4rev2");
        c.authenticate_sasl(scram()).unwrap();
        let _ = sent(&mut c);
        feed(&mut c, &format!("+ {challenge}\r\n"));
        assert_eq!(sent(&mut c), "*\r\n", "{challenge}");
        assert!(c.sasl_error().is_some());
        assert_eq!(
            fails(&mut c, "+ more\r\n"),
            ClientError::Protocol("unexpected continuation")
        );
    }
    let mut c = tls("IMAP4rev2");
    c.authenticate_sasl(Endless).unwrap();
    let _ = sent(&mut c);
    for _ in 0..8 {
        feed(&mut c, "+ \r\n");
        assert_eq!(sent(&mut c), "eA==\r\n");
    }
    feed(&mut c, "+ \r\n");
    assert_eq!(sent(&mut c), "*\r\n");
}

/// A mechanism that answers every challenge, under a name that is allowed.
struct Endless;

impl ClientMechanism for Endless {
    fn name(&self) -> &'static str {
        "ANONYMOUS"
    }

    fn initial_response(&mut self) -> Result<Option<sasl::Secret>, sasl::Error> {
        Ok(None)
    }

    fn respond(&mut self, _: &[u8]) -> Result<sasl::Secret, sasl::Error> {
        ExternalClient::new("x")?
            .initial_response()?
            .ok_or(sasl::Error::Unexpected)
    }

    fn success(&mut self, _: Option<&[u8]>) -> Result<(), sasl::Error> {
        Ok(())
    }
}

/// A mechanism that names itself anything.
struct Named(&'static str);

impl ClientMechanism for Named {
    fn name(&self) -> &'static str {
        self.0
    }

    fn initial_response(&mut self) -> Result<Option<sasl::Secret>, sasl::Error> {
        Err(sasl::Error::Unexpected)
    }

    fn respond(&mut self, _: &[u8]) -> Result<sasl::Secret, sasl::Error> {
        Err(sasl::Error::Unexpected)
    }

    fn success(&mut self, _: Option<&[u8]>) -> Result<(), sasl::Error> {
        Err(sasl::Error::Unexpected)
    }
}

#[test]
fn a_mechanism_with_a_security_layer_is_refused() {
    let mut c = tls("IMAP4rev2 AUTH=GSSAPI");
    for name in [
        "GSSAPI",
        "DIGEST-MD5",
        "NTLM",
        "GSS-SPNEGO",
        "SRP",
        "OTHER",
        "SCRAM",
        "PLAINX",
    ] {
        assert_eq!(
            c.authenticate(name, None),
            Err(ClientError::SecurityLayer),
            "{name}"
        );
        assert_eq!(
            c.authenticate_sasl(Named(name)),
            Err(ClientError::SecurityLayer),
            "{name}"
        );
    }
    assert_eq!(sent(&mut c), "");
    // What gives the password away waits for TLS.
    let mut clear = client(Transport::Cleartext, "* OK hi\r\n");
    for name in ["PLAIN", "LOGIN", "OAUTHBEARER", "xoauth2"] {
        assert_eq!(clear.authenticate(name, None), Err(ClientError::Cleartext));
    }
    // The allowed ones reach the mechanism.
    assert_eq!(
        c.authenticate_sasl(Named("SCRAM-SHA-1-PLUS")),
        Err(ClientError::Sasl(sasl::Error::Unexpected))
    );
    c.authenticate("cram-md5", None).unwrap();
}

/// An authenticated client with `INBOX` selected, its output taken.
fn selected_with(caps: &str, exists: u32) -> Client {
    let mut c = authenticated(caps);
    let tag = c.select("INBOX").unwrap();
    feed(&mut c, &format!("* {exists} EXISTS\r\n{tag} OK done\r\n"));
    sent(&mut c);
    assert_eq!(c.state(), State::Selected);
    c
}

/// The data events among `events`.
fn data_of(events: &[Event]) -> Vec<&Data> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Data(d) => Some(d),
            _ => None,
        })
        .collect()
}

fn reply_of(events: &[Event]) -> &Reply {
    match events.last() {
        Some(Event::Completed { reply, line, .. }) if line.status == Status::Ok => reply,
        other => panic!("{other:?}"),
    }
}

#[test]
fn idle_delivers_updates_until_done_and_says_when_to_renew() {
    let mut c = selected_with("IMAP4rev1", 3);
    assert!(matches!(c.idle(), Err(ClientError::State(_))));
    assert_eq!(sent(&mut c), "");

    let mut c = selected_with("IMAP4rev1 IDLE", 3);
    let tag = c.idle().unwrap();
    assert_eq!(sent(&mut c), "A2 IDLE\r\n");
    // Not before the server has asked for it.
    assert!(matches!(c.done(), Err(ClientError::State(_))));
    // RFC 9051 section 6.3.13: updates may precede the continuation.
    let events = feed(&mut c, "* 2 EXPUNGE\r\n+ idling\r\n");
    assert_eq!(
        events,
        [
            Event::Data(Data::Expunge(2)),
            Event::Idling {
                tag,
                renew_within: Duration::from_secs(29 * 60),
            },
        ]
    );
    assert_eq!(IDLE_RENEW_AFTER, Duration::from_secs(29 * 60));
    // Nothing but DONE may be written now.
    assert!(matches!(c.noop(), Err(ClientError::State(_))));
    assert!(matches!(c.respond(b""), Err(ClientError::State(_))));
    assert!(matches!(c.cancel(), Err(ClientError::State(_))));
    assert_eq!(sent(&mut c), "");
    let events = feed(&mut c, "* 4 EXISTS\r\n");
    assert_eq!(data_of(&events), [&Data::Exists(4)]);
    assert_eq!(c.mailbox().unwrap().exists, 4);

    c.done().unwrap();
    assert_eq!(sent(&mut c), "DONE\r\n");
    assert!(matches!(c.done(), Err(ClientError::State(_))));
    assert!(matches!(c.noop(), Err(ClientError::State(_))));
    let events = feed(&mut c, "A2 OK IDLE terminated\r\n");
    assert_eq!(completed(&events), (CommandKind::Idle, Status::Ok));
    // Renewing is sending it again.
    c.idle().unwrap();
    assert_eq!(sent(&mut c), "A3 IDLE\r\n");
    feed(&mut c, "+ idling\r\n");
    assert!(matches!(
        fails(&mut c, "+ again\r\n"),
        ClientError::Protocol(_)
    ));
    assert!(c.done().is_err());

    // A rev2 server has it without naming it, and may refuse.
    let mut c = authenticated("IMAP4rev2");
    c.idle().unwrap();
    let events = feed(&mut c, "A1 NO not now\r\n");
    assert_eq!(completed(&events), (CommandKind::Idle, Status::No));
    assert!(c.done().is_err());
    c.noop().unwrap();
}

#[test]
fn namespace_is_sent_and_its_three_lists_typed() {
    let mut c = authenticated("IMAP4rev1");
    assert!(matches!(c.namespace(), Err(ClientError::State(_))));
    assert_eq!(sent(&mut c), "");

    let mut c = authenticated("IMAP4rev1 NAMESPACE");
    c.namespace().unwrap();
    assert_eq!(sent(&mut c), "A1 NAMESPACE\r\n");
    assert!(matches!(c.namespace(), Err(ClientError::State(_))));
    // RFC 2342 section 5, examples 5.4 and 5.6 together.
    let events = feed(
        &mut c,
        "* NAMESPACE ((\"\" \"/\")(\"#mh/\" \"/\" \"X-PARAM\" (\"FLAG1\" \"FLAG2\"))) \
         NIL ((\"#news.\" \".\")(\"#flat\" NIL))\r\n\
         A1 OK NAMESPACE command completed\r\n",
    );
    let space = |prefix: &str, delimiter: Option<u8>| Namespace {
        prefix: prefix.into(),
        delimiter,
        extensions: Vec::new(),
    };
    let mut mh = space("#mh/", Some(b'/'));
    mh.extensions = vec![(
        b"X-PARAM".to_vec(),
        vec![b"FLAG1".to_vec(), b"FLAG2".to_vec()],
    )];
    assert_eq!(
        reply_of(&events),
        &Reply::Namespace(Namespaces {
            personal: vec![space("", Some(b'/')), mh],
            other_users: Vec::new(),
            shared: vec![space("#news.", Some(b'.')), space("#flat", None)],
        })
    );
    // One nobody asked for is reported as it comes.
    let events = feed(&mut c, "* NAMESPACE NIL NIL NIL\r\n");
    assert_eq!(data_of(&events), [&Data::Namespace(Namespaces::default())]);

    for bad in [
        "* NAMESPACE NIL NIL\r\n",
        "* NAMESPACE () NIL NIL\r\n",
        "* NAMESPACE ((\"\")) NIL NIL\r\n",
        "* NAMESPACE ((INBOX \"/\")) NIL NIL\r\n",
        "* NAMESPACE ((\"\" \"//\")) NIL NIL\r\n",
        "* NAMESPACE ((\"\" \"/\" \"X\")) NIL NIL\r\n",
        "* NAMESPACE ((\"\" \"/\" \"X\" \"y\")) NIL NIL\r\n",
        "* NAMESPACE NIL NIL NIL NIL\r\n",
    ] {
        let mut c = authenticated("IMAP4rev2");
        c.namespace().unwrap();
        assert!(
            matches!(fails(&mut c, bad), ClientError::Wire(_)),
            "{bad:?}"
        );
    }
}

#[test]
fn uid_expunge_needs_uidplus_or_rev2() {
    let mut c = selected_with("IMAP4rev1", 9);
    assert!(matches!(
        c.uid_expunge("3000:3002"),
        Err(ClientError::State(_))
    ));
    assert_eq!(sent(&mut c), "");

    for caps in ["IMAP4rev1 UIDPLUS", "IMAP4rev2"] {
        let mut c = selected_with(caps, 9);
        c.uid_expunge("3000:3002,3010").unwrap();
        assert_eq!(sent(&mut c), "A2 UID EXPUNGE 3000:3002,3010\r\n", "{caps}");
        // RFC 9051 section 5.5: it renumbers, so sequence numbers wait.
        assert!(matches!(
            c.fetch("1", &[FetchAttribute::Flags]),
            Err(ClientError::State(_))
        ));
        let events = feed(&mut c, "* 3 EXPUNGE\r\n* 3 EXPUNGE\r\nA2 OK done\r\n");
        assert_eq!(completed(&events), (CommandKind::UidExpunge, Status::Ok));
        assert_eq!(c.mailbox().unwrap().exists, 7);
        assert!(matches!(
            c.uid_expunge("0"),
            Err(ClientError::Command(CommandError::BadToken))
        ));
        assert!(c.uid_expunge("1\r\nA9 DELETE x").is_err());
        assert_eq!(sent(&mut c), "");
    }
    // It belongs to the selected state.
    let mut c = authenticated("IMAP4rev2");
    assert!(matches!(c.uid_expunge("1"), Err(ClientError::State(_))));
}

#[test]
fn move_is_sent_when_advertised_and_its_responses_are_reported() {
    let mut c = selected_with("IMAP4rev1 UIDPLUS", 30);
    assert!(matches!(
        c.uid_move("42:69", "foo"),
        Err(ClientError::State(_))
    ));
    assert!(matches!(
        c.move_messages("1", "foo"),
        Err(ClientError::State(_))
    ));
    assert_eq!(sent(&mut c), "");

    let mut c = selected_with("IMAP4rev1 MOVE", 30);
    c.uid_move("42:69", "foo").unwrap();
    assert_eq!(sent(&mut c), "A2 UID MOVE 42:69 foo\r\n");
    assert!(matches!(
        c.move_messages("1", "foo"),
        Err(ClientError::State(_))
    ));
    // RFC 6851 section 3.3.
    let events = feed(
        &mut c,
        "* OK [COPYUID 432432 42:69 1202:1229] Moved\r\n* 22 EXPUNGE\r\nA2 OK Done\r\n",
    );
    let data = data_of(&events);
    assert!(matches!(
        data[0],
        Data::Status(line) if line.code == Some(Code::CopyUid {
            validity: 432_432,
            source: "42:69".into(),
            destination: "1202:1229".into(),
        })
    ));
    assert_eq!(data[1], &Data::Expunge(22));
    assert_eq!(completed(&events), (CommandKind::UidMove, Status::Ok));
    assert_eq!(c.mailbox().unwrap().exists, 29);

    c.move_messages("1:3", "Sent Mail").unwrap();
    assert_eq!(sent(&mut c), "A3 MOVE 1:3 \"Sent Mail\"\r\n");
    let events = feed(&mut c, "A3 NO [TRYCREATE] no such mailbox\r\n");
    assert_eq!(completed(&events), (CommandKind::Move, Status::No));
    assert!(c.move_messages("1", "a\r\nb").is_err());
    assert_eq!(sent(&mut c), "");

    let mut c = selected_with("IMAP4rev2", 3);
    c.move_messages("1", "Trash").unwrap();
    assert_eq!(sent(&mut c), "A2 MOVE 1 Trash\r\n");
}

fn condstore_options() -> SelectOptions {
    SelectOptions {
        condstore: true,
        qresync: None,
    }
}

#[test]
fn condstore_reports_mod_sequences_and_writes_its_modifiers() {
    nothing_of_condstore_is_sent_without_it();
    let mut c = condstore_fetch_and_store();
    condstore_status_expunge_and_nomodseq(&mut c);
}

fn nothing_of_condstore_is_sent_without_it() {
    // Without the extension nothing that needs it is written.
    let mut c = selected_with("IMAP4rev2", 3);
    let refused = [
        c.select_with("INBOX", &condstore_options()),
        c.fetch("1", &[FetchAttribute::ModSeq]),
        c.fetch_changed_since("1", &[FetchAttribute::Flags], 1),
        c.store_unchanged_since("1", 1, StoreAction::Add, false, &["\\Seen"]),
        c.search(&[SearchKey::Not(Box::new(SearchKey::ModSeq(1)))]),
        c.status("x", &[StatusItem::HighestModSeq]),
    ];
    for r in refused {
        assert!(matches!(r, Err(ClientError::State(_))), "{r:?}");
    }
    assert_eq!(sent(&mut c), "");
    assert_eq!(c.state(), State::Selected);
}

/// A session that selected with `CONDSTORE`, after its modifiers were used.
fn condstore_fetch_and_store() -> Client {
    let mut c = authenticated("IMAP4rev1 CONDSTORE");
    c.select_with("INBOX", &condstore_options()).unwrap();
    assert_eq!(sent(&mut c), "A1 SELECT INBOX (CONDSTORE)\r\n");
    feed(
        &mut c,
        "* 172 EXISTS\r\n* OK [HIGHESTMODSEQ 715194045007] Ok\r\nA1 OK done\r\n",
    );
    assert_eq!(c.mailbox().unwrap().highest_mod_seq, Some(715_194_045_007));

    c.fetch("1:3", &[FetchAttribute::ModSeq]).unwrap();
    assert_eq!(sent(&mut c), "A2 FETCH 1:3 (MODSEQ)\r\n");
    let events = feed(&mut c, "* 1 FETCH (MODSEQ (624140003))\r\nA2 OK done\r\n");
    let Data::Fetch { items, .. } = data_of(&events)[0] else {
        panic!("{events:?}");
    };
    assert_eq!(items[0].data(), Ok(MessageData::ModSeq(624_140_003)));

    c.uid_fetch_changed_since("1:*", &[FetchAttribute::Flags], 12345)
        .unwrap();
    assert_eq!(
        sent(&mut c),
        "A3 UID FETCH 1:* (FLAGS) (CHANGEDSINCE 12345)\r\n"
    );
    feed(&mut c, "A3 OK done\r\n");
    c.fetch_changed_since("2", &[FetchAttribute::Uid], 7)
        .unwrap();
    assert_eq!(sent(&mut c), "A4 FETCH 2 (UID) (CHANGEDSINCE 7)\r\n");
    feed(&mut c, "A4 OK done\r\n");

    // RFC 7162 section 3.1.3, examples 6 and 7.
    c.store_unchanged_since("7,5,9", 320_162_338, StoreAction::Add, true, &["\\Deleted"])
        .unwrap();
    assert_eq!(
        sent(&mut c),
        "A5 STORE 7,5,9 (UNCHANGEDSINCE 320162338) +FLAGS.SILENT (\\Deleted)\r\n"
    );
    let events = feed(&mut c, "A5 OK [MODIFIED 7,9] Conditional STORE failed\r\n");
    assert!(matches!(
        &events[0],
        Event::Completed { line, .. } if line.code == Some(Code::Modified("7,9".into()))
    ));
    c.uid_store_unchanged_since("12", 0, StoreAction::Add, false, &["$MDNSent"])
        .unwrap();
    assert_eq!(
        sent(&mut c),
        "A6 UID STORE 12 (UNCHANGEDSINCE 0) +FLAGS ($MDNSent)\r\n"
    );
    feed(&mut c, "A6 OK done\r\n");

    c.search(&[SearchKey::ModSeq(620_162_338)]).unwrap();
    assert_eq!(sent(&mut c), "A7 SEARCH MODSEQ 620162338\r\n");
    let events = feed(
        &mut c,
        "* SEARCH 2 5 6 (MODSEQ 917162500)\r\nA7 OK done\r\n",
    );
    let Reply::Search(found) = reply_of(&events) else {
        panic!("{events:?}");
    };
    assert_eq!((found.ids().count(), found.modseq), (3, Some(917_162_500)));
    // Section 3.1.10, example 19.
    c.search(&[SearchKey::ModSeq(1234)]).unwrap();
    sent(&mut c);
    let events = feed(
        &mut c,
        "* ESEARCH (TAG \"A8\") ALL 1:3,5 MODSEQ 1236\r\nA8 OK done\r\n",
    );
    let Reply::Search(found) = reply_of(&events) else {
        panic!("{events:?}");
    };
    assert_eq!((found.ids().count(), found.modseq), (4, Some(1236)));

    c
}

fn condstore_status_expunge_and_nomodseq(c: &mut Client) {
    c.status("blurdybloop", &[StatusItem::HighestModSeq])
        .unwrap();
    assert_eq!(sent(c), "A9 STATUS blurdybloop (HIGHESTMODSEQ)\r\n");
    let events = feed(
        c,
        "* STATUS blurdybloop (HIGHESTMODSEQ 7011231777)\r\nA9 OK done\r\n",
    );
    assert!(matches!(
        reply_of(&events),
        Reply::Status(s) if s.highest_mod_seq == Some(7_011_231_777)
    ));

    // Section 3.2.7: an expunge reports the new value in its completion.
    c.expunge().unwrap();
    sent(c);
    feed(c, "A10 OK [HIGHESTMODSEQ 20010715194045319] expunged\r\n");
    assert_eq!(
        c.mailbox().unwrap().highest_mod_seq,
        Some(20_010_715_194_045_319)
    );

    // Values outside 63 bits are not written.
    assert!(
        c.fetch_changed_since("1", &[FetchAttribute::Uid], 0)
            .is_err()
    );
    assert!(
        c.fetch_changed_since("1", &[FetchAttribute::Uid], 1 << 63)
            .is_err()
    );
    assert!(
        c.store_unchanged_since("1", u64::MAX, StoreAction::Add, false, &[])
            .is_err()
    );
    assert!(c.search(&[SearchKey::ModSeq(u64::MAX)]).is_err());
    assert_eq!(sent(c), "");

    // A mailbox without mod-sequences gets none of it (section 3.1.2.2).
    c.select_with("other", &condstore_options()).unwrap();
    sent(c);
    feed(
        c,
        "* OK [CLOSED] x\r\n* OK [NOMODSEQ] Sorry\r\nA11 OK done\r\n",
    );
    let mailbox = c.mailbox().unwrap();
    assert_eq!((mailbox.highest_mod_seq, mailbox.no_mod_seq), (None, true));
    assert!(matches!(
        c.fetch("1", &[FetchAttribute::ModSeq]),
        Err(ClientError::State(_))
    ));
    assert!(matches!(
        c.store_unchanged_since("1", 1, StoreAction::Add, false, &[]),
        Err(ClientError::State(_))
    ));
    assert_eq!(sent(c), "");
}

fn last_seen() -> SelectOptions {
    SelectOptions {
        condstore: false,
        qresync: Some(Qresync {
            uid_validity: 67_890_007,
            mod_seq: 90_060_115_194_045_000,
            known_uids: Some("41:211,214:541".into()),
            sequence_match: None,
        }),
    }
}

#[test]
fn qresync_resynchronizes_with_vanished_after_enable() {
    let c = nothing_of_qresync_is_sent_before_enable();
    let mut c = resynchronize(c);
    qresync_parameters_are_held_to_the_grammar(&mut c);
    vanished_is_believed_only_as_the_grammar_has_it();
}

/// The session that may now enable it.
fn nothing_of_qresync_is_sent_before_enable() -> Client {
    let known = last_seen();
    // Not before ENABLE has been confirmed.
    let mut c = authenticated("IMAP4rev1 ENABLE CONDSTORE QRESYNC");
    assert!(matches!(
        c.select_with("INBOX", &known),
        Err(ClientError::State(_))
    ));
    assert_eq!(sent(&mut c), "");
    let mut bare = authenticated("IMAP4rev1 ENABLE CONDSTORE");
    assert!(matches!(bare.enable_qresync(), Err(ClientError::State(_))));
    assert_eq!(sent(&mut bare), "");

    // An ENABLED that does not name it turns nothing on.
    let mut deaf = authenticated("IMAP4rev1 ENABLE QRESYNC");
    deaf.enable_qresync().unwrap().unwrap();
    feed(&mut deaf, "* ENABLED\r\nA1 OK done\r\n");
    assert!(matches!(
        deaf.select_with("INBOX", &known),
        Err(ClientError::State(_))
    ));
    c
}

fn resynchronize(mut c: Client) -> Client {
    let known = last_seen();
    let tag = c.enable_qresync().unwrap().unwrap();
    assert_eq!(sent(&mut c), format!("{tag} ENABLE QRESYNC\r\n"));
    feed(&mut c, "* ENABLED QRESYNC\r\nA1 OK done\r\n");
    assert_eq!(c.enable_qresync(), Ok(None));
    assert!(!c.is_rev2());

    c.select_with("INBOX", &known).unwrap();
    assert_eq!(
        sent(&mut c),
        "A2 SELECT INBOX (QRESYNC (67890007 90060115194045000 41:211,214:541))\r\n"
    );
    // RFC 7162 section 3.2.5.1.
    let events = feed(
        &mut c,
        "* 100 EXISTS\r\n\
         * OK [UIDVALIDITY 67890007] x\r\n\
         * OK [HIGHESTMODSEQ 90060115205545359] x\r\n\
         * VANISHED (EARLIER) 41,43:116,118,120:211,214:540\r\n\
         * 49 FETCH (UID 117 FLAGS (\\Seen \\Answered) MODSEQ (90060115194045001))\r\n\
         A2 OK [READ-WRITE] mailbox selected\r\n",
    );
    let data = data_of(&events);
    assert!(data.contains(&&Data::Vanished {
        earlier: true,
        uids: vec![(41, 41), (43, 116), (118, 118), (120, 211), (214, 540)],
    }));
    assert!(matches!(
        data.last(),
        Some(Data::Fetch { sequence: 49, .. })
    ));
    // What vanished earlier was never counted.
    assert_eq!(c.mailbox().unwrap().exists, 100);

    // Without EARLIER each UID takes one from the count (section 3.2.10.2).
    c.uid_expunge("505:510").unwrap_err();
    c.expunge().unwrap();
    sent(&mut c);
    let events = feed(
        &mut c,
        "* VANISHED 505,507:508,625\r\nA3 OK [HIGHESTMODSEQ 90060115205545360] done\r\n",
    );
    assert!(matches!(
        data_of(&events)[0],
        Data::Vanished { earlier: false, uids } if uids.len() == 3
    ));
    assert_eq!(c.mailbox().unwrap().exists, 96);
    // A set of billions cannot take the count below zero.
    c.noop().unwrap();
    sent(&mut c);
    feed(
        &mut c,
        "* VANISHED 1:4294967295,1:4294967295\r\nA4 OK done\r\n",
    );
    assert_eq!(c.mailbox().unwrap().exists, 0);

    c.uid_fetch_vanished("300:500", &[FetchAttribute::Flags], 12345)
        .unwrap();
    assert_eq!(
        sent(&mut c),
        "A5 UID FETCH 300:500 (FLAGS) (CHANGEDSINCE 12345 VANISHED)\r\n"
    );
    feed(&mut c, "A5 OK done\r\n");
    c
}

fn qresync_parameters_are_held_to_the_grammar(c: &mut Client) {
    // The optional parts, and what the grammar does not allow in them.
    let mut options = SelectOptions {
        condstore: true,
        qresync: Some(Qresync {
            uid_validity: 7,
            mod_seq: 9,
            known_uids: None,
            sequence_match: Some(("1,3".into(), "2,9".into())),
        }),
    };
    c.examine_with("a b", &options).unwrap();
    assert_eq!(
        sent(c),
        "A6 EXAMINE \"a b\" (CONDSTORE QRESYNC (7 9 (1,3 2,9)))\r\n"
    );
    feed(c, "A6 NO gone\r\n");
    for bad in ["1:*", "$", "0", "", "1 2", "1)\r\nA9 DELETE x"] {
        options.qresync.as_mut().unwrap().known_uids = Some(bad.into());
        assert!(
            matches!(
                c.select_with("x", &options),
                Err(ClientError::Command(CommandError::BadToken))
            ),
            "{bad:?}"
        );
    }
    let zero = |uid_validity, mod_seq| SelectOptions {
        condstore: false,
        qresync: Some(Qresync {
            uid_validity,
            mod_seq,
            ..Qresync::default()
        }),
    };
    assert!(c.select_with("x", &zero(0, 1)).is_err());
    assert!(c.select_with("x", &zero(1, 0)).is_err());
    assert_eq!(sent(c), "");
}

fn vanished_is_believed_only_as_the_grammar_has_it() {
    // A server that was not asked does not get to remove messages this way.
    let mut c = selected_with("IMAP4rev2", 5);
    let events = feed(&mut c, "* VANISHED 1:3\r\n");
    assert_eq!(events, []);
    assert_eq!(c.mailbox().unwrap().exists, 5);

    for bad in [
        "* VANISHED\r\n",
        "* VANISHED (LATER) 1\r\n",
        "* VANISHED 1:*\r\n",
        "* VANISHED 0\r\n",
        "* VANISHED 1,,2\r\n",
        "* VANISHED (EARLIER)\r\n",
        "* VANISHED 1 2\r\n",
    ] {
        let mut c = selected_with("IMAP4rev2", 5);
        assert!(
            matches!(fails(&mut c, bad), ClientError::Wire(_)),
            "{bad:?}"
        );
    }
}

#[test]
fn id_sends_and_reads_field_lists_within_the_limits() {
    let mut c = authenticated("IMAP4rev2");
    assert!(matches!(c.id(&[]), Err(ClientError::State(_))));
    assert_eq!(sent(&mut c), "");

    // RFC 2971 section 3.1: valid in any state, strings only, NIL for a value or for the whole list.
    let mut c = tls("IMAP4rev1 ID");
    c.id(&[
        ("name", Some("sodr")),
        ("version", Some("19.34")),
        ("os", None),
    ])
    .unwrap();
    assert_eq!(
        sent(&mut c),
        "A1 ID (\"name\" \"sodr\" \"version\" \"19.34\" \"os\" NIL)\r\n"
    );
    assert!(matches!(c.id(&[]), Err(ClientError::State(_))));
    // Before authentication the answer to our own ID is still taken.
    let events = feed(
        &mut c,
        "* ID (\"name\" \"Cyrus\" \"support-url\" NIL \"os\" {5}\r\nsunos)\r\nA1 OK done\r\n",
    );
    assert_eq!(
        reply_of(&events),
        &Reply::Id(vec![
            (b"name".to_vec(), Some(b"Cyrus".to_vec())),
            (b"support-url".to_vec(), None),
            (b"os".to_vec(), Some(b"sunos".to_vec())),
        ])
    );
    // Unasked, before authentication, it is not.
    assert_eq!(feed(&mut c, "* ID NIL\r\n"), []);
    c.id(&[]).unwrap();
    assert_eq!(sent(&mut c), "A2 ID NIL\r\n");
    let events = feed(&mut c, "* ID NIL\r\nA2 OK done\r\n");
    assert_eq!(reply_of(&events), &Reply::Id(Vec::new()));

    // The limits of section 3.3 on what is written.
    let names: Vec<String> = (0..31).map(|i| format!("f{i}")).collect();
    let many: Vec<_> = names.iter().map(|n| (n.as_str(), None)).collect();
    let long_name = "n".repeat(31);
    let long_value = "v".repeat(1025);
    for bad in [
        &many[..],
        &[(long_name.as_str(), None)],
        &[("name", Some(long_value.as_str()))],
        &[("name", None), ("NAME", None)],
        &[("name", Some("a\r\nA9 DELETE x"))],
    ] {
        assert!(matches!(c.id(bad), Err(ClientError::Command(_))), "{bad:?}");
    }
    assert_eq!(sent(&mut c), "");
    let value = "v".repeat(1024);
    let mut most: Vec<_> = many[..29].to_vec();
    most.push((&long_name[..30], Some(&value)));
    c.id(&most).unwrap();
    assert!(sent(&mut c).contains(&value));
    feed(&mut c, "A3 OK done\r\n");

    // And on what is read: a list that breaks them is not believed, and the session goes on.
    let pairs = |n: usize| {
        (0..n)
            .map(|i| format!("\"f{i}\" NIL"))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut c = authenticated("IMAP4rev1 ID");
    for list in [
        format!("({})", pairs(31)),
        format!("(\"{long_name}\" NIL)"),
        format!("(\"name\" \"{long_value}\")"),
        "(\"name\" NIL \"Name\" NIL)".into(),
        "(\"name\")".into(),
        "(name \"x\")".into(),
        "(\"name\" x)".into(),
        "(\"name\" (\"x\"))".into(),
        "NIL NIL".into(),
    ] {
        c.id(&[]).unwrap();
        sent(&mut c);
        let tag = c.noop().unwrap();
        sent(&mut c);
        let events = feed(&mut c, &format!("* ID {list}\r\n"));
        assert!(
            matches!(data_of(&events)[0], Data::Other { name, .. } if name == "ID"),
            "{list}: {events:?}"
        );
        let id = Tag::to_string(&tag);
        let before = format!("A{}", id[1..].parse::<u32>().unwrap() - 1);
        let events = feed(&mut c, &format!("{before} OK done\r\n{id} OK done\r\n"));
        assert!(matches!(
            &events[0],
            Event::Completed {
                reply: Reply::None,
                ..
            }
        ));
    }
}

#[test]
fn extended_list_options_are_written_only_when_advertised() {
    let patterns = |names: &'static [&'static str]| -> Vec<MailboxName<'static>> {
        names.iter().map(|&n| n.into()).collect()
    };
    let both = patterns(&["INBOX", "Sent*"]);
    let all = patterns(&["*"]);

    let mut c = authenticated("IMAP4rev1");
    for r in [
        c.list_extended("", &all, &[ListSelect::Subscribed], &[]),
        c.list_extended("", &all, &[], &[ListReturn::Children]),
        c.list_extended("", &both, &[], &[]),
    ] {
        assert!(matches!(r, Err(ClientError::State(_))), "{r:?}");
    }
    assert_eq!(sent(&mut c), "");
    // Without options it is the LIST every server has.
    c.list_extended("", &all, &[], &[]).unwrap();
    assert_eq!(sent(&mut c), "A1 LIST \"\" \"*\"\r\n");
    feed(&mut c, "A1 OK done\r\n");

    // IMAP4rev2 has the options, not several patterns, and not SPECIAL-USE.
    let mut c = authenticated("IMAP4rev2");
    assert!(c.list_extended("", &both, &[], &[]).is_err());
    assert!(
        c.list_extended("", &all, &[ListSelect::SpecialUse], &[])
            .is_err()
    );
    assert!(
        c.list_extended("", &all, &[], &[ListReturn::SpecialUse])
            .is_err()
    );
    assert_eq!(sent(&mut c), "");
    c.list_extended("", &all, &[ListSelect::Remote], &[])
        .unwrap();
    assert_eq!(sent(&mut c), "A1 LIST (REMOTE) \"\" \"*\"\r\n");

    let mut c = authenticated("IMAP4rev1 LIST-EXTENDED SPECIAL-USE");
    for (select, pats) in [
        (&[ListSelect::RecursiveMatch][..], &all),
        (&[ListSelect::Remote, ListSelect::RecursiveMatch][..], &all),
        (&[][..], &Vec::new()),
    ] {
        assert!(matches!(
            c.list_extended("", pats, select, &[]),
            Err(ClientError::Command(CommandError::BadToken))
        ));
    }
    let injected: Vec<MailboxName> = vec!["a".into(), "b)\r\nA9 DELETE x".into()];
    assert!(c.list_extended("", &injected, &[], &[]).is_err());
    assert_eq!(sent(&mut c), "");
    c.list_extended(
        "",
        &both,
        &[
            ListSelect::Subscribed,
            ListSelect::RecursiveMatch,
            ListSelect::Subscribed,
        ],
        &[ListReturn::Children, ListReturn::SpecialUse],
    )
    .unwrap();
    assert_eq!(
        sent(&mut c),
        "A1 LIST (SUBSCRIBED RECURSIVEMATCH) \"\" (INBOX \"Sent*\") RETURN (CHILDREN SPECIAL-USE)\r\n"
    );
    let events = feed(
        &mut c,
        "* LIST (\\Subscribed) \"/\" foo2 ((\"CHILDINFO\" (\"SUBSCRIBED\")))\r\nA1 OK done\r\n",
    );
    let Reply::List(found) = reply_of(&events) else {
        panic!("{events:?}");
    };
    assert!(found[0].extended.is_some());
}

#[test]
fn special_use_attributes_are_recognised_on_list() {
    let mut c = authenticated("IMAP4rev1");
    c.list("", "*").unwrap();
    // No capability is needed for them to arrive on a plain LIST (RFC 6154 section 2).
    let events = feed(
        &mut c,
        "* LIST (\\Marked \\HasNoChildren) \"/\" Inbox\r\n\
         * LIST (\\HasNoChildren \\Drafts) \"/\" Drafts\r\n\
         * LIST (\\all \\ARCHIVE \\Flagged) \"/\" Everything\r\n\
         * LIST (\\Junk \\Sent \\Trash \\Sentinel) \"/\" Bin\r\n\
         A1 OK done\r\n",
    );
    let Reply::List(found) = reply_of(&events) else {
        panic!("{events:?}");
    };
    let uses: Vec<Vec<SpecialUse>> = found.iter().map(|m| m.special_uses().collect()).collect();
    assert_eq!(
        uses,
        [
            vec![],
            vec![SpecialUse::Drafts],
            vec![SpecialUse::All, SpecialUse::Archive, SpecialUse::Flagged],
            vec![SpecialUse::Junk, SpecialUse::Sent, SpecialUse::Trash],
        ]
    );
}

#[test]
fn after_compress_the_driver_compresses_and_no_command_crosses() {
    let mut c = authenticated("IMAP4rev1");
    assert!(matches!(c.compress(), Err(ClientError::State(_))));
    assert_eq!(sent(&mut c), "");

    let mut c = authenticated("IMAP4rev1 COMPRESS=DEFLATE IDLE");
    assert!(matches!(
        c.compression_started(),
        Err(ClientError::State(_))
    ));
    c.compress().unwrap();
    assert_eq!(sent(&mut c), "A1 COMPRESS DEFLATE\r\n");
    // RFC 4978 section 3: nothing until the result is known.
    assert!(matches!(c.noop(), Err(ClientError::State(_))));
    assert_eq!(sent(&mut c), "");
    // Refused: nothing changes.
    let events = feed(
        &mut c,
        "A1 NO [COMPRESSIONACTIVE] DEFLATE active via TLS\r\n",
    );
    assert_eq!(completed(&events), (CommandKind::Compress, Status::No));
    c.noop().unwrap();
    assert!(matches!(c.compress(), Err(ClientError::State(_))));
    assert_eq!(sent(&mut c), "A2 NOOP\r\n");
    feed(&mut c, "A2 OK done\r\n");

    c.compress().unwrap();
    sent(&mut c);
    // Whatever follows the reply is compressed already, and is handed back unread.
    c.receive(b"A3 OK DEFLATE active\r\n\x2b\x00\r\n\xff")
        .unwrap();
    assert_eq!(
        c.poll(),
        Ok(Some(Event::Compress {
            received: b"\x2b\x00\r\n\xff".to_vec()
        }))
    );
    assert_eq!(c.poll(), Ok(None));
    // Until the driver has switched, nothing goes either way.
    for r in [c.noop(), c.idle(), c.logout(), c.compress()] {
        assert!(matches!(r, Err(ClientError::State(_))), "{r:?}");
    }
    assert!(matches!(
        c.receive(b"* 1 EXISTS\r\n"),
        Err(ClientError::State(_))
    ));
    assert_eq!(sent(&mut c), "");
    c.compression_started().unwrap();
    assert!(c.compression_started().is_err());
    c.noop().unwrap();
    assert_eq!(sent(&mut c), "A4 NOOP\r\n");
    let events = feed(&mut c, "A4 OK done\r\n");
    assert_eq!(completed(&events), (CommandKind::Noop, Status::Ok));
    assert!(matches!(c.compress(), Err(ClientError::State(_))));

    // TLS goes under the compression, so it cannot be added afterwards.
    let mut c = client(
        Transport::Cleartext,
        "* OK [CAPABILITY IMAP4rev1 STARTTLS COMPRESS=DEFLATE] x\r\n",
    );
    c.compress().unwrap();
    sent(&mut c);
    feed(&mut c, "A1 OK on\r\n");
    c.compression_started().unwrap();
    assert!(matches!(c.starttls(), Err(ClientError::State(_))));
    assert_eq!(sent(&mut c), "");

    // An answer to a command that has not left yet is not obeyed.
    let mut c = authenticated("IMAP4rev1 COMPRESS=DEFLATE");
    c.compress().unwrap();
    assert!(matches!(
        fails(&mut c, "A1 OK early\r\n"),
        ClientError::Protocol(_)
    ));
}

/// RFC 9051 section 2.2.1: a client sends a command whole, so a server cannot have carried out one whose rest is
/// still here. RFC 4959 section 3: without `SASL-IR` the credential waits for the empty challenge.
#[test]
fn an_ok_before_the_command_is_sent_whole_is_refused() {
    let early = |mut c: Client| {
        let e = fails(&mut c, "A1 OK done\r\n");
        assert!(matches!(e, ClientError::Protocol(_)), "{e:?}");
        assert_ne!(c.state(), State::Authenticated);
        assert_eq!(sent(&mut c), "");
    };
    // A literal that was announced and not asked for.
    let mut c = tls("IMAP4rev1");
    c.login(b"user", "p\u{e4}ss".as_bytes()).unwrap();
    assert_eq!(sent(&mut c), "A1 LOGIN user {5}\r\n");
    early(c);
    // An initial response held back, by a mechanism and by hand.
    let mut c = tls("IMAP4rev1 AUTH=PLAIN");
    c.authenticate_sasl(PlainClient::new("", "user", "pencil").unwrap())
        .unwrap();
    assert_eq!(sent(&mut c), "A1 AUTHENTICATE PLAIN\r\n");
    early(c);
    let mut c = tls("IMAP4rev1 AUTH=PLAIN");
    c.authenticate("PLAIN", Some(PLAIN)).unwrap();
    sent(&mut c);
    early(c);
    // A challenge the caller has not answered.
    let mut c = tls("IMAP4rev1");
    c.authenticate("PLAIN", None).unwrap();
    sent(&mut c);
    assert_eq!(feed(&mut c, "+ \r\n"), [Event::Challenge(Vec::new())]);
    early(c);
    // A refusal at any of these points is an ordinary completion.
    for status in ["NO", "BAD"] {
        let mut c = tls("IMAP4rev1 AUTH=PLAIN");
        c.authenticate_sasl(PlainClient::new("", "user", "pencil").unwrap())
            .unwrap();
        let events = feed(&mut c, &format!("A1 {status} no\r\n"));
        assert_eq!(completed(&events).0, CommandKind::Authenticate);
        assert_eq!(c.state(), State::NotAuthenticated);
    }
}
