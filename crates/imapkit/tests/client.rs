//! The client session against scripted transcripts, mostly the RFCs' examples.

use imapkit::{
    Client, ClientError, Code, CommandError, CommandKind, Data, Error, Event, Limits, State,
    Status, Transport,
};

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
        Some(Event::Completed { command, line }) => (*command, line.status),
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
    assert_eq!(c.select(b"INBOX"), Err(ClientError::State("SELECT")));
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
