//! The server end of a session, driven by octets in memory.

use imapkit::{
    Code, Data, Error, Limits, Oversize, Server, ServerConfig, ServerError, ServerEvent, State,
    Status, Transport, Value,
};

/// A server and its greeting.
fn server(transport: Transport, config: ServerConfig) -> (Server, String) {
    let mut server = Server::new(transport, config, Limits::default()).unwrap();
    let greeting = sent(&mut server);
    (server, greeting)
}

fn config(capabilities: &[&str]) -> ServerConfig {
    ServerConfig {
        capabilities: capabilities.iter().map(|&c| c.into()).collect(),
        ..ServerConfig::default()
    }
}

fn sent(server: &mut Server) -> String {
    String::from_utf8(server.take_output()).unwrap()
}

/// Deliver `client` and take every event it causes. Stops at a command, as a server does.
fn feed(server: &mut Server, client: &str) -> Vec<ServerEvent> {
    server.receive(client.as_bytes()).unwrap();
    events(server)
}

fn events(server: &mut Server) -> Vec<ServerEvent> {
    std::iter::from_fn(|| server.poll().unwrap()).collect()
}

/// The one command that `client` delivers.
fn command(server: &mut Server, client: &str) -> (String, usize) {
    match &feed(server, client)[..] {
        [ServerEvent::Command(c)] => (c.name.clone(), c.arguments.len()),
        other => panic!("{client:?}: {other:?}"),
    }
}

fn ok(server: &mut Server) {
    server.complete(Status::Ok, None, "done").unwrap();
}

fn in_state(state: State) -> Server {
    let mut config = config(&["AUTH=PLAIN", "ID"]);
    config.allow_cleartext_auth = true;
    config.preauth = state != State::NotAuthenticated;
    let (mut server, _) = server(Transport::Cleartext, config);
    if state == State::Selected {
        command(&mut server, "s SELECT INBOX\r\n");
        ok(&mut server);
        sent(&mut server);
    }
    assert_eq!(server.state(), state);
    server
}

#[test]
fn each_command_is_accepted_only_in_its_states() {
    use State::{Authenticated as Auth, NotAuthenticated as Not, Selected as Sel};
    // RFC 9051 section 6: any state, not authenticated, authenticated or selected, and selected only.
    let logged_in: &[State] = &[Auth, Sel];
    let selected: &[State] = &[Sel];
    let table: &[(&str, &[State])] = &[
        ("NOOP", &[Not, Auth, Sel]),
        ("CAPABILITY", &[Not, Auth, Sel]),
        ("ID NIL", &[Not, Auth, Sel]),
        ("LOGIN a b", &[Not]),
        ("AUTHENTICATE PLAIN", &[Not]),
        ("ENABLE IMAP4rev2", &[Auth]),
        ("SELECT INBOX", logged_in),
        ("EXAMINE INBOX", logged_in),
        ("CREATE x", logged_in),
        ("DELETE x", logged_in),
        ("RENAME x y", logged_in),
        ("SUBSCRIBE x", logged_in),
        ("UNSUBSCRIBE x", logged_in),
        ("LIST \"\" *", logged_in),
        ("LSUB \"\" *", logged_in),
        ("NAMESPACE", logged_in),
        ("STATUS x (MESSAGES)", logged_in),
        ("APPEND x {1+}\r\na", logged_in),
        ("IDLE", logged_in),
        ("CLOSE", selected),
        ("UNSELECT", selected),
        ("EXPUNGE", selected),
        ("CHECK", selected),
        ("SEARCH ALL", selected),
        ("FETCH 1 FLAGS", selected),
        ("STORE 1 +FLAGS (\\Seen)", selected),
        ("COPY 1 x", selected),
        ("MOVE 1 x", selected),
        ("UID FETCH 1 FLAGS", selected),
        ("uid expunge 1", selected),
    ];
    for (line, states) in table {
        for state in [Not, Auth, Sel] {
            let mut server = in_state(state);
            let events = feed(&mut server, &format!("t {line}\r\n"));
            let answer = sent(&mut server);
            let at = format!("{line} in {state:?}: {events:?} {answer:?}");
            let refused = answer.contains("t BAD ");
            assert_eq!(refused, !states.contains(&state), "{at}");
            assert!(!refused || events.is_empty(), "{at}");
            assert!(
                refused || !events.is_empty() || answer.contains("t OK "),
                "{at}"
            );
        }
    }
    // STARTTLS belongs to the clear-text, not yet authenticated connection that offers it.
    for (transport, preauth, offered, accepted) in [
        (Transport::Cleartext, false, true, true),
        (Transport::Cleartext, false, false, false),
        (Transport::Cleartext, true, true, false),
        (Transport::Tls, false, true, false),
    ] {
        let config = ServerConfig {
            starttls: offered,
            preauth,
            ..ServerConfig::default()
        };
        let (mut server, _) = server(transport, config);
        let events = feed(&mut server, "t STARTTLS\r\n");
        assert_eq!(events == [ServerEvent::StartTls], accepted);
        assert_eq!(sent(&mut server).contains("t BAD "), !accepted);
    }
    // What is not a command, and arguments where none are taken.
    for bad in [
        "t XYZZY",
        "t ID NIL",
        "t NOOP now",
        "t CLOSE now",
        "t UID CLOSE",
        "t UID",
        "t AUTHENTICATE",
        "t LIST  x",
        "t LOGIN \"a b",
        "t",
        "",
        "+ NOOP",
        "(t) NOOP",
    ] {
        let mut server = in_state(Sel);
        if bad == "t ID NIL" {
            // ID is a command only where it was announced.
            server = {
                let preauth = ServerConfig {
                    preauth: true,
                    ..ServerConfig::default()
                };
                self::server(Transport::Tls, preauth).0
            };
        }
        assert_eq!(feed(&mut server, &format!("{bad}\r\n")), [], "{bad:?}");
        let answer = sent(&mut server);
        assert!(
            answer.starts_with("t BAD ") || answer.starts_with("* BAD "),
            "{bad:?}: {answer:?}"
        );
        // The session goes on.
        assert_eq!(command(&mut server, "u NOOP\r\n").0, "NOOP");
    }
}

#[test]
fn completions_move_the_state_and_one_command_is_taken_at_a_time() {
    let mut config = config(&["SASL-IR", "AUTH=PLAIN", "AUTH=SCRAM-SHA-256"]);
    config.starttls = true;
    let (mut server, greeting) = server(Transport::Tls, config);
    assert_eq!(
        greeting,
        "* OK [CAPABILITY IMAP4rev2 IMAP4rev1 IDLE ENABLE SASL-IR AUTH=PLAIN AUTH=SCRAM-SHA-256] ready\r\n"
    );
    assert_eq!(server.state(), State::NotAuthenticated);
    assert!(server.complete(Status::Ok, None, "x").is_err());

    // Two at once: the second waits for the first to be answered.
    assert_eq!(
        command(&mut server, "a LOGIN u p\r\nb SELECT INBOX\r\n").0,
        "LOGIN"
    );
    assert_eq!(events(&mut server), []);
    assert_eq!(sent(&mut server), "");
    server.complete(Status::No, None, "wrong").unwrap();
    assert_eq!(sent(&mut server), "a NO wrong\r\n");
    assert_eq!(server.state(), State::NotAuthenticated);
    assert_eq!(events(&mut server), []);
    assert_eq!(sent(&mut server), "b BAD not allowed in this state\r\n");

    command(&mut server, "c LOGIN u p\r\n");
    // A completion that cannot be written leaves the command open.
    assert!(matches!(
        server.complete(Status::Ok, None, "a\r\nb"),
        Err(ServerError::Response(_))
    ));
    assert!(server.complete(Status::Bye, None, "x").is_err());
    assert_eq!(sent(&mut server), "");
    ok(&mut server);
    assert_eq!(server.state(), State::Authenticated);
    sent(&mut server);

    command(&mut server, "d SELECT INBOX\r\n");
    server.send(&Data::Exists(3)).unwrap();
    server
        .complete(Status::Ok, Some(Code::ReadWrite), "selected")
        .unwrap();
    assert_eq!(
        sent(&mut server),
        "* 3 EXISTS\r\nd OK [READ-WRITE] selected\r\n"
    );
    assert_eq!(server.state(), State::Selected);
    // A second SELECT closes the first mailbox, whether or not it succeeds.
    command(&mut server, "e SELECT other\r\n");
    assert_eq!(
        sent(&mut server),
        "* OK [CLOSED] previous mailbox closed\r\n"
    );
    server
        .complete(Status::No, None, "no such mailbox")
        .unwrap();
    assert_eq!(server.state(), State::Authenticated);
    command(&mut server, "f EXAMINE INBOX\r\n");
    ok(&mut server);
    assert_eq!(server.state(), State::Selected);
    for leave in ["g CLOSE\r\n", "i UNSELECT\r\n"] {
        command(&mut server, leave);
        ok(&mut server);
        assert_eq!(server.state(), State::Authenticated);
        command(&mut server, "h SELECT INBOX\r\n");
        ok(&mut server);
    }
    sent(&mut server);

    assert_eq!(feed(&mut server, "z LOGOUT\r\n"), [ServerEvent::Logout]);
    assert_eq!(
        sent(&mut server),
        "* BYE logging out\r\nz OK LOGOUT completed\r\n"
    );
    assert_eq!(server.state(), State::Logout);
    assert_eq!(server.receive(b"y NOOP\r\n"), Err(ServerError::Closed));
    assert_eq!(server.send(&Data::Exists(1)), Err(ServerError::Closed));
    assert_eq!(
        server.complete(Status::Ok, None, "x"),
        Err(ServerError::Closed)
    );
    assert_eq!(server.bye("x"), Err(ServerError::Closed));
}

#[test]
fn send_owned_writes_what_send_writes_and_keeps_its_rules() {
    let big = Data::Fetch {
        sequence: 1,
        items: vec![imapkit::FetchItem {
            name: b"BODY[]".to_vec(),
            value: Value::Literal {
                data: vec![b'x'; 5000],
                binary: false,
            },
        }],
    };
    let mut by_ref = in_state(State::Selected);
    command(&mut by_ref, "a NOOP\r\n");
    by_ref.send(&Data::Exists(2)).unwrap();
    by_ref.send(&big).unwrap();
    let mut owned = in_state(State::Selected);
    command(&mut owned, "a NOOP\r\n");
    owned.send_owned(Data::Exists(2)).unwrap();
    owned.send_owned(big.clone()).unwrap();
    assert_eq!(sent(&mut owned), sent(&mut by_ref));
    // The rules are the same: no EXPUNGE while a FETCH is answered, and none after the end.
    let mut server = in_state(State::Selected);
    command(&mut server, "a FETCH 1 FLAGS\r\n");
    assert!(matches!(
        server.send_owned(Data::Expunge(1)),
        Err(ServerError::State(_))
    ));
    server.bye("x").unwrap();
    assert_eq!(server.send_owned(big), Err(ServerError::Closed));
}

#[test]
fn expunge_is_sent_only_while_a_command_allows_it() {
    let mut server = in_state(State::Selected);
    let expunge = Data::Expunge(1);
    let vanished = |earlier| Data::Vanished {
        earlier,
        uids: vec![(1, 2)],
    };
    // RFC 9051 section 7.5.1: not without a command in progress.
    assert!(matches!(server.send(&expunge), Err(ServerError::State(_))));
    assert!(matches!(
        server.send(&vanished(false)),
        Err(ServerError::State(_))
    ));
    for (line, allowed) in [
        ("a FETCH 1 FLAGS", false),
        ("a STORE 1 +FLAGS (\\Seen)", false),
        ("a SEARCH ALL", false),
        ("a UID FETCH 1 FLAGS", true),
        ("a NOOP", true),
    ] {
        command(&mut server, &format!("{line}\r\n"));
        assert_eq!(server.send(&expunge).is_ok(), allowed, "{line}");
        assert_eq!(server.send(&vanished(false)).is_ok(), allowed, "{line}");
        server.send(&vanished(true)).unwrap();
        ok(&mut server);
    }
    assert_eq!(feed(&mut server, "b IDLE\r\n"), [ServerEvent::Idle]);
    sent(&mut server);
    server.send(&expunge).unwrap();
    assert_eq!(feed(&mut server, "done\r\n"), [ServerEvent::IdleDone]);
    assert_eq!(sent(&mut server), "* 1 EXPUNGE\r\nb OK IDLE terminated\r\n");
    assert_eq!(feed(&mut server, "c IDLE\r\n"), [ServerEvent::Idle]);
    sent(&mut server);
    assert_eq!(feed(&mut server, "d NOOP\r\n"), [ServerEvent::IdleDone]);
    assert_eq!(sent(&mut server), "c BAD expected DONE\r\n");
    for status in [Status::Bye, Status::PreAuth] {
        let line = imapkit::StatusLine {
            status,
            code: None,
            text: "x".into(),
        };
        assert!(server.send(&Data::Status(line)).is_err());
    }
}

#[test]
fn authenticate_exchanges_challenges_and_shows_no_secret() {
    let (mut server, _) = server(Transport::Tls, config(&["AUTH=PLAIN"]));
    let (name, arguments) = command(&mut server, "a AUTHENTICATE PLAIN\r\n");
    assert_eq!((name.as_str(), arguments), ("AUTHENTICATE", 1));
    server.challenge(b"").unwrap();
    assert_eq!(sent(&mut server), "+ \r\n");
    assert!(server.challenge(b"again").is_err());
    assert!(server.complete(Status::Ok, None, "early").is_err());
    // Not read as a command, whatever it looks like.
    let events = feed(&mut server, "AHVzZXIAc2VjcmV0\r\n");
    let [ServerEvent::AuthResponse(data)] = &events[..] else {
        panic!("{events:?}");
    };
    assert_eq!(data.as_bytes(), b"\0user\0secret");
    let shown = format!("{events:?} {server:?}");
    assert!(
        !shown.contains("secret") && !shown.contains("AHVz"),
        "{shown}"
    );
    ok(&mut server);
    assert_eq!(server.state(), State::Authenticated);
    assert_eq!(sent(&mut server), "a OK done\r\n");

    for (answer, text) in [
        ("*", "AUTHENTICATE cancelled"),
        ("{3}", "not base64"),
        ("abc", "not base64"),
    ] {
        let (mut server, _) = self::server(Transport::Tls, config(&["AUTH=PLAIN"]));
        command(&mut server, "a AUTHENTICATE PLAIN\r\n");
        server.challenge(b"x").unwrap();
        assert_eq!(sent(&mut server), "+ eA==\r\n");
        let events = feed(&mut server, &format!("{answer}\r\n"));
        assert_eq!(events, [ServerEvent::AuthCancelled]);
        assert_eq!(sent(&mut server), format!("a BAD {text}\r\n"));
        assert!(server.complete(Status::Ok, None, "x").is_err());
        assert_eq!(server.state(), State::NotAuthenticated);
    }
    // A command other than AUTHENTICATE is not challenged.
    let mut server = in_state(State::NotAuthenticated);
    command(&mut server, "a LOGIN u p\r\n");
    assert!(server.challenge(b"x").is_err());
}

#[test]
fn passwords_are_not_taken_in_clear() {
    let mut config = config(&["AUTH=PLAIN", "AUTH=SCRAM-SHA-256", "auth=xoauth2"]);
    config.starttls = true;
    let (mut server, greeting) = server(Transport::Cleartext, config);
    assert_eq!(
        greeting,
        "* OK [CAPABILITY IMAP4rev2 IMAP4rev1 IDLE ENABLE AUTH=SCRAM-SHA-256 STARTTLS LOGINDISABLED] ready\r\n"
    );
    // Refused before the continuation request, so the password is never asked for.
    assert_eq!(feed(&mut server, "a LOGIN user {6}\r\n"), []);
    assert_eq!(
        sent(&mut server),
        "a NO [PRIVACYREQUIRED] TLS is required\r\n"
    );
    for line in [
        "b LOGIN user secret",
        "c AUTHENTICATE PLAIN AHVzZXIAc2VjcmV0",
        "d AUTHENTICATE xoauth2",
    ] {
        assert_eq!(feed(&mut server, &format!("{line}\r\n")), [], "{line}");
        let answer = sent(&mut server);
        assert!(answer.contains(" NO [PRIVACYREQUIRED] "), "{answer}");
        assert!(!answer.contains("secret"));
    }
    assert_eq!(feed(&mut server, "e AUTHENTICATE CRAM-MD5\r\n"), []);
    assert_eq!(sent(&mut server), "e NO unsupported mechanism\r\n");
    command(&mut server, "f AUTHENTICATE SCRAM-SHA-256\r\n");
}

#[test]
fn what_is_piped_behind_starttls_is_thrown_away() {
    let config = ServerConfig {
        starttls: true,
        ..ServerConfig::default()
    };
    let (mut server, _) = server(Transport::Cleartext, config.clone());
    // RFC 9051 section 6.2.1: a command slipped in behind STARTTLS must not run, neither now nor under TLS.
    let got = feed(
        &mut server,
        "a STARTTLS\r\nb LOGIN user secret\r\nc LOGOUT\r\nd NOOP",
    );
    assert_eq!(got, [ServerEvent::StartTls]);
    assert_eq!(sent(&mut server), "a OK begin TLS negotiation now\r\n");
    assert!(server.send(&Data::Exists(1)).is_err());
    server.tls_established().unwrap();
    assert!(server.tls_established().is_err());
    assert_eq!(events(&mut server), []);
    assert_eq!(sent(&mut server), "");
    // The partial line is gone too, and the capabilities are those of TLS.
    assert_eq!(feed(&mut server, "e CAPABILITY\r\n"), []);
    assert_eq!(
        sent(&mut server),
        "* CAPABILITY IMAP4rev2 IMAP4rev1 IDLE ENABLE\r\ne OK CAPABILITY completed\r\n"
    );
    assert_eq!(command(&mut server, "f LOGIN user secret\r\n").0, "LOGIN");

    // Octets given to the session before TLS is up end it.
    let (mut server, _) = self::server(Transport::Cleartext, config);
    assert_eq!(feed(&mut server, "a STARTTLS\r\n"), [ServerEvent::StartTls]);
    server.receive(b"").unwrap();
    assert_eq!(
        server.receive(b"b NOOP\r\n"),
        Err(ServerError::PlaintextAfterStartTls)
    );
    assert_eq!(server.state(), State::Logout);
}

#[test]
fn an_oversized_synchronizing_literal_is_answered_bad_and_the_session_continues() {
    let mut server = in_state(State::NotAuthenticated);
    // Before authentication 8 KiB, whatever the other limits are.
    for line in [
        "a LOGIN user {8193}",
        "a LOGIN {1}\r\nx {999999999}",
        "a LOGIN user {99999999999999999999999999}",
        "a LOGIN user ~{8193}",
    ] {
        assert_eq!(feed(&mut server, &format!("{line}\r\n")), [], "{line}");
        let answer = sent(&mut server);
        assert!(
            answer.ends_with("a BAD literal too large\r\n"),
            "{line}: {answer:?}"
        );
        // Nothing of the refused command remains.
        assert_eq!(feed(&mut server, "b NOOP\r\n"), []);
        assert_eq!(sent(&mut server), "b OK NOOP completed\r\n");
    }
    assert_eq!(feed(&mut server, "c LOGIN user {8192}\r\n"), []);
    assert_eq!(sent(&mut server), "+ Ready\r\n");
    assert_eq!(
        command(&mut server, &format!("{}\r\n", "p".repeat(8192))),
        ("LOGIN".into(), 2)
    );
    ok(&mut server);
    sent(&mut server);
    // Once authenticated the configured limits apply.
    assert_eq!(feed(&mut server, "d APPEND x {100000}\r\n"), []);
    assert_eq!(sent(&mut server), "+ Ready\r\n");

    // The other limits refuse the same way.
    let limits = Limits {
        literal: 100,
        total: 150,
        nodes: 2,
        ..Limits::default()
    };
    let config = ServerConfig {
        preauth: true,
        ..ServerConfig::default()
    };
    let mut server = Server::new(Transport::Tls, config, limits).unwrap();
    sent(&mut server);
    for lines in [
        "a APPEND x {101}",
        "a RENAME {90}\r\nLONG {90}",
        "a RENAME {1}\r\na {1}\r\nb {1}",
    ] {
        let lines = lines.replace("LONG", &"m".repeat(90));
        feed(&mut server, &format!("{lines}\r\n"));
        assert!(
            sent(&mut server).ends_with("a BAD literal too large\r\n"),
            "{lines}"
        );
        assert_eq!(command(&mut server, "b NOOP\r\n").0, "NOOP");
        ok(&mut server);
        sent(&mut server);
    }
}

#[test]
fn a_refused_command_gets_no_continuation_and_leaves_nothing_behind() {
    let mut server = in_state(State::Authenticated);
    for (line, answer) in [
        ("a FETCH {3}", "a BAD not allowed in this state\r\n"),
        ("a XYZZY {3}", "a BAD unknown command\r\n"),
        ("a* APPEND {3}", "* BAD bad tag\r\n"),
    ] {
        assert_eq!(feed(&mut server, &format!("{line}\r\n")), []);
        assert_eq!(sent(&mut server), answer);
        assert_eq!(command(&mut server, "b NOOP\r\n"), ("NOOP".into(), 0));
        ok(&mut server);
        sent(&mut server);
    }
    // One that is allowed is asked for, and its content may hold anything but NUL.
    assert_eq!(feed(&mut server, "c APPEND x {15}\r\n"), []);
    assert_eq!(sent(&mut server), "+ Ready\r\n");
    let events = feed(&mut server, "z LOGOUT\r\n{9}\r\n\r\n");
    let [ServerEvent::Command(append)] = &events[..] else {
        panic!("{events:?}");
    };
    assert_eq!(
        append.arguments[1],
        Value::Literal {
            data: b"z LOGOUT\r\n{9}\r\n".to_vec(),
            binary: false
        }
    );
}

#[test]
fn what_cannot_be_skipped_ends_the_session_with_bye() {
    let small = Limits {
        line: 64,
        literal: 64,
        total: 128,
        ..Limits::default()
    };
    for (client, error) in [
        // A non-synchronizing literal is on its way already.
        (
            "a LOGIN user {65+}\r\n".to_string(),
            Error::TooLarge(Oversize::Literal),
        ),
        (
            "a".repeat(65),
            Error::Line(imapkit::LineError::TooLong { limit: 64 }),
        ),
        (
            "a NOOP\n".to_string(),
            Error::Line(imapkit::LineError::BareLf),
        ),
    ] {
        let config = ServerConfig {
            allow_cleartext_auth: true,
            ..ServerConfig::default()
        };
        let mut server = Server::new(Transport::Cleartext, config, small).unwrap();
        sent(&mut server);
        server.receive(client.as_bytes()).unwrap();
        assert_eq!(server.poll(), Err(ServerError::Wire(error)), "{client:?}");
        assert!(sent(&mut server).starts_with("* BYE "));
        assert_eq!(server.state(), State::Logout);
        assert_eq!(server.poll(), Ok(None));
    }
    // A client that runs ahead of the answers is not buffered without end.
    let mut server = Server::new(Transport::Tls, ServerConfig::default(), small).unwrap();
    server.receive(&b"a NOOP\r\n".repeat(24)).unwrap();
    assert_eq!(
        server.receive(b"a NOOP\r\n"),
        Err(ServerError::Wire(Error::TooLarge(Oversize::Total)))
    );
    assert!(sent(&mut server).contains("* BYE "));
    // Before authentication the bound is the small one, whatever the configured limits are.
    let mut server = in_state(State::NotAuthenticated);
    let most = (16 * 1024 + (1 << 20)) / 8;
    server.receive(&b"a NOOP\r\n".repeat(most)).unwrap();
    assert!(server.receive(b"a NOOP\r\n").is_err());

    let bad = ServerConfig {
        capabilities: vec!["X\r\n* BYE".into()],
        ..ServerConfig::default()
    };
    assert!(Server::new(Transport::Tls, bad, small).is_err());
}

/// Octets that look like protocol, in any order.
#[test]
fn garbage_from_a_client_neither_panics_nor_runs_out_of_bounds() {
    const COMMANDS: &[&str] = &[
        "NOOP",
        "LOGIN",
        "SELECT",
        "APPEND",
        "IDLE",
        "STARTTLS",
        "AUTHENTICATE",
        "LOGOUT",
        "CAPABILITY",
        "UID",
        "FETCH",
        "ID",
    ];
    const WORDS: &[&str] = &[
        " ", " ", "\r\n", "{", "}", "{3}", "{0}", "~{2}", "{101}", "(", ")", "\"", "\\", "[", "]",
        "*", "+", "$", "DONE", "a", "1", "PLAIN", "NIL", "\u{e9}", "==", "eA==",
    ];
    // Each ends a session, so they are rare.
    const FATAL: &[&str] = &["\r", "\n", "\0", "{4097+}"];
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        usize::try_from(seed % u64::try_from(n).unwrap()).unwrap()
    };
    let limits = Limits {
        line: 200,
        literal: 100,
        total: 400,
        nodes: 40,
        depth: 4,
        ..Limits::default()
    };
    let config = ServerConfig {
        capabilities: vec!["AUTH=PLAIN".into(), "ID".into()],
        starttls: true,
        allow_cleartext_auth: true,
        ..ServerConfig::default()
    };
    let mut delivered = 0u32;
    for _ in 0..4000 {
        let mut server = Server::new(Transport::Cleartext, config.clone(), limits).unwrap();
        'session: for _ in 0..30 {
            let mut chunk = String::new();
            if next(2) == 0 {
                chunk.push_str("t ");
                chunk.push_str(COMMANDS[next(COMMANDS.len())]);
                chunk.push(' ');
            }
            for _ in 0..next(10) {
                chunk.push_str(WORDS[next(WORDS.len())]);
            }
            if next(60) == 0 {
                chunk.push_str(FATAL[next(FATAL.len())]);
            }
            if next(2) == 0 {
                chunk.push_str("\r\n");
            }
            if server.receive(chunk.as_bytes()).is_err() {
                break;
            }
            loop {
                match server.poll() {
                    Ok(Some(ServerEvent::Command(c))) => {
                        delivered += 1;
                        if c.name == "AUTHENTICATE" && next(2) == 0 {
                            server.challenge(b"?").unwrap();
                        } else {
                            let status = if next(3) == 0 { Status::No } else { Status::Ok };
                            server.complete(status, None, "x").unwrap();
                        }
                    }
                    Ok(Some(ServerEvent::AuthResponse(_))) => {
                        server.complete(Status::Ok, None, "x").unwrap();
                    }
                    Ok(Some(ServerEvent::StartTls)) => server.tls_established().unwrap(),
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(_) => break 'session,
                }
            }
            server.take_output();
        }
    }
    // The garbage gets past the parser often enough to mean something.
    assert!(delivered > 300, "{delivered}");
}

/// RFC 9051 section 9: `[` is an `ATOM-CHAR` in an `astring`, so it may not join two arguments into one.
#[test]
fn a_bracket_in_a_mailbox_name_neither_fails_nor_joins_arguments() {
    let mut server = in_state(State::Authenticated);
    let (name, arguments) = command(&mut server, "a SELECT a[\r\n");
    assert_eq!((name.as_str(), arguments), ("SELECT", 1));
    server.complete(Status::No, None, "no").unwrap();
    assert_eq!(
        command(&mut server, "b RENAME old[ new]\r\n"),
        ("RENAME".into(), 2)
    );
}

/// RFC 9051 section 9: a `literal8`, which may hold NUL, is no `astring`. Only `APPEND` takes one, with the
/// `BINARY` extension.
#[test]
fn a_literal8_is_refused_outside_append() {
    let mut server = in_state(State::NotAuthenticated);
    assert_eq!(feed(&mut server, "a LOGIN admin ~{3+}\r\na\0b\r\n"), []);
    assert!(sent(&mut server).starts_with("a BAD "));
    assert_eq!(feed(&mut server, "b ID (\"name\" ~{3+}\r\na\0b)\r\n"), []);
    assert!(sent(&mut server).starts_with("b BAD "));
    let mut server = in_state(State::Authenticated);
    assert_eq!(feed(&mut server, "c SELECT ~{3+}\r\na\0b\r\n"), []);
    assert!(sent(&mut server).starts_with("c BAD "));
    assert_eq!(
        command(&mut server, "d APPEND x ~{3+}\r\na\0b\r\n"),
        ("APPEND".into(), 2)
    );
}

/// Each announced literal costs the same, however long the command's first line is.
#[test]
fn many_literals_behind_a_long_first_line_are_read_promptly() {
    let mut server = in_state(State::Authenticated);
    let tag = "t".repeat(500_000);
    let mut client = format!("{tag} APPEND x (");
    client.push_str(&"{0}\r\n ".repeat(20_000));
    client.push_str("{0}\r\n)\r\n");
    server.receive(client.as_bytes()).unwrap();
    let started = std::time::Instant::now();
    let got = events(&mut server);
    assert!(matches!(&got[..], [ServerEvent::Command(c)] if c.tag == tag));
    assert_eq!(sent(&mut server), "+ Ready\r\n".repeat(20_001));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
}

/// What the server takes off the wire itself it announces only as far as it can. RFC 7888 sections 3 and 5:
/// `LITERAL+` promises a non-synchronizing literal of any size, and is not sent together with `LITERAL-`. RFC
/// 4978 section 3: `COMPRESS=DEFLATE` promises a command this server does not have.
#[test]
fn what_the_server_cannot_honour_is_not_announced() {
    let listed = ["LITERAL+", "LITERAL-", "compress=deflate"];
    let (_, greeting) = server(Transport::Tls, config(&listed));
    assert_eq!(
        greeting,
        "* OK [CAPABILITY IMAP4rev2 IMAP4rev1 IDLE ENABLE LITERAL-] ready\r\n"
    );
    // Limits that take any literal unasked make `LITERAL+` true.
    let limits = Limits {
        non_sync_literal: Limits::default().literal,
        ..Limits::default()
    };
    let mut server = Server::new(Transport::Tls, config(&listed), limits).unwrap();
    assert_eq!(
        sent(&mut server),
        "* OK [CAPABILITY IMAP4rev2 IMAP4rev1 IDLE ENABLE LITERAL+] ready\r\n"
    );
}

/// RFC 2177 section 3 and RFC 5161: a rev1 client uses `IDLE` and `ENABLE` only where they are listed, though
/// `IMAP4rev2` has both (RFC 9051 appendix E).
#[test]
fn idle_and_enable_are_announced_without_being_asked_for() {
    let (_, greeting) = server(Transport::Tls, ServerConfig::default());
    assert_eq!(
        greeting,
        "* OK [CAPABILITY IMAP4rev2 IMAP4rev1 IDLE ENABLE] ready\r\n"
    );
    // Listing them again adds nothing.
    let (mut server, _) = server(Transport::Tls, config(&["idle", "ENABLE"]));
    assert_eq!(feed(&mut server, "a CAPABILITY\r\n"), []);
    assert_eq!(
        sent(&mut server),
        "* CAPABILITY IMAP4rev2 IMAP4rev1 IDLE ENABLE\r\na OK CAPABILITY completed\r\n"
    );
}

/// RFC 9051 section 9: `[` opens a section only in a `FETCH` item. A mailbox may be named `body[`.
#[test]
fn a_mailbox_named_like_a_section_is_an_ordinary_argument() {
    let mut server = in_state(State::Authenticated);
    assert_eq!(
        command(&mut server, "a SELECT body[\r\n"),
        ("SELECT".into(), 1)
    );
    server.complete(Status::No, None, "no").unwrap();
    assert_eq!(
        command(&mut server, "b RENAME BINARY[ new]\r\n"),
        ("RENAME".into(), 2)
    );
    server.complete(Status::No, None, "no").unwrap();
    command(&mut server, "c SELECT INBOX\r\n");
    ok(&mut server);
    assert_eq!(
        command(&mut server, "d COPY 1 binary.peek[\r\n"),
        ("COPY".into(), 2)
    );
    ok(&mut server);
    assert_eq!(
        command(&mut server, "e UID MOVE 1 body[\r\n"),
        ("UID".into(), 3)
    );
    ok(&mut server);
    for (line, arguments) in [
        ("f FETCH 1 BODY[HEADER.FIELDS (DATE FROM)]", 2),
        ("g fetch 1 (FLAGS BODY.PEEK[HEADER.FIELDS (DATE)]<0.9>)", 2),
        ("h UID fetch 1 BINARY.SIZE[1]", 3),
    ] {
        assert_eq!(command(&mut server, &format!("{line}\r\n")).1, arguments);
        ok(&mut server);
    }
}

/// A server whose limits are `limits`, past the sign-in, and nothing of its greeting waiting.
fn limited(limits: Limits) -> Server {
    let config = ServerConfig {
        preauth: true,
        ..ServerConfig::default()
    };
    let mut server = Server::new(Transport::Tls, config, limits).unwrap();
    sent(&mut server);
    server
}

/// RFC 7888 section 4: much lower limits on literals are generally possible for every command but `APPEND`. The
/// message of an `APPEND` has the large limit, and the mailbox name of one, like every other literal, the small.
#[test]
fn a_literal_of_a_command_other_than_append_has_the_small_limit() {
    let mut server = limited(Limits {
        literal: 1000,
        command_literal: 100,
        total: 5000,
        ..Limits::default()
    });
    for refused in [
        "a LIST {101}",
        "a SELECT {1000}",
        // A mailbox name is a small literal even in an `APPEND`.
        "a APPEND {101}",
        // All the literals of a command together are as many octets as the limit.
        "a RENAME {60}\r\n{60}",
    ] {
        let text = refused.replace(
            "{60}\r\n{60}",
            &format!("{{60}}\r\n{} {{60}}", "x".repeat(60)),
        );
        feed(&mut server, &format!("{text}\r\n"));
        let answer = sent(&mut server);
        assert!(
            answer.ends_with("a BAD literal too large\r\n"),
            "{refused}: {answer:?}"
        );
        assert_eq!(command(&mut server, "b NOOP\r\n").0, "NOOP");
        ok(&mut server);
        sent(&mut server);
    }
    // At the limit, a literal is taken.
    assert_eq!(feed(&mut server, "a LIST {100}\r\n"), []);
    assert_eq!(sent(&mut server), "+ Ready\r\n");
    let events = feed(&mut server, &format!("{} *\r\n", "m".repeat(100)));
    assert!(
        matches!(&events[..], [ServerEvent::Command(_)]),
        "{events:?}"
    );
    ok(&mut server);
    sent(&mut server);
    // The message of an APPEND is taken up to the large limit, whether or not the name of the mailbox is a literal.
    for append in ["c APPEND x {1000}\r\n", "c APPEND x (\\Seen) {1000}\r\n"] {
        assert_eq!(feed(&mut server, append), []);
        assert_eq!(sent(&mut server), "+ Ready\r\n", "{append}");
        let events = feed(&mut server, &format!("{}\r\n", "m".repeat(1000)));
        assert!(
            matches!(&events[..], [ServerEvent::Command(_)]),
            "{events:?}"
        );
        ok(&mut server);
        sent(&mut server);
    }
    assert_eq!(feed(&mut server, "d APPEND {3}\r\n"), []);
    assert_eq!(sent(&mut server), "+ Ready\r\n");
    assert_eq!(feed(&mut server, "box {1000}\r\n"), []);
    assert_eq!(sent(&mut server), "+ Ready\r\n");
    let events = feed(&mut server, &format!("{}\r\n", "m".repeat(1000)));
    assert!(
        matches!(&events[..], [ServerEvent::Command(_)]),
        "{events:?}"
    );
}

/// What a host holds for all its connections, here a number of octets.
struct Budget {
    held: std::sync::atomic::AtomicUsize,
    cap: usize,
}

impl imapkit::LiteralGate for Budget {
    fn admit(&self, len: usize) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        // One thread at a time in the test, so that a plain read and write are enough.
        let held = self.held.load(SeqCst);
        let fits = held + len <= self.cap;
        if fits {
            self.held.store(held + len, SeqCst);
        }
        fits
    }

    fn release(&self, len: usize) {
        self.held
            .fetch_sub(len, std::sync::atomic::Ordering::SeqCst);
    }
}

#[test]
fn a_gate_refuses_a_literal_before_the_continuation_and_gets_it_back() {
    use std::sync::Arc;
    use std::sync::atomic::Ordering::SeqCst;
    let budget = Arc::new(Budget {
        held: 0.into(),
        cap: 100,
    });
    let gated = |budget: &Arc<Budget>| {
        let mut server = limited(Limits::default());
        server.set_literal_gate(budget.clone());
        server
    };
    let (mut one, mut two) = (gated(&budget), gated(&budget));
    assert_eq!(feed(&mut one, "a APPEND x {80}\r\n"), []);
    assert_eq!(sent(&mut one), "+ Ready\r\n");
    assert_eq!(budget.held.load(SeqCst), 80);
    // The second finds the budget spent: NO [LIMIT] where the continuation would be, nothing is read, and the
    // connection goes on with its next command.
    assert_eq!(feed(&mut two, "b APPEND x {80}\r\n"), []);
    let answer = sent(&mut two);
    assert!(answer.starts_with("b NO [LIMIT] "), "{answer:?}");
    assert_eq!(budget.held.load(SeqCst), 80);
    assert_eq!(command(&mut two, "c NOOP\r\n").0, "NOOP");
    ok(&mut two);
    sent(&mut two);
    // The first reads its literal; the octets stay held while the application has the command.
    let events = feed(&mut one, &format!("{}\r\n", "m".repeat(80)));
    assert!(matches!(&events[..], [ServerEvent::Command(_)]));
    assert_eq!(budget.held.load(SeqCst), 80);
    ok(&mut one);
    assert_eq!(budget.held.load(SeqCst), 0);
    // And now the second may.
    assert_eq!(feed(&mut two, "d APPEND x {80}\r\n"), []);
    assert_eq!(sent(&mut two), "+ Ready\r\n");
    // A command that is refused after its literal gives them back, and so does a session that is dropped.
    feed(&mut two, &format!("{} )\r\n", "m".repeat(80)));
    assert!(sent(&mut two).ends_with("d BAD syntax error\r\n"));
    assert_eq!(budget.held.load(SeqCst), 0);
    assert_eq!(feed(&mut one, "e APPEND x {50}\r\n"), []);
    assert_eq!(budget.held.load(SeqCst), 50);
    drop(one);
    assert_eq!(budget.held.load(SeqCst), 0);
    // A BYE ends what was held, too.
    assert_eq!(feed(&mut two, "f APPEND x {50}\r\n"), []);
    two.bye("going").unwrap();
    assert_eq!(budget.held.load(SeqCst), 0);
}

/// RFC 9051 section 4.3.1: a binary string is not permitted outside a `literal8`. The octets of a literal are
/// counted, so the command is answered with `BAD` where it ends and the session goes on, with nothing of it kept.
#[test]
fn a_nul_in_a_literal_is_a_bad_command_and_not_the_end_of_the_session() {
    for (client, tag) in [
        ("n APPEND x {3+}\r\na\0b\r\n", "n"),
        ("n RENAME a {3+}\r\na\0b\r\n", "n"),
    ] {
        let mut server = in_state(State::Authenticated);
        assert_eq!(feed(&mut server, client), [], "{client:?}");
        assert_eq!(sent(&mut server), format!("{tag} BAD NUL in a literal\r\n"));
        // The next command is read.
        assert_eq!(command(&mut server, "m NOOP\r\n").0, "NOOP");
    }
    // Waiting for the continuation request, with the content in pieces and a second literal after the NUL.
    let mut server = in_state(State::Authenticated);
    assert_eq!(feed(&mut server, "n RENAME {3}\r\n"), []);
    assert_eq!(sent(&mut server), "+ Ready\r\n");
    assert_eq!(feed(&mut server, "a\0b {1}\r\n"), []);
    assert_eq!(sent(&mut server), "+ Ready\r\n");
    assert_eq!(feed(&mut server, "c\r\n"), []);
    assert_eq!(sent(&mut server), "n BAD NUL in a literal\r\n");
    assert_eq!(command(&mut server, "m NOOP\r\n").0, "NOOP");
    ok(&mut server);
    // A literal8 may hold one, in an APPEND.
    assert_eq!(
        command(&mut server, "d APPEND x ~{3+}\r\na\0b\r\n"),
        ("APPEND".into(), 2)
    );
}

/// A host that wants a time for the whole of a literal needs to know which literal is being read.
#[test]
fn the_literal_being_read_is_told_apart_from_the_ones_before_and_after() {
    let mut server = in_state(State::Authenticated);
    assert_eq!(server.literal_in_flight(), None);
    assert_eq!(feed(&mut server, "a RENAME {5}\r\n"), []);
    let (first, len) = server.literal_in_flight().unwrap();
    assert_eq!(len, 5);
    // Octets of it arriving do not make it another, nor change its length.
    assert_eq!(feed(&mut server, "ab"), []);
    assert_eq!(server.literal_in_flight(), Some((first, 5)));
    assert_eq!(feed(&mut server, "cde {3+}\r\nxyz\r\n").len(), 1);
    // The command is over, and nothing is being read.
    assert_eq!(server.literal_in_flight(), None);
    ok(&mut server);
    assert_eq!(feed(&mut server, "b RENAME {5+}\r\n"), []);
    let (second, _) = server.literal_in_flight().unwrap();
    assert_ne!(first, second);
}
