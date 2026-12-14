//! Typed responses, mostly from the examples of RFC 9051 section 7.

use imapkit::{
    Code, Data, Error, Esearch, FetchItem, FrameEvent, Framer, Limits, MailboxList, MailboxStatus,
    Namespace, Namespaces, Oversize, Response, ResponseError, Status, StatusLine, Tagged, Value,
};

fn parse_with(input: &[u8], limits: Limits) -> Result<Response, Error> {
    let mut framer = Framer::responses(limits);
    framer.push(input);
    framer.push(b"\r\n");
    match framer.next_event()? {
        Some(FrameEvent::Frame(frame)) => Response::parse(&frame, &limits),
        other => panic!("incomplete: {other:?}"),
    }
}

fn parse(input: &str) -> Response {
    parse_with(input.as_bytes(), Limits::default()).unwrap()
}

fn data(input: &str) -> Data {
    match parse(input) {
        Response::Untagged(d) => d,
        other => panic!("{other:?}"),
    }
}

fn status(input: &str) -> StatusLine {
    match parse(input) {
        Response::Untagged(Data::Status(s)) => s,
        Response::Tagged(t) => t.line,
        other => panic!("{other:?}"),
    }
}

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|&s| s.into()).collect()
}

fn refused(input: &str) -> Error {
    parse_with(input.as_bytes(), Limits::default()).unwrap_err()
}

#[test]
fn status_responses_and_codes() {
    let s = status("A142 OK [READ-WRITE] SELECT completed");
    assert_eq!((s.status, s.code), (Status::Ok, Some(Code::ReadWrite)));
    assert_eq!(s.text, "SELECT completed");
    assert_eq!(
        status("* OK [UIDVALIDITY 3857529045] UIDs valid").code,
        Some(Code::UidValidity(3_857_529_045))
    );
    assert_eq!(
        status("* OK [UIDNEXT 4392] Predicted next UID").code,
        Some(Code::UidNext(4392))
    );
    assert_eq!(
        status("* OK [PERMANENTFLAGS (\\Deleted \\Seen \\*)] Limited").code,
        Some(Code::PermanentFlags(strings(&[
            "\\Deleted",
            "\\Seen",
            "\\*"
        ])))
    );
    assert_eq!(
        status("A003 OK [APPENDUID 38505 3955] APPEND completed").code,
        Some(Code::AppendUid {
            validity: 38505,
            uids: "3955".into()
        })
    );
    assert_eq!(
        status("A004 OK [COPYUID 38505 304,319:320 3956:3958] Done").code,
        Some(Code::CopyUid {
            validity: 38505,
            source: "304,319:320".into(),
            destination: "3956:3958".into()
        })
    );
    // RFC 9051 errata 7323: the charset list is parenthesized.
    assert_eq!(
        status("B283 NO [BADCHARSET (KOI8-R)] KOI8-R is not supported").code,
        Some(Code::BadCharset(strings(&["KOI8-R"])))
    );
    assert_eq!(
        status("o356 NO [ALREADYEXISTS] Mailbox \"that\" already exists").code,
        Some(Code::Other {
            name: "ALREADYEXISTS".into(),
            arguments: None
        })
    );
    assert_eq!(
        status("* BYE Autologout; idle for too long").status,
        Status::Bye
    );
}

#[test]
fn status_text_may_be_empty_and_a_broken_code_is_not_believed() {
    let s = status("e NO [CONTACTADMIN]");
    assert_eq!(s.text, "");
    assert!(s.code.is_some());
    assert_eq!(status("A1 OK").text, "");
    assert_eq!(
        status("* OK [UIDNEXT 0] x").code,
        Some(Code::Other {
            name: "UIDNEXT".into(),
            arguments: Some("0".into())
        })
    );
    assert_eq!(
        status("* OK [UIDVALIDITY 99999999999] x").code,
        Some(Code::Other {
            name: "UIDVALIDITY".into(),
            arguments: Some("99999999999".into())
        })
    );
    let s = status("* OK [unterminated");
    assert_eq!((s.code, s.text.as_str()), (None, "[unterminated"));
}

#[test]
fn capability_flags_and_counts() {
    assert_eq!(
        data("* CAPABILITY STARTTLS AUTH=GSSAPI IMAP4rev2 LOGINDISABLED XPIG-LATIN"),
        Data::Capability(strings(&[
            "STARTTLS",
            "AUTH=GSSAPI",
            "IMAP4rev2",
            "LOGINDISABLED",
            "XPIG-LATIN"
        ]))
    );
    assert_eq!(
        data("* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)"),
        Data::Flags(strings(&[
            "\\Answered",
            "\\Flagged",
            "\\Deleted",
            "\\Seen",
            "\\Draft"
        ]))
    );
    assert_eq!(data("* 23 EXISTS"), Data::Exists(23));
    assert_eq!(data("* 44 EXPUNGE"), Data::Expunge(44));
    assert_eq!(data("* 0 RECENT"), Data::Recent(0));
    assert_eq!(
        refused("* 0 EXPUNGE"),
        Error::Syntax("unknown numbered response")
    );
    assert_eq!(
        refused("* 4294967296 EXISTS"),
        Error::Syntax("expected a number")
    );
}

#[test]
fn list_responses() {
    let Data::List(l) = data("* LIST (\\Noselect) \"/\" ~/Mail/foo") else {
        panic!();
    };
    assert_eq!(l.attributes, strings(&["\\Noselect"]));
    assert_eq!(
        (l.delimiter, l.name.as_slice()),
        (Some(b'/'), &b"~/Mail/foo"[..])
    );
    // Section 4.5: here NIL as a name is a mailbox named NIL, and NIL as a delimiter is absence.
    let Data::List(l) = data("* LIST () NIL NIL") else {
        panic!();
    };
    assert_eq!((l.delimiter, l.name.as_slice()), (None, &b"NIL"[..]));
    let Data::List(l) = data("* LIST () \"\\\\\" {3}\r\na b") else {
        panic!();
    };
    assert_eq!((l.delimiter, l.name.as_slice()), (Some(b'\\'), &b"a b"[..]));
    let Data::List(l) = data(
        "* LIST (\\Marked) \":\" Tables (tablecloth ((\"edge\" \"lacy\") (\"color\" \"red\")) Sample \"text\")",
    ) else {
        panic!();
    };
    assert_eq!(l.extended.unwrap().as_list().unwrap().len(), 4);
    assert!(matches!(data("* LSUB () \".\" x"), Data::Lsub(_)));
}

#[test]
fn search_and_esearch() {
    assert_eq!(
        data("* SEARCH 2 84 882"),
        Data::Search {
            ids: vec![2, 84, 882],
            modseq: None
        }
    );
    for empty in ["* SEARCH", "* SEARCH "] {
        assert_eq!(
            data(empty),
            Data::Search {
                ids: vec![],
                modseq: None
            }
        );
    }
    assert_eq!(
        data("* SEARCH 2 5 (MODSEQ 917162500)"),
        Data::Search {
            ids: vec![2, 5],
            modseq: Some(917_162_500)
        }
    );
    let Data::Esearch(e) = data("* ESEARCH (TAG \"a567\") UID COUNT 17 ALL 4:18,21,28") else {
        panic!();
    };
    assert_eq!(e.tag.as_deref(), Some(&b"a567"[..]));
    assert!(e.uid);
    assert_eq!((e.count, e.all.as_deref()), (Some(17), Some("4:18,21,28")));
    let Data::Esearch(e) = data("* ESEARCH MIN 2 MAX 9 X-NEW (1 2)") else {
        panic!();
    };
    assert_eq!(
        (e.tag, e.uid, e.min, e.max),
        (None, false, Some(2), Some(9))
    );
    assert_eq!(e.other.len(), 1);
    assert!(matches!(refused("* ESEARCH MIN"), Error::Syntax(_)));
}

#[test]
fn fetch_is_a_tree() {
    let Data::Fetch { sequence, items } = data(
        "* 12 FETCH (FLAGS (\\Seen) UID 447 BODY[HEADER.FIELDS (\"DATE\" FROM)]<0> {4}\r\nx\r\ny BODY[1] NIL)",
    ) else {
        panic!();
    };
    assert_eq!(sequence, 12);
    let names: Vec<_> = items.iter().map(|i| i.name.as_slice()).collect();
    assert_eq!(
        names,
        [
            &b"FLAGS"[..],
            b"UID",
            b"BODY[HEADER.FIELDS (\"DATE\" FROM)]<0>",
            b"BODY[1]"
        ]
    );
    assert_eq!(items[1].value.as_number(), Some(447));
    assert_eq!(items[2].value.as_nstring(), Some(Some(&b"x\r\ny"[..])));
    assert_eq!(items[3].value.as_nstring(), Some(None));
}

#[test]
fn envelope_and_bodystructure_lists_may_abut() {
    let Data::Fetch { items, .. } = data(
        "* 1 FETCH (ENVELOPE (NIL \"s\" ((NIL NIL \"a\" \"b\")(NIL NIL \"c\" \"d\"))) BODYSTRUCTURE ((\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 1 1)(\"TEXT\" \"HTML\" NIL NIL NIL \"7BIT\" 1 1) \"MIXED\"))",
    ) else {
        panic!();
    };
    let envelope = items[0].value.as_list().unwrap();
    assert_eq!(envelope[2].as_list().unwrap().len(), 2);
    assert_eq!(items[1].value.as_list().unwrap().len(), 3);
    assert_eq!(
        items[1].value.as_list().unwrap()[2].as_astring(),
        Some(&b"MIXED"[..])
    );
}

#[test]
fn unknown_data_is_kept_and_continuations_are_read() {
    assert_eq!(
        data("* xExt NIL"),
        Data::Other {
            name: "XEXT".into(),
            values: vec![Value::Atom(b"NIL".to_vec())]
        }
    );
    assert_eq!(
        parse("+ Ready for literal data"),
        Response::Continue(b"Ready for literal data".to_vec())
    );
    assert_eq!(parse("+ "), Response::Continue(Vec::new()));
    assert_eq!(parse("+"), Response::Continue(Vec::new()));
}

#[test]
fn nesting_and_value_counts_are_bounded() {
    let deep = |n: usize| format!("* X {}{}", "(".repeat(n), ")".repeat(n));
    let limits = Limits {
        depth: 8,
        nodes: 20,
        ..Limits::default()
    };
    assert!(parse_with(deep(8).as_bytes(), limits).is_ok());
    assert_eq!(
        parse_with(deep(9).as_bytes(), limits),
        Err(Error::TooLarge(Oversize::Depth))
    );
    // Far past any stack: nesting is on the heap and stops at the limit.
    assert_eq!(
        parse_with(deep(100_000).as_bytes(), Limits::default()),
        Err(Error::TooLarge(Oversize::Depth))
    );
    let wide = format!("* X ({})", ["a"; 20].join(" "));
    assert_eq!(
        parse_with(wide.as_bytes(), limits),
        Err(Error::TooLarge(Oversize::Nodes))
    );
}

#[test]
fn malformed_responses_are_refused() {
    for bad in [
        "",
        "*",
        "* ",
        "*x",
        "+x",
        "A1",
        "A1 ",
        "A1 MAYBE",
        "A1 BYE x",
        "A+1 OK x",
        "* LIST () \"/\"",
        "* LIST () \"//\" x",
        "* LIST x \"/\" x",
        "* FLAGS \\Seen",
        "* 1 FETCH (UID)",
        "* 1 FETCH (UID 1",
        "* 1 FETCH (UID 1))",
        "* 1 FETCH (\"UID\" 1)",
        "* 1 FETCH (BODY[TEXT 1)",
        "* X \"open",
        "* X \"a\\b\"",
        "* X a\"b\"",
        "* X {nope}",
        "* SEARCH 1 x",
    ] {
        assert!(
            parse_with(bad.as_bytes(), Limits::default()).is_err(),
            "{bad:?}"
        );
    }
}

/// Write it, read it back through the framer and the parser, and require the same value.
fn round_trip(response: &Response) -> String {
    let wire = response.encode().unwrap();
    assert!(wire.ends_with(b"\r\n"));
    let limits = Limits::default();
    let mut framer = Framer::responses(limits);
    framer.push(&wire);
    let Some(FrameEvent::Frame(frame)) = framer.next_event().unwrap() else {
        panic!("not one frame");
    };
    assert_eq!(framer.buffered(), 0);
    assert_eq!(&Response::parse(&frame, &limits).unwrap(), response);
    String::from_utf8_lossy(&wire).into_owned()
}

fn line(status: Status, code: Option<Code>, text: &str) -> StatusLine {
    StatusLine {
        status,
        code,
        text: text.into(),
    }
}

fn entry(name: &[u8]) -> MailboxList {
    MailboxList {
        attributes: vec!["\\HasNoChildren".into(), "\\Sent".into()],
        delimiter: Some(b'/'),
        name: name.to_vec(),
        extended: None,
    }
}

fn session_data() -> Vec<Data> {
    let namespace = Namespace {
        prefix: Vec::new(),
        delimiter: Some(b'/'),
        extensions: vec![(b"X-PARAM".to_vec(), vec![b"a".to_vec(), b"b".to_vec()])],
    };
    let extended = MailboxList {
        extended: Some(Value::List(vec![
            Value::Quoted(b"CHILDINFO".to_vec()),
            Value::List(vec![Value::Quoted(b"SUBSCRIBED".to_vec())]),
        ])),
        delimiter: None,
        attributes: Vec::new(),
        name: b"x".to_vec(),
    };
    vec![
        Data::Capability(vec!["IMAP4rev2".into()]),
        Data::Enabled(Vec::new()),
        Data::Enabled(vec!["IMAP4rev2".into()]),
        Data::Flags(vec!["\\Answered".into(), "$Forwarded".into()]),
        Data::Lsub(entry(b"Sent")),
        Data::List(extended),
        Data::Search {
            ids: vec![2, 5],
            modseq: Some(917_162_500),
        },
        Data::Search {
            ids: Vec::new(),
            modseq: None,
        },
        Data::Esearch(Esearch {
            tag: Some(b"A282".to_vec()),
            uid: true,
            min: Some(2),
            max: Some(47),
            count: Some(17),
            all: Some("2,10:11".into()),
            modseq: Some(12),
            other: vec![("X-ONE".into(), Value::Atom(b"1".to_vec()))],
        }),
        Data::Namespace(Namespaces {
            personal: vec![namespace.clone(), namespace],
            other_users: Vec::new(),
            shared: vec![Namespace {
                prefix: b"Public/".to_vec(),
                delimiter: None,
                extensions: Vec::new(),
            }],
        }),
        Data::Id(Vec::new()),
        Data::Id(vec![
            (b"name".to_vec(), Some(b"a \"b\" \\c".to_vec())),
            (b"os".to_vec(), None),
        ]),
    ]
}

fn mailbox_data() -> Vec<Data> {
    vec![
        Data::MailboxStatus(MailboxStatus {
            name: b"blurdybloop".to_vec(),
            messages: Some(231),
            recent: Some(0),
            uid_next: Some(44292),
            uid_validity: Some(1),
            unseen: Some(3),
            deleted: Some(4),
            size: Some(1 << 40),
            highest_mod_seq: Some(0),
            other: vec![("APPENDLIMIT".into(), Value::Atom(b"9".to_vec()))],
        }),
        Data::MailboxStatus(MailboxStatus {
            name: b"empty".to_vec(),
            ..MailboxStatus::default()
        }),
        Data::Exists(23),
        Data::Recent(1),
        Data::Expunge(44),
        Data::Vanished {
            earlier: true,
            uids: vec![(41, 41), (43, 116)],
        },
        Data::Vanished {
            earlier: false,
            uids: vec![(405, 405)],
        },
        Data::Fetch {
            sequence: 12,
            items: vec![
                FetchItem {
                    name: b"FLAGS".to_vec(),
                    value: Value::List(vec![Value::Atom(b"\\Seen".to_vec())]),
                },
                FetchItem {
                    name: b"BODY[HEADER.FIELDS (DATE \"X\")]<0>".to_vec(),
                    value: Value::Literal {
                        data: b"Date: x\r\nA1 OK {3}\r\n".to_vec(),
                        binary: false,
                    },
                },
                FetchItem {
                    name: b"BINARY[1]".to_vec(),
                    value: Value::Literal {
                        data: b"\0\r\n".to_vec(),
                        binary: true,
                    },
                },
                FetchItem {
                    name: b"ENVELOPE".to_vec(),
                    value: Value::List(vec![Value::Atom(b"NIL".to_vec()), Value::List(vec![])]),
                },
            ],
        },
        Data::Other {
            name: "XSOMETHING".into(),
            values: vec![Value::Atom(b"1".to_vec()), Value::Quoted(b"a b".to_vec())],
        },
    ]
}

#[test]
fn typed_responses_are_written_as_they_are_read() {
    status_responses_are_written_as_they_are_read();
    let mut data = session_data();
    data.extend(mailbox_data());
    // Mailbox names that are not atoms keep their value.
    for name in [
        &b""[..],
        b"NIL",
        b"a b",
        b"a\"b\\",
        b"x{5}",
        b"a[",
        b"a]",
        "caf\u{e9}".as_bytes(),
        b"\xff",
        &[b'n'; 2000],
    ] {
        data.push(Data::List(entry(name)));
    }
    for d in data {
        round_trip(&Response::Untagged(d));
    }
}

fn status_responses_are_written_as_they_are_read() {
    let codes = [
        Code::Alert,
        Code::BadCharset(vec!["UTF-8".into()]),
        Code::BadCharset(Vec::new()),
        Code::Capability(vec!["IMAP4rev2".into(), "AUTH=PLAIN".into()]),
        Code::Parse,
        Code::PermanentFlags(vec!["\\Seen".into(), "\\*".into()]),
        Code::ReadOnly,
        Code::ReadWrite,
        Code::TryCreate,
        Code::UidNext(4392),
        Code::UidValidity(3_857_529_045),
        Code::Unseen(12),
        Code::AppendUid {
            validity: 38505,
            uids: "3955".into(),
        },
        Code::CopyUid {
            validity: 38505,
            source: "304,319:320".into(),
            destination: "3956:3958".into(),
        },
        Code::Closed,
        Code::HighestModSeq(715_194_045_007),
        Code::NoModSeq,
        Code::Modified("7,9".into()),
        Code::Other {
            name: "PRIVACYREQUIRED".into(),
            arguments: None,
        },
    ];
    for code in codes {
        let text = "[not a code] with {5}";
        round_trip(&Response::Untagged(Data::Status(line(
            Status::Ok,
            Some(code),
            text,
        ))));
    }
    let done = |status| {
        round_trip(&Response::Tagged(Tagged {
            tag: "A.1".into(),
            line: line(status, None, "done {9}"),
        }))
    };
    assert_eq!(done(Status::Ok), "A.1 OK done {9}\r\n");
    done(Status::No);
    done(Status::Bad);
    round_trip(&Response::Continue(b"Ready".to_vec()));
}

fn status_data(code: Option<Code>, text: &str) -> Data {
    Data::Status(line(Status::Ok, code, text))
}

fn other_data(name: &str, value: Value) -> Data {
    Data::Other {
        name: name.into(),
        values: vec![value],
    }
}

fn fetch_data(name: &str) -> Data {
    Data::Fetch {
        sequence: 1,
        items: vec![FetchItem {
            name: name.into(),
            value: Value::Atom(b"1".to_vec()),
        }],
    }
}

#[test]
fn nothing_is_written_that_would_end_a_line_or_read_back_as_something_else() {
    no_text_may_hold_a_line_break();
    only_a_completion_may_be_tagged();
    nothing_outside_the_grammar_is_written();
}

fn no_text_may_hold_a_line_break() {
    let namespaces = |prefix: &str| {
        Data::Namespace(Namespaces {
            personal: vec![Namespace {
                prefix: prefix.into(),
                delimiter: None,
                extensions: Vec::new(),
            }],
            ..Namespaces::default()
        })
    };
    for bad in ["\r", "\n", "\0"] {
        let text = format!("a{bad}b");
        for d in [
            status_data(None, &text),
            status_data(
                Some(Code::Other {
                    name: text.clone(),
                    arguments: None,
                }),
                "",
            ),
            status_data(
                Some(Code::Other {
                    name: "X".into(),
                    arguments: Some(text.clone()),
                }),
                "",
            ),
            status_data(Some(Code::Capability(vec![text.clone()])), ""),
            Data::Capability(vec![text.clone()]),
            Data::Flags(vec![text.clone()]),
            Data::List(entry(text.as_bytes())),
            Data::Id(vec![(b"name".to_vec(), Some(text.clone().into_bytes()))]),
            Data::Id(vec![(text.clone().into_bytes(), None)]),
            namespaces(&text),
            fetch_data(&format!("BODY[{text}]")),
            other_data(&text, Value::Atom(b"1".to_vec())),
            other_data("X", Value::Atom(text.clone().into_bytes())),
            other_data("X", Value::Quoted(text.clone().into_bytes())),
        ] {
            let got = Response::Untagged(d.clone()).encode();
            assert_eq!(got, Err(ResponseError::ForbiddenOctet), "{d:?}");
        }
        assert_eq!(
            Response::Continue(text.clone().into_bytes()).encode(),
            Err(ResponseError::ForbiddenOctet)
        );
    }
}

fn only_a_completion_may_be_tagged() {
    let tagged = |tag: &str, status| {
        Response::Tagged(Tagged {
            tag: tag.into(),
            line: line(status, None, "x"),
        })
        .encode()
    };
    for (tag, status) in [
        ("x\r\n* 1 EXPUNGE", Status::Ok),
        ("", Status::Ok),
        ("a b", Status::Ok),
        ("+", Status::Ok),
        ("*", Status::Ok),
        ("A", Status::Bye),
        ("A", Status::PreAuth),
    ] {
        assert!(tagged(tag, status).is_err(), "{tag:?} {status:?}");
    }
}

fn nothing_outside_the_grammar_is_written() {
    let deep = (0..70).fold(Value::List(Vec::new()), |v, _| Value::List(vec![v]));
    for (d, error) in [
        (status_data(None, "[ALERT] forged"), ResponseError::BadToken),
        (
            status_data(
                Some(Code::Other {
                    name: "X".into(),
                    arguments: Some("a]".into()),
                }),
                "",
            ),
            ResponseError::BadToken,
        ),
        (
            status_data(Some(Code::UidNext(0)), ""),
            ResponseError::BadToken,
        ),
        (
            status_data(Some(Code::Modified("1:*".into())), ""),
            ResponseError::BadToken,
        ),
        (
            Data::Capability(vec!["a b".into()]),
            ResponseError::BadToken,
        ),
        (Data::Expunge(0), ResponseError::BadToken),
        (
            Data::Vanished {
                earlier: false,
                uids: vec![(5, 2)],
            },
            ResponseError::BadToken,
        ),
        (fetch_data("BODY[] x"), ResponseError::BadToken),
        (fetch_data("A(B"), ResponseError::BadToken),
        (
            other_data("EXISTS 1", Value::Atom(b"1".to_vec())),
            ResponseError::BadToken,
        ),
        (
            other_data("ok", Value::Atom(b"1".to_vec())),
            ResponseError::BadToken,
        ),
        (
            other_data("7", Value::Atom(b"EXPUNGE".to_vec())),
            ResponseError::BadToken,
        ),
        (
            other_data("X", Value::Atom(b"{5}".to_vec())),
            ResponseError::BadToken,
        ),
        (
            other_data("X", Value::Atom(b"a b".to_vec())),
            ResponseError::BadToken,
        ),
        (
            other_data(
                "X",
                Value::Literal {
                    data: vec![0],
                    binary: false,
                },
            ),
            ResponseError::ForbiddenOctet,
        ),
        (
            other_data(
                "X",
                Value::Streamed {
                    len: 5,
                    binary: false,
                },
            ),
            ResponseError::Unsupported,
        ),
        (other_data("X", deep), ResponseError::Unsupported),
        (
            Data::Id(vec![(vec![b'n'; 31], None)]),
            ResponseError::BadToken,
        ),
    ] {
        let got = Response::Untagged(d.clone()).encode();
        assert_eq!(got, Err(error), "{d:?}");
    }
}

/// RFC 9051 section 9: `[` is an `ATOM-CHAR`. It opens a section only in the item names of `FETCH`.
#[test]
fn an_opening_bracket_in_an_ordinary_atom_is_an_atom_character() {
    let Data::List(list) = data("* LIST () \"/\" a[b") else {
        panic!("not a LIST");
    };
    assert_eq!(list.name, b"a[b");
    assert_eq!(data("* FLAGS (a[ b)"), Data::Flags(strings(&["a[", "b"])));
    let Data::MailboxStatus(status) = data("* STATUS x[ (MESSAGES 1)") else {
        panic!("not a STATUS");
    };
    assert_eq!((status.name, status.messages), (b"x[".to_vec(), Some(1)));
    // A section, which may hold spaces, is still one item name.
    let Data::Fetch { items, .. } = data("* 1 FETCH (body[HEADER.FIELDS (DATE FROM)]<0> NIL)")
    else {
        panic!("not a FETCH");
    };
    assert_eq!(items[0].name, b"body[HEADER.FIELDS (DATE FROM)]<0>");
}

/// RFC 9051 section 9: `1*address` and `1*body` have no space between the lists, unlike every other list of
/// lists in an `ENVELOPE` or a `BODYSTRUCTURE`.
#[test]
fn addresses_and_body_parts_are_written_without_spaces_between_them() {
    let wire = concat!(
        "* 1 FETCH (ENVELOPE (NIL \"s\" ((NIL NIL \"a\" \"b\")(NIL NIL \"c\" \"d\")) NIL NIL ",
        "((NIL NIL \"e\" \"f\")) NIL NIL NIL NIL) ",
        "BODYSTRUCTURE ((\"MESSAGE\" \"RFC822\" NIL NIL NIL \"7BIT\" 9 ",
        "(NIL NIL ((NIL NIL \"a\" \"b\")(NIL NIL \"c\" \"d\")) NIL NIL NIL NIL NIL NIL NIL) ",
        "((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"7BIT\" 1 1)",
        "(\"TEXT\" \"HTML\" NIL NIL NIL \"7BIT\" 1 1) \"ALTERNATIVE\") 3)",
        "(\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 1 1) \"MIXED\" (\"BOUNDARY\" \"x\") NIL (\"en\" \"de\")))",
    );
    let written = Response::Untagged(data(wire)).encode().unwrap();
    assert_eq!(String::from_utf8(written).unwrap(), format!("{wire}\r\n"));
}

/// RFC 9051 section 9: `[` opens a section only in a `FETCH` item name; a mailbox or a keyword may hold it.
#[test]
fn a_name_that_looks_like_a_section_is_an_ordinary_atom() {
    let Data::List(list) = data("* LIST () \"/\" body[") else {
        panic!();
    };
    assert_eq!(list.name, b"body[");
    let Data::MailboxStatus(status) = data("* STATUS BINARY[ (MESSAGES 1)") else {
        panic!();
    };
    assert_eq!(
        (&status.name[..], status.messages),
        (&b"BINARY["[..], Some(1))
    );
    let Data::Fetch { items, .. } =
        data("* 1 FETCH (FLAGS (body[ x) BODY[HEADER.FIELDS (DATE)] NIL)")
    else {
        panic!();
    };
    assert_eq!(items[0].value.as_list().unwrap().len(), 2);
    assert_eq!(items[1].name, b"BODY[HEADER.FIELDS (DATE)]");
}

/// RFC 9051 section 9, `search-return-data`: `ALL` takes a `sequence-set`, which is never a string. A string
/// could be as long as a literal may be, and its ranges would be built before any limit on them applied.
#[test]
fn esearch_all_is_a_sequence_set_and_never_a_string() {
    for line in [
        "* ESEARCH ALL {3}\r\n1:4",
        "* ESEARCH (TAG \"A1\") UID ALL \"1:4\"",
        "* ESEARCH ALL (1)",
    ] {
        assert!(matches!(refused(line), Error::Syntax(_)), "{line}");
    }
}
