//! Typed responses, mostly from the examples of RFC 9051 section 7.

use imapkit::{
    Code, Data, Error, FrameEvent, Framer, Limits, Oversize, Response, Status, StatusLine, Value,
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
