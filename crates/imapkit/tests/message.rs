//! Typed `FETCH` items: envelopes, body structures and binary sections (RFC 9051 section 7.5.2).

use imapkit::{
    Address, AddressEntry, BodyStructure, Content, Data, Envelope, Error, FetchItem, FrameEvent,
    Framer, Limits, MessageData, Multipart, Oversize, PartKind, Response, SinglePart,
};

fn items_with(input: &[u8], limits: Limits) -> Vec<FetchItem> {
    let mut framer = Framer::responses(limits);
    framer.push(input);
    let Some(FrameEvent::Frame(frame)) = framer.next_event().unwrap() else {
        panic!("not one response");
    };
    match Response::parse(&frame, &limits).unwrap() {
        Response::Untagged(Data::Fetch { items, .. }) => items,
        other => panic!("{other:?}"),
    }
}

/// The items of `* 1 FETCH (attributes)`.
fn items(attributes: &str) -> Vec<FetchItem> {
    items_with(
        format!("* 1 FETCH ({attributes})\r\n").as_bytes(),
        Limits::default(),
    )
}

fn envelope(value: &str) -> Envelope {
    match items(&format!("ENVELOPE {value}"))[0].data().unwrap() {
        MessageData::Envelope(e) => *e,
        other => panic!("{other:?}"),
    }
}

fn structure(value: &str) -> BodyStructure {
    match items(&format!("BODYSTRUCTURE {value}"))[0].data().unwrap() {
        MessageData::BodyStructure(b) => b,
        other => panic!("{other:?}"),
    }
}

fn single(body: &BodyStructure) -> &SinglePart {
    match body {
        BodyStructure::Single(s) => s,
        BodyStructure::Multipart(_) => panic!("multipart"),
    }
}

fn multipart(body: &BodyStructure) -> &Multipart {
    match body {
        BodyStructure::Multipart(m) => m,
        BodyStructure::Single(_) => panic!("single"),
    }
}

fn mailbox(entry: &AddressEntry) -> (Option<&[u8]>, &[u8], &[u8]) {
    match entry {
        AddressEntry::Mailbox(a) => parts(a),
        AddressEntry::Group { .. } => panic!("group"),
    }
}

fn parts(a: &Address) -> (Option<&[u8]>, &[u8], &[u8]) {
    (
        a.name.as_deref(),
        a.mailbox.as_deref().unwrap(),
        a.host.as_deref().unwrap(),
    )
}

#[test]
fn envelopes_and_address_groups_are_typed() {
    // The envelope of the example in RFC 9051 section 8.
    let e = envelope(
        "(\"Wed, 17 Jul 1996 02:23:25 -0700 (PDT)\" \"IMAP4rev2 WG mtg summary and minutes\" \
         ((\"Terry Gray\" NIL \"gray\" \"cac.washington.edu\")) \
         ((\"Terry Gray\" NIL \"gray\" \"cac.washington.edu\")) \
         ((\"Terry Gray\" NIL \"gray\" \"cac.washington.edu\")) \
         ((NIL NIL \"imap\" \"cac.washington.edu\")) \
         ((NIL NIL \"minutes\" \"CNRI.Reston.VA.US\")(\"John Klensin\" NIL \"KLENSIN\" \"MIT.EDU\")) \
         NIL NIL \"<B27397-0100000@cac.washington.edu>\")",
    );
    assert_eq!(
        e.subject.as_deref(),
        Some(&b"IMAP4rev2 WG mtg summary and minutes"[..])
    );
    assert_eq!(
        mailbox(&e.from[0]),
        (
            Some(&b"Terry Gray"[..]),
            &b"gray"[..],
            &b"cac.washington.edu"[..]
        )
    );
    assert_eq!(e.cc.len(), 2);
    assert_eq!(mailbox(&e.cc[1]).1, b"KLENSIN");
    assert!(e.bcc.is_empty() && e.in_reply_to.is_none());

    // RFC 5322 group syntax: a NIL host starts and ends a group.
    let e = envelope(
        "(NIL \"\" NIL NIL NIL \
         ((NIL NIL \"team\" NIL)(NIL NIL \"a\" \"x\")(NIL NIL \"b\" \"y\")(NIL NIL NIL NIL)\
         (NIL NIL \"c\" \"z\")(NIL NIL \"empty\" NIL)(NIL NIL NIL NIL)) NIL NIL NIL NIL)",
    );
    assert_eq!(e.subject.as_deref(), Some(&b""[..]));
    assert_eq!(e.to.len(), 3);
    let AddressEntry::Group { name, members } = &e.to[0] else {
        panic!("{:?}", e.to[0]);
    };
    assert_eq!((name.as_slice(), members.len()), (&b"team"[..], 2));
    assert_eq!(parts(&members[1]).1, b"b");
    assert_eq!(mailbox(&e.to[1]).1, b"c");
    assert!(matches!(&e.to[2], AddressEntry::Group { members, .. } if members.is_empty()));

    // A group left open still ends, and a stray end marker is nothing.
    let e = envelope(
        "(NIL NIL ((NIL NIL NIL NIL)(NIL NIL \"g\" NIL)(NIL NIL \"a\" \"x\")) NIL NIL NIL NIL NIL NIL NIL)",
    );
    assert!(matches!(&e.from[..], [AddressEntry::Group { members, .. }] if members.len() == 1));

    for bad in [
        "NIL",
        "(NIL)",
        "(NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL)",
        "(NIL NIL ((NIL NIL \"a\")) NIL NIL NIL NIL NIL NIL NIL)",
        "(NIL NIL (NIL) NIL NIL NIL NIL NIL NIL NIL)",
        "(NIL NIL \"a@b\" NIL NIL NIL NIL NIL NIL NIL)",
        "(date NIL NIL NIL NIL NIL NIL NIL NIL NIL)",
    ] {
        assert!(
            items(&format!("ENVELOPE {bad}"))[0].data().is_err(),
            "{bad}"
        );
    }
}

#[test]
fn body_structures_are_typed_and_unknown_extension_data_is_kept() {
    // The examples of RFC 9051 section 7.5.2.
    let body =
        structure("(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"US-ASCII\") NIL NIL \"7BIT\" 2279 48)");
    let part = single(&body);
    assert_eq!((part.media_type.as_str(), part.size), ("TEXT", 2279));
    assert_eq!(part.kind, PartKind::Text { lines: 48 });
    assert_eq!(
        part.parameters,
        [("CHARSET".to_string(), b"US-ASCII".to_vec())]
    );

    let body = structure(
        "((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"US-ASCII\") NIL NIL \"7BIT\" 1152 23)\
         (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"US-ASCII\" \"NAME\" \"cc.diff\") \
         \"<960723163407.20117h@cac.washington.edu>\" \"Compiler diff\" \"BASE64\" 4554 73) \"MIXED\")",
    );
    let m = multipart(&body);
    assert_eq!((m.subtype.as_str(), m.parts.len()), ("MIXED", 2));
    assert_eq!(single(&m.parts[1]).encoding, "BASE64");

    // Extension data in the order given, then data no revision has defined.
    let body = structure(
        "((\"APPLICATION\" \"PDF\" NIL NIL NIL NIL 10 \"md5\" (\"attachment\" (\"filename\" \"a.pdf\")) \
         (\"en\" \"fr\") \"http://x/\" 7 (\"deep\" (NIL 1)) NIL) \"MIXED\" (\"boundary\" \"b\") NIL \"de\" NIL future)",
    );
    let m = multipart(&body);
    assert_eq!(m.extensions.language, [b"de".to_vec()]);
    assert_eq!(m.extensions.unknown.len(), 1);
    let part = single(&m.parts[0]);
    assert_eq!(part.encoding, "7BIT");
    assert_eq!(part.md5.as_deref(), Some(&b"md5"[..]));
    assert_eq!(
        part.extensions.disposition.as_ref().unwrap().kind,
        "attachment"
    );
    assert_eq!(part.extensions.language.len(), 2);
    assert_eq!(part.extensions.location.as_deref(), Some(&b"http://x/"[..]));
    assert_eq!(part.extensions.unknown.len(), 3);

    // An enclosed message carries an envelope and a structure.
    let body = structure(
        "(\"MESSAGE\" \"RFC822\" NIL NIL NIL \"7BIT\" 90 (NIL \"inner\" NIL NIL NIL NIL NIL NIL NIL NIL) \
         (\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 3 1) 7)",
    );
    let PartKind::Message {
        envelope,
        body,
        lines,
    } = &single(&body).kind
    else {
        panic!("not a message");
    };
    assert_eq!(envelope.subject.as_deref(), Some(&b"inner"[..]));
    assert_eq!((single(body).size, *lines), (3, 7));
    // A server that describes message/global as a basic part is believed.
    let body = structure("(\"MESSAGE\" \"GLOBAL\" NIL NIL NIL \"8BIT\" 90)");
    assert_eq!(single(&body).kind, PartKind::Basic);

    // BODY has the same shape without the extensions.
    let got = items("BODY (\"IMAGE\" \"PNG\" NIL NIL NIL \"BASE64\" 5)");
    assert!(matches!(got[0].data().unwrap(), MessageData::Body(_)));

    for bad in [
        "NIL",
        "()",
        "(\"TEXT\")",
        "(\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 5)",
        "(\"TEXT\" \"PLAIN\" (\"odd\") NIL NIL \"7BIT\" 5 1)",
        "(\"A\" \"B\" NIL NIL NIL \"7BIT\" x)",
        "((\"A\" \"B\" NIL NIL NIL \"7BIT\" 1))",
        "(NIL \"B\" NIL NIL NIL \"7BIT\" 1)",
        "(\"A\" \"B\" NIL NIL NIL \"7BIT\" 1 NIL (\"x\"))",
        "(\"MESSAGE\" \"RFC822\" NIL NIL NIL \"7BIT\" 1 (NIL) NIL 1)",
    ] {
        assert!(
            items(&format!("BODYSTRUCTURE {bad}"))[0].data().is_err(),
            "{bad}"
        );
    }

    // A structure nested past what is read is refused without exhausting the stack, even when the caller
    // raised the framer's own limit.
    let mut deep = "(\"A\" \"B\" NIL NIL NIL \"7BIT\" 1)".to_string();
    for _ in 0..500 {
        deep = format!("({deep} \"MIXED\")");
    }
    let limits = Limits {
        depth: 1000,
        ..Limits::default()
    };
    let got = items_with(format!("* 1 FETCH (BODY {deep})\r\n").as_bytes(), limits);
    assert_eq!(got[0].data(), Err(Error::TooLarge(Oversize::Depth)));
}

#[test]
fn binary_sections_sizes_and_literal8_are_typed() {
    let got = items_with(
        b"* 1 FETCH (BINARY[1.2] ~{3}\r\na\0b BINARY.SIZE[1.2] 3 BINARY[]<7> \"x\" BINARY[3] NIL \
          BODY[HEADER.FIELDS (DATE)]<0> {2}\r\nhi UID 9 RFC822.SIZE 9000000000 FLAGS (\\Seen $x) \
          INTERNALDATE \"17-Jul-1996 02:44:25 -0700\" X-NEW (1))\r\n",
        Limits::default(),
    );
    let data: Vec<_> = got.iter().map(|i| i.data().unwrap()).collect();
    assert_eq!(
        data[0],
        MessageData::Binary {
            part: vec![1, 2],
            origin: None,
            content: Content::Octets(b"a\0b"),
            literal8: true,
        }
    );
    assert_eq!(
        data[1],
        MessageData::BinarySize {
            part: vec![1, 2],
            size: 3
        }
    );
    assert_eq!(
        data[2],
        MessageData::Binary {
            part: vec![],
            origin: Some(7),
            content: Content::Octets(b"x"),
            literal8: false,
        }
    );
    assert!(matches!(
        data[3],
        MessageData::Binary {
            content: Content::Nil,
            ..
        }
    ));
    assert_eq!(
        data[4],
        MessageData::Section {
            section: b"HEADER.FIELDS (DATE)",
            origin: Some(0),
            content: Content::Octets(b"hi"),
        }
    );
    assert_eq!(data[5], MessageData::Uid(9));
    assert_eq!(data[6], MessageData::Size(9_000_000_000));
    assert_eq!(
        data[7],
        MessageData::Flags(vec!["\\Seen".into(), "$x".into()])
    );
    assert_eq!(
        data[8],
        MessageData::InternalDate(b"17-Jul-1996 02:44:25 -0700")
    );
    assert_eq!(data[9], MessageData::Other);

    for bad in [
        "BINARY[0] NIL",
        "BINARY[1..2] NIL",
        "BINARY[HEADER] NIL",
        "BINARY[1]<x> NIL",
        "BINARY[1]x NIL",
        "BINARY[1] atom",
        "BINARY.SIZE[1] NIL",
        "BINARY.SIZE[1] 99999999999999999999",
        "BODY[] (1)",
        "UID 0",
        "UID 4294967296",
        "RFC822.SIZE -1",
        "FLAGS NIL",
    ] {
        assert!(items(bad)[0].data().is_err(), "{bad}");
    }
}
