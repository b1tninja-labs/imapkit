//! Writing commands (RFC 9051 sections 2.2.1, 4.3 and 9; RFC 7888) and reading them back.

use imapkit::{
    Command, CommandError, CommandLine, Encoding, Error, FrameEvent, Framer, Limits, NonSync, Value,
};

fn wire(command: &Command, encoding: Encoding) -> Vec<Vec<u8>> {
    command.encode("A001", encoding).unwrap()
}

fn login(user: &[u8], password: &[u8]) -> Command {
    Command::new("LOGIN")
        .unwrap()
        .astring(user)
        .unwrap()
        .astring(password)
        .unwrap()
}

#[test]
fn strings_take_the_shortest_safe_form() {
    let one = |c: &Command| wire(c, Encoding::default()).concat();
    assert_eq!(
        one(&login(b"SMITH", b"SESAME")),
        b"A001 LOGIN SMITH SESAME\r\n"
    );
    assert_eq!(
        one(&login(b"FRED FOOBAR", b"fat man")),
        b"A001 LOGIN \"FRED FOOBAR\" \"fat man\"\r\n"
    );
    assert_eq!(
        one(&login(b"a\"b\\c", b"")),
        b"A001 LOGIN \"a\\\"b\\\\c\" \"\"\r\n"
    );
    assert_eq!(
        one(&login(b"NIL", b"{3}")),
        b"A001 LOGIN \"NIL\" \"{3}\"\r\n"
    );
    assert_eq!(one(&login(b"a]", b"%*")), b"A001 LOGIN a] \"%*\"\r\n");
}

#[test]
fn eight_bit_and_long_values_become_literals() {
    let c = login(b"u", "pässword".as_bytes());
    assert_eq!(
        wire(&c, Encoding::default()),
        [b"A001 LOGIN u {9}\r\n".to_vec(), "pässword\r\n".into()]
    );
    let utf8 = Encoding {
        utf8_quoted: true,
        ..Encoding::default()
    };
    assert_eq!(
        wire(&c, utf8).concat(),
        "A001 LOGIN u \"pässword\"\r\n".as_bytes()
    );
    // Not UTF-8: a literal whatever the server takes.
    assert_eq!(wire(&login(b"u", b"\xff"), utf8).len(), 2);
    let long = vec![b'a'; 2000];
    assert_eq!(wire(&login(b"u", &long), Encoding::default()).len(), 2);
}

#[test]
fn non_synchronizing_literals_follow_the_server() {
    let small = Encoding {
        non_sync: NonSync::Small,
        ..Encoding::default()
    };
    let any = Encoding {
        non_sync: NonSync::Any,
        ..Encoding::default()
    };
    let append = |n: usize| {
        Command::new("APPEND")
            .unwrap()
            .atom("x")
            .unwrap()
            .literal(&vec![b'a'; n])
            .unwrap()
    };
    assert_eq!(wire(&append(4096), small).len(), 1);
    assert!(wire(&append(4096), small)[0].starts_with(b"A001 APPEND x {4096+}\r\n"));
    assert_eq!(wire(&append(4097), small).len(), 2);
    assert_eq!(wire(&append(4097), any).len(), 1);
    assert_eq!(wire(&append(1), Encoding::default()).len(), 2);
}

#[test]
fn injection_is_refused_before_anything_is_written() {
    let start = || Command::new("SELECT").unwrap();
    for evil in [&b"a\r\nA2 DELETE b"[..], b"a\n", b"\r", b"a\0b"] {
        assert_eq!(start().astring(evil), Err(CommandError::ForbiddenOctet));
    }
    for evil in ["a b", "a\r\n", "a)", "a{1}", "\"a\"", "", "\\", "a*"] {
        assert_eq!(start().atom(evil), Err(CommandError::BadToken), "{evil:?}");
    }
    for evil in ["1 2", "1\r\n", "a", ""] {
        assert_eq!(start().sequence_set(evil), Err(CommandError::BadToken));
    }
    for name in ["", "A\r\nB", "UID  FETCH", "NOOP "] {
        assert_eq!(Command::new(name), Err(CommandError::BadToken), "{name:?}");
    }
    for tag in ["", "A+", "A 1", "A\r\n1", "*"] {
        assert_eq!(
            start().encode(tag, Encoding::default()),
            Err(CommandError::BadToken)
        );
    }
    // Message content may hold CRLF, because the octet count covers it.
    assert!(start().literal(b"a\r\nb").is_ok());
    assert_eq!(start().literal(b"\0"), Err(CommandError::ForbiddenOctet));
}

#[test]
fn lists_and_sequence_sets() {
    let c = Command::new("UID FETCH")
        .unwrap()
        .sequence_set("1:4,9:*")
        .unwrap()
        .open()
        .atom("FLAGS")
        .unwrap()
        .open()
        .close()
        .atom("\\Seen")
        .unwrap()
        .close();
    assert_eq!(
        wire(&c, Encoding::default()).concat(),
        b"A001 UID FETCH 1:4,9:* (FLAGS () \\Seen)\r\n"
    );
    let open = Command::new("X").unwrap().open();
    assert_eq!(
        open.encode("A1", Encoding::default()),
        Err(CommandError::Unbalanced)
    );
    let close = Command::new("X").unwrap().close();
    assert_eq!(
        close.encode("A1", Encoding::default()),
        Err(CommandError::Unbalanced)
    );
}

#[test]
fn what_is_written_reads_back_as_the_same_values() {
    let values: [&[u8]; 7] = [
        b"plain",
        b"two words",
        b"",
        b"q\"u\\ote",
        b"{12}",
        "naïve".as_bytes(),
        b"trailing {5}",
    ];
    for non_sync in [NonSync::Never, NonSync::Any] {
        let mut command = Command::new("X").unwrap();
        for v in values {
            command = command.astring(v).unwrap();
        }
        let encoding = Encoding {
            non_sync,
            utf8_quoted: false,
        };
        let mut framer = Framer::commands(Limits::default());
        framer.push(&wire(&command, encoding).concat());
        let frame = loop {
            match framer.next_event().unwrap().unwrap() {
                FrameEvent::Continue => {}
                FrameEvent::Frame(f) => break f,
                other => panic!("{other:?}"),
            }
        };
        let parsed = CommandLine::parse(&frame, &Limits::default()).unwrap();
        let got: Vec<_> = parsed
            .arguments
            .iter()
            .filter_map(Value::as_astring)
            .collect();
        assert_eq!(got, values);
    }
}

fn read(line: &[u8]) -> Result<CommandLine, Error> {
    let mut framer = Framer::commands(Limits::default());
    framer.push(line);
    framer.push(b"\r\n");
    match framer.next_event()? {
        Some(FrameEvent::Frame(f)) => CommandLine::parse(&f, &Limits::default()),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_server_holds_commands_to_the_grammar() {
    let c = read(b"a002 uid fetch 1:* (FLAGS BODY.PEEK[HEADER.FIELDS (DATE)]<0.10>)").unwrap();
    assert_eq!((c.tag.as_str(), c.name.as_str()), ("a002", "UID"));
    assert_eq!(c.arguments.len(), 3);
    assert_eq!(c.arguments[2].as_list().unwrap().len(), 2);
    assert!(read(b"A1 LIST \"\" *").is_ok());
    for bad in [
        &b""[..],
        b"A1",
        b"A1 ",
        b"A1  NOOP",
        b"A1 NOOP ",
        b"A1 LOGIN a  b",
        b"A1 X ( a)",
        b"A1 X (a )",
        b"A1 X (a  b)",
        b"A+ NOOP",
        b"A1 N{OOP",
        b"A1 X caf\xc3\xa9",
    ] {
        assert!(read(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
    }
}

/// No credential in `Debug` output, however the arguments of a command line are reached. A `Vec<u8>` prints as
/// numbers, so those are looked for too.
#[test]
fn printing_the_arguments_of_a_command_line_shows_no_secret() {
    let line = read(b"a LOGIN hunter2 \"hunter2\" (hunter2 {7+}\r\nhunter2)\r\n").unwrap();
    let shown = format!(
        "{line:?} {line:#?} {:?} {:#?} {:?} {:?}",
        line.arguments,
        line.arguments,
        line.arguments.first(),
        &line.arguments[1..],
    );
    assert!(!shown.contains("hunter"), "{shown}");
    let digits: String = shown.split_whitespace().collect();
    assert!(!digits.contains("104,117,110"), "{shown}");
    // The shape is still there, and so is the content for whoever asks for it.
    assert!(
        shown.contains("Quoted(..)") && shown.contains("List(["),
        "{shown}"
    );
    assert_eq!(line.arguments[0].as_astring(), Some(&b"hunter2"[..]));
}
