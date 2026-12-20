//! Framing: lines, literals and limits (RFC 9051 sections 2.2 and 4.3, RFC 7888).

use imapkit::{
    Command, CommandLine, Content, Data, Encoding, Error, FrameEvent, Framer, Limits, MessageData,
    Oversize, Response, Value,
};
use mxkit_core::LineError;

/// Push `input` in pieces of `step` octets and collect every event.
fn run(mut framer: Framer, input: &[u8], step: usize) -> Result<Vec<FrameEvent>, Error> {
    let mut out = Vec::new();
    for piece in input.chunks(step) {
        framer.push(piece);
        while let Some(event) = framer.next_event()? {
            out.push(event);
        }
    }
    Ok(out)
}

fn command_of(event: &FrameEvent) -> CommandLine {
    let FrameEvent::Frame(frame) = event else {
        panic!("not a frame");
    };
    CommandLine::parse(frame, &Limits::default()).unwrap()
}

fn responses() -> Framer {
    Framer::responses(Limits::default())
}

#[test]
fn literals_survive_any_split() {
    // RFC 9051 section 7.6 shows this command; the literal octets are not lines.
    let input = b"* 1 FETCH (BODY[] {11}\r\nab\r\ncd)\r\n\r\n UID 7)\r\nA1 OK done\r\n";
    let whole = run(responses(), input, input.len()).unwrap();
    assert_eq!(whole.len(), 2);
    for step in 1..input.len() {
        assert_eq!(run(responses(), input, step).unwrap(), whole, "step {step}");
    }
    for cut in 0..input.len() {
        let mut framer = responses();
        let mut got = Vec::new();
        for piece in [&input[..cut], &input[cut..]] {
            framer.push(piece);
            while let Some(e) = framer.next_event().unwrap() {
                got.push(e);
            }
        }
        assert_eq!(got, whole, "cut {cut}");
    }
}

#[test]
fn synchronizing_literals_ask_for_a_continuation() {
    // RFC 9051 section 7.6.
    let mut framer = Framer::commands(Limits::default());
    framer.push(b"A001 LOGIN {11}\r\n");
    assert_eq!(framer.next_event().unwrap(), Some(FrameEvent::Continue));
    assert_eq!(framer.next_event().unwrap(), None);
    framer.push(b"FRED FOOBAR {7}\r\n");
    assert_eq!(framer.next_event().unwrap(), Some(FrameEvent::Continue));
    framer.push(b"fat man\r\n");
    let command = command_of(&framer.next_event().unwrap().unwrap());
    assert_eq!(command.name, "LOGIN");
    let args: Vec<_> = command
        .arguments
        .iter()
        .filter_map(Value::as_astring)
        .collect();
    assert_eq!(args, [&b"FRED FOOBAR"[..], b"fat man"]);
}

#[test]
fn non_synchronizing_literals_do_not_wait() {
    // RFC 7888 section 3.
    let input = b"A001 LOGIN {11+}\r\nFRED FOOBAR {7+}\r\nfat man\r\n";
    for step in [1, 3, input.len()] {
        let events = run(Framer::commands(Limits::default()), input, step).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(command_of(&events[0]).arguments.len(), 2);
    }
}

#[test]
fn a_server_must_not_send_non_synchronizing_literals() {
    assert_eq!(
        run(responses(), b"* 1 FETCH (BODY[] {1+}\r\na)\r\n", 64),
        Err(Error::Syntax("non-synchronizing literal from a server"))
    );
}

#[test]
fn status_text_ending_in_a_brace_is_not_a_literal() {
    for line in [
        &b"* OK ready {5}\r\n"[..],
        b"* no [ALERT] see {5}\r\n",
        b"* BYE {99}\r\n",
        b"A1 NO bad name {5}\r\n",
        b"+ go {5}\r\n",
    ] {
        let input = [line, b"A2 OK next\r\n"].concat();
        let events = run(responses(), &input, 1).unwrap();
        assert_eq!(events.len(), 2, "{}", String::from_utf8_lossy(line));
    }
}

#[test]
fn binary_literals_may_hold_nul_and_others_in_commands_may_not() {
    let events = run(responses(), b"* 1 FETCH (BINARY[1] ~{3}\r\na\0b)\r\n", 1).unwrap();
    assert_eq!(events.len(), 1);
    let commands = || Framer::commands(Limits::default());
    // The octets are counted, so a NUL ends the command and not the session: the next command is read as usual,
    // however the input is split, and nothing of the content is in the event.
    let input = b"A1 APPEND x {3+}\r\na\0b\r\nA2 NOOP\r\n";
    for step in [1, 2, 7, input.len()] {
        let events = run(commands(), input, step).unwrap();
        assert!(
            matches!(&events[0], FrameEvent::NulInLiteral { line } if line == b"A1 APPEND x "),
            "{events:?}"
        );
        assert_eq!(events.len(), 2, "{events:?}");
        assert_eq!(command_of(&events[1]).name, "NOOP");
    }
    assert_eq!(
        run(commands(), b"A1 APPEND x ~{3+}\r\na\0b\r\n", 64).map(|e| e.len()),
        Ok(1)
    );
    assert_eq!(
        run(responses(), b"* OK a\0b\r\n", 64),
        Err(Error::Syntax("NUL in a line"))
    );
}

#[test]
fn bare_cr_and_lf_are_refused_and_the_error_stays() {
    for (input, error) in [
        (&b"* OK a\nb\r\n"[..], LineError::BareLf),
        (b"* OK a\rb\r\n", LineError::BareCr),
    ] {
        let mut framer = responses();
        framer.push(input);
        assert_eq!(framer.next_event(), Err(Error::Line(error)));
        framer.push(b"A1 OK x\r\n");
        assert_eq!(framer.next_event(), Err(Error::Line(error)));
    }
}

#[test]
fn line_literal_and_total_limits() {
    let limits = Limits {
        line: 32,
        literal: 16,
        total: 48,
        non_sync_literal: 8,
        ..Limits::default()
    };
    let r = |input: &[u8]| run(Framer::responses(limits), input, 1);
    let too_large = |what| Err(Error::TooLarge(what));
    assert_eq!(
        r(&[b'a'; 40]),
        Err(Error::Line(LineError::TooLong { limit: 32 }))
    );
    // Refused on the announcement, before any of it arrives.
    assert_eq!(r(b"* 1 FETCH (X {17}\r\n"), too_large(Oversize::Literal));
    assert_eq!(
        r(b"* 1 X {99999999999999999999}\r\n"),
        too_large(Oversize::Literal)
    );
    assert_eq!(
        r(b"* 1 X {16}\r\n0123456789abcdef {16}\r\n"),
        too_large(Oversize::Total)
    );
    assert_eq!(
        r(b"* 1 X {8}\r\n01234567 {8}\r\n01234567 aaaaaaaaaaaaaaaa\r\n"),
        too_large(Oversize::Total)
    );
    // The total is per response, not per connection.
    assert_eq!(
        r(b"* 1 X {16}\r\n0123456789abcdef\r\n* 1 X {16}\r\n0123456789abcdef\r\n").map(|e| e.len()),
        Ok(2)
    );
    assert_eq!(
        run(Framer::commands(limits), b"A1 X {9+}\r\n", 1),
        too_large(Oversize::Literal)
    );
}

#[test]
fn literal_count_is_bounded() {
    let limits = Limits {
        nodes: 3,
        ..Limits::default()
    };
    let input = b"* 1 X {0}\r\n {0}\r\n {0}\r\n {0}\r\n\r\n";
    assert_eq!(
        run(Framer::responses(limits), input, 64),
        Err(Error::TooLarge(Oversize::Nodes))
    );
}

#[test]
fn frame_debug_shows_no_content() {
    let mut framer = Framer::commands(Limits::default());
    framer.push(b"A1 LOGIN fred {6+}\r\nsecret\r\n");
    let event = framer.next_event().unwrap().unwrap();
    let shown = format!("{event:?} {framer:?} {:?}", command_of(&event));
    assert!(
        !shown.contains("secret") && !shown.contains("fred"),
        "{shown}"
    );
    let command = Command::new("LOGIN")
        .unwrap()
        .astring(b"fred")
        .unwrap()
        .astring(b"secret")
        .unwrap();
    let shown = format!("{command:?}");
    assert!(!shown.contains("secret"), "{shown}");
    assert_eq!(command.encode("A1", Encoding::default()).unwrap().len(), 1);
}

/// Feed `input` in pieces of `step` octets and collect what comes out, noting the most that was ever buffered.
fn stream(input: &[u8], step: usize, limits: Limits) -> (Vec<FrameEvent>, usize) {
    let mut framer = Framer::responses(limits).stream_sections_over(16);
    let (mut events, mut peak) = (Vec::new(), 0);
    for piece in input.chunks(step) {
        framer.push(piece);
        while let Some(e) = framer.next_event().unwrap() {
            events.push(e);
        }
        peak = peak.max(framer.buffered());
    }
    (events, peak)
}

#[test]
fn a_large_body_is_delivered_in_pieces_without_holding_it() {
    // Larger than the literal and total limits, which bound only what is held.
    let body: Vec<u8> = (0..200_000u32)
        .map(|i| b'a' + u8::try_from(i % 26).unwrap())
        .collect();
    let limits = Limits {
        literal: 100,
        total: 300,
        ..Limits::default()
    };
    let mut input = format!(
        "* 12 FETCH (UID 7 BODY[HEADER.FIELDS (DATE)]<0> {{{}}}\r\n",
        body.len()
    )
    .into_bytes();
    input.extend_from_slice(&body);
    input.extend_from_slice(
        b" FLAGS (\\Seen) BINARY[1] ~{20}\r\n\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0)\r\n",
    );
    // The last step pushes everything at once, which must still come out in pieces.
    for step in [1, 7, 4096, input.len()] {
        let (events, peak) = stream(&input, step, limits);
        // At most a partial line and the last piece pushed: never the literal.
        assert!(peak <= 100 + step, "{peak} buffered at step {step}");
        assert_eq!(
            events[0],
            FrameEvent::LiteralBegin {
                sequence: 12,
                item: b"BODY[HEADER.FIELDS (DATE)]<0>".to_vec(),
                len: 200_000,
            },
            "step {step}"
        );
        let mut got = Vec::new();
        let mut at = 1;
        while let FrameEvent::LiteralData(data) = &events[at] {
            assert!(data.len() <= 64 * 1024);
            got.extend_from_slice(data);
            at += 1;
        }
        assert_eq!(got, body, "step {step}");
        assert!(
            matches!(&events[at], FrameEvent::LiteralBegin { item, len: 20, .. } if item == b"BINARY[1]")
        );
        let Some(FrameEvent::Frame(frame)) = events.last() else {
            panic!("no frame");
        };
        let Ok(Response::Untagged(Data::Fetch { items, .. })) = Response::parse(frame, &limits)
        else {
            panic!("not a FETCH");
        };
        assert_eq!(
            items[1].data().unwrap(),
            MessageData::Section {
                section: b"HEADER.FIELDS (DATE)",
                origin: Some(0),
                content: Content::Streamed(200_000),
            }
        );
        assert!(matches!(
            items[3].data().unwrap(),
            MessageData::Binary {
                content: Content::Streamed(20),
                literal8: true,
                ..
            }
        ));
    }
    assert!(!format!("{:?}", stream(&input, 4096, limits).0).contains("abcdef"));
}

#[test]
fn only_body_sections_are_streamed_and_a_stream_has_its_own_limit() {
    // An envelope member, a mailbox name, a quoted look-alike and an unselected line are held as usual.
    for input in [
        &b"* 1 FETCH (ENVELOPE (NIL {20}\r\nxxxxxxxxxxxxxxxxxxxx NIL))\r\n"[..],
        b"* 1 FETCH (ENVELOPE (\"BODY[]\" {20}\r\nxxxxxxxxxxxxxxxxxxxx NIL))\r\n",
        b"* LIST () \"/\" BODY[] {20}\r\nxxxxxxxxxxxxxxxxxxxx\r\n",
    ] {
        let (events, _) = stream(input, 5, Limits::default());
        assert!(matches!(&events[..], [FrameEvent::Frame(_)]), "{input:?}");
    }
    // A short body is held too.
    let (events, _) = stream(
        b"* 1 FETCH (BODY[] {16}\r\nxxxxxxxxxxxxxxxx)\r\n",
        5,
        Limits::default(),
    );
    assert!(matches!(&events[..], [FrameEvent::Frame(_)]));
    let limits = Limits {
        streamed: 1000,
        ..Limits::default()
    };
    let mut framer = Framer::responses(limits).stream_sections_over(16);
    framer.push(b"* 1 FETCH (BODY[] {1001}\r\n");
    assert_eq!(framer.next_event(), Err(Error::TooLarge(Oversize::Literal)));
}
