//! Garbage and truncation: whatever arrives, nothing panics and nothing grows without bound.

use imapkit::sasl::{ScramClient, ScramHash};
use imapkit::{
    Client, CommandLine, Data, FrameEvent, Framer, Limits, Response, StatusItem, Transport,
};

struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % below as u64).unwrap()
    }
}

/// Fragments that lead deep into the grammar.
const PIECES: &[&str] = &[
    "* ",
    "A1 ",
    "+ ",
    "OK ",
    "NO ",
    "BYE ",
    "[",
    "]",
    "(",
    ")",
    "\"",
    "\\",
    " ",
    " ",
    "\r\n",
    "\r\n",
    "\r",
    "\n",
    "{3}",
    "{2+}",
    "~{1}",
    "{999999999999}",
    "}",
    "{",
    "1 ",
    "0",
    "4294967295",
    "FETCH ",
    "LIST ",
    "ESEARCH ",
    "SEARCH ",
    "CAPABILITY ",
    "FLAGS ",
    "EXISTS",
    "NIL",
    "BODY[",
    "TAG",
    "STATUS ",
    "ENABLED ",
    "MESSAGES ",
    "ALL ",
    ":",
    ",",
    "UIDNEXT ",
    "COPYUID ",
    "PERMANENTFLAGS ",
    "NAMESPACE ",
    "VANISHED ",
    "(EARLIER) ",
    "MODSEQ ",
    "HIGHESTMODSEQ ",
    "MODIFIED ",
    "ID ",
    "\0",
    "\u{e9}",
    "x",
];

fn garbage(rng: &mut Xorshift) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..rng.next(60) {
        if rng.next(10) == 0 {
            out.push(rng.next(256).to_le_bytes()[0]);
        } else {
            out.extend_from_slice(PIECES[rng.next(PIECES.len())].as_bytes());
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

#[test]
fn garbage_never_panics() {
    let limits = Limits {
        line: 200,
        literal: 64,
        total: 400,
        nodes: 40,
        depth: 4,
        ..Limits::default()
    };
    let mut rng = Xorshift(0x1234_5678_9abc_def1);
    let (mut parsed, mut commands) = (0u32, 0u32);
    for _ in 0..30_000 {
        let input = garbage(&mut rng);
        let step = 1 + rng.next(16);
        for server_side in [false, true] {
            let mut framer = if server_side {
                Framer::commands(limits)
            } else {
                Framer::responses(limits).stream_sections_over(2)
            };
            for piece in input.chunks(step) {
                framer.push(piece);
                loop {
                    match framer.next_event() {
                        Ok(Some(FrameEvent::Frame(f))) if server_side => {
                            commands += u32::from(CommandLine::parse(&f, &limits).is_ok());
                        }
                        Ok(Some(FrameEvent::Frame(f))) => {
                            parsed += u32::from(Response::parse(&f, &limits).is_ok());
                        }
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => break,
                    }
                }
                assert!(framer.buffered() <= limits.total + step);
            }
        }
        let mut client = Client::new(Transport::Tls, limits).stream_sections_over(2);
        let _ = client.receive(b"* PREAUTH [CAPABILITY IMAP4rev2] x\r\n");
        let _ = client.poll();
        let _ = client.select(b"INBOX");
        let _ = client.receive(&input);
        while let Ok(Some(_)) = client.poll() {}
        // The same with commands in flight that collect what arrives.
        let mut client = Client::new(Transport::Tls, limits);
        let _ = client.receive(b"* PREAUTH [CAPABILITY IMAP4rev2] x\r\n");
        let _ = client.poll();
        let _ = client.list("", "*");
        let _ = client.status("x", &[StatusItem::Messages]);
        let _ = client.receive(&input);
        while let Ok(Some(_)) = client.poll() {}
        // And with a SASL exchange under way.
        let mut client = Client::new(Transport::Tls, limits);
        let _ = client.receive(b"* OK [CAPABILITY IMAP4rev2] x\r\n");
        let _ = client.poll();
        let scram = ScramClient::new(ScramHash::Sha256, "user", "pencil", "clientnonce0123456789");
        let _ = client.authenticate_sasl(scram.unwrap());
        let _ = client.receive(&input);
        while let Ok(Some(_)) = client.poll() {}
    }
    // The sweep reaches the parsers, not only the framer.
    assert!(parsed > 100 && commands > 100, "{parsed} {commands}");
}

#[test]
fn every_truncation_waits_or_fails() {
    let input: &[u8] =
        b"* 12 FETCH (FLAGS (\\Seen) BODY[1] {5}\r\nab\r\nc ENVELOPE (NIL \"a\\\"b\"))\r\n";
    let limits = Limits::default();
    for cut in 0..input.len() {
        let mut framer = Framer::responses(limits);
        framer.push(&input[..cut]);
        assert_eq!(framer.next_event(), Ok(None), "cut {cut}");
    }
}

#[test]
fn an_announced_literal_is_not_allocated_up_front() {
    let limits = Limits {
        literal: usize::MAX,
        total: usize::MAX,
        ..Limits::default()
    };
    let mut framer = Framer::responses(limits);
    framer.push(format!("* 1 FETCH (BODY[] {{{}}}\r\nabc", usize::MAX / 2).as_bytes());
    assert_eq!(framer.next_event(), Ok(None));
    assert_eq!(framer.buffered(), 0);
}

#[test]
fn garbage_attributes_never_panic() {
    const NAMES: &[&str] = &[
        "ENVELOPE ",
        "BODY ",
        "BODYSTRUCTURE ",
        "FLAGS ",
        "UID ",
        "BODY[1]<",
        "BINARY[",
        "BINARY.SIZE[1] ",
    ];
    const VALUES: &[&str] = &[
        "(",
        "(",
        "(",
        ")",
        ")",
        " ",
        " ",
        " ",
        "NIL",
        "\"a\"",
        "1",
        "\"TEXT\"",
        "\"MESSAGE\"",
        "\"RFC822\"",
        "]",
        "<",
        ">",
        ".",
    ];
    let limits = Limits::default();
    let mut rng = Xorshift(0x0bad_5eed_0bad_5eed);
    let mut typed = 0u32;
    for _ in 0..30_000 {
        let mut input = "* 1 FETCH (".to_string();
        input.push_str(NAMES[rng.next(NAMES.len())]);
        for _ in 0..rng.next(12) {
            input.push_str(VALUES[rng.next(VALUES.len())]);
        }
        input.push_str(")\r\n");
        let mut framer = Framer::responses(limits);
        framer.push(input.as_bytes());
        let Ok(Some(FrameEvent::Frame(frame))) = framer.next_event() else {
            continue;
        };
        if let Ok(Response::Untagged(Data::Fetch { items, .. })) = Response::parse(&frame, &limits)
        {
            typed += items
                .iter()
                .map(|i| u32::from(i.data().is_ok()))
                .sum::<u32>();
        }
    }
    // Some of it is well formed, so the sweep reaches the success paths too.
    assert!(typed > 100, "{typed}");
}

/// The same for a reader that streams body sections: a long sequence number is not reread for each literal.
#[test]
fn a_long_sequence_number_does_not_slow_each_streamed_literal() {
    let mut input = format!("* {}1 FETCH (", "0".repeat(200_000)).into_bytes();
    input.extend_from_slice("BODY[] {1}\r\nx ".repeat(5_000).as_bytes());
    input.extend_from_slice(b"UID 1)\r\n");
    let mut framer = Framer::responses(Limits::default()).stream_sections_over(0);
    framer.push(&input);
    let started = std::time::Instant::now();
    while framer.next_event().unwrap().is_some() {}
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}
