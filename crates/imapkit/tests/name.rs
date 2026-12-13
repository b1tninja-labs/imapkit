//! Modified UTF-7 mailbox names (RFC 9051 appendix A.1).

use imapkit::{NameError, decode_mailbox_name, encode_mailbox_name};

#[test]
fn modified_utf7_is_converted_both_ways_and_only_in_its_canonical_form() {
    // The examples of RFC 9051 appendix A.1.
    for wire in [
        "~peter/mail/&U,BTFw-/&ZeVnLIqe-",
        "&Jjo-!",
        "&U,BTF2XlZyyKng-",
    ] {
        let name = decode_mailbox_name(wire.as_bytes()).unwrap();
        assert!(!name.is_ascii(), "{wire}");
        assert_eq!(encode_mailbox_name(&name).unwrap(), wire);
    }
    assert_eq!(decode_mailbox_name(b"&Jjo-!").unwrap(), "\u{263a}!");
    assert_eq!(
        decode_mailbox_name(b"&Jjo!"),
        Err(NameError::Unterminated),
        "no shift back before the !"
    );
    assert_eq!(
        decode_mailbox_name(b"&U,BTFw-&ZeVnLIqe-"),
        Err(NameError::SuperfluousShift)
    );
    // Printable ASCII stands for itself; `&` is `&-`.
    assert_eq!(encode_mailbox_name("a&b ~\\/+").unwrap(), "a&-b ~\\/+");
    assert_eq!(decode_mailbox_name(b"a&-b ~\\/+").unwrap(), "a&b ~\\/+");
    // `&AEE-` is "A" in base64, and `&ACY-` is "&".
    for wire in [&b"&AEE-"[..], b"&ACY-", b"&Jjo-&AEE-"] {
        assert!(decode_mailbox_name(wire).is_err(), "{wire:?}");
    }
    assert_eq!(decode_mailbox_name(b"&AEE-"), Err(NameError::EncodedAscii));
    // A literal `&` between shifts, and a shift after it, are not superfluous.
    let name = "\u{e9}&\u{e9}";
    let wire = encode_mailbox_name(name).unwrap();
    assert_eq!(decode_mailbox_name(wire.as_bytes()).unwrap(), name);
}

#[test]
fn every_scalar_range_survives_the_round_trip() {
    for name in [
        "\u{1}\u{1f}\u{7f}",
        "\u{80}x\u{7ff}y\u{800}",
        "\u{ffff}\u{10000}\u{10ffff}",
        "\u{1f600}\u{1f600}\u{1f600}",
        "",
    ] {
        let wire = encode_mailbox_name(name).unwrap();
        assert!(wire.bytes().all(|b| (0x20..=0x7e).contains(&b)), "{wire}");
        assert_eq!(
            decode_mailbox_name(wire.as_bytes()).unwrap(),
            name,
            "{wire}"
        );
    }
}

#[test]
fn hostile_names_are_refused() {
    for (wire, error) in [
        (&b"\xc3\xa9"[..], NameError::Octet),
        (b"a\x01", NameError::Octet),
        (b"a\x7f", NameError::Octet),
        (b"&Jj/-", NameError::Octet),
        (b"&Jj==-", NameError::Octet),
        (b"&", NameError::Unterminated),
        // One digit: not one unit. A whole extra digit, and padding bits that are set.
        (b"&J-", NameError::Utf16),
        (b"&JjoA-", NameError::Utf16),
        (b"&Jjp-", NameError::Utf16),
        // A lone surrogate, U+D800.
        (b"&2AA-", NameError::Utf16),
        // U+0000, U+000D and U+000A.
        (b"&AAA-", NameError::ForbiddenCharacter),
        (b"&AA0-", NameError::ForbiddenCharacter),
        (b"&AAo-", NameError::ForbiddenCharacter),
    ] {
        assert_eq!(decode_mailbox_name(wire), Err(error), "{wire:?}");
    }
    for name in ["a\0", "a\r", "a\nA9 DELETE x"] {
        assert_eq!(
            encode_mailbox_name(name),
            Err(NameError::ForbiddenCharacter)
        );
    }
    // Every short octet string is either refused or canonical.
    let alphabet = b"&-,A2+J 9\x80";
    for n in 0..6u32 {
        for mut i in 0..alphabet.len().pow(n) {
            let wire: Vec<u8> = (0..n)
                .map(|_| {
                    let b = alphabet[i % alphabet.len()];
                    i /= alphabet.len();
                    b
                })
                .collect();
            if let Ok(name) = decode_mailbox_name(&wire) {
                assert_eq!(encode_mailbox_name(&name).unwrap().as_bytes(), wire);
            }
        }
    }
}
