//! Modified UTF-7, the form of an international mailbox name on an `IMAP4rev1` server (RFC 9051 appendix
//! A.1).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Why a mailbox name was refused. It carries none of the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    /// An octet that may not stand for itself, or one outside the modified base64 alphabet in a shift.
    Octet,
    /// A shift that does not end with `-`.
    Unterminated,
    /// Two shifts in a row where one would do.
    SuperfluousShift,
    /// Modified base64 standing for a printable US-ASCII character.
    EncodedAscii,
    /// Base64 that is not whole UTF-16: left over bits or an unpaired surrogate.
    Utf16,
    /// NUL, CR or LF in the name.
    ForbiddenCharacter,
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Octet => "octet not allowed in a modified UTF-7 name",
            Self::Unterminated => "unterminated shift in a mailbox name",
            Self::SuperfluousShift => "superfluous shift in a mailbox name",
            Self::EncodedAscii => "printable US-ASCII encoded in a mailbox name",
            Self::Utf16 => "not whole UTF-16 in a mailbox name",
            Self::ForbiddenCharacter => "NUL, CR or LF in a mailbox name",
        })
    }
}

impl core::error::Error for NameError {}

/// The base64 alphabet with `,` in place of `/`.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

/// Whether `c` stands for itself (or, for `&`, is written `&-`).
fn is_direct(c: char) -> bool {
    matches!(c, ' '..='~')
}

fn forbidden(c: char) -> bool {
    matches!(c, '\0' | '\r' | '\n')
}

/// Write `name` in modified UTF-7.
///
/// # Errors
///
/// [`NameError::ForbiddenCharacter`] for NUL, CR or LF.
pub fn encode_mailbox_name(name: &str) -> Result<String, NameError> {
    if name.chars().any(forbidden) {
        return Err(NameError::ForbiddenCharacter);
    }
    let mut out = String::with_capacity(name.len());
    let mut chars = name.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '&' {
            out.push_str("&-");
        } else if is_direct(c) {
            out.push(c);
        } else {
            let mut run = Vec::new();
            let mut next = Some(c);
            while let Some(c) = next {
                run.extend_from_slice(c.encode_utf16(&mut [0; 2]));
                next = chars.next_if(|&c| !is_direct(c));
            }
            shift(&mut out, &run);
        }
    }
    Ok(out)
}

/// One `&...-` run.
fn shift(out: &mut String, units: &[u16]) {
    let digit = |v: u32| char::from(ALPHABET[(v & 0x3f) as usize]);
    let (mut acc, mut bits) = (0u32, 0u32);
    out.push('&');
    for &unit in units {
        acc = (acc << 16 | u32::from(unit)) & 0x003f_ffff;
        bits += 16;
        while bits >= 6 {
            bits -= 6;
            out.push(digit(acc >> bits));
        }
    }
    if bits > 0 {
        out.push(digit(acc << (6 - bits)));
    }
    out.push('-');
}

/// Read a modified UTF-7 name. Only the one canonical form of each name is accepted, so that a name read and
/// written again is the same octets, and the same mailbox.
///
/// # Errors
///
/// [`NameError`] for anything else: a superfluous shift, printable US-ASCII in base64, an unterminated shift,
/// an octet outside `0x20` to `0x7e`, broken UTF-16, or NUL, CR or LF.
pub fn decode_mailbox_name(wire: &[u8]) -> Result<String, NameError> {
    let mut out = String::with_capacity(wire.len());
    let mut rest = wire;
    // Whether the octets just consumed were a base64 shift.
    let mut shifted = false;
    while let Some((&b, tail)) = rest.split_first() {
        rest = tail;
        if b != b'&' {
            if !is_direct(char::from(b)) {
                return Err(NameError::Octet);
            }
            out.push(char::from(b));
            shifted = false;
            continue;
        }
        let end = rest
            .iter()
            .position(|&b| b == b'-')
            .ok_or(NameError::Unterminated)?;
        let (run, tail) = rest.split_at(end);
        rest = &tail[1..];
        if run.is_empty() {
            out.push('&');
            shifted = false;
        } else if shifted {
            return Err(NameError::SuperfluousShift);
        } else {
            unshift(&mut out, run)?;
            shifted = true;
        }
    }
    Ok(out)
}

/// The characters of one run of modified base64.
fn unshift(out: &mut String, run: &[u8]) -> Result<(), NameError> {
    let mut units = Vec::with_capacity(run.len() * 3 / 8 + 1);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in run {
        let v = ALPHABET
            .iter()
            .zip(0u32..)
            .find_map(|(&a, v)| (a == b).then_some(v))
            .ok_or(NameError::Octet)?;
        acc = (acc << 6 | v) & 0x003f_ffff;
        bits += 6;
        if bits >= 16 {
            bits -= 16;
            units.push(u16::try_from(acc >> bits & 0xffff).map_err(|_| NameError::Utf16)?);
        }
    }
    // Padding is zero bits, and fewer of them than one base64 digit holds.
    if bits >= 6 || acc & ((1 << bits) - 1) != 0 {
        return Err(NameError::Utf16);
    }
    for c in char::decode_utf16(units) {
        let c = c.map_err(|_| NameError::Utf16)?;
        if forbidden(c) {
            return Err(NameError::ForbiddenCharacter);
        }
        if is_direct(c) {
            return Err(NameError::EncodedAscii);
        }
        out.push(c);
    }
    Ok(())
}
