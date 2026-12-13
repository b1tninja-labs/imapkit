//! What a `FETCH` command asks for (RFC 9051 section 6.4.5).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::command::{CommandError, is_atom_char};

/// A part of a section specification that is not a number (RFC 9051 section 6.4.5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SectionText {
    /// `HEADER`.
    Header,
    /// `HEADER.FIELDS`: only these fields.
    HeaderFields(Vec<String>),
    /// `HEADER.FIELDS.NOT`: all but these fields.
    HeaderFieldsNot(Vec<String>),
    /// `TEXT`: the body without the header.
    Text,
    /// `MIME`: the MIME header of a part.
    Mime,
}

/// A body section: a part number and what of it. The default is the whole message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Section {
    /// The part number, such as `[4, 2]` for part `4.2`; empty for the message itself.
    pub part: Vec<u32>,
    /// What of the part, or all of it.
    pub text: Option<SectionText>,
}

/// A range of octets of a section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Partial {
    /// The first octet, counting from zero.
    pub offset: u64,
    /// The most octets wanted, at least one.
    pub length: u64,
}

/// One data item to fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchAttribute {
    /// `ENVELOPE`.
    Envelope,
    /// `FLAGS`.
    Flags,
    /// `INTERNALDATE`.
    InternalDate,
    /// `RFC822.SIZE`.
    Size,
    /// `UID`.
    Uid,
    /// `MODSEQ` (RFC 7162 section 3.1.4.2), of `CONDSTORE`.
    ModSeq,
    /// `BODY`, the structure without extension data.
    Body,
    /// `BODYSTRUCTURE`.
    BodyStructure,
    /// `BODY[section]<partial>`, or `BODY.PEEK` which leaves `\Seen` alone.
    Section {
        /// The section.
        section: Section,
        /// A range of it, or all of it.
        partial: Option<Partial>,
        /// Whether to leave `\Seen` alone.
        peek: bool,
    },
    /// `BINARY[part]<partial>` or `BINARY.PEEK`: a part with its transfer encoding removed.
    Binary {
        /// The part number; empty for the whole message.
        part: Vec<u32>,
        /// A range of the decoded octets, or all of them.
        partial: Option<Partial>,
        /// Whether to leave `\Seen` alone.
        peek: bool,
    },
    /// `BINARY.SIZE[part]`.
    BinarySize(Vec<u32>),
}

impl FetchAttribute {
    /// Whether it needs the `BINARY` extension.
    pub(crate) fn is_binary(&self) -> bool {
        matches!(self, Self::Binary { .. } | Self::BinarySize(_))
    }

    /// The item as it goes on the wire.
    pub(crate) fn wire(&self) -> Result<Vec<u8>, CommandError> {
        let mut out = String::new();
        match self {
            Self::Envelope => out.push_str("ENVELOPE"),
            Self::Flags => out.push_str("FLAGS"),
            Self::InternalDate => out.push_str("INTERNALDATE"),
            Self::Size => out.push_str("RFC822.SIZE"),
            Self::Uid => out.push_str("UID"),
            Self::ModSeq => out.push_str("MODSEQ"),
            Self::Body => out.push_str("BODY"),
            Self::BodyStructure => out.push_str("BODYSTRUCTURE"),
            Self::Section {
                section,
                partial,
                peek,
            } => {
                out.push_str(if *peek { "BODY.PEEK[" } else { "BODY[" });
                write_section(&mut out, section)?;
                out.push(']');
                write_partial(&mut out, *partial)?;
            }
            Self::Binary {
                part,
                partial,
                peek,
            } => {
                out.push_str(if *peek { "BINARY.PEEK[" } else { "BINARY[" });
                write_part(&mut out, part)?;
                out.push(']');
                write_partial(&mut out, *partial)?;
            }
            Self::BinarySize(part) => {
                out.push_str("BINARY.SIZE[");
                write_part(&mut out, part)?;
                out.push(']');
            }
        }
        Ok(out.into_bytes())
    }
}

fn write_part(out: &mut String, part: &[u32]) -> Result<(), CommandError> {
    for (i, &n) in part.iter().enumerate() {
        if n == 0 {
            return Err(CommandError::BadToken);
        }
        let dot = if i == 0 { "" } else { "." };
        // Writing to a String cannot fail.
        let _ = write!(out, "{dot}{n}");
    }
    Ok(())
}

fn write_section(out: &mut String, section: &Section) -> Result<(), CommandError> {
    write_part(out, &section.part)?;
    let Some(text) = &section.text else {
        return Ok(());
    };
    if !section.part.is_empty() {
        out.push('.');
    }
    let (name, fields) = match text {
        SectionText::Header => ("HEADER", None),
        SectionText::HeaderFields(f) => ("HEADER.FIELDS", Some(f)),
        SectionText::HeaderFieldsNot(f) => ("HEADER.FIELDS.NOT", Some(f)),
        SectionText::Text => ("TEXT", None),
        // The MIME header belongs to a part, never to the message itself.
        SectionText::Mime if section.part.is_empty() => return Err(CommandError::BadToken),
        SectionText::Mime => ("MIME", None),
    };
    out.push_str(name);
    let Some(fields) = fields else {
        return Ok(());
    };
    // Header field names are atoms in every message that follows RFC 5322; others are not asked for.
    let is_name = |f: &String| !f.is_empty() && f.bytes().all(|b| is_atom_char(b) && b != b':');
    if fields.is_empty() || !fields.iter().all(is_name) {
        return Err(CommandError::BadToken);
    }
    out.push_str(" (");
    out.push_str(&fields.join(" "));
    out.push(')');
    Ok(())
}

fn write_partial(out: &mut String, partial: Option<Partial>) -> Result<(), CommandError> {
    let Some(Partial { offset, length }) = partial else {
        return Ok(());
    };
    // `number64` and `nz-number64` are at most 63 bits.
    if length == 0 || i64::try_from(offset).is_err() || i64::try_from(length).is_err() {
        return Err(CommandError::BadToken);
    }
    let _ = write!(out, "<{offset}.{length}>");
    Ok(())
}
