//! Sans-I/O IMAP protocol library: `IMAP4rev2` (RFC 9051) and what a client needs to talk to `IMAP4rev1`
//! (RFC 3501) servers.
//!
//! The caller moves octets. [`Framer`] cuts them into whole commands or responses, literals included;
//! [`Response`] and [`CommandLine`] parse one of them; [`Command`] writes one; [`Client`] ties these together
//! as the client end of a session.

#![no_std]

extern crate alloc;

mod client;
mod command;
mod error;
mod frame;
mod response;
mod value;

pub use client::{Client, ClientError, CommandKind, Event, Mailbox, State, Transport};
pub use command::{Command, CommandError, CommandLine, Encoding, NonSync};
pub use error::{Error, Oversize};
pub use frame::{Frame, FrameEvent, Framer, Limits};
pub use mailkit_core::LineError;
pub use response::{
    Code, Data, Esearch, FetchItem, MailboxList, Response, Status, StatusLine, Tagged,
};
pub use value::Value;
