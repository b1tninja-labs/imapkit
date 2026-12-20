//! Sans-I/O IMAP protocol library: `IMAP4rev2` (RFC 9051) and what a client needs to talk to `IMAP4rev1`
//! (RFC 3501) servers.
//!
//! The caller moves octets. [`Framer`] cuts them into whole commands or responses, literals included;
//! [`Response`] and [`CommandLine`] parse one of them; [`Command`] writes one; [`Client`] ties these together
//! as the client end of a session, and [`Server`] as the server end. [`Response::encode`] writes what a server
//! sends.
//!
//! [`Client`] pipelines commands and names each with a [`Tag`]. [`FetchAttribute`] and [`SearchKey`] say what to
//! ask for; [`FetchItem::data`] types what comes back; [`sasl`] holds the mechanisms.

#![no_std]

extern crate alloc;

mod client;
mod command;
mod error;
mod fetch;
mod frame;
mod message;
mod response;
mod search;
mod server;
mod utf7;
mod value;
mod write;

/// The SASL mechanisms that [`Client::authenticate_sasl`] drives.
pub use mxkit_sasl as sasl;

pub use client::{
    AppendOptions, Client, ClientError, CommandKind, Event, IDLE_RENEW_AFTER, ListReturn,
    ListSelect, Mailbox, MailboxName, Qresync, Reply, SearchResult, SelectOptions, State,
    StatusItem, StoreAction, Tag, Transport,
};
pub use command::{Command, CommandError, CommandLine, Encoding, NonSync};
pub use error::{Error, Oversize};
pub use fetch::{FetchAttribute, Partial, Section, SectionText};
pub use frame::{Frame, FrameEvent, Framer, Limits};
pub use message::{
    Address, AddressEntry, BodyStructure, Content, Disposition, Envelope, Extensions, MessageData,
    Multipart, Parameters, PartKind, SinglePart,
};
pub use mxkit_core::LineError;
pub use response::{
    Code, Data, Esearch, FetchItem, IdField, MailboxList, MailboxStatus, Namespace, Namespaces,
    Response, SpecialUse, Status, StatusLine, Tagged,
};
pub use search::{Date, DateTime, SearchKey};
pub use server::{AuthData, LiteralGate, Server, ServerConfig, ServerError, ServerEvent};
pub use utf7::{NameError, decode_mailbox_name, encode_mailbox_name};
pub use value::Value;
pub use write::ResponseError;
