//! An IMAP server for mail that `smtpkit-server` delivered: sockets, TLS, limits and configuration around the
//! `imapkit` protocol engine, with identity and mail store supplied through the traits of `mxkit-host`.
//!
//! * [`Settings`]: the configuration file.
//! * [`Host`]: the listeners and their connections.
//! * [`tls`]: the certificate the server presents.
//!
//! The account's folders are one flat namespace (the delimiter is `NIL`), with `INBOX` the delivery folder. Flags are
//! kept in the store at once, and a message is removed from the store only when `EXPUNGE`, `UID EXPUNGE` or `CLOSE`
//! asks, in one call that names the messages the session saw as `\Deleted` and that the store removes only if they
//! still are.

mod budget;
mod config;
mod fetch;
mod guard;
mod host;
mod log;
mod mail;
mod mailbox;
mod network;
mod pattern;
mod search;
mod session;
mod sets;
pub mod tls;

pub use config::{ConfigError, MAX_SETTINGS, Settings};
pub use host::{Host, StartError, StopHandle};
pub use network::Network;
