//! The configuration file: one setting a line, a key, white space, its value, as `smtpkit-server` writes its own.

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use mxkit_host::MAX_MESSAGES_CEILING;

use crate::network::{self, Network};

/// Longest configuration file.
pub const MAX_SETTINGS: u64 = 1 << 20;
/// Most addresses of one kind.
const MAX_LISTENERS: usize = 16;
/// The port of IMAP over Implicit TLS (RFC 8314 section 3.2).
const IMPLICIT_TLS_PORT: u16 = 993;

/// How a server is set up. [`Settings::parse`] documents the keys.
#[derive(Debug, Clone)]
pub struct Settings {
    /// Addresses that speak TLS from the first octet.
    pub listen_tls: Vec<SocketAddr>,
    /// Addresses that offer `STARTTLS`.
    pub listen: Vec<SocketAddr>,
    /// PEM certificate chain, leaf first.
    pub tls_certificate: PathBuf,
    /// Its PEM private key.
    pub tls_key: PathBuf,
    /// The users file of `smtpkit-server`.
    pub users: PathBuf,
    /// The delivery store.
    pub store: PathBuf,
    /// This server's own state directory, outside the store.
    pub state: PathBuf,
    /// Accept passwords outside TLS, from and on loopback addresses only.
    pub allow_cleartext_auth: bool,
    /// Connections open at once.
    pub max_connections: usize,
    /// Connections open at once from one address.
    pub max_per_peer: usize,
    /// How long a client may send nothing at all, in `IDLE` too.
    pub idle_timeout: Duration,
    /// How long a client has, from connecting, to sign in.
    pub login_timeout: Duration,
    /// Failed sign-ins after which a connection is closed.
    pub auth_failures: u32,
    /// Failed sign-ins of one account from one address within `window`, after which that account's attempts from
    /// it wait. Ten times as many from one address, across accounts, slow all of its attempts. No password is
    /// refused for the failures of others.
    pub auth_failures_per_window: u32,
    /// The span of the above.
    pub window: Duration,
    /// Networks whose connections failed sign-ins never slow, and the guard does not count: a webmail or proxy
    /// that the operator controls. Empty by default. See [`Network`].
    pub trusted_networks: Vec<Network>,
    /// Most messages of a maildrop served in one session.
    pub max_messages: usize,
    /// How often a session in `IDLE` looks at the store for changes made by others.
    pub poll_interval: Duration,
    /// The most octets of one message that are read into memory to answer a command about its content.
    pub max_message: u64,
    /// The most octets of one message that `APPEND` takes. A longer literal is refused before it is sent; the
    /// bound in force is the smaller of this and `max_message`, as a message that cannot be fetched whole is one
    /// that should not be kept.
    pub max_append: usize,
    /// The most octets of literals that all connections hold at once. A literal that does not fit is refused with
    /// `NO [LIMIT]` before any of it is read. Never less than a message and the names of its mailbox take.
    pub max_literal_memory: usize,
}

/// A configuration that was not taken. No value of the file is quoted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigError {
    /// The line at fault, counted from 1; 0 for the file as a whole.
    pub line: usize,
    /// What is wrong with it.
    pub reason: &'static str,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            write!(f, "settings: {}", self.reason)
        } else {
            write!(f, "settings, line {}: {}", self.line, self.reason)
        }
    }
}

impl std::error::Error for ConfigError {}

fn number<T: FromStr + PartialOrd>(
    value: &str,
    range: &RangeInclusive<T>,
) -> Result<T, &'static str> {
    value
        .parse()
        .ok()
        .filter(|n| range.contains(n))
        .ok_or("a number out of range, or not a number")
}

fn switch(value: &str) -> Result<bool, &'static str> {
    match value {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err("neither on nor off"),
    }
}

fn address(value: &str, list: &mut Vec<SocketAddr>) -> Result<(), &'static str> {
    let address = value.parse().map_err(|_| "not an address and port")?;
    if list.len() >= MAX_LISTENERS {
        return Err("too many addresses");
    }
    if address_is_repeated(address, list) {
        return Err("a repeated address");
    }
    list.push(address);
    Ok(())
}

/// Port 0 is a fresh port each time.
fn address_is_repeated(address: SocketAddr, list: &[SocketAddr]) -> bool {
    address.port() != 0 && list.contains(&address)
}

/// Whether `address` is reachable from this host alone.
pub(crate) fn is_loopback(address: IpAddr) -> bool {
    address.to_canonical().is_loopback()
}

impl Settings {
    /// The most octets of one appended message: `max-append`, and never more than `max-message`.
    pub(crate) fn append_bound(&self) -> usize {
        let message = usize::try_from(self.max_message).unwrap_or(usize::MAX);
        self.max_append.min(message)
    }

    /// Read a configuration. Empty lines and lines whose first character is `#` are ignored; there are no comments
    /// after a value. An unknown key, a second use of a key that may occur once and a bad value are errors.
    ///
    /// | Key | Value | Default |
    /// |---|---|---|
    /// | `listen-tls` | address and port that speaks TLS at once, up to 16 lines | `127.0.0.1:993` when no address is given |
    /// | `listen` | address and port that offers `STARTTLS`, up to 16 lines | none |
    /// | `tls-certificate`, `tls-key` | PEM files, the rest of the line | required |
    /// | `users` | the users file of `smtpkit-server`, the rest of the line | required |
    /// | `store` | the delivery store, the rest of the line | required |
    /// | `state` | this server's state directory, outside the store | required |
    /// | `allow-cleartext-auth` | `on` or `off`; `on` needs every `listen` address to be loopback | `off` |
    /// | `max-connections` | 1 to 10000 | 100 |
    /// | `max-per-peer` | 1 to 10000 | 10 |
    /// | `idle-timeout` | seconds, 1 to 86400; RFC 9051 section 5.4 asks for at least 1800 | 1800 |
    /// | `login-timeout` | seconds from connecting to signing in, 1 to 3600; the waits the server imposes are not counted | 60 |
    /// | `auth-failures` | failed sign-ins on one connection, 1 to 100 | 3 |
    /// | `auth-failures-per-window` | failed sign-ins of one account from one address before its attempts wait 1, 2, 4 ... at most 15 seconds each (or half the login timeout, if less); ten times as many from one address slow all of its attempts, by the same at most. Nothing is ever refused: a correct password is checked after its wait, however many have failed, and the connections waiting for one account at one address are no more than `max-per-peer`. Repeating one wrong password, among the last 10 failures of that account from that address, is not a new guess: it does not wait and does not count again. 1 to 100000 | 10 |
    /// | `window` | seconds, 1 to 2592000 | 3600 |
    /// | `trusted-networks` | CIDR networks, IPv4 or IPv6, separated by spaces or commas, on one line, up to 64 (`10.0.0.0/8, 2001:db8::/32`; a bare address is that one host; bits past the prefix must be zero; `/0` is refused). Connections from them get no delay from failed sign-ins and are not counted by it; they are still limited in number and by `auth-failures`. For a webmail or proxy you control. **Behind a reverse proxy, a Docker port forward or `ssh -R` every client appears as the proxy**: trusting the proxy then trusts every client behind it, and leaving it out makes the proxy's address, and all its users, one address that the delays count together | none |
    /// | `max-messages` | 1 to 200000 | 20000 |
    /// | `poll-interval` | seconds between looks at the store during `IDLE`, 1 to 3600 | 5 |
    /// | `max-message` | octets, 1024 to 1073741824: the largest message read into memory to be fetched or searched | 33554432 |
    /// | `max-literal-memory` | octets, 4096 to 68719476736: the most octets of literals (an `APPEND` message, and the small literals of the other commands) that all connections hold at once; a literal that would go past it is refused with `NO [LIMIT]` before any octet of it is read, and the client may try again. Not less than `max-append` (or `max-message`, if smaller) and two small literals (16384 octets) together. A message being stored is held about one and a half times as long, so the memory is a little over this and not a multiple of it. Default: 268435456, or twice the bound of `APPEND` if that is more | 268435456 |
    /// | `max-append` | octets, 4096 to 268435456: the largest message `APPEND` takes (a literal over it is refused before it is sent; never more than `max-message`); each connection may hold up to twice this while a literal arrives | 33554432 |
    ///
    /// # Errors
    ///
    /// [`ConfigError`].
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let whole = |reason| ConfigError { line: 0, reason };
        if text.len() as u64 > MAX_SETTINGS {
            return Err(whole("the file is too large"));
        }
        let mut draft = Draft::default();
        let mut seen = HashSet::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let at = |reason| ConfigError {
                line: index + 1,
                reason,
            };
            let (key, value) = line
                .split_once(char::is_whitespace)
                .ok_or_else(|| at("a key without a value"))?;
            if !matches!(key, "listen" | "listen-tls") && !seen.insert(key.to_owned()) {
                return Err(at("a key given twice"));
            }
            draft.set(key, value.trim_start()).map_err(at)?;
        }
        draft.finish().map_err(whole)
    }
}

/// The settings as far as they have been read.
struct Draft {
    settings: Settings,
    /// `max-literal-memory` was set: the default depends on `max-append`, and a value does not.
    literal_memory_given: bool,
}

impl Default for Draft {
    fn default() -> Self {
        Self {
            settings: Settings {
                listen_tls: Vec::new(),
                listen: Vec::new(),
                tls_certificate: PathBuf::new(),
                tls_key: PathBuf::new(),
                users: PathBuf::new(),
                store: PathBuf::new(),
                state: PathBuf::new(),
                allow_cleartext_auth: false,
                max_connections: 100,
                max_per_peer: 10,
                idle_timeout: Duration::from_secs(1800),
                login_timeout: Duration::from_secs(60),
                auth_failures: 3,
                auth_failures_per_window: 10,
                window: Duration::from_secs(3600),
                trusted_networks: Vec::new(),
                max_messages: 20_000,
                poll_interval: Duration::from_secs(5),
                max_message: 32 << 20,
                max_append: 32 << 20,
                max_literal_memory: 256 << 20,
            },
            literal_memory_given: false,
        }
    }
}

impl Draft {
    fn set(&mut self, key: &str, value: &str) -> Result<(), &'static str> {
        let s = &mut self.settings;
        match key {
            "listen-tls" => address(value, &mut s.listen_tls)?,
            "listen" => address(value, &mut s.listen)?,
            "tls-certificate" => s.tls_certificate = value.into(),
            "tls-key" => s.tls_key = value.into(),
            "users" => s.users = value.into(),
            "store" => s.store = value.into(),
            "state" => s.state = value.into(),
            "allow-cleartext-auth" => s.allow_cleartext_auth = switch(value)?,
            "max-connections" => s.max_connections = number(value, &(1..=10_000))?,
            "max-per-peer" => s.max_per_peer = number(value, &(1..=10_000))?,
            "idle-timeout" => s.idle_timeout = Duration::from_secs(number(value, &(1..=86_400))?),
            "login-timeout" => s.login_timeout = Duration::from_secs(number(value, &(1..=3600))?),
            "auth-failures" => s.auth_failures = number(value, &(1..=100))?,
            "auth-failures-per-window" => {
                s.auth_failures_per_window = number(value, &(1..=100_000))?;
            }
            "window" => s.window = Duration::from_secs(number(value, &(1..=2_592_000))?),
            "trusted-networks" => s.trusted_networks = network::parse_list(value)?,
            "max-messages" => s.max_messages = number(value, &(1..=MAX_MESSAGES_CEILING))?,
            "poll-interval" => s.poll_interval = Duration::from_secs(number(value, &(1..=3600))?),
            "max-message" => s.max_message = number(value, &(1024..=(1 << 30)))?,
            "max-append" => s.max_append = number(value, &(4096..=(1 << 28)))?,
            "max-literal-memory" => {
                s.max_literal_memory = usize::try_from(number(value, &(4096u64..=(1 << 36)))?)
                    .map_err(|_| "a number out of range, or not a number")?;
                self.literal_memory_given = true;
            }
            _ => return Err("an unknown key"),
        }
        Ok(())
    }

    fn finish(self) -> Result<Settings, &'static str> {
        let mut settings = self.settings;
        let bound = settings.append_bound();
        if self.literal_memory_given {
            if settings.max_literal_memory < bound.saturating_add(crate::session::SMALL_LITERALS) {
                return Err("max-literal-memory is less than a message and its mailbox name take");
            }
        } else {
            settings.max_literal_memory = settings.max_literal_memory.max(bound.saturating_mul(2));
        }
        for (path, missing) in [
            (&settings.tls_certificate, "no tls-certificate"),
            (&settings.tls_key, "no tls-key"),
            (&settings.users, "no users"),
            (&settings.store, "no store"),
            (&settings.state, "no state"),
        ] {
            if path.as_os_str().is_empty() {
                return Err(missing);
            }
        }
        if settings.listen.is_empty() && settings.listen_tls.is_empty() {
            settings
                .listen_tls
                .push((Ipv4Addr::LOCALHOST, IMPLICIT_TLS_PORT).into());
        }
        if settings.allow_cleartext_auth && !settings.listen.iter().all(|a| is_loopback(a.ip())) {
            return Err("allow-cleartext-auth needs every listen address to be loopback");
        }
        Ok(settings)
    }
}
