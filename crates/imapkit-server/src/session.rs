//! One connection: the socket, TLS, the protocol engine, and what it asks of the host.
//!
//! Nothing a client sends is logged: a password is often typed where a name belongs.

use std::collections::{HashMap, HashSet};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use imapkit::sasl::PlainRequest;
use imapkit::{
    Code, CommandLine, Data, Esearch, Limits, MailboxList, MailboxStatus, Namespace, Namespaces,
    Server, ServerConfig, ServerEvent, Status, Transport, Value, decode_mailbox_name,
};
use mxkit_core::base64;
use mxkit_host::{Account, Flags, Folder, MessageId, StoreError, Verdict};

use crate::config::is_loopback;
use crate::fetch::{self, Item, Unsendable};
use crate::guard::Permit;
use crate::host::Shared;
use crate::log;
use crate::mail;
use crate::mailbox::{Changes, Entry, FlagArg, Selected, flag_names, parse_flag, reconcile};
use crate::search::{self, Lazy, SearchError, Target};
use crate::sets::{self, Set};
use crate::tls;

/// How many messages one chunk of `STORE` changes between two looks at the clock and the stop flag.
const STORE_CHUNK: usize = 64;
/// How often a waiting connection looks at the clock and the stop flag.
const TICK: Duration = Duration::from_millis(200);
/// How long a write that cannot go on waits before it tries again, to begin with, and at the most. A client that
/// reads nothing is looked at this often for a stop and the deadline, and no longer.
const WRITE_POLL: Duration = Duration::from_millis(2);
const WRITE_POLL_MAX: Duration = Duration::from_millis(25);
/// The longest a TLS handshake may take, when the sign-in time is not shorter.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Whether the connection goes on.
#[derive(PartialEq, Eq)]
enum Next {
    Continue,
    Close,
}

/// Why a connection is to end for want of time.
enum Expiry {
    No,
    /// Before a client could be told anything.
    Silent,
    Bye(&'static str),
}

/// The capabilities this server carries out. It adds the rest itself: `IDLE`, `ENABLE`, `STARTTLS`,
/// `LOGINDISABLED`.
const CAPABILITIES: [&str; 5] = ["AUTH=PLAIN", "SASL-IR", "UNSELECT", "UIDPLUS", "NAMESPACE"];

// Each flag is a state of the protocol of its own, which a client moves independently.
#[allow(clippy::struct_excessive_bools)]
struct Connection<'a> {
    shared: &'a Shared,
    permit: Permit,
    peer: SocketAddr,
    stream: TcpStream,
    tls: Option<tls::Session>,
    server: Server,
    account: Option<Account>,
    selected: Option<Selected>,
    /// The client asked for `IMAP4rev2` with `ENABLE`.
    rev2: bool,
    /// Failed sign-ins on this connection.
    failures: u32,
    /// How long the server has made this connection wait before a password, which the login time does not
    /// count: a client that is made to wait is not a slow one.
    waited: Duration,
    /// A `STARTTLS` handshake is under way.
    upgrading: bool,
    /// An `AUTHENTICATE` waits for the client's answer to a challenge.
    authenticating: bool,
    idling: bool,
    connected: Instant,
    handshake_began: Instant,
    /// When octets last arrived from the client.
    heard: Instant,
    /// When the store was last looked at for an `IDLE` client.
    polled: Instant,
}

/// One connection, from greeting to close.
pub(crate) fn serve(
    shared: &Shared,
    permit: Permit,
    stream: TcpStream,
    peer: SocketAddr,
    implicit_tls: bool,
) -> io::Result<()> {
    // Windows hands the listener's non-blocking mode on to the accepted socket.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(TICK))?;
    stream.set_nodelay(true)?;
    let settings = &shared.settings;
    let config = ServerConfig {
        capabilities: CAPABILITIES.map(String::from).into(),
        starttls: !implicit_tls,
        allow_cleartext_auth: settings.allow_cleartext_auth && is_loopback(peer.ip()),
        ..ServerConfig::default()
    };
    let transport = if implicit_tls {
        Transport::Tls
    } else {
        Transport::Cleartext
    };
    let tls = if implicit_tls {
        Some(shared.certificate.session().map_err(io::Error::other)?)
    } else {
        None
    };
    let now = Instant::now();
    Connection {
        shared,
        permit,
        peer,
        stream,
        tls,
        server: Server::new(transport, config, Limits::default()).map_err(io::Error::other)?,
        account: None,
        selected: None,
        rev2: false,
        failures: 0,
        waited: Duration::ZERO,
        upgrading: false,
        authenticating: false,
        idling: false,
        connected: now,
        handshake_began: now,
        heard: now,
        polled: now,
    }
    .run()
}

/// The items of one message of a `FETCH`: what is sent, whether all of it could be, and the code of the `NO` that
/// says it could not (`CANNOT` for a NUL, which does not pass, and `LIMIT` for what is too large).
fn answers(
    items: &[Item],
    entry: &Entry,
    content: Option<&[u8]>,
    too_large: bool,
    budget: u64,
) -> (Vec<imapkit::FetchItem>, bool, Option<&'static str>) {
    let mut budget = budget;
    let mut cause = too_large.then_some("LIMIT");
    let mut out = Vec::with_capacity(items.len() + 1);
    for item in items {
        if too_large && item.needs_content() {
            out.extend(fetch::withheld(item));
            continue;
        }
        match fetch::answer(item, entry, entry.flags, content, &mut budget) {
            Ok(answer) => out.push(answer),
            Err(why) => {
                cause = match why {
                    Unsendable::Nul => Some("CANNOT"),
                    Unsendable::Limit => cause.or(Some("LIMIT")),
                };
                out.extend(fetch::withheld(item));
            }
        }
    }
    (out, cause.is_none(), cause)
}

/// The names of an `AUTHENTICATE PLAIN` message. `Debug` says nothing of them.
struct PlainSignIn {
    authcid: String,
    authzid: Option<String>,
}

impl std::fmt::Debug for PlainSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlainSignIn")
            .field("authcid", &"<redacted>")
            .field("authzid", &self.authzid.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

fn code(name: &str) -> Code {
    Code::Other {
        name: name.into(),
        arguments: None,
    }
}

/// `*` matches anything, `%` anything but the hierarchy delimiter (RFC 9051 section 6.3.9).
fn wildcard(pattern: &[u8], name: &[u8]) -> bool {
    let mut reach = vec![false; name.len() + 1];
    reach[0] = true;
    for &c in pattern {
        let mut next = vec![false; name.len() + 1];
        for from in (0..=name.len()).filter(|&j| reach[j]) {
            match c {
                b'*' => next[from..].fill(true),
                b'%' => {
                    let mut to = from;
                    loop {
                        next[to] = true;
                        if to == name.len() || name[to] == b'/' {
                            break;
                        }
                        to += 1;
                    }
                }
                _ if name.get(from).is_some_and(|n| n.eq_ignore_ascii_case(&c)) => {
                    next[from + 1] = true;
                }
                _ => {}
            }
        }
        reach = next;
    }
    reach[name.len()]
}

/// A message read whole, or `None` when it is gone or too long.
fn read_message(shared: &Shared, account: &Account, entry: &Entry) -> Option<Vec<u8>> {
    if entry.size > shared.settings.max_message {
        return None;
    }
    let reader = shared.store.open(account, entry.id).ok()?;
    mail::read_all(reader, shared.settings.max_message, entry.size)
        .ok()
        .flatten()
}

impl Connection<'_> {
    fn run(mut self) -> io::Result<()> {
        let mut buffer = vec![0; 16 * 1024];
        loop {
            if self.shared.stop.load(Ordering::SeqCst) {
                let _ = self.server.bye("server shutting down");
                return self.close();
            }
            match self.server.poll() {
                Ok(Some(event)) => {
                    if self.event(event)? == Next::Close {
                        return self.close();
                    }
                    continue;
                }
                Ok(None) => {}
                // What the client did has been answered where it can be.
                Err(_) => return self.close(),
            }
            self.flush()?;
            match self.expired() {
                Expiry::No => {}
                Expiry::Silent => return Ok(()),
                Expiry::Bye(text) => {
                    let _ = self.server.bye(text);
                    return self.close();
                }
            }
            if self.idling && self.polled.elapsed() >= self.shared.settings.poll_interval {
                self.polled = Instant::now();
                self.sync()?;
                continue;
            }
            let n = match self.stream.read(&mut buffer) {
                Ok(0) => return Ok(()),
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            self.heard = Instant::now();
            if self.receive(&buffer[..n])? == Next::Close {
                return self.close();
            }
        }
    }

    /// Pass arriving octets through TLS, if any, to the protocol.
    fn receive(&mut self, data: &[u8]) -> io::Result<Next> {
        let deadline = self.deadline();
        let plaintext = match &mut self.tls {
            None => data.to_vec(),
            Some(session) => {
                let received = session.receive(data);
                // Handshake flights, and the alert of a failure.
                let flights = session.take_output();
                write_by(&mut self.stream, &flights, deadline, &self.shared.stop)?;
                if received.established {
                    // Before the protocol sees anything that came inside TLS.
                    if self.upgrading && self.server.tls_established().is_err() {
                        return Ok(Next::Close);
                    }
                    self.upgrading = false;
                }
                if received.closed {
                    return Ok(Next::Close);
                }
                received.plaintext
            }
        };
        if !plaintext.is_empty() && self.server.receive(&plaintext).is_err() {
            // The `BYE` of a wire error is waiting to be sent.
            return Ok(Next::Close);
        }
        Ok(Next::Continue)
    }

    /// The instant after which the connection is given up, whatever it is doing: reading, waiting, or writing to a
    /// client that does not read.
    fn deadline(&self) -> Instant {
        let settings = &self.shared.settings;
        let mut at = self.heard + settings.idle_timeout;
        if self.account.is_none() {
            at = at.min(self.connected + settings.login_timeout + self.waited);
        }
        if self.tls.as_ref().is_some_and(|t| !t.is_established()) {
            at = at.min(self.handshake_began + HANDSHAKE_TIMEOUT.min(settings.login_timeout));
        }
        at
    }

    /// Write octets to the socket, which are TLS records when the connection has TLS, and give up at the deadline.
    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        let deadline = self.deadline();
        write_by(&mut self.stream, data, deadline, &self.shared.stop)
    }

    fn expired(&self) -> Expiry {
        let settings = &self.shared.settings;
        if self.tls.as_ref().is_some_and(|t| !t.is_established()) {
            return if self.handshake_began.elapsed() > HANDSHAKE_TIMEOUT.min(settings.login_timeout)
            {
                Expiry::Silent
            } else {
                Expiry::No
            };
        }
        if self.account.is_none() && self.connected.elapsed() > settings.login_timeout + self.waited
        {
            return Expiry::Bye("login timeout");
        }
        if self.heard.elapsed() > settings.idle_timeout {
            return Expiry::Bye("autologout; idle for too long");
        }
        Expiry::No
    }

    /// Write protocol octets, through TLS when the connection has it.
    fn send(&mut self, data: &[u8]) -> io::Result<()> {
        match &mut self.tls {
            None => self.write(data),
            Some(session) => {
                if !session.send(data) {
                    return Err(io::Error::other("TLS can no longer send"));
                }
                let records = session.take_output();
                self.write(&records)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        // While the handshake of a TLS port runs, the greeting waits in the server.
        if self.tls.as_ref().is_some_and(|t| !t.is_established()) {
            return Ok(());
        }
        let output = self.server.take_output();
        if output.is_empty() {
            return Ok(());
        }
        self.send(&output)
    }

    fn close(mut self) -> io::Result<()> {
        self.flush()?;
        if let Some(session) = &mut self.tls {
            session.close();
            let alert = session.take_output();
            self.write(&alert)?;
        }
        // A connection that is gone already is closed.
        let _ = self.stream.shutdown(Shutdown::Write);
        Ok(())
    }

    // ---- answers ------------------------------------------------------------------------------------------------

    fn say(&mut self, data: &Data) -> io::Result<()> {
        self.server.send(data).map_err(io::Error::other)
    }

    /// As [`say`](Self::say) for an answer that is not wanted again, which is not copied.
    fn say_owned(&mut self, data: Data) -> io::Result<()> {
        self.server.send_owned(data).map_err(io::Error::other)
    }

    /// Whether a long command is to stop now: the server is stopping, or the idle or sign-in time ran out while
    /// the command was at work. The client is told, and `Some` says to close. Nothing a command has not finished is
    /// kept: `EXPUNGE` removes in one step after its last check.
    fn interrupted(&mut self) -> Option<Next> {
        let text = if self.shared.stop.load(Ordering::SeqCst) {
            "server shutting down"
        } else {
            match self.expired() {
                Expiry::No => return None,
                Expiry::Silent => return Some(Next::Close),
                Expiry::Bye(text) => text,
            }
        };
        let _ = self.server.bye(text);
        Some(Next::Close)
    }

    fn done(&mut self, status: Status, code: Option<Code>, text: &str) -> io::Result<Next> {
        self.server
            .complete(status, code, text)
            .map_err(io::Error::other)?;
        Ok(Next::Continue)
    }

    fn ok(&mut self, text: &str) -> io::Result<Next> {
        self.done(Status::Ok, None, text)
    }

    fn bad(&mut self, text: &str) -> io::Result<Next> {
        self.done(Status::Bad, None, text)
    }

    fn no(&mut self, name: &str, text: &str) -> io::Result<Next> {
        self.done(Status::No, Some(code(name)), text)
    }

    /// The answer to a store that did not do what was asked.
    fn failed(&mut self, error: StoreError) -> io::Result<Next> {
        match error {
            StoreError::Locked => self.no("INUSE", "the mailbox is in use"),
            StoreError::CorruptState => {
                log::limited(
                    log::Kind::Store,
                    format_args!("the mail state cannot be read"),
                );
                self.no("SERVERBUG", "cannot open the mailbox")
            }
            other => {
                log::limited(
                    log::Kind::Store,
                    format_args!("the mail store failed: {other}"),
                );
                self.no("UNAVAILABLE", "cannot read the mailbox now")
            }
        }
    }

    fn who(&self) -> io::Result<Account> {
        self.account
            .clone()
            .ok_or_else(|| io::Error::other("a command that needs an account came before sign-in"))
    }

    // ---- events -------------------------------------------------------------------------------------------------

    fn event(&mut self, event: ServerEvent) -> io::Result<Next> {
        match event {
            ServerEvent::Command(command) => self.command(&command),
            ServerEvent::AuthResponse(data) => {
                self.authenticating = false;
                self.plain(data.as_bytes())
            }
            ServerEvent::AuthCancelled => {
                self.authenticating = false;
                Ok(Next::Continue)
            }
            ServerEvent::Idle => {
                self.idling = true;
                self.polled = Instant::now();
                Ok(Next::Continue)
            }
            ServerEvent::IdleDone => {
                self.idling = false;
                Ok(Next::Continue)
            }
            ServerEvent::StartTls => {
                // The `OK` goes out in clear; everything after it is TLS.
                self.flush()?;
                self.tls = Some(
                    self.shared
                        .certificate
                        .session()
                        .map_err(io::Error::other)?,
                );
                self.upgrading = true;
                self.handshake_began = Instant::now();
                Ok(Next::Continue)
            }
            // `ServerEvent::Logout`: the `BYE` and the `OK` are in the output.
            ServerEvent::Logout => Ok(Next::Close),
        }
    }

    fn command(&mut self, c: &CommandLine) -> io::Result<Next> {
        let args = &c.arguments[..];
        match c.name.as_str() {
            "LOGIN" => self.login(args),
            "AUTHENTICATE" => self.authenticate(args),
            "ENABLE" => self.enable(args),
            "NAMESPACE" => {
                let personal = Namespace {
                    prefix: Vec::new(),
                    delimiter: Some(b'/'),
                    extensions: Vec::new(),
                };
                self.say(&Data::Namespace(Namespaces {
                    personal: vec![personal],
                    ..Namespaces::default()
                }))?;
                self.ok("NAMESPACE completed")
            }
            "SELECT" => self.select(args, false),
            "EXAMINE" => self.select(args, true),
            "CLOSE" => self.close_mailbox(true),
            "UNSELECT" => self.close_mailbox(false),
            "NOOP" | "CHECK" => {
                if self.selected.is_some() {
                    self.sync()?;
                }
                self.ok("completed")
            }
            "EXPUNGE" => self.expunge(None, false),
            "LIST" => self.list(args, false),
            "LSUB" => self.list(args, true),
            "STATUS" => self.status(args),
            "SUBSCRIBE" | "UNSUBSCRIBE" => self.subscribe(args, c.name == "SUBSCRIBE"),
            "FETCH" => self.fetch(args, false),
            "STORE" => self.store(args, false),
            "SEARCH" => self.search(&c.tag, args, false),
            "UID" => self.uid(&c.tag, args),
            "CREATE" => match self.mailbox_name(args.first()) {
                Some(name) if name.eq_ignore_ascii_case("INBOX") => {
                    self.no("ALREADYEXISTS", "the mailbox exists")
                }
                Some(_) => self.no("CANNOT", "this server has the one mailbox, INBOX"),
                None => self.bad("mailbox name expected"),
            },
            "DELETE" | "RENAME" | "COPY" | "MOVE" => {
                self.no("CANNOT", "this server has the one mailbox, INBOX")
            }
            "APPEND" => self.no("CANNOT", "mail arrives by SMTP; nothing can be appended"),
            _ => self.bad("unknown command"),
        }
    }

    // ---- authentication -----------------------------------------------------------------------------------------

    fn login(&mut self, args: &[Value]) -> io::Result<Next> {
        let (Some(name), Some(password), 2) = (
            args.first().and_then(Value::as_astring),
            args.get(1).and_then(Value::as_astring),
            args.len(),
        ) else {
            return self.bad("user name and password expected");
        };
        let Ok(name) = std::str::from_utf8(name) else {
            return self.sign_in_failed();
        };
        let password = password.to_vec();
        self.sign_in(name, &password, None)
    }

    fn authenticate(&mut self, args: &[Value]) -> io::Result<Next> {
        let mechanism = args.first().and_then(Value::as_astring);
        if !mechanism.is_some_and(|m| m.eq_ignore_ascii_case(b"PLAIN")) || args.len() > 2 {
            return self.no("CANNOT", "only PLAIN is offered");
        }
        match args.get(1) {
            None => {
                // An empty challenge asks for the response (RFC 4959 section 3).
                self.server.challenge(b"").map_err(io::Error::other)?;
                self.authenticating = true;
                Ok(Next::Continue)
            }
            Some(Value::Atom(initial)) => {
                let decoded = if initial == b"=" {
                    Ok(Vec::new())
                } else {
                    base64::decode(initial)
                };
                match decoded {
                    Ok(octets) => self.plain(&octets),
                    Err(_) => self.bad("the initial response is not base64"),
                }
            }
            Some(_) => self.bad("the initial response is not base64"),
        }
    }

    /// Decide the one message of `AUTHENTICATE PLAIN` (RFC 4616 section 2).
    fn plain(&mut self, octets: &[u8]) -> io::Result<Next> {
        match PlainRequest::parse(octets) {
            Ok(request) => {
                // `PlainRequest` derives `Debug`, which would print the names a client sent, and clients type
                // passwords where a name belongs. What is kept here cannot be printed.
                let who = PlainSignIn {
                    authcid: request.authcid,
                    authzid: request.authzid,
                };
                self.sign_in(
                    &who.authcid,
                    request.password.as_bytes(),
                    who.authzid.as_deref(),
                )
            }
            Err(_) => self.bad("invalid PLAIN response"),
        }
    }

    fn sign_in_failed(&mut self) -> io::Result<Next> {
        log::limited(
            log::Kind::SignInRefused,
            format_args!("sign-in refused from {}", self.peer.ip()),
        );
        self.failures += 1;
        let next = self.no("AUTHENTICATIONFAILED", "invalid user name or password")?;
        if self.failures >= self.shared.settings.auth_failures {
            let _ = self.server.bye("too many failed sign-ins");
            return Ok(Next::Close);
        }
        Ok(next)
    }

    /// Wait out `wait` (see the guard), watching the clock and the stop flag. `Some` when the connection is to be
    /// given up instead, as [`Expiry::Silent`] or [`Expiry::Bye`].
    fn pause(&mut self, wait: Duration) -> Option<Expiry> {
        let until = Instant::now() + wait;
        loop {
            // A wait the server imposed is not the client's idleness.
            self.heard = Instant::now();
            if self.shared.stop.load(Ordering::SeqCst) {
                return Some(Expiry::Bye("server shutting down"));
            }
            match self.expired() {
                Expiry::No => {}
                over => return Some(over),
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            std::thread::sleep(left.min(TICK));
        }
    }

    fn sign_in(&mut self, name: &str, password: &[u8], authzid: Option<&str>) -> io::Result<Next> {
        // Nobody is refused for the failures of others; an address that fails often is made to wait. The wait is
        // not taken out of the time to sign in, so that a correct password is not lost to the login timeout for
        // the throttle's sake. What that adds up to is bounded: each wait is at most the guard's bound, and a
        // connection that keeps failing is closed after `auth_failures`.
        let attempt = self.permit.attempt(name, password, Instant::now());
        self.waited = self.waited.saturating_add(attempt.wait);
        if let Some(over) = self.pause(attempt.wait) {
            if let Expiry::Bye(text) = over {
                let _ = self.server.bye(text);
            }
            return Ok(Next::Close);
        }
        let verdict = self.shared.identity.check_password(name, password);
        match verdict {
            // Acting as anyone but oneself is refused.
            Verdict::Accepted(account)
                if authzid.is_none_or(|z| account_of(z).as_ref() == Some(&account)) =>
            {
                self.permit.succeeded(&attempt, Instant::now());
                log::limited(
                    log::Kind::SignedIn,
                    format_args!("{account} signed in from {}", self.peer.ip()),
                );
                self.account = Some(account);
                // What clear text no longer offers is left out, as the capabilities of a signed-in client.
                let capabilities: Vec<String> = self
                    .server
                    .capabilities()
                    .into_iter()
                    .filter(|c| {
                        !c.starts_with("AUTH=")
                            && !matches!(c.as_str(), "STARTTLS" | "LOGINDISABLED" | "SASL-IR")
                    })
                    .collect();
                self.done(
                    Status::Ok,
                    Some(Code::Capability(capabilities)),
                    "signed in",
                )
            }
            Verdict::Accepted(_) | Verdict::Refused => {
                self.permit.failed(&attempt);
                self.sign_in_failed()
            }
            Verdict::Unavailable => {
                self.permit.unchecked(&attempt);
                self.no("UNAVAILABLE", "cannot check now, try again later")
            }
        }
    }

    fn enable(&mut self, args: &[Value]) -> io::Result<Next> {
        let mut enabled = Vec::new();
        for arg in args {
            let Some(name) = arg.as_astring() else {
                return self.bad("capability names expected");
            };
            if name.eq_ignore_ascii_case(b"IMAP4rev2") && !self.rev2 {
                self.rev2 = true;
                enabled.push("IMAP4rev2".to_owned());
            }
        }
        if !enabled.is_empty() {
            self.say(&Data::Enabled(enabled))?;
        }
        self.ok("ENABLE completed")
    }

    // ---- mailboxes ----------------------------------------------------------------------------------------------

    /// A mailbox name as text: modified UTF-7 until the client has enabled `IMAP4rev2`, UTF-8 after.
    fn mailbox_name(&self, value: Option<&Value>) -> Option<String> {
        let wire = value?.as_astring()?;
        if self.rev2 {
            String::from_utf8(wire.to_vec()).ok()
        } else {
            decode_mailbox_name(wire).ok()
        }
    }

    fn select(&mut self, args: &[Value], read_only: bool) -> io::Result<Next> {
        // A failed `SELECT` leaves no mailbox selected (RFC 9051 section 6.3.2).
        self.selected = None;
        let name = match args {
            [one] => self.mailbox_name(Some(one)),
            _ => None,
        };
        let Some(name) = name else {
            return self.bad("one mailbox name expected");
        };
        if !name.eq_ignore_ascii_case("INBOX") {
            return self.no("NONEXISTENT", "no such mailbox");
        }
        let account = self.who()?;
        let listing = match self.shared.store.list(&account, &Folder::inbox()) {
            Ok(listing) => listing,
            Err(e) => return self.failed(e),
        };
        let entries: Vec<Entry> = listing.messages.iter().map(Entry::from).collect();
        let unseen = entries
            .iter()
            .position(|e| !e.flags.contains(Flags::SEEN))
            .map(|i| i + 1);
        let count = u32::try_from(entries.len()).unwrap_or(u32::MAX);
        let info = |code, text: &str| {
            Data::Status(imapkit::StatusLine {
                status: Status::Ok,
                code: Some(code),
                text: text.into(),
            })
        };
        self.say(&Data::Flags(flag_names(Flags::ALL)))?;
        self.say(&Data::Exists(count))?;
        if !self.rev2 {
            // Nothing is `\Recent` here: no session is told which messages are new to it.
            self.say(&Data::Recent(0))?;
            if let Some(first) = unseen {
                self.say(&info(
                    Code::Unseen(u32::try_from(first).unwrap_or(u32::MAX)),
                    "first unseen",
                ))?;
            }
        }
        self.say(&info(Code::UidValidity(listing.uid_validity), "UIDs valid"))?;
        self.say(&info(Code::UidNext(listing.uid_next), "predicted next UID"))?;
        // No keyword can be stored, so there is no `\*`.
        self.say(&info(
            Code::PermanentFlags(if read_only {
                Vec::new()
            } else {
                flag_names(Flags::ALL)
            }),
            "flags that stay",
        ))?;
        if listing.more {
            self.say(&info(
                Code::Alert,
                "the mailbox holds more messages than this server lists",
            ))?;
        }
        if self.rev2 {
            self.say(&Data::List(MailboxList {
                attributes: vec!["\\HasNoChildren".into()],
                delimiter: Some(b'/'),
                name: b"INBOX".to_vec(),
                extended: None,
            }))?;
        }
        self.selected = Some(Selected {
            read_only,
            uid_next: listing.uid_next,
            entries,
        });
        let access = if read_only {
            Code::ReadOnly
        } else {
            Code::ReadWrite
        };
        self.done(Status::Ok, Some(access), "completed")
    }

    fn close_mailbox(&mut self, expunge: bool) -> io::Result<Next> {
        let read_only = self.selected.as_ref().is_none_or(|s| s.read_only);
        if expunge && !read_only {
            // `CLOSE` removes without telling (RFC 9051 section 6.4.2). A failure leaves the mailbox selected.
            if self.refresh().is_err() {
                return self.no("UNAVAILABLE", "cannot read the mailbox now");
            }
            if let Some(next) = self.remove_deleted(None, true)? {
                return Ok(next);
            }
        }
        self.selected = None;
        self.ok("completed")
    }

    /// Look at the store again and say what is different.
    fn refresh(&mut self) -> Result<Changes, StoreError> {
        let account = self.account.clone().ok_or(StoreError::NoSuchFolder)?;
        let listing = self.shared.store.list(&account, &Folder::inbox())?;
        let selected = self.selected.as_mut().ok_or(StoreError::NoSuchFolder)?;
        let new: Vec<Entry> = listing.messages.iter().map(Entry::from).collect();
        let (kept, changes) = reconcile(&selected.entries, new);
        selected.entries = kept;
        selected.uid_next = listing.uid_next;
        Ok(changes)
    }

    fn announce(&mut self, changes: Changes) -> io::Result<()> {
        for number in changes.expunged {
            self.say(&Data::Expunge(number))?;
        }
        if let Some(count) = changes.exists {
            self.say(&Data::Exists(count))?;
        }
        for (number, uid, flags) in changes.flags {
            self.say(&Data::Fetch {
                sequence: number,
                items: vec![
                    imapkit::FetchItem {
                        name: b"UID".to_vec(),
                        value: Value::Atom(uid.to_string().into_bytes()),
                    },
                    imapkit::FetchItem {
                        name: b"FLAGS".to_vec(),
                        value: fetch::flags_value(flags),
                    },
                ],
            })?;
        }
        Ok(())
    }

    /// Tell the client of messages that came or went, and flags others changed. A store that fails is not a reason
    /// to end a session: the client hears nothing and the next look tries again.
    fn sync(&mut self) -> io::Result<()> {
        match self.refresh() {
            Ok(changes) => self.announce(changes),
            Err(e) => {
                log::limited(
                    log::Kind::Sync,
                    format_args!("cannot look at the mailbox: {e}"),
                );
                Ok(())
            }
        }
    }

    fn expunge(&mut self, only: Option<&Set>, silent: bool) -> io::Result<Next> {
        if self.selected.as_ref().is_some_and(|s| s.read_only) {
            return self.no("READ-ONLY", "the mailbox is read-only");
        }
        match self.refresh() {
            Ok(changes) if !silent => self.announce(changes)?,
            Ok(_) => {}
            Err(e) => return self.failed(e),
        }
        match self.remove_deleted(only, silent)? {
            Some(next) => Ok(next),
            None => self.ok("EXPUNGE completed"),
        }
    }

    /// Remove the messages marked `\Deleted` through the maildrop lock, which is held for this alone. Returns the
    /// answer when it failed.
    ///
    /// The lock is taken first, and the flags are read again under it: another session of the account may have
    /// cleared `\Deleted` since this one last looked, and a message the user has just kept is not removed. (A
    /// session may still change flags between that look and the removal, as the lock does not stop that: the window
    /// is that of one listing and one removal, not of a command.) All the messages go in one call of the maildrop.
    fn remove_deleted(&mut self, only: Option<&Set>, silent: bool) -> io::Result<Option<Next>> {
        let shared = self.shared;
        let account = self.who()?;
        let mut lock = match shared.store.lock_maildrop(&account) {
            Ok(lock) => lock,
            Err(e) => return self.failed(e).map(Some),
        };
        let fresh: HashMap<MessageId, Flags> = match shared.store.list(&account, &Folder::inbox()) {
            Ok(listing) => listing.messages.iter().map(|m| (m.id, m.flags)).collect(),
            Err(e) => {
                drop(lock);
                return self.failed(e).map(Some);
            }
        };
        let Some(entries) = self
            .selected
            .as_ref()
            .map(|s| (s.star_uid(), s.entries.clone()))
        else {
            return Ok(Some(self.no("CANNOT", "no mailbox is selected")?));
        };
        let (star, entries) = entries;
        let (mut removed, mut ids) = (Vec::new(), Vec::new());
        for (index, entry) in entries.iter().enumerate() {
            if let Some(next) = self.interrupted() {
                // Nothing has been removed: the one call comes after the last check.
                return Ok(Some(next));
            }
            let chosen = only.is_none_or(|set| set.contains(entry.uid, star));
            let deleted = fresh
                .get(&entry.id)
                .is_some_and(|flags| flags.contains(Flags::DELETED));
            if chosen && deleted {
                removed.push(index);
                ids.push(entry.id);
            }
        }
        let mut failure = None;
        if !ids.is_empty() {
            if let Err(e) = lock.remove_many(&ids) {
                // Some may be gone and some not, and which is for the store to say.
                let left: HashSet<MessageId> = match shared.store.list(&account, &Folder::inbox()) {
                    Ok(listing) => listing.messages.iter().map(|m| m.id).collect(),
                    Err(_) => ids.iter().copied().collect(),
                };
                removed.retain(|&i| !left.contains(&entries[i].id));
                if removed.len() < ids.len() {
                    failure = Some(e);
                }
            }
        }
        drop(lock);
        let Some(selected) = self.selected.as_mut() else {
            return Ok(Some(self.no("CANNOT", "no mailbox is selected")?));
        };
        // Each number is as it stands once the ones before it have gone.
        let numbers: Vec<u32> = removed
            .iter()
            .enumerate()
            .map(|(k, &i)| u32::try_from(i + 1 - k).unwrap_or(u32::MAX))
            .collect();
        let mut gone = vec![false; selected.entries.len()];
        for &index in &removed {
            gone[index] = true;
        }
        let mut at = 0;
        selected.entries.retain(|_| {
            at += 1;
            !gone[at - 1]
        });
        if !silent {
            for number in numbers {
                self.say(&Data::Expunge(number))?;
            }
        }
        match failure {
            Some(e) => self.failed(e).map(Some),
            None => Ok(None),
        }
    }

    fn list(&mut self, args: &[Value], subscribed: bool) -> io::Result<Next> {
        let text = |i: usize| match args.get(i) {
            Some(v) => v.as_astring().map(<[u8]>::to_vec),
            None => None,
        };
        let (Some(reference), Some(pattern), 2) = (text(0), text(1), args.len()) else {
            return self.no("CANNOT", "only the plain form of LIST is offered");
        };
        let name = "INBOX";
        let word = |entry| {
            if subscribed {
                Data::Lsub(entry)
            } else {
                Data::List(entry)
            }
        };
        if pattern.is_empty() {
            // The hierarchy delimiter of the reference (RFC 9051 section 6.3.9).
            let root = MailboxList {
                attributes: vec!["\\Noselect".into()],
                delimiter: Some(b'/'),
                name: Vec::new(),
                extended: None,
            };
            self.say(&word(root))?;
        } else {
            let full = [reference, pattern].concat();
            if wildcard(&full, name.as_bytes()) {
                let entry = MailboxList {
                    attributes: vec!["\\HasNoChildren".into()],
                    delimiter: Some(b'/'),
                    name: name.as_bytes().to_vec(),
                    extended: None,
                };
                self.say(&word(entry))?;
            }
        }
        self.ok("completed")
    }

    fn subscribe(&mut self, args: &[Value], subscribe: bool) -> io::Result<Next> {
        match self.mailbox_name(args.first()) {
            Some(name) if name.eq_ignore_ascii_case("INBOX") && subscribe => self.ok("completed"),
            Some(name) if name.eq_ignore_ascii_case("INBOX") => {
                self.no("CANNOT", "INBOX stays subscribed")
            }
            Some(_) => self.no("NONEXISTENT", "no such mailbox"),
            None => self.bad("mailbox name expected"),
        }
    }

    fn status(&mut self, args: &[Value]) -> io::Result<Next> {
        let (name, Some(Value::List(items))) = (self.mailbox_name(args.first()), args.get(1))
        else {
            return self.bad("mailbox name and items expected");
        };
        if args.len() != 2 {
            return self.bad("mailbox name and items expected");
        }
        let Some(name) = name else {
            return self.bad("mailbox name expected");
        };
        if !name.eq_ignore_ascii_case("INBOX") {
            return self.no("NONEXISTENT", "no such mailbox");
        }
        let account = self.who()?;
        let listing = match self.shared.store.list(&account, &Folder::inbox()) {
            Ok(listing) => listing,
            Err(e) => return self.failed(e),
        };
        let count = |keep: &dyn Fn(Flags) -> bool| {
            u32::try_from(listing.messages.iter().filter(|m| keep(m.flags)).count())
                .unwrap_or(u32::MAX)
        };
        let mut status = MailboxStatus {
            name: b"INBOX".to_vec(),
            ..MailboxStatus::default()
        };
        for item in items {
            let Some(word) = item.as_astring().map(<[u8]>::to_ascii_uppercase) else {
                return self.bad("unknown status item");
            };
            match word.as_slice() {
                b"MESSAGES" => status.messages = Some(count(&|_| true)),
                b"RECENT" => status.recent = Some(0),
                b"UIDNEXT" => status.uid_next = Some(listing.uid_next),
                b"UIDVALIDITY" => status.uid_validity = Some(listing.uid_validity),
                b"UNSEEN" => status.unseen = Some(count(&|f| !f.contains(Flags::SEEN))),
                b"DELETED" => status.deleted = Some(count(&|f| f.contains(Flags::DELETED))),
                b"SIZE" => status.size = Some(listing.messages.iter().map(|m| m.size).sum()),
                _ => return self.bad("unknown status item"),
            }
        }
        self.say(&Data::MailboxStatus(status))?;
        self.ok("completed")
    }

    // ---- messages -----------------------------------------------------------------------------------------------

    fn uid(&mut self, tag: &str, args: &[Value]) -> io::Result<Next> {
        let sub = args
            .first()
            .and_then(Value::as_astring)
            .map(<[u8]>::to_ascii_uppercase)
            .unwrap_or_default();
        // The library hands over `UID` only with a sub-command, but an empty list must not panic here either.
        let rest = args.get(1..).unwrap_or_default();
        match sub.as_slice() {
            b"FETCH" => self.fetch(rest, true),
            b"STORE" => self.store(rest, true),
            b"SEARCH" => self.search(tag, rest, true),
            b"EXPUNGE" => match rest {
                [set] => match set.as_astring().and_then(Set::parse) {
                    Some(set) => self.expunge(Some(&set), false),
                    None => self.bad("not a UID set"),
                },
                _ => self.bad("a UID set expected"),
            },
            _ => self.no("CANNOT", "this server has the one mailbox, INBOX"),
        }
    }

    /// The positions in the mailbox that a set names.
    fn indices(&self, set: Option<&Value>, by_uid: bool) -> Result<Vec<usize>, &'static str> {
        let selected = self.selected.as_ref().ok_or("no mailbox is selected")?;
        let set = set
            .and_then(Value::as_astring)
            .and_then(Set::parse)
            .ok_or("not a sequence set")?;
        let count = u32::try_from(selected.entries.len()).unwrap_or(u32::MAX);
        // RFC 9051 section 9, `seq-number`: a number beyond the last message is refused.
        if !by_uid && set.highest() > count {
            return Err("message number out of range");
        }
        let star = selected.star_uid();
        Ok(selected
            .entries
            .iter()
            .enumerate()
            .filter(|&(i, e)| {
                if by_uid {
                    set.contains(e.uid, star)
                } else {
                    set.contains(u32::try_from(i + 1).unwrap_or(u32::MAX), count)
                }
            })
            .map(|(i, _)| i)
            .collect())
    }

    /// `FETCH`. A message is read, answered and sent before the next is looked at, and what one message is answered
    /// with is held to `max-message` octets of sections (see [`fetch::answer`]), so what a command holds does not
    /// grow with what the client names. A message that cannot be sent whole (above `max-message`, or with a NUL
    /// where a literal may not have one) is answered with what can be, `NIL` for the sections, and does not end the
    /// range: the command ends with `NO` after the last message, `[CANNOT]` when a NUL kept a section back and
    /// `[LIMIT]` otherwise (RFC 9051 section 7.1).
    fn fetch(&mut self, args: &[Value], by_uid: bool) -> io::Result<Next> {
        let [set, spec] = args else {
            return self.bad("a message set and data items expected");
        };
        let Some(mut items) = fetch::parse_items(spec) else {
            return self.bad("unknown or unsupported data item");
        };
        let indices = match self.indices(Some(set), by_uid) {
            Ok(indices) => indices,
            Err(text) => return self.bad(text),
        };
        if by_uid && !items.contains(&Item::Uid) {
            items.insert(0, Item::Uid);
        }
        let needs_content = items.iter().any(Item::needs_content);
        let read_only = self.selected.as_ref().is_none_or(|s| s.read_only);
        let marks = !read_only && items.iter().any(Item::marks_seen);
        let (shared, account) = (self.shared, self.who()?);
        let mut withheld: Option<&str> = None;
        for index in indices {
            if let Some(next) = self.interrupted() {
                return Ok(next);
            }
            let Some(entry) = self
                .selected
                .as_ref()
                .and_then(|s| s.entries.get(index))
                .copied()
            else {
                continue;
            };
            let (content, too_large) = if needs_content {
                match self.content_of(&account, &entry) {
                    Ok(read) => read,
                    // Removed by another session since the client last heard.
                    Err(StoreError::NoSuchMessage) => continue,
                    Err(e) => return self.failed(e),
                }
            } else {
                (None, false)
            };
            let max = shared.settings.max_message;
            let (mut out, whole, cause) =
                answers(&items, &entry, content.as_deref(), too_large, max);
            if let Some(cause) = cause {
                withheld = match (withheld, cause) {
                    (Some("CANNOT"), _) | (_, "CANNOT") => Some("CANNOT"),
                    _ => Some(cause),
                };
            }
            drop(content);
            // A message that was not sent whole is not marked seen: the client has not read it.
            let mut flags = entry.flags;
            let mut changed = false;
            if marks && whole && !flags.contains(Flags::SEEN) {
                match shared
                    .store
                    .update_flags(&account, entry.id, Flags::SEEN, Flags::NONE)
                {
                    Ok(now) => {
                        flags = now;
                        changed = true;
                        if let Some(e) = self
                            .selected
                            .as_mut()
                            .and_then(|s| s.entries.get_mut(index))
                        {
                            e.flags = now;
                        }
                    }
                    Err(StoreError::NoSuchMessage) => continue,
                    Err(e) => return self.failed(e),
                }
            }
            // The flags changed by this fetch are part of its answer (RFC 9051 section 6.4.5, `BODY[<section>]`).
            if changed {
                if let Ok(answer) = fetch::answer(&Item::Flags, &entry, flags, None, &mut 0) {
                    match out.iter_mut().find(|i| i.name == b"FLAGS") {
                        Some(slot) => *slot = answer,
                        None => out.push(answer),
                    }
                }
            }
            // `FETCH ()` is not a response; the `NO` at the end says what was not sent.
            if out.is_empty() {
                continue;
            }
            let sequence = u32::try_from(index + 1).unwrap_or(u32::MAX);
            self.say_owned(Data::Fetch {
                sequence,
                items: out,
            })?;
            // A large answer goes out as it is made.
            self.flush()?;
        }
        match withheld {
            Some(name) => self.no(name, "some messages could not be sent whole"),
            None => self.ok("FETCH completed"),
        }
    }

    /// The message of `entry` read whole, and whether it was too large to be (above `max-message`, by what the store
    /// says or by what was read).
    fn content_of(
        &self,
        account: &Account,
        entry: &Entry,
    ) -> Result<(Option<Vec<u8>>, bool), StoreError> {
        let max = self.shared.settings.max_message;
        if entry.size > max {
            return Ok((None, true));
        }
        let reader = self.shared.store.open(account, entry.id)?;
        Ok(match mail::read_all(reader, max, entry.size)? {
            Some(data) => (Some(data), false),
            None => (None, true),
        })
    }

    fn store(&mut self, args: &[Value], by_uid: bool) -> io::Result<Next> {
        if args.len() < 3 {
            return self.bad("a message set, an item and flags expected");
        }
        let item = args[1]
            .as_astring()
            .map(<[u8]>::to_ascii_uppercase)
            .unwrap_or_default();
        let (item, silent) = match item.strip_suffix(b".SILENT") {
            Some(base) => (base.to_vec(), true),
            None => (item, false),
        };
        if !matches!(item.as_slice(), b"FLAGS" | b"+FLAGS" | b"-FLAGS") {
            return self.bad("unknown or unsupported data item");
        }
        let mut wanted = Flags::NONE;
        let names = args[2..].iter().flat_map(|v| match v {
            Value::List(list) => list.iter().collect::<Vec<_>>(),
            other => vec![other],
        });
        for name in names {
            match name.as_astring().map(parse_flag) {
                Some(FlagArg::System(f)) => wanted |= f,
                // A keyword cannot be kept, and `\Recent` is the server's alone: neither is an error.
                Some(FlagArg::Ignored | FlagArg::Recent) => {}
                Some(FlagArg::Invalid) | None => return self.bad("not a flag"),
            }
        }
        let indices = match self.indices(args.first(), by_uid) {
            Ok(indices) => indices,
            Err(text) => return self.bad(text),
        };
        if self.selected.as_ref().is_none_or(|s| s.read_only) {
            return self.no("READ-ONLY", "the mailbox is read-only");
        }
        let (add, remove) = match item.as_slice() {
            b"FLAGS" => (wanted, Flags::ALL.without(wanted)),
            b"+FLAGS" => (wanted, Flags::NONE),
            _ => (Flags::NONE, wanted),
        };
        let account = self.who()?;
        // A chunk at a time, with a look at the clock and the stop flag between chunks. Each chunk is one batch call
        // of the store, so that a store that saves its state for every change saves it once for a chunk.
        for chunk in indices.chunks(STORE_CHUNK) {
            if let Some(next) = self.interrupted() {
                return Ok(next);
            }
            let (changed, failure) = self.change_flags(&account, chunk, add, remove);
            for (index, entry, flags) in changed {
                if !silent || by_uid {
                    let mut items = Vec::new();
                    if by_uid {
                        items.extend(fetch::answer(&Item::Uid, &entry, flags, None, &mut 0).ok());
                    }
                    if !silent {
                        items.extend(fetch::answer(&Item::Flags, &entry, flags, None, &mut 0).ok());
                    }
                    if !items.is_empty() {
                        let sequence = u32::try_from(index + 1).unwrap_or(u32::MAX);
                        self.say(&Data::Fetch { sequence, items })?;
                    }
                }
            }
            if let Some(e) = failure {
                return self.failed(e);
            }
        }
        self.ok("STORE completed")
    }

    /// Set and clear flags of the messages at `indices` of the selected mailbox, and say what each has then, in
    /// order. A message another session removed is left out. All of them are one call of
    /// [`update_flags_many`](mxkit_host::MailStore::update_flags_many), which a store with a cost for each change
    /// takes once. This is the only call of the store that changes flags for `STORE`.
    ///
    /// What was changed comes back with the error that stopped the rest, if one did: a message the store changed
    /// is the client's to be told of.
    fn change_flags(
        &mut self,
        account: &Account,
        indices: &[usize],
        add: Flags,
        remove: Flags,
    ) -> (Vec<(usize, Entry, Flags)>, Option<StoreError>) {
        let wanted: Vec<(usize, Entry)> = indices
            .iter()
            .filter_map(|&index| {
                let entry = self.selected.as_ref()?.entries.get(index).copied()?;
                Some((index, entry))
            })
            .collect();
        let batch: Vec<(MessageId, Flags, Flags)> = wanted
            .iter()
            .map(|(_, entry)| (entry.id, add, remove))
            .collect();
        let answers = match self.shared.store.update_flags_many(account, &batch) {
            Ok(answers) if answers.len() == batch.len() => answers,
            // A store that answers for fewer or more than it was asked about is not to be believed.
            Ok(_) => return (Vec::new(), Some(StoreError::CorruptState)),
            // Then none of it is to be taken as done.
            Err(e) => return (Vec::new(), Some(e)),
        };
        let mut changed = Vec::with_capacity(wanted.len());
        let mut failure = None;
        for ((index, entry), answer) in wanted.into_iter().zip(answers) {
            match answer {
                Ok(flags) => {
                    if let Some(e) = self
                        .selected
                        .as_mut()
                        .and_then(|s| s.entries.get_mut(index))
                    {
                        e.flags = flags;
                    }
                    changed.push((index, entry, flags));
                }
                Err(StoreError::NoSuchMessage) => {}
                Err(e) => failure = failure.or(Some(e)),
            }
        }
        (changed, failure)
    }

    fn search(&mut self, tag: &str, args: &[Value], by_uid: bool) -> io::Result<Next> {
        // `RETURN (MIN MAX ALL COUNT)`, which rev2 has in place of the rev1 answer.
        let mut returns: Option<(bool, bool, bool, bool)> = None;
        let mut keys = args;
        if matches!(args.first(), Some(Value::Atom(a)) if a.eq_ignore_ascii_case(b"RETURN")) {
            let Some(Value::List(options)) = args.get(1) else {
                return self.bad("RETURN options expected");
            };
            let mut chosen = (false, false, false, false);
            for option in options {
                match option
                    .as_astring()
                    .map(<[u8]>::to_ascii_uppercase)
                    .as_deref()
                {
                    Some(b"MIN") => chosen.0 = true,
                    Some(b"MAX") => chosen.1 = true,
                    Some(b"ALL") => chosen.2 = true,
                    Some(b"COUNT") => chosen.3 = true,
                    _ => return self.bad("unknown RETURN option"),
                }
            }
            if chosen == (false, false, false, false) {
                chosen.2 = true;
            }
            returns = Some(chosen);
            keys = &args[2..];
        }
        let query = match search::parse(keys) {
            Ok(query) => query,
            Err(SearchError::Charset) => {
                return self.done(
                    Status::No,
                    Some(Code::BadCharset(vec!["UTF-8".into(), "US-ASCII".into()])),
                    "unsupported charset",
                );
            }
            Err(SearchError::Syntax) => return self.bad("not a search"),
            Err(SearchError::Limit) => {
                return self.no("LIMIT", "a search text may be at most 1024 octets long");
            }
        };
        let Some(selected) = self.selected.as_ref() else {
            return self.bad("no mailbox is selected");
        };
        let (shared, account) = (self.shared, self.who()?);
        let count = u32::try_from(selected.entries.len()).unwrap_or(u32::MAX);
        let star_uid = selected.star_uid();
        let mut ids = Vec::new();
        // The list is copied so that the checks of `interrupted` can borrow the connection between messages.
        let entries = selected.entries.clone();
        for (index, entry) in entries.iter().enumerate() {
            if let Some(next) = self.interrupted() {
                return Ok(next);
            }
            let number = u32::try_from(index + 1).unwrap_or(u32::MAX);
            let content = Lazy::new(|| read_message(shared, &account, entry));
            let target = Target {
                number,
                entry,
                count,
                star_uid,
                content: &content,
            };
            if query.matches(&target) {
                ids.push(if by_uid { entry.uid } else { number });
            }
        }
        // rev1 answers with `SEARCH`, and rev2, once enabled, always with `ESEARCH` (RFC 9051 section 6.4.4).
        if returns.is_none() && !self.rev2 {
            self.say(&Data::Search { ids, modseq: None })?;
        } else {
            let (min, max, all, total) = returns.unwrap_or((false, false, true, false));
            let esearch = Esearch {
                tag: Some(tag.as_bytes().to_vec()),
                uid: by_uid,
                min: min.then(|| ids.first().copied()).flatten(),
                max: max.then(|| ids.last().copied()).flatten(),
                count: total.then(|| u32::try_from(ids.len()).unwrap_or(u32::MAX)),
                all: (all && !ids.is_empty()).then(|| sets::render(&ids)),
                ..Esearch::default()
            };
            self.say(&Data::Esearch(esearch))?;
        }
        self.ok("SEARCH completed")
    }
}

/// Write all of `data` to a socket by `deadline`. A client that reads nothing, or one octet at a time, cannot keep the
/// connection past it, and a stop is noticed within [`WRITE_POLL_MAX`] of the client's refusing to read, whatever the
/// deadline: the socket is put in non-blocking mode for the write, and a write that cannot go on waits a few
/// milliseconds, looks at the stop flag and the clock, and tries again. A write with a time limit would not do: after
/// one times out the state of a Windows socket is not defined, so it cannot be told how much was sent. Failing the
/// write ends the connection, as does the deadline or a stop after any write that leaves something unsent.
fn write_by(
    stream: &mut TcpStream,
    data: &[u8],
    deadline: Instant,
    stop: &AtomicBool,
) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    let written = write_nonblocking(stream, data, deadline, stop);
    // Reads rely on the read timeout of a blocking socket.
    let restored = stream.set_nonblocking(false);
    written.and(restored)
}

fn write_nonblocking(
    stream: &mut TcpStream,
    mut data: &[u8],
    deadline: Instant,
    stop: &AtomicBool,
) -> io::Result<()> {
    let mut poll = WRITE_POLL;
    while !data.is_empty() {
        let blocked = match stream.write(data) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => {
                data = &data[n..];
                poll = WRITE_POLL;
                false
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => true,
            Err(e) => return Err(e),
        };
        if !data.is_empty() {
            if stop.load(Ordering::SeqCst) {
                return Err(io::Error::other("the server is stopping"));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ErrorKind::TimedOut.into());
            }
            // Only a write that could not go on waits: one that made headway goes on at once.
            if blocked {
                std::thread::sleep(poll.min(left));
                poll = (poll * 2).min(WRITE_POLL_MAX);
            }
        }
    }
    Ok(())
}

/// `local@domain` as an account.
fn account_of(name: &str) -> Option<Account> {
    let (local, domain) = name.split_once('@')?;
    Account::new(local, domain).ok()
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;

    use super::*;

    #[test]
    fn a_plain_sign_in_prints_no_name() {
        let who = PlainSignIn {
            authcid: "hunter2-in-the-name-field".into(),
            authzid: Some("other-secret-name".into()),
        };
        let text = format!("{who:?} {who:#?}");
        assert!(!text.contains("hunter2") && !text.contains("other-secret"));
        assert!(text.contains("redacted"));
    }

    #[test]
    fn list_patterns_match_inbox() {
        for (pattern, matches) in [
            ("*", true),
            ("%", true),
            ("INBOX", true),
            ("inbox", true),
            ("IN%", true),
            ("I*X", true),
            ("INBOX/*", false),
            ("INBOX%", true),
            ("Sent", false),
            ("", false),
            ("%/%", false),
            ("INBO", false),
        ] {
            assert_eq!(wildcard(pattern.as_bytes(), b"INBOX"), matches, "{pattern}");
        }
    }

    /// A connected pair, the first end being the server's. The second end is returned to be kept open and unread.
    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (listener.accept().unwrap().0, client)
    }

    /// Write until a write fails, which it must once the buffers of both ends are full, and say how. Some systems
    /// take a very large write into their buffers at once, so it is written in pieces.
    fn write_until_error(
        stream: &mut TcpStream,
        deadline: Instant,
        stop: &AtomicBool,
    ) -> io::Error {
        let piece = vec![0_u8; 8 << 20];
        for _ in 0..512 {
            if let Err(e) = write_by(stream, &piece, deadline, stop) {
                return e;
            }
        }
        panic!("4 GiB were written to a client that reads nothing");
    }

    #[test]
    fn a_stop_is_noticed_while_a_client_reads_nothing() {
        let (mut server, _client) = pair();
        let stop = Arc::new(AtomicBool::new(false));
        let setter = {
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(300));
                stop.store(true, Ordering::SeqCst);
                Instant::now()
            })
        };
        // A deadline far off.
        let start = Instant::now();
        let e = write_until_error(&mut server, start + Duration::from_secs(60), &stop);
        let noticed = Instant::now();
        let set = setter.join().unwrap();
        assert!(e.to_string().contains("stopping"), "{e}");
        // Noticed within a poll or two, not at the end of a long write timeout: the bound is generous, for a loaded
        // machine, and still far below the 60 s of a write that waits for the client.
        assert!(
            noticed.saturating_duration_since(set) < Duration::from_secs(2),
            "{:?}",
            noticed.saturating_duration_since(set)
        );
        // The socket is blocking again, for the reads that follow.
        let mut again = server.try_clone().unwrap();
        again
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let mut one = [0_u8];
        let e = again.read(&mut one).unwrap_err();
        assert!(matches!(
            e.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut
        ));
    }

    #[test]
    fn the_deadline_ends_a_write_to_a_client_that_reads_nothing() {
        let (mut server, _client) = pair();
        let stop = AtomicBool::new(false);
        let start = Instant::now();
        let e = write_until_error(&mut server, start + Duration::from_millis(300), &stop);
        assert_eq!(e.kind(), ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn a_reading_client_gets_everything() {
        let (mut server, mut client) = pair();
        let stop = AtomicBool::new(false);
        let reader = thread::spawn(move || {
            let mut all = Vec::new();
            client.read_to_end(&mut all).unwrap();
            all.len()
        });
        let data = vec![7_u8; 8 << 20];
        write_by(
            &mut server,
            &data,
            Instant::now() + Duration::from_secs(60),
            &stop,
        )
        .unwrap();
        server.shutdown(Shutdown::Write).unwrap();
        assert_eq!(reader.join().unwrap(), data.len());
    }
}
