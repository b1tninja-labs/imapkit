//! One connection: the socket, TLS, the protocol engine, and what it asks of the host.
//!
//! Nothing a client sends is logged: a password is often typed where a name belongs.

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

/// How often a waiting connection looks at the clock and the stop flag.
const TICK: Duration = Duration::from_millis(200);
/// The longest one call to write may wait, which also bounds how soon a stopping server gives up on a client that
/// reads nothing. A write that times out ends the session: the operating system does not say how much of it was
/// sent, so it could not be taken up again.
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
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
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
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
fn read_message(shared: &Shared, account: &Account, id: MessageId) -> Option<Vec<u8>> {
    let reader = shared.store.open(account, id).ok()?;
    mail::read_all(reader, shared.settings.max_message)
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
            at = at.min(self.connected + settings.login_timeout);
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
        if self.account.is_none() && self.connected.elapsed() > settings.login_timeout {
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
                log::limited(format_args!("the mail state cannot be read"));
                self.no("SERVERBUG", "cannot open the mailbox")
            }
            other => {
                log::limited(format_args!("the mail store failed: {other}"));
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
            Ok(request) => self.sign_in(
                &request.authcid,
                request.password.as_bytes(),
                request.authzid.as_deref(),
            ),
            Err(_) => self.bad("invalid PLAIN response"),
        }
    }

    fn sign_in_failed(&mut self) -> io::Result<Next> {
        log::limited(format_args!("sign-in refused from {}", self.peer.ip()));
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
        // Nobody is refused for the failures of others; an address that fails often is made to wait.
        let attempt = self.permit.attempt(name, Instant::now());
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
                self.permit.succeeded(&attempt);
                log::line(format_args!("{account} signed in from {}", self.peer.ip()));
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
            Verdict::Accepted(_) | Verdict::Refused => self.sign_in_failed(),
            Verdict::Unavailable => {
                self.permit.succeeded(&attempt);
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
                log::limited(format_args!("cannot look at the mailbox: {e}"));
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
    fn remove_deleted(&mut self, only: Option<&Set>, silent: bool) -> io::Result<Option<Next>> {
        let shared = self.shared;
        let account = self.who()?;
        let mut lock = match shared.store.lock_maildrop(&account) {
            Ok(lock) => lock,
            Err(e) => return self.failed(e).map(Some),
        };
        let Some(selected) = self.selected.as_mut() else {
            return Ok(Some(self.no("CANNOT", "no mailbox is selected")?));
        };
        let star = selected.star_uid();
        let (mut removed, mut failure) = (Vec::new(), None);
        for (index, entry) in selected.entries.iter().enumerate() {
            let chosen = only.is_none_or(|set| set.contains(entry.uid, star));
            if !chosen || !entry.flags.contains(Flags::DELETED) {
                continue;
            }
            match lock.remove(entry.id) {
                // Gone already is removed.
                Ok(()) | Err(StoreError::NoSuchMessage) => removed.push(index),
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            }
        }
        drop(lock);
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
        let rest = &args[1..];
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
        for index in indices {
            let Some(entry) = self
                .selected
                .as_ref()
                .and_then(|s| s.entries.get(index))
                .copied()
            else {
                continue;
            };
            let content = if needs_content {
                match shared.store.open(&account, entry.id) {
                    Ok(reader) => match mail::read_all(reader, shared.settings.max_message) {
                        Ok(Some(data)) => Some(data),
                        Ok(None) => return self.no("LIMIT", "a message is too large to fetch"),
                        Err(e) => return self.failed(e.into()),
                    },
                    // Removed by another session since the client last heard.
                    Err(StoreError::NoSuchMessage) => continue,
                    Err(e) => return self.failed(e),
                }
            } else {
                None
            };
            let mut flags = entry.flags;
            let mut changed = false;
            if marks && !flags.contains(Flags::SEEN) {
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
            let mut out = Vec::with_capacity(items.len() + 1);
            for item in &items {
                match fetch::answer(item, &entry, flags, content.as_deref()) {
                    Ok(answer) => out.push(answer),
                    Err(Unsendable::Nul) => {
                        return self.no("CANNOT", "a message holds a NUL, which cannot be sent");
                    }
                }
            }
            // The flags changed by this fetch are part of its answer (RFC 9051 section 6.4.5, `BODY[<section>]`).
            if changed && !items.contains(&Item::Flags) {
                if let Ok(answer) = fetch::answer(&Item::Flags, &entry, flags, None) {
                    out.push(answer);
                }
            }
            let sequence = u32::try_from(index + 1).unwrap_or(u32::MAX);
            self.say(&Data::Fetch {
                sequence,
                items: out,
            })?;
            // A large answer goes out as it is made.
            self.flush()?;
        }
        self.ok("FETCH completed")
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
        let (shared, account) = (self.shared, self.who()?);
        for index in indices {
            let Some(entry) = self
                .selected
                .as_ref()
                .and_then(|s| s.entries.get(index))
                .copied()
            else {
                continue;
            };
            let flags = match shared.store.update_flags(&account, entry.id, add, remove) {
                Ok(flags) => flags,
                Err(StoreError::NoSuchMessage) => continue,
                Err(e) => return self.failed(e),
            };
            if let Some(e) = self
                .selected
                .as_mut()
                .and_then(|s| s.entries.get_mut(index))
            {
                e.flags = flags;
            }
            if !silent || by_uid {
                let mut items = Vec::new();
                if by_uid {
                    items.extend(fetch::answer(&Item::Uid, &entry, flags, None).ok());
                }
                if !silent {
                    items.extend(fetch::answer(&Item::Flags, &entry, flags, None).ok());
                }
                if !items.is_empty() {
                    let sequence = u32::try_from(index + 1).unwrap_or(u32::MAX);
                    self.say(&Data::Fetch { sequence, items })?;
                }
            }
        }
        self.ok("STORE completed")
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
        };
        let Some(selected) = self.selected.as_ref() else {
            return self.bad("no mailbox is selected");
        };
        let (shared, account) = (self.shared, self.who()?);
        let count = u32::try_from(selected.entries.len()).unwrap_or(u32::MAX);
        let star_uid = selected.star_uid();
        let mut ids = Vec::new();
        for (index, entry) in selected.entries.iter().enumerate() {
            let number = u32::try_from(index + 1).unwrap_or(u32::MAX);
            let content = Lazy::new(|| read_message(shared, &account, entry.id));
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
/// connection past it: each call to write waits no longer than what is left, and one that makes no progress in that
/// time ends the write with an error, as does the deadline or a stop after any write that leaves something unsent.
fn write_by(
    stream: &mut TcpStream,
    mut data: &[u8],
    deadline: Instant,
    stop: &AtomicBool,
) -> io::Result<()> {
    while !data.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        // Zero is not a timeout, it is an error.
        stream.set_write_timeout(Some(left.clamp(Duration::from_millis(1), WRITE_TIMEOUT)))?;
        match stream.write(data) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            // A timeout is a client that is not reading.
            Err(e) => return Err(e),
        }
        if !data.is_empty() {
            if stop.load(Ordering::SeqCst) {
                return Err(io::Error::other("the server is stopping"));
            }
            if Instant::now() >= deadline {
                return Err(ErrorKind::TimedOut.into());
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
    use super::wildcard;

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
}
