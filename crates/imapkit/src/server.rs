//! The server end of a session: which commands are accepted in which state (RFC 9051 sections 3 and 6).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::mem;

use mxkit_core::base64;

use crate::client::{State, Transport, sasl};
use crate::command::{CommandLine, is_atom_char};
use crate::error::{Error, Oversize};
use crate::frame::{FrameEvent, Framer, Limits};
use crate::response::{Code, Data, Response, Status, StatusLine, Tagged, valid_tag};
use crate::value::Value;
use crate::write::ResponseError;

/// What the server offers and requires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// Capabilities beyond `IMAP4rev2` and `IMAP4rev1`, such as `AUTH=PLAIN`, `SASL-IR` or `ID`. Announce only
    /// what the application carries out.
    ///
    /// The server adds `IDLE`, `ENABLE`, `STARTTLS` and `LOGINDISABLED` itself. It leaves out
    /// `COMPRESS=DEFLATE`, which it cannot do, and `LITERAL+` unless [`Limits::non_sync_literal`] is at least
    /// [`Limits::literal`]; with `LITERAL+` announced it leaves out `LITERAL-`. Before authentication
    /// [`preauth_literal`](Self::preauth_literal) still bounds a literal, and a longer non-synchronizing one
    /// ends the session with `BYE` (RFC 7888 section 4).
    pub capabilities: Vec<String>,
    /// Offer `STARTTLS` on a clear-text connection.
    pub starttls: bool,
    /// Greet with `PREAUTH`: the transport has already said who the client is.
    pub preauth: bool,
    /// Take `LOGIN`, and the mechanisms that send the password or token itself, in clear text. RFC 9051
    /// section 6.2 requires TLS for passwords; this is for a test or a connection protected by other means.
    pub allow_cleartext_auth: bool,
    /// The longest literal taken before authentication. A whole command, or a `SASL` response, may then be
    /// twice as long.
    pub preauth_literal: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            capabilities: Vec::new(),
            starttls: false,
            preauth: false,
            allow_cleartext_auth: false,
            preauth_literal: 8 * 1024,
        }
    }
}

/// The octets of a client's answer to a SASL challenge. `Debug` shows nothing of them.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthData(Vec<u8>);

impl AuthData {
    /// The decoded octets, which may be a password.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for AuthData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthData(..)")
    }
}

/// What the application has to act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerEvent {
    /// A command that is allowed in this state. Send what it asks for with [`Server::send`] and end it with
    /// [`Server::complete`]; nothing further is read until then.
    Command(CommandLine),
    /// The client's answer to [`Server::challenge`]. Go on with another challenge or with
    /// [`Server::complete`].
    AuthResponse(AuthData),
    /// The client gave up on `AUTHENTICATE`, or answered with something that is not base64. It has been
    /// answered with `BAD`: drop the exchange.
    AuthCancelled,
    /// The client is in `IDLE`: [`Server::send`] what changes, `EXPUNGE` included.
    Idle,
    /// `IDLE` ended and has been answered.
    IdleDone,
    /// `STARTTLS` was accepted. Negotiate TLS, then call [`Server::tls_established`].
    StartTls,
    /// The client logged out. Send what [`Server::take_output`] yields and close.
    Logout,
}

/// Why the server end could not do something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerError {
    /// Not possible now.
    State(&'static str),
    /// The client broke the line rules or a limit. A `BYE` is waiting to be sent.
    Wire(Error),
    /// What the application gave cannot be written.
    Response(ResponseError),
    /// Octets arrived in clear after `STARTTLS` was accepted.
    PlaintextAfterStartTls,
    /// The session is over.
    Closed,
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::State(what) => write!(f, "not possible now: {what}"),
            Self::Wire(e) => write!(f, "from the client: {e}"),
            Self::Response(e) => write!(f, "response not written: {e}"),
            Self::PlaintextAfterStartTls => f.write_str("clear text after STARTTLS"),
            Self::Closed => f.write_str("the session is over"),
        }
    }
}

impl core::error::Error for ServerError {}

impl From<ResponseError> for ServerError {
    fn from(e: ResponseError) -> Self {
        Self::Response(e)
    }
}

/// A command that has been received and not yet answered.
#[derive(Clone)]
struct Current {
    tag: String,
    name: String,
}

#[derive(Clone)]
enum Phase {
    /// Reading commands.
    Ready,
    /// The application has a command.
    Busy(Current),
    /// A challenge was sent and its answer is awaited.
    Challenged(Current),
    /// In `IDLE`, awaiting `DONE`.
    Idling(Current),
}

/// Why a command is not carried out.
type Refusal = (Status, Option<Code>, &'static str);

fn bad(text: &'static str) -> Refusal {
    (Status::Bad, None, text)
}

fn privacy_required() -> Refusal {
    let code = Code::Other {
        name: "PRIVACYREQUIRED".into(),
        arguments: None,
    };
    (Status::No, Some(code), "TLS is required")
}

/// A say in whether a literal may be read, for what a host holds across connections, such as a budget of memory for
/// literals in flight.
///
/// [`Server`] asks before it sends the continuation request of a synchronizing literal, and refuses the command with
/// `NO [LIMIT]` when the answer is no, so that the client sends nothing (RFC 9051 section 4.3: the server may answer
/// a command that has a literal without a continuation request). A literal that was admitted is given back
/// once the command it belongs to is over: completed, refused, or the session is dropped. A non-synchronizing
/// literal is not asked about: it is on its way already, and at most [`Limits::non_sync_literal`] long.
pub trait LiteralGate: Send + Sync {
    /// Whether a literal of `len` octets may be read now. When it may, `len` is held until [`release`](Self::release).
    fn admit(&self, len: usize) -> bool;
    /// Give back `len` octets that were admitted.
    fn release(&self, len: usize);
}

/// The server end of one IMAP connection. It moves no octets and holds no mail.
///
/// Feed it what arrived with [`receive`](Self::receive), call [`poll`](Self::poll) until it returns `Ok(None)`,
/// and send what [`take_output`](Self::take_output) yields. It takes one command at a time.
///
/// `CAPABILITY`, `LOGOUT`, `STARTTLS`, `IDLE` and `NOOP` before authentication are handled here. Every other
/// command of RFC 9051, `CHECK` and `LSUB` of `IMAP4rev1`, and `ID` when announced, reach the application as
/// [`ServerEvent::Command`] in the states that allow them. Anything else is answered with `BAD`.
pub struct Server {
    framer: Framer,
    limits: Limits,
    config: ServerConfig,
    output: Vec<u8>,
    tls: bool,
    tls_pending: bool,
    state: State,
    phase: Phase,
    /// A continuation request was sent for the command being read.
    continuing: bool,
    gate: Option<Arc<dyn LiteralGate>>,
    /// The tag of the command being read, kept while there is a gate and the command has more than one literal.
    literal_tag: Option<String>,
    /// The octets of literals that `gate` admitted and has not been given back.
    held: usize,
}

impl fmt::Debug for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Server")
            .field("state", &self.state)
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

/// The limits before the client has proved who it is.
fn preauth_limits(limits: Limits, literal: usize) -> Limits {
    Limits {
        literal: limits.literal.min(literal),
        total: limits.total.min(literal.saturating_mul(2)),
        non_sync_literal: limits.non_sync_literal.min(literal),
        ..limits
    }
}

/// The tag and the upper-cased command name that a line starts with.
fn words(line: &[u8]) -> (Option<String>, String) {
    let mut words = line.split(|&b| b == b' ');
    let tag = words
        .next()
        .filter(|w| valid_tag(w))
        .map(|w| String::from_utf8_lossy(w).into_owned());
    let name = String::from_utf8_lossy(words.next().unwrap_or(&[])).to_ascii_uppercase();
    (tag, name)
}

/// Whether a `~{n}` literal is among the values. Their nesting was bounded when they were read.
fn holds_literal8(values: &[Value]) -> bool {
    values.iter().any(|value| match value {
        Value::Literal { binary, .. } => *binary,
        Value::List(list) => holds_literal8(list),
        _ => false,
    })
}

fn atom_argument(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::Atom(a)) => Some(String::from_utf8_lossy(a).to_ascii_uppercase()),
        _ => None,
    }
}

impl Server {
    /// Start a session on a connection that was just accepted. The greeting is waiting in
    /// [`take_output`](Self::take_output).
    ///
    /// # Errors
    ///
    /// [`ServerError::Response`] for a capability that is not an atom.
    pub fn new(
        transport: Transport,
        config: ServerConfig,
        limits: Limits,
    ) -> Result<Self, ServerError> {
        if !config
            .capabilities
            .iter()
            .all(|c| !c.is_empty() && c.bytes().all(is_atom_char))
        {
            return Err(ResponseError::BadToken.into());
        }
        let (state, first) = if config.preauth {
            (State::Authenticated, limits)
        } else {
            let first = preauth_limits(limits, config.preauth_literal);
            (State::NotAuthenticated, first)
        };
        let mut server = Self {
            framer: Framer::commands(first).reject_oversized_literals(),
            limits,
            config,
            output: Vec::new(),
            tls: transport == Transport::Tls,
            tls_pending: false,
            state,
            phase: Phase::Ready,
            continuing: false,
            gate: None,
            literal_tag: None,
            held: 0,
        };
        let status = if server.config.preauth {
            Status::PreAuth
        } else {
            Status::Ok
        };
        let code = Code::Capability(server.capabilities());
        server.untagged(Data::Status(StatusLine {
            status,
            code: Some(code),
            text: "ready".into(),
        }))?;
        Ok(server)
    }

    /// The literal of a command that is being read, if one is: a number that tells it from the ones before and after
    /// it (it counts the literals announced, and wraps), and the number of octets it announced. A host that wants a
    /// time limit on the whole of a literal, which the idle time is not (an octet now and then restarts it), starts a
    /// clock when the number changes and stops it when there is none. Only literals of commands are counted.
    #[must_use]
    pub fn literal_in_flight(&self) -> Option<(u64, usize)> {
        self.framer.literal_in_flight()
    }

    /// Ask `gate` before each synchronizing literal is read. See [`LiteralGate`].
    pub fn set_literal_gate(&mut self, gate: Arc<dyn LiteralGate>) {
        self.release_literals();
        self.gate = Some(gate);
    }

    /// Give back the literals that the gate admitted for the command that is over.
    fn release_literals(&mut self) {
        if let (Some(gate), 1..) = (&self.gate, self.held) {
            gate.release(self.held);
        }
        self.held = 0;
    }

    /// Ask the gate about the literal that waits for a continuation request. `false` when the command was refused
    /// instead, and dropped.
    fn admit_literal(&mut self, tag: Option<&str>) -> Result<bool, ServerError> {
        let len = self.framer.pending_len();
        let Some(gate) = &self.gate else {
            return Ok(true);
        };
        if gate.admit(len) {
            self.held = self.held.saturating_add(len);
            return Ok(true);
        }
        self.framer.abandon();
        self.release_literals();
        let code = Code::Other {
            name: "LIMIT".into(),
            arguments: None,
        };
        self.refuse(
            tag,
            (
                Status::No,
                Some(code),
                "the server holds as much as it may of what is being sent, try again later",
            ),
        )?;
        Ok(false)
    }

    /// The session state.
    #[must_use]
    pub fn state(&self) -> State {
        self.state
    }

    /// What is announced now.
    #[must_use]
    pub fn capabilities(&self) -> Vec<String> {
        // `IMAP4rev2` has `IDLE` and `ENABLE`, but a rev1 client looks for their names (RFC 2177 section 3).
        let mut out: Vec<String> = ["IMAP4rev2", "IMAP4rev1", "IDLE", "ENABLE"]
            .map(String::from)
            .into();
        // RFC 7888: `LITERAL+` takes a non-synchronizing literal of any size, and excludes `LITERAL-`.
        let any_size = self.limits.non_sync_literal >= self.limits.literal;
        let plus = any_size
            && self
                .config
                .capabilities
                .iter()
                .any(|c| c.eq_ignore_ascii_case("LITERAL+"));
        for capability in &self.config.capabilities {
            let password = capability
                .split_once('=')
                .is_some_and(|(k, m)| k.eq_ignore_ascii_case("AUTH") && self.would_expose(m));
            // What this end would have to do itself and either announces itself or cannot do.
            let is = |c: &str| capability.eq_ignore_ascii_case(c);
            let ours = is("STARTTLS")
                || is("LOGINDISABLED")
                || is("COMPRESS=DEFLATE")
                || (is("LITERAL+") && !any_size)
                || (is("LITERAL-") && plus);
            let listed = out.iter().any(|c| c.eq_ignore_ascii_case(capability));
            if !(password || ours || listed) {
                out.push(capability.clone());
            }
        }
        if self.config.starttls && !self.tls && self.state == State::NotAuthenticated {
            out.push("STARTTLS".into());
        }
        if self.would_expose("LOGIN") {
            out.push("LOGINDISABLED".into());
        }
        out
    }

    fn announced(&self, capability: &str) -> bool {
        self.capabilities()
            .iter()
            .any(|c| c.eq_ignore_ascii_case(capability))
    }

    /// Whether using the mechanism now would put a credential on the wire in clear.
    fn would_expose(&self, mechanism: &str) -> bool {
        sasl::sends_the_credential(mechanism) && !self.tls && !self.config.allow_cleartext_auth
    }

    /// Take the octets waiting to be sent.
    pub fn take_output(&mut self) -> Vec<u8> {
        mem::take(&mut self.output)
    }

    fn over(&self) -> bool {
        self.state == State::Logout
    }

    /// Give it what arrived from the client.
    ///
    /// # Errors
    ///
    /// [`ServerError::Closed`] once the session is over; [`ServerError::PlaintextAfterStartTls`] between
    /// [`ServerEvent::StartTls`] and [`tls_established`](Self::tls_established); [`ServerError::Wire`] when the
    /// client sends more ahead than one command may be long.
    pub fn receive(&mut self, data: &[u8]) -> Result<(), ServerError> {
        if self.over() {
            return Err(ServerError::Closed);
        }
        if self.tls_pending && !data.is_empty() {
            self.state = State::Logout;
            return Err(ServerError::PlaintextAfterStartTls);
        }
        self.framer.push(data);
        // The limits of the moment: a client that has not authenticated may queue far less.
        let now = self.framer.limits();
        let ahead = now.total.saturating_add(now.line);
        if self.framer.buffered() > ahead {
            return Err(self.broken(Error::TooLarge(Oversize::Total)));
        }
        Ok(())
    }

    /// End the session over what the client did.
    fn broken(&mut self, error: Error) -> ServerError {
        // The text of a wire error names the rule and none of the content.
        let text = format!("{error}");
        // Nothing to do if even that cannot be written.
        let _ = self.bye(&text);
        ServerError::Wire(error)
    }

    fn untagged(&mut self, data: Data) -> Result<(), ResponseError> {
        let bytes = Response::Untagged(data).encode()?;
        // A large answer is not copied again when nothing is waiting before it.
        if self.output.is_empty() {
            self.output = bytes;
        } else {
            self.output.extend_from_slice(&bytes);
        }
        Ok(())
    }

    fn tagged(
        &mut self,
        tag: &str,
        status: Status,
        code: Option<Code>,
        text: &str,
    ) -> Result<(), ResponseError> {
        let response = Response::Tagged(Tagged {
            tag: tag.into(),
            line: StatusLine {
                status,
                code,
                text: text.into(),
            },
        });
        let bytes = response.encode()?;
        self.output.extend_from_slice(&bytes);
        Ok(())
    }

    /// Answer a command that is not carried out. Without a usable tag the answer is untagged.
    fn refuse(&mut self, tag: Option<&str>, refusal: Refusal) -> Result<(), ServerError> {
        let (status, code, text) = refusal;
        match tag {
            Some(tag) => self.tagged(tag, status, code, text)?,
            None => self.untagged(Data::Status(StatusLine {
                status: Status::Bad,
                code: None,
                text: text.into(),
            }))?,
        }
        Ok(())
    }

    fn continuation(&mut self, text: &[u8]) -> Result<(), ResponseError> {
        let bytes = Response::Continue(text.to_vec()).encode()?;
        self.output.extend_from_slice(&bytes);
        Ok(())
    }

    /// The next thing to act on, or `Ok(None)` when more octets are needed or the application holds a command.
    ///
    /// # Errors
    ///
    /// [`ServerError::Wire`] when the client broke the line rules or a limit; the session is then over.
    pub fn poll(&mut self) -> Result<Option<ServerEvent>, ServerError> {
        loop {
            if self.over() || self.tls_pending {
                return Ok(None);
            }
            let event = match &self.phase {
                Phase::Busy(_) => return Ok(None),
                Phase::Ready => match self.framer.next_event() {
                    Err(e) => return Err(self.broken(e)),
                    Ok(None) => return Ok(None),
                    Ok(Some(event)) => self.framed(event)?,
                },
                Phase::Challenged(_) | Phase::Idling(_) => match self.framer.raw_line() {
                    Err(e) => return Err(self.broken(e)),
                    Ok(None) => return Ok(None),
                    Ok(Some(line)) => self.continued(&line)?,
                },
            };
            if event.is_some() {
                return Ok(event);
            }
        }
    }

    /// A line that answers a continuation request.
    fn continued(&mut self, line: &[u8]) -> Result<Option<ServerEvent>, ServerError> {
        match mem::replace(&mut self.phase, Phase::Ready) {
            Phase::Challenged(current) => {
                // RFC 9051 section 6.2.2: `*` cancels, and anything that is not base64 is rejected.
                let decoded = if line == b"*" {
                    Err("AUTHENTICATE cancelled")
                } else {
                    base64::decode(line).map_err(|_| "not base64")
                };
                match decoded {
                    Ok(data) => {
                        self.phase = Phase::Busy(current);
                        Ok(Some(ServerEvent::AuthResponse(AuthData(data))))
                    }
                    Err(text) => {
                        self.tagged(&current.tag, Status::Bad, None, text)?;
                        Ok(Some(ServerEvent::AuthCancelled))
                    }
                }
            }
            Phase::Idling(current) => {
                if line.eq_ignore_ascii_case(b"DONE") {
                    self.tagged(&current.tag, Status::Ok, None, "IDLE terminated")?;
                } else {
                    self.tagged(&current.tag, Status::Bad, None, "expected DONE")?;
                }
                Ok(Some(ServerEvent::IdleDone))
            }
            phase => {
                self.phase = phase;
                Ok(None)
            }
        }
    }

    fn framed(&mut self, event: FrameEvent) -> Result<Option<ServerEvent>, ServerError> {
        match event {
            FrameEvent::Frame(frame) => {
                self.continuing = false;
                let event = if let Ok(command) = CommandLine::parse(&frame, &self.limits) {
                    self.command(command)?
                } else {
                    let (tag, _) = words(frame.line());
                    self.refuse(tag.as_deref(), bad("syntax error"))?;
                    None
                };
                // What a command that the application never sees held is not held any longer.
                if !matches!(event, Some(ServerEvent::Command(_))) {
                    self.release_literals();
                }
                Ok(event)
            }
            // Refusing now keeps the client from sending what would only be thrown away, a password
            // included.
            // The first line and the state are the same for every further literal of the command, and reading
            // them again would cost that line each time.
            FrameEvent::Continue if self.continuing => {
                // The tag was found for the first literal: the first line may be long, and is not read again.
                let tag = self.literal_tag.take();
                let admitted = self.admit_literal(tag.as_deref());
                self.literal_tag = tag;
                if admitted? {
                    self.continuation(b"Ready")?;
                } else {
                    self.continuing = false;
                }
                Ok(None)
            }
            FrameEvent::Continue => {
                let (tag, name) = words(self.framer.first_line());
                match self.allowed(&name) {
                    Ok(()) if tag.is_some() => {
                        if self.admit_literal(tag.as_deref())? {
                            self.continuation(b"Ready")?;
                            self.continuing = true;
                            // Only for a gate that may refuse a later literal, which would need it.
                            self.literal_tag = self.gate.is_some().then_some(tag).flatten();
                        }
                    }
                    Ok(()) => {
                        self.framer.abandon();
                        self.refuse(None, bad("bad tag"))?;
                    }
                    Err(refusal) => {
                        self.framer.abandon();
                        self.release_literals();
                        self.refuse(tag.as_deref(), refusal)?;
                    }
                }
                Ok(None)
            }
            FrameEvent::Refused { line } => {
                self.continuing = false;
                self.release_literals();
                let (tag, _) = words(&line);
                self.refuse(tag.as_deref(), bad("literal too large"))?;
                Ok(None)
            }
            FrameEvent::NulInLiteral { line } => {
                self.continuing = false;
                self.release_literals();
                let (tag, _) = words(&line);
                self.refuse(tag.as_deref(), bad("NUL in a literal"))?;
                Ok(None)
            }
            // A reader of commands does not stream.
            FrameEvent::LiteralBegin { .. } | FrameEvent::LiteralData(_) => Ok(None),
        }
    }

    /// Whether the state allows the command (RFC 9051 sections 6.1 to 6.4).
    fn allowed(&self, name: &str) -> Result<(), Refusal> {
        let unauthenticated = self.state == State::NotAuthenticated;
        let selected = self.state == State::Selected;
        let ok = match name {
            "CAPABILITY" | "NOOP" | "LOGOUT" => true,
            "ID" => {
                if !self.announced("ID") {
                    return Err(bad("unknown command"));
                }
                true
            }
            "STARTTLS" => {
                if !self.config.starttls || self.tls {
                    return Err(bad("STARTTLS is not available"));
                }
                unauthenticated
            }
            "LOGIN" => {
                if unauthenticated && self.would_expose("LOGIN") {
                    return Err(privacy_required());
                }
                unauthenticated
            }
            "AUTHENTICATE" => unauthenticated,
            "ENABLE" => self.state == State::Authenticated,
            "SELECT" | "EXAMINE" | "CREATE" | "DELETE" | "RENAME" | "SUBSCRIBE" | "UNSUBSCRIBE"
            | "LIST" | "LSUB" | "NAMESPACE" | "STATUS" | "APPEND" | "IDLE" => !unauthenticated,
            "CLOSE" | "UNSELECT" | "EXPUNGE" | "CHECK" | "SEARCH" | "FETCH" | "STORE" | "COPY"
            | "MOVE" | "UID" => selected,
            _ => return Err(bad("unknown command")),
        };
        if ok {
            Ok(())
        } else {
            Err(bad("not allowed in this state"))
        }
    }

    /// What can only be judged once the arguments are there.
    fn arguments_allowed(&self, command: &CommandLine) -> Result<(), Refusal> {
        let first = atom_argument(command.arguments.first());
        // It may hold NUL, which no other argument can (RFC 9051 section 9).
        if command.name != "APPEND" && holds_literal8(&command.arguments) {
            return Err(bad("literal8 not allowed here"));
        }
        match command.name.as_str() {
            "CAPABILITY" | "NOOP" | "LOGOUT" | "STARTTLS" | "IDLE" | "CHECK" | "CLOSE"
            | "UNSELECT" | "EXPUNGE" | "NAMESPACE"
                if !command.arguments.is_empty() =>
            {
                Err(bad("no arguments expected"))
            }
            "UID"
                if !first.as_deref().is_some_and(|f| {
                    ["COPY", "MOVE", "FETCH", "SEARCH", "STORE", "EXPUNGE"].contains(&f)
                }) =>
            {
                Err(bad("unknown UID command"))
            }
            "AUTHENTICATE" => match first {
                None => Err(bad("mechanism expected")),
                Some(m) if self.would_expose(&m) => Err(privacy_required()),
                Some(m) if !self.announced(&format!("AUTH={m}")) => {
                    Err((Status::No, None, "unsupported mechanism"))
                }
                Some(_) => Ok(()),
            },
            _ => Ok(()),
        }
    }

    fn command(&mut self, command: CommandLine) -> Result<Option<ServerEvent>, ServerError> {
        if let Err(refusal) = self
            .allowed(&command.name)
            .and_then(|()| self.arguments_allowed(&command))
        {
            self.refuse(Some(&command.tag), refusal)?;
            return Ok(None);
        }
        let current = Current {
            tag: command.tag.clone(),
            name: command.name.clone(),
        };
        match command.name.as_str() {
            "CAPABILITY" => {
                let capabilities = self.capabilities();
                self.untagged(Data::Capability(capabilities))?;
                self.tagged(&current.tag, Status::Ok, None, "CAPABILITY completed")?;
                Ok(None)
            }
            "NOOP" if self.state == State::NotAuthenticated => {
                self.tagged(&current.tag, Status::Ok, None, "NOOP completed")?;
                Ok(None)
            }
            "LOGOUT" => {
                self.bye("logging out")?;
                self.tagged(&current.tag, Status::Ok, None, "LOGOUT completed")?;
                Ok(Some(ServerEvent::Logout))
            }
            "STARTTLS" => {
                self.tagged(&current.tag, Status::Ok, None, "begin TLS negotiation now")?;
                // RFC 9051 section 6.2.1, the second choice: what came in clear behind the command is thrown
                // away.
                drop(self.framer.take_buffered());
                self.tls_pending = true;
                Ok(Some(ServerEvent::StartTls))
            }
            "IDLE" => {
                self.continuation(b"idling")?;
                self.phase = Phase::Idling(current);
                Ok(Some(ServerEvent::Idle))
            }
            name => {
                if matches!(name, "SELECT" | "EXAMINE") && self.state == State::Selected {
                    // RFC 9051 section 7.1: tells the client that what follows is about the new mailbox.
                    self.untagged(Data::Status(StatusLine {
                        status: Status::Ok,
                        code: Some(Code::Closed),
                        text: "previous mailbox closed".into(),
                    }))?;
                    self.state = State::Authenticated;
                }
                self.phase = Phase::Busy(current);
                Ok(Some(ServerEvent::Command(command)))
            }
        }
    }

    /// TLS is up, after [`ServerEvent::StartTls`].
    ///
    /// # Errors
    ///
    /// [`ServerError::State`] when `STARTTLS` was not just accepted.
    pub fn tls_established(&mut self) -> Result<(), ServerError> {
        if !self.tls_pending {
            return Err(ServerError::State("no STARTTLS in progress"));
        }
        self.tls_pending = false;
        self.tls = true;
        Ok(())
    }

    /// Send untagged data.
    ///
    /// # Errors
    ///
    /// [`ServerError::State`] for an `EXPUNGE` or a `VANISHED` without `EARLIER` outside `IDLE` and a command
    /// other than `FETCH`, `STORE` and `SEARCH` (RFC 9051 section 7.5.1), for `BYE` or `PREAUTH`, and during
    /// `STARTTLS`; [`ServerError::Response`] for what cannot be written.
    pub fn send(&mut self, data: &Data) -> Result<(), ServerError> {
        self.may_send(data)?;
        self.untagged(data.clone())?;
        Ok(())
    }

    /// Send untagged data that the caller gives up, so that nothing of it is copied first: a `FETCH` answer with
    /// large literals is held once by the caller and once as the encoded response, not three times. The same as
    /// [`send`](Self::send) in what it accepts and writes.
    ///
    /// # Errors
    ///
    /// As [`send`](Self::send).
    pub fn send_owned(&mut self, data: Data) -> Result<(), ServerError> {
        self.may_send(&data)?;
        self.untagged(data)?;
        Ok(())
    }

    /// The rules of [`send`](Self::send), before anything is written.
    fn may_send(&self, data: &Data) -> Result<(), ServerError> {
        if self.over() {
            return Err(ServerError::Closed);
        }
        if self.tls_pending {
            return Err(ServerError::State("TLS negotiation"));
        }
        match data {
            Data::Status(line) if matches!(line.status, Status::Bye | Status::PreAuth) => {
                return Err(ServerError::State("not a status to send this way"));
            }
            Data::Expunge(_) | Data::Vanished { earlier: false, .. } => {
                let may = match &self.phase {
                    Phase::Idling(_) => true,
                    Phase::Busy(c) => !matches!(c.name.as_str(), "FETCH" | "STORE" | "SEARCH"),
                    Phase::Ready | Phase::Challenged(_) => false,
                };
                if !may {
                    return Err(ServerError::State("EXPUNGE may not be sent now"));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// End the command that the last [`ServerEvent::Command`] or [`ServerEvent::AuthResponse`] belongs to.
    /// `OK` moves the state as RFC 9051 section 3 says: `LOGIN` and `AUTHENTICATE` authenticate, `SELECT` and
    /// `EXAMINE` select, `CLOSE` and `UNSELECT` leave the mailbox.
    ///
    /// # Errors
    ///
    /// [`ServerError::State`] without such a command or for a status other than `OK`, `NO` and `BAD`;
    /// [`ServerError::Response`] for a code or text that cannot be written, and the command stays open.
    pub fn complete(
        &mut self,
        status: Status,
        code: Option<Code>,
        text: &str,
    ) -> Result<(), ServerError> {
        if self.over() {
            return Err(ServerError::Closed);
        }
        let Phase::Busy(current) = &self.phase else {
            return Err(ServerError::State("no command to complete"));
        };
        let current = current.clone();
        if !matches!(status, Status::Ok | Status::No | Status::Bad) {
            return Err(ServerError::State("a completion is OK, NO or BAD"));
        }
        self.tagged(&current.tag, status, code, text)?;
        self.phase = Phase::Ready;
        self.release_literals();
        let ok = status == Status::Ok;
        match current.name.as_str() {
            "LOGIN" | "AUTHENTICATE" if ok => {
                self.state = State::Authenticated;
                self.framer.set_limits(self.limits);
            }
            "SELECT" | "EXAMINE" if ok => self.state = State::Selected,
            "CLOSE" | "UNSELECT" if ok => self.state = State::Authenticated,
            _ => {}
        }
        Ok(())
    }

    /// Send a SASL challenge during `AUTHENTICATE`. The answer is [`ServerEvent::AuthResponse`].
    ///
    /// # Errors
    ///
    /// [`ServerError::State`] unless an `AUTHENTICATE` is waiting on the application.
    pub fn challenge(&mut self, data: &[u8]) -> Result<(), ServerError> {
        let current = match &self.phase {
            Phase::Busy(c) if c.name == "AUTHENTICATE" && !self.over() => c.clone(),
            _ => return Err(ServerError::State("no AUTHENTICATE to challenge")),
        };
        self.continuation(base64::encode(data).as_bytes())?;
        self.phase = Phase::Challenged(current);
        Ok(())
    }

    /// Say `BYE` and end the session, for a timeout or a shutdown. Send what
    /// [`take_output`](Self::take_output) yields, and close.
    ///
    /// # Errors
    ///
    /// [`ServerError::Closed`] when it is over already; [`ServerError::Response`] for a text with CR, LF or NUL.
    pub fn bye(&mut self, text: &str) -> Result<(), ServerError> {
        if self.over() {
            return Err(ServerError::Closed);
        }
        self.untagged(Data::Status(StatusLine {
            status: Status::Bye,
            code: None,
            text: text.into(),
        }))?;
        self.state = State::Logout;
        self.release_literals();
        Ok(())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.release_literals();
    }
}
