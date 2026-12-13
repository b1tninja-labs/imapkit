//! The client end of a session (RFC 9051 section 3), one command in flight at a time.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use mxkit_core::base64;

use crate::command::{Command, CommandError, Encoding, NonSync};
use crate::error::Error;
use crate::frame::{FrameEvent, Framer, Limits};
use crate::response::{Code, Data, Response, Status, StatusLine, Tagged};

/// How the connection is protected when the session starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// TLS was negotiated before the greeting (an Implicit TLS port, RFC 8314).
    Tls,
    /// Clear text; STARTTLS may follow.
    Cleartext,
}

/// The session state of RFC 9051 section 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Waiting for the server's greeting.
    Greeting,
    /// Not authenticated.
    NotAuthenticated,
    /// Authenticated, no mailbox selected.
    Authenticated,
    /// A mailbox is selected.
    Selected,
    /// The server said `BYE` or `LOGOUT` completed.
    Logout,
}

/// The commands the session knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandKind {
    /// `CAPABILITY`.
    Capability,
    /// `STARTTLS`.
    StartTls,
    /// `LOGIN`.
    Login,
    /// `AUTHENTICATE`.
    Authenticate,
    /// `SELECT`.
    Select,
    /// `LOGOUT`.
    Logout,
}

/// What is known of the selected mailbox.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mailbox {
    /// The number of messages.
    pub exists: u32,
    /// The flags defined in the mailbox.
    pub flags: Vec<String>,
    /// The flags that can be stored permanently, when the server said.
    pub permanent_flags: Option<Vec<String>>,
    /// The UIDVALIDITY value.
    pub uid_validity: Option<u32>,
    /// The next UID.
    pub uid_next: Option<u32>,
    /// Whether the server opened it read-only.
    pub read_only: bool,
}

/// What [`Client::poll`] reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The greeting. `status` is `OK` or `PREAUTH`.
    Greeting(StatusLine),
    /// Untagged data that belongs to the current state.
    Data(Data),
    /// The command ended.
    Completed {
        /// Which command.
        command: CommandKind,
        /// Its condition, code and text.
        line: StatusLine,
    },
    /// An `AUTHENTICATE` challenge in base64, not yet decoded. Answer with [`Client::respond`] or
    /// [`Client::cancel`].
    Challenge(Vec<u8>),
    /// A body section follows in pieces, after [`Client::stream_sections_over`]: `len` octets as
    /// [`LiteralData`](Self::LiteralData), and then the [`Data::Fetch`] of the whole response.
    LiteralBegin {
        /// The message sequence number.
        sequence: u32,
        /// The item name, such as `BODY[]`.
        item: Vec<u8>,
        /// The octets to come.
        len: u64,
    },
    /// The next piece of that body section.
    LiteralData(Vec<u8>),
    /// STARTTLS was accepted. Negotiate TLS, then call [`Client::tls_established`].
    StartTls,
    /// The server is closing the connection.
    Bye(StatusLine),
}

/// Why the session refused a call or gave up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientError {
    /// The server's octets could not be read. The session is over.
    Wire(Error),
    /// A command could not be written; nothing was sent.
    Command(CommandError),
    /// The server did something the protocol does not allow here. The session is over.
    Protocol(&'static str),
    /// The call does not fit the session's state; nothing was sent.
    State(&'static str),
    /// Credentials or `PREAUTH` were refused: the connection is in clear text.
    Cleartext,
    /// `LOGIN` was not sent: the server advertises `LOGINDISABLED`.
    LoginDisabled,
    /// Octets arrived in clear text after STARTTLS was accepted (RFC 9051 section 6.2.1). The session is over.
    PlaintextAfterStartTls,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wire(e) => e.fmt(f),
            Self::Command(e) => e.fmt(f),
            Self::Protocol(what) => write!(f, "protocol violation: {what}"),
            Self::State(what) => write!(f, "not allowed now: {what}"),
            Self::Cleartext => f.write_str("refusing to authenticate in clear text"),
            Self::LoginDisabled => f.write_str("LOGIN is disabled by the server"),
            Self::PlaintextAfterStartTls => f.write_str("clear text after STARTTLS"),
        }
    }
}

impl core::error::Error for ClientError {}

impl From<Error> for ClientError {
    fn from(e: Error) -> Self {
        Self::Wire(e)
    }
}

impl From<CommandError> for ClientError {
    fn from(e: CommandError) -> Self {
        Self::Command(e)
    }
}

#[derive(Clone)]
struct Pending {
    tag: String,
    kind: CommandKind,
    /// Chunks still waiting for a continuation request.
    chunks: VecDeque<Vec<u8>>,
    /// An initial response held back because the server lacks `SASL-IR`.
    initial: Option<Vec<u8>>,
    /// Whether a challenge is waiting for an answer.
    challenged: bool,
    /// Whether the server sent capabilities since the command was issued.
    capabilities_seen: bool,
}

/// An IMAP client session without the I/O.
///
/// Give it what arrives with [`receive`](Self::receive), call [`poll`](Self::poll) until it returns
/// `Ok(None)`, and send whatever [`take_output`](Self::take_output) yields. `Debug` shows no traffic.
#[derive(Clone)]
pub struct Client {
    framer: Framer,
    limits: Limits,
    state: State,
    tls: bool,
    tls_pending: bool,
    allow_cleartext: bool,
    capabilities: Option<Vec<String>>,
    mailbox: Option<Mailbox>,
    pending: Option<Pending>,
    output: Vec<u8>,
    tags: u64,
    stream_over: Option<usize>,
    failed: Option<ClientError>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("state", &self.state)
            .field("tls", &self.tls)
            .field("pending", &self.pending.as_ref().map(|p| p.kind))
            .finish_non_exhaustive()
    }
}

impl Client {
    /// A session that is about to read the server's greeting.
    #[must_use]
    pub fn new(transport: Transport, limits: Limits) -> Self {
        Self {
            framer: Framer::responses(limits),
            limits,
            state: State::Greeting,
            tls: transport == Transport::Tls,
            tls_pending: false,
            allow_cleartext: false,
            capabilities: None,
            mailbox: None,
            pending: None,
            output: Vec::new(),
            tags: 0,
            stream_over: None,
            failed: None,
        }
    }

    /// Permit credentials and `PREAUTH` on an unprotected connection, which RFC 9051 sections 6.2.3 and 7.1.4
    /// forbid on an unsecure network. For a path protected by other means, or a loopback test.
    #[must_use]
    pub fn allow_cleartext(mut self) -> Self {
        self.allow_cleartext = true;
        self
    }

    /// Deliver body sections longer than `over` octets in pieces, as [`Event::LiteralBegin`] and
    /// [`Event::LiteralData`], instead of holding them whole (see [`Framer::stream_sections_over`]). Call it
    /// before the first octet is received.
    #[must_use]
    pub fn stream_sections_over(mut self, over: usize) -> Self {
        self.stream_over = Some(over);
        self.framer = self.responses();
        self
    }

    /// The session state.
    #[must_use]
    pub fn state(&self) -> State {
        self.state
    }

    /// The server's capabilities, or `None` when they are not known for the current protection and
    /// authentication state.
    #[must_use]
    pub fn capabilities(&self) -> Option<&[String]> {
        self.capabilities.as_deref()
    }

    /// Whether the server advertises `name`.
    #[must_use]
    pub fn has_capability(&self, name: &str) -> bool {
        self.capabilities
            .iter()
            .flatten()
            .any(|c| c.eq_ignore_ascii_case(name))
    }

    /// The selected mailbox.
    #[must_use]
    pub fn mailbox(&self) -> Option<&Mailbox> {
        self.mailbox
            .as_ref()
            .filter(|_| self.state == State::Selected)
    }

    /// The octets to send, which are removed from the session.
    #[must_use]
    pub fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.output)
    }

    /// Accept octets from the transport.
    ///
    /// # Errors
    ///
    /// [`ClientError::PlaintextAfterStartTls`] between [`Event::StartTls`] and
    /// [`tls_established`](Self::tls_established), or the error that ended the session.
    pub fn receive(&mut self, data: &[u8]) -> Result<(), ClientError> {
        self.alive()?;
        if self.tls_pending && !data.is_empty() {
            return self.fail(ClientError::PlaintextAfterStartTls);
        }
        self.framer.push(data);
        Ok(())
    }

    /// The next event, or `Ok(None)` when more octets are needed.
    ///
    /// # Errors
    ///
    /// [`ClientError`]; the session is over afterwards.
    pub fn poll(&mut self) -> Result<Option<Event>, ClientError> {
        self.alive()?;
        while !self.tls_pending {
            let step = match self.framer.next_event() {
                Ok(Some(FrameEvent::Frame(frame))) => Response::parse(&frame, &self.limits)
                    .map_err(ClientError::Wire)
                    .and_then(|r| self.handle(r)),
                Ok(Some(FrameEvent::LiteralBegin {
                    sequence,
                    item,
                    len,
                })) => Ok(self.mailbox_open().then_some(Event::LiteralBegin {
                    sequence,
                    item,
                    len,
                })),
                Ok(Some(FrameEvent::LiteralData(data))) => {
                    Ok(self.mailbox_open().then_some(Event::LiteralData(data)))
                }
                Ok(Some(FrameEvent::Continue) | None) => break,
                Err(e) => Err(e.into()),
            };
            match step {
                Ok(Some(event)) => return Ok(Some(event)),
                Ok(None) => {}
                Err(e) => return self.fail(e),
            }
        }
        Ok(None)
    }

    /// TLS is up after [`Event::StartTls`]. Everything learned in clear text is discarded.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] when STARTTLS was not just accepted.
    pub fn tls_established(&mut self) -> Result<(), ClientError> {
        self.alive()?;
        if !self.tls_pending {
            return Err(ClientError::State("no STARTTLS in progress"));
        }
        self.tls_pending = false;
        self.tls = true;
        self.capabilities = None;
        self.framer = self.responses();
        Ok(())
    }

    /// Send `CAPABILITY`.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a command cannot be sent now.
    pub fn capability(&mut self) -> Result<(), ClientError> {
        self.ready()?;
        self.send(CommandKind::Capability, &Command::new("CAPABILITY")?, None)
    }

    /// Send `STARTTLS`.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] unless the session is unauthenticated, in clear text, and the server advertises
    /// `STARTTLS`.
    pub fn starttls(&mut self) -> Result<(), ClientError> {
        self.ready()?;
        if self.tls || self.state != State::NotAuthenticated {
            return Err(ClientError::State("STARTTLS"));
        }
        if !self.has_capability("STARTTLS") {
            return Err(ClientError::State("STARTTLS is not advertised"));
        }
        self.send(CommandKind::StartTls, &Command::new("STARTTLS")?, None)
    }

    /// Send `LOGIN`.
    ///
    /// # Errors
    ///
    /// [`ClientError::Cleartext`] or [`ClientError::LoginDisabled`] as RFC 9051 section 6.2.3 requires;
    /// [`ClientError::State`] when the capabilities are unknown, so that `LOGINDISABLED` cannot be ruled out;
    /// [`ClientError::Command`] for CR, LF or NUL.
    pub fn login(&mut self, user: &[u8], password: &[u8]) -> Result<(), ClientError> {
        self.ready()?;
        if self.state != State::NotAuthenticated {
            return Err(ClientError::State("LOGIN"));
        }
        if !self.tls && !self.allow_cleartext {
            return Err(ClientError::Cleartext);
        }
        if self.capabilities.is_none() {
            return Err(ClientError::State("ask for CAPABILITY before LOGIN"));
        }
        if self.has_capability("LOGINDISABLED") {
            return Err(ClientError::LoginDisabled);
        }
        let command = Command::new("LOGIN")?.astring(user)?.astring(password)?;
        self.send(CommandKind::Login, &command, None)
    }

    /// Send `AUTHENTICATE`. The mechanism's messages are the caller's, already in base64; an empty initial
    /// response is `=`. Without `SASL-IR` the initial response is held for the server's first challenge
    /// (RFC 4959 section 3). No SASL security layer is supported.
    ///
    /// # Errors
    ///
    /// [`ClientError::Cleartext`] for `PLAIN` or `LOGIN` in clear text; [`ClientError::Command`] for a bad
    /// mechanism name or an initial response that is not base64.
    pub fn authenticate(
        &mut self,
        mechanism: &str,
        initial: Option<&[u8]>,
    ) -> Result<(), ClientError> {
        self.ready()?;
        if self.state != State::NotAuthenticated {
            return Err(ClientError::State("AUTHENTICATE"));
        }
        let plaintext = ["PLAIN", "LOGIN"]
            .iter()
            .any(|m| mechanism.eq_ignore_ascii_case(m));
        if plaintext && !self.tls && !self.allow_cleartext {
            return Err(ClientError::Cleartext);
        }
        let mut command = Command::new("AUTHENTICATE")?.atom(mechanism)?;
        let mut held = None;
        if let Some(text) = initial {
            if text != b"=" && (text.is_empty() || base64::decode(text).is_err()) {
                return Err(ClientError::Command(CommandError::BadToken));
            }
            if self.has_capability("SASL-IR") || self.rev2_only() {
                command = command.atom(&String::from_utf8_lossy(text))?;
            } else if text == b"=" {
                held = Some(Vec::new());
            } else {
                held = Some(text.to_vec());
            }
        }
        self.send(CommandKind::Authenticate, &command, held)
    }

    /// Answer an [`Event::Challenge`] with a base64 line, possibly empty.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] without a challenge; [`ClientError::Command`] when `line` is not base64.
    pub fn respond(&mut self, line: &[u8]) -> Result<(), ClientError> {
        if base64::decode(line).is_err() {
            return Err(ClientError::Command(CommandError::BadToken));
        }
        self.answer(line)
    }

    /// Abandon the exchange with a `*` line (RFC 9051 section 6.2.2).
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] without a challenge.
    pub fn cancel(&mut self) -> Result<(), ClientError> {
        self.answer(b"*")
    }

    /// Send `SELECT`. `mailbox` is the name as it goes on the wire.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] before authentication, and for a non-ASCII name unless the server speaks only
    /// `IMAP4rev2` (a rev1 name must already be modified UTF-7); [`ClientError::Command`] for CR, LF or NUL.
    pub fn select(&mut self, mailbox: &[u8]) -> Result<(), ClientError> {
        self.ready()?;
        if !matches!(self.state, State::Authenticated | State::Selected) {
            return Err(ClientError::State("SELECT"));
        }
        if !mailbox.is_ascii() && !self.rev2_only() {
            return Err(ClientError::State("non-ASCII mailbox name for IMAP4rev1"));
        }
        let command = Command::new("SELECT")?.astring(mailbox)?;
        self.send(CommandKind::Select, &command, None)?;
        self.mailbox = Some(Mailbox::default());
        // RFC 9051 section 6.3.2: a failing SELECT leaves nothing selected, so nothing is from here on.
        self.state = State::Authenticated;
        Ok(())
    }

    /// Send `LOGOUT`.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a command cannot be sent now.
    pub fn logout(&mut self) -> Result<(), ClientError> {
        self.ready()?;
        self.send(CommandKind::Logout, &Command::new("LOGOUT")?, None)
    }

    /// Both revisions advertised means rev1 behaviour until `ENABLE` (RFC 9051 section 7.2.2), which the
    /// session does not send yet.
    fn rev2_only(&self) -> bool {
        self.has_capability("IMAP4rev2") && !self.has_capability("IMAP4rev1")
    }

    fn responses(&self) -> Framer {
        let framer = Framer::responses(self.limits);
        match self.stream_over {
            Some(over) => framer.stream_sections_over(over),
            None => framer,
        }
    }

    /// Whether message data means something now (RFC 9051 section 11.3).
    fn mailbox_open(&self) -> bool {
        self.state == State::Selected
            || self
                .pending
                .as_ref()
                .is_some_and(|p| p.kind == CommandKind::Select)
    }

    fn alive(&self) -> Result<(), ClientError> {
        self.failed.map_or(Ok(()), Err)
    }

    fn fail<T>(&mut self, e: ClientError) -> Result<T, ClientError> {
        self.failed = Some(e);
        self.pending = None;
        self.output.clear();
        Err(e)
    }

    fn ready(&self) -> Result<(), ClientError> {
        self.alive()?;
        if self.tls_pending {
            return Err(ClientError::State("TLS negotiation"));
        }
        if self.pending.is_some() {
            return Err(ClientError::State("a command is in progress"));
        }
        match self.state {
            State::Greeting => Err(ClientError::State("no greeting yet")),
            State::Logout => Err(ClientError::State("logged out")),
            _ => Ok(()),
        }
    }

    fn send(
        &mut self,
        kind: CommandKind,
        command: &Command,
        initial: Option<Vec<u8>>,
    ) -> Result<(), ClientError> {
        let rev2 = self.rev2_only();
        let encoding = Encoding {
            non_sync: if self.has_capability("LITERAL+") {
                NonSync::Any
            } else if self.has_capability("LITERAL-") || rev2 {
                NonSync::Small
            } else {
                NonSync::Never
            },
            utf8_quoted: rev2,
        };
        let tag = alloc::format!("A{}", self.tags + 1);
        let mut chunks: VecDeque<_> = command.encode(&tag, encoding)?.into();
        self.tags += 1;
        self.output.extend(chunks.pop_front().unwrap_or_default());
        self.pending = Some(Pending {
            tag,
            kind,
            chunks,
            initial,
            challenged: false,
            capabilities_seen: false,
        });
        Ok(())
    }

    fn answer(&mut self, line: &[u8]) -> Result<(), ClientError> {
        self.alive()?;
        match &mut self.pending {
            Some(p) if p.challenged => {
                p.challenged = false;
                self.output.extend_from_slice(line);
                self.output.extend_from_slice(b"\r\n");
                Ok(())
            }
            _ => Err(ClientError::State("no challenge to answer")),
        }
    }

    fn learn(&mut self, capabilities: &[String]) {
        self.capabilities = Some(capabilities.to_vec());
        if let Some(p) = &mut self.pending {
            p.capabilities_seen = true;
        }
    }

    fn handle(&mut self, response: Response) -> Result<Option<Event>, ClientError> {
        if self.state == State::Greeting {
            return self.greeting(response).map(Some);
        }
        match response {
            Response::Continue(text) => self.continuation(text),
            Response::Tagged(t) => self.tagged(t).map(Some),
            Response::Untagged(data) => Ok(self.untagged(data)),
        }
    }

    fn greeting(&mut self, response: Response) -> Result<Event, ClientError> {
        let Response::Untagged(Data::Status(mut line)) = response else {
            return Err(ClientError::Protocol("expected a greeting"));
        };
        self.screen(&mut line);
        match line.status {
            Status::Ok => self.state = State::NotAuthenticated,
            Status::PreAuth if self.tls || self.allow_cleartext => {
                self.state = State::Authenticated;
            }
            // RFC 9051 section 7.1.4: PREAUTH in clear text rules STARTTLS out, so close.
            Status::PreAuth => return Err(ClientError::Cleartext),
            Status::Bye => {
                self.state = State::Logout;
                return Ok(Event::Bye(line));
            }
            Status::No | Status::Bad => {
                return Err(ClientError::Protocol("expected a greeting"));
            }
        }
        if let Some(Code::Capability(c)) = &line.code {
            self.capabilities = Some(c.clone());
        }
        Ok(Event::Greeting(line))
    }

    /// RFC 9051 section 11.3: an `ALERT` received in clear text is not to be trusted.
    fn screen(&self, line: &mut StatusLine) {
        if !self.tls && line.code == Some(Code::Alert) {
            line.code = None;
        }
    }

    fn continuation(&mut self, text: Vec<u8>) -> Result<Option<Event>, ClientError> {
        let Some(p) = &mut self.pending else {
            return Err(ClientError::Protocol("continuation without a command"));
        };
        if let Some(chunk) = p.chunks.pop_front() {
            self.output.extend(chunk);
            return Ok(None);
        }
        if p.kind != CommandKind::Authenticate || p.challenged {
            return Err(ClientError::Protocol("unexpected continuation"));
        }
        if let Some(initial) = p.initial.take() {
            if !text.is_empty() {
                return Err(ClientError::Protocol("expected an empty challenge"));
            }
            self.output.extend(initial);
            self.output.extend_from_slice(b"\r\n");
            return Ok(None);
        }
        p.challenged = true;
        Ok(Some(Event::Challenge(text)))
    }

    fn tagged(&mut self, response: Tagged) -> Result<Event, ClientError> {
        let Some(p) = self.pending.take().filter(|p| p.tag == response.tag) else {
            return Err(ClientError::Protocol("response for no command in progress"));
        };
        let mut line = response.line;
        self.screen(&mut line);
        let ok = line.status == Status::Ok;
        let mut capabilities_seen = p.capabilities_seen;
        if let Some(Code::Capability(c)) = &line.code {
            self.capabilities = Some(c.clone());
            capabilities_seen = true;
        }
        // After a BYE the session stays over, whatever the completion says.
        let ended = self.state == State::Logout;
        match p.kind {
            _ if ended => {}
            CommandKind::StartTls if ok => {
                // RFC 9051 section 6.2.1: nothing may follow the CRLF of this response in clear text.
                if self.framer.buffered() != 0 {
                    return Err(ClientError::PlaintextAfterStartTls);
                }
                self.tls_pending = true;
                self.capabilities = None;
                return Ok(Event::StartTls);
            }
            CommandKind::Login | CommandKind::Authenticate if ok => {
                self.state = State::Authenticated;
                // Capabilities may differ now (section 7.2.2).
                if !capabilities_seen {
                    self.capabilities = None;
                }
            }
            CommandKind::Select => {
                if ok {
                    self.state = State::Selected;
                    if let Some(m) = &mut self.mailbox {
                        m.read_only = line.code == Some(Code::ReadOnly);
                    }
                } else {
                    self.mailbox = None;
                }
            }
            CommandKind::Logout if ok => self.state = State::Logout,
            _ => {}
        }
        Ok(Event::Completed {
            command: p.kind,
            line,
        })
    }

    fn untagged(&mut self, mut data: Data) -> Option<Event> {
        let authenticated = matches!(self.state, State::Authenticated | State::Selected);
        match &mut data {
            Data::Status(line) => {
                self.screen(line);
                if line.status == Status::Bye {
                    self.state = State::Logout;
                    return Some(Event::Bye(line.clone()));
                }
                if let Some(Code::Capability(c)) = &line.code {
                    self.learn(c);
                } else if !authenticated {
                    // RFC 9051 section 11.3: before authentication only CAPABILITY is believed.
                    line.code = None;
                }
                if line.status == Status::PreAuth {
                    return None;
                }
            }
            Data::Capability(c) => self.learn(c),
            _ if !authenticated => return None,
            _ => {}
        }
        let open = self.mailbox_open();
        // Section 11.3: message data means nothing without a selected mailbox.
        if !open
            && matches!(
                data,
                Data::Exists(_)
                    | Data::Recent(_)
                    | Data::Expunge(_)
                    | Data::Flags(_)
                    | Data::Fetch { .. }
            )
        {
            return None;
        }
        if let Some(m) = self.mailbox.as_mut().filter(|_| open) {
            track(m, &data);
        }
        Some(Event::Data(data))
    }
}

/// Keep what RFC 9051 says a client must remember about the selected mailbox.
fn track(m: &mut Mailbox, data: &Data) {
    match data {
        Data::Exists(n) => m.exists = *n,
        Data::Expunge(_) => m.exists = m.exists.saturating_sub(1),
        Data::Flags(f) => m.flags.clone_from(f),
        Data::Status(line) => match &line.code {
            Some(Code::Closed) => *m = Mailbox::default(),
            Some(Code::UidValidity(n)) => m.uid_validity = Some(*n),
            Some(Code::UidNext(n)) => m.uid_next = Some(*n),
            Some(Code::PermanentFlags(f)) => m.permanent_flags = Some(f.clone()),
            _ => {}
        },
        _ => {}
    }
}
