//! The client end of a session (RFC 9051 section 3).
//!
//! Several commands may be in flight. The combinations that RFC 9051 section 5.5 calls ambiguous are refused
//! before anything is written: a command that changes the session's state travels alone, a command with message
//! sequence numbers waits for everything but `FETCH`, `STORE` and `SEARCH`, one `LIST` and one `SEARCH` are
//! collected at a time, and nothing is sent while a literal or an exchange is waiting for the server.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

mod collect;
mod commands;
pub(crate) mod sasl;

pub use collect::{Reply, SearchResult};
pub use commands::{
    AppendOptions, ListReturn, ListSelect, MailboxName, Qresync, SelectOptions, StatusItem,
    StoreAction,
};

use crate::command::{Command, CommandError, Encoding, NonSync};
use crate::error::Error;
use crate::frame::{FrameEvent, Framer, Limits};
use crate::response::{Code, Data, Response, Status, StatusLine, Tagged};

/// How long an `IDLE` may run before it is ended and sent again, so that the server does not log the client off
/// (RFC 9051 section 6.3.13 asks for at least every 29 minutes).
pub const IDLE_RENEW_AFTER: Duration = Duration::from_secs(29 * 60);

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
    /// `NOOP`.
    Noop,
    /// `STARTTLS`.
    StartTls,
    /// `LOGIN`.
    Login,
    /// `AUTHENTICATE`.
    Authenticate,
    /// `ENABLE`.
    Enable,
    /// `SELECT`.
    Select,
    /// `EXAMINE`.
    Examine,
    /// `LIST`.
    List,
    /// `STATUS`.
    Status,
    /// `APPEND`.
    Append,
    /// `FETCH`.
    Fetch,
    /// `STORE`.
    Store,
    /// `COPY`.
    Copy,
    /// `SEARCH`.
    Search,
    /// `UID FETCH`.
    UidFetch,
    /// `UID STORE`.
    UidStore,
    /// `UID COPY`.
    UidCopy,
    /// `UID SEARCH`.
    UidSearch,
    /// `EXPUNGE`.
    Expunge,
    /// `CLOSE`.
    Close,
    /// `UNSELECT`.
    Unselect,
    /// `LOGOUT`.
    Logout,
    /// `IDLE`.
    Idle,
    /// `NAMESPACE`.
    Namespace,
    /// `UID EXPUNGE`.
    UidExpunge,
    /// `MOVE`.
    Move,
    /// `UID MOVE`.
    UidMove,
    /// `ID`.
    Id,
    /// `COMPRESS`.
    Compress,
}

impl CommandKind {
    /// Whether it changes the session's state, so that nothing may be in flight beside it.
    fn travels_alone(self) -> bool {
        matches!(
            self,
            Self::StartTls
                | Self::Login
                | Self::Authenticate
                | Self::Enable
                | Self::Select
                | Self::Examine
                | Self::Close
                | Self::Unselect
                | Self::Logout
                | Self::Idle
                | Self::Compress
        )
    }

    /// Whether the server sends no `EXPUNGE` while it is in progress (RFC 9051 section 5.5).
    fn keeps_sequence_numbers(self) -> bool {
        matches!(self, Self::Fetch | Self::Store | Self::Search)
    }
}

/// The tag of one command, which its [`Event::Completed`] carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tag(u64);

impl fmt::Display for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "A{}", self.0)
    }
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
    /// The last `HIGHESTMODSEQ` the server reported (RFC 7162 section 3.1.2.1). The `MODSEQ` of a
    /// [`Data::Fetch`] does not change it.
    pub highest_mod_seq: Option<u64>,
    /// The server said `NOMODSEQ`: the mailbox keeps no mod-sequences, and nothing that uses them is sent.
    pub no_mod_seq: bool,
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
        /// The tag that sending it returned.
        tag: Tag,
        /// Which command.
        command: CommandKind,
        /// Its condition, code and text.
        line: StatusLine,
        /// What the server sent in answer to a command that collects it.
        reply: Reply,
    },
    /// The server is ready for the message of an `APPEND`: give it to [`Client::append_data`].
    AppendReady {
        /// The `APPEND`.
        tag: Tag,
    },
    /// The server accepted `IDLE` and now reports changes as they happen. End it with [`Client::done`], at the
    /// latest after `renew_within` ([`IDLE_RENEW_AFTER`]), and send [`Client::idle`] again to go on. The
    /// session has no clock: the caller keeps the time.
    Idling {
        /// The `IDLE`.
        tag: Tag,
        /// The longest it should run.
        renew_within: Duration,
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
    /// `COMPRESS DEFLATE` was accepted (RFC 4978 section 3): from here each direction is a DEFLATE stream,
    /// under TLS where there is TLS. This crate neither compresses nor decompresses. Start the two streams,
    /// call [`Client::compression_started`], and from then on compress what [`Client::take_output`] yields
    /// and give [`Client::receive`] what was decompressed, beginning with `received`.
    Compress {
        /// The octets that already arrived behind the server's `OK`. They are compressed: decompress them
        /// first. A small compressed input can expand enormously: decompress in bounded pieces and
        /// call [`Client::poll`] between them.
        received: Vec<u8>,
    },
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
    /// `AUTHENTICATE` was not sent: the mechanism may negotiate a security layer, which would not be applied.
    SecurityLayer,
    /// A SASL mechanism refused to start, or did not accept the server's `OK`. In the second case the session
    /// is over.
    Sasl(mxkit_sasl::Error),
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
            Self::SecurityLayer => f.write_str("the mechanism may negotiate a security layer"),
            Self::Sasl(e) => write!(f, "authentication failed: {e}"),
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

struct Pending {
    tag: Tag,
    kind: CommandKind,
    /// Chunks still waiting for a continuation request.
    chunks: VecDeque<Vec<u8>>,
    /// An initial response held back because the server lacks `SASL-IR`.
    initial: Option<Vec<u8>>,
    /// Whose move it is in an exchange of continuations: an `AUTHENTICATE` or an `IDLE`.
    turn: Turn,
    /// Whether the server sent capabilities since the command was issued.
    capabilities_seen: bool,
    /// The message of an `APPEND` that is not all written yet.
    upload: Option<Upload>,
    /// What has been collected for the command.
    reply: Reply,
    /// The octets that `reply` holds.
    held: usize,
    /// The mailbox a `STATUS` asked about, as written.
    mailbox: Vec<u8>,
    /// The capability an `ENABLE` asked for.
    enabling: &'static str,
    /// Whether an `ENABLED` response named it.
    enabled: bool,
    /// The mechanism that answers the challenges of an `AUTHENTICATE`.
    sasl: Option<sasl::Exchange>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Turn {
    /// The server has not asked for anything.
    Server,
    /// Its continuation waits for the caller: a challenge to answer, or `IDLE` to end.
    Caller,
    /// `DONE` was written; no further continuation belongs to this command.
    Done,
}

/// Whether the driver compresses (RFC 4978).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Compression {
    Off,
    /// The server said `OK` and the driver has not yet confirmed the switch.
    Switching,
    On,
}

/// What `ENABLE` has turned on, and whether it may still be sent.
#[derive(Debug, Clone, Copy, Default)]
struct Enabled {
    rev2: bool,
    qresync: bool,
    /// A mailbox was selected, after which `ENABLE` may not be sent (RFC 9051 section 6.3.1).
    too_late: bool,
}

/// The state of an `APPEND` literal.
#[derive(Debug, Clone, Copy)]
struct Upload {
    remaining: u64,
    /// Whether the server has to ask for it.
    synchronizing: bool,
    /// Whether the octets may be written now.
    ready: bool,
    /// Whether [`Event::AppendReady`] has been reported.
    announced: bool,
}

/// An IMAP client session without the I/O.
///
/// Give it what arrives with [`receive`](Self::receive), call [`poll`](Self::poll) until it returns
/// `Ok(None)`, and send whatever [`take_output`](Self::take_output) yields. `Debug` shows no traffic.
pub struct Client {
    framer: Framer,
    limits: Limits,
    state: State,
    tls: bool,
    tls_pending: bool,
    compression: Compression,
    allow_cleartext: bool,
    capabilities: Option<Vec<String>>,
    mailbox: Option<Mailbox>,
    /// The commands in flight, oldest first. Only the newest can be waiting for the server.
    pending: VecDeque<Pending>,
    enabled: Enabled,
    sasl_error: Option<mxkit_sasl::Error>,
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
            .field(
                "pending",
                &self.pending.iter().map(|p| p.kind).collect::<Vec<_>>(),
            )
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
            compression: Compression::Off,
            allow_cleartext: false,
            capabilities: None,
            mailbox: None,
            pending: VecDeque::new(),
            enabled: Enabled::default(),
            sasl_error: None,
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
    /// [`ClientError::State`], with nothing taken, between [`Event::Compress`] and
    /// [`compression_started`](Self::compression_started).
    pub fn receive(&mut self, data: &[u8]) -> Result<(), ClientError> {
        self.alive()?;
        if self.tls_pending && !data.is_empty() {
            return self.fail(ClientError::PlaintextAfterStartTls);
        }
        if self.compression == Compression::Switching && !data.is_empty() {
            return Err(ClientError::State("compression has not been started"));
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
            if let Some(tag) = self.announce_upload() {
                return Ok(Some(Event::AppendReady { tag }));
            }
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
                // A reader of responses reports neither of the first two.
                Ok(
                    Some(
                        FrameEvent::Continue
                        | FrameEvent::Refused { .. }
                        | FrameEvent::NulInLiteral { .. },
                    )
                    | None,
                ) => break,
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

    /// The driver is compressing and decompressing, after [`Event::Compress`].
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] when `COMPRESS` was not just accepted.
    pub fn compression_started(&mut self) -> Result<(), ClientError> {
        self.alive()?;
        if self.compression != Compression::Switching {
            return Err(ClientError::State("no COMPRESS in progress"));
        }
        self.compression = Compression::On;
        Ok(())
    }

    /// Send `COMPRESS DEFLATE` (RFC 4978). Nothing else may be sent until the server answered; on `OK`,
    /// [`Event::Compress`] follows instead of a completion.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] when the server does not advertise `COMPRESS=DEFLATE`, compression is on already,
    /// or a command is in progress.
    pub fn compress(&mut self) -> Result<Tag, ClientError> {
        self.admit(CommandKind::Compress, false)?;
        if self.compression != Compression::Off {
            return Err(ClientError::State("already compressing"));
        }
        if !self.has_capability("COMPRESS=DEFLATE") {
            return Err(ClientError::State("COMPRESS=DEFLATE is not advertised"));
        }
        let command = Command::new("COMPRESS")?.atom("DEFLATE")?;
        self.send(CommandKind::Compress, &command, None)
    }

    /// Send `CAPABILITY`.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a command cannot be sent now.
    pub fn capability(&mut self) -> Result<Tag, ClientError> {
        self.admit(CommandKind::Capability, false)?;
        self.send(CommandKind::Capability, &Command::new("CAPABILITY")?, None)
    }

    /// Send `STARTTLS`.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] unless the session is unauthenticated, in clear text, and the server advertises
    /// `STARTTLS`.
    pub fn starttls(&mut self) -> Result<Tag, ClientError> {
        self.admit(CommandKind::StartTls, false)?;
        if self.tls || self.state != State::NotAuthenticated {
            return Err(ClientError::State("STARTTLS"));
        }
        // TLS goes under the compression (RFC 4978 section 3), which a driver already compressing cannot do.
        if self.compression != Compression::Off {
            return Err(ClientError::State("STARTTLS after COMPRESS"));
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
    pub fn login(&mut self, user: &[u8], password: &[u8]) -> Result<Tag, ClientError> {
        self.admit(CommandKind::Login, false)?;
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

    /// Send `LOGOUT`.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a command cannot be sent now.
    pub fn logout(&mut self) -> Result<Tag, ClientError> {
        self.admit(CommandKind::Logout, false)?;
        self.send(CommandKind::Logout, &Command::new("LOGOUT")?, None)
    }

    /// Whether the session speaks `IMAP4rev2`: the server offers nothing else, or `ENABLE` chose it. Both
    /// revisions advertised means rev1 behaviour until then (RFC 9051 section 7.2.2).
    #[must_use]
    pub fn is_rev2(&self) -> bool {
        self.enabled.rev2 || (self.has_capability("IMAP4rev2") && !self.has_capability("IMAP4rev1"))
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
                .iter()
                .any(|p| matches!(p.kind, CommandKind::Select | CommandKind::Examine))
    }

    fn alive(&self) -> Result<(), ClientError> {
        self.failed.map_or(Ok(()), Err)
    }

    fn fail<T>(&mut self, e: ClientError) -> Result<T, ClientError> {
        self.failed = Some(e);
        self.pending.clear();
        self.output.clear();
        Err(e)
    }

    /// Whether a command of this kind, holding message sequence numbers or not, may be written now.
    fn admit(&self, kind: CommandKind, sequence: bool) -> Result<(), ClientError> {
        self.alive()?;
        if self.tls_pending {
            return Err(ClientError::State("TLS negotiation"));
        }
        // RFC 4978 section 3: the first command after COMPRESS is compressed.
        if self.compression == Compression::Switching {
            return Err(ClientError::State("compression has not been started"));
        }
        match self.state {
            State::Greeting => return Err(ClientError::State("no greeting yet")),
            State::Logout => return Err(ClientError::State("logged out")),
            _ => {}
        }
        let alone = kind.travels_alone() || self.pending.iter().any(|p| p.kind.travels_alone());
        if alone && !self.pending.is_empty() {
            return Err(ClientError::State("a command is in progress"));
        }
        // RFC 9051 section 5.5: continuations are negotiated before any further command begins.
        if self
            .pending
            .back()
            .is_some_and(|p| !p.chunks.is_empty() || p.upload.is_some())
        {
            return Err(ClientError::State("a literal is waiting to be sent"));
        }
        if sequence && !self.pending.iter().all(|p| p.kind.keeps_sequence_numbers()) {
            return Err(ClientError::State(
                "message sequence numbers are ambiguous while that command is in progress",
            ));
        }
        let search = |k| matches!(k, CommandKind::Search | CommandKind::UidSearch);
        let single = matches!(
            kind,
            CommandKind::List | CommandKind::Namespace | CommandKind::Id
        );
        let twice = self
            .pending
            .iter()
            .any(|p| (single && p.kind == kind) || (search(kind) && search(p.kind)));
        if twice {
            return Err(ClientError::State(
                "its responses could not be told from those of the command in progress",
            ));
        }
        Ok(())
    }

    fn encoding(&self) -> Encoding {
        let rev2 = self.is_rev2();
        Encoding {
            non_sync: if self.has_capability("LITERAL+") {
                NonSync::Any
            } else if self.has_capability("LITERAL-") || rev2 {
                NonSync::Small
            } else {
                NonSync::Never
            },
            utf8_quoted: rev2,
        }
    }

    fn send(
        &mut self,
        kind: CommandKind,
        command: &Command,
        initial: Option<Vec<u8>>,
    ) -> Result<Tag, ClientError> {
        let tag = alloc::format!("{}", Tag(self.tags + 1));
        let chunks = command.encode(&tag, self.encoding())?;
        Ok(self.launch(kind, chunks.into(), initial))
    }

    /// Write the first chunk of an encoded command and remember it.
    fn launch(
        &mut self,
        kind: CommandKind,
        mut chunks: VecDeque<Vec<u8>>,
        initial: Option<Vec<u8>>,
    ) -> Tag {
        self.tags += 1;
        let tag = Tag(self.tags);
        self.output.extend(chunks.pop_front().unwrap_or_default());
        self.pending.push_back(Pending {
            tag,
            kind,
            chunks,
            initial,
            turn: Turn::Server,
            capabilities_seen: false,
            upload: None,
            reply: Reply::for_command(kind),
            held: 0,
            mailbox: Vec::new(),
            enabling: "",
            enabled: false,
            sasl: None,
        });
        tag
    }

    /// The tag of an `APPEND` whose message may now be written and has not been reported.
    fn announce_upload(&mut self) -> Option<Tag> {
        let p = self.pending.back_mut()?;
        let upload = p.upload.as_mut()?;
        if !upload.ready || upload.announced {
            return None;
        }
        upload.announced = true;
        Some(p.tag)
    }

    fn learn(&mut self, capabilities: &[String]) {
        self.capabilities = Some(capabilities.to_vec());
        for p in &mut self.pending {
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
            Response::Untagged(data) => self.untagged(data),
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
        let Some(p) = self.pending.back_mut() else {
            return Err(ClientError::Protocol("continuation without a command"));
        };
        if let Some(chunk) = p.chunks.pop_front() {
            self.output.extend(chunk);
            if let Some(upload) = p.upload.as_mut().filter(|_| p.chunks.is_empty()) {
                upload.ready |= !upload.synchronizing;
            }
            return Ok(None);
        }
        if let Some(upload) = p.upload.as_mut().filter(|u| !u.ready) {
            upload.ready = true;
            return Ok(None);
        }
        if p.kind == CommandKind::Idle && p.turn == Turn::Server {
            p.turn = Turn::Caller;
            return Ok(Some(Event::Idling {
                tag: p.tag,
                renew_within: IDLE_RENEW_AFTER,
            }));
        }
        if p.kind != CommandKind::Authenticate || p.turn != Turn::Server {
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
        if let Some(exchange) = &mut p.sasl {
            let line = exchange.line(&text)?;
            self.sasl_error = exchange.abandoned();
            self.output.extend(line);
            self.output.extend_from_slice(b"\r\n");
            return Ok(None);
        }
        p.turn = Turn::Caller;
        Ok(Some(Event::Challenge(text)))
    }

    fn tagged(&mut self, response: Tagged) -> Result<Event, ClientError> {
        let found = self
            .pending
            .iter()
            .position(|p| alloc::format!("{}", p.tag) == response.tag);
        let Some(mut p) = found.and_then(|i| self.pending.remove(i)) else {
            return Err(ClientError::Protocol("response for no command in progress"));
        };
        let mut line = response.line;
        self.screen(&mut line);
        let ok = line.status == Status::Ok;
        // RFC 7162 section 3.2.7: an expunge reports the new value in its tagged response.
        if let (Some(Code::HighestModSeq(n)), Some(m)) = (&line.code, &mut self.mailbox) {
            if self.state == State::Selected {
                m.highest_mod_seq = Some(*n);
            }
        }
        // A refusal before the literal was asked for just drops it. Anything else leaves the server and the
        // client disagreeing about where the message ends.
        if p.upload.is_some_and(|u| ok || u.ready) {
            return Err(ClientError::Protocol(
                "APPEND ended before its message was sent",
            ));
        }
        // RFC 9051 section 2.2.1: a command is sent whole before it can be carried out. An `OK` while a
        // literal, a held initial response or the answer to a challenge is still here is for something that
        // never left.
        let unsent = !p.chunks.is_empty()
            || p.initial.is_some()
            || (p.kind == CommandKind::Authenticate && p.turn == Turn::Caller);
        if ok && unsent {
            return Err(ClientError::Protocol(
                "OK before the command was sent whole",
            ));
        }
        let mut capabilities_seen = p.capabilities_seen;
        if let Some(Code::Capability(c)) = &line.code {
            self.capabilities = Some(c.clone());
            capabilities_seen = true;
        }
        if let Some(exchange) = p.sasl.as_mut().filter(|_| ok) {
            if let Err(e) = exchange.succeeded() {
                self.sasl_error = Some(e);
                return Err(ClientError::Sasl(e));
            }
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
            CommandKind::Compress if ok => {
                // Output still waiting would be compressed, though the server cannot have seen the command.
                if !self.output.is_empty() {
                    return Err(ClientError::Protocol(
                        "COMPRESS answered before it was sent",
                    ));
                }
                self.compression = Compression::Switching;
                return Ok(Event::Compress {
                    received: self.framer.take_buffered(),
                });
            }
            CommandKind::Login | CommandKind::Authenticate if ok => {
                self.state = State::Authenticated;
                // Capabilities may differ now (section 7.2.2).
                if !capabilities_seen {
                    self.capabilities = None;
                }
            }
            CommandKind::Enable if ok && p.enabled => match p.enabling {
                "QRESYNC" => self.enabled.qresync = true,
                _ => self.enabled.rev2 = true,
            },
            CommandKind::Select | CommandKind::Examine => {
                if ok {
                    self.state = State::Selected;
                    if let Some(m) = &mut self.mailbox {
                        m.read_only =
                            p.kind == CommandKind::Examine || line.code == Some(Code::ReadOnly);
                    }
                } else {
                    self.mailbox = None;
                }
            }
            CommandKind::Close | CommandKind::Unselect if ok => {
                self.state = State::Authenticated;
                self.mailbox = None;
            }
            CommandKind::Logout if ok => self.state = State::Logout,
            _ => {}
        }
        Ok(Event::Completed {
            tag: p.tag,
            command: p.kind,
            line,
            reply: p.reply,
        })
    }

    fn untagged(&mut self, mut data: Data) -> Result<Option<Event>, ClientError> {
        let authenticated = matches!(self.state, State::Authenticated | State::Selected);
        match &mut data {
            Data::Status(line) => {
                self.screen(line);
                if line.status == Status::Bye {
                    self.state = State::Logout;
                    return Ok(Some(Event::Bye(line.clone())));
                }
                if let Some(Code::Capability(c)) = &line.code {
                    self.learn(c);
                } else if !authenticated {
                    // RFC 9051 section 11.3: before authentication only CAPABILITY is believed.
                    line.code = None;
                }
                if line.status == Status::PreAuth {
                    return Ok(None);
                }
            }
            Data::Capability(c) => self.learn(c),
            // RFC 2971: ID is valid in any state, so the answer to one we sent is taken.
            Data::Id(_) if self.pending.iter().any(|p| p.kind == CommandKind::Id) => {}
            _ if !authenticated => return Ok(None),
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
                    | Data::Vanished { .. }
            )
        {
            return Ok(None);
        }
        // RFC 7162 section 3.2.10: only a client that enabled QRESYNC is sent VANISHED.
        if matches!(data, Data::Vanished { .. }) && !self.enabled.qresync {
            return Ok(None);
        }
        if let Some(m) = self.mailbox.as_mut().filter(|_| open) {
            track(m, &data);
        }
        Ok(self.collect(data)?.map(Event::Data))
    }
}

/// Keep what RFC 9051 says a client must remember about the selected mailbox.
fn track(m: &mut Mailbox, data: &Data) {
    match data {
        Data::Exists(n) => m.exists = *n,
        Data::Expunge(_) => m.exists = m.exists.saturating_sub(1),
        Data::Flags(f) => m.flags.clone_from(f),
        // Only without `EARLIER` do the messages leave the count (RFC 7162 section 3.2.10).
        Data::Vanished {
            earlier: false,
            uids,
        } => {
            let gone = uids.iter().fold(0u64, |n, &(a, b)| {
                n.saturating_add(u64::from(b.saturating_sub(a)) + 1)
            });
            m.exists = m
                .exists
                .saturating_sub(u32::try_from(gone).unwrap_or(u32::MAX));
        }
        Data::Status(line) => match &line.code {
            Some(Code::HighestModSeq(n)) => {
                m.highest_mod_seq = Some(*n);
                m.no_mod_seq = false;
            }
            Some(Code::NoModSeq) => {
                m.highest_mod_seq = None;
                m.no_mod_seq = true;
            }
            Some(Code::Closed) => *m = Mailbox::default(),
            Some(Code::UidValidity(n)) => m.uid_validity = Some(*n),
            Some(Code::UidNext(n)) => m.uid_next = Some(*n),
            Some(Code::PermanentFlags(f)) => m.permanent_flags = Some(f.clone()),
            _ => {}
        },
        _ => {}
    }
}
