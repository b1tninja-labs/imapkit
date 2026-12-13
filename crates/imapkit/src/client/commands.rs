//! The commands of the authenticated and selected states (RFC 9051 sections 6.3 and 6.4).

use alloc::string::String;
use alloc::vec::Vec;

use super::{Client, ClientError, CommandKind, Mailbox, State, Tag, Turn, Upload};
use crate::command::{Command, CommandError, NonSync};
use crate::fetch::FetchAttribute;
use crate::response::{ID_FIELDS, ID_NAME, ID_VALUE};
use crate::search::{DateTime, Needs, SearchKey};
use crate::utf7::{NameError, decode_mailbox_name, encode_mailbox_name};

/// A mailbox name given to a command.
///
/// A `&str` is the name as a person reads it, and goes on the wire as the session's revision asks: modified
/// UTF-7 for `IMAP4rev1`, UTF-8 for `IMAP4rev2`. Octets, such as the `name` of a [`MailboxList`], go as they
/// are.
///
/// [`MailboxList`]: crate::MailboxList
#[derive(Debug, Clone, Copy)]
pub struct MailboxName<'a>(Form<'a>);

#[derive(Debug, Clone, Copy)]
enum Form<'a> {
    Name(&'a str),
    Wire(&'a [u8]),
}

impl<'a> From<&'a str> for MailboxName<'a> {
    fn from(name: &'a str) -> Self {
        Self(Form::Name(name))
    }
}

impl<'a> From<&'a String> for MailboxName<'a> {
    fn from(name: &'a String) -> Self {
        Self(Form::Name(name))
    }
}

impl<'a> From<&'a [u8]> for MailboxName<'a> {
    fn from(wire: &'a [u8]) -> Self {
        Self(Form::Wire(wire))
    }
}

impl<'a, const N: usize> From<&'a [u8; N]> for MailboxName<'a> {
    fn from(wire: &'a [u8; N]) -> Self {
        Self(Form::Wire(wire))
    }
}

impl<'a> From<&'a Vec<u8>> for MailboxName<'a> {
    fn from(wire: &'a Vec<u8>) -> Self {
        Self(Form::Wire(wire))
    }
}

/// A data item of a `STATUS` command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusItem {
    /// `MESSAGES`.
    Messages,
    /// `UIDNEXT`.
    UidNext,
    /// `UIDVALIDITY`.
    UidValidity,
    /// `UNSEEN`.
    Unseen,
    /// `DELETED`, of `IMAP4rev2`.
    Deleted,
    /// `SIZE`, of `IMAP4rev2` or `STATUS=SIZE`.
    Size,
    /// `RECENT`, of `IMAP4rev1`.
    Recent,
    /// `HIGHESTMODSEQ`, of `CONDSTORE`.
    HighestModSeq,
}

/// A selection option of an extended `LIST`: which names are wanted (RFC 5258 section 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListSelect {
    /// `SUBSCRIBED`: subscribed names, whether the mailboxes exist or not.
    Subscribed,
    /// `REMOTE`: remote mailboxes too.
    Remote,
    /// `RECURSIVEMATCH`: parents of matches too. It needs [`Subscribed`](Self::Subscribed).
    RecursiveMatch,
    /// `SPECIAL-USE`: only mailboxes with a special use (RFC 6154 section 2).
    SpecialUse,
}

/// A return option of an extended `LIST`: what is wanted about each name (RFC 5258 section 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListReturn {
    /// `SUBSCRIBED`: mark the subscribed ones.
    Subscribed,
    /// `CHILDREN`: say which have children.
    Children,
    /// `SPECIAL-USE`: give the special-use attributes (RFC 6154 section 2).
    SpecialUse,
}

impl ListSelect {
    fn name(self) -> &'static str {
        match self {
            Self::Subscribed => "SUBSCRIBED",
            Self::Remote => "REMOTE",
            Self::RecursiveMatch => "RECURSIVEMATCH",
            Self::SpecialUse => "SPECIAL-USE",
        }
    }
}

impl ListReturn {
    fn name(self) -> &'static str {
        match self {
            Self::Subscribed => "SUBSCRIBED",
            Self::Children => "CHILDREN",
            Self::SpecialUse => "SPECIAL-USE",
        }
    }
}

/// Add a parenthesized list of options, each once (RFC 5258 section 3).
fn options(command: Command, names: &[&str]) -> Result<Command, CommandError> {
    names
        .iter()
        .enumerate()
        .filter(|&(i, name)| !names.iter().take(i).any(|n| n == name))
        .try_fold(command.open(), |c, (_, name)| c.atom(name))
        .map(Command::close)
}

/// The parameters of a `SELECT` or `EXAMINE` (RFC 7162).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectOptions {
    /// `CONDSTORE`: ask for mod-sequences from the start (RFC 7162 section 3.1.8).
    pub condstore: bool,
    /// `QRESYNC`: ask what changed since the mailbox was last seen, after [`Client::enable_qresync`].
    pub qresync: Option<Qresync>,
}

/// What a client remembers of a mailbox, for the server to say what changed (RFC 7162 section 3.2.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Qresync {
    /// The last known `UIDVALIDITY`.
    pub uid_validity: u32,
    /// The last known `HIGHESTMODSEQ`.
    pub mod_seq: u64,
    /// The UIDs the client knows, such as `41,43:211`; no `*`.
    pub known_uids: Option<String>,
    /// Some message sequence numbers and, in the same order, their UIDs, so that the server need not report
    /// older expunges (section 3.2.5.2); no `*`.
    pub sequence_match: Option<(String, String)>,
}

/// A set of numbers that may not hold `*` or `$`.
fn known_set(command: Command, set: &str) -> Result<Command, CommandError> {
    if set.contains(['*', '$']) {
        return Err(CommandError::BadToken);
    }
    command.sequence_set(set)
}

/// A mod-sequence of at most 63 bits and at least `least`.
fn mod_sequence(n: u64, least: u64) -> Result<Vec<u8>, CommandError> {
    if n < least || i64::try_from(n).is_err() {
        return Err(CommandError::BadToken);
    }
    Ok(alloc::format!("{n}").into_bytes())
}

/// What `STORE` does with the flags given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreAction {
    /// Replace the flags.
    Replace,
    /// Add to them.
    Add,
    /// Remove from them.
    Remove,
}

/// What `APPEND` says about a message besides its octets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppendOptions {
    /// Flags to set, such as `\Seen`.
    pub flags: Vec<String>,
    /// The internal date; the server's time when `None`.
    pub date: Option<DateTime>,
}

/// Add a parenthesized flag list. `\Recent` is the server's alone (RFC 3501 section 2.3.2).
fn flag_list(command: Command, flags: &[impl AsRef<str>]) -> Result<Command, CommandError> {
    flags
        .iter()
        .try_fold(command.open(), |c, flag| {
            let flag = flag.as_ref();
            if flag.eq_ignore_ascii_case("\\Recent") {
                return Err(CommandError::BadToken);
            }
            c.atom(flag)
        })
        .map(Command::close)
}

impl Client {
    /// The name in `wire` as a person reads it: the reverse of what a `&str` [`MailboxName`] is written as.
    ///
    /// # Errors
    ///
    /// [`NameError`] when a rev1 server's name is not modified UTF-7, or a rev2 server's is not UTF-8.
    pub fn mailbox_name(&self, wire: &[u8]) -> Result<String, NameError> {
        if !self.is_rev2() {
            return decode_mailbox_name(wire);
        }
        let name = core::str::from_utf8(wire).map_err(|_| NameError::Octet)?;
        if name.contains(['\0', '\r', '\n']) {
            return Err(NameError::ForbiddenCharacter);
        }
        Ok(name.into())
    }

    fn wire_name(&self, name: MailboxName<'_>) -> Result<Vec<u8>, ClientError> {
        match name.0 {
            Form::Wire(wire) if !wire.is_ascii() && !self.is_rev2() => {
                Err(ClientError::State("non-ASCII mailbox name for IMAP4rev1"))
            }
            Form::Wire(wire) => Ok(wire.to_vec()),
            Form::Name(name) => {
                let forbidden = ClientError::Command(CommandError::ForbiddenOctet);
                if name.contains(['\0', '\r', '\n']) {
                    Err(forbidden)
                } else if self.is_rev2() {
                    Ok(name.as_bytes().to_vec())
                } else if self.capabilities.is_none() && (!name.is_ascii() || name.contains('&')) {
                    // Which form the server reads is not known yet.
                    Err(ClientError::State(
                        "ask for CAPABILITY before using that name",
                    ))
                } else {
                    encode_mailbox_name(name)
                        .map(String::into_bytes)
                        .map_err(|_| forbidden)
                }
            }
        }
    }

    /// Whether the server has what `IMAP4rev2` folded in: it advertises rev2 or the extension's own name.
    fn offers(&self, extension: &str) -> bool {
        self.has_capability("IMAP4rev2") || self.has_capability(extension)
    }

    /// Admit a command of the authenticated or selected state.
    fn in_authenticated(&self, kind: CommandKind) -> Result<(), ClientError> {
        self.admit(kind, false)?;
        if !matches!(self.state, State::Authenticated | State::Selected) {
            return Err(ClientError::State("not authenticated"));
        }
        Ok(())
    }

    /// Admit a command of the selected state.
    fn in_selected(&self, kind: CommandKind, sequence: bool) -> Result<(), ClientError> {
        self.admit(kind, sequence)?;
        if self.state != State::Selected {
            return Err(ClientError::State("no mailbox is selected"));
        }
        Ok(())
    }

    /// Send `NOOP`, which lets the server report changes.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a command cannot be sent now.
    pub fn noop(&mut self) -> Result<Tag, ClientError> {
        self.admit(CommandKind::Noop, false)?;
        self.send(CommandKind::Noop, &Command::new("NOOP")?, None)
    }

    /// Send `ENABLE IMAP4rev2` when the server advertises both revisions, after which names and strings are
    /// UTF-8 (RFC 9051 section 6.3.1). `Ok(None)` sends nothing: the server speaks only one revision, or rev2
    /// is already on. Call it after authentication and before the first `SELECT`.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] outside the authenticated state, once a mailbox was selected, or while the
    /// capabilities are unknown.
    pub fn enable_rev2(&mut self) -> Result<Option<Tag>, ClientError> {
        self.admit(CommandKind::Enable, false)?;
        self.may_enable()?;
        let both = self.has_capability("IMAP4rev1") && self.has_capability("IMAP4rev2");
        if !both || self.enabled.rev2 {
            return Ok(None);
        }
        self.enable("IMAP4rev2").map(Some)
    }

    /// Send `ENABLE QRESYNC` (RFC 7162 section 3.2.3), which `CONDSTORE` comes with. Once the server confirms
    /// it, `SELECT` may carry [`Qresync`] and expunges arrive as [`Data::Vanished`](crate::Data::Vanished).
    /// `Ok(None)` sends nothing: it is already on. Call it after authentication and before the first `SELECT`.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] outside the authenticated state, once a mailbox was selected, or when the server
    /// does not advertise `QRESYNC` and `ENABLE`.
    pub fn enable_qresync(&mut self) -> Result<Option<Tag>, ClientError> {
        self.admit(CommandKind::Enable, false)?;
        self.may_enable()?;
        if !self.has_capability("QRESYNC") || !self.offers("ENABLE") {
            return Err(ClientError::State("QRESYNC is not advertised"));
        }
        if self.enabled.qresync {
            return Ok(None);
        }
        self.enable("QRESYNC").map(Some)
    }

    fn may_enable(&self) -> Result<(), ClientError> {
        if self.state != State::Authenticated || self.enabled.too_late {
            return Err(ClientError::State("ENABLE"));
        }
        if self.capabilities.is_none() {
            return Err(ClientError::State("ask for CAPABILITY before ENABLE"));
        }
        Ok(())
    }

    fn enable(&mut self, capability: &'static str) -> Result<Tag, ClientError> {
        let command = Command::new("ENABLE")?.atom(capability)?;
        let tag = self.send(CommandKind::Enable, &command, None)?;
        if let Some(p) = self.pending.back_mut() {
            p.enabling = capability;
        }
        Ok(tag)
    }

    /// Whether the server has `CONDSTORE`, which `QRESYNC` implies (RFC 7162 section 3.2.3).
    fn condstore(&self) -> bool {
        self.has_capability("CONDSTORE") || self.has_capability("QRESYNC")
    }

    /// Admit a command that reads or tests mod-sequences in the selected mailbox.
    fn mod_sequences(&self) -> Result<(), ClientError> {
        if !self.condstore() {
            return Err(ClientError::State("CONDSTORE is not advertised"));
        }
        // RFC 7162 section 3.1.2.2: the server has to reject them.
        if self.mailbox.as_ref().is_some_and(|m| m.no_mod_seq) {
            return Err(ClientError::State("the mailbox keeps no mod-sequences"));
        }
        Ok(())
    }

    /// Send `SELECT`.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] before authentication, and for a name this session cannot write;
    /// [`ClientError::Command`] for CR, LF or NUL.
    pub fn select<'a>(&mut self, mailbox: impl Into<MailboxName<'a>>) -> Result<Tag, ClientError> {
        let options = SelectOptions::default();
        self.open_mailbox(CommandKind::Select, "SELECT", mailbox.into(), &options)
    }

    /// Send `SELECT` with parameters. With [`SelectOptions::qresync`] the server reports what changed: a
    /// [`Data::Vanished`](crate::Data::Vanished) for the messages gone and a [`Data::Fetch`](crate::Data::Fetch)
    /// for those whose flags changed.
    ///
    /// # Errors
    ///
    /// As [`select`](Self::select); [`ClientError::State`] for `CONDSTORE` to a server without it and for
    /// `QRESYNC` before [`enable_qresync`](Self::enable_qresync) was confirmed; [`ClientError::Command`] for a
    /// zero value or a bad set.
    pub fn select_with<'a>(
        &mut self,
        mailbox: impl Into<MailboxName<'a>>,
        options: &SelectOptions,
    ) -> Result<Tag, ClientError> {
        self.open_mailbox(CommandKind::Select, "SELECT", mailbox.into(), options)
    }

    /// Send `EXAMINE`: `SELECT` read-only.
    ///
    /// # Errors
    ///
    /// As [`select`](Self::select).
    pub fn examine<'a>(&mut self, mailbox: impl Into<MailboxName<'a>>) -> Result<Tag, ClientError> {
        let options = SelectOptions::default();
        self.open_mailbox(CommandKind::Examine, "EXAMINE", mailbox.into(), &options)
    }

    /// Send `EXAMINE` with parameters.
    ///
    /// # Errors
    ///
    /// As [`select_with`](Self::select_with).
    pub fn examine_with<'a>(
        &mut self,
        mailbox: impl Into<MailboxName<'a>>,
        options: &SelectOptions,
    ) -> Result<Tag, ClientError> {
        self.open_mailbox(CommandKind::Examine, "EXAMINE", mailbox.into(), options)
    }

    fn open_mailbox(
        &mut self,
        kind: CommandKind,
        name: &str,
        mailbox: MailboxName<'_>,
        options: &SelectOptions,
    ) -> Result<Tag, ClientError> {
        self.in_authenticated(kind)?;
        let command = Command::new(name)?.astring(&self.wire_name(mailbox)?)?;
        let command = self.select_parameters(command, options)?;
        let tag = self.send(kind, &command, None)?;
        self.mailbox = Some(Mailbox::default());
        self.enabled.too_late = true;
        // RFC 9051 section 6.3.2: a failing SELECT leaves nothing selected, so nothing is from here on.
        self.state = State::Authenticated;
        Ok(tag)
    }

    fn select_parameters(
        &self,
        mut command: Command,
        options: &SelectOptions,
    ) -> Result<Command, ClientError> {
        if !options.condstore && options.qresync.is_none() {
            return Ok(command);
        }
        command = command.open();
        if options.condstore {
            if !self.condstore() {
                return Err(ClientError::State("CONDSTORE is not advertised"));
            }
            command = command.atom("CONDSTORE")?;
        }
        if let Some(known) = &options.qresync {
            if !self.enabled.qresync {
                return Err(ClientError::State("QRESYNC is not enabled"));
            }
            if known.uid_validity == 0 {
                return Err(CommandError::BadToken.into());
            }
            command = command
                .atom("QRESYNC")?
                .open()
                .checked(alloc::format!("{}", known.uid_validity).into_bytes())
                .checked(mod_sequence(known.mod_seq, 1)?);
            if let Some(uids) = &known.known_uids {
                command = known_set(command, uids)?;
            }
            if let Some((numbers, uids)) = &known.sequence_match {
                command = known_set(known_set(command.open(), numbers)?, uids)?.close();
            }
            command = command.close();
        }
        Ok(command.close())
    }

    /// Send `CLOSE`: expunge without responses, unless read-only, and leave the mailbox.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] without a selected mailbox or with a command in progress.
    pub fn close(&mut self) -> Result<Tag, ClientError> {
        self.in_selected(CommandKind::Close, false)?;
        self.send(CommandKind::Close, &Command::new("CLOSE")?, None)
    }

    /// Send `UNSELECT`: leave the mailbox and expunge nothing.
    ///
    /// # Errors
    ///
    /// As [`close`](Self::close), and when the server has neither `UNSELECT` nor `IMAP4rev2`.
    pub fn unselect(&mut self) -> Result<Tag, ClientError> {
        self.in_selected(CommandKind::Unselect, false)?;
        if !self.offers("UNSELECT") {
            return Err(ClientError::State("UNSELECT is not advertised"));
        }
        self.send(CommandKind::Unselect, &Command::new("UNSELECT")?, None)
    }

    /// Send `EXPUNGE`: remove the messages flagged `\Deleted`, with a response for each.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] without a selected mailbox or when a command cannot be sent now.
    pub fn expunge(&mut self) -> Result<Tag, ClientError> {
        self.in_selected(CommandKind::Expunge, false)?;
        self.send(CommandKind::Expunge, &Command::new("EXPUNGE")?, None)
    }

    /// Send `UID EXPUNGE`: remove the messages that are flagged `\Deleted` and have these UIDs, and no others
    /// (RFC 4315 section 2.1). Without it, [`expunge`](Self::expunge) removes every message flagged `\Deleted`.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] when the server has neither `UIDPLUS` nor `IMAP4rev2`, without a selected mailbox
    /// or when a command cannot be sent now; [`ClientError::Command`] for a bad set.
    pub fn uid_expunge(&mut self, set: &str) -> Result<Tag, ClientError> {
        if !self.offers("UIDPLUS") {
            self.alive()?;
            return Err(ClientError::State("UIDPLUS is not advertised"));
        }
        let command = self.message_command(CommandKind::UidExpunge, "UID EXPUNGE", set)?;
        self.send(CommandKind::UidExpunge, &command, None)
    }

    /// Send `MOVE`: move messages to another mailbox (RFC 6851). The server answers with an untagged
    /// `OK [COPYUID]`, which arrives as [`Data::Status`], and a [`Data::Expunge`] for each message moved.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] when the server has neither `MOVE` nor `IMAP4rev2`, or when a command cannot be
    /// sent now; [`ClientError::Command`] for a bad set or name.
    ///
    /// [`Data::Status`]: crate::Data::Status
    /// [`Data::Expunge`]: crate::Data::Expunge
    pub fn move_messages<'a>(
        &mut self,
        set: &str,
        mailbox: impl Into<MailboxName<'a>>,
    ) -> Result<Tag, ClientError> {
        self.move_as(CommandKind::Move, "MOVE", set, mailbox.into())
    }

    /// Send `UID MOVE`: [`move_messages`](Self::move_messages) with a set of UIDs.
    ///
    /// # Errors
    ///
    /// As [`move_messages`](Self::move_messages).
    pub fn uid_move<'a>(
        &mut self,
        set: &str,
        mailbox: impl Into<MailboxName<'a>>,
    ) -> Result<Tag, ClientError> {
        self.move_as(CommandKind::UidMove, "UID MOVE", set, mailbox.into())
    }

    fn move_as(
        &mut self,
        kind: CommandKind,
        name: &str,
        set: &str,
        mailbox: MailboxName<'_>,
    ) -> Result<Tag, ClientError> {
        if !self.offers("MOVE") {
            self.alive()?;
            return Err(ClientError::State("MOVE is not advertised"));
        }
        let command = self.message_command(kind, name, set)?;
        let command = command.astring(&self.wire_name(mailbox)?)?;
        self.send(kind, &command, None)
    }

    /// Send `IDLE` (RFC 9051 section 6.3.13). [`Event::Idling`] follows when the server accepts it; until then
    /// and until the command completes, nothing else may be sent. End it with [`done`](Self::done).
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] when the server has neither `IDLE` nor `IMAP4rev2`, before authentication or with
    /// a command in progress.
    ///
    /// [`Event::Idling`]: crate::Event::Idling
    pub fn idle(&mut self) -> Result<Tag, ClientError> {
        self.in_authenticated(CommandKind::Idle)?;
        if !self.offers("IDLE") {
            return Err(ClientError::State("IDLE is not advertised"));
        }
        self.send(CommandKind::Idle, &Command::new("IDLE")?, None)
    }

    /// End the `IDLE` in progress by writing `DONE`.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] unless [`Event::Idling`] was reported and `DONE` not yet written.
    ///
    /// [`Event::Idling`]: crate::Event::Idling
    pub fn done(&mut self) -> Result<(), ClientError> {
        self.alive()?;
        match self.pending.back_mut() {
            Some(p) if p.kind == CommandKind::Idle && p.turn == Turn::Caller => {
                p.turn = Turn::Done;
                self.output.extend_from_slice(b"DONE\r\n");
                Ok(())
            }
            _ => Err(ClientError::State("the server is not idling")),
        }
    }

    /// Send `NAMESPACE` (RFC 2342). The answer is the completion's [`Reply::Namespace`].
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] when the server has neither `NAMESPACE` nor `IMAP4rev2`, before authentication or
    /// when a command cannot be sent now.
    ///
    /// [`Reply::Namespace`]: crate::Reply::Namespace
    pub fn namespace(&mut self) -> Result<Tag, ClientError> {
        self.in_authenticated(CommandKind::Namespace)?;
        if !self.offers("NAMESPACE") {
            return Err(ClientError::State("NAMESPACE is not advertised"));
        }
        self.send(CommandKind::Namespace, &Command::new("NAMESPACE")?, None)
    }

    /// Send `LIST` with a reference and a pattern, in which `*` matches anything and `%` anything but the
    /// hierarchy delimiter. The mailboxes come back together in the completion's [`Reply::List`].
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a command cannot be sent now or a name cannot be written.
    ///
    /// [`Reply::List`]: crate::Reply::List
    pub fn list<'a, 'b>(
        &mut self,
        reference: impl Into<MailboxName<'a>>,
        pattern: impl Into<MailboxName<'b>>,
    ) -> Result<Tag, ClientError> {
        self.in_authenticated(CommandKind::List)?;
        let command = Command::new("LIST")?
            .astring(&self.wire_name(reference.into())?)?
            .astring(&self.wire_name(pattern.into())?)?;
        self.send(CommandKind::List, &command, None)
    }

    /// Send an extended `LIST` (RFC 5258): several patterns, selection options and return options. The answer
    /// is the completion's [`Reply::List`], each entry's extended data unread in [`MailboxList::extended`].
    /// With one pattern and no option this is [`list`](Self::list).
    ///
    /// Options need `LIST-EXTENDED` or `IMAP4rev2`; several patterns need `LIST-EXTENDED`; the `SPECIAL-USE`
    /// options need `SPECIAL-USE` as well.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] for something the server does not advertise, or when a command cannot be sent
    /// now; [`ClientError::Command`] for no pattern, `RECURSIVEMATCH` without `SUBSCRIBED`, or a bad name.
    ///
    /// [`Reply::List`]: crate::Reply::List
    /// [`MailboxList::extended`]: crate::MailboxList::extended
    pub fn list_extended<'a>(
        &mut self,
        reference: impl Into<MailboxName<'a>>,
        patterns: &[MailboxName<'_>],
        select: &[ListSelect],
        returns: &[ListReturn],
    ) -> Result<Tag, ClientError> {
        self.in_authenticated(CommandKind::List)?;
        let base = select.contains(&ListSelect::Subscribed);
        if patterns.is_empty() || (select.contains(&ListSelect::RecursiveMatch) && !base) {
            return Err(CommandError::BadToken.into());
        }
        let special =
            select.contains(&ListSelect::SpecialUse) || returns.contains(&ListReturn::SpecialUse);
        let extended = !select.is_empty() || !returns.is_empty();
        if extended && !self.offers("LIST-EXTENDED") {
            return Err(ClientError::State("LIST-EXTENDED is not advertised"));
        }
        // IMAP4rev2 took the options but only one pattern (RFC 9051 section 9, `patterns`).
        if patterns.len() > 1 && !self.has_capability("LIST-EXTENDED") {
            return Err(ClientError::State("LIST-EXTENDED is not advertised"));
        }
        if special && !self.has_capability("SPECIAL-USE") {
            return Err(ClientError::State("SPECIAL-USE is not advertised"));
        }
        let mut command = Command::new("LIST")?;
        if !select.is_empty() {
            let names: Vec<_> = select.iter().map(|s| s.name()).collect();
            command = options(command, &names)?;
        }
        command = command.astring(&self.wire_name(reference.into())?)?;
        if patterns.len() > 1 {
            command = command.open();
        }
        for &pattern in patterns {
            command = command.astring(&self.wire_name(pattern)?)?;
        }
        if patterns.len() > 1 {
            command = command.close();
        }
        if !returns.is_empty() {
            let names: Vec<_> = returns.iter().map(|r| r.name()).collect();
            command = options(command.atom("RETURN")?, &names)?;
        }
        self.send(CommandKind::List, &command, None)
    }

    /// Send `ID` (RFC 2971) with fields that name this client, or `NIL` for none. The server's own are the
    /// completion's [`Reply::Id`]. Nothing may be decided by either (section 3).
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] when the server does not advertise `ID` or a command cannot be sent now;
    /// [`ClientError::Command`] for more than 30 fields, a name over 30 octets, a value over 1024, a name given
    /// twice, or CR, LF or NUL.
    ///
    /// [`Reply::Id`]: crate::Reply::Id
    pub fn id(&mut self, fields: &[(&str, Option<&str>)]) -> Result<Tag, ClientError> {
        self.admit(CommandKind::Id, false)?;
        if !self.has_capability("ID") {
            return Err(ClientError::State("ID is not advertised"));
        }
        let repeated = |(i, &(name, _)): (usize, &(&str, _))| {
            fields
                .iter()
                .take(i)
                .any(|(n, _)| n.eq_ignore_ascii_case(name))
        };
        if fields.len() > ID_FIELDS
            || fields.iter().any(|(name, value)| {
                name.len() > ID_NAME || value.is_some_and(|v| v.len() > ID_VALUE)
            })
            || fields.iter().enumerate().any(repeated)
        {
            return Err(CommandError::BadToken.into());
        }
        let mut command = Command::new("ID")?;
        if fields.is_empty() {
            command = command.atom("NIL")?;
        } else {
            command = command.open();
            for (name, value) in fields {
                command = command.string(name.as_bytes())?;
                command = match value {
                    Some(value) => command.string(value.as_bytes())?,
                    None => command.atom("NIL")?,
                };
            }
            command = command.close();
        }
        self.send(CommandKind::Id, &command, None)
    }

    /// Send `STATUS`. The answer is the completion's [`Reply::Status`].
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] for an item the server does not offer, or a second `STATUS` of a mailbox already
    /// being asked about; [`ClientError::Command`] for no items.
    ///
    /// [`Reply::Status`]: crate::Reply::Status
    pub fn status<'a>(
        &mut self,
        mailbox: impl Into<MailboxName<'a>>,
        items: &[StatusItem],
    ) -> Result<Tag, ClientError> {
        self.in_authenticated(CommandKind::Status)?;
        if items.is_empty() {
            return Err(CommandError::BadToken.into());
        }
        let name = self.wire_name(mailbox.into())?;
        if self
            .pending
            .iter()
            .any(|p| p.kind == CommandKind::Status && p.mailbox == name)
        {
            return Err(ClientError::State("STATUS of that mailbox is in progress"));
        }
        let mut command = Command::new("STATUS")?.astring(&name)?.open();
        for item in items {
            let (atom, offered) = match item {
                StatusItem::Messages => ("MESSAGES", true),
                StatusItem::UidNext => ("UIDNEXT", true),
                StatusItem::UidValidity => ("UIDVALIDITY", true),
                StatusItem::Unseen => ("UNSEEN", true),
                StatusItem::Deleted => ("DELETED", self.has_capability("IMAP4rev2")),
                StatusItem::Size => ("SIZE", self.offers("STATUS=SIZE")),
                StatusItem::Recent => ("RECENT", !self.is_rev2()),
                StatusItem::HighestModSeq => ("HIGHESTMODSEQ", self.condstore()),
            };
            if !offered {
                return Err(ClientError::State("STATUS item not offered by the server"));
            }
            command = command.atom(atom)?;
        }
        let tag = self.send(CommandKind::Status, &command.close(), None)?;
        if let Some(p) = self.pending.back_mut() {
            p.mailbox = name;
        }
        Ok(tag)
    }

    /// Send `FETCH` for the messages with these sequence numbers. Each arrives as [`Data::Fetch`].
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a command cannot be sent now, for a bad set or attribute, or for `BINARY` without
    /// the extension.
    ///
    /// [`Data::Fetch`]: crate::Data::Fetch
    pub fn fetch(&mut self, set: &str, attributes: &[FetchAttribute]) -> Result<Tag, ClientError> {
        self.fetch_as(CommandKind::Fetch, set, attributes, None)
    }

    /// Send `FETCH` with `CHANGEDSINCE` (RFC 7162 section 3.1.4.1): only the messages that changed after
    /// `mod_seq` are answered, each with its `MODSEQ`.
    ///
    /// # Errors
    ///
    /// As [`fetch`](Self::fetch); [`ClientError::State`] when the server has no `CONDSTORE` or the mailbox no
    /// mod-sequences; [`ClientError::Command`] for a `mod_seq` of zero.
    pub fn fetch_changed_since(
        &mut self,
        set: &str,
        attributes: &[FetchAttribute],
        mod_seq: u64,
    ) -> Result<Tag, ClientError> {
        self.fetch_as(CommandKind::Fetch, set, attributes, Some((mod_seq, false)))
    }

    /// Send `UID FETCH` with `CHANGEDSINCE`.
    ///
    /// # Errors
    ///
    /// As [`fetch_changed_since`](Self::fetch_changed_since).
    pub fn uid_fetch_changed_since(
        &mut self,
        set: &str,
        attributes: &[FetchAttribute],
        mod_seq: u64,
    ) -> Result<Tag, ClientError> {
        self.fetch_as(
            CommandKind::UidFetch,
            set,
            attributes,
            Some((mod_seq, false)),
        )
    }

    /// Send `UID FETCH` with `CHANGEDSINCE` and `VANISHED` (RFC 7162 section 3.2.6): as
    /// [`uid_fetch_changed_since`](Self::uid_fetch_changed_since), and the UIDs of `set` that were expunged
    /// since arrive first as [`Data::Vanished`](crate::Data::Vanished).
    ///
    /// # Errors
    ///
    /// As [`fetch_changed_since`](Self::fetch_changed_since), and [`ClientError::State`] before
    /// [`enable_qresync`](Self::enable_qresync) was confirmed.
    pub fn uid_fetch_vanished(
        &mut self,
        set: &str,
        attributes: &[FetchAttribute],
        mod_seq: u64,
    ) -> Result<Tag, ClientError> {
        self.alive()?;
        if !self.enabled.qresync {
            return Err(ClientError::State("QRESYNC is not enabled"));
        }
        self.fetch_as(
            CommandKind::UidFetch,
            set,
            attributes,
            Some((mod_seq, true)),
        )
    }

    /// Send `UID FETCH`: [`fetch`](Self::fetch) with a set of UIDs.
    ///
    /// # Errors
    ///
    /// As [`fetch`](Self::fetch).
    pub fn uid_fetch(
        &mut self,
        set: &str,
        attributes: &[FetchAttribute],
    ) -> Result<Tag, ClientError> {
        self.fetch_as(CommandKind::UidFetch, set, attributes, None)
    }

    /// Start a command that names messages, checking that `$` means something to the server.
    fn message_command(
        &self,
        kind: CommandKind,
        name: &str,
        set: &str,
    ) -> Result<Command, ClientError> {
        let uid = matches!(
            kind,
            CommandKind::UidFetch
                | CommandKind::UidStore
                | CommandKind::UidCopy
                | CommandKind::UidExpunge
                | CommandKind::UidMove
        );
        // `$` is the saved result, not sequence numbers.
        self.in_selected(kind, !uid && set != "$")?;
        if set == "$" && !self.offers("SEARCHRES") {
            return Err(ClientError::State("SEARCHRES is not advertised"));
        }
        Ok(Command::new(name)?.sequence_set(set)?)
    }

    fn fetch_as(
        &mut self,
        kind: CommandKind,
        set: &str,
        attributes: &[FetchAttribute],
        changed_since: Option<(u64, bool)>,
    ) -> Result<Tag, ClientError> {
        let name = if kind == CommandKind::Fetch {
            "FETCH"
        } else {
            "UID FETCH"
        };
        let mut command = self.message_command(kind, name, set)?;
        if attributes.is_empty() {
            return Err(CommandError::BadToken.into());
        }
        if attributes.iter().any(FetchAttribute::is_binary) && !self.offers("BINARY") {
            return Err(ClientError::State("BINARY is not advertised"));
        }
        if changed_since.is_some() || attributes.contains(&FetchAttribute::ModSeq) {
            self.mod_sequences()?;
        }
        command = command.open();
        for attribute in attributes {
            command = command.checked(attribute.wire()?);
        }
        command = command.close();
        if let Some((since, vanished)) = changed_since {
            command = command
                .open()
                .atom("CHANGEDSINCE")?
                .checked(mod_sequence(since, 1)?);
            if vanished {
                command = command.atom("VANISHED")?;
            }
            command = command.close();
        }
        self.send(kind, &command, None)
    }

    /// Send `STORE` to change the flags of messages. `silent` asks the server not to answer with the result.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a command cannot be sent now, or for a bad set or flag.
    pub fn store(
        &mut self,
        set: &str,
        action: StoreAction,
        silent: bool,
        flags: &[&str],
    ) -> Result<Tag, ClientError> {
        self.store_as(CommandKind::Store, set, action, silent, flags, None)
    }

    /// Send `STORE` with `UNCHANGEDSINCE` (RFC 7162 section 3.1.3): only the messages whose mod-sequence is at
    /// most `mod_seq` are changed. The others are named by a [`Code::Modified`](crate::Code::Modified) in the
    /// completion.
    ///
    /// # Errors
    ///
    /// As [`store`](Self::store); [`ClientError::State`] when the server has no `CONDSTORE` or the mailbox no
    /// mod-sequences.
    pub fn store_unchanged_since(
        &mut self,
        set: &str,
        mod_seq: u64,
        action: StoreAction,
        silent: bool,
        flags: &[&str],
    ) -> Result<Tag, ClientError> {
        let kind = CommandKind::Store;
        self.store_as(kind, set, action, silent, flags, Some(mod_seq))
    }

    /// Send `UID STORE` with `UNCHANGEDSINCE`.
    ///
    /// # Errors
    ///
    /// As [`store_unchanged_since`](Self::store_unchanged_since).
    pub fn uid_store_unchanged_since(
        &mut self,
        set: &str,
        mod_seq: u64,
        action: StoreAction,
        silent: bool,
        flags: &[&str],
    ) -> Result<Tag, ClientError> {
        let kind = CommandKind::UidStore;
        self.store_as(kind, set, action, silent, flags, Some(mod_seq))
    }

    /// Send `UID STORE`.
    ///
    /// # Errors
    ///
    /// As [`store`](Self::store).
    pub fn uid_store(
        &mut self,
        set: &str,
        action: StoreAction,
        silent: bool,
        flags: &[&str],
    ) -> Result<Tag, ClientError> {
        self.store_as(CommandKind::UidStore, set, action, silent, flags, None)
    }

    fn store_as(
        &mut self,
        kind: CommandKind,
        set: &str,
        action: StoreAction,
        silent: bool,
        flags: &[&str],
        unchanged_since: Option<u64>,
    ) -> Result<Tag, ClientError> {
        let name = if kind == CommandKind::Store {
            "STORE"
        } else {
            "UID STORE"
        };
        let item = match (action, silent) {
            (StoreAction::Replace, false) => "FLAGS",
            (StoreAction::Replace, true) => "FLAGS.SILENT",
            (StoreAction::Add, false) => "+FLAGS",
            (StoreAction::Add, true) => "+FLAGS.SILENT",
            (StoreAction::Remove, false) => "-FLAGS",
            (StoreAction::Remove, true) => "-FLAGS.SILENT",
        };
        let mut command = self.message_command(kind, name, set)?;
        if let Some(since) = unchanged_since {
            self.mod_sequences()?;
            command = command
                .open()
                .atom("UNCHANGEDSINCE")?
                .checked(mod_sequence(since, 0)?)
                .close();
        }
        self.send(kind, &flag_list(command.atom(item)?, flags)?, None)
    }

    /// Send `COPY`. The new UIDs are in the completion's `COPYUID` code.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a command cannot be sent now, or for a bad set or name.
    pub fn copy<'a>(
        &mut self,
        set: &str,
        mailbox: impl Into<MailboxName<'a>>,
    ) -> Result<Tag, ClientError> {
        let command = self.message_command(CommandKind::Copy, "COPY", set)?;
        let command = command.astring(&self.wire_name(mailbox.into())?)?;
        self.send(CommandKind::Copy, &command, None)
    }

    /// Send `UID COPY`.
    ///
    /// # Errors
    ///
    /// As [`copy`](Self::copy).
    pub fn uid_copy<'a>(
        &mut self,
        set: &str,
        mailbox: impl Into<MailboxName<'a>>,
    ) -> Result<Tag, ClientError> {
        let command = self.message_command(CommandKind::UidCopy, "UID COPY", set)?;
        let command = command.astring(&self.wire_name(mailbox.into())?)?;
        self.send(CommandKind::UidCopy, &command, None)
    }

    /// Send `SEARCH` for the messages that match all of `keys`. The answer is the completion's
    /// [`Reply::Search`], in sequence numbers. `CHARSET UTF-8` is named when a string needs it and the
    /// session is not rev2.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a command cannot be sent now, or for a key that cannot be written.
    ///
    /// [`Reply::Search`]: crate::Reply::Search
    pub fn search(&mut self, keys: &[SearchKey]) -> Result<Tag, ClientError> {
        self.search_as(CommandKind::Search, "SEARCH", keys)
    }

    /// Send `UID SEARCH`: [`search`](Self::search) answered in UIDs.
    ///
    /// # Errors
    ///
    /// As [`search`](Self::search).
    pub fn uid_search(&mut self, keys: &[SearchKey]) -> Result<Tag, ClientError> {
        self.search_as(CommandKind::UidSearch, "UID SEARCH", keys)
    }

    fn search_as(
        &mut self,
        kind: CommandKind,
        name: &str,
        keys: &[SearchKey],
    ) -> Result<Tag, ClientError> {
        if keys.is_empty() {
            return Err(CommandError::BadToken.into());
        }
        let mut needs = Needs::default();
        for key in keys {
            key.needs(0, &mut needs)?;
        }
        self.in_selected(kind, kind == CommandKind::Search || needs.sequence)?;
        if keys.iter().any(SearchKey::tests_mod_sequences) {
            self.mod_sequences()?;
        }
        if needs.saved && !self.offers("SEARCHRES") {
            return Err(ClientError::State("SEARCHRES is not advertised"));
        }
        let mut command = Command::new(name)?;
        if needs.charset && !self.is_rev2() {
            command = command.atom("CHARSET")?.atom("UTF-8")?;
        }
        for key in keys {
            command = key.write(command)?;
        }
        self.send(kind, &command, None)
    }

    /// Send `APPEND` for a message of `length` octets, which is not held here: after
    /// [`Event::AppendReady`], give it to [`append_data`](Self::append_data) in pieces of any size, sending
    /// the output as you go. The new UID is in the completion's `APPENDUID` code.
    ///
    /// The server may refuse before asking for the message. An answer while the message is being written ends
    /// the session, since there is then no telling where the server thinks the command ends.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a command cannot be sent now, for a bad name, flag or date, or for a `length` of
    /// zero.
    ///
    /// [`Event::AppendReady`]: crate::Event::AppendReady
    pub fn append<'a>(
        &mut self,
        mailbox: impl Into<MailboxName<'a>>,
        options: &AppendOptions,
        length: u64,
    ) -> Result<Tag, ClientError> {
        self.in_authenticated(CommandKind::Append)?;
        if length == 0 || i64::try_from(length).is_err() {
            return Err(CommandError::BadToken.into());
        }
        let mut command = Command::new("APPEND")?.astring(&self.wire_name(mailbox.into())?)?;
        if !options.flags.is_empty() {
            command = flag_list(command, &options.flags)?;
        }
        if let Some(date) = options.date {
            command = command.checked(date.wire()?.into());
        }
        let encoding = self.encoding();
        let synchronizing = match encoding.non_sync {
            NonSync::Never => true,
            NonSync::Small => length > 4096,
            NonSync::Any => false,
        };
        let tag = alloc::format!("{}", Tag(self.tags + 1));
        let mut chunks = command.encode(&tag, encoding)?;
        // The literal's marker takes the place of the final CRLF.
        if let Some(last) = chunks.last_mut() {
            last.truncate(last.len().saturating_sub(2));
            let plus = if synchronizing { "" } else { "+" };
            last.extend_from_slice(alloc::format!(" {{{length}{plus}}}\r\n").as_bytes());
        }
        let ready = !synchronizing && chunks.len() == 1;
        let tag = self.launch(CommandKind::Append, chunks.into(), None);
        if let Some(p) = self.pending.back_mut() {
            p.upload = Some(Upload {
                remaining: length,
                synchronizing,
                ready,
                announced: false,
            });
        }
        Ok(tag)
    }

    /// How many octets of the `APPEND` message are still to be given.
    #[must_use]
    pub fn append_remaining(&self) -> Option<u64> {
        self.pending.back()?.upload.map(|u| u.remaining)
    }

    /// Add octets of the `APPEND` message to the output. The command's CRLF follows the last of them.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] when the server has not asked for them or there are more than announced;
    /// [`ClientError::Command`] for NUL, which only a `literal8` may hold. Nothing is written on an error.
    pub fn append_data(&mut self, data: &[u8]) -> Result<(), ClientError> {
        self.alive()?;
        let waiting = ClientError::State("the server is not waiting for a message");
        let Some(p) = self.pending.back_mut() else {
            return Err(waiting);
        };
        let Some(upload) = p.upload.as_mut().filter(|u| u.ready) else {
            return Err(waiting);
        };
        let Some(remaining) = upload.remaining.checked_sub(data.len() as u64) else {
            return Err(ClientError::State("more octets than APPEND announced"));
        };
        if data.contains(&0) {
            return Err(CommandError::ForbiddenOctet.into());
        }
        upload.remaining = remaining;
        self.output.extend_from_slice(data);
        if remaining == 0 {
            p.upload = None;
            self.output.extend_from_slice(b"\r\n");
        }
        Ok(())
    }
}
