//! `AUTHENTICATE` (RFC 9051 section 6.2.2), by hand or driven by a mechanism of `mxkit-sasl`.
//!
//! No mechanism that could negotiate a security layer is sent: this crate would not apply the layer, and every
//! octet after the exchange would be read as something it is not. So the mechanisms are an allow-list of those
//! known to have none.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use mxkit_core::base64;
use mxkit_sasl::ClientMechanism;

use super::{Client, ClientError, CommandKind, State, Tag, Turn};
use crate::command::{Command, CommandError};

/// The most challenges answered before the exchange is abandoned. The mechanisms allowed here need two.
const MAX_CHALLENGES: u32 = 8;

/// A mechanism the client owns and answers challenges with.
pub(super) struct Exchange {
    mechanism: Box<dyn ClientMechanism + Send + Sync>,
    challenges: u32,
    /// Why the exchange was abandoned.
    abandoned: Option<mxkit_sasl::Error>,
}

impl Exchange {
    /// The line that answers `challenge`, which is as it arrived: `*` to give up.
    fn answer(&mut self, challenge: &[u8]) -> Vec<u8> {
        self.challenges += 1;
        let answer = if self.challenges > MAX_CHALLENGES {
            Err(mxkit_sasl::Error::Unexpected)
        } else {
            base64::decode(challenge)
                .map_err(|_| mxkit_sasl::Error::Syntax("challenge is not base64"))
                .and_then(|c| self.mechanism.respond(&c))
        };
        match answer {
            Ok(response) => base64::encode(response.as_bytes()).into_bytes(),
            Err(e) => {
                self.abandoned = Some(e);
                b"*".to_vec()
            }
        }
    }

    pub(super) fn abandoned(&self) -> Option<mxkit_sasl::Error> {
        self.abandoned
    }

    /// The server said `OK`. That counts only if the mechanism agrees: SCRAM's server has to prove that it
    /// knows the password too.
    pub(super) fn succeeded(&mut self) -> Result<(), mxkit_sasl::Error> {
        match self.abandoned {
            Some(e) => Err(e),
            // IMAP carries success data as a last challenge, so there is none here.
            None => self.mechanism.success(None),
        }
    }

    /// Answer a continuation request, keeping the reason when that means giving up.
    pub(super) fn line(&mut self, challenge: &[u8]) -> Result<Vec<u8>, ClientError> {
        if self.abandoned.is_some() {
            return Err(ClientError::Protocol("unexpected continuation"));
        }
        Ok(self.answer(challenge))
    }
}

/// Whether `name` is a mechanism that has no security layer to negotiate: RFC 4422 appendix A (`EXTERNAL`),
/// RFC 4616 (`PLAIN`), RFC 4505 (`ANONYMOUS`), RFC 2195 (`CRAM-MD5`), RFC 5802 (`SCRAM-*`), RFC 7628
/// (`OAUTHBEARER`), and the unregistered `LOGIN` and `XOAUTH2`, which only hand a credential over.
fn has_no_security_layer(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    name.starts_with("SCRAM-")
        || [
            "PLAIN",
            "LOGIN",
            "EXTERNAL",
            "ANONYMOUS",
            "CRAM-MD5",
            "OAUTHBEARER",
            "XOAUTH2",
        ]
        .contains(&name.as_str())
}

/// Whether the mechanism's messages give the credential away to whoever reads them.
pub(crate) fn sends_the_credential(name: &str) -> bool {
    ["PLAIN", "LOGIN", "OAUTHBEARER", "XOAUTH2"]
        .iter()
        .any(|m| name.eq_ignore_ascii_case(m))
}

impl Client {
    fn may_authenticate(&self, mechanism: &str) -> Result<(), ClientError> {
        self.admit(CommandKind::Authenticate, false)?;
        if self.state != State::NotAuthenticated {
            return Err(ClientError::State("AUTHENTICATE"));
        }
        // RFC 4422 section 3.1: what a mechanism name is made of. `authenticate` accepts either case.
        let named = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        if mechanism.is_empty() || !mechanism.bytes().all(named) {
            return Err(CommandError::BadToken.into());
        }
        if !has_no_security_layer(mechanism) {
            return Err(ClientError::SecurityLayer);
        }
        if sends_the_credential(mechanism) && !self.tls && !self.allow_cleartext {
            return Err(ClientError::Cleartext);
        }
        Ok(())
    }

    /// Write the command, holding the initial response back when the server lacks `SASL-IR`.
    fn start_authenticate(
        &mut self,
        mechanism: &str,
        initial: Option<&[u8]>,
    ) -> Result<Tag, ClientError> {
        let mut command = Command::new("AUTHENTICATE")?.atom(mechanism)?;
        let mut held = None;
        if let Some(text) = initial {
            if text != b"=" && (text.is_empty() || base64::decode(text).is_err()) {
                return Err(ClientError::Command(CommandError::BadToken));
            }
            if self.has_capability("SASL-IR") || self.is_rev2() {
                command = command.atom(&String::from_utf8_lossy(text))?;
            } else if text == b"=" {
                held = Some(Vec::new());
            } else {
                held = Some(text.to_vec());
            }
        }
        self.send(CommandKind::Authenticate, &command, held)
    }

    /// Send `AUTHENTICATE`, answering the challenges yourself. `initial` is the initial response in base64,
    /// `=` for an empty one; it is sent with the command when the server has `SASL-IR` and after its first
    /// challenge otherwise. [`authenticate_sasl`](Self::authenticate_sasl) does all of this, and checks the
    /// server's proof.
    ///
    /// # Errors
    ///
    /// [`ClientError::SecurityLayer`] for a mechanism that may negotiate one, [`ClientError::Cleartext`] for one
    /// that sends the password on an unprotected connection, [`ClientError::Command`] for a bad name or
    /// initial response.
    pub fn authenticate(
        &mut self,
        mechanism: &str,
        initial: Option<&[u8]>,
    ) -> Result<Tag, ClientError> {
        self.may_authenticate(mechanism)?;
        self.start_authenticate(mechanism, initial)
    }

    /// Send `AUTHENTICATE` and run `mechanism` to the end: no [`Event::Challenge`] is reported, and an `OK`
    /// completion means the mechanism accepted the outcome.
    ///
    /// When the mechanism refuses a challenge the exchange is cancelled with `*`, the command completes with
    /// the server's refusal, and [`sasl_error`](Self::sasl_error) says why. An `OK` that the mechanism does
    /// not accept ends the session.
    ///
    /// # Errors
    ///
    /// As [`authenticate`](Self::authenticate), and [`ClientError::Sasl`] when the mechanism cannot start.
    ///
    /// [`Event::Challenge`]: crate::Event::Challenge
    pub fn authenticate_sasl(
        &mut self,
        mechanism: impl ClientMechanism + Send + Sync + 'static,
    ) -> Result<Tag, ClientError> {
        let mut mechanism = Box::new(mechanism);
        let name = mechanism.name();
        self.may_authenticate(name)?;
        let initial = mechanism.initial_response().map_err(ClientError::Sasl)?;
        let initial = initial.map(|secret| match secret.as_bytes() {
            [] => b"=".to_vec(),
            octets => base64::encode(octets).into_bytes(),
        });
        let tag = self.start_authenticate(name, initial.as_deref())?;
        self.sasl_error = None;
        if let Some(p) = self.pending.back_mut() {
            p.sasl = Some(Exchange {
                mechanism,
                challenges: 0,
                abandoned: None,
            });
        }
        Ok(tag)
    }

    /// Why the last [`authenticate_sasl`](Self::authenticate_sasl) was abandoned or refused by the mechanism.
    #[must_use]
    pub fn sasl_error(&self) -> Option<mxkit_sasl::Error> {
        self.sasl_error
    }

    /// Answer an [`Event::Challenge`](crate::Event::Challenge) with a base64 line, possibly empty.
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

    fn answer(&mut self, line: &[u8]) -> Result<(), ClientError> {
        self.alive()?;
        match self.pending.back_mut() {
            Some(p) if p.turn == Turn::Caller && p.kind == CommandKind::Authenticate => {
                p.turn = Turn::Server;
                self.output.extend_from_slice(line);
                self.output.extend_from_slice(b"\r\n");
                Ok(())
            }
            _ => Err(ClientError::State("no challenge to answer")),
        }
    }
}
