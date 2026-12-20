//! The listeners, and a thread for each connection within the bounds.

use std::fmt;
use std::io::{self, ErrorKind, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mxkit_host::{Identity, MailStore};

use crate::budget::LiteralBudget;
use crate::config::{Settings, is_loopback};
use crate::guard::{ACCOUNTS, Bounds, CAPACITY, Guard, max_delay};
use crate::log;
use crate::session;
use crate::tls::{Certificate, TlsError};

/// What the connections share.
pub(crate) struct Shared {
    pub(crate) settings: Settings,
    pub(crate) identity: Arc<dyn Identity>,
    pub(crate) store: Arc<dyn MailStore>,
    pub(crate) certificate: Certificate,
    pub(crate) stop: Arc<AtomicBool>,
    /// The octets of literals that every connection holds, together.
    pub(crate) literals: Arc<LiteralBudget>,
}

/// Why a server did not start.
#[derive(Debug)]
pub enum StartError {
    /// The certificate or key.
    Tls(TlsError),
    /// An address could not be listened on.
    Listen(SocketAddr, ErrorKind),
    /// Passwords outside TLS were allowed with an address that is not loopback.
    Cleartext,
    /// The identity source checks no passwords, so nobody could sign in.
    NoPasswords,
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(e) => e.fmt(f),
            Self::Listen(address, kind) => write!(f, "cannot listen on {address}: {kind}"),
            Self::Cleartext => {
                f.write_str("passwords outside TLS are only allowed on loopback addresses")
            }
            Self::NoPasswords => f.write_str("the identity source checks no passwords"),
        }
    }
}

impl std::error::Error for StartError {}

/// Stops a running [`Host`].
#[derive(Debug, Clone)]
pub struct StopHandle(Arc<AtomicBool>);

impl StopHandle {
    /// Stop accepting, close the connections and let [`Host::run`] return. A session that is stopped removes
    /// nothing.
    pub fn stop(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// An IMAP server bound to its addresses.
pub struct Host {
    shared: Arc<Shared>,
    listeners: Vec<(TcpListener, bool)>,
    guard: Arc<Guard>,
}

impl fmt::Debug for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Host")
            .field("listeners", &self.listeners.len())
            .finish_non_exhaustive()
    }
}

impl Host {
    /// Load the certificate and bind every address. The `users`, `store` and `state` settings are not read: the
    /// caller passes what stands for them.
    ///
    /// # Errors
    ///
    /// [`StartError`].
    pub fn bind(
        settings: Settings,
        identity: Arc<dyn Identity>,
        store: Arc<dyn MailStore>,
    ) -> Result<Self, StartError> {
        if settings.allow_cleartext_auth && !settings.listen.iter().all(|a| is_loopback(a.ip())) {
            return Err(StartError::Cleartext);
        }
        if !identity.mechanisms().password {
            return Err(StartError::NoPasswords);
        }
        let certificate = Certificate::load(&settings.tls_certificate, &settings.tls_key)
            .map_err(StartError::Tls)?;
        if certificate.is_rsa() {
            log::line(format_args!(
                "warning: RSA signing here has no blinding; prefer an ECDSA certificate"
            ));
        }
        let mut listeners = Vec::new();
        for (addresses, implicit_tls) in [(&settings.listen_tls, true), (&settings.listen, false)] {
            for &address in addresses {
                let listener = TcpListener::bind(address)
                    .and_then(|l| l.set_nonblocking(true).map(|()| l))
                    .map_err(|e| StartError::Listen(address, e.kind()))?;
                listeners.push((listener, implicit_tls));
            }
        }
        let guard = Guard::new(
            Bounds {
                connections: settings.max_connections,
                per_peer: settings.max_per_peer,
                failures: settings.auth_failures_per_window,
                window: settings.window,
                // Never fewer than can be connected at once.
                capacity: CAPACITY.max(settings.max_connections),
                accounts: ACCOUNTS,
                // A wait must leave the login time to sign in in.
                max_delay: max_delay(settings.login_timeout),
            },
            settings.trusted_networks.clone(),
        );
        let shared = Arc::new(Shared {
            literals: Arc::new(LiteralBudget::new(settings.max_literal_memory)),
            settings,
            identity,
            store,
            certificate,
            stop: Arc::new(AtomicBool::new(false)),
        });
        Ok(Self {
            shared,
            listeners,
            guard,
        })
    }

    /// The addresses bound, which shows the port chosen for port 0, and whether each speaks TLS at once. Those of
    /// `listen-tls` come first.
    ///
    /// # Errors
    ///
    /// The operating system's, when it cannot say.
    pub fn local_addrs(&self) -> io::Result<Vec<(SocketAddr, bool)>> {
        self.listeners
            .iter()
            .map(|(l, implicit_tls)| Ok((l.local_addr()?, *implicit_tls)))
            .collect()
    }

    /// A handle that stops [`run`](Self::run) from another thread.
    #[must_use]
    pub fn stop_handle(&self) -> StopHandle {
        StopHandle(Arc::clone(&self.shared.stop))
    }

    /// Serve until stopped.
    pub fn run(self) {
        let mut threads: Vec<JoinHandle<()>> = Vec::new();
        while !self.shared.stop.load(Ordering::SeqCst) {
            let mut idle = true;
            for (listener, implicit_tls) in &self.listeners {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        idle = false;
                        threads.extend(self.start(stream, peer, *implicit_tls));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    // Running out of descriptors and the like: report, and do not spin.
                    Err(e) => {
                        log::limited(log::Kind::Accept, format_args!("accept failed: {e}"));
                    }
                }
            }
            threads.retain(|t| !t.is_finished());
            if idle {
                thread::sleep(Duration::from_millis(20));
            }
        }
        for t in threads {
            // A panicked connection has already been reported by the panic hook.
            let _ = t.join();
        }
    }

    fn start(
        &self,
        mut stream: TcpStream,
        peer: SocketAddr,
        implicit_tls: bool,
    ) -> Option<JoinHandle<()>> {
        let Some(permit) = self.guard.connect(peer.ip(), Instant::now()) else {
            // Best effort, on the accept thread: a few octets into an empty socket buffer. On a TLS port there is
            // nothing a refused peer could read, so it is only dropped.
            if !implicit_tls {
                let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                let _ = stream.write_all(b"* BYE too many connections\r\n");
            }
            log::limited(
                log::Kind::ConnectionRefused,
                format_args!("refused {}: connection limit", peer.ip()),
            );
            return None;
        };
        let shared = Arc::clone(&self.shared);
        thread::Builder::new()
            .name("imap-connection".into())
            .spawn(move || {
                if let Err(e) = session::serve(&shared, permit, stream, peer, implicit_tls) {
                    log::limited(
                        log::Kind::ConnectionEnded,
                        format_args!("connection from {} ended: {}", peer.ip(), e.kind()),
                    );
                }
            })
            .map_err(|e| {
                log::limited(
                    log::Kind::Thread,
                    format_args!("cannot start a thread: {e}"),
                );
            })
            .ok()
    }
}
