//! What the server tests share: a scratch store, a running server, a TLS peer and a store that watches.

#![allow(dead_code)]

use std::fs;
use std::io::Read;
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use imapkit_server::{Host, Settings, StopHandle};
use mxkit_core::base64;
use mxkit_host::{
    Account, DirMailStore, Flags, Folder, Identity, Listing, MailStore, Maildrop, MessageId,
    ScramCredentials, ScramHash, StoreError, UsersFile,
};
use tlskit::auth::{Authenticator, ServerAuth, Verdict as TrustVerdict};
use tlskit::tls::{Client as TlsClient, ConfigBuilder};
use tlskit_io::DriveError;
use tlskit_io::clock::MonotonicClock;
use tlskit_io::random;
use tlskit_io::tcp::TcpDriver;

pub const PASSWORD: &str = "test-only-password";
pub const ALICE: &str = "alice@example.org";

pub static NUMBER: AtomicU64 = AtomicU64::new(0);

pub fn data(name: &str) -> PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

/// A delivery store, a state directory and a users file of two accounts.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "imapkit-server-{}-{}-{nanos}",
            std::process::id(),
            NUMBER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(base.join("mail")).unwrap();
        let line = |account: &str| {
            let c = ScramCredentials::derive(ScramHash::Sha256, PASSWORD, &[5; 16], 4096).unwrap();
            format!(
                "{account} SCRAM-SHA-256 4096 {} {} {}\n",
                base64::encode(c.salt()),
                base64::encode(c.stored_key()),
                base64::encode(c.server_key())
            )
        };
        fs::write(base.join("users"), line(ALICE) + &line("bob@example.org")).unwrap();
        Self(base)
    }

    pub fn settings(&self, extra: &str) -> Settings {
        let base = self.0.display();
        Settings::parse(&format!(
            "listen-tls 127.0.0.1:0\nlisten 127.0.0.1:0\ntls-certificate {}\ntls-key {}\n\
             users {base}/users\nstore {base}/mail\nstate {base}/state\npoll-interval 1\n{extra}",
            data("leaf.pem").display(),
            data("leaf.key").display(),
        ))
        .unwrap()
    }

    pub fn mailbox(&self) -> PathBuf {
        self.0
            .join("mail")
            .join("example.org")
            .join("alice")
            .join("new")
    }

    /// A message as the writer of the store names it.
    pub fn deliver(&self, seconds: u64, content: &[u8]) -> PathBuf {
        fs::create_dir_all(self.mailbox()).unwrap();
        let path = self.mailbox().join(format!("{seconds:012}.000000000.7.0"));
        fs::write(&path, content).unwrap();
        path
    }

    pub fn users(&self) -> Arc<UsersFile> {
        Arc::new(UsersFile::open(self.0.join("users")).unwrap())
    }

    pub fn store(&self) -> DirMailStore {
        DirMailStore::open(self.0.join("mail"), self.0.join("state")).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn mail(subject: &str, body: &str) -> Vec<u8> {
    format!(
        "Date: Mon, 7 Feb 1994 21:52:25 -0800\r\nFrom: Ann <ann@sender.test>\r\nTo: alice@example.org\r\n\
         Subject: {subject}\r\nMessage-ID: <{subject}@sender.test>\r\n\r\n{body}\r\n"
    )
    .into_bytes()
}

/// A running server, stopped when dropped.
pub struct Running {
    pub tls: SocketAddr,
    pub starttls: SocketAddr,
    pub stop: StopHandle,
    pub thread: Option<JoinHandle<()>>,
}

impl Running {
    pub fn start(scratch: &Scratch, extra: &str) -> Self {
        Self::with(
            scratch.settings(extra),
            scratch.users(),
            Arc::new(scratch.store()),
        )
    }

    pub fn with(
        settings: Settings,
        identity: Arc<dyn Identity>,
        store: Arc<dyn MailStore>,
    ) -> Self {
        let host = Host::bind(settings, identity, store).unwrap();
        let addresses = host.local_addrs().unwrap();
        assert!(addresses[0].1 && !addresses[1].1);
        let stop = host.stop_handle();
        Self {
            tls: addresses[0].0,
            starttls: addresses[1].0,
            stop,
            thread: Some(thread::spawn(move || host.run())),
        }
    }

    /// A signed-in session with nothing selected.
    pub fn signed_in(&self) -> Peer {
        let mut peer = self.implicit();
        peer.greeting();
        peer.ok(&format!("LOGIN {ALICE} {PASSWORD}"));
        peer
    }

    pub fn halt(&mut self) {
        self.stop.stop();
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }

    pub fn implicit(&self) -> Peer {
        Peer::tls(self.tls)
    }

    pub fn clear(&self) -> Peer {
        Peer::clear(self.starttls)
    }

    /// A signed-in session with INBOX selected.
    pub fn selected(&self) -> Peer {
        let mut peer = self.implicit();
        peer.greeting();
        peer.ok(&format!("LOGIN {ALICE} {PASSWORD}"));
        peer.ok("SELECT INBOX");
        peer
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.halt();
    }
}

/// Trust is not what these tests try.
pub struct Accept;

impl Authenticator for Accept {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> TrustVerdict {
        TrustVerdict::Accept
    }
}

pub enum Wire {
    Clear(TcpStream),
    Tls(Box<TcpDriver<TlsClient<Accept>>>),
    Gone,
}

pub struct Peer {
    pub wire: Wire,
    pub buffer: Vec<u8>,
    pub count: u32,
}

pub fn handshake(stream: TcpStream) -> Wire {
    let config = ConfigBuilder {
        server_name: Some("pop.example.test".into()),
        ..ConfigBuilder::default()
    }
    .build()
    .unwrap();
    let engine = TlsClient::new(config, random::boxed(), Accept).unwrap();
    let mut driver = TcpDriver::new(engine, stream, MonotonicClock::new()).unwrap();
    driver.handshake(Duration::from_secs(30)).unwrap();
    Wire::Tls(Box::new(driver))
}

impl Peer {
    pub fn clear(address: SocketAddr) -> Self {
        let stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        Self {
            wire: Wire::Clear(stream),
            buffer: Vec::new(),
            count: 0,
        }
    }

    pub fn tls(address: SocketAddr) -> Self {
        let stream = TcpStream::connect(address).unwrap();
        Self {
            wire: handshake(stream),
            buffer: Vec::new(),
            count: 0,
        }
    }

    /// Begin TLS on a clear connection, after the server accepted `STARTTLS`.
    pub fn upgrade(&mut self) {
        let Wire::Clear(stream) = std::mem::replace(&mut self.wire, Wire::Gone) else {
            panic!("not in clear text");
        };
        stream.set_read_timeout(None).unwrap();
        self.wire = handshake(stream);
    }

    /// Write octets to a server that may close before they are all sent; a refusal is not an error here.
    pub fn write_into_a_closing_server(&mut self, bytes: &[u8]) {
        match &mut self.wire {
            Wire::Clear(stream) => drop(std::io::Write::write_all(stream, bytes)),
            Wire::Tls(driver) => drop(driver.send(bytes)),
            Wire::Gone => {}
        }
    }

    pub fn write(&mut self, bytes: &[u8]) {
        match &mut self.wire {
            Wire::Clear(stream) => std::io::Write::write_all(stream, bytes).unwrap(),
            Wire::Tls(driver) => driver.send(bytes).unwrap(),
            Wire::Gone => panic!("gone"),
        }
    }

    /// More octets, or `false` at the end of the connection or after `wait`.
    pub fn fill(&mut self, wait: Duration) -> bool {
        match &mut self.wire {
            Wire::Clear(stream) => {
                let deadline = Instant::now() + wait;
                let mut chunk = [0u8; 8192];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => return false,
                        Ok(n) => {
                            self.buffer.extend_from_slice(&chunk[..n]);
                            return true;
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) =>
                        {
                            if Instant::now() >= deadline {
                                return false;
                            }
                        }
                        Err(_) => return false,
                    }
                }
            }
            Wire::Tls(driver) => match driver.recv(wait) {
                Ok(Some(bytes)) => {
                    self.buffer.extend_from_slice(&bytes);
                    true
                }
                Ok(None) | Err(_) => false,
            },
            Wire::Gone => false,
        }
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.buffer).into_owned()
    }

    /// Everything up to and including the line that begins with `tag` and a space.
    pub fn until(&mut self, tag: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let text = self.text();
            let marker = format!("{tag} ");
            let at = if text.starts_with(&marker) {
                Some(0)
            } else {
                text.find(&format!("\r\n{marker}")).map(|i| i + 2)
            };
            if let Some(at) = at {
                if let Some(end) = text[at..].find("\r\n") {
                    let upto = at + end + 2;
                    self.buffer.drain(..upto);
                    return text[..upto].to_owned();
                }
            }
            assert!(Instant::now() < deadline, "no {tag} answer in {text:?}");
            self.fill(Duration::from_millis(500));
        }
    }

    /// The next line, or `None` when none comes within `wait`.
    pub fn line(&mut self, wait: Duration) -> Option<String> {
        let deadline = Instant::now() + wait;
        loop {
            let text = self.text();
            if let Some(end) = text.find("\r\n") {
                self.buffer.drain(..end + 2);
                return Some(text[..end].to_owned());
            }
            if Instant::now() >= deadline {
                return None;
            }
            self.fill(Duration::from_millis(200));
        }
    }

    pub fn greeting(&mut self) -> String {
        self.line(Duration::from_secs(20)).expect("a greeting")
    }

    /// Send a command under a fresh tag and read to its completion.
    pub fn run(&mut self, command: &str) -> String {
        self.count += 1;
        let tag = format!("t{}", self.count);
        self.write(format!("{tag} {command}\r\n").as_bytes());
        self.until(&tag)
    }

    pub fn ok(&mut self, command: &str) -> String {
        let reply = self.run(command);
        let last = reply.trim_end().rsplit("\r\n").next().unwrap().to_owned();
        assert!(last.contains(" OK"), "{command}: {reply}");
        reply
    }

    /// `APPEND` with a literal that the server is asked to wait for: `arguments` stand before the literal. What comes
    /// back is every line up to the completion; a refusal before the continuation is that.
    pub fn append(&mut self, arguments: &str, message: &[u8]) -> String {
        self.count += 1;
        let tag = format!("t{}", self.count);
        self.write(format!("{tag} APPEND {arguments} {{{}}}\r\n", message.len()).as_bytes());
        let mut seen = String::new();
        loop {
            let line = self.line(Duration::from_secs(30)).expect("an answer");
            if line.starts_with('+') {
                self.write(message);
                self.write(b"\r\n");
                return seen + &self.until(&tag);
            }
            seen += &line;
            seen += "\r\n";
            if line.starts_with(&format!("{tag} ")) {
                return seen;
            }
        }
    }

    /// `APPEND` with a non-synchronizing literal: the message follows the command at once.
    pub fn append_at_once(&mut self, arguments: &str, message: &[u8]) -> String {
        self.count += 1;
        let tag = format!("t{}", self.count);
        let mut bytes = format!("{tag} APPEND {arguments} {{{}+}}\r\n", message.len()).into_bytes();
        bytes.extend_from_slice(message);
        bytes.extend_from_slice(b"\r\n");
        self.write(&bytes);
        self.until(&tag)
    }

    /// Whether the server has closed, within `wait`.
    pub fn closed(&mut self, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        loop {
            if !self.fill(Duration::from_millis(200)) && self.at_end() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
        }
    }

    pub fn at_end(&mut self) -> bool {
        match &mut self.wire {
            Wire::Clear(stream) => {
                let mut one = [0u8; 1];
                matches!(stream.peek(&mut one), Ok(0))
            }
            Wire::Tls(driver) => matches!(
                driver.recv(Duration::from_millis(100)),
                Ok(None) | Err(DriveError::Closed | DriveError::Truncated | DriveError::Io(_))
            ),
            Wire::Gone => true,
        }
    }

    pub fn chunk(&mut self) -> Vec<u8> {
        let deadline = Instant::now() + Duration::from_secs(30);
        while self.buffer.is_empty() {
            assert!(Instant::now() < deadline, "nothing arrived");
            self.fill(Duration::from_millis(500));
        }
        std::mem::take(&mut self.buffer)
    }
}

// ---- a store that watches ---------------------------------------------------------------------------------------

pub type Hook = Arc<dyn Fn(&DirMailStore) + Send + Sync>;
pub type Counter = Arc<dyn Fn(usize) + Send + Sync>;

/// A failure for a test to put into a call of the store: the error, and which call of its kind (counted from 1) fails.
pub type Failure = Mutex<Option<(StoreError, usize)>>;

/// The delivery store, with what a test needs to see or do between two calls.
pub struct Spy {
    pub inner: DirMailStore,
    /// Run before `expunge` is called, which is where another session can act.
    pub before_expunge: Mutex<Option<Hook>>,
    pub on_open: Mutex<Option<Counter>>,
    pub on_update: Mutex<Option<Counter>>,
    /// Run at each call of `update_flags_many`, with the number of the call.
    pub on_batch: Mutex<Option<Counter>>,
    /// Run at each call of `list`, with the number of the call.
    pub on_list: Mutex<Option<Counter>>,
    /// Run at each call of `copy_to`, with the number of the call, before the copy is made.
    pub on_copy: Mutex<Option<Counter>>,
    /// Run at each call of `move_to`, with the number of the call, before the move is made.
    pub on_move: Mutex<Option<Counter>>,
    /// Calls of the folder-scoped `open_in`, `update_flags(_many)_in`, `move_to_from` and `copy_to_from`, and of the
    /// unscoped `open`, `update_flags(_many)`, `move_to` and `copy_to`, which this server must not make for a message
    /// of the selected folder.
    pub scoped: AtomicUsize,
    pub unscoped: AtomicUsize,
    pub opens: AtomicUsize,
    pub lists: AtomicUsize,
    pub updates: AtomicUsize,
    /// Calls of `update_flags_many`, and the changes they carried.
    pub batches: AtomicUsize,
    pub batch_changes: AtomicUsize,
    /// Calls of `expunge`, how many of them named no message (`None`), and how many identifiers they named.
    pub expunges: AtomicUsize,
    pub expunges_of_all: AtomicUsize,
    pub expunge_ids: AtomicUsize,
    /// Calls of `remove`, `copy_to`, `move_to` and `append`.
    pub removes: AtomicUsize,
    pub copies: AtomicUsize,
    pub moves: AtomicUsize,
    pub appends: AtomicUsize,
    /// Errors to answer in place of the store's own.
    pub fail_copy: Failure,
    pub fail_move: Failure,
    pub fail_remove: Failure,
    pub fail_append: Failure,
    pub fail_rename: Failure,
}

impl Spy {
    pub fn new(inner: DirMailStore) -> Arc<Self> {
        Arc::new(Self {
            inner,
            before_expunge: Mutex::new(None),
            on_open: Mutex::new(None),
            on_update: Mutex::new(None),
            on_batch: Mutex::new(None),
            on_list: Mutex::new(None),
            on_copy: Mutex::new(None),
            on_move: Mutex::new(None),
            scoped: AtomicUsize::new(0),
            unscoped: AtomicUsize::new(0),
            opens: AtomicUsize::new(0),
            lists: AtomicUsize::new(0),
            updates: AtomicUsize::new(0),
            batches: AtomicUsize::new(0),
            batch_changes: AtomicUsize::new(0),
            expunges: AtomicUsize::new(0),
            expunges_of_all: AtomicUsize::new(0),
            expunge_ids: AtomicUsize::new(0),
            removes: AtomicUsize::new(0),
            copies: AtomicUsize::new(0),
            moves: AtomicUsize::new(0),
            appends: AtomicUsize::new(0),
            fail_copy: Mutex::new(None),
            fail_move: Mutex::new(None),
            fail_remove: Mutex::new(None),
            fail_append: Mutex::new(None),
            fail_rename: Mutex::new(None),
        })
    }
}

/// Count a call, and fail it if the test said that this call of its kind is to fail.
fn tick(count: &AtomicUsize, failure: &Failure) -> Result<(), StoreError> {
    let nth = count.fetch_add(1, Ordering::SeqCst) + 1;
    match *failure.lock().unwrap() {
        Some((error, at)) if at == nth => Err(error),
        _ => Ok(()),
    }
}

impl MailStore for Spy {
    fn folders(&self, account: &Account) -> Result<Vec<Folder>, StoreError> {
        self.inner.folders(account)
    }

    fn create_folder(&self, account: &Account, folder: &Folder) -> Result<(), StoreError> {
        self.inner.create_folder(account, folder)
    }

    fn remove_folder(&self, account: &Account, folder: &Folder) -> Result<(), StoreError> {
        self.inner.remove_folder(account, folder)
    }

    fn rename_folder(
        &self,
        account: &Account,
        from: &Folder,
        to: &Folder,
    ) -> Result<(), StoreError> {
        if let Some((error, _)) = *self.fail_rename.lock().unwrap() {
            return Err(error);
        }
        self.inner.rename_folder(account, from, to)
    }

    fn list(&self, account: &Account, folder: &Folder) -> Result<Listing, StoreError> {
        let nth = self.lists.fetch_add(1, Ordering::SeqCst) + 1;
        let hook = self.on_list.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(nth);
        }
        self.inner.list(account, folder)
    }

    fn open(
        &self,
        account: &Account,
        id: MessageId,
    ) -> Result<Box<dyn std::io::Read + Send>, StoreError> {
        self.unscoped.fetch_add(1, Ordering::SeqCst);
        let nth = self.opens.fetch_add(1, Ordering::SeqCst) + 1;
        let hook = self.on_open.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(nth);
        }
        self.inner.open(account, id)
    }

    fn open_in(
        &self,
        account: &Account,
        folder: &Folder,
        id: MessageId,
    ) -> Result<Box<dyn std::io::Read + Send>, StoreError> {
        let nth = self.opens.fetch_add(1, Ordering::SeqCst) + 1;
        self.scoped.fetch_add(1, Ordering::SeqCst);
        let hook = self.on_open.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(nth);
        }
        self.inner.open_in(account, folder, id)
    }

    fn update_flags_in(
        &self,
        account: &Account,
        folder: &Folder,
        id: MessageId,
        add: Flags,
        remove: Flags,
    ) -> Result<Flags, StoreError> {
        let nth = self.updates.fetch_add(1, Ordering::SeqCst) + 1;
        self.scoped.fetch_add(1, Ordering::SeqCst);
        let hook = self.on_update.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(nth);
        }
        self.inner.update_flags_in(account, folder, id, add, remove)
    }

    fn update_flags_many_in(
        &self,
        account: &Account,
        folder: &Folder,
        changes: &[(MessageId, Flags, Flags)],
    ) -> Result<Vec<Result<Flags, StoreError>>, StoreError> {
        let nth = self.batches.fetch_add(1, Ordering::SeqCst) + 1;
        self.batch_changes
            .fetch_add(changes.len(), Ordering::SeqCst);
        self.scoped.fetch_add(1, Ordering::SeqCst);
        let hook = self.on_batch.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(nth);
        }
        self.inner.update_flags_many_in(account, folder, changes)
    }

    fn move_to_from(
        &self,
        account: &Account,
        from: &Folder,
        id: MessageId,
        to: &Folder,
    ) -> Result<u32, StoreError> {
        tick(&self.moves, &self.fail_move)?;
        self.scoped.fetch_add(1, Ordering::SeqCst);
        let hook = self.on_move.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(self.moves.load(Ordering::SeqCst));
        }
        self.inner.move_to_from(account, from, id, to)
    }

    fn copy_to_from(
        &self,
        account: &Account,
        from: &Folder,
        id: MessageId,
        to: &Folder,
    ) -> Result<MessageId, StoreError> {
        tick(&self.copies, &self.fail_copy)?;
        self.scoped.fetch_add(1, Ordering::SeqCst);
        let hook = self.on_copy.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(self.copies.load(Ordering::SeqCst));
        }
        self.inner.copy_to_from(account, from, id, to)
    }

    fn update_flags(
        &self,
        account: &Account,
        id: MessageId,
        add: Flags,
        remove: Flags,
    ) -> Result<Flags, StoreError> {
        self.unscoped.fetch_add(1, Ordering::SeqCst);
        let nth = self.updates.fetch_add(1, Ordering::SeqCst) + 1;
        let hook = self.on_update.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(nth);
        }
        self.inner.update_flags(account, id, add, remove)
    }

    fn update_flags_many(
        &self,
        account: &Account,
        changes: &[(MessageId, Flags, Flags)],
    ) -> Result<Vec<Result<Flags, StoreError>>, StoreError> {
        self.unscoped.fetch_add(1, Ordering::SeqCst);
        let nth = self.batches.fetch_add(1, Ordering::SeqCst) + 1;
        self.batch_changes
            .fetch_add(changes.len(), Ordering::SeqCst);
        let hook = self.on_batch.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(nth);
        }
        // The inner store's own batch, so that what is tried is the one state read and save, not a loop here.
        self.inner.update_flags_many(account, changes)
    }

    fn move_to(
        &self,
        account: &Account,
        id: MessageId,
        folder: &Folder,
    ) -> Result<u32, StoreError> {
        self.unscoped.fetch_add(1, Ordering::SeqCst);
        tick(&self.moves, &self.fail_move)?;
        let hook = self.on_move.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(self.moves.load(Ordering::SeqCst));
        }
        self.inner.move_to(account, id, folder)
    }

    fn copy_to(
        &self,
        account: &Account,
        id: MessageId,
        folder: &Folder,
    ) -> Result<MessageId, StoreError> {
        self.unscoped.fetch_add(1, Ordering::SeqCst);
        tick(&self.copies, &self.fail_copy)?;
        let hook = self.on_copy.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(self.copies.load(Ordering::SeqCst));
        }
        self.inner.copy_to(account, id, folder)
    }

    fn append(
        &self,
        account: &Account,
        folder: &Folder,
        flags: Flags,
        data: &mut dyn std::io::Read,
        max: usize,
    ) -> Result<MessageId, StoreError> {
        tick(&self.appends, &self.fail_append)?;
        self.inner.append(account, folder, flags, data, max)
    }

    fn remove(&self, account: &Account, id: MessageId) -> Result<(), StoreError> {
        tick(&self.removes, &self.fail_remove)?;
        self.inner.remove(account, id)
    }

    fn expunge(
        &self,
        account: &Account,
        folder: &Folder,
        only: Option<&[MessageId]>,
    ) -> Result<Vec<MessageId>, StoreError> {
        self.expunges.fetch_add(1, Ordering::SeqCst);
        match only {
            Some(ids) => self.expunge_ids.fetch_add(ids.len(), Ordering::SeqCst),
            None => self.expunges_of_all.fetch_add(1, Ordering::SeqCst),
        };
        let hook = self.before_expunge.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(&self.inner);
        }
        self.inner.expunge(account, folder, only)
    }

    fn lock_maildrop(&self, account: &Account) -> Result<Box<dyn Maildrop>, StoreError> {
        self.inner.lock_maildrop(account)
    }
}

/// A server over the store of the scratch directory, and a handle on the same store for the test to use.
pub fn serving(scratch: &Scratch, extra: &str) -> (Running, DirMailStore) {
    let store = scratch.store();
    let running = Running::with(
        scratch.settings(extra),
        scratch.users(),
        Arc::new(store.clone()),
    );
    (running, store)
}

/// The UIDVALIDITY a reply names.
pub fn validity(reply: &str) -> u32 {
    let at = reply.find("[UIDVALIDITY ").expect("a UIDVALIDITY") + "[UIDVALIDITY ".len();
    reply[at..]
        .split(']')
        .next()
        .unwrap()
        .parse()
        .expect("a number")
}

/// Put a message into a folder of alice's, through the store.
pub fn put(store: &DirMailStore, folder: &str, flags: Flags, content: &[u8]) -> MessageId {
    let mut data = content;
    store
        .append(
            &alice(),
            &Folder::new(folder).unwrap(),
            flags,
            &mut data,
            1 << 20,
        )
        .unwrap()
}

/// A server over a [`Spy`], signed in with the inbox selected.
pub fn watched(scratch: &Scratch, extra: &str) -> (Running, Arc<Spy>, Peer) {
    let spy = Spy::new(scratch.store());
    let running = Running::with(scratch.settings(extra), scratch.users(), spy.clone());
    let peer = running.selected();
    (running, spy, peer)
}

pub fn alice() -> Account {
    Account::new("alice", "example.org").unwrap()
}

pub fn wait_for_bye(peer: &mut Peer) -> String {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !peer.text().contains("* BYE") {
        assert!(Instant::now() < deadline, "no BYE in {:?}", peer.text());
        peer.fill(Duration::from_millis(200));
    }
    peer.text()
}

/// The delivery store with the calls it had before the folder-scoped ones: `open_in`, `update_flags_in`,
/// `update_flags_many_in`, `move_to_from` and `copy_to_from` are left to the trait's defaults, which refuse.
pub struct Bare(pub DirMailStore);

impl MailStore for Bare {
    fn folders(&self, account: &Account) -> Result<Vec<Folder>, StoreError> {
        self.0.folders(account)
    }

    fn create_folder(&self, account: &Account, folder: &Folder) -> Result<(), StoreError> {
        self.0.create_folder(account, folder)
    }

    fn remove_folder(&self, account: &Account, folder: &Folder) -> Result<(), StoreError> {
        self.0.remove_folder(account, folder)
    }

    fn list(&self, account: &Account, folder: &Folder) -> Result<Listing, StoreError> {
        self.0.list(account, folder)
    }

    fn open(
        &self,
        account: &Account,
        id: MessageId,
    ) -> Result<Box<dyn std::io::Read + Send>, StoreError> {
        self.0.open(account, id)
    }

    fn update_flags(
        &self,
        account: &Account,
        id: MessageId,
        add: Flags,
        remove: Flags,
    ) -> Result<Flags, StoreError> {
        self.0.update_flags(account, id, add, remove)
    }

    fn update_flags_many(
        &self,
        account: &Account,
        changes: &[(MessageId, Flags, Flags)],
    ) -> Result<Vec<Result<Flags, StoreError>>, StoreError> {
        self.0.update_flags_many(account, changes)
    }

    fn move_to(
        &self,
        account: &Account,
        id: MessageId,
        folder: &Folder,
    ) -> Result<u32, StoreError> {
        self.0.move_to(account, id, folder)
    }

    fn copy_to(
        &self,
        account: &Account,
        id: MessageId,
        folder: &Folder,
    ) -> Result<MessageId, StoreError> {
        self.0.copy_to(account, id, folder)
    }

    fn append(
        &self,
        account: &Account,
        folder: &Folder,
        flags: Flags,
        data: &mut dyn std::io::Read,
        max: usize,
    ) -> Result<MessageId, StoreError> {
        self.0.append(account, folder, flags, data, max)
    }

    fn remove(&self, account: &Account, id: MessageId) -> Result<(), StoreError> {
        self.0.remove(account, id)
    }

    fn expunge(
        &self,
        account: &Account,
        folder: &Folder,
        only: Option<&[MessageId]>,
    ) -> Result<Vec<MessageId>, StoreError> {
        self.0.expunge(account, folder, only)
    }

    fn lock_maildrop(&self, account: &Account) -> Result<Box<dyn Maildrop>, StoreError> {
        self.0.lock_maildrop(account)
    }
}
