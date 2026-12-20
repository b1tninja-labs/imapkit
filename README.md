# imapkit

A sans-I/O IMAP protocol library in Rust: `IMAP4rev2` (RFC 9051), with what a client needs for `IMAP4rev1` servers,
and the protocol of a server, plus `imapkit-server`, a host that serves the folders of an account from a delivery store.
`no_std` + `alloc`, no `unsafe`, no third-party dependency. Not published; early.

## What works

- Incremental framing of commands and responses, literals included, with limits.
- Typed status, `CAPABILITY`, `ENABLED`, `LIST`, `STATUS`, `FLAGS`, `EXISTS`, `EXPUNGE`, `SEARCH` and `ESEARCH`
  responses. `FETCH` items are a generic tree with typed views: envelope, body structure, body and binary sections.
- Large body sections delivered in pieces, without holding them.
- Command writing that picks atom, quoted string or literal, and refuses injection.
- A client session against rev1 and rev2 servers: `STARTTLS`, `LOGIN`, `AUTHENTICATE` with the mechanisms of
  `mxkit-sasl`, `ENABLE IMAP4rev2`, `SELECT`, `EXAMINE`, `LIST`, `STATUS`, `APPEND`, `FETCH`, `STORE`, `COPY`,
  `SEARCH` and their `UID` forms, `EXPUNGE`, `CLOSE`, `UNSELECT`, `NOOP`, `CAPABILITY`, `LOGOUT`.
- Several commands in flight, with the ambiguous combinations of RFC 9051 section 5.5 refused.
- Mailbox names as text, written in modified UTF-7 or UTF-8 as the server's revision asks.
- Extensions in the client, each only when the server announces it: `IDLE`, `NAMESPACE`, `UIDPLUS`, `MOVE`,
  `CONDSTORE`, `QRESYNC`, `ID`, `LIST-EXTENDED`, `SPECIAL-USE` and `COMPRESS` (the driver does the compressing).
- A server end: it takes each command only in the states that allow it, handles `STARTTLS`, `LOGOUT`, `IDLE` and
  SASL continuations, announces `IDLE` and `ENABLE` for rev1 clients, refuses passwords in clear, answers an oversized synchronizing literal with `BAD`, and writes
  typed responses without letting a value end a line. It holds no mail: the application carries out the commands.

- `imapkit-server`, a binary that runs the server end over sockets (see [Run the server](#run-the-server)).

## What does not work

- Nothing has been run against another implementation, over real TLS or through a real DEFLATE stream.
- No `LIST-STATUS`, `SORT`, `THREAD`, `QUOTA`, `ACL` or `METADATA`; the server answers any command it does not know
  with `BAD`, and an application cannot add one.
- `imapkit-server` serves every folder of the account in a flat namespace (delimiter `NIL`, so `a/b` is a name, not a
  child of `a`) with `CREATE`, `DELETE`, `RENAME` (not `INBOX`), `APPEND`, `COPY` and `MOVE`; no keywords, no
  persistent subscriptions (every folder is subscribed), no internal date kept, no SCRAM, no `CONDSTORE`, `QRESYNC`,
  `BINARY`, `LITERAL+` or `MULTIAPPEND`; `\Recent` is always 0. Other sessions' changes are reported at `NOOP`, `CHECK`, `EXPUNGE`
  and `IDLE` polls only. It has not been tried with a real mail client and has not had a security review.
- The limits of each milestone are in [PLAN.md](PLAN.md).

## Use

The caller moves the octets:

```rust,ignore
let mut client = Client::new(Transport::Tls, Limits::default());
loop {
    client.receive(&read_from_socket()?)?;
    while let Some(event) = client.poll()? {
        match event {
            Event::Greeting(_) => {
                client.capability()?;
            }
            Event::Completed { command: CommandKind::Capability, .. } => {
                client.authenticate_sasl(sasl::PlainClient::new("", user, password)?)?;
            }
            Event::Completed { command: CommandKind::Authenticate, .. } => {
                client.select("INBOX")?;
            }
            Event::Completed { command: CommandKind::Select, .. } => {
                client.uid_fetch("1:*", &[FetchAttribute::Flags, FetchAttribute::Envelope])?;
            }
            other => handle(other),
        }
    }
    write_to_socket(&client.take_output())?;
}
```

A completion carries the status the server gave, which real code checks before going on.

The server end is driven the same way:

```rust,ignore
let mut config = ServerConfig::default();
config.capabilities = vec!["AUTH=PLAIN".into(), "SASL-IR".into()];
let mut server = Server::new(Transport::Tls, config, Limits::default())?;
loop {
    write_to_socket(&server.take_output())?;
    server.receive(&read_from_socket()?)?;
    while let Some(event) = server.poll()? {
        match event {
            ServerEvent::Command(command) => {
                // Send what it asks for with `server.send`, then end it.
                let status = carry_out(&command, &mut server)?;
                server.complete(status, None, "done")?;
            }
            ServerEvent::Logout => return write_to_socket(&server.take_output()),
            other => handle(other),
        }
    }
}
```

`ServerEvent::StartTls`, `Idle` and `AuthResponse` need the handling their documentation gives. After an error,
send what `take_output` still holds, which is the `BYE`, and close.

## Run the server

    cargo run -p imapkit-server -- settings.conf [--stop-on-stdin-eof]

It reads accounts from the users file smtpkit uses and mail from the store smtpkit delivers into
(`mxkit_host::DirMailStore`). `--stop-on-stdin-eof` stops it when standard input closes, for a supervisor or a test.
The settings file is lines of `key value`; `#` starts a comment; an unknown or repeated key is an error.

| Key | Meaning | Default |
|---|---|---|
| `listen-tls` | Implicit TLS listener, repeatable (`127.0.0.1:993`) | `127.0.0.1:993` if neither is given |
| `listen` | Clear listener offering STARTTLS, repeatable | none |
| `tls-certificate`, `tls-key` | PEM certificate chain and key | required |
| `users` | The users file (`account SCRAM-SHA-256 ...`); passwords are checked against it | required |
| `store` | The mail directory | required |
| `state` | The directory for UIDs and UIDVALIDITY; it belongs to this server alone, so not the one `pop3kit-server` uses | required |
| `allow-cleartext-auth` | `on` allows `LOGIN` and `PLAIN` without TLS; only with loopback listeners | `off` |
| `login-timeout` | Seconds to sign in, not counting the waits the server imposes on failed sign-ins | 60 |
| `idle-timeout` | Seconds of silence before `BYE` (RFC 9051 section 5.4 asks for at least 1800) | 1800 |
| `poll-interval` | Seconds between looks at the store during `IDLE` | 5 |
| `max-message` | Largest message sent, in octets (a message is read whole), and the most octets of body sections one message is answered with in one `FETCH` | 33554432 |
| `auth-failures` | Failed sign-ins before the connection is closed | 3 |
| `auth-failures-per-window`, `window` | Failures of one account from one address per window of seconds, before its attempts are slowed (see below) | 10, 3600 |
| `trusted-networks` | CIDR networks, IPv4 or IPv6, separated by commas or spaces (at most 64; bits past the prefix must be zero and a prefix of 0 is refused): connections from them are neither delayed nor counted for failed sign-ins (see below) | none |
| `max-connections`, `max-per-peer` | Connection limits | 100, 10 |
| `max-messages` | Messages listed per mailbox | 20000 |
| `max-append` | Largest message `APPEND` takes, in octets (4096 to 268435456); the bound is the smaller of this and `max-message` | 33554432 |
| `max-literal-memory` | The most octets of literals that all connections hold at once (4096 to 68719476736; not less than the `APPEND` bound plus 16384): a literal that would go past it is refused with `NO [LIMIT]` before any octet is read, and the client may try again. A message being stored is held about one and a half times as long, so memory is a little over this number, not a multiple of it | 268435456, or twice the `APPEND` bound if that is more |

Literal limits: only the message of an `APPEND` may be as long as `max-append`; every other literal of every other
command, the name of the mailbox of an `APPEND` included, is at most 8192 octets, and all the literals of one such
command together are too (RFC 7888 section 4: much lower limits than for `APPEND` are generally possible). A
synchronizing literal over a limit gets `BAD literal too large` where the continuation request would be; a
non-synchronizing one over 4096 (`LITERAL-`) ends the session with `BYE`, as that section's second choice. There is
no byte quota here: how much an account may store belongs to the mail store (`mxkit-host`), which has none yet, so
`APPEND` and `COPY` are limited by `max-messages` and the disk only.

Work: the matcher of a `LIST` pattern costs the pattern's length once and each folder's name length (the pattern is at
most 512 octets). Each connection also has a bucket of 4 million matcher steps that is given back at 4 million a second
(a `LIST` costs 2000 more for the folder list): a command that overdraws it is answered late, and the next command is
not read until then, so a client that pipelines `LIST` commands is slowed to that rate and cannot keep a core busy
with a few kilobytes a second. Other commands are bounded by their own limits (sets of at most 4096 ranges, texts of at
most 1024 octets) and by the idle clock, which restarts on any octet the client sends. A literal has a clock of its
own: it must arrive whole within 60 s (the idle time, if that is less) plus its length at 16 KiB a second, or the
session ends with `BYE` (a client that sends one octet just under the idle time would otherwise hold the connection and
the memory of the literal for ever). A NUL in a literal that is not a `literal8` is a `BAD` for that command, not the end
of the session; `APPEND`'s own `BINARY` is not offered.

Failed sign-ins slow, and refuse nothing: after `auth-failures-per-window` failures of one account from one address,
that account's `LOGIN` and `AUTHENTICATE` attempts from there wait 1 s, 2 s, 4 s ... up to 15 s each (never more than
half the login timeout), and ten times as many across accounts slow every attempt from the address (an IPv6 /64 counts
as one). A correct password waits like a wrong one, so nobody behind a shared address is locked out by another's
guesses, and the delay is bounded by the window, 50000 remembered (address, account) pairs and the cap. A connection
is closed after `auth-failures` failures. This is a delay and never a refusal, as RFC 9051 section 11.7 allows
("limit or delay") and as NIST SP 800-63B-4 and OWASP advise (no lockout that anyone can use against the owner of an
account); the 15 s cap is Dovecot's. Three details keep the delay from hurting the people it is not meant for:
a wrong password that the same account at the same address failed with among its last 10 failures is a repeat, which
is not counted again and does not wait (a client retrying its stored password does not slow itself down, and a
guesser gains nothing from repeats); a correct password is checked as always and clears the failures of its account
at that address; and a connection from `trusted-networks` is neither delayed nor counted. The repeat is told by a
64-bit hash of the password, keyed with a random key made at start, ten to an (address, account) pair; the password is
never kept, printed or logged, but safe Rust cannot wipe the hash from memory when its entry goes. **Behind a reverse
proxy or a webmail every client appears as the proxy's address**: that address is then one peer for all the delays,
and putting it in `trusted-networks` takes the delay away from every client of the proxy, guessers included, the
same trust `allow-cleartext-auth` puts in a loopback peer. Trust only a network that you control and that does its
own limiting. A client that stops reading is cut off at the login or idle deadline, and a stop
reaches a blocked write within 25 ms (the socket is polled while a write cannot go on). What a client can make the server log (the signed-in line too) is rate-limited, each kind of line by itself, so a flood of refused sign-ins does not hide a failing store.

One command's work is bounded. A `FETCH` answers a message at a time, and one message with at most `max-message`
octets of body sections: a message above `max-message`, a section that would pass that budget, and a section with a
NUL (which a literal may not hold, RFC 9051 section 7.5.2) are answered with `NIL` (or, for `ENVELOPE` and the body
structures, left out), the rest of the range is answered, such a message is not marked `\Seen`, and the command ends
with `NO [LIMIT]` or, when a NUL was the cause, `NO [CANNOT]`. A `SEARCH` text may be at most 1024 octets
(`NO [LIMIT]` above that). `FETCH`, `SEARCH`, `STORE` and `EXPUNGE` look at the stop flag and the idle (or sign-in)
deadline between messages, which is measured from the last octet the client sent, and end the session with `BYE`
when it has passed. `EXPUNGE`, `UID EXPUNGE` and `CLOSE` take the maildrop lock first, read the flags again under
it and remove only what is still `\Deleted`, in one call of the store. `STORE` changes flags 64 messages at a time, each chunk one batch call of the store (`update_flags_many`), so a store
that saves its state for every change saves it once for a chunk.

Before TLS the server announces `STARTTLS` and `LOGINDISABLED`, and `AUTHENTICATE` and `LOGIN` answer
`NO [PRIVACYREQUIRED]`. `\Deleted` messages stay in the store until `EXPUNGE` or `CLOSE`, which remove them while
holding the maildrop lock, so an `EXPUNGE` meets `NO [INUSE]` if another process (a POP3 session) holds it.

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

`mxkit` and `cryptokit` (which `mxkit-sasl` uses) must be checked out beside this repository, and `tlskit` for `imapkit-server`. Minimum supported Rust version: 1.85 (see `docs/msrv.md`).
Contributing: `CONTRIBUTING.md`. Design: [PLAN.md](PLAN.md).
