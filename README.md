# imapkit

A sans-I/O IMAP protocol library in Rust: `IMAP4rev2` (RFC 9051), with what a client needs for `IMAP4rev1` servers,
and the protocol of a server.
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

## What does not work

- Nothing has been run against another implementation, over real TLS or through a real DEFLATE stream.
- No `LIST-STATUS`, `SORT`, `THREAD`, `QUOTA`, `ACL` or `METADATA`; the server answers any command it does not know
  with `BAD`, and an application cannot add one.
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

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

`mxkit` and `cryptokit` (which `mxkit-sasl` uses) must be checked out beside this repository. Minimum supported Rust version: 1.85 (see `docs/msrv.md`).
Contributing: `CONTRIBUTING.md`. Design: [PLAN.md](PLAN.md).
