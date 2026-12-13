# imapkit

A sans-I/O IMAP protocol library in Rust: `IMAP4rev2` (RFC 9051), with what a client needs for `IMAP4rev1` servers.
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

What does not work yet is the `[open]` rows of [ROADMAP.md](ROADMAP.md): the extensions of M3 and the server side.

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

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

`mxkit` and `cryptokit` (which `mxkit-sasl` uses) must be checked out beside this repository. Minimum supported Rust version: 1.85 (see `docs/msrv.md`).
Contributing: `CONTRIBUTING.md`. Design: [PLAN.md](PLAN.md).
