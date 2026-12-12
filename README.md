# imapkit

A sans-I/O IMAP protocol library in Rust: `IMAP4rev2` (RFC 9051), with what a client needs for `IMAP4rev1` servers.
`no_std` + `alloc`, no `unsafe`, no third-party dependency. Not published; early.

## What works

- Incremental framing of commands and responses, literals included, with limits.
- Typed status, `CAPABILITY`, `LIST`, `FLAGS`, `EXISTS`, `EXPUNGE`, `SEARCH` and `ESEARCH` responses; `FETCH` as a
  generic tree.
- Command writing that picks atom, quoted string or literal, and refuses injection.
- A client session: greeting, `CAPABILITY`, `STARTTLS`, `LOGIN`, `AUTHENTICATE` with opaque base64, `SELECT`,
  `LOGOUT`.

What does not work yet is the `[open]` rows of [ROADMAP.md](ROADMAP.md).

## Use

The caller moves the octets:

```rust,ignore
let mut client = Client::new(Transport::Tls, Limits::default());
loop {
    client.receive(&read_from_socket()?)?;
    while let Some(event) = client.poll()? {
        match event {
            Event::Greeting(_) => client.capability()?,
            Event::Completed { command: CommandKind::Capability, .. } => client.login(user, password)?,
            other => handle(other),
        }
    }
    write_to_socket(&client.take_output())?;
}
```

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

`mailkit` must be checked out beside this repository. Minimum supported Rust version: 1.85 (see `docs/msrv.md`).
Contributing: `CONTRIBUTING.md`. Design: [PLAN.md](PLAN.md).
