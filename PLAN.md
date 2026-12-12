# imapkit plan

Written 2026-12-12.

## The problem

The Rust siblings cannot read or manage mail. A consumer that needs IMAP takes a third-party stack, which the
portfolio does not do.

## Shape

One crate, `imapkit`, `no_std` + `alloc`, no `unsafe`, sans-I/O: octets in, octets and events out. The caller supplies
sockets, TLS and time. `mailkit-core` supplies line framing and base64.

| Layer | Module | Does |
|---|---|---|
| framing | `frame` | lines and literals into whole commands or responses, within limits |
| data | `value` | atoms, strings, literals and lists as a tree |
| responses | `response` | typed status, mailbox and message responses |
| commands | `command` | writing a command without injection; reading one |
| session | `client` | tags, states, STARTTLS, LOGIN, AUTHENTICATE, SELECT, LOGOUT |

Framing is incremental; parsing works on a whole frame. That keeps one incremental state machine to test at every
split, at the price of holding a frame in memory (`imap.frame.stream` lifts that for large literals).

`Limits::literal` and `Limits::total` bound memory; a parsed literal is copied out of its frame, so the peak for one
response is about twice `total`.

## Revisions

The target is `IMAP4rev2` (RFC 9051), with `IMAP4rev1` behaviour wherever a server advertises rev1, which includes a
server advertising both until `ENABLE`. See [docs/rfc-map.md](docs/rfc-map.md).

## Known limits of M1

- One command in flight.
- Mailbox names are passed as they go on the wire: no modified UTF-7 yet.
- A header name sent as a literal inside a `BODY[HEADER.FIELDS (...)]` section of a response is refused.
- A response of an unknown extension that does not follow the generic grammar ends the session.

## Not in scope

- IMAP URLs (RFC 5092).
- Sockets, TLS, certificate checks, DNS service discovery: an I/O driver's work.
- SASL mechanisms: `mailkit-sasl`.
- Message and MIME parsing of fetched bodies: `mailkit-message`.
- A mail store. The server side, if built, is protocol only.

## Ladder

| Rung | Ends with |
|---|---|
| M1 | wire grammar, typed core responses, command writing, a session from greeting to SELECT |
| M2 | a client that lists, searches, fetches and appends against rev1 and rev2 servers |
| M3 | IDLE, UIDPLUS, MOVE, CONDSTORE and QRESYNC, LIST extensions, COMPRESS, ID |
| M4 | the server side |

The rows are in [ROADMAP.md](ROADMAP.md), with the owner decisions.

## Threats

A hostile server or client, and an active attacker before TLS.

- Lengths are checked when announced, before any allocation; lines, totals, value counts and nesting are bounded.
- A bare CR or LF is an error. Text of status responses is never read as a literal announcement.
- A caller's value with CR, LF or NUL is not written.
- Clear text after STARTTLS ends the session; capabilities learned before TLS are discarded; data that the state does
  not allow is ignored; credentials need TLS unless the caller says otherwise.
- `Debug` and errors carry no credential.
