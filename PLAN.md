# imapkit plan

Written 2026-12-12.

## The problem

The Rust siblings cannot read or manage mail. A consumer that needs IMAP takes a third-party stack, which the
portfolio does not do.

## Shape

One crate, `imapkit`, `no_std` + `alloc`, no `unsafe`, sans-I/O: octets in, octets and events out. The caller supplies
sockets, TLS and time. `mxkit-core` supplies line framing and base64, `mxkit-sasl` the SASL mechanisms.

| Layer | Module | Does |
|---|---|---|
| framing | `frame` | lines and literals into whole commands or responses, within limits |
| data | `value` | atoms, strings, literals and lists as a tree |
| responses | `response`, `message` | typed status and mailbox responses; envelopes, body structures, sections |
| names | `utf7` | modified UTF-7 |
| commands | `command`, `fetch`, `search` | writing a command without injection; reading one; FETCH and SEARCH arguments |
| session | `client` | tags, states, pipelining, what commands collect, AUTHENTICATE, APPEND |
| server | `server`, `write` | which commands each state allows; writing responses without injection |

Framing is incremental; parsing works on a whole frame. That keeps one incremental state machine to test at every
split, at the price of holding a frame in memory. A caller that asks gets large body sections in pieces instead.

`Limits::literal` and `Limits::total` bound memory; a parsed literal is copied out of its frame, so the peak for one
response is about twice `total`.

## Revisions

The target is `IMAP4rev2` (RFC 9051), with `IMAP4rev1` behaviour wherever a server advertises rev1, which includes a
server advertising both until `ENABLE`. See [docs/rfc-map.md](docs/rfc-map.md).

## Known limits of M2

- A header name sent as a literal inside a `BODY[HEADER.FIELDS (...)]` section of a response is refused.
- A response of an unknown extension that does not follow the generic grammar ends the session.
- `SEARCH` sends no result options (`RETURN`), and the only charset it names is UTF-8.
- `APPEND` sends one message as a `literal`: no NUL, no `literal8`, no `UTF8` data item.
- `EXPUNGE` removes every message flagged `\Deleted`; `uid_expunge` removes only the named ones.
- A server that answers `STATUS` under another spelling of the name (other than `INBOX` in another case) has its
  answer reported as data, not collected.
- Octets that carry a password or token wait in the output buffer, and are not zeroed by this crate.

## Known limits of M3 and M4

- `LIST` sends no `STATUS` return option (`LIST-STATUS`), and the extended data of a `LIST` entry is left unread.
- A `VANISHED` or `MODIFIED` set may cover billions of numbers in a few octets: do not expand it.
- `COMPRESS`: the driver owns both DEFLATE streams. A small compressed input can expand enormously, so it has to
  decompress in bounded pieces and call `poll` between them. No `COMPRESS` on the server side.
- The server end knows the commands of RFC 9051, `CHECK`, `LSUB` and `ID`. Arguments reach the application as the
  generic tree of `CommandLine`: sequence sets, `FETCH` items and search keys are not checked.
- The server end takes one command at a time; pipelined ones wait, within the limits.
- It does not track what `ENABLE` turned on or what a mailbox holds: UTF-8 in responses, modified UTF-7 names for
  a rev1 client, `EXISTS` counts and mod-sequences are the application's. It does enforce when `EXPUNGE` may go.
- A non-synchronizing literal over a limit ends the session, its octets being on the way already.
- `LITERAL+` is announced only when `Limits::non_sync_literal` is at least `Limits::literal`.
- The `Debug` of a `Value` shows no content, in responses as in commands.

## Not in scope

- IMAP URLs (RFC 5092).
- Sockets, TLS, certificate checks, DNS service discovery: an I/O driver's work.
- SASL mechanisms: `mxkit-sasl`.
- Message and MIME parsing of fetched bodies: `mxkit-message`.
- A mail store. The server side is protocol only.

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

- A server end queues little before authentication, takes no password in clear unless told to, and throws away
  what was piped behind `STARTTLS`.

- Lengths are checked when announced, before any allocation; lines, totals, value counts and nesting are bounded.
- A bare CR or LF is an error. Text of status responses is never read as a literal announcement.
- A caller's value with CR, LF or NUL is not written.
- What a command collects from a hostile server is bounded by the same limits as one response; challenges are
  counted; a mechanism that could negotiate a security layer is not sent; `OK` to a SCRAM exchange counts only
  with the server's proof.
- Clear text after STARTTLS ends the session; capabilities learned before TLS are discarded; data that the state does
  not allow is ignored; credentials need TLS unless the caller says otherwise.
- `Debug` and errors carry no credential.
