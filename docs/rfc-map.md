# RFC map

Recorded 2026-12-12 from the `primarysource` tools: status, obsoletes and updated-by with `rfc_info`, errata with
`rfc_errata` (live) where the text of one mattered. "none" under errata is `rfc_info`'s own answer (dated 2026-10-29).
"text not read" means only the record and abstract were seen: read the section before building on it.

## The two revisions

RFC 9051 (`IMAP4rev2`) obsoletes RFC 3501 (`IMAP4rev1`). Deployed servers still speak rev1, many only rev1, so a
client handles both (RFC 9051 appendices A and E):

- A rev1 server sends `SEARCH`, `RECENT`, `LSUB` and `[UNSEEN]`; rev2 answers `SEARCH` with `ESEARCH`.
- Mailbox names on a rev1 server are modified UTF-7 (RFC 9051 appendix A.1, RFC 3501 section 5.1.3); rev2 uses
  UTF-8. A server advertising both behaves as rev1 until the client sends `ENABLE IMAP4rev2`.
- Extensions rev2 folded in (NAMESPACE, UNSELECT, UIDPLUS, ESEARCH, SEARCHRES, ENABLE, IDLE, SASL-IR,
  LIST-EXTENDED, LIST-STATUS, MOVE, LITERAL-) must be looked up in the capability list of a rev1 server.

## Spine

| RFC | Title | Status | Obsoletes / updated by | Errata checked (which matter) | What we take from it | Milestone |
|---|---|---|---|---|---|---|
| 9051 | IMAP4rev2 | Proposed Standard | obsoletes 3501 | 3 verified: 7323 (the `BADCHARSET` list is parenthesized; applied), 8030 and 8863 (editorial). Unverified: 7343 (reported: missing SP after a code; accepted anyway), 7593 (reported: the `SPECIAL-USE` `LIST` options were not carried into rev2; they need the capability here), 9240 (held: `BODY[]<origin>` offset is number64; the tree keeps it as part of the name), 7246, 7518, 8001, 6826 | the protocol; for the server end sections 6.1, 6.2, 6.2.1, 7.1, 7.5.1 and 9 read; for what a server announces and when a command is complete, 2.2, 4.3, 6.1.1, 6.2.2, 6.3.1, 6.3.13, 7.2.2 and appendix E read; for `imapkit-server` also 5.4 (autologout of at least 30 minutes), 6.3.2, 6.4.3, 6.4.5, 7.1 (`INUSE`, `NONEXISTENT`, `CANNOT`, `LIMIT`) and 9 (a sequence number above the message count is `BAD`; `msg-att-static` allows `NIL` (`nstring`) for a `BODY[<section>]` answer, which is what a section the server withholds is answered with); 7.1 `LIMIT` and `CANNOT` for a message that cannot be sent whole; 11.7 (a server SHOULD limit or delay failed sign-ins, which `imapkit-server` only delays) | M1 to M4 |
| 3501 | IMAP4rev1 | Proposed Standard, **obsolete** | obsoleted by 9051; updated by 4466, 4469, 4551, 5032, 5182, 5738, 6186, 6858, 7817, 8314, 8437, 8474, 8996 | 2 verified: 3032 (`[UNSEEN]` is absent when nothing is unseen), 261 | what a rev1 server still sends; modified UTF-7 (section 5.1.3), `STATUS` items (6.3.10), `\Recent` (2.3.2) | M1, M2 |
| 7888 | Non-synchronizing literals | Proposed Standard | obsoletes 2088 | none | `LITERAL+`, `LITERAL-`, the 4096-octet bound; sections 4 (refusing an oversized literal; paragraph 5: much lower limits are generally possible for every command but `APPEND`, which `imapkit-server` takes as 8192 octets, and a global budget of literals in flight refuses with `NO [LIMIT]` before the continuation request) and 5 (`LITERAL-`, never with `LITERAL+`) read | M1 |
| 4466 | Collected ABNF extensions | Proposed Standard | updated by 6237, 7377 | none; text not read | the shape of extended commands | M3 |
| 4959 | SASL initial response | Proposed Standard | - | 1 verified (4052, editorial) | `AUTHENTICATE` with and without `SASL-IR` | M1 |
| 4422 | SASL | Proposed Standard | obsoletes 2222 | none | sections 3, 3.1, 3.6, 3.7 and appendix A: names, success data, security layers; the mechanisms live in `mxkit-sasl` | M2 |
| 8314 | Cleartext considered obsolete | Proposed Standard | updated by 8997 | 0 verified, 1 on file | implicit TLS on the imaps port; section 3.2 read | M1 |
| 7817 | TLS server identity for email | Proposed Standard | - | none; text not read | the I/O driver's certificate check | driver |
| 5530 | Response codes | Proposed Standard | - | 1 verified (6675, registry only) | codes, already listed in RFC 9051 section 7.1; section 3 `EXPUNGEISSUED` read for `imapkit-server` | M1 |
| 2180 | IMAP4 multi-accessed mailbox practice | Informational | - | none | section 4 (expunged messages: `FETCH`, `STORE`, `SEARCH`, `COPY`) read for `imapkit-server`; the strategies it allows, not requires | M4 |
| 2971 | ID | Proposed Standard | - | none | `imap.ext.id`; sections 3 and 4 read | M3 |
| 2177 | IDLE | Proposed Standard | - | none; text not read | `imap.ext.idle`; section 3 read, and 9051 section 6.3.13 | M3 |
| 2342 | NAMESPACE | Proposed Standard | updated by 4466 | 1 verified (8033, editorial) | `imap.ext.namespace`; sections 5 and 6 read | M3 |
| 4315 | UIDPLUS | Proposed Standard | obsoletes 2359 | none | `APPENDUID`, `COPYUID`, `UID EXPUNGE`; sections 2.1 and 3 read | M2, M3 |
| 6851 | MOVE | Proposed Standard | - | none | `imap.ext.move`; sections 3 and 4 read | M3 |
| 7162 | CONDSTORE and QRESYNC | Proposed Standard | obsoletes 4551, 5162; updates 2683 | 1 verified (5055: a response code is followed by text in rev1 grammar; accepted either way). Reported: 8249 (no `*` in a `MODIFIED` set; refused here) | mod-sequences and resynchronization; sections 3.1, 3.2, 4 and 7 read | M1 (line length), M3 |
| 5161 | ENABLE | Proposed Standard | - | none | `ENABLE` for rev1 servers and for `QRESYNC`; section 3 read | M2 |
| 5258 | LIST extensions | Proposed Standard | - | none | `imap.ext.list-extended`; sections 3 and 6 read | M3 |
| 5819 | LIST returning STATUS | Proposed Standard | - | 2 verified (examples only) | text not read; `LIST-STATUS` is not sent | M3 |
| 6154 | Special-use mailboxes | Proposed Standard | - | 0 verified, 5 on file (5265 reported: the case of attribute names, matched without case here; 5581 reported: `SPECIAL-USE` without `LIST-EXTENDED`) | `imap.ext.special-use`; sections 2 and 6 read | M3 |
| 4978 | COMPRESS | Proposed Standard | - | 1 verified (1803, a tag in an example) | `imap.ext.compress`; section 3 read. DEFLATE is the driver's | M3 |
| 4731 | SEARCH return options | Proposed Standard | updated by 9394 | none; text not read | `ESEARCH`, read from 9051 section 7.3.4 | M1 |
| 5182 | Referencing the last SEARCH | Proposed Standard | - | none; only the capability name read | `$` in a sequence set, capability `SEARCHRES` | M2 |
| 3691 | UNSELECT | Proposed Standard | - | none; sections 1 and 2 read | rev1 servers | M2 |
| 3516 | BINARY | Proposed Standard | updated by 4466 | 1 verified (3978, editorial); section 4.1 read | the `BINARY` capability; `literal8`, read from 9051 section 9 | M1, M2 |
| 9755 | UTF-8 support for rev1 | Proposed Standard | obsoletes 6855 | 1 verified (8697, not relevant); text not read | `UTF8=ACCEPT` on rev1 servers | later |
| 2152 | UTF-7 | Informational | obsoletes 1642 | 2 verified (editorial and a table); text not read | the base of modified UTF-7, which is specified in 9051 appendix A.1 | M2 |
| 2683 | Implementation recommendations | Informational | updated by 7162 | 1 verified; text not read | - | - |
| 4632 | CIDR | Best Current Practice (BCP 122) | obsoletes 1519 | 3 verified (6.1, 2 and 5.3: a prefix in a figure, a class bit, a typo in an address; none touches 3.1) | `address/prefix-length` notation of the `trusted-networks` setting of `imapkit-server`; the IPv6 form is RFC 4291 section 2.3. The setting is stricter than the notation: bits past the prefix must be zero and a prefix of 0 is refused, so that a typo cannot trust more than was meant | host |

Also read, for `STATUS=SIZE`: RFC 8438 (the capability name). For the mechanisms `AUTHENTICATE` allows, each
being one without a security layer: RFC 4422 appendix A (`EXTERNAL`), RFC 4616 section 1 (`PLAIN`), RFC 4505
section 1 (`ANONYMOUS`), RFC 2195 section 2 (`CRAM-MD5`), RFC 5802 section 5.2 (`SCRAM`), RFC 7628 section 3
(`OAUTHBEARER`).

## What the server host takes from RFC 9051 (folders, `APPEND`, `COPY`, `MOVE`, `EXPUNGE`)

Read with the primarysource tools, 2026-12-19, for `imapkit-server`:

| Section | What the host does with it |
|---|---|
| 6.3.2 `SELECT` | `[CLOSED]` when a selection replaces another; a failed `SELECT` leaves nothing selected. |
| 6.3.4 `CREATE`, 6.3.5 `DELETE` | `INBOX` exists (`ALREADYEXISTS`); `INBOX` is not deleted; a folder with messages is refused with a plain `NO`, because the store removes only empty folders. A folder another session has selected here is `INUSE`. |
| 6.3.6 `RENAME` | Paragraph 6 lets a server refuse to rename `INBOX`: it is `NO [CANNOT]`, because the store cannot move the maildrop atomically. A rename moves the messages, UIDs and UIDVALIDITY. |
| 6.3.8 `UNSUBSCRIBE`, 6.3.9 `LIST` | Every folder is subscribed for good: `LSUB` is `LIST`, `UNSUBSCRIBE` of a folder is `NO [CANNOT]`. A pattern that cannot be matched (over 512 octets) is no answer and no error. `INBOX` is listed. |
| 6.3.10 `NAMESPACE` | One personal namespace, prefix empty, delimiter `NIL`. |
| 6.3.11 `STATUS` | Over any folder. |
| 6.3.12 `APPEND` | `TRYCREATE`, `APPENDUID`, no partial message, `EXISTS` for the selected folder. The internal date is read and checked but not kept (the store stamps arrival): a deviation from the SHOULD, told in the roadmap (D7). |
| 6.4.1 `CLOSE`, 6.4.2 `UNSELECT`, 6.4.3 `EXPUNGE`, 6.4.9 `UID` | `CLOSE` removes without untagged `EXPUNGE`; `UID EXPUNGE` names the messages it may remove. The store re-reads the flags under its lock, so a message that is no longer `\Deleted` stays. |
| 6.4.7 `COPY` | All or nothing: the copies made before a failure are removed again (best effort, since the store has no batch); if one cannot be removed the answer is `NO [SERVERBUG]` and says how many are left. `TRYCREATE`, `COPYUID`. |
| 6.4.8 `MOVE` | May stop part way: what moved is told (`COPYUID` before the `EXPUNGE`s), and the command ends `NO`. A move into the selected folder is a copy at the end and the original removed. |
| 7.1 codes | `ALREADYEXISTS`, `CANNOT`, `INUSE`, `LIMIT`, `NONEXISTENT`, `OVERQUOTA`, `SERVERBUG`, `TRYCREATE`, `UNAVAILABLE`, `APPENDUID`, `COPYUID`, `CLOSED`. RFC 9051 has no `TOOBIG`: an over-size message is `LIMIT`. |
| 7.5.1 `EXPUNGE` | Numbers are those at the moment of each removal; none is sent during `FETCH`, `STORE` or `SEARCH`. |
| 6.4.5 `FETCH`, 6.4.6 `STORE` (read; neither says what to answer for a message another session removed) | The session's view may be old, so every call of the store that names a message names the selected folder too (`open_in`, `update_flags_in`, `update_flags_many_in`, `copy_to_from`, `move_to_from`); the store answers `NoSuchMessage` under its lock for one that is elsewhere. A message that is gone is left out, the others are done, and the command ends `NO [EXPUNGEISSUED]` (RFC 2180 sections 4.1.2 and 4.2.3), `OK [EXPUNGEISSUED]` for a `SEARCH` and for a silent `STORE` that changed something (RFC 5530 section 3 gives the code an `OK` after a `SEARCH`; RFC 2180 section 4.2.1). `EXPUNGE` is sent first for `UID FETCH`, `UID STORE`, `UID SEARCH`, `COPY` and `MOVE` and their `UID` forms, never for `FETCH`, `STORE` and `SEARCH`, which leave the message in the session's view until the next `NOOP`. `FETCH` of items the session holds (`FLAGS`, `UID`, `RFC822.SIZE`) reads nothing and so answers from the view, as the ghosted messages of RFC 2180 section 4.1.1. |
| 6.4.7 `COPY`, 6.4.8 `MOVE`, with a message gone | When nothing could be copied or moved the answer is `NO [EXPUNGEISSUED]` after the `EXPUNGE`s (RFC 2180 section 4.4.1); when some was, the answer is `OK` with `COPYUID` for those, after the `EXPUNGE`s (section 4.4.2; RFC 9051 section 6.4.8 paragraph 13). A folder that is gone is `BYE`; a destination that is gone is `TRYCREATE`. |

RFC 4315 (`APPENDUID`, `COPYUID`, `UID EXPUNGE`), RFC 6851 (`MOVE`) and RFC 7888 (`LITERAL-`, advertised only when
the bound on a message is at least 4096 octets) are as in the spine. Not offered: `LITERAL+`, `BINARY`, `CHILDREN`,
`LIST-EXTENDED`, `LIST-STATUS`, `MULTIAPPEND`, `APPENDLIMIT`.

## Deliberately out of scope

| RFC | Title | Why |
|---|---|---|
| 5092 | IMAP URL scheme (4 verified errata) | A URL parser for referencing messages, not part of the session protocol. A consumer that needs `imap:` URLs can have it later. |
| 9208 | QUOTA | No consumer. |
| 4314 | ACL | No consumer. |
| 5256 | SORT and THREAD | No consumer; the client can sort what it fetches. |
| 5464 | METADATA | No consumer. |
| 5465 | NOTIFY | No consumer; `IDLE` covers the selected mailbox. |
| 3502 | MULTIAPPEND | An optimisation of `APPEND`; after M2 if wanted. |
| 4469 | CATENATE | No consumer. |
| 7889 | APPENDLIMIT | Look at it with `APPEND`. |
| 8474 | Object identifiers | Recommended by 9051 appendix F; revisit with client caching. |
| 9394 | PARTIAL | Paging; revisit with large mailboxes. |
| 6186 | SRV records for email | Service discovery belongs to the I/O layer. |

Their status was checked with `rfc_info`; none of their text was read.
