# Sources

Read 2026-12-12. No specification text is held in this repository.

## RFCs

[rfc-map.md](rfc-map.md), read through the `primarysource` tools.

## Internet-Drafts

None used.

## IANA

The IMAP capability, response code and LIST option registries were not read. Read them before adding a row that
depends on a registered name.

## Implementations

No other implementation's source was read, and nothing has been run against a real server. The tolerances of the
response reader (runs of spaces, a trailing space, a bare `+`, a missing SP after a response code, 8-bit atoms) are
allowances for behaviour that is not measured here; confirm them against captured transcripts when there are any.

## Test data

The exchanges in the tests are short excerpts or adaptations of the examples in RFC 9051 and RFC 3501, with their
published example credentials. The rest are made up.
