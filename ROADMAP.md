# imapkit roadmap

The obligation matrix. A row is `[ok]` only when its test exists and runs; an `[open]` row has an ignored stub
in `crates/imapkit/tests/roadmap_stubs.rs`. `roadmap_rows.rs` checks the two against each other. Recorded
2026-12-12; M3 and M4 built 2026-12-13.

| Milestone | Content | Rows ok | Rows open |
|---|---|---|---|
| M1 | Wire grammar and client session | 54 | 0 |
| M2 | Everyday mail against rev1 and rev2 servers | 16 | 0 |
| M3 | Extensions | 10 | 0 |
| M4 | Server side | 6 | 0 |

## Order across the mail family

The first use case is hosting an SMTP server (the owner, 2026-12-12). Further rows here start after the `smtpkit` server
path is in place; the first milestone was built alongside it.

## M1: Wire grammar and client session

Frame, parse and write the protocol; drive a session from greeting to SELECT and LOGOUT.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `imap.frame.literal`: A command or response with literals is framed as one unit however the octets are split. | RFC 9051 §2.2 | `crates/imapkit/tests/frame.rs::literals_survive_any_split` |
| [ok] | `imap.frame.continue`: A synchronizing literal in a command asks for a continuation before its octets are read. | RFC 9051 §7.6 | `crates/imapkit/tests/frame.rs::synchronizing_literals_ask_for_a_continuation` |
| [ok] | `imap.frame.nonsync`: A non-synchronizing literal in a command is read without a continuation. | RFC 7888 §3 | `crates/imapkit/tests/frame.rs::non_synchronizing_literals_do_not_wait` |
| [ok] | `imap.frame.server-nonsync`: A non-synchronizing literal from a server is refused. | RFC 9051 §4.3 | `crates/imapkit/tests/frame.rs::a_server_must_not_send_non_synchronizing_literals` |
| [ok] | `imap.frame.status-text`: Status text that ends like a literal marker does not consume what follows. | RFC 9051 §9 | `crates/imapkit/tests/frame.rs::status_text_ending_in_a_brace_is_not_a_literal` |
| [ok] | `imap.frame.nul`: NUL is refused in lines and in command literals other than literal8. | RFC 9051 §9 | `crates/imapkit/tests/frame.rs::binary_literals_may_hold_nul_and_others_in_commands_may_not` |
| [ok] | `imap.frame.bare-newline`: A bare CR or LF in a line ends the stream with an error that stays. | RFC 9051 §2.2 | `crates/imapkit/tests/frame.rs::bare_cr_and_lf_are_refused_and_the_error_stays` |
| [ok] | `imap.frame.limits`: Line, literal and whole-response sizes are limited, and an oversized literal is refused on announcement. | RFC 7888 §4 | `crates/imapkit/tests/frame.rs::line_literal_and_total_limits` |
| [ok] | `imap.frame.no-prealloc`: An announced literal length allocates nothing until octets arrive. | RFC 9051 §4.3 | `crates/imapkit/tests/hostile.rs::an_announced_literal_is_not_allocated_up_front` |
| [ok] | `imap.tree.limits`: List nesting and the number of values are limited, without recursion in the reader. | RFC 9051 §4.4 | `crates/imapkit/tests/response.rs::nesting_and_value_counts_are_bounded` |
| [ok] | `imap.tree.malformed`: Responses outside the grammar are refused. | RFC 9051 §9 | `crates/imapkit/tests/response.rs::malformed_responses_are_refused` |
| [ok] | `imap.tree.sections`: `[` opens a section only in a `FETCH` item, so a mailbox may be named `body[`. | RFC 9051 §9 | `crates/imapkit/tests/response.rs::a_name_that_looks_like_a_section_is_an_ordinary_atom` |
| [ok] | `imap.hostile.garbage`: No input makes a framer, a parser or the client panic. | RFC 9051 §9 | `crates/imapkit/tests/hostile.rs::garbage_never_panics` |
| [ok] | `imap.response.status`: OK, NO, BAD and BYE are read with their response codes, UID sets included. | RFC 9051 §7.1 | `crates/imapkit/tests/response.rs::status_responses_and_codes` |
| [ok] | `imap.response.lenient`: Empty status text is accepted and a malformed known code is not believed. | RFC 9051 §7.1 | `crates/imapkit/tests/response.rs::status_text_may_be_empty_and_a_broken_code_is_not_believed` |
| [ok] | `imap.response.mailbox-size`: CAPABILITY, FLAGS, EXISTS, EXPUNGE and the rev1 RECENT are typed. | RFC 9051 §7.4 | `crates/imapkit/tests/response.rs::capability_flags_and_counts` |
| [ok] | `imap.response.list`: LIST and LSUB give attributes, delimiter, name and unread extended data; NIL as a name is a name. | RFC 9051 §7.3.1 | `crates/imapkit/tests/response.rs::list_responses` |
| [ok] | `imap.response.search`: ESEARCH and the rev1 SEARCH are typed, with the MODSEQ suffix. | RFC 9051 §7.3.4 | `crates/imapkit/tests/response.rs::search_and_esearch` |
| [ok] | `imap.response.esearch-all`: `ESEARCH` `ALL` is read only as a `sequence-set`, never as a string. | RFC 9051 §9 | `crates/imapkit/tests/response.rs::esearch_all_is_a_sequence_set_and_never_a_string` |
| [ok] | `imap.response.fetch`: FETCH is read as named values, the section being part of the name. | RFC 9051 §7.5.2 | `crates/imapkit/tests/response.rs::fetch_is_a_tree` |
| [ok] | `imap.response.abutting`: Adjacent lists without a space are read, as in addresses and multipart bodies. | RFC 9051 §9 | `crates/imapkit/tests/response.rs::envelope_and_bodystructure_lists_may_abut` |
| [ok] | `imap.response.unknown`: Unknown untagged data is kept as a tree, and a continuation request is read. | RFC 9051 §7.6 | `crates/imapkit/tests/response.rs::unknown_data_is_kept_and_continuations_are_read` |
| [ok] | `imap.command.strings`: A string argument is written as an atom or a quoted string with escapes. | RFC 9051 §4.3 | `crates/imapkit/tests/command.rs::strings_take_the_shortest_safe_form` |
| [ok] | `imap.command.literal`: A value that cannot be quoted or is long is written as a literal. | RFC 7162 §4 | `crates/imapkit/tests/command.rs::eight_bit_and_long_values_become_literals` |
| [ok] | `imap.command.nonsync`: Non-synchronizing literals are written only as far as the server allows. | RFC 7888 §5 | `crates/imapkit/tests/command.rs::non_synchronizing_literals_follow_the_server` |
| [ok] | `imap.command.injection`: CR, LF and NUL in an argument, and bad atoms and tags, are refused before anything is written. | RFC 9051 §9 | `crates/imapkit/tests/command.rs::injection_is_refused_before_anything_is_written` |
| [ok] | `imap.command.lists`: Parenthesized lists and sequence sets are written, and unbalanced lists refused. | RFC 9051 §4.4 | `crates/imapkit/tests/command.rs::lists_and_sequence_sets` |
| [ok] | `imap.command.roundtrip`: Written strings are read back as the same octets. | RFC 9051 §4.3 | `crates/imapkit/tests/command.rs::what_is_written_reads_back_as_the_same_values` |
| [ok] | `imap.command.strict`: A server's command reader holds spacing and atoms to the grammar. | RFC 9051 §2.2.2 | `crates/imapkit/tests/command.rs::a_server_holds_commands_to_the_grammar` |
| [ok] | `imap.secret.debug`: No Debug output shows a credential. | RFC 9051 §11.7 | `crates/imapkit/tests/frame.rs::frame_debug_shows_no_content` |
| [ok] | `imap.secret.arguments`: No `Debug` output of a command line or of a value shows an argument. | RFC 9051 §11.7 | `crates/imapkit/tests/command.rs::printing_the_arguments_of_a_command_line_shows_no_secret` |
| [ok] | `imap.client.session`: A client goes from greeting through CAPABILITY, LOGIN and SELECT to LOGOUT on an RFC transcript. | RFC 3501 §8 | `crates/imapkit/tests/client.rs::login_select_logout_as_in_rfc_3501_section_8` |
| [ok] | `imap.client.incremental`: A session fed one octet at a time reports the same events, literal included. | RFC 9051 §8 | `crates/imapkit/tests/client.rs::a_transcript_fed_one_octet_at_a_time` |
| [ok] | `imap.client.greeting`: The first response must be an OK, PREAUTH or BYE greeting. | RFC 9051 §7.1 | `crates/imapkit/tests/client.rs::greetings` |
| [ok] | `imap.client.tags`: A completion whose tag matches no command in progress ends the session. | RFC 9051 §2.2.2 | `crates/imapkit/tests/client.rs::completions_must_match_the_tag` |
| [ok] | `imap.client.bye`: No completion after BYE brings the session back. | RFC 9051 §7.1.5 | `crates/imapkit/tests/client.rs::a_completion_after_bye_does_not_revive_the_session` |
| [ok] | `imap.client.literal-wait`: The client sends a synchronizing literal only after the continuation request. | RFC 9051 §4.3 | `crates/imapkit/tests/client.rs::a_synchronizing_literal_waits_for_the_server` |
| [ok] | `imap.client.literal-refused`: A literal the server rejects before the continuation is never sent. | RFC 9051 §2.2.1 | `crates/imapkit/tests/client.rs::a_refused_literal_is_never_sent` |
| [ok] | `imap.client.sent-whole`: An `OK` for a command that was not sent whole ends the session. | RFC 9051 §2.2.1 | `crates/imapkit/tests/client.rs::an_ok_before_the_command_is_sent_whole_is_refused` |
| [ok] | `imap.client.literal-nonsync`: The client skips the wait only for LITERAL+, LITERAL- or a rev2-only server. | RFC 9051 §4.3 | `crates/imapkit/tests/client.rs::literal_minus_and_rev2_skip_the_wait` |
| [ok] | `imap.tls.starttls`: After STARTTLS the client discards capabilities and asks again. | RFC 9051 §6.2.1 | `crates/imapkit/tests/client.rs::starttls_discards_what_clear_text_said` |
| [ok] | `imap.tls.injection`: Clear text that follows the accepting reply ends the session. | RFC 9051 §6.2.1 | `crates/imapkit/tests/client.rs::clear_text_after_starttls_ends_the_session` |
| [ok] | `imap.tls.starttls-state`: STARTTLS is sent only in clear text before authentication to a server that advertises it. | RFC 9051 §6.2.1 | `crates/imapkit/tests/client.rs::starttls_needs_clear_text_and_the_capability` |
| [ok] | `imap.tls.preauth`: PREAUTH on an unprotected connection is refused unless the caller allows clear text. | RFC 9051 §7.1.4 | `crates/imapkit/tests/client.rs::preauth_in_clear_text_is_refused` |
| [ok] | `imap.auth.login`: LOGIN is not sent against LOGINDISABLED, and a value with CRLF sends nothing. | RFC 9051 §6.2.3 | `crates/imapkit/tests/client.rs::login_disabled_and_injection_send_nothing` |
| [ok] | `imap.auth.initial`: AUTHENTICATE carries the initial response when the server has SASL-IR or is rev2. | RFC 9051 §6.2.2 | `crates/imapkit/tests/client.rs::authenticate_with_an_initial_response` |
| [ok] | `imap.auth.initial-held`: Without SASL-IR the initial response answers the server's empty challenge. | RFC 4959 §3 | `crates/imapkit/tests/client.rs::authenticate_without_sasl_ir_waits_for_the_challenge` |
| [ok] | `imap.auth.exchange`: Challenges are handed to the caller, answers must be base64, and an exchange can be cancelled. | RFC 9051 §6.2.2 | `crates/imapkit/tests/client.rs::authenticate_challenges_and_cancel` |
| [ok] | `imap.auth.refusals`: PLAIN and LOGIN are not sent in clear text, and bad initial responses send nothing. | RFC 9051 §6.2.2 | `crates/imapkit/tests/client.rs::authenticate_refuses_plaintext_mechanisms_and_bad_input` |
| [ok] | `imap.auth.capabilities`: Capabilities after authentication are those the server sends then, or unknown. | RFC 9051 §7.2.2 | `crates/imapkit/tests/client.rs::capabilities_after_login_come_from_the_server` |
| [ok] | `imap.select.state`: SELECT tracks the mailbox across CLOSED and EXPUNGE, and a failed SELECT leaves none selected. | RFC 9051 §6.3.2 | `crates/imapkit/tests/client.rs::select_again_and_failing_select` |
| [ok] | `imap.select.names`: A non-ASCII name is sent only to a rev2-only server, and SELECT only after authentication. | RFC 9051 §5.1 | `crates/imapkit/tests/client.rs::select_names_follow_the_revision` |
| [ok] | `imap.client.screen`: Data and codes that the state does not allow are ignored. | RFC 9051 §11.3 | `crates/imapkit/tests/client.rs::unsolicited_data_out_of_state_is_ignored` |
| [ok] | `imap.client.dead`: A wire error ends the session for every later call. | RFC 9051 §2.2 | `crates/imapkit/tests/client.rs::a_wire_error_ends_the_session` |

## M2: Everyday mail against rev1 and rev2 servers

Mailbox names, the remaining base commands, typed message attributes and SASL.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `imap.name.utf7`: Mailbox names are converted to and from modified UTF-7, refusing superfluous shifts and encoded ASCII. | RFC 9051 §A.1 | `crates/imapkit/tests/name.rs::modified_utf7_is_converted_both_ways_and_only_in_its_canonical_form` |
| [ok] | `imap.enable.rev2`: The client sends ENABLE IMAP4rev2 when both revisions are advertised and then uses UTF-8 names. | RFC 9051 §6.3.1 | `crates/imapkit/tests/client.rs::enable_rev2_is_sent_to_a_server_of_both_revisions_and_names_become_utf8` |
| [ok] | `imap.auth.sasl`: Mechanisms of mxkit-sasl drive AUTHENTICATE, the success data included. | RFC 9051 §6.2.2 | `crates/imapkit/tests/client.rs::sasl_mechanisms_drive_authenticate_and_check_the_success_data` |
| [ok] | `imap.auth.sasl-layer`: A mechanism that negotiates a security layer is refused. | RFC 9051 §6.2.2 | `crates/imapkit/tests/client.rs::a_mechanism_with_a_security_layer_is_refused` |
| [ok] | `imap.client.pipeline`: Several commands are in flight, and the ambiguous combinations are refused. | RFC 9051 §5.5 | `crates/imapkit/tests/client.rs::several_commands_are_in_flight_and_ambiguous_ones_are_refused` |
| [ok] | `imap.command.list`: The client sends LIST with a reference and a pattern and collects the responses. | RFC 9051 §6.3.9 | `crates/imapkit/tests/client.rs::list_is_sent_and_its_responses_collected` |
| [ok] | `imap.command.status`: The client sends STATUS and types its answer. | RFC 9051 §6.3.11 | `crates/imapkit/tests/client.rs::status_is_sent_and_its_answer_typed` |
| [ok] | `imap.command.fetch`: The client writes FETCH and UID FETCH with sections and partial ranges. | RFC 9051 §6.4.5 | `crates/imapkit/tests/client.rs::fetch_is_written_with_sections_and_partial_ranges` |
| [ok] | `imap.command.uid`: The client writes the UID forms of the message commands. | RFC 9051 §6.4.9 | `crates/imapkit/tests/client.rs::the_uid_forms_of_the_message_commands_are_written` |
| [ok] | `imap.command.search`: The client writes SEARCH keys with a charset. | RFC 9051 §6.4.4 | `crates/imapkit/tests/client.rs::search_is_written_with_its_charset_and_its_matches_collected` |
| [ok] | `imap.command.close`: CLOSE, UNSELECT, EXAMINE and EXPUNGE move the session state as the RFC says. | RFC 9051 §6.4.1 | `crates/imapkit/tests/client.rs::close_unselect_examine_and_expunge_move_the_state` |
| [ok] | `imap.command.append`: APPEND streams a message as a literal and reads APPENDUID. | RFC 9051 §6.3.12 | `crates/imapkit/tests/client.rs::append_streams_the_message_and_reads_appenduid` |
| [ok] | `imap.response.envelope`: ENVELOPE and address lists are typed, groups included. | RFC 9051 §7.5.2 | `crates/imapkit/tests/message.rs::envelopes_and_address_groups_are_typed` |
| [ok] | `imap.response.bodystructure`: BODY and BODYSTRUCTURE are typed, tolerating unknown extension data. | RFC 9051 §7.5.2 | `crates/imapkit/tests/message.rs::body_structures_are_typed_and_unknown_extension_data_is_kept` |
| [ok] | `imap.response.binary`: BINARY, BINARY.SIZE and literal8 results are typed. | RFC 9051 §7.5.2 | `crates/imapkit/tests/message.rs::binary_sections_sizes_and_literal8_are_typed` |
| [ok] | `imap.frame.stream`: A large literal is delivered in pieces without holding it whole. | RFC 9051 §4.3 | `crates/imapkit/tests/frame.rs::a_large_body_is_delivered_in_pieces_without_holding_it` |

## M3: Extensions

What servers commonly advertise beyond the base protocol.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `imap.ext.idle`: IDLE delivers updates until DONE, and the caller is told to renew it. | RFC 9051 §6.3.13 | `crates/imapkit/tests/client.rs::idle_delivers_updates_until_done_and_says_when_to_renew` |
| [ok] | `imap.ext.namespace`: NAMESPACE is sent and its three lists typed. | RFC 2342 §5 | `crates/imapkit/tests/client.rs::namespace_is_sent_and_its_three_lists_typed` |
| [ok] | `imap.ext.uidplus`: UID EXPUNGE is sent only when UIDPLUS or rev2 is advertised. | RFC 4315 §3 | `crates/imapkit/tests/client.rs::uid_expunge_needs_uidplus_or_rev2` |
| [ok] | `imap.ext.move`: MOVE is sent when advertised, with its untagged COPYUID and EXPUNGE responses. | RFC 6851 §3 | `crates/imapkit/tests/client.rs::move_is_sent_when_advertised_and_its_responses_are_reported` |
| [ok] | `imap.ext.condstore`: CONDSTORE reports HIGHESTMODSEQ and MODSEQ and writes UNCHANGEDSINCE and CHANGEDSINCE. | RFC 7162 §3.1 | `crates/imapkit/tests/client.rs::condstore_reports_mod_sequences_and_writes_its_modifiers` |
| [ok] | `imap.ext.qresync`: QRESYNC resynchronizes with VANISHED after ENABLE. | RFC 7162 §3.2 | `crates/imapkit/tests/client.rs::qresync_resynchronizes_with_vanished_after_enable` |
| [ok] | `imap.ext.id`: ID sends and reads field lists within the limits of the RFC. | RFC 2971 §3 | `crates/imapkit/tests/client.rs::id_sends_and_reads_field_lists_within_the_limits` |
| [ok] | `imap.ext.list-extended`: Extended LIST selection and return options are written only when advertised. | RFC 5258 §3 | `crates/imapkit/tests/client.rs::extended_list_options_are_written_only_when_advertised` |
| [ok] | `imap.ext.special-use`: Special-use attributes are recognised on LIST. | RFC 6154 §2 | `crates/imapkit/tests/client.rs::special_use_attributes_are_recognised_on_list` |
| [ok] | `imap.ext.compress`: After COMPRESS succeeds the driver is told to compress, and no command crosses the switch. | RFC 4978 §3 | `crates/imapkit/tests/client.rs::after_compress_the_driver_compresses_and_no_command_crosses` |

## M4: Server side

The same grammar from the other end.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `imap.server.write`: Typed responses are written with CR and LF refused in every text. | RFC 9051 §7.1 | `crates/imapkit/tests/response.rs::nothing_is_written_that_would_end_a_line_or_read_back_as_something_else` |
| [ok] | `imap.server.session`: A server state machine accepts each command only in its states. | RFC 9051 §6.1 | `crates/imapkit/tests/server.rs::each_command_is_accepted_only_in_its_states` |
| [ok] | `imap.server.starttls`: A server discards or fails on data pipelined behind STARTTLS. | RFC 9051 §6.2.1 | `crates/imapkit/tests/server.rs::what_is_piped_behind_starttls_is_thrown_away` |
| [ok] | `imap.server.literal-reject`: An oversized synchronizing literal is answered with BAD and the session continues. | RFC 7888 §4 | `crates/imapkit/tests/server.rs::an_oversized_synchronizing_literal_is_answered_bad_and_the_session_continues` |
| [ok] | `imap.server.capabilities`: A server does not announce `LITERAL+` or `COMPRESS=DEFLATE` when it cannot honour them. | RFC 7888 §5 | `crates/imapkit/tests/server.rs::what_the_server_cannot_honour_is_not_announced` |
| [ok] | `imap.server.rev1-names`: A server announces `IDLE` and `ENABLE`, which a rev1 client looks for. | RFC 2177 §3 | `crates/imapkit/tests/server.rs::idle_and_enable_are_announced_without_being_asked_for` |

## Open owner decisions

- **D1. `IMAP4rev1` support.** A client that only spoke rev2 would fail against servers that advertise only rev1.
  Recommendation: keep both in the client for good, and write a future server as rev2 that also advertises rev1.
- **D2. `LOGIN` and `PLAIN` in clear text.** Refused unless `allow_cleartext` is called, which also admits a
  `PREAUTH` greeting. Recommendation: keep one explicit switch; do not add a per-command override.
- **D3. Response size defaults.** 1 MiB lines, 32 MiB literals, 64 MiB per response. A client that downloads
  large messages whole needs more. Recommendation: keep the defaults and do `imap.frame.stream` in M2 so that
  large bodies are fetched in pieces rather than raising them.
- **D4. Server scope.** Recommendation: leave M4 until something in the portfolio needs an IMAP server. M4 was
  nevertheless built on 2026-12-13, as that day's assignment asked; it is the protocol end only.
