# imapkit roadmap

The obligation matrix. A row is `[ok]` only when its test exists and runs; an `[open]` row has an ignored stub
in `crates/imapkit/tests/roadmap_stubs.rs`. `roadmap_rows.rs` checks the two against each other. Recorded
2026-12-12; M3 and M4 built 2026-12-13; M5 built 2026-12-14.

| Milestone | Content | Rows ok | Rows open |
|---|---|---|---|
| M1 | Wire grammar and client session | 54 | 0 |
| M2 | Everyday mail against rev1 and rev2 servers | 16 | 0 |
| M3 | Extensions | 10 | 0 |
| M4 | Server side | 6 | 0 |
| M5 | A server host: `imapkit-server` | 116 | 0 |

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

## M5: A server host

`crates/imapkit-server` runs the M4 state machine over sockets, with accounts from `mxkit_host::Identity` and mail
from `mxkit_host::MailStore` (the store smtpkit delivers into). Every folder of the account, in a flat namespace.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `imap.host.tls-first`: The server announces no password mechanism and refuses LOGIN and AUTHENTICATE until TLS is in place. | RFC 8314 §3.2 | `crates/imapkit-server/tests/server.rs::a_clear_connection_offers_starttls_and_no_password_until_tls` |
| [ok] | `imap.host.starttls-pipeline`: Commands pipelined behind STARTTLS are not run. | RFC 9051 §6.2.1 | `crates/imapkit-server/tests/server.rs::what_is_piped_behind_starttls_is_never_run` |
| [ok] | `imap.host.cleartext-switch`: A password in clear text is accepted only with the setting on, and the setting needs loopback listeners. | RFC 8314 §3.2 | `crates/imapkit-server/tests/server.rs::a_password_in_clear_needs_the_setting_and_a_loopback_peer` |
| [ok] | `imap.host.auth`: LOGIN and AUTHENTICATE PLAIN (with and without an initial response) check the users file; another authorization identity is refused. | RFC 9051 §6.2.2 | `crates/imapkit-server/tests/server.rs::signing_in_with_login_and_authenticate_plain` |
| [ok] | `imap.host.auth-limit`: Failed sign-ins per connection are bounded, then the connection is closed. | RFC 9051 §11.5 | `crates/imapkit-server/tests/server.rs::failed_sign_ins_end_the_connection` |
| [ok] | `imap.host.select-fetch-expunge`: Mail delivered into the store is selected, fetched, flagged and expunged, and the file goes only at EXPUNGE or CLOSE. | RFC 9051 §6.4.3 | `crates/imapkit-server/tests/server.rs::delivered_mail_is_read_flagged_and_expunged` |
| [ok] | `imap.host.examine`: An examined mailbox refuses STORE and EXPUNGE and CLOSE removes nothing. | RFC 9051 §6.3.3 | `crates/imapkit-server/tests/server.rs::an_examined_mailbox_cannot_be_changed` |
| [ok] | `imap.host.uids`: UIDs and UIDVALIDITY last across a restart and a removed message's UID is not reused. | RFC 9051 §2.3.1.1 | `crates/imapkit-server/tests/server.rs::uids_and_their_validity_last_across_restarts` |
| [ok] | `imap.host.folders`: CREATE, LIST, LSUB, STATUS, SELECT, EXAMINE and DELETE work over every folder of the account; the namespace is flat (delimiter NIL), INBOX is neither created nor deleted, a folder with messages is not deleted, and a folder made again has a new UIDVALIDITY. | RFC 9051 §6.3.4, §6.3.5, §6.3.9 | `crates/imapkit-server/tests/folders.rs::folders_are_made_listed_selected_and_removed` |
| [ok] | `imap.host.names`: Names are checked: empty, over 255 octets, a control or bidi character, malformed modified UTF-7, and a CR in a literal are refused (BAD or NO [CANNOT]); UTF-7 and UTF-8 (after ENABLE IMAP4rev2) name the same folder. | RFC 9051 §5.1, Appendix A | `crates/imapkit-server/tests/folders.rs::mailbox_names_are_checked` |
| [ok] | `imap.host.rename`: RENAME keeps messages, UIDs and UIDVALIDITY, does not touch a folder whose name begins with the old name and a slash, refuses INBOX, an existing target and a folder selected here. | RFC 9051 §6.3.6 | `crates/imapkit-server/tests/folders.rs::a_folder_is_renamed_with_its_messages_uids_and_validity` |
| [ok] | `imap.host.rename-unsupported`: A store that cannot rename, or fails, is answered NO [CANNOT] or NO [UNAVAILABLE] with none of its text. | RFC 9051 §7.1 | `crates/imapkit-server/tests/folders.rs::a_store_that_cannot_rename_is_a_refusal_not_a_failure` |
| [ok] | `imap.host.subscribe`: Every folder stays subscribed: SUBSCRIBE of a folder is OK, of none is NO [NONEXISTENT], UNSUBSCRIBE of a folder is NO [CANNOT], and LSUB lists all. | RFC 9051 §6.3.7, §6.3.8 | `crates/imapkit-server/tests/folders.rs::every_folder_is_subscribed_and_none_can_be_unsubscribed` |
| [ok] | `imap.host.folder-gone`: A session whose selected folder another session deleted, renamed or made again is told BYE at its next look and closed. | RFC 9051 §7.1.5 | `crates/imapkit-server/tests/folders.rs::a_session_that_has_a_folder_selected_is_told_when_it_goes` |
| [ok] | `imap.host.folder-notices`: What another session moves out of or into a folder is told at the next NOOP, and a new folder is listed at once. | RFC 9051 §7.5.1 | `crates/imapkit-server/tests/folders.rs::another_session_sees_what_one_does_to_a_folder_at_its_next_command` |
| [ok] | `imap.host.append`: APPEND stores the message with its flags, takes a valid date, answers APPENDUID with the UIDVALIDITY and UID, and ignores keywords and \Recent as STORE does. | RFC 9051 §6.3.12; RFC 4315 §3 | `crates/imapkit-server/tests/append.rs::a_message_is_appended_with_its_flags_and_the_uid_is_answered` |
| [ok] | `imap.host.append-selected`: APPEND into the selected folder announces EXISTS before the tagged OK. | RFC 9051 §6.3.12 | `crates/imapkit-server/tests/append.rs::an_appended_message_to_the_selected_folder_is_announced_before_the_answer` |
| [ok] | `imap.host.append-literal`: LITERAL- is announced and LITERAL+ is not; a literal sent at once is taken up to 4096 octets, and a message over the bound is refused before its octets are read, with nothing stored. | RFC 7888 §3, §4 | `crates/imapkit-server/tests/append.rs::a_literal_that_is_not_waited_for_is_taken_and_one_that_is_too_large_is_refused` |
| [ok] | `imap.host.append-bound`: The bound on an APPEND is the smaller of max-append and max-message. | RFC 9051 §6.3.12 | `crates/imapkit-server/tests/append.rs::the_bound_on_an_append_is_the_smaller_of_the_two_settings` |
| [ok] | `imap.host.append-refused`: APPEND refuses a missing folder with TRYCREATE, a bad name, a bad date, a flag list after the date, an empty message, a binary literal and a NUL in the message, and stores nothing. | RFC 9051 §6.3.12 | `crates/imapkit-server/tests/append.rs::append_is_refused_for_what_cannot_be_stored` |
| [ok] | `imap.host.append-errors`: The errors of the store are answered LIMIT, OVERQUOTA, CANNOT, TRYCREATE and UNAVAILABLE, and the session goes on. | RFC 9051 §7.1 | `crates/imapkit-server/tests/append.rs::what_the_store_refuses_is_said_with_the_code_that_fits` |
| [ok] | `imap.host.copy`: COPY and UID COPY leave the original, keep the flags and answer COPYUID; EXAMINE allows a copy. | RFC 9051 §6.4.7; RFC 4315 §3 | `crates/imapkit-server/tests/transfer.rs::copy_leaves_the_original_and_answers_the_uids` |
| [ok] | `imap.host.copy-refused`: COPY to a folder that is not there is NO [TRYCREATE] whatever the set, a bad name is NO [CANNOT] or BAD, and COPY with nothing selected is BAD. | RFC 9051 §6.4.7 | `crates/imapkit-server/tests/transfer.rs::copy_to_a_folder_that_is_not_there_or_not_a_name_is_refused` |
| [ok] | `imap.host.copy-selected`: COPY into the selected folder announces EXISTS before COPYUID. | RFC 9051 §6.4.7 | `crates/imapkit-server/tests/transfer.rs::copy_to_the_selected_folder_announces_the_new_messages` |
| [ok] | `imap.host.copy-rollback`: A COPY that fails part way removes the copies already made (best effort) and answers the error. | RFC 9051 §6.4.7 | `crates/imapkit-server/tests/transfer.rs::a_copy_that_fails_part_way_leaves_nothing_behind` |
| [ok] | `imap.host.copy-rollback-failed`: A COPY whose copies cannot all be removed says NO [SERVERBUG] and how many are left, without the store's text. | RFC 9051 §7.1 | `crates/imapkit-server/tests/transfer.rs::a_copy_that_cannot_be_undone_says_how_many_copies_are_left` |
| [ok] | `imap.host.copy-stop`: A stop during COPY removes the copies made. | AGENTS.md invariant 4 | `crates/imapkit-server/tests/transfer.rs::a_stop_during_a_copy_removes_the_copies_made` |
| [ok] | `imap.host.move`: MOVE and UID MOVE move messages with their flags, answer an untagged OK [COPYUID] before the EXPUNGE responses, and are refused for a read-only selection or a missing folder. | RFC 9051 §6.4.8; RFC 6851 §3 | `crates/imapkit-server/tests/transfer.rs::move_moves_and_answers_copyuid_before_the_expunges` |
| [ok] | `imap.host.move-same`: MOVE into the selected folder is a copy at the end and the original gone, with COPYUID and the new count. | RFC 9051 §6.4.8 | `crates/imapkit-server/tests/transfer.rs::a_move_into_the_selected_folder_is_a_copy_at_the_end_and_the_original_gone` |
| [ok] | `imap.host.move-partial`: A MOVE that fails part way reports what moved (COPYUID, EXPUNGE) and ends NO; one that fails first is NO alone. | RFC 9051 §6.4.8 | `crates/imapkit-server/tests/transfer.rs::a_move_that_fails_part_way_says_what_moved_and_ends_no` |
| [ok] | `imap.host.transfer-gone`: A message another session removed meanwhile is neither copied nor moved; the others of the set are, the session is sent the `EXPUNGE`s, and the command is `OK`. | RFC 9051 §6.4.7; RFC 2180 §4.4.2 | `crates/imapkit-server/tests/transfer.rs::a_message_removed_by_another_session_is_not_copied_or_moved` |
| [ok] | `imap.host.stale-sequence`: A session that was not told that another moved message 2 out of its folder, and runs FETCH, STORE and COPY on 2, touches nothing of the message in the other folder; FETCH and STORE fail (`NO [EXPUNGEISSUED]`, no `EXPUNGE`), COPY resynchronizes, and the session then numbers as it was told. | RFC 9051 §7.5.1; RFC 2180 §4; RFC 5530 §3 | `crates/imapkit-server/tests/stale.rs::the_sequence_of_a_session_that_was_not_told_never_touches_the_message_in_archive` |
| [ok] | `imap.host.stale-commands`: Every FETCH, STORE, COPY, MOVE and SEARCH form, with sequence numbers and with UIDs, on a message that has left the folder is `NO [EXPUNGEISSUED]` (`OK` for SEARCH), carries the `EXPUNGE` where the RFC allows it (UID forms, COPY, MOVE) and none where it does not, makes no call of the store that follows an identifier into any folder, and leaves every folder as it was. | RFC 9051 §7.5.1; RFC 2180 §4.1 to §4.4; RFC 5530 §3 | `crates/imapkit-server/tests/stale.rs::each_command_on_a_message_that_has_left_the_folder_fails_or_resynchronizes` |
| [ok] | `imap.host.stale-partial`: A set in which one message has left the folder is done for the others: COPY and MOVE answer `OK [COPYUID]` for those, STORE and FETCH answer for those and end `NO [EXPUNGEISSUED]`, and a silent STORE that did what it could is `OK [EXPUNGEISSUED]`. | RFC 2180 §4.1.2, §4.2.1, §4.2.3, §4.4.2 | `crates/imapkit-server/tests/stale.rs::a_set_with_one_message_gone_is_done_for_the_others` |
| [ok] | `imap.host.stale-race`: A message that leaves the folder between the session's choice of it and the store call (before the copy, at the mark of a MOVE into the selected folder, between the mark and the removal) is not copied, changed, moved or removed, and what the command had made is undone by the identifiers it was given. | RFC 9051 §6.4.7, §6.4.8 | `crates/imapkit-server/tests/stale.rs::a_message_that_leaves_between_the_listing_and_the_store_call_is_not_acted_on` |
| [ok] | `imap.host.copy-rollback-ids`: A COPY that fails after copying removes the copies it made, by their identifiers, and nothing else of the destination or of the message another session moved. | RFC 9051 §6.4.7 | `crates/imapkit-server/tests/stale.rs::a_copy_that_fails_removes_only_the_copies_it_made` |
| [ok] | `imap.host.copy-source-gone`: A COPY whose selected folder goes after some copies were made removes those copies by their identifiers and ends with `* BYE`. | RFC 9051 §6.4.7 | `crates/imapkit-server/tests/stale.rs::a_selected_folder_that_goes_part_way_through_a_copy_leaves_no_copy_behind` |
| [ok] | `imap.host.folder-gone-in-command`: A selected folder that goes during FETCH, STORE, SEARCH, COPY or MOVE is `* BYE` (what moved is told first), and a destination that goes is `NO [TRYCREATE]` with nothing done. | RFC 9051 §7.1 | `crates/imapkit-server/tests/stale.rs::a_folder_that_goes_during_a_command_is_a_bye_and_a_destination_that_goes_is_trycreate` |
| [ok] | `imap.host.scoped-unsupported`: A store without the folder-scoped calls is `NO [CANNOT]` for FETCH, STORE, COPY, MOVE and SEARCH on content, in every form, with no state change and nothing answered before it. | RFC 9051 §7.1 | `crates/imapkit-server/tests/stale.rs::a_store_without_the_scoped_calls_is_refused_and_nothing_changes` |
| [ok] | `imap.host.expunge-numbers`: EXPUNGE numbers each response at the moment of its removal, in any folder, and a read-only selection is refused. | RFC 9051 §7.5.1 | `crates/imapkit-server/tests/transfer.rs::expunge_removes_what_is_deleted_and_numbers_the_responses_as_it_goes` |
| [ok] | `imap.host.uid-expunge`: UID EXPUNGE removes only the messages named that are \Deleted. | RFC 4315 §2.1 | `crates/imapkit-server/tests/transfer.rs::uid_expunge_removes_only_the_uids_named_that_are_deleted` |
| [ok] | `imap.host.uid-expunge-only`: UID EXPUNGE hands the store only the messages it names, in one call. | RFC 4315 §2.1 | `crates/imapkit-server/tests/transfer.rs::uid_expunge_hands_the_store_only_the_messages_it_names` |
| [ok] | `imap.host.close`: CLOSE removes what is \Deleted without a response, UNSELECT removes nothing, and a read-only CLOSE removes nothing. | RFC 9051 §6.4.1, §6.4.2 | `crates/imapkit-server/tests/transfer.rs::close_removes_what_is_deleted_without_a_word_and_unselect_does_not` |
| [ok] | `imap.host.expunge-race-flag`: A message flagged \Deleted after the session looked is not removed by its EXPUNGE. | RFC 9051 §6.4.3 | `crates/imapkit-server/tests/transfer.rs::a_message_flagged_after_the_session_looked_is_not_removed_by_it` |
| [ok] | `imap.host.expunge-race-clear`: A message whose \Deleted another session cleared after the session looked is not removed, and the next NOOP tells the new flags. | RFC 9051 §6.4.3 | `crates/imapkit-server/tests/transfer.rs::expunge_cannot_remove_a_message_whose_flag_was_cleared_after_the_session_looked` |
| [ok] | `imap.host.expunge-unsupported`: A store that cannot expunge is NO [CANNOT], and nothing is removed. | RFC 9051 §7.1 | `crates/imapkit-server/tests/transfer.rs::a_store_that_cannot_expunge_is_a_refusal` |
| [ok] | `imap.host.search`: SEARCH keys over flags, headers, bodies, sizes, dates and sets; ESEARCH after ENABLE IMAP4rev2. | RFC 9051 §6.4.4 | `crates/imapkit-server/tests/server.rs::search_finds_by_flag_header_body_and_date` |
| [ok] | `imap.host.sections`: FETCH sections reach into multiparts and BODYSTRUCTURE describes them. | RFC 9051 §6.4.5 | `crates/imapkit-server/tests/server.rs::sections_reach_into_a_multipart_message` |
| [ok] | `imap.host.client`: The strict sans-I/O client reads the envelope and body structure the server wrote. | RFC 9051 §7.5.2 | `crates/imapkit-server/tests/server.rs::the_imapkit_client_reads_what_the_server_writes` |
| [ok] | `imap.host.notices`: Another session's expunges, arrivals and flag changes are reported at NOOP with the numbers the client holds. | RFC 9051 §7.5.1 | `crates/imapkit-server/tests/server.rs::another_sessions_expunge_is_reported_with_the_right_numbers` |
| [ok] | `imap.host.inuse`: EXPUNGE and CLOSE answer NO [INUSE] while another holder has the maildrop, and nothing is lost. | RFC 9051 §7.1 | `crates/imapkit-server/tests/server.rs::expunge_waits_for_nobody_but_reports_a_held_maildrop` |
| [ok] | `imap.host.idle`: IDLE pushes mail that arrives within the poll interval. | RFC 2177 §3 | `crates/imapkit-server/tests/server.rs::idle_reports_mail_that_arrives` |
| [ok] | `imap.host.unsendable`: A message that cannot be written (NUL in a section) or exceeds max-message is answered with `NIL` for its sections, does not end the range, is not marked seen, and the command ends with NO [CANNOT] or NO [LIMIT]. | RFC 9051 §7.1 | `crates/imapkit-server/tests/server.rs::one_unsendable_message_does_not_end_the_range` |
| [ok] | `imap.host.bad-lines`: A bare newline or an over-long line closes the connection; an unknown command is BAD. | RFC 9051 §2.2 | `crates/imapkit-server/tests/server.rs::a_wrong_line_ends_the_connection` |
| [ok] | `imap.host.timeouts`: A connection that does not sign in is closed at login-timeout and a silent one at idle-timeout. | RFC 9051 §5.4 | `crates/imapkit-server/tests/server.rs::a_client_that_does_not_sign_in_is_closed` |
| [ok] | `imap.host.connections`: Connections per peer are bounded and the refusal is a BYE. | RFC 9051 §7.1.5 | `crates/imapkit-server/tests/server.rs::connections_are_bounded` |
| [ok] | `imap.host.settings`: The settings file is read strictly and listens on loopback by default. | RFC 8314 §3.2 | `crates/imapkit-server/tests/server.rs::the_settings_are_read_strictly_and_listen_on_loopback_by_default` |
| [ok] | `imap.host.sets`: Sequence sets are read within bounds and written back as ranges. | RFC 9051 §9 | `crates/imapkit-server/src/sets.rs::sets_are_read_and_matched` |
| [ok] | `imap.host.failures`: a connection is closed after its failed sign-ins, an account at an address is slowed, and no password is refused for the failures of others. | RFC 9051 §11.5 | `crates/imapkit-server/tests/server.rs::failed_sign_ins_slow_an_account_and_close_a_connection_but_refuse_nobody` |
| [ok] | `imap.host.failure-window`: failures are forgotten after their window and successes are not counted | AGENTS.md invariant 4 | `crates/imapkit-server/src/guard.rs::failures_last_a_window_and_successes_do_not_count` |
| [ok] | `imap.host.peers`: the addresses remembered are bounded | AGENTS.md invariant 4 | `crates/imapkit-server/src/guard.rs::the_peers_remembered_are_bounded` |
| [ok] | `imap.host.failure-isolation`: the failures of one account at an address do not slow another account or address | AGENTS.md invariant 4 | `crates/imapkit-server/src/guard.rs::the_failures_of_one_account_do_not_slow_another_at_the_same_address` |
| [ok] | `imap.host.failure-bound`: no wait passes its bound however many fail, nothing is ever refused, and the right password is looked at and clears the pair | AGENTS.md invariant 4; RFC 9051 §11.7 | `crates/imapkit-server/src/guard.rs::nothing_is_refused_however_many_fail_and_the_right_password_is_looked_at` |
| [ok] | `imap.host.failure-queue`: many attempts at one account from one address queue behind each other, none is turned away, and none waits past the cap | AGENTS.md invariant 4 | `crates/imapkit-server/src/guard.rs::many_at_once_queue_behind_each_other_and_none_waits_past_the_cap` |
| [ok] | `imap.host.failure-address-delay`: an address only delays, and never beyond the cap | AGENTS.md invariant 4 | `crates/imapkit-server/src/guard.rs::an_address_only_delays_and_never_waits_past_the_cap` |
| [ok] | `imap.host.repeat-server`: a repeated wrong password is not slowed, not even behind the queue of that account, and different ones are | AGENTS.md invariant 4 | `crates/imapkit-server/tests/server.rs::a_repeated_wrong_password_does_not_escalate_but_different_ones_do` |
| [ok] | `imap.host.trusted-server`: a trusted client is not slowed, and an untrusted one at the same server is | AGENTS.md invariant 4 | `crates/imapkit-server/tests/server.rs::trusted_networks_are_exempt_from_the_delay` |
| [ok] | `imap.host.trusted-config`: trusted-networks is read strictly, and a bad value is an error that quotes nothing | AGENTS.md invariant 4 | `crates/imapkit-server/tests/server.rs::trusted_networks_are_checked_when_the_settings_are_read` |
| [ok] | `imap.host.accounts-room`: room is made in the full table of pairs a batch at a time, keeping those that failed most | AGENTS.md invariant 4 | `crates/imapkit-server/src/guard.rs::making_room_is_amortised_and_keeps_what_failed_most` |
| [ok] | `imap.host.failure-address`: an address that fails across many accounts is slowed as a whole | AGENTS.md invariant 4 | `crates/imapkit-server/src/guard.rs::an_address_that_fails_across_many_accounts_is_slowed_as_a_whole` |
| [ok] | `imap.host.accounts`: the (address, account) pairs remembered are bounded | AGENTS.md invariant 4 | `crates/imapkit-server/src/guard.rs::the_accounts_remembered_are_bounded` |
| [ok] | `imap.host.failure-cap`: a wait is at most 15 s, or half the login timeout when that is less | NIST SP 800-63B-4 §3.2.2; AGENTS.md invariant 4 | `crates/imapkit-server/src/guard.rs::a_wait_is_the_cap_or_half_the_login_timeout_whichever_is_less` |
| [ok] | `imap.host.failure-repeat`: repeating one wrong password is not a new guess: it waits zero, behind any queue, does not count again and reserves no turn | AGENTS.md invariant 4 | `crates/imapkit-server/src/guard.rs::repeating_one_wrong_password_does_not_escalate` |
| [ok] | `imap.host.failure-different`: different wrong passwords escalate, per account and per address | AGENTS.md invariant 4 | `crates/imapkit-server/src/guard.rs::different_wrong_passwords_escalate` |
| [ok] | `imap.host.failure-recent`: only the last ten wrong passwords of a pair are told from new guesses | AGENTS.md invariant 4 | `crates/imapkit-server/src/guard.rs::only_the_last_ten_wrong_passwords_are_told_from_new_guesses` |
| [ok] | `imap.host.failure-recent-bound`: the passwords remembered of a pair are bounded, and a pair is of fixed size | AGENTS.md invariant 4 | `crates/imapkit-server/src/guard.rs::the_recent_passwords_of_a_pair_are_bounded` |
| [ok] | `imap.host.failure-recent-right`: a repeated password that is right is looked at without a wait, behind any queue, and clears the pair | AGENTS.md invariant 4 | `crates/imapkit-server/src/guard.rs::a_repeated_password_that_is_right_is_looked_at_and_clears_the_pair` |
| [ok] | `imap.host.failure-clear`: the right password after failures clears the pair | AGENTS.md invariant 4 | `crates/imapkit-server/src/guard.rs::the_right_password_after_failures_clears_the_pair` |
| [ok] | `imap.host.failure-unchecked`: an attempt that could not be checked is given back and its password not remembered as wrong | AGENTS.md invariant 4 | `crates/imapkit-server/src/guard.rs::an_attempt_that_could_not_be_checked_is_given_back_and_not_remembered` |
| [ok] | `imap.host.failure-window-forget`: the remembered passwords go with the failures after the window | AGENTS.md invariant 4 | `crates/imapkit-server/src/guard.rs::the_failures_are_forgotten_with_their_passwords_after_the_window` |
| [ok] | `imap.host.failure-secret`: the hashes of passwords and of names are never shown by Debug | AGENTS.md invariant 7 | `crates/imapkit-server/src/guard.rs::the_hashes_of_passwords_are_not_shown` |
| [ok] | `imap.host.trusted`: a trusted network is not delayed and not counted, and its connections stay limited | AGENTS.md invariant 4 | `crates/imapkit-server/src/guard.rs::trusted_networks_are_not_delayed_and_not_counted` |
| [ok] | `imap.host.trusted-parse`: a network holds the addresses of its prefix and family | AGENTS.md invariant 4 | `crates/imapkit-server/src/network.rs::a_network_holds_the_addresses_of_its_prefix_and_of_its_family` |
| [ok] | `imap.host.trusted-parse-bad`: a bad network is an error and is never quoted: prefix 0, bits past the prefix, a sign or space or leading zeros in the prefix, a mapped prefix under 96 | AGENTS.md invariant 4 | `crates/imapkit-server/src/network.rs::a_network_is_read_strictly_and_never_quoted` |
| [ok] | `imap.host.trusted-parse-mapped`: an IPv4-mapped network is the IPv4 network it holds | AGENTS.md invariant 4 | `crates/imapkit-server/src/network.rs::an_ipv4_mapped_network_is_the_ipv4_network_it_holds` |
| [ok] | `imap.host.trusted-parse-list`: a list is separated by commas or white space, is not empty and has at most 64 networks | AGENTS.md invariant 4 | `crates/imapkit-server/src/network.rs::a_list_is_separated_by_commas_or_white_space_and_bounded` |
| [ok] | `imap.host.failure-cap-served`: with many failures the right password is always taken after at most the cap. | RFC 9051 §11.7 | `crates/imapkit-server/tests/server.rs::no_wait_passes_the_cap_and_the_right_password_is_always_taken` |
| [ok] | `imap.host.stalled-login`: a client that reads nothing does not hold its slot past the login timeout. | AGENTS.md invariant 4 | `crates/imapkit-server/tests/server.rs::a_client_that_reads_nothing_does_not_hold_its_slot_past_the_login_timeout` |
| [ok] | `imap.host.stop-write`: a stop is noticed within a few milliseconds by a write to a client that reads nothing. | AGENTS.md invariant 4 | `crates/imapkit-server/src/session.rs::a_stop_is_noticed_while_a_client_reads_nothing` |
| [ok] | `imap.host.stop-write-server`: stopping the server ends a connection blocked writing to a client that reads nothing, long before its idle time. | AGENTS.md invariant 4 | `crates/imapkit-server/tests/server.rs::a_stop_ends_a_connection_that_is_writing_to_a_client_that_reads_nothing` |
| [ok] | `imap.host.write-deadline`: the deadline ends a write to a client that reads nothing. | AGENTS.md invariant 4 | `crates/imapkit-server/src/session.rs::the_deadline_ends_a_write_to_a_client_that_reads_nothing` |
| [ok] | `imap.host.stalled-idle`: a signed-in client that reads nothing does not hold its slot past the idle timeout. | AGENTS.md invariant 4 | `crates/imapkit-server/tests/server.rs::a_signed_in_client_that_reads_nothing_does_not_hold_its_slot_past_the_idle_timeout` |
| [ok] | `imap.host.log`: a closed standard error is no panic. | AGENTS.md invariant 4 | `crates/imapkit-server/src/log.rs::a_closed_standard_error_is_not_a_panic` |
| [ok] | `imap.host.log-limit`: a burst of log lines passes and the rest is counted. | AGENTS.md invariant 4 | `crates/imapkit-server/src/log.rs::a_burst_passes_and_the_rest_is_counted_until_the_interval_is_over` |
| [ok] | `imap.host.log-kinds`: each kind of log line has its own limit, so one flood cannot hide another, and the signed-in line is limited too. | AGENTS.md invariant 4 | `crates/imapkit-server/src/log.rs::a_flood_of_one_kind_does_not_hide_another` |
| [ok] | `imap.host.login-wait`: the wait a throttle imposes is not taken out of the login time. | AGENTS.md invariant 4 | `crates/imapkit-server/tests/server.rs::a_correct_password_is_not_lost_to_the_login_timeout_for_a_throttle` |
| [ok] | `imap.host.fetch-memory`: one FETCH holds a bounded amount of memory (the message, one section copy and its encoding) whatever it names; one message is answered with at most max-message octets of sections, the rest is NIL and the command ends NO [LIMIT]. | RFC 9051 §7.1 | `crates/imapkit-server/tests/memory.rs::one_fetch_holds_a_bounded_amount_of_memory_whatever_it_names` |
| [ok] | `imap.host.fetch-budget`: what one message is answered with is limited, the rest is NIL, and the message is not marked seen. | RFC 9051 §9 | `crates/imapkit-server/tests/server.rs::what_one_message_is_answered_with_is_limited_and_the_rest_is_nil` |
| [ok] | `imap.host.expunge-recheck`: EXPUNGE, UID EXPUNGE and CLOSE name the messages they saw as \Deleted to one conditional `expunge` of the store, which reads the flags again under its lock and removes nothing that is no longer \Deleted. | RFC 9051 §6.4.3 | `crates/imapkit-server/tests/server.rs::expunge_close_and_uid_expunge_leave_a_message_that_is_no_longer_deleted` |
| [ok] | `imap.host.expunge-batch`: EXPUNGE removes all the messages in one call of the store. | RFC 9051 §6.4.3 | `crates/imapkit-server/tests/server.rs::expunge_removes_all_in_one_call` |
| [ok] | `imap.host.stop-mid-command`: a stop ends FETCH, SEARCH and STORE between messages, and EXPUNGE before it removes anything. | AGENTS.md invariant 4 | `crates/imapkit-server/tests/server.rs::a_stop_ends_a_long_command_between_messages` |
| [ok] | `imap.host.store-batch`: STORE hands the store a chunk of 64 messages at a time in one `update_flags_many` call, not one `update_flags` call for each, and a stop ends it between chunks. | AGENTS.md invariant 4 | `crates/imapkit-server/tests/server.rs::store_changes_a_chunk_of_messages_in_one_call_of_the_store` |
| [ok] | `imap.host.stop-expunge`: a stop before the store is asked to EXPUNGE removes nothing. | AGENTS.md invariant 4 | `crates/imapkit-server/tests/server.rs::a_stop_during_expunge_removes_nothing` |
| [ok] | `imap.host.idle-mid-command`: a command that outlasts the idle timeout ends the session. | RFC 9051 §5.4 | `crates/imapkit-server/tests/server.rs::a_command_that_outlasts_the_idle_timeout_ends_the_session` |
| [ok] | `imap.host.search-needle`: a SEARCH text longer than 1024 octets is refused with NO [LIMIT]. | RFC 9051 §7.1 | `crates/imapkit-server/tests/server.rs::a_search_text_is_bounded` |
| [ok] | `imap.host.search-linear`: a text is found in one pass whatever the lengths, ignoring ASCII case. | RFC 9051 §6.4.4 | `crates/imapkit-server/src/search.rs::a_long_needle_over_a_long_text_is_one_pass` |
| [ok] | `imap.host.plain-debug`: the names of an AUTHENTICATE PLAIN message are not in Debug output. | AGENTS.md invariant 7 | `crates/imapkit-server/src/session.rs::a_plain_sign_in_prints_no_name` |
| [ok] | `imap.server.send-owned`: Server::send_owned writes what send writes, keeps its rules and does not copy the data first. | RFC 9051 §7.5.1 | `crates/imapkit/tests/server.rs::send_owned_writes_what_send_writes_and_keeps_its_rules` |
| [ok] | `imap.host.move-stopped`: a stop or the idle time ending a MOVE part way says what moved first (untagged OK [COPYUID], the EXPUNGEs), and then `* BYE`; the client is never left with a bare EOF. | RFC 9051 §6.4.8 | `crates/imapkit-server/tests/transfer.rs::a_stop_during_a_move_tells_the_client_what_moved_and_then_says_bye` |
| [ok] | `imap.host.list-linear`: a LIST pattern is made once for the command (cost its length) and costs each folder no more than the length of its name, whatever the wildcards and runs; counted in steps and checked against the plain dynamic program on every short string. | RFC 9051 §6.3.9 | `crates/imapkit-server/src/pattern.rs::a_pattern_costs_its_length_and_a_name_costs_its_own_whatever_the_pattern` |
| [ok] | `imap.host.list-budget`: each connection has a bucket of matcher steps (4 million, given back at 4 million a second); a LIST that overdraws it is answered late and the next command is not read until then, so a pipelining client is slowed to that rate. | AGENTS.md invariant 4 | `crates/imapkit-server/tests/folders.rs::a_pipelining_client_is_slowed_to_the_work_budget_of_its_connection` |
| [ok] | `imap.host.literal-small`: a literal of a command other than the message of an APPEND is at most 8192 octets, all of them together too, and the larger one is refused with BAD before the continuation request; the message of an APPEND has the large limit. | RFC 7888 §4 | `crates/imapkit-server/tests/append.rs::a_literal_of_a_command_other_than_append_is_small` |
| [ok] | `imap.host.literal-budget`: the octets of literals that all connections hold at once are bounded (`max-literal-memory`): a literal that does not fit is refused with NO [LIMIT] before any octet is read, and the octets come back when the command ends or the connection goes. | RFC 7888 §4; RFC 9051 §7.1 | `crates/imapkit-server/tests/append.rs::the_literals_held_by_all_connections_are_bounded_by_a_budget` |
| [ok] | `imap.host.literal-budget-setting`: `max-literal-memory` defaults to 256 MiB (twice the APPEND bound if more) and is refused when a message and its mailbox name could not fit. | RFC 7888 §4 | `crates/imapkit-server/tests/server.rs::the_budget_of_literals_has_a_default_and_never_starves_a_message` |
| [ok] | `imap.host.literal-budget-counter`: the shared counter never admits past its limit under concurrency, refuses an overflowing length and never goes below nothing. | RFC 7888 §4 | `crates/imapkit-server/src/budget.rs::many_threads_never_hold_more_than_the_limit` |
| [ok] | `imap.server.command-literal`: `Limits::command_literal` bounds a literal of every command but an APPEND's message (the mailbox name of an APPEND included) and the octets of such literals in one command. | RFC 7888 §4 | `crates/imapkit/tests/server.rs::a_literal_of_a_command_other_than_append_has_the_small_limit` |
| [ok] | `imap.server.literal-gate`: a `LiteralGate` is asked before the continuation request of a synchronizing literal; a refusal is `NO [LIMIT]` with nothing read, and what was admitted is given back at completion, at a refused command, at BYE and when the server is dropped. | RFC 9051 §4.3 | `crates/imapkit/tests/server.rs::a_gate_refuses_a_literal_before_the_continuation_and_gets_it_back` |
| [ok] | `imap.host.status-empty`: STATUS with no item is BAD and answers nothing (status-att-list has at least one item). | RFC 9051 §9 | `crates/imapkit-server/tests/folders.rs::folders_are_made_listed_selected_and_removed` |
| [ok] | `imap.host.log-store-once`: the log line for a failed store says so once, whatever the error. | AGENTS.md invariant 7 | `crates/imapkit-server/src/session.rs::the_log_says_once_that_the_store_failed` |
| [ok] | `imap.frame.nul-continues`: a NUL in a command's literal that is not a literal8 ends that command with a tagged BAD, where its octets end, and the session goes on; nothing of the content is kept. | RFC 9051 §4.3.1 | `crates/imapkit/tests/server.rs::a_nul_in_a_literal_is_a_bad_command_and_not_the_end_of_the_session` |
| [ok] | `imap.host.nul-literal`: a NUL in the message of an APPEND is BAD, nothing is stored and the session goes on. | RFC 9051 §4.3.1 | `crates/imapkit-server/tests/append.rs::append_is_refused_for_what_cannot_be_stored` |
| [ok] | `imap.server.literal-in-flight`: the server tells which literal is being read and the length it announced, so that a host can time the whole of it. | RFC 9051 §4.3 | `crates/imapkit/tests/server.rs::the_literal_being_read_is_told_apart_from_the_ones_before_and_after` |
| [ok] | `imap.host.literal-deadline`: a literal that does not arrive whole in the floor (60 s, or the idle time if less) plus its length at 16 KiB a second ends the session with BYE, though octets keep arriving inside the idle time. | AGENTS.md invariant 4 | `crates/imapkit-server/tests/append.rs::a_client_that_drips_a_literal_is_cut_at_the_time_the_literal_has` |
| [ok] | `imap.host.literal-clock`: the time of a literal is its own (a later literal has its own, none ends it) and follows its length. | AGENTS.md invariant 4 | `crates/imapkit-server/src/budget.rs::a_literal_has_a_time_in_proportion_to_its_length_whatever_arrives_in_it` |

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
- **D5. A host crate with sockets in the workspace.** Invariant 3 of `AGENTS.md` says the library crates open no
  socket. `imapkit-server` is a separate crate of the workspace (`std`, threads, `TcpListener`), as `pop3kit-server` is
  in its workspace; the `imapkit` crate still opens none. Recommendation: keep it so, or move the host out into its
  own repository if the invariant is read to cover the whole workspace. `AGENTS.md` was not edited.
- **D6. Host defaults and copies.** `guard.rs` and `tls.rs` began as copies of those of `pop3kit-server`, and `guard.rs` has since taken its sign-in delays and `log.rs` its logging (2026-12-15); the limits are
  its limits (3 failures, 10 per window, 100 connections, 10 per peer, 60 s to sign in), except idle-timeout (1800 s,
  as RFC 9051 section 5.4 asks) and the two new settings `poll-interval` (5 s) and `max-message` (32 MiB; a message is
  read whole into memory, so this bounds a connection). Recommendation: lift the guard and TLS glue into one shared crate
  when a third host needs them.
  Since 2026-12-16 `guard.rs` and `network.rs` are byte-identical with those of `pop3kit-server` (its D7): change both
  together.
- **D7. What the host does not do.** A flat namespace (the delimiter is NIL; `a/b` is a name, not a child of `a`); INBOX cannot be renamed; every folder is always subscribed; APPEND checks the internal date but the store stamps arrival (the RFC's SHOULD is not met); COPY is all or nothing only by removing the copies made (a failed removal is told as NO [SERVERBUG]), MOVE may stop part way as RFC 9051 §6.4.8 allows; no `LITERAL+`, `MULTIAPPEND` or `APPENDLIMIT`; no keywords (a keyword in STORE is
  ignored) and `\Recent` is always 0; no SCRAM (the users file holds SCRAM verifiers, which allow password checks only);
  no `CONDSTORE`, `QRESYNC` or `BINARY`. Changes made by other sessions are reported at NOOP, CHECK, EXPUNGE and on the
  IDLE poll, not between other commands. Not tried with a real mail client, and not security-reviewed.
- **D8. May a correct password be turned away?** Decided, 2026-12-16: delay only, never refuse. `pop3kit-server`
  (c337885) bounds the queue of one account at one address and answers the surplus, after the wait, without looking at
  the password. That is not ported and will not be: the guard here only delays, so nothing is ever refused whatever the
  failures, and a correct password is looked at after a wait of at most 15 s (half the login timeout when that is
  less). This follows RFC 9051 section 11.7 ("limit or delay"), NIST SP 800-63B-4 section 3.2.2, OWASP (delay, no
  lockout that is a denial of service) and Dovecot's penalty (doubling, capped at 15 s, never refusing, repeats of
  the same wrong password not counted, trusted networks exempt). Parallel guesses at one account are released
  together at the cap, which a refusal would have prevented; that is the price and it is accepted. The same policy
  came with it: a repeat of a wrong password among the last 10 of its (address, account) pair is not counted, and
  `trusted-networks` are neither delayed nor counted.
- **D9. A byte quota.** Not built here, and blocked on the store: `mxkit-host` has `max_messages` and `max_folders` and no
  bound on bytes, so `APPEND` (up to `max-append` each) and `COPY` (which duplicates the data) can fill the disk the
  delivery store shares with the MTA. A per-account byte limit has to be checked inside `append` and `copy_to` under the
  account lock, which this crate cannot do from outside. Recommendation: add `max_bytes` to the store's `Limits`, answered
  as `OVERQUOTA` (`QUOTA` is RFC 9208, not offered). Until then `max-messages` is the only bound on how much one account holds.
