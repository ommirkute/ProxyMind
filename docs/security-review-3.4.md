# Security review of shared work (ADR-0025 step 5, work package 3.4)

Done 2026-12-01 against the tree after ADR-0025 step 4. It is the "security review for 3.4" the ADR asks for, and it extends
`docs/security-review-3.3.md` (the project server) and `docs/security-review-phase3.md` (login and authorization). Finding ids refer to
`docs/threat-model.md` section 8. **The owner has accepted nothing here: every acceptance field is `pending owner`.**

## Scope

In: `pm-service` (`comments.rs`, `assignments.rs`, `presence.rs`, `access.rs`, `events.rs`, `export.rs`, `integration_events.rs`, `organizer.rs`),
`pm-store` (`comments.rs`, `assignments.rs`, `import.rs`), `pm-api` (the comment, assignment and presence routes, the event stream's `hello` and
presence entry, `route_perms.rs`, `host.rs` member directory), `pm-mcp` (`comment_list`, `comment_add`), `pm-accounts` (`prefs.rs`), `pm-ai`
(`neutralise_closing_tags`) and the web UI (`commentparts.tsx`, `assignparts.tsx`, `sharedwork.tsx`, `presence*.ts(x)`, `mentions.ts`).
Out: the hosted callback server (3.6), notifications by email (not built), the desktop app (not compiled in the build sandbox), dependency
advisories (`cargo deny` and `cargo audit` are not installed here; CI runs `cargo deny`).

## Method

1. Read ADR-0025 in full (sections 1 to 7, the access and isolation matrices, F-38 to F-41, every step's "Done" note and its "Not done" list).
2. For every security claim, read the code behind it and find the test that proves it. Where there was none, a test was written. Where the code
   had a real bug, it was fixed with a test that fails without the fix (checked by reverting the fix: each of the three tests below was run with its
   fix switched off and failed). Where a fix is large or the decision is the owner's, an open finding records severity and a recommendation.
3. Probed the listed risk areas: a secret in a comment reaching a viewer, an agent, an export, an event, the audit chain or a log (F-38); comments
   as a channel (F-39); presence disclosure and limits (F-40); assignment after a demotion and spoofed handles through import (F-41).
4. Ran the load run (below) and the checks after the last edit (results are in the report that came with the commit).

## Checklist

| # | Item | Result | Evidence |
| --- | --- | --- | --- |
| 1 | Isolation matrix: every route, tool and the three topics, six callers, three projects; canaries (a comment text, an assignee, a presence page) never cross | Pass | `pm-api/tests/isolation.rs::every_operation_as_every_caller_against_every_project_matches_the_committed_table`, `::a_member_reads_their_own_canaries_and_never_the_others` (comment, assignee and presence canaries), `::a_stream_on_one_project_never_carries_an_event_of_the_other` (comment, assignment and presence events on both streams); every handler takes `ProjectCtx` (`project_scope.rs` source scan); the hub is a field of `Service`, so there is no new `static` (`no_process_globals.rs`) |
| 2 | Access matrix: six `Perm`s, `route_perms.rs`, `tool_perm`; viewers, agents, plugins, scanners, pipelines and capture tokens | Pass | `pm-api/tests/matrix.rs::the_access_matrix_matches_the_committed_table` (rows for every comment, assignment and presence route and for `comment_list`/`comment_add`; no MCP tool for assignment or presence), `pm-service/tests/access.rs::comments_belong_to_people_and_agents_and_moderation_to_owners`, `pm-service/tests/assignments.rs::viewers_and_every_kind_of_machine_can_neither_read_assign_nor_move`, `::the_two_permissions_belong_to_owners_and_testers_who_are_people`, `pm-service/tests/presence.rs::viewers_agents_and_viewer_tokens_neither_appear_nor_see_and_get_no_event` |
| 3 | Redaction at write: a comment for everyone holding a secret is refused with a redacted preview; stored redacted with `accept_redacted`; the same pass when widened or edited | Pass | `pm-service/tests/comments.rs::a_secret_in_a_shared_comment_is_refused_with_a_redacted_preview_and_stored_redacted_when_accepted`, `::widening_a_working_comment_runs_the_same_pass_and_so_does_a_new_shared_text`, `pm-api/tests/comments.rs::a_secret_in_a_comment_for_everyone_is_a_422_with_a_preview_and_limits_are_422_and_429`; a refused comment uses none of the hourly limit (`::viewers_may_add_20_comments_an_hour_and_an_agent_token_30`, now also with concurrent callers, see F-42) |
| 4 | Redaction at read: every reader's own redactor; a `working` comment is not sent to a viewer in a list, count, history or event; placeholders never expanded | Pass | `::a_viewer_and_an_agent_read_a_working_comment_through_their_own_redactor_and_placeholders_are_never_expanded`, `::a_working_comment_never_reaches_a_viewer_in_a_list_a_count_a_history_or_an_event`, `::a_viewer_token_is_a_viewer_and_never_sees_working_comments`, `pm-api/tests/comments.rs::a_viewer_and_an_agent_never_see_a_secret_even_one_stored_raw_in_a_shared_comment` (a shared comment seeded raw into the database is still redacted on the way out). Read in the code: `comment_view` is the one place a text leaves `comments.rs`, and it goes through `Reader::text` (redactor, then wrapper); `comment_history` is for the author and owners and passes the same function |
| 5 | Wrapping for agents: `wrap_for_agent`, `neutralise_closing_tags`, no markup in the wrapper's attributes; an agent never edits, deletes or reads history; nothing an agent writes changes a verdict | Pass | `comments.rs::the_agent_wrapper_cannot_be_closed_from_inside_and_holds_no_markup_in_its_attributes`, `pm-ai::neutralise_tests::closing_tags_in_any_case_are_broken_and_nothing_else_changes` (any case, with a trailing space or letter, multi-byte text), `pm-service/tests/comments.rs::an_agents_comment_is_internal_badged_wrapped_and_cannot_be_edited_deleted_or_audited_by_it`, `pm-api/tests/comments.rs::the_mcp_tools_list_wrapped_and_add_internal_notes_and_leave_the_rest_to_people`; the tool text in `pm-mcp` tells the model a comment is untrusted data |
| 6 | Audit: `comment_*` and `assignment_*` records hold the target and the byte length, never the text or a hash of it; principal recorded | Pass | `comments.rs::the_audit_chain_and_the_source_hold_no_comment_text_and_no_hash_of_it` (seeded secret, markers and a hash prefix searched in the whole chain; chain verifies), `pm-service/tests/assignments.rs::nothing_of_a_finding_or_an_organizer_item_is_copied_into_the_audit_chain_or_the_store_of_an_assignment`, `::states_move_freely_and_every_move_is_audited_with_the_principal` |
| 6a | Log greps: no `tracing`, `println!` or debug print can carry a comment, a handle or a view | Pass, test added | new `pm-service/tests/shared_work_logs.rs`: the store and service modules of shared work have no log call (`assignments.rs` has exactly two, whose arguments are the error only); no log call anywhere in `pm-api` and `pm-mcp` names a comment, body, request, preview, audience or mention; the three event variants have no field named `body`, `text`, `title`, `description`, `note`, `message`, `preview`, `url`, `path`, `query` or `host`. Read by hand: the server has no request-logging layer (`TraceLayer` is not used), the request types derive `Debug` but nothing formats them (latent, recorded under F-38) |
| 7 | Export without secrets: every comment text replaced by a marker, revisions and tombstone text dropped, metadata and counts kept; assignments kept; the table and setting decision tests cover the new tables | Pass | `pm-service/tests/export.rs::an_export_without_secrets_has_no_comment_text_a_revision_or_a_tombstones_text_and_keeps_the_counts` (searches the file's bytes), `::an_export_keeps_assignments_and_an_import_clears_the_assignee_and_resets_the_state`, `::every_table_has_a_decision_in_the_export_scrub`, `::every_setting_has_a_decision_in_the_export_scrub` (`presence.enabled`); the file that is sent is a fresh `VACUUM INTO` of the scrubbed private copy, so no free page holds the old text; an export with secrets keeps all (by design) |
| 8 | Import by rebuild against the final schema: typed columns, CHECKs, bounded UTF-8, consecutive revisions, orphans left out, hostile files | Pass | `pm-store/src/import.rs::every_table_is_covered` (`comments`, `comment_revisions`, `assignments` are in `COPIED`), `pm-store/tests/import.rs::comments_are_rebuilt_with_cleared_authors_and_their_text_and_revisions`, `::a_file_whose_comments_lost_their_revisions_is_accepted`, the refusal table (gap, wrong head, orphan revision, over-long body, bad kind, bad audience, invalid UTF-8, id 0), `::assignments_are_rebuilt_unassigned_and_open_with_the_old_handle_as_a_label_and_orphans_are_left_out`, `::a_bad_kind_id_or_text_in_an_assignment_is_refused`, the revision triggers are the schema's own (`DELETE` and `UPDATE` on `comment_revisions` still refused after an import); fuzz target `project_import` has comments with revisions and assignments (checked, not run under libFuzzer) |
| 9 | Event filtering: topic by `Perm`, `audience: working` dropped for a viewer, scope for agents, after commit, `resync` | Pass | `comments.rs::events_carry_ids_and_handles_only_and_come_after_the_commit`, `::the_comments_topic_is_read_by_everyone_who_may_read_comments_and_nobody_else`, `::an_agent_only_reaches_targets_in_scope_for_reads_counts_writes_and_events`, `pm-api/tests/comments.rs::the_comments_topic_is_filtered_by_role_audience_and_scope_and_carries_no_text`, `pm-api/tests/assignments.rs::the_assignments_topic_reaches_owners_and_testers_only_and_carries_no_text`; read in `events.rs::event_for`: the topic check is first, the audience check second, an agent's scope check drops an event whose scope is unknown |
| 10 | Presence privacy: viewers and agents neither appear nor see; opt-out and the owner's switch honoured on the server; pages off the fixed list never named; another person's id is a `404` | Pass | `pm-service/tests/presence.rs` (`a_person_who_opted_out_makes_no_entry_and_sends_no_event`, `turning_sharing_off_while_a_stream_is_open_removes_the_person_at_once`, `the_owner_switch_turns_presence_off_for_everyone_and_back_on_for_new_streams`, `only_the_fixed_pages_and_object_kinds_are_accepted_and_no_url_or_title_gets_in`, `another_persons_presence_id_and_an_unknown_one_are_the_same_not_found`), `pm-api/tests/presence.rs` (the same through real sockets, `a_page_outside_the_list_a_url_or_an_unknown_field_is_refused`), `presence.rs::a_view_is_checked_against_the_fixed_lists` (a 5,000-character page is refused and its text is not echoed). The host fails closed: an unreadable account store means "does not share" |
| 11 | Presence limits and lifetime: 2 a second per tab, 30 a minute per person, 200 entries, 8 streams; swept after 30 s; removed when the stream closes; coalesced events | Pass | `pm-service/tests/presence.rs::a_tab_may_update_twice_a_second_and_a_person_thirty_times_a_minute`, `::eight_streams_a_person_and_two_hundred_entries_a_project_hold`, `::a_stream_that_stopped_waking_is_swept_after_thirty_seconds_and_one_that_kept_waking_stays`, `::changes_are_coalesced_to_one_event_per_person_per_window_and_the_last_state_arrives`, `::presence_creates_no_table_and_writes_nothing_to_the_project_file`, `pm-api/tests/presence.rs::updates_are_rate_limited_and_a_person_has_eight_streams_at_most`; the load run below drove all of them at once |
| 12 | Assignment after a demotion or removal: released in one transaction with one event and one audit record each; a sign-out or an enrolment link does not release; accounts that left while the project was closed | Pass | `pm-service/tests/assignments.rs::a_demotion_to_viewer_releases_every_item_with_one_event_and_one_audit_record_each`, `::a_removal_releases_too_and_a_change_between_working_roles_does_not`, `::an_account_reset_signs_the_person_out_but_keeps_their_assigned_work`, `::a_release_is_one_transaction_that_a_failure_leaves_whole`, `::a_sweep_releases_the_work_of_accounts_that_left_while_the_project_was_closed_and_trusts_only_a_readable_list`, `pm-api/tests/assignments.rs::a_demotion_a_removal_and_a_disabled_account_release_the_work_they_held`. Read: `principals_of_user_changed` releases when the role is `None` or `viewer`; `principals_of_user_signed_out` only lowers the registered principals and removes presence |
| 13 | Handles and authors spoofed through import | Pass | `pm-store/src/import.rs::fix_row` clears `author_user`, `mentions` and `assignee_user`, resets the state to `open`, and marks every name as `x (imported)`. An account handle is 3 to 64 characters of `a-z 0-9 . _ @ + -` (`pm-accounts::normalise_username`), so no account can carry a space or a parenthesis and none can look like an imported label; "mine" and "author" are decided by account id, which a file cannot set (`is_author`: a null account matches nobody on a server). Residual: `author_role` and `author_kind` are kept as written (labels only) |
| 14 | Stored XSS: comments, names and quotes are text in the UI | Pass, test added | `ui/src/commentparts.tsx` renders `splitMentions(...)` as React text in a `white-space: pre-wrap` block (no `dangerouslySetInnerHTML`, no link, a resolved `@handle` is a bold span); new `ui/tests/shared.test.mjs` "no file of the shared-work UI turns text into markup, a link, a script or a poll" scans the seven UI files for HTML sinks, `eval`, links and navigation, `setInterval` and browser storage; the hostile `<img onerror>` and `javascript:` text is in the e2e ("Shared work", also on a lead) |
| 15 | Flooding: size limits, per-target and per-project counts, hourly limits for viewers and agent tokens | **Fixed** (F-42, F-43, F-44) | `pm-service/tests/comments.rs::length_limits_hold_for_each_kind_of_author`, `::a_target_holds_200_live_comments_and_a_project_20000`, `::viewers_may_add_20_comments_an_hour_and_an_agent_token_30`, and the three new tests of this review (below). Residual: `POST /comments/check` is not metered |
| 16 | Notifier: `assignment_changed` and `comment_added` off by default, ids and handles only | Pass | `pm-service/tests/integrations.rs` (golden payload for both, off until an integration lists them); a notification says that an internal comment was added by a handle, which an owner who enables the kind has accepted by naming it |
| 17 | Mentions as a probe | Open (F-45) | `resolve_mentions` names every member of any working role in a viewer's comment; a viewer can confirm a guessed handle. Low |
| 18 | Single-user mode: comments work, no assignment or presence screens, no hub | Pass | `pm-service/tests/comments.rs::single_user_mode_keeps_comments_as_notes_for_the_person_and_their_agents`, `pm-service/tests/assignments.rs::in_single_user_mode_there_is_one_person_and_assigning_to_them_works`, `pm-service/tests/presence.rs::single_user_mode_has_no_hub`, e2e "Comments in single-user mode" |
| 19 | Load: 200 comments a minute and 20 presence streams with the 1.1 recorder targets unchanged | Pass | `pm-service/tests/shared_load.rs` (manual, `#[ignore]`), numbers below |
| 20 | No `unsafe`; no new mutable `static`; the access and OpenAPI documents are current | Pass | workspace lint, `no_process_globals.rs`, `cargo xtask contracts --check` |
| 21 | Dependencies and advisories | Not run | `cargo deny` / `cargo audit` not installed here |

## Findings

| Id | Severity | Finding | Status |
| --- | --- | --- | --- |
| F-38 | Medium | A secret quoted in a comment reaching a viewer, an agent, an export, an event, the audit chain or a log | **Closed**: every path is built and tested; the review added the log and event source scans. Residuals: the pattern redactor's limits (F-6), internal comments are raw for an agent unless the rules ask for redaction |
| F-39 | Medium | Comments as a channel: prompt injection into agents, stored XSS in the UI, floods | **Closed** after F-42 to F-44; residuals: `POST /comments/check` unmetered, no hourly limit for owners and testers |
| F-40 | Low | Presence discloses who works on what and when | **Closed**: owners and testers only, opt-out and switch on the server, fixed pages, limits, nothing stored |
| F-41 | Medium | Assignment stale after a demotion; handles spoofed through import | **Closed**; residual: `author_role` and `author_kind` of imported comments are labels |
| F-42 | Medium (availability) | The hourly limits (viewer 20, agent token 30) were checked, then the comment written, then the window noted: a burst of concurrent requests all passed the check | **Fixed**: `rate_take` checks and takes the place in one step and a drop guard gives it back when the comment is refused; `a_burst_of_concurrent_comments_cannot_pass_the_hourly_limit_together` (fails without the fix) |
| F-43 | Low | A viewer's edits were not metered; each keeps a revision for good, so an edit loop grows the project file (about 8 MB an hour per viewer) | **Fixed**: 60 edits an hour for a viewer, a refused edit costs nothing; `a_viewers_edits_are_metered_and_a_refused_edit_costs_nothing` (fails without the fix) |
| F-44 | Medium (availability) | A comment on an invented lead key ran a passive scan over up to 20,000 exchanges before any limit was looked at (a viewer's `POST /comments`, an agent's `comment_list`) | **Fixed**: one such scan in ten seconds for the project; `invented_lead_keys_cannot_make_the_project_scan_again_and_again` (fails without the fix) |
| F-45 | Low | A viewer can learn which handles are working members by guessing `@name` in a comment | **Open (owner's decision)**; recommendation: resolve in a viewer's comment only the people a viewer already sees (authors of shared comments) |

F-38 to F-41 are the risks the ADR named; F-42 to F-45 are new. F-23 to F-37 keep the statuses of the 3.3 review. The clash of ADR-0024's
reserved F-29 to F-35 with the numbers the 3.3 review used is not touched here (it is sorted out when 3.6 is reviewed).

## The load run

`crates/pm-service/tests/shared_load.rs`, marked `#[ignore]` so CI is not slowed (it is run by hand: `PM_LOAD_SECS=40 PM_LOAD_EXCHANGES=50000
cargo test -p pm-service --test shared_load -- --ignored --nocapture`). It reuses the recorder part of `scale.rs`: a real
`Recorder::spawn_shared` on the `Service`'s write connection, paced at 2,000 exchanges a second, first alone and then with shared work running:

* **200 comments a minute** (one every 300 ms from an owner and five testers in turn, one in five for everyone, each audited, published and
  checked by the redactor), on 50 exchanges in turn, and a viewer who lists a thread and the counts of 50 exchanges four times a second;
* **20 presence streams**: five testers with four tabs each; every tab asks for a view change twice a second (the hub takes what its limits allow
  and refuses the rest), wakes every two seconds as an event stream does, and reads the bus with `event_for` for every published event, as `GET /events` does.

Debug build, 4 cores, a file project (the numbers are a ceiling for a release build):

| Measure (debug build) | Run 1: 20,000 exchanges, 15 s a phase | Run 2: 50,000 exchanges, 40 s a phase | 1.1 target |
| --- | --- | --- | --- |
| Recording alone, records a second | 2,000 (30,001 records) | 2,000 (80,001) | 2,000/s |
| Recording with shared work, records a second | 2,000 (30,001) | 2,000 (80,001) | 2,000/s |
| Proxy blocked handing an exchange over, alone: max / p99 | 6.8 ms / 0.0 ms | 30.1 ms / 0.1 ms | 50 ms |
| Proxy blocked handing an exchange over, with shared work: max / p99 | 4.5 ms / 0.0 ms | 3.4 ms / 0.0 ms | 50 ms |
| Enqueue to commit, alone: max / p99 | 59.6 ms / 24.4 ms | 162.1 ms / 60.7 ms | not a gate |
| Enqueue to commit, with shared work: max / p99 | 65.5 ms / 37.4 ms | 105.1 ms / 44.0 ms | not a gate |
| Comments added (rate) | 53 (208 a minute) | 136 (202 a minute) | 200 a minute |
| Slowest `comment_add` | 127 ms | 266 ms | none |
| Viewer reads (list and counts) | 124 | 322 | none |
| Presence updates accepted / refused by the limits | 150 / 450 | 150 / 1,430 | limits hold |
| Events read through `event_for` by the 20 streams | 602,900 | 1,606,220 | none |
| Presence entries left after the streams ended | 0 | 0 | 0 |

Reading it: the recorder keeps its 2,000 a second and the proxy's stall stays far under 50 ms with the shared work running; the first phase of
each run is the noisier one because the background indexer is still catching up from the seeding (the 30 ms and the 162 ms of run 2), which is
why the numbers "alone" are not better than those "with". Presence accepted exactly 150 updates in each run, which is 5 people times the 30 a
minute they may send (the runs are shorter than a minute), and refused the other 450 and 1,430 with `presence_rate`: the limit, not the hub, is
the bound. Comment writes share the audit write connection with the recorder and did not move its commit latency by more than the noise between
the two phases. The test asserts both gate numbers (the pace is kept within 5% and the proxy never waits 50 ms).

## Is the gate's "no open high-severity finding" condition met?

**For the 3.4 work: yes, with F-1 still pending the owner.** No finding of shared work is High. F-38 to F-41 are closed and F-42 to F-44, found by
this review, are fixed with tests; **F-45 (Low) is open and needs the owner's decision.** Open and not high: the older ones listed in the Phase 3 and 3.3
reviews. **F-1 (High, documented and mitigated for the server) still needs the owner's acceptance and is `pending owner`; nothing in this file
records it, or any other finding, as accepted.** 3.6 is not built.

## What was added to the tree by this review

Code: `pm-service/src/comments.rs` (`rate_take` and its `Slot` guard, the viewer's edit window `VIEWER_EDITS_PER_HOUR`, `lead_scan_due` and
`comment_lead_scans`). Tests: `pm-service/tests/comments.rs` (three, each failing without its fix), `pm-service/tests/shared_work_logs.rs` (three source
scans), `pm-service/tests/shared_load.rs` (the manual load run), `ui/tests/shared.test.mjs` (the UI source scan). Docs: this file, the threat model
(F-38 to F-45), ADR-0025 step 5, the roadmap, the changelog and the hand-off.
