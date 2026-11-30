# Security review of the project server (ADR-0023 step 9, work package 3.3)

Done 2026-11-30 against the tree after ADR-0023 step 8. It is the "security review for 3.3" the ADR asks for, and it extends
`docs/security-review-phase3.md` (the review of login and authorization, ADR-0022 step 9). Finding ids refer to
`docs/threat-model.md` section 8. **The owner has accepted nothing here: every acceptance field is `pending owner`.**

## Scope

In: `pm-api` (`host.rs`, `project.rs`, `server_mode.rs` guard, `lifecycle.rs`, `export_api.rs`, `import_api.rs`, `capture_api.rs`,
`egress_api.rs`, `route_perms.rs`, `auth_api.rs` invites and members), `pm-service` (`hosted.rs`, `export.rs`, `import.rs`, `runtime.rs`,
`access.rs`, `rules.rs`, `session.rs`, `capture.rs`), `pm-store` (`import.rs`, `storage.rs`, capture), `pm-accounts` (lifecycle, catalogue,
tokens including the capture kind), `pm-replay` (egress floor, connection cap), `pm-cli` (`serve`, `server project`, `capture`).
Out: the hosted callback server (3.6), transparent encryption (4.3), plugins and sandboxing (F-10), a process per project, the desktop app
(not compiled in the build sandbox), dependency advisories (`cargo deny` and `cargo audit` are not installed here; CI runs `cargo deny`).

## Method

1. Read ADR-0023 in full (sections 1 to 8, the isolation matrix, every step's "Done" note and its "not done" list) and threat-model F-23 to F-29.
2. For every security claim, read the code behind it and find the test that proves it. Where there was none, a test was written. Where the code
   had a real bug it was fixed with a test that fails without the fix (checked by reverting the fix). Where a fix is large or the decision is the
   owner's, an open finding records severity and a recommendation.
3. Probed the listed risk areas (isolation, host churn, lifecycle, export scrub against the current schema, import limits, capture, egress, F-25).
4. Re-ran the checks after the last edit (results are in the report that came with the commit).

## Checklist

| # | Item | Result | Evidence |
| --- | --- | --- | --- |
| 1 | Every route, tool and event stream x 6 callers x 3 projects; canaries absent | Pass | `pm-api/tests/isolation.rs::every_operation_as_every_caller_against_every_project_matches_the_committed_table`, `::a_stream_on_one_project_never_carries_an_event_of_the_other`, `matrix.rs`, `project_scope.rs` (source scan) |
| 2 | Uniform 404: body, headers, timing; membership before open; a non-member never opens a project | Pass | `projects.rs::a_project_you_cannot_address_is_one_404`, `::the_404_does_not_depend_on_whether_the_project_exists` (median-of-40 timing), `host.rs::a_non_member_never_causes_a_project_to_open`; guard order in `server_mode.rs` `gate` (id shape, then role from the caller's memberships, then `open_project`) |
| 3 | A prefixed server path, a nested prefix and a malformed id are not routes | Pass | `project.rs` `addressing`/`is_server_path` unit tests, `projects.rs::server_routes_have_no_prefixed_form`; `/projects/A/projects/B/...` rewrites to `/api/v1/projects/B/...`, which no project route matches |
| 4 | Tokens of A at B's paths; capture tokens | Pass | `projects.rs::tokens_belong_to_one_project`, `capture.rs::a_capture_token_cannot_read_send_or_change_anything`, matrix capture section, `server_mode::token_restrictions` / `capture_route` |
| 5 | Members and invites scoped to the right project | Pass, then **fixed** (F-36) | members routes take `ProjectCtx` and `MembersManage` (`auth_api.rs`); invites need an owner of the named project or an administrator (`Accounts::create_invite`), revoke needs the creator or an administrator (`revoke_invite`). Follow-up fix (2026-11-30): an administrator who is not an owner invites, sets or removes members only in a project with no active owner (`Accounts::may_grant_in`, `403 project_has_owner`); `pm-accounts/src/tests/lifecycle.rs` (three tests), `pm-api/tests/lifecycle.rs::an_administrator_invites_only_into_a_project_with_no_active_owner` |
| 6 | `GET /projects` lists memberships only; admin views carry no content | Pass | `lifecycle.rs::the_list_shows_only_memberships_and_an_administrator_sees_names_and_sizes_never_content`, `isolation.rs::the_administrators_view_and_the_lists_carry_no_project_content` |
| 7 | Host churn: many project ids, `503 busy`, no slot left behind on a dropped request | **Fixed** (F-30) | `host.rs::busy_when_every_slot_is_in_use`, new `::a_request_dropped_while_its_project_opens_leaves_no_slot_behind` (fails without the fix) |
| 8 | Leases released on error paths; idle close never closes a project mid-request | Pass | a `Lease` is a drop guard (`host.rs`); `close_if_unneeded` tests `pins` and removes the entry under the one state lock that `pin` takes, and holds the project's gate while closing; `host.rs::idle_projects_close_and_resident_ones_do_not`, `::lru_close_and_reopen_keep_state` |
| 9 | Stalled request bodies cannot hold a project's request slots | **Fixed** (F-31) | new `host.rs::a_request_body_that_stalls_gives_its_slot_back` (fails without the fix); `server_mode::idle_limited`, `HostConfig::request_body_idle` (30 s) |
| 10 | Lifecycle: delete, trash and restore leave no access; ids are not reused; backups not served | Pass | `lifecycle.rs::delete_removes_access_secrets_and_the_directory_and_leaves_the_record_with_the_last_head`, `::a_deleted_project_comes_back_from_the_trash_at_the_console_and_a_crash_after_deleting_is_finished`, `::backups_are_daily_kept_by_count_and_restored_at_the_console_only` (walks the contract table: no backup route); ids are 96 random bits from the system RNG and the catalogue key is unique |
| 11 | Export: secrets scrub complete against the current schema | **Fixed** (F-32, F-34) | new `pm-service/tests/export.rs::every_setting_has_a_decision_in_the_export_scrub` and `::every_table_has_a_decision_in_the_export_scrub` (fail when a setting constant or a table is added without a decision), `::rules_that_change_a_request_are_never_audited_in_the_clear_and_leave_a_scrubbed_export_hidden_and_off`; F-34 follow-up: `::an_export_without_secrets_drops_drafts_and_blanks_approvals_runs_and_callback_tokens`, `::every_computed_setting_key_has_a_decision_in_the_export_scrub`, `::the_audit_chain_holds_no_credential_whatever_the_action_was_given` |
| 12 | Second fresh sign-in; passphrase never logged (export, seal, import header) | Pass | `pm-api/tests/export.rs::an_export_with_secrets_needs_a_second_sign_in_after_the_request_and_is_audited_apart`, `::a_sealed_export_opens_only_with_its_passphrase_and_the_passphrase_is_nowhere` (greps every tracing line), `import.rs::a_sealed_file_needs_its_passphrase_and_the_passphrase_is_nowhere`; `Passphrase` has no `Debug` text and zeroes on drop; the server has no request-logging layer |
| 13 | Import: hostile corpus, table coverage, size and decompression limits | Pass | `pm-store/tests/import.rs` (12), `pm-store/src/import.rs::every_table_is_covered`, `pm-api/tests/import.rs`, fuzz target `project_import` (checked, not run under libFuzzer) |
| 14 | Import: time bound (`quick_check` had none) | **Fixed** (F-33) | new `pm-store/tests/import.rs::a_rebuild_that_runs_past_its_time_limit_is_stopped_and_leaves_nothing`; `RebuildLimits::max_time` (1 hour), `Watchdog` |
| 15 | Capture: write-only token, derived metadata, scope, rate and size limits | Pass | `capture.rs` (14 tests), `pm-store/tests/capture.rs`, matrix capture section |
| 16 | Capture: two copies of one project file share an instance id | **Fixed** (F-35) | the wire instance carries a per-machine id (`<home>/capture-machine`); `pm-api/tests/capture.rs::two_copies_of_one_project_file_on_two_machines_both_upload_fully`, `::an_upload_resumed_after_the_upgrade_does_not_duplicate_and_a_second_machine_starts_clean` |
| 17 | Egress floor: resolved addresses, DNS rebinding, `Sender::new` shares the network's handle | Pass | `pm-replay/tests/egress.rs::a_name_is_resolved_once_and_every_address_is_checked`, `::a_floor_attached_through_the_senders_own_network_holds_its_connections` (the step 4 regression test), `pm-service/tests/egress_floor.rs` |
| 18 | Egress floor: redirects | Pass (new test) | `egress_floor.rs::a_redirect_to_a_denied_address_is_a_new_send_and_is_refused`; `pm-replay` never follows a redirect |
| 19 | Egress floor: upstream proxies, plain HTTP through an allowed proxy, `--egress-allow` | Pass, residuals stated | `egress.rs::an_upstream_proxy_must_be_allowed_and_its_address_is_checked_too`, `egress_floor.rs::upstream_proxy_rules_need_the_administrators_allow_list`. Residual (accepted in F-23, owner acceptance pending): plain HTTP through an allowed HTTP proxy is resolved by the proxy; `--egress-allow` exempts loopback and the server's own addresses only, command line only |
| 20 | F-25 residual: other long synchronous handlers on async workers | Reduced | `GET /exchanges` (HQL), `POST /export/har`, `GET /audit/verify`, `GET /evidence/pack`, `GET /regress/export` now run on the blocking pool (`routes.rs`, `blocking`). Still inline: `coverage`, `report`, finding and approval lists and other handlers that read bounded or small sets |
| 21 | Connection-level timeouts before authentication | **Fixed** (F-37) | `listen.rs` `ConnectionLimits` (10 s head, 60 s idle) on every listener of `serve` and `ui`; tests `a_client_that_sends_a_partial_head_is_disconnected_within_the_bound`, `an_idle_keep_alive_connection_is_closed_after_the_idle_time`, `an_event_stream_and_a_slow_handler_outlive_the_idle_time` |
| 22 | No `unsafe`, process globals, install-home use in hosted mode | Pass | `no_process_globals.rs`, `no_install_home.rs`, workspace lint |
| 23 | Dependencies and advisories | Not run | `cargo deny` / `cargo audit` not installed here |

## Findings

| Id | Severity | Finding | Status |
| --- | --- | --- | --- |
| F-30 | Medium | `ProjectHost::get` ran the open inside the request future: a client that disconnected between "slot reserved" and "project open" left the reservation behind, so a member could use up `max_open_projects` with abandoned requests (every project then `503 busy`) | **Fixed**: the slow path runs as its own task (`get_slow`); test above |
| F-31 | Medium | A request that announces a body and never sends it held one of the project's 64 request slots (and a lease, blocking idle close) for ever; a member, or a stolen capture token, could make the project answer `503 busy` to everyone | **Fixed**: request bodies on project routes fail after 30 s without data (`idle_limited`); test above |
| F-32 | Medium | Request-changing match-and-replace rules (they add and swap tokens and cookies) and the values of session rules were written in the clear into the audit chain, which is never rewritten and travels in every export; an export "without secrets" also kept the rules | **Fixed** for new records and for exports: audit records hide them, the scrub hides them and switches such rules off. Residual: records written by earlier releases keep what they hold (see F-34) |
| F-33 | Low | A hostile project file could keep the import's `quick_check` running for a long time | **Fixed**: whole-rebuild time limit with an interrupt watchdog |
| F-34 | Low | An export without secrets still carried free-form or derived state that can hold a credential: `ui:replay` drafts, approval parameters, workflow run records (extracted variables), callback tokens (`oast_*`), and the earlier audit records of F-32 | **Fixed (2026-11-30, the recommended fix):** `ui:*` deleted, approval parameters/hash/summary blanked (pending or granted becomes denied), workflow run variable values blanked, callback tokens blanked; the audit chain is kept whole and tested to hold no credential. Residual: audit records of releases before F-32 keep what they hold; received callbacks and recorded traffic are evidence |
| F-35 | Low to Medium | Two copies of one project file shared the instance id and cursor kept in the file. With one token on both machines, the second copy's rows with the same local ids were acknowledged as duplicates and never stored (silent loss). Different tokens do not collide (the origin table is keyed by actor) | **Fixed (2026-11-30, the recommended fix):** instance = project instance + a random per-machine id in `<home>/capture-machine`; the first upload after the upgrade takes over the old instance's origins so nothing is stored twice. Residual: rows lost before the upgrade are not recovered |
| F-36 | Medium | A server administrator could create an invite into any project, with any role, and redeem it with a second account: this defeated "an administrator cannot add themselves to an existing project" (ADR-0023 section 3). The invite was recorded in the security log | **Fixed (2026-11-30, the recommended fix):** administrators grant (invite, set or remove a member) only in a project with no active owner; an administrator's invite is void if the project has an owner again at redemption; the console and the setup token remain the server-home authority (documented in `docs/server-mode.md`) |
| F-37 | Medium (availability) | `axum::serve` had no header-read or idle timeout, so unauthenticated connections that sent slowly held file descriptors | **Fixed (2026-11-30):** `ConnectionLimits` (head 10 s, idle 60 s, write progress 60 s, body 60 s; flags `--header-read-timeout`, `--idle-timeout`) on every listener; requests in flight are never idle |

F-23 to F-29 final statuses are in the threat model (status table after the Phase 3 review).

## Is the gate's "no open high-severity finding" condition met?

**For the 3.3 work: yes, with F-1 still pending the owner.** No high-severity finding is open for the project server: F-23 and F-24, the two
that were High, are closed (F-23 with the stated residuals, F-24 with its time bound now closed), F-25 to F-29 are Medium or Low and closed or
mitigated, and the new findings F-30 to F-33 are fixed, and F-34 to F-37 (Low to Medium) were fixed the same day with the recommended fixes (owner instruction 2026-11-30). Open and not high: the older ones listed in the Phase 3
review. **F-1 (High, documented and mitigated for the server) still needs the owner's acceptance and is `pending owner`; nothing in this file
records it, or any other finding, as accepted.** 3.4 and 3.6 are not built.

## What was added to the tree by this review

Code: `pm-api` (`host.rs` cancel-safe open, `request_body_idle`, `server_mode::idle_limited`, heavy handlers on the blocking pool),
`pm-service` (`rules::hide_request_values`, session audit masking, `export::scrub_rules`), `pm-store` (`RebuildLimits::max_time`, `Watchdog`).
Tests: as listed in the checklist. Docs: this file, the threat model, ADR-0023 step 9, the roadmap, the changelog and the hand-off.
