# Phase 3 security review (ADR-0022 step 9)

Done 2026-11-28 against the tree after ADR-0022 step 8. It is the "security review of login and authorization" the Phase 3
gate asks for (`docs/roadmap.md`), measured against the ADR's gate list and `docs/threat-model.md` section 9. The owner has not
signed off anything here: every acceptance field is `pending owner`.

**Update 2026-11-29:** the two findings this review left open for the owner's decision, F-4 and F-18, were fixed at the owner's
choice (sections "Findings" and "Is the gate's condition met?" below). F-1's acceptance is the only owner item left.

## Scope

In: `pm-accounts` (passwords, TOTP, recovery codes, sessions, throttling, tokens, passkeys and the WebAuthn verifier, OIDC),
`pm-api` (`server_mode`, `auth_api`, `passkey_api`, `oidc_api`, `oidc_http`, `route_perms`, `listen`, `tokens_api`, `mcp_api`, the
guard in `lib.rs`), `pm-tls` (server certificates, pins), `pm-service` (`access`, redaction and the send paths, approvals, the audit
log and checkpoints), `pm-policy` (audit chain), `pm-store` (what a project file holds), `pm-cli serve`.

Out: the interception proxy and the parsers (Phase 1 and 2 reviews), plugins and sandboxing (F-10), the hosted callback server
(3.6, not built), several projects per server (3.3, not built), the web UI beyond what the browser tests exercise.

## Method

1. Read the ADR's gate list and the threat model's section 9 and findings table, then the code behind each item.
2. For each item, find the test that proves it; where none did, write one (list below). Where a test or the code showed a gap, fix
   it with a test (small, focused), or record an open finding with severity and a recommendation.
3. Grep the new authentication code for `unwrap`, `expect`, `panic!` and unchecked slicing on input: none in non-test code of
   `pm-accounts` (webauthn, oidc, passkeys, login, users, token), `pm-api` (auth, passkey, oidc, server mode, tokens, mcp, listen);
   the slices in `parse_auth_data`, COSE and JWK parsing are length-checked first (and the CBOR decoder and verifier are fed random
   and mutated bytes by existing tests).
4. Dependencies: `cargo deny` and `cargo audit` are **not installed** in this environment and were not run (CI runs `cargo deny`
   per `deny.toml`). The new code adds no dependency; `h2` and `http` (already in the lock file) became dev-dependencies of `pm-api`
   for the HTTP/2 test.
5. Re-ran everything after the last edit (results in the report that came with this change).

## Checklist

Evidence is a test (`file::name`) or a file. **Fixed** means this review found a gap and closed it.

| # | Item | Result | Evidence |
| --- | --- | --- | --- |
| 1 | Every route and MCP tool in the matrix; no `Perm` missing | Pass | `pm-api/tests/matrix.rs` (every operation of the contract table x 6 callers, tools x 6), `route_perms::every_route_has_a_permission`, `contracts::route_table_matches_router`, `pm-mcp` `every_tool_has_a_permission`, `pm-service/tests/access.rs::every_perm_is_used` |
| 2 | Source-scan allow-list empty or accepted | Pass, reviewed | 16 entries reviewed: one removed (`ai_scan_tool` now asks `NotesWrite`), 15 accepted with reasons in ADR-0022 step 9 and in `tests/access.rs` |
| 3 | Session id entropy and hash-only storage | Pass (new test) | `pm-accounts` `a_session_id_is_never_stored_only_its_hmac` (256 bits; no table holds the id as text or bytes; the stored value is the keyed hash), `session_ids_are_random_and_returned_once` |
| 4 | Cookie flags, TLS and loopback | Pass | `pm-api/tests/server_mode.rs::cookie_flags_on_loopback_plain_http`, `::cookie_flags_over_tls_and_the_plain_name_is_not_accepted`, `::hsts_only_for_certificates_that_are_not_self_signed` |
| 5 | Rotation and revocation | Pass | `::a_pre_login_cookie_is_never_promoted`, `::changing_the_password_ends_other_sessions_and_renews_this_one`, `::sessions_list_revoke_and_sign_out_everywhere`; `pm-accounts` `memberships_demotion_ends_sessions`, `disabling_a_user_ends_their_sessions_and_sign_in`; an open stream ends when its session does (`still_valid`, every 2 s) |
| 6 | CSRF layers on every mutating route | Pass (new test) | `pm-api/tests/csrf_walk.rs::every_state_changing_route_refuses_a_request_without_the_csrf_layers`: every non-GET operation of the contract table (over 90), with and without the owner's cookie, 11 broken combinations (no or wrong `X-ProxyMind`, no `Origin`, another site, scheme or port, `null`, `Sec-Fetch-Site` cross-site / same-site / none) must be `403 csrf`; the right headers must not be. `::no_get_route_writes_to_the_project` (every GET route leaves the store unchanged apart from audit records of reads) |
| 7 | Host rule, DNS rebinding | **Fixed** | HTTP/2 requests (no `Host`, only `:authority`) were all refused: F-19. `server_mode.rs::an_http2_request_is_judged_by_its_authority_not_refused_for_having_no_host_header` (real `h2` client), unit test `an_authority_becomes_the_host_and_two_different_ones_are_refused`, existing `host_checks_use_the_allowed_list` |
| 8 | Login: user enumeration | Pass | `pm-accounts` `unknown_users_cost_a_dummy_hash_and_look_the_same` (unknown, malformed, disabled and known users: one error, one hash), `unknown_handles_are_throttled_like_real_ones`; `pm-api/tests/passkeys.rs` (indistinguishable refusals, decoy credential ids); OIDC takes no username. Timing: the dummy verification runs at the configured cost; passkey option timing differs by microseconds (HMAC against a lookup), not measurable over a network |
| 9 | Login: throttling | **Fixed** | F-17: checked on arrival, written after the hash, so 48 parallel guesses got 39 attempts past a throttle of 5. Now checked again under the hash slot and recorded before release. `a_burst_of_parallel_guesses_cannot_all_pass_the_throttle` (fails without the fix), existing `throttle_backs_off_exponentially_to_a_cap_and_never_locks_for_good`, `address_throttle_is_separate_and_not_reset_by_a_success` |
| 10 | Argon2 concurrency cap | **Fixed** | At most 4 hashes (64 MiB each) always; the queue was unbounded (each waiter held a thread of the pool that serves signed-in requests). Now 32 wait, the rest get 429: `a_flood_of_sign_ins_is_refused_when_the_hash_queue_is_full`, `gate_limits_concurrency` |
| 11 | TOTP replay, recovery codes | Pass | `totp_replay_is_refused_at_login`, `totp_accepts_one_step_either_way_but_not_two`, `recovery_codes_are_single_use_and_regeneration_invalidates_old_ones`; attempts on a pending sign-in are spent before the code is read (parallel guesses cannot exceed five) |
| 12 | Passkey counter, RP id, challenges | Pass | `pm-accounts` `passkey_tests.rs` (clone refused and audited, zero counters, origin, RP id hash, single-use challenges bound to who asked, uniqueness of credential ids), `webauthn/tests.rs` (captured real ceremonies, refusals), `pm-api/tests/passkeys.rs` |
| 13 | Setup token lifetime and single use | Pass (new test) | `setup_token_expires_and_only_the_newest_works`, `a_setup_token_works_once_even_when_requests_race_with_it` (8 racing requests: one account); setup served only over TLS or from the machine itself (`before_setup_only_the_setup_endpoints_answer`) |
| 14 | OIDC: `redirect_uri` exact, `iss` pinning, RFC 9207, `aud`, `azp`, `nonce`, `exp`, `iat`, PKCE, JWKS fetch and cache, algorithm allow-list, owner never from claims | Pass | `pm-api/tests/oidc.rs`: `a_token_that_is_not_exactly_right_is_refused` (wrong `iss`, slash, `aud`, `azp`, no `nonce`, expired, future `iat`, `alg: none`, HS256 with the client secret), `the_iss_response_parameter_stops_a_mix_up`, `a_discovery_document_with_another_issuer_or_a_plain_http_endpoint_is_refused`, `only_a_path_on_this_origin_is_followed_and_the_redirect_uri_is_fixed` (the provider double rejects a `redirect_uri` that is not exact and checks PKCE S256), `state_is_single_use_and_bound_to_the_browser_that_started_it`, `keys_are_never_fetched_from_a_url_in_the_token`, `a_token_from_an_unknown_key_refetches_the_key_set_once_and_rotation_works`, `a_group_claim_gives_tester_or_viewer_and_never_owner_or_administrator`, `an_owner_needs_a_local_way_in_to_link_or_use_a_provider`. Open: F-21 (Low) |
| 15 | Tokens: HMAC storage, shown once, scope and ceiling, expiry, revocation on owner change, absent from logs and audit | Pass, one fix | `pm-accounts` token tests, `pm-api/tests/tokens.rs`, `server_mode.rs::{expiry_revocation_and_the_owners_state_take_effect_on_the_next_request, no_token_reaches_a_log_the_audit_trail_or_an_error}`. **Fixed:** names `assistant` and `ai-scan-N` (F-14); single-user streams now end on revocation (F-15, `an_event_stream_opened_with_a_token_ends_when_the_token_is_revoked`); agent-token REST reads redacted and own approvals only (F-16, `an_agent_token_reads_redacted_findings_and_only_its_own_approvals`) |
| 16 | Audit chain: v1 and v2, key handling, checkpoint signing, tail truncation | Pass, schedule added | `pm-service/tests/audit_v2.rs`: old logs verify, v2 fields protected, a rebuilt chain fails the keyed check, `a_checkpoint_catches_truncation_and_rewriting_and_forgery_is_refused` (tail cut detected with an exported checkpoint; forged and foreign-key checkpoints refused). **Added:** the server's schedule (every 100 records, hourly while the log grew, at shutdown on Ctrl-C and `SIGTERM`, `require_keyed`): `the_server_checkpoint_schedule_signs_only_when_the_log_grew`, `pm-cli/tests/serve.rs::serve_never_makes_the_interception_ca_and_signs_a_checkpoint_when_it_stops` |
| 17 | Server key handling and backup advice | Pass | `server.key` 0600, refused when others can read it (`serve.rs::a_server_key_other_users_can_read_is_refused`), HKDF per purpose, never in Debug, logs or answers; advice in `docs/server-mode.md` ("The audit log, its checkpoints and the keys"). Open: F-22 (Low) |
| 18 | Secrets absent from the project file, logs, audit detail, answers and exports | Pass (test extended) | `server_mode.rs::no_password_secret_or_token_reaches_a_log_a_body_or_an_error` covers password, TOTP, recovery, setup, session, pending, passkey and OIDC flows and now also every table of the project store, the audit log and its verification, checkpoints, a JSON report, the regression export, findings, approvals, status and ROE; OIDC `oidc.rs::no_client_secret_code_verifier_or_token_reaches_an_answer_a_log_or_the_audit_trail` |
| 19 | TLS: no plain HTTP beyond loopback, pinning, certificate reload, never the interception CA | Pass | `pm-cli/tests/serve.rs::unsafe_combinations_are_refused_before_anything_is_opened` (also: `--proxy` only on loopback), `server_mode.rs::{a_pinned_client_connects_and_a_wrong_pin_fails_hard, the_server_certificate_keeps_its_key_across_restarts, handshake_failures_and_stalls_do_not_end_the_accept_loop}`, `pm-tls` `server.rs` reload test; the serve test checks that no `*-ca.*` file is made and `pm-tls/src/server.rs` has no CA code path |
| 20 | F-1 documented, F-2 fixed | Pass | `docs/agents.md`, ADR-0005; `pm-service/tests/safe_open.rs` |
| 21 | F-5 placeholder host binding | **Fixed** | below |
| 22 | Matrix: every route and tool present | Pass | item 1 |
| 23 | Panics on attacker-controlled input | Pass | method item 3 |
| 24 | Dependencies and advisories | **Not run** | `cargo deny`/`cargo audit` are not installed here; CI runs `cargo deny` |

## Findings

Full text, status and the owner's acceptance fields are in `docs/threat-model.md` section 8. Severity as defined there.

| Id | Severity | Finding | Status |
| --- | --- | --- | --- |
| F-5 | Medium | Placeholders unredact toward any in-scope host. Real risk: an injected agent or a lower-role user carries host A's cookie to in-scope host B (a different app, or a host that reflects headers). Fix: a placeholder remembers the hosts its secret was seen on (`redact_from`), and a send toward another host is refused before the gate and, as defence in depth, left literal by `unredact_for` in every send path (replay, race, group, identity logins, macros, session handling, stream and WebSocket replay, scans) | **Fixed** |
| F-14 | Medium | A token could be named `assistant` or `ai-scan-N` and so be registered as a built-in actor (write an AI scan's report; the assistant takes the token's role) | **Fixed** |
| F-15 | Low | Single-user token event streams not closed on revocation | **Fixed** |
| F-16 | Medium | Agent-token REST reads of actor-less routes unredacted; `GET /approvals` showed every actor's approvals with a person's raw request | **Fixed** |
| F-17 | Medium | Throttle passed by parallel guesses; unbounded queue of hash waiters | **Fixed** |
| F-19 | Medium (availability) | HTTP/2 over TLS refused by the host rule | **Fixed** |
| F-18 | Medium | Identity credentials not bound to a host: an agent may send an identity's cookies and headers to any in-scope host | **Fixed 2026-11-29.** Identities carry `hosts` (migration 28), filled at capture; each entry covers the host and its subdomains (no public-suffix list in the workspace, so the registrable domain is not guessed); a send that would apply an identity toward another host is refused and audited at `Service::apply_identity`, the one place credentials enter a request (and early in the gate); only people edit the list. Tests: `pm-service/tests/identity_hosts.rs` and others, see the threat model |
| F-4 | Medium, High if exposed | Unauthenticated exposed proxy listeners (`ui`, `proxy`); closed for the project server (`serve --proxy` loopback only) | **Fixed 2026-11-29** (the allow-list). `allow_clients` per listener, enforced at accept; a listener beyond loopback does not start without one; `ui`, `proxy`, saved listeners and the container image covered. Not done: destination limits for non-loopback clients and `Proxy-Authorization` (optional hardening). Tests: `pm-proxy/tests/client_filter.rs`, `pm-cli/tests/allow_clients.rs`, `pm_core::allow`, see the threat model |
| F-20 | Low | No CLI to verify a keyed log off the server | Open |
| F-21 | Low | Provider endpoints may be private `https` addresses | Open |
| F-22 | Low | Server key: no env or keychain source, no rotation | Open |
| F-1, F-3, F-6, F-8 to F-13 | as before | Statuses re-stated in the threat model | see there |

No critical finding. No high finding was found by this review that is not already in the table; F-1 (High) is documented and
mitigated, not removed.

## Is the gate's "no open high-severity finding" condition met?

**For the identity, access and server work this review covers: yes once the owner accepts F-1, and not before.** (On 2026-11-28
there were two things to accept or build, F-1 and F-4; the owner chose to build F-4 and F-18, and both are done.)

- **F-1 (High)** is documented (`docs/agents.md`, ADR-0005) and mitigated for agents that are given a `pm3_` token instead of the
  install token and for a server on another host or OS user, but an agent that runs as the same OS user as `proxymind ui` can still
  read the install token and the project file. The threat model counted "documented" as resolving it; the owner has to say so.
- **F-4 (Medium, High if exposed)** was "wanted before gate" in the threat model's own table and is **built** (2026-11-29): a client
  allow-list in the accept loops of every proxy listener and of the `ui` API listener, a listener setting (`allow_clients`), the CLI
  flags, the API contract and the Listeners page. A listener beyond loopback does not start without an entry and any-address is an
  explicit, warned-about choice, so the exposed-listener case is no longer open by default. What is left is optional hardening
  (destination limits for non-loopback clients, `Proxy-Authorization`).
- **F-18 (Medium)** is **built** (2026-11-29): identities are bound to the hosts their credentials were captured on (and their
  subdomains), refused rather than approved, edited by people only.

**What remains for the owner at this gate: F-1's acceptance** (documented, mitigated for agents given a token and for a server on
another host or user, not removable for the same OS user). Nothing here records it as accepted: its field is `pending owner`.
Everything else that is open is Low or not gating (F-20 to F-22, and the older Medium findings that the threat model lists as
not gating).

## What was added to the tree by this review

Code: `pm-ai` host-bound redaction; `pm-service` (send-path checks, `approvals_for`, `audit_checkpoint_if_new`, `audit_system`,
`run_audit_checkpoints`, `load_or_create_signing_key`, scan tool permission); `pm-accounts` (reserved token names, hash queue,
throttle under the slot, `TokenFile::is_live`); `pm-api` (`unify_host`, `shown`, event-stream watch for tokens); `pm-cli serve`
(checkpoint key and schedule, `SIGTERM`, loopback-only `--proxy`); `pm-store` (`total_changes`, `all_text`, for tests).
Tests: see the table above. Docs: this file, the threat model, ADR-0022, `docs/server-mode.md`, `docs/agents.md`, the changelog
and the hand-off.

## What was added on 2026-11-29 (F-4 and F-18)

Code: `pm-core` (`allow`: `AllowList`, `ClientFilter`); `pm-proxy` (`allow_clients` on `ListenerConfig`, the filter in `run_mode`,
`run_filtered` / `run_socks5_filtered` / `run_transparent_filtered`, held-back listeners); `pm-api` (`listen::FilteredListener`,
`PUT /identities/{name}/hosts`); `pm-cli` (`--allow-client`, `--proxy-allow-client`, `identity hosts`); `pm-identity` (`hosts`,
`host_matches`, `normalize_host`); `pm-store` (migration 28, `IdentityRow.hosts`); `pm-service` (`apply_identity`,
`check_identity_host`, `identity_hosts_set`, the backfill). Tests: `pm_core::allow`, `pm-proxy/tests/client_filter.rs`,
`pm-api` `listen::tests`, `pm-cli/tests/allow_clients.rs`, `pm-service/tests/{listeners_allow,identity_hosts}.rs`,
`pm-service` `identity::tests`, `pm-identity` and `pm-store` unit tests, the access tests and matrix (`docs/access.md`,
`docs/access-matrix.md`), the browser test (Listeners and Authz pages). Docs: the threat model, this file, ADR-0022's step 9 note,
`docs/{agents,capture,mobile,ci,server-mode,releasing,roadmap,handoff}.md`, the changelog. Not run here either: `cargo deny` and
`cargo audit` (no new dependency was added).
