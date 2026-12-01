# Changelog

All notable changes to ProxyMind. Versions follow [semantic versioning](https://semver.org/); before 1.0, a minor
version may change project files, APIs and the CLI.

## Unreleased

### Added

- **The hosted callback server: DNS, HTTP and the API** (ADR-0024 step 1; roadmap 3.6). A new crate, `pm-oastd`, and `proxymind oast-host`: a separate process that keeps callbacks for several projects in a database of its
  own (`oast.db`), without a project file or the project server. `oast-host run` answers DNS for a delegated zone over UDP and TCP, serves HTTP callbacks (the same `200 ok` on any path or Host) and an authenticated API on its
  own listener (`GET /v1/info`, `GET /v1/interactions` as a long poll with a cursor, `POST /v1/ack`, `GET /healthz`; loopback only for now). A callback is stored only when its id verifies under its project's key; anything else
  is counted and dropped. Projects and tokens are administered on the host (`project add|list|suspend|resume|remove|rotate`, `token create|revoke|list`, `status`, `limit set`): `project add` prints an enrollment string once
  (API URL, token `pm3_oast_...`, project id key), tokens are stored as an HMAC, expire (90 days by default, one year at most) and belong to one project, and a suspension or revocation takes effect at once. Limits: 14 days
  retention (24 hours after an acknowledgement), 20,000 interactions and 50 distinct per id per project, 64 KiB per interaction, 20 stored per source and minute, a 2 GiB database cap, response rate limiting for DNS, caps on
  connections, one writer behind a bounded queue; what a cap keeps out is counted and the next answer says `dropped`. Tests: an in-process harness with a real server on loopback, an isolation matrix for two projects (lists,
  cursors, acknowledgements, ids, unknown and revoked tokens), flood and limit tests, and a source scan that keeps the crate free of `pm-service`, `pm-store` and outbound connections. SMTP, HTTPS and the client side follow
  in later steps; lab mode (`proxymind oast-server`) is unchanged.

- **The pure pieces of the hosted callback server** (ADR-0024 step 0; roadmap 3.6). In `pm-oast`, with no listener, database or process yet and lab mode (`proxymind oast-server`) unchanged: `ids` (correlation ids of 32
  base32 characters with 128 secret bits, derived and verified offline with a keyed MAC; case-insensitive; a wrong key, `kid`, epoch or day, or one flipped bit, fails), `dns_zone` (authoritative answers for one zone: A, AAAA,
  NS, SOA, `_acme-challenge` TXT, `REFUSED` outside it, never recursive, never over 512 bytes), `dns_tcp` (TCP framing with its limits), `rrl` (response rate limiting per /24 or /56 prefix with an injected clock and
  bounded memory), `http_reader` (a sans-I/O request reader: 16 KiB head, 16 KiB body, bytes kept exactly as received) and `smtp_session` (a sans-I/O SMTP session that answers `550` at `RCPT` for an address that carries
  no valid id, with the recipient, message and line limits). Tests: unit tests, golden DNS packets, proptest (a new dev-dependency of `pm-oast`) and four new fuzz targets (`oast_dns_query`, `oast_http_head`,
  `oast_smtp_session`, `oast_id`) in the Nightly matrix.

- **Security review of shared work** (ADR-0025 step 5; roadmap 3.4; `docs/security-review-3.4.md`). A checklist against the ADR with the evidence for each claim, F-38 to F-41 in the threat model with their
  statuses (closed), and three fixes found on the way: the hourly comment limits (a viewer's 20, an agent token's 30) could be passed by a burst of concurrent requests (F-42; the place is now taken in the same step as the
  check and given back when the comment is refused); a viewer's edits were not metered although each keeps a revision for good (F-43; 60 an hour); a comment on an invented scanner-lead key ran a passive scan over up to
  20,000 exchanges every time (F-44; at most one in ten seconds for the project). F-45 (Low: a viewer can confirm that a guessed `@handle` is a working member) is open for the owner's decision. New tests: source scans that keep
  comment text out of log lines, debug prints and events (`pm-service/tests/shared_work_logs.rs`), a scan of the shared-work UI for HTML sinks, links, `eval`, polls and browser storage, and a manual load run
  (`pm-service/tests/shared_load.rs`, `#[ignore]`): with 200 comments a minute and 20 presence streams running, the recorder kept its 2,000 exchanges a second and the proxy never waited more than 5 ms.

- **The web UI for shared work** (ADR-0025 step 4; roadmap 3.4). A comment thread on the exchange open in HTTP history, on a finding and on a scanner lead (Issues, "Discuss"): author, role and agent badges, an
  internal or shared marker, edited and deleted state, plain-text rendering (markup in a comment or a quote is shown as characters), the audience choice for owners and testers, `@name` autocomplete and a toast for
  the person mentioned, "Quote selection", edit with a revision history, delete and an owner's purge, and the secret flow: a shared comment that holds a password is warned about, refused with the redacted text
  shown, and stored redacted, kept internal or edited. An assignee picker and work state on findings and Organizer rows, "assigned to me" filters, "My work" on Overview and an "open for you" badge, with a
  toast when something is assigned to you. Presence: header avatars for the others on the team's work pages, a tag on the exchange or finding they have open, row initials on Findings, the page reported only
  when you move (one update a second at most), a per-person opt-out in My account and an owner's switch under Projects → Members. Everything arrives from the event stream (`comments`, `assignments`, `presence`
  topics); viewers and single-user mode get no assignment or presence screens. `ApiError` carries the answer's body, and the event stream can be reopened (`reopenLive`) so a setting turned back on takes effect.
  **Fix:** an evidence pack no longer fails its scope check once a project has a comment or an assignment: their audit records name a `finding:3` target, which was read as a request sent outside the rules.

- **Presence** (ADR-0025 step 3; roadmap 3.4). Who on the team is looking at what right now, over the event bus, in memory only (no table, nothing exported or audited). A person is present while their event stream with the
  `presence` topic is open (the first event is `hello` with their per-tab `presence_id`; the stream's two-second wake is the heartbeat and a sweep drops an entry nobody stamped for 30 s, so there is no client timer);
  a tab says what it shows only when the view changes, `PUT /presence` with a page from a fixed list and an optional exchange or finding id, never a URL or a title; two tabs are one row. Owners and testers who are
  people only: viewers and agents neither appear nor see. On by default, with a per-person opt-out (`PUT /auth/preferences`, `presence_share`, kept in `server.db`, new migration `user_prefs`; `GET /auth/me` shows it) and an
  owner's switch for the project (`PUT /presence/settings`, the setting `presence.enabled`, audited). New `Perm` `PresenceUse`, routes `GET`/`PUT /presence`, the `presence` event topic (`PresenceChanged`, coalesced to
  one event per person per 250 ms), limits (200 entries, 8 streams per person, 2 updates a second per tab and 30 a minute per person). Single-user mode has no presence. The web UI for it is ADR-0025 step 4.

- **Assignment of findings and Organizer items** (ADR-0025 step 2; roadmap 3.4). One person (an owner or tester who is a member, never a token, agent, plugin or viewer) holds an item, with a work state
  `open`, `in_progress`, `review`, `done` that is separate from a finding's verdict. Owners and testers assign, reassign, unassign and move state (`GET /assignments`, `GET /assignments/members`,
  `PUT /assignments/{kind}/{id}`; `assignee=me&state=open,in_progress` is "my work"); viewers and agents cannot read or change any of it, and there is no MCP tool. A demotion to viewer, a removal or a
  disabled account releases the person's items (one event and one `assignment_released` audit record each; a project opened later is swept too). New `Perm`s `AssignmentsRead` and `AssignmentsWrite`
  (people only), the `assignments` event topic (ids, handles and states, owners and testers only), audit records `assignment_set`, `assignment_state` and `assignment_released` with no free text, and the
  notifier kinds `assignment_changed` and `comment_added` (off until an integration lists them; ids and handles only, never a title or comment text). An export keeps assignments; an import keeps the rows
  with the holder cleared, the old handle as a label and the state reset to `open`. Store migration 32 (`assignments`). The web UI for it is ADR-0025 step 4.

- **Comments on exchanges, findings and scanner leads** (ADR-0025 step 1; roadmap 3.4). A flat plain-text thread per target, for people and agents: owners and testers write internal comments
  (shared per comment), **viewers may now comment** on what they can read (always for everyone, 4 KiB, 20 an hour), agents add internal notes (`comment_list` and `comment_add` MCP tools, 2 KiB, 30 an
  hour, wrapped as untrusted content when read). A comment for everyone that holds a secret is refused with `422 secret_in_shared_comment` and a redacted preview (`accept_redacted` stores the redacted
  text), and every comment is redacted again at read for viewers and agents; placeholders are never expanded. Edits keep revisions, deletes leave tombstones, an owner can purge a comment's text, `@handle`
  mentions resolve against the members. New `Perm`s `CommentsRead`, `CommentsWrite`, `CommentsModerate`; seven routes (`GET/POST /comments`, `/comments/counts`, `/comments/check`, `PATCH/DELETE
  /comments/{id}`, `/comments/{id}/history`); the `comments` event topic (ids, handles and state words, filtered by role, audience and scope); `ScanIssue.issue_key`; audit records with the byte length and
  never the text. An export without secrets replaces comment text with a marker and drops revisions; an import clears authors. Store migration 31 (`comments`, append-only `comment_revisions`). The web UI
  for comments is ADR-0025 step 4. A viewer token may now `POST /comments`.

- **Fixes for the four open findings of the 3.3 review (F-34 to F-37).** F-36: a server administrator who is not an owner of a project can invite into it, and
  change or remove its members, only while the project has no active owner (the recovery case); otherwise `403 project_has_owner`, and an administrator's invite
  is void if the project has an owner again when it is redeemed (the console `set-owner` and the setup token stay the server-home authority). F-37: every listener
  of `serve` and `ui` has connection limits before any sign-in (a request head within 10 s, an idle keep-alive connection at most 60 s, a response that makes no
  progress for 60 s, a request body that stops for 60 s; HTTP/2 keep-alive pings), new flags `--header-read-timeout` and `--idle-timeout` (seconds, 0 = off);
  event streams and slow handlers are in flight, never idle. F-35: capture uploads go under the project instance plus a per-machine id kept in
  `<home>/capture-machine` (0600), so two copies of one project file on two machines both upload fully under one token; the first upload after the upgrade takes
  over the old instance's history, so nothing is stored twice. F-34: an export without secrets also deletes every `ui:*` setting (Replay drafts), blanks approval
  parameters, hashes and summaries (a pending or granted approval becomes denied), blanks workflow run variable values and callback tokens, and keeps the audit
  chain whole (a new test reads it for credentials). New dependencies of `pm-api`: `hyper`, `hyper-util` and `tower-service` (already in the build through axum).
  Threat-model F-34 to F-37 are closed; acceptance fields are unchanged.

- **Security review of the project server** (ADR-0023 step 9; `docs/security-review-3.3.md`). Fixes: an abandoned request no longer leaks a project slot (F-30), a stalled request
  body no longer holds a request slot (F-31, `request_body_idle`), request-changing match-and-replace rules and session rule values are no longer written into the audit chain
  and are hidden (and the rules switched off) in an export without secrets (F-32), the import has a time limit (F-33), and `/exchanges`, HAR export, audit verify, the evidence
  pack and the regression export run on the blocking pool. New threat-model findings F-30 to F-37 (F-34 to F-37 open, none high); tests that fail when a setting or table is added
  without an export decision; a redirect test for the egress floor.

- **Project switcher and per-project UI** (ADR-0023 step 8). In server mode the web UI addresses the selected project: a switcher in the header lists the projects
  you are a member of, the choice is in the address as `?project=<id>` (links, reloads and the back button keep it; with none, the default project and the unprefixed
  routes are used), and the app talks to `/api/v1/projects/{id}/…` for it. Switching closes the old event stream, opens the new project's and starts the app again, so
  nothing of the old project stays on screen. Your role, and so the sidebar and the viewer's read-only controls, is per project. The Projects page gains Open, a
  project's members and invites (for any project you own) and the selected project's capture section; a person with no usable project gets an empty state that says how to
  get one. Single-user mode is unchanged. No new dependency, no server change.

- **Capture upload** (ADR-0023 step 7; threat model F-27 closed). A tester's machine keeps its proxy, CA, rules and intercept queue and replicates its **local project**
  to a server project: `proxymind capture set --server URL --project ID --token-env VAR` (written to `<home>/capture.json`, 0600), `capture push`, `capture status`,
  `capture off` and `capture clear`, and a background sync in `ui`, `proxy` and the desktop app (debounced, with a growing pause after an error; the local project is the
  offline buffer, and what was recorded while offline goes up when the server is back, with its recorded times). New token kind **`capture`** (`pm3_capture_…`, acting as
  `capture:<name>`; migration 7 of `server.db` rebuilds `tokens`) whose only permission, the new `Perm::TrafficCapture`, reaches `POST /capture` and `GET /capture/cursor` of
  its own project and nothing else (the access matrix drives every route and tool with one). The body is a stream of length-prefixed frames
  (`application/vnd.proxymind.capture`: a JSON header and the **raw bytes** of each request, response, WebSocket message or stream, so recorded bytes are never normalised),
  committed in batches as it arrives. The server **derives** method, path, host, port and status from the bytes (`pm_http::summary`), ignores and counts what the client
  claimed, stamps `source` capture, the token's actor and the uploader's address, clamps the time, and with the project setting `capture_in_scope_only` (default on, owners
  change it with `PUT /capture`) drops out-of-scope rows and counts them. An origin table in the project file (migration 30 of the project schema) makes a retry or a killed
  upload resume without duplicates. Limits: 64 MiB a record (refused whole), 32 MiB a request unless it holds one record, a per-token rate (`429`), the project's quota
  (`507`); host limits `max_capture_batch`, `max_capture_record`, `capture_records_per_min`, `capture_bytes_per_min`. The Setup page has a capture section (sync status on a
  tester's machine, settings and uploaders on a server) and the token form offers `capture`. New routes `GET/PUT /capture`, `GET /capture/sync`; fuzz target `capture_frames`.
- **Import by rebuild** (ADR-0023 step 6; threat model F-24 closed). A server administrator (a person, fresh sign-in) imports a project file, or a sealed one with
  its passphrase, as a **new project** (`POST /projects/import`, Projects page, `proxymind server project import`). The file is never opened as a project:
  it is read in quarantine (read-only, immutable, defensive mode, no triggers or views), refused unless its schema is exactly what this release makes
  (extra triggers, views, virtual tables, a page count that lies, a damaged page, wrong types, a blob that decompresses huge or does not match its hash), and
  a new file is written row by row through typed readers, with a **new project id**, the traffic byte for byte, listeners dropped, schedules, workflow
  triggers and integrations off, the assistant's address and key variable reset, live approvals denied and no trust record (the project opens in safe mode).
  The file's audit log is kept as a read-only segment, vouched for by the new chain's first keyed record and checked by `GET /audit/verify`. The upload is
  streamed to disk with a limit (`max_import_bytes`, 2 GiB), the catalogue state `importing` is cleaned up after a crash, and a test fails when a migration
  adds a table or column the import does not know. New `Perm::ProjectsImport`, host limit `max_import_bytes`, migration 29 (imported audit tables), fuzz
  target `project_import` in the Nightly matrix.
- **Export, sealed export and seal at rest** (ADR-0023 step 5). A project's owner (a person with a fresh sign-in; testers and viewers get 403, tokens are
  refused) exports the whole project file (`POST /projects/{id}/project/export`, Projects page): a consistent copy that opens as a project, with identity
  credentials, session macros, upstream proxy passwords and workflow secrets scrubbed unless `secrets: true`, which needs a **second sign-in** (the first
  request is recorded and answers `second_sign_in_required`; sign in again and repeat it). Recorded traffic is never changed. With `passphrase` the file is
  sealed (`.pmlock`: Argon2id and ChaCha20-Poly1305, as `proxymind project lock`); the passphrase is in no log, audit record or error. Each export is
  recorded in the project's audit chain and the security log (distinctly for secrets) and carries a signed checkpoint of the chain, also sent in the
  `X-ProxyMind-Checkpoint` header with the file's SHA-256. `POST .../seal` archives a project and replaces its file with a passphrase-protected one
  (checked by opening it again; plaintext and backups removed; the server never holds the key), `POST .../unseal` brings it back as archived after
  checking it. New `Perm` entries `ProjectExport` and `ProjectSeal`; new project state `sealed` in the Projects page; `Accounts::with_hash_slot`;
  `pm_store::verify_project_file`.
- **Project lifecycle, quotas and backups** (ADR-0023 step 4; threat model F-25 closed for its limits, F-28 mitigated). Server administrators create
  projects (UI, `POST /projects`, console) and see every project's metadata (`GET /admin/projects`); owners rename, archive, unarchive and delete
  theirs (new Projects page; fresh sign-in; delete goes to a 7-day trash with a security-log record holding the chain's last head, and trash expiry
  removes the backups with it); administrators suspend and set quotas. Per-project size quota (10 GiB; `507 storage_quota` at the limit, reads and
  deletes keep working, 90% and 100% notices), a free-disk watermark, daily backups kept by count (also before a migration and a delete), restore
  at the console only, caps on running scans and outbound connections, and scheduled work skipped when the person who vouched left the project.
  New console commands `proxymind server project archive|unarchive|suspend|unsuspend|delete|restore|backups|backup|purge|quota|set-owner|limits`;
  new `Perm` entries `ProjectsCreate`, `ProjectArchive`, `ProjectDelete`. Fixed: a `Sender` made by `Sender::new` did not enforce the egress
  handle attached to its own network at connect time. Console commands no longer pay for the sign-in dummy hash.
- **A catalogue of projects and a host that serves several** (ADR-0023 step 3; threat model F-25 and F-26, mitigated). One
  `proxymind serve --accounts` process now serves many projects: `server.db` has a `projects` table and a `project_trust` table
  (F-2's records, no longer `project-trust.json`), a managed project lives in `projects/<id>/project.pmproj` with its own `home/`
  (integration secrets, model keys, evidence key: a hosted project reads and writes nothing in `~/.proxymind`), and each project's
  audit chain has its own key. A `ProjectHost` opens a project on first use after the membership check, keeps at most
  `max_open_projects` (16) open (least recently used idle one closes, `503 busy` with `Retry-After` when all are in use), closes
  an idle one after 15 minutes unless it has a running scan, attack, AI scan or workflow, or an enabled schedule, trigger or
  integration (resident: opened at start), and limits each project's in-flight requests (64) and event streams (16). Searches
  run on the blocking pool: a heavy search in one project leaves another's p95 under 200 ms (measured about 3 ms). `serve
  --accounts` without `--project` starts with an empty catalogue; with `--project FILE` the file is registered in place under its
  current id as the default project, so memberships, tokens and trust survive. New console commands `proxymind server project
  create --name N --owner USERNAME --roe FILE` and `proxymind server project list`. `GET /api/v1/projects` lists the projects you are
  a member of with state, size and exchange count (never opening one); an invite names its project. The isolation matrix
  (`crates/pm-api/tests/isolation.rs`) runs every operation and MCP tool as six callers against two projects and a missing one. See
  `docs/server-mode.md` ("Several projects"). Not yet: creating, archiving and deleting through the API and the UI, quotas, backups
  (step 4); model keys and integration secrets a one-project server kept in the install home are not carried over.
- **Egress floor and hosted-mode refusals** (ADR-0023 step 2; threat model F-23, closed). A project server holds a floor under every
  project's rules of engagement: loopback, link-local and cloud metadata addresses, unspecified, multicast and reserved ranges, the
  server's own addresses and whatever the admin lists are refused, on the **resolved** address (IPv4-mapped, NAT64, 6to4 and ISATAP forms
  checked as the IPv4 address they carry), inside the connect path of every sender, so replay, race, scans, crawl, workflows, proofs,
  identity logins, stream and WebSocket replay, integrations, the assistant and OIDC discovery are all held to it and a redirect, a
  hostname override or a rules change gets around nothing. RFC 1918 and unique-local ranges stay allowed. Upstream proxy rules name only
  hosts in `egress.upstream_allow` (none by default). New: `Policy::set_floor`, `pm_replay::Egress`, server settings
  `GET`/`PUT /api/v1/auth/settings/egress` (server admin, fresh sign-in, audited), `proxymind serve --egress-deny` and
  `--egress-upstream-allow` (and `--egress-allow ADDRESS`, command line only, to exempt loopback or the server's own address for something such as a local identity provider). On `serve`, listeners, the browser, plugins and plugin hooks, Collaborator listeners and the update settings
  are refused with a clear `403` (the access matrix shows them denied for everyone). Single-user mode is unchanged: no floor, every one
  of those works. An integration's "allow private destinations" needs the admin on a server. See `docs/server-mode.md`.
- **A project is addressed in the URL** (ADR-0023 step 1). Every project route is also served as
  `/api/v1/projects/{project_id}/<route>`; `GET /api/v1/projects` lists the projects you belong to (the one project the server
  serves, today). The legacy `/api/v1/<route>` paths answer as before (the server's project for a session, the token's own for
  a token, `403 not_a_member` for a signed-in non-member) and, in server mode, now carry `Deprecation: true` and a `Link` to the
  canonical form; single-user mode serves both forms with no deprecation. A project that is malformed, unknown, not served here
  or not yours answers one and the same `404 project_not_found`. Handlers take a `ProjectCtx` (a source scan fails on any that
  reaches the service another way), a `Principal` carries the project it was authorized for and `Service::require` and the
  audit writer refuse another project's principal. The route table has a scope column (`server` or `project`), OpenAPI lists
  each project operation under the canonical path with the unprefixed one `deprecated`, and `docs/access-matrix.md` has a
  project axis. MCP has one endpoint per project (`POST /api/v1/projects/{project_id}/mcp`, no project argument on any tool),
  `proxymind mcp --server URL --project ID`, `proxymind login URL --project ID` and `servers.json` entries per (server,
  project) (entries without a project keep working); event streams are per project. The web UI and both SDKs still use the
  legacy paths. Finding F-29 below came out of the matrix, and F-23 to F-28 are in `docs/threat-model.md` as open.
- **Client allow-list for listeners beyond loopback** (threat model F-4; Phase 3 gate). Every proxy listener (HTTP, SOCKS5, transparent; the main one and
  those added in the UI or API) has `allow_clients`: IP addresses and CIDR ranges, IPv4 and IPv6 (a mapped IPv4 address counts as IPv4). A client
  outside the list is disconnected at accept, before a byte is read or written, counted in the listener's status (`refused_clients`) and logged
  once per ten seconds with its address; allowed connections are untouched (byte-exact). The default is explicit: an empty list is accepted for a
  loopback address only, a listener on `0.0.0.0` or any other reachable address does not start without an entry, and `0.0.0.0/0` / `::/0` allow
  every client only when written (the Listeners page, the CLI and the audit record all say so). `proxymind proxy --allow-client`,
  `proxymind ui --allow-client` (the web UI and API listener, which still needs the token and the localhost `Host`) and `--proxy-allow-client`
  (the proxy of `ui`); `PUT /proxy/listeners` validates it; the Listeners page has an *Allowed clients* column and a warning; the container
  image allows the private ranges. A project saved before this setting, with a listener beyond loopback, is not started after the upgrade (its
  status says why) until a person adds allowed clients. Agents cannot change listeners (people only, no MCP tool). New `pm_core::allow`.
- **Identity credentials are bound to hosts** (threat model F-18; Phase 3 gate). An identity records the hosts its credentials may be sent to
  (`IdentityInfo.hosts`; pm-store migration 28). Capture fills it from the exchange's host; each entry covers that host and its subdomains
  (no public-suffix list: a person who wants the parent domain writes it). A send that would apply an identity toward another host is refused
  (not an approval) at the one place credentials enter a request, `Service::apply_identity`, which every send path uses (replay, scans, crawl,
  authz checks, fuzzer, workflows, proofs, health checks, AI scan, race, group, WebSocket replay), and early in the gate; it is audited as
  `identity_host_refused`. Only people edit the list (`PUT /identities/{name}/hosts`, `proxymind identity hosts`, Authz page → Edit hosts); agents
  read it. Identities saved before are filled in once from their capture exchange, health check and login recipe, and one with no known host
  applies nowhere until a person adds a host. Capturing again on another host starts the list over with that host.
- **Sign in with an identity provider (OIDC) on the project server** (ADR-0022 step 8, roadmap 3.1). Any OpenID Connect provider
  (Keycloak, Entra ID, Google, GitLab, Okta, Authentik) can be configured by a server administrator (Users & invites → Identity
  providers, with a Test button; the client secret is sealed under a key derived from the server key and shown as `********`) and
  appears as "Sign in with …" on the sign-in page, on invites and on the re-authentication dialog. Authorization code flow with PKCE
  S256, a fixed `redirect_uri`, discovery from the issuer (which must match exactly), ID tokens verified with ring (RS256, ES256,
  EdDSA; never `none` or `HS*`; keys only from the discovery document, cached, refetched once per 30 s for an unknown key id), the
  `iss` response parameter (RFC 9207), `aud`, `azp`, `exp`, `iat`, `nonce` and optional `acr`/`amr`. State, nonce and verifier are
  server-side behind a ten-minute single-use `SameSite=Lax` state cookie; errors redirect with a fixed code and echo nothing from
  the provider. A person is `(iss, sub)`; joining is by invite (an invite can be redeemed through the provider; an owner invite
  cannot), with optional, off-by-default auto-create for listed email domains (viewer) and linking by verified email (never for owners
  or administrators). A group claim can give tester or viewer, never owner or administrator; an owner or administrator can use a
  provider only with a local passkey or password and authenticator, and provider settings need a fresh local sign-in. Account page:
  link and unlink identities (the last way to sign in cannot be removed). New routes under `/api/v1/auth/oidc`, `GET /auth/state`
  lists the enabled providers, `pm-accounts` migration 4, an access-matrix update, an in-process fake provider for the tests and an
  OIDC section in the browser test. No new dependency. See `docs/server-mode.md`. Not done: SAML, SCIM, back-channel logout, refresh
  tokens and userinfo.
- **Passkeys on the project server** (ADR-0022 step 7, roadmap 3.1). Sign in with a passkey (WebAuthn: fingerprint, face, PIN or a
  security key; user verification always required) instead of a password and authenticator app, which stays as the fallback. The
  verifier is our own, on ring, with a strict bounded CBOR decoder (ES256, EdDSA and RS256; no OpenSSL and no new dependency: the
  `webauthn-rs` tree would add 96 crates and a second crypto stack), tested with captured real ceremonies, RFC vectors and a
  software authenticator for every refusal. Account → Passkeys adds, renames and removes them (removing ends your other sessions;
  an owner's last second factor is protected); the sign-in page has "Sign in with a passkey", with or without a username (options
  for names without a passkey carry decoy ids, so they do not reveal accounts); the setup page and invites offer a passkey
  (an account with no password at all), and `reset-owner`'s setup URL does too. The RP id is the host name of `--public-url` (never an
  IP address; loopback-only servers offer `localhost`); renaming the server invalidates passkeys (documented). A counter that does not
  grow is refused and written to the security log as a possible clone. **Require a passkey** (Users & invites, administrators): accounts
  without one may sign in by password and authenticator only to add one, accounts with one cannot use a password. **Enrolment links**:
  an owner or administrator makes a one-time link (an hour, shown once, `#enrol=…`) for someone who lost every way in, a passkey-only
  user included; it ends their sessions and tokens and replaces how they sign in. New routes under `/api/v1/auth` (passkey login,
  setup/invite/enrolment-link with a passkey, `passkeys`, `settings/passkey-required`, `users/{id}/enrolment-link`), `GET /auth/state`
  and `/me` say what the UI needs, `pm-accounts` migration 3, an access-matrix update, a browser test with Chromium's virtual
  authenticator. See `docs/server-mode.md` ("Passkeys"). Not done: attestation, browser autofill, listing unused links, OIDC (step 8).
- **Roles and memberships on the project server** (ADR-0022 step 6, roadmap 3.2, threat model F-5 half and F-7). Owner,
  tester and viewer are now enforced: every public service method that takes an actor asks for a permission first (56
  permissions in `docs/access.md`, a source-scan test fails on a method that does not), the API checks each route and
  the MCP endpoint each tool, and an actor the server did not register is a viewer. A viewer reads history, findings,
  reports and events with secrets replaced by placeholders and cannot send, write or configure; a tester cannot change
  the ROE, network, integrations, keys or members; a token is never above tester and an owner's token still cannot approve.
  A demotion or removal takes effect on the next request (sessions end, tokens follow), and an open event stream closes.
  New: `GET/PUT/DELETE /api/v1/auth/members`, a Members panel, the last owner is protected, audit records of every
  request carry the account, token or session and address, per-user secret placeholders, event topics by role, approvals
  that record who asked (tester: own tokens only; ROE `approvals.require_other_person` for four eyes and
  `approvals.testers_decide_team`), `docs/access-matrix.md` (every route and tool for six kinds of caller, tested), and a
  browser test (invite a viewer, promote, remove). A viewer token may now call the read MCP tools. `pm-store` migration 27.
  Not done: binding a placeholder to its host (F-5), the server's checkpoint schedule.
- **Tokens for agents, CI jobs and plugins, and a bridge to a project server** (ADR-0022 step 5, threat model B2.2 and
  F-1). `proxymind token create --kind agent|ci|plugin --name claude [--role tester|viewer] [--tier-cap active_safe]
  [--expires 30d]` makes a `pm3_<kind>_<64 hex>` token (shown once; stored only as an HMAC), `token list` and `token
  revoke <id>` manage them. In single-user mode they live in `~/.proxymind/tokens.json` (owner-only, refused when others
  can read it) and a running `proxymind ui` accepts them as `Authorization: Bearer` next to the unchanged install token;
  a request with one acts as `agent:claude` (or `ci:`, `plugin:`), never as you and never as a name the client picks. In
  server mode (`proxymind serve --accounts`) they belong to an account, work only while its owner is an active member, take
  the lower of their ceiling and the owner's role, and are made in the new Account → API tokens panel, with
  `POST /api/v1/tokens`, or on the server host with `proxymind token … --server-home DIR --user NAME`. A token's tier cap
  is enforced by the policy gate before scope and the rules (also for approved actions); a viewer's token can only read.
  People manage tokens, tokens never do. `proxymind login https://host [--pin sha256:…]` verifies a server (public
  roots, or the pin of a self-signed certificate; a mismatch fails hard) and saves its address, pin and your token
  (`servers.json`, owner-only); `proxymind logout` forgets it. `proxymind mcp --server https://host` is a stdio bridge to
  the server's new MCP endpoint (`POST /api/v1/mcp`), so an agent on another machine gets the tools of a local MCP
  agent, as its token's actor, with scope, tiers, approvals, redaction and untrusted tagging unchanged. The Tokens panel is
  on Account (server mode) and About (single-user mode). `proxymind mcp --actor …` is unchanged. See `docs/server-mode.md`
  and `docs/agents.md`.

### Changed

- **Internal: a project's `Service` can be closed** (ADR-0023 step 0). `Service::start_background` starts what `proxymind ui`, `serve` and the
  desktop app run beside a project (scheduler, workflow triggers, integration notifier, audit checkpoint ticker, project and ROE watchers,
  the proxy) and `Service::shutdown` stops it and frees the project's threads, connections and memory; per-user redactors are no longer
  leaked. No change for users.

### Security

- **`/api/v1/authz/...` was treated as an account endpoint** (threat model F-29, found while adding the project axis to the access matrix).
  On a project server the guard decided "is this an account endpoint" with a prefix test that also matched `/api/v1/authz/check`, `results`,
  `candidates` and `matrix`: a signed-in person who is a member of nothing got past the membership check on those routes (and, as a viewer, could
  read `GET /authz/results` and `/authz/candidates`), and an agent token was refused routes its role allows. The test now checks the path
  boundary (`/api/v1/auth` or below), and the matrix drives every project route as a member of nothing. Tokens can now use the authz routes
  their role permits (`docs/access-matrix.md`).
- **Phase 3 security review of the project server** (ADR-0022 step 9; `docs/security-review-phase3.md`, threat model findings
  F-14 to F-22). Fixed: **secret placeholders are bound to the hosts their secret was seen on** (F-5): a placeholder shown for
  `a.example.com` is refused in a send to `b.example.com` (before the gate, with an error naming it) and is never filled in toward
  another host by any send path; **sign-in throttling** could be passed by parallel guesses (the counters were written after the
  password check) and the queue for password hashes was unbounded: the throttle is now checked again under the hash slot and a
  flood gets `429` at once; **HTTP/2 over TLS was refused** by the host rule (no `Host` header, only `:authority`), which locked
  browsers out of a TLS server; a **token named `assistant` or `ai-scan-N`** could act as a built-in actor (now refused); **REST reads
  by agent tokens** of findings, the model and similar routes are redacted like MCP, and `GET /approvals` shows a token only its
  own approvals (it showed a person's pending request with real cookies); an **event stream opened with a token** now ends when the
  token is revoked in single-user mode too. Added: the project server signs an **audit checkpoint** every 100 records, hourly while
  the log has grown and at shutdown (Ctrl-C or `SIGTERM`), keeps its signing key beside `server.key`, requires a keyed chain, and
  `serve --proxy` accepts loopback addresses only. New tests: a CSRF walk over every state-changing route and a check that no `GET`
  route writes to the project, a real HTTP/2 request, burst and flood tests for sign-in, the checkpoint schedule, a serve shutdown
  test, and a secrets grep that now also reads the whole project store and the exports. Open at the review: identities (cookies and
  headers) were not bound to a host (F-18) and exposed `ui`/`proxy` listeners had no client allow-list (F-4): both are fixed since
  (see Added), leaving the Low findings F-20 to F-22.
  Not run: `cargo deny` and `cargo audit` are not installed in the build environment.

- **Credentials for agents that are not the human** (threat model B2.2, F-1, F-3; ADR-0022 step 5). Until now a script
  or agent using the REST API had to hold the install token and so was the human. A `pm3_` token is a separate,
  narrower credential: its own actor in the audit log, a role ceiling, an optional tier cap the gate enforces, an
  expiry (30 days by default, one year at most), last-use and use count, and revocation that takes effect at the next
  request (in server mode also when the owner is disabled, removed or demoted). A token cannot create, list or revoke
  tokens and cannot use the account endpoints. In server mode, requests with a bearer token and no session cookie
  skip the browser-only CSRF checks (they have no ambient credential); with the session cookie they get the full ones.
  Honest limit: an agent that can read the install token or the project file as your OS user is still you (F-1); give
  agents a token, or run the server on another host.

- **The audit log records more context and can be checkpointed** (threat model F-6, ADR-0022 step 2). New audit
  records (version 2) also carry who and where: the project, and, once accounts exist, the user, token, session and
  client address; these are part of each record's hash, so changing any of them fails `proxymind audit verify`. Logs
  from earlier versions still verify, and new records follow them in the same chain (the project file gets a schema
  update, so an older ProxyMind will refuse to open it). `proxymind audit checkpoint -o FILE` writes a signed
  checkpoint (record count, head hash, time) and `proxymind audit verify --checkpoint FILE` uses it to detect records
  cut off the end or a log rewritten before it; `verify` now also reports version 1 and 2 counts, the key check and the
  checkpoint status (also in the web UI's Audit log page and `GET /audit/verify`), and evidence packs include the
  latest checkpoint when there is one. Honest limits: in single-user mode the checkpoint key lives in your home
  folder, so code running as you can still sign a new one; keep the exported file somewhere it cannot write. A keyed
  chain (HMAC under a key the file's writers do not hold) is built in for the project server and is off in single-user
  mode.

- **A project that came from somewhere else now opens in safe mode** (threat model F-2, ADR-0022 step 0). A project
  file can carry extra proxy listeners (even on `0.0.0.0`), upstream proxy rules, match-and-replace rules, scheduled
  scans, workflow triggers, session macros, a model server address and the rules of engagement that decide what counts
  as in scope. Until now opening it started all of that. Now ProxyMind keeps a record in your home folder
  (`project-trust.json`, never in the project) of which projects it trusts. A project this installation created is
  trusted, and stays trusted when you change it yourself. Any other project, and any trusted project whose file is
  changed by something else, opens in safe mode: extra listeners are not started, scheduled scans do not fire, workflow
  triggers do not run, upstream proxy rules, client certificates and hostname overrides are not applied (traffic goes
  direct), rewrite rules are not applied, session rules and macros are ignored, the assistant makes no call, and agents,
  plugins and the AI scan cannot send anything (the scope the gate checks was written by the file's author). The web UI
  shows a banner on every page with "Review and trust this project" and a review page that lists the rules of
  engagement, listeners, upstream and rewrite rules, schedules and triggers before you confirm; `proxymind project
  status` and `proxymind project trust` do the same in a terminal; the desktop app uses the same path. Only a person
  can confirm (agents can read the status with the new MCP tool `project_trust_status`, 88 tools; an agent's attempt is
  an audited denial). Scheduled scans and triggers then run as you, whatever name the file says created them.
  **Projects you already have** ask for one confirmation the first time they open after this update (there is no
  honest way to tell them from a download): run `proxymind project trust` or click the banner. New API:
  `GET /project/trust`, `POST /project/trust`; `/status` has `safe_mode`.
- **A saved model API key is bound to the server it was saved for.** A project file that points the assistant at another
  address can no longer receive your key (or the traffic): the key, and an environment-variable key too, is sent only to
  the server you confirmed by saving the key or the assistant settings. A key saved by an older version is bound the
  next time you save the assistant settings (the error message says so).
- **Documented: the policy gate does not contain an agent that can run commands as you** (threat model F-1).
  `docs/agents.md` now says what the gate covers (agents that reach ProxyMind only through MCP) and what it does not
  (an agent with a shell or file access can read the API token, edit the project and the audit table, and read the CA
  key), with the two ways to run agents safely: without shell and file tools, or ProxyMind as a different user with
  only the MCP pipe given to the agent.

### Added

- **Project server: `proxymind serve --accounts`** (ADR-0022 step 4, `docs/server-mode.md`; a preview, roles and agent
  tokens come with the next steps). The web UI's server for several people: accounts with a password and an
  authenticator app instead of the install token, browser sessions (`__Host-pm_session`, `Secure`, `HttpOnly`,
  `SameSite=Strict`; a random id of which only a hash is stored; idle 8 hours, absolute 7 days; a new id at every
  sign-in), CSRF checks on every state-changing request (`X-ProxyMind: 1` and a matching `Origin`, or
  `Sec-Fetch-Site: same-origin`), an allowed-hosts list, a sign-in within ten minutes for sensitive actions, one-time
  setup of the first owner (a URL printed on the console, served over TLS or from the machine itself only), invites,
  sign-out everywhere and account administration under `/api/v1/auth/`. The server refuses to listen beyond loopback
  without TLS. Three ways to get TLS: your own certificate (`--tls-cert`, `--tls-key`, reloaded when the files change),
  a reverse proxy (`--behind-proxy --trusted-proxy IP`, forwarded headers believed only from that address), or a
  self-signed certificate whose key is reused at every start and whose pin (`sha256:` and the base64 SHA-256 of its public
  key) is printed; `pm_tls::server::PinVerifier` is the client side that fails hard on any other key. `proxymind server
  reset-owner` prints a new setup URL and ends every session. In server mode the install token and `/auth?token=` do not
  work; single-user mode (`proxymind ui`, the desktop app) is unchanged. API handlers now take the actor from the
  request (`Me`) instead of one actor fixed at start. New routes are in `docs/api/openapi.json` and the generated
  types. Not yet: roles enforced in the service (every member acts as a human), `pm3_` tokens, passkeys, OIDC.

- **Web UI for the project server** (ADR-0022 step 4, `docs/server-mode.md`, "The web UI"). In server mode the UI starts
  with the one-time setup screen (`/#setup=…`), the invite screen (`/#invite=…`) or the sign-in (password, then an
  authenticator code or a recovery code; first-time TOTP enrolment with a QR code and the secret as text; recovery codes
  shown once with copy and download). A lost session returns to the sign-in and back to the same page; actions that
  need a recent sign-in open a re-authentication dialog and are repeated once; an account without a role in the project
  gets a clear screen. New navigation entries, server mode only: Account (who you are, sessions, password, authenticator,
  recovery codes, sign out) and, for administrators and project owners, Users & invites (disable, enable, reset second
  factor; create, copy and revoke invites). Single-user mode looks and behaves as before. `POST /auth/login/enrol` and
  `POST /auth/totp/begin` now also return `qr_svg`. A browser test (`ui/tests/e2e-server.mjs`, run by `npm run
  test:e2e`) starts `proxymind serve --accounts` and walks setup, enrolment, invites, sign-out, wrong password, sign-in
  with a code and with a recovery code, session loss and re-authentication.

- **Integrations** (roadmap 3.5, `docs/integrations.md`). Settings → Integrations, `/api/v1/integrations`,
  `proxymind integration list|test|send-finding`. **Jira, GitHub, GitLab:** "Create issue in…" on a finding makes an
  issue (title, severity, CWE/OWASP from the issue library, proof summary, reproduction requests, exchange ids, the
  ProxyMind finding id) and keeps its key and URL on the finding (`issue_links`, migration 25); sending again is
  refused unless you update the same issue. **Slack and webhooks:** notifications for finding proven, finding status
  changed, scan finished and a findings summary, from the event bus, with a per-integration rate limit, bounded retries
  with backoff and a delivery log with the last error. Webhook payloads are versioned (`"v": 1`) JSON, optionally signed
  `X-ProxyMind-Signature: sha256=<hmac>`. **Safety:** everything sent is redacted like agent views; tokens are never in
  the project file (a private file in the home folder, or `env:NAME`), never returned, logged or audited; requests use
  ProxyMind's sender with TLS verification always on, no redirects, and refuse private, loopback and link-local
  destinations unless allowed per integration (metadata addresses never); integrations that came with a project file
  stay off until a person turns them on in this installation; only people configure or send, agents may list names
  (new MCP tool `integration_list`, 87 tools).
- **`proxymind ci`: scanning in a pipeline** (roadmap 3.7, `docs/ci.md`). One command checks a rules-of-engagement file
  (required) and that the target is in scope, logs in the identities it is given (`--identity-file` with `${ENV_VAR}`
  references, `--identity`), imports an API description (`--openapi`), discovers content, crawls, runs the active scanner
  with a profile, proves what it can, and compares the findings with a **baseline** (`--baseline`, `--write-baseline`).
  Findings are keyed by a stable fingerprint (`v1|issue|METHOD|normalised path|insertion point`, hashed; no ids or
  times) so the same bug matches across runs, projects and pull-request environments; "fixed" findings are only
  reported. Outputs: **SARIF 2.1.0** (`partialFingerprints` for GitHub code scanning, `baselineState` new, unchanged and
  absent, an invocation that says whether the run finished), **JUnit** (a test case per finding and per step) and a
  **JSON** summary, plus a short summary on stdout. **Exit codes:** 0 no new findings at or above `--fail-on` and
  `--min-severity`; 1 new findings (wins over 2); 2 the run could not finish (ROE invalid or target out of scope,
  target unreachable, login failed, budget spent, checks skipped by the rules unless `--allow-skipped`, nothing to
  scan): never reported as clean, and the files are still written. Safety: CI acts as the new actor kind **`ci`**
  (`ci:pipeline`) with its own ROE section `tiers.ci`: reads and safe GETs are allowed, scan probes need
  `active_intrusive: allow`, destructive-tier checks are left out unless allowed, and **nothing is ever approved**:
  what needs approval is skipped and reported. `--max-requests` and `--budget-minutes` are hard caps; the target's TLS
  certificate is verified unless `--insecure` (printed); a fresh in-memory project is used unless `--project`, and even
  then listeners, schedules and workflow triggers in the file are not started and its network settings, session rules
  and OAST settings are ignored (threat model F-2); credentials from the environment are kept out of every output.
  Examples for GitHub Actions and GitLab CI in `examples/ci/`. Adds `ActorKind::Ci` and `tiers.ci` to the ROE (and its
  JSON schema), `pm_tools::ci` (fingerprints, baselines, outputs) and `proxymind roe show` lists CI's tiers.
- **HTTP/3 (QUIC)** (roadmap 2.4, ADR-0021). Write `HTTP/3` in a request line (Replay's Protocol selector does it) and
  the request is sent over QUIC with `quinn` and `h3` on the rustls build ProxyMind already uses. HTTP/3 is shown,
  stored and edited as text like HTTP/2 (`HTTP/3` as the version, `host:` for `:authority`, pseudo-headers in the
  Inspector), so rules, intercept, identities, search, the scanner, the Fuzzer, workflows, agents (`replay_send`) and
  History work on it unchanged; the History detail shows the protocol. Nothing switches protocol by itself. The same
  guards as every send apply: the policy gate, the resolved addresses are checked and the QUIC sockets connect to
  exactly those addresses (DNS-rebinding protection), the server name is the host, `--verify-upstream` and client
  certificates are honoured, timeouts and a 64 MB body limit. QUIC cannot pass through an HTTP or SOCKS5 proxy, so a
  host that an upstream rule sends through one is **refused** for HTTP/3 with an explanation, never sent direct. History
  and Replay show an **offers HTTP/3** chip when a response advertises `h3` in `Alt-Svc`, with **Send with HTTP/3**. A
  new response preset, **Remove HTTP/3 advertisements (Alt-Svc h3)**, drops the `h3` alternatives (other `Alt-Svc`
  values stay; off until a person adds it; History keeps the server's original response) so redirected clients don't
  move to QUIC past the proxy. Not yet: a QUIC listener for clients in transparent mode (block UDP/443 instead,
  `docs/capture.md`), HTTP/3 in race and parallel sends, a connection pool, WebSockets over HTTP/3. Adds 18 crates
  (all MIT or Apache-2.0), fuzz target `http3_text`.
- **Workflows: saved chains of steps** (roadmap 2.2). A workflow is a named chain of `match`, `extract`, `transform`,
  `send` and `assert` steps that works on a current exchange: log in, read a token out of the answer, call an API with
  it, assert on the result. `extract` reads a regex group, a JSON pointer, a header, a cookie or a hidden HTML input;
  `transform` applies the editor's encodings, decodings and hashes (now also in `pm_tools::transform`, with test vectors
  shared with the browser's tests) or fills a template; `send` builds a request from a template with `{{variables}}`,
  or resends the current one with edits (set header or parameter, replace text). Every send goes through the same gate
  as Replay (scope, risk tier from the payload, approvals, rate limits, identity, audit) and is recorded in history as
  `workflow`; a send that needs approval pauses the run and continues from that step once approved, without sending
  the earlier steps again. Runs are stored (the newest 200) with each step, the variables, the exchanges sent and the
  assertion results, and update the page through a new `workflows` event topic. A workflow runs on demand (the
  Workflows page, History's right-click **Run workflow…**, `proxymind workflow run`, `POST /workflows/{id}/run`, MCP
  `workflow_run`), by itself on new proxied exchanges that fit its first `match` step (off by default, only a person turns
  it on, editing the steps turns it off, runs off the proxy path from the event bus with a per-minute cap), and on each
  result of a Fuzzer attack (**Workflow on each result**). Limits: 50 steps, 20 sends and 2 minutes per run, and no
  loops. Agents can list, read and run workflows (templates and secret-looking values hidden) but not create, edit or
  switch triggers. See `docs/workflows.md`. Needs a project migration (a new table; older ProxyMind versions cannot
  open the project after).
- **Raw TCP and TLS streams are recorded and can be replayed.** Protocols that are not HTTP (databases, mail, SSH,
  a custom protocol), arriving through a CONNECT tunnel, SOCKS5 or a transparent listener, are still relayed byte for
  byte, and now each connection is also stored as a **stream**: target, client, start and end, bytes each way, TLS or
  plain, how it ended, and its chunks in order with direction and time (up to 16 MB per stream; after that the bytes are
  relayed and counted only, and the stream is marked cut). A protocol inside TLS that is not HTTP is no longer an error:
  after interception the decrypted bytes are recorded as a TLS stream, and ALPN values other than `h2` and `http/1.1`
  are passed to the target. The same recording settings as for HTTP apply (only in-scope, only chosen devices); TLS
  pass-through tunnels stay unrecorded. New **Streams** page (Proxy, next to WebSockets history) with a text and a hex
  view, search inside a stream and live updates; **Replay stream** sends the client's chunks (edited if you like) to
  the same target on a new connection and records what comes back. Replay is a send like any other: the target must be
  in scope, agents need approval for sending bytes, and it is audited. API: `GET /streams`, `/streams/{id}`,
  `/streams/{id}/chunks`, `POST /streams/{id}/replay`; MCP tools `stream_list`, `stream_get` and `stream_replay`; a
  `streams` event topic. Needs a project migration (new tables; older ProxyMind versions cannot open the project after).
- **SOCKS5, transparent mode and per-host upstream proxies.** A listener can now be a **SOCKS5 server** (Setup,
  "3. Proxy listeners": type SOCKS5, optionally with a username and password). curl `--socks5-hostname`, browsers and
  Android SOCKS apps can use it; their web traffic, including HTTPS and HTTP/2, is recorded and changed by your rules,
  hooks and the intercept queue just like proxy traffic, and other protocols (SSH, databases) pass through untouched and
  unrecorded. Only CONNECT is served: BIND and UDP are refused. On Linux an HTTP listener can be **transparent**: with
  an iptables or nftables redirect, a device or program with no proxy settings is sent through ProxyMind to wherever it
  was going (HTTPS by its server name, HTTP by its Host header); the option is greyed out on macOS and Windows, which
  are not supported yet. The single upstream proxy became an ordered list of **upstream rules** (Settings, Network):
  per host name, wildcard or CIDR range, go direct or through an HTTP or SOCKS5 proxy, each with its own login; the
  first match wins and the page can tell you which rule a host would use. Older projects load unchanged. As before,
  ProxyMind connects to the address it checked against the denied networks unless a rule lets the proxy resolve names.
  New guide: [docs/capture.md](docs/capture.md) with the iptables and nftables commands, SOCKS5 client examples and
  upstream chains.
- **Plugins can change traffic in flight (plugin API 2).** A plugin that says `api: 2` in its manifest lists the
  permissions it needs (`hooks.request`, `hooks.response`, `checks.passive`, `checks.active`, `panels`,
  `history.read`) and may only use those. A new plugin, or an update that asks for different permissions, stays off
  until you accept them on the Plugins page (or with `proxymind plugin accept`). A *request hook* or *response hook* is
  a small program ProxyMind keeps running in the plugin sandbox; it sees each matching in-scope message (by host,
  path, method and content type) after your match-and-replace rules and before the intercept queue, and may replace it,
  or drop a request. What it returns is sent exactly as given. A hook that is slow, crashes or answers nonsense is
  skipped and the original goes through (or is blocked, if the plugin asks for that); five failures in a minute pause
  it until you resume it. The Plugins page turns hooks on and off, reorders them, pauses and resumes them and shows
  recent failures, live. History keeps the browser's version beside what was sent, and the Changes tab names the
  hook. Streamed (server-sent events), WebSocket and over-8 MB messages are not given to hooks. Includes the
  `sign-request` example (adds an HMAC `X-Signature` header), Python and TypeScript helpers, and
  [docs/plugins.md](docs/plugins.md). Existing plugins keep working unchanged.
- **Set up a phone or tablet from a QR code.** The Proxy setup page has a new *Phone or tablet* section with the
  address to open on the phone (built from this computer's network address and the proxy's port), a QR code for it, and
  the proxy address to enter in the phone's Wi-Fi settings. The proxy itself serves that page, so it works before the
  phone has any proxy setting: it offers the CA certificate as `.crt` and `.pem` downloads with its fingerprint and
  short Android and iOS steps. Once the phone's proxy is set, `http://proxymind.setup/` shows the same page. These
  requests are never forwarded or recorded. If the proxy only listens on this computer, the section says so and how to
  add a listener on all interfaces. New guide: [docs/mobile.md](docs/mobile.md) (Android 14 and later, iOS, which apps
  trust a user certificate).
- **See and filter traffic per device.** History records which device (client address) each request came from, shows
  it in a new *Client* column, and can filter by it, also in the query language (`client:192.168.1.23`,
  `client:"Pixel 8"`). You can give an address a name on the Proxy setup page. *Record only* a chosen device or devices
  to keep just their traffic in history (other devices are still proxied). Also in the API (`/setup/mobile`, `/devices`,
  `client` on `/exchanges`, `record_devices` on `/history/recording`). Existing projects are upgraded on opening;
  older rows simply have no client.
- **Inline transforms in the Replay and Intercept editors.** Select text and URL-, Base64-, HTML-entity-, hex-,
  Unicode-escape- or JSON-string-encode or decode it, or hash it (MD5, SHA-1, SHA-256), with a before-and-after
  preview, chaining, an Undo list and Ctrl+Z (Ctrl+Shift+T or Alt+Shift+T opens the menu). Runs in the browser.
- **gRPC and Protobuf traffic is readable and editable.** Requests and responses with a gRPC, gRPC-Web (also the
  base64 text form) or Protobuf content type get a **Protobuf** view in HTTP history, Replay and the Fuzzer: one field
  per line, nested messages indented, strings and numbers shown the way they most likely were meant (a number can
  also be read as signed, zigzag, float or double in a comment). A gRPC call with several messages shows each one, and
  gRPC-Web trailers or a `grpc-status` header show the call's status. No `.proto` file is needed; field names are
  not part of the wire format, so fields show as numbers.
- **Edit and replay a gRPC call.** Opening a gRPC request in Replay shows the head as text and the message as
  editable Protobuf text. Sent unedited, the original bytes go out untouched; edited, the text is turned back into
  Protobuf, framed again, and Content-Length is fixed (HTTP/2 requests get none added). Messages that were compressed
  are sent uncompressed after an edit. Race and Send group carry the message too.
- **A Protobuf tool in the API and for agents:** `POST /api/v1/tools/protobuf/decode` and `/encode`, an MCP tool
  `protobuf_decode` (agents get the text as untrusted content, with secrets replaced), `request_protobuf` and
  `response_protobuf` on `GET /api/v1/exchanges/{id}`, and `body_b64` on `replay_send`, `race_send` and `replay_group`
  for bodies that are not text.
- The demo shop has a small gRPC call (`/grpc/demo.Greeter/SayHello`) to try this on, and the decoder has a fuzz
  target that runs nightly.
- **History keeps both sides when a rule or an edit changed the traffic.** The record itself still shows what the
  server saw and sent: the request as sent to the server and the response as the server sent it. When a
  match-and-replace rule or an edit in the intercept queue changes a request, History also keeps the request as the
  browser sent it; when it changes a response, it keeps the copy the browser received. It lists what changed them (the
  rule's comment or a short description, or "intercept editor"). Edited rows show an *edited* mark in a new column;
  the exchange has **Original request** and **Delivered response** views and a **Changes** view with a line-by-line
  diff for each changed message. Find them with `is:modified` in the query bar. A rule that matches but leaves the
  bytes as they were records nothing. What goes over the wire is unchanged; only the record is richer. Scans, passive
  checks, proofs, reports and evidence keep reading the server's response, so a rule that removes a security header
  for the browser does not make a check report it missing. Also in the API (`request_original`, `response_delivered`,
  `changes` and `diffs` on `GET /api/v1/exchanges/{id}`, `modified` on history rows) and for agents, whose view of an
  exchange shows them with secrets replaced and marked as untrusted content. Existing projects are upgraded on
  opening; older rows simply have none of these. Evidence packs and reports still embed the server's response and the
  request as sent.

## 0.2.0 (2026-11-15)

First release since 0.1.0. Everything below ships in it; the version number did not change while it was prepared.

### Changed

- **Cloud models are allowed by default.** Most people use a cloud model (Anthropic, OpenAI) with the Assistant and the
  AI scan, so the rules of engagement now allow them unless they say `data.allow_cloud_models: false`. Secrets are still
  replaced before any model sees traffic (`redact_before_llm`, on by default). Engagements whose data must stay on the
  machine set `allow_cloud_models: false` and only local model servers (Ollama, LM Studio, vLLM) are used, as before.

### API contracts

- **An OpenAPI document for the REST API,** generated from the Rust types (`docs/api/openapi.json`, `cargo xtask contracts`).
- **Typed clients.** The same command generates TypeScript types (`ui/src/api-types.gen.ts`, `sdk/typescript/src/types.gen.ts`)
  and Python `TypedDict`s (`sdk/python/proxymind/types.py`) from the API description. The TypeScript SDK exports them and
  its methods return them; the Python SDK's methods are annotated with them. Types only: no runtime change.
- **Every MCP tool's input schema now comes from the Rust types** the server reads the arguments into, so what an agent
  is told and what the server accepts cannot differ. The schemas of 65 tools were written by hand before. As a result
  an argument a tool does not list is now refused with an error naming it (14 tools already did this); `history_grep`
  lists all the history filters it always accepted, and `scan_active` lists two checks it already ran.
- **The OpenAPI document now covers every route of the REST API** (175 operations): each one lists its query
  parameters or request body and what it answers with. 125 answer with a full schema; the rest say in words which keys
  they return, or are downloads and the event stream. A test fails if a route is added or removed without the document
  following. Nothing the API accepts or returns has changed.
- **Agents see 8 more fields, by name.** `history_search` now lists `status_class`, `hide_ext`, `annotated`, `identity`,
  `hypothesis_id` and `text`, and `scan_task_start` lists `browser` and `record_findings`. They already worked, but the
  tool descriptions did not mention them, so agents never used them. The input schemas of these 14 MCP tools
  (`history_search`, `scan_task_start`, `engage_*`, `ws_send`, `replay_send`, `authz_check`, `model_get`, `proof_run`,
  `finding_create`, `finding_update`) are now generated from the same Rust types as the API, so they cannot drift
  apart again, and they carry the real limits (for example `max_requests` 1 to 2000).

### Live events

- **Typed events on the event stream.** `GET /api/v1/events?topics=exchanges,findings` streams `event: <topic>`,
  `id: <seq>`, `data: <json>` for the topics `exchanges`, `findings`, `scans`, `proofs`, `intercept`, `approvals`,
  `audit`, `collaborator`, `websockets`, `fuzzer` and `ai_scan` (`topics=all` for every topic you may read; list `counters` to get the old event too).
  Events carry ids and short summaries only, are sent after the change has been saved, and an agent only receives
  those for hosts in scope, with secrets in host names replaced. A client that falls behind gets one `resync` event
  and should refetch what it shows; an unknown topic is a 400. Without `topics` the stream is unchanged (a
  `counters` event), but it now follows the new events instead of querying the project every 700 ms, and `/status`
  counts rows instead of loading them.
- **The UI updates from server events.** Intercept, Collaborator and WebSocket views no longer poll: a held
  request, a callback or a new WebSocket message shows as soon as the server reports it.
- **Scans, the Fuzzer and AI scans update from events too.** New `scan_state_changed` (every state change of a
  crawl-and-audit task), `fuzzer_progress` and `ai_scan_changed` events (ids and state words only, at most one per
  250 ms per run, the final state always sent) replace the last progress timers: no page polls any more. Agents
  only receive scan and fuzzer events for runs they started.

### Performance

- **Content search uses a full-text index.** History text search checks only the exchanges a trigram index
  names as candidates, then verifies them as before, so results are unchanged: over 100,000 exchanges a search
  that scanned 5,000 bodies (0.9 s) takes about 1 ms. New traffic is indexed in the background in batches, so
  recording keeps its speed; exchanges not indexed yet are always checked. Existing projects are indexed in the
  background after upgrading. Regex and inverted searches still scan.
- **History queries with content terms use the full-text index.** `req:`, `resp:` and `any:` terms (alone, with
  other terms, or in an `OR` of content terms) load only the exchanges the index names, then evaluate them as
  before, so results and paging are unchanged: `resp:"user996@shop.test"` over 30,000 exchanges takes 17 ms
  instead of 1.5 s (which was the query time limit). Regex, negated and short (under 3 characters) terms still scan.
- **Creating findings no longer slows down as findings grow.** Each new finding listed every finding to look for a
  duplicate (25 per second at 10,000 findings); it now looks up findings at the same URL through an index (about
  2,000 per second). Duplicates older than the newest 1,000 findings, which were missed, now merge too.
- **One write connection per process, and reads that don't wait for it.** The proxy's recorder writes through the
  service's connection in batches of up to 256 exchanges (it used one transaction each, on a second connection that
  competed for the write lock); reads use a pool of read-only connections; the full-text indexer writes in short
  batches between them and WAL checkpoints run on their own connection, off the recording path. Recording while
  searching: about 1,800 -> about 5,000 exchanges a second (debug build); the proxy waits at most a few milliseconds
  to hand an exchange to the recorder. A recorder whose writer thread stopped now says so instead of losing traffic
  silently.
- A repeatable large-project benchmark (`crates/pm-service/tests/scale.rs`, sized by `PM_SCALE_EXCHANGES` and
  `PM_SCALE_FINDINGS`) prints one machine-readable `SCALE` line.

### Proof

- **Automatic proving.** A new step turns the scanner's *suspected* findings into *proven* ones: it picks the oracle
  that fits each finding's class, rebuilds the request from its evidence and runs it through the policy gate. SQL
  injection is proven by a boolean true/false split (or the timing oracle), command injection by timing, SSRF by an
  out-of-band callback, reflected XSS in the headless browser, path traversal by reading known files while a bogus
  name reads nothing, and open redirect and CRLF by a fresh random marker reaching the redirect target or a response
  header. IDOR and BFLA reuse the differential oracle. It runs at the end of `proxymind bench auto` (skip with
  `--no-prove`), as `proxymind findings prove [id]`, over the API (`POST /api/v1/findings/{id}/prove`,
  `POST /api/v1/findings/prove`), as the MCP tool `finding_prove`, and from an **Auto-prove** button on the Findings
  page. Also exposed as new `proof_run` oracles `sql_error`, `boolean_injection`, `path_traversal` and `marker`.
  SDKs gain `finding_prove` / `findings_prove_all` (Python) and `findingProve` / `findingsProveAll` (TypeScript).
- **Five more classes proven automatically,** each with a control that rules out a look-alike:
  - **Template injection** by a new `expression` oracle: arithmetic on two fresh pairs of random numbers comes back
    as the products, while the same numbers without template syntax do not (so a page that computes from any input
    is not mistaken for a template engine).
  - **NoSQL operator injection** by a true/false split: `$eq` of the original value answers like the original,
    `$ne` of it does not (also `$in`/`$nin`).
  - **XXE** by an external entity that reads a known file into an element's text while a bogus file reads nothing,
    or by an out-of-band callback from a parameter entity (blind XXE).
  - **CORS** by a new `cors` marker kind: an `Origin` carrying a fresh random host is echoed in
    `Access-Control-Allow-Origin` with credentials allowed. Reflection without credentials is not counted.
  - **Host-header injection** by the `host` marker sent in `X-Forwarded-Host`, `X-Host` or a forged `Host` (the
    request still goes to the target's address).
  - **Stored XSS** in the headless browser: the payload is stored by the submission and must run on the page that
    shows it (the reflection oracle's new `view_raw`).
  - **DOM XSS** in the headless browser: the XSS proof now renders the page with its own same-origin scripts, so a
    value a script writes into the page counts.
  - **SQL injection in a header the recorded request lacks** (e.g. `User-Agent`): the header is added to the
    baseline too, so only the payload differs.
  - **IDOR in a GraphQL query sent by POST:** the differential oracle re-sends a POST only when it is a GraphQL
    query (no mutation or subscription), and counts a 2xx answer with only errors as refused.

  The `host` marker kind is stricter: the marker must come back in an absolute URL (`//marker`) or a redirect, not
  just anywhere in the page, so a debug page that prints request headers is no longer a proof. Template-injection
  and CORS proofs export as regression tests too.
- **Regression tests for the new proofs.** Findings proven by error-based or boolean SQL injection, path traversal
  or a marker (open redirect, header injection) now export as CI regression tests too: the test re-sends the
  proof's requests and judges the answers the way the proof did. They use a second test format
  (`proxymind-regression-2`) so an older runner refuses them instead of misjudging them.

### Fixed

- **Pretty and Render showed the wrong body** in Replay, HTTP history and the Fuzzer. They read the text prepared for
  models, which keeps only the visible text of an HTML page (no tags) and is cut to a token budget, so Render drew
  plain text instead of the page, Pretty showed HTML without its markup, and a large JSON body was cut in the middle and
  could not be indented. They now use the decoded body itself (de-chunked and decompressed, all of it, markup kept):
  `GET /api/v1/exchanges/{id}` returns it as `request_body` and `response_body`.
- **The UI went blank after leaving the Assistant page, or when a chat reply arrived,** in current Chrome and
  Chromium. An effect returned `scrollIntoView()`'s value, which these browsers now make a Promise, and React called
  it as the effect's cleanup. A page error now also stays inside the page area (with "Try again") instead of
  blanking the whole UI.
- **Denied networks could be bypassed through an upstream HTTP proxy for HTTPS.** Tunnels went by host name, so the
  proxy resolved the name again and could reach an address ProxyMind never checked (DNS rebinding). Checked
  tunnels now `CONNECT` to the checked address; TLS still uses the name. Proxies that only allow named hosts can
  turn on "let the proxy resolve names" (`remote_dns`), now offered for HTTP proxies too. Plain HTTP through an
  HTTP proxy still goes by name (the proxy takes the Host from the target).
- **Network settings:** the "Connect directly to" list dropped new lines while typing, so a second host couldn't be
  entered; it now keeps them and drops empty lines when you leave the field or save.
- **Narrow windows:** tab strips (Engagement tools, Fuzzer, HTTP history) wrapped past their panel and the last tabs
  could not be clicked; they now wrap onto a second row. The header keeps the current sub-tab in view, and the
  scanner issue tables no longer let one long URL or payload squeeze the other columns.
- **Live progress** for crawl-and-audit tasks, Fuzzer attacks and AI scans no longer stops for good after one failed
  poll (a dropped connection or a server hiccup); it retries with backoff. Sessions and Network show "Loading…"
  instead of an empty page while they load.
- **End-to-end test:** finds the newest preinstalled Chromium instead of one fixed build.
- **Regression tests said "fixed" when they could not tell.** With credentials the app no longer accepted (an
  expired token: 401, or a redirect to the login page), `proxymind regress run` printed "fixed" and exited 0, so a
  CI job with a stale secret went green while the bug was still there. That is now an error (exit 1), and so is a
  server that fails (5xx). Tests carry the identity's health check and send it before calling anything fixed, for
  apps that answer an expired session with 403 or an ordinary page. Unknown test kinds are refused, not guessed at.
- **A regression run with a missing secret passed.** A test whose `PM_AUTH_*` variable was not set was skipped and
  the run exited 0, so a CI job that lost a secret looked like "all fixed". Skipped tests now make the run exit 2
  with a message naming the cause; `proxymind regress run --allow-skipped` keeps the old behaviour for local runs.
- **Exported regression tests could hold a session cookie.** A proof made from a recorded request (as automatic
  proving makes them) names no identity, so the request went into the test file with the session it was recorded
  with. Credentials are now always replaced by an `{{auth:NAME}}` placeholder: the owning identity's, or
  `{{auth:session}}`. If you exported tests from automatically proven findings before this, re-export them and
  treat the sessions in the old files as exposed.
- **Three MCP tools were never offered to agents.** `custom_checks`, `custom_scan` and `dom_test` had handlers and
  documentation but no entry in `tools/list`, which is all a client shows a model. They are listed now (79 tools),
  and a test keeps the list and the handlers in step.
- Proofs for error-based SQL injection, path traversal and Host-header reflection read the response body after
  de-chunking and decompressing it (a compressed response could hide the marker and miss a proof).
- Discovery's guessed-parameter probe sent the path without its query.
- Absolute-form targets with an empty path are split correctly.
- The out-of-band deadline uses one clock, so a callback at the deadline counts.


### AI testing

- **AI scan**: an autonomous agent goes from recon to chained findings under the rules of engagement, with an
  attack graph, live steering (pause, redirect, add notes), an independent verifier for each finding and
  business-logic tests.
- **Cost meter** with a budget, a **prompt-injection guard** for target content shown to the model, **explain and
  fix** for findings, presets for local models, **memory** across engagements, learning from your verdicts, traffic
  **triage** and **parallel workers**.
- Model **API keys can be set in the UI** (stored in the project vault) for both the AI scan and the assistant.
- **Skills (playbooks)** for agents over MCP.

### Proof and reporting

- **Signed evidence packs** (`proxymind evidence`) with a coverage proof, checked offline by `proxymind verify`.
- **Proven findings as CI regression tests**: `proxymind regress export|run`.
- **Authorization matrix**: every readable operation as every identity and anonymously, as one grid; IDOR, missing
  function-level checks and missing authentication flagged and proven with the differential oracle.
- **What changed since the last test**: model snapshots and a diff that names new, changed and removed endpoints
  and the earlier findings to retest (`proxymind changes`).

### Recon and scanning

- Passive recon: **DNS records** and **Wayback** history.
- **JavaScript endpoint mining**; parameters a page reads but nothing sends are found and scanned.
- Discovery tries common names of pages that take a URL or a file, also inside API folders, and sends them once
  with a likely parameter; the sweep now scans parameterised pages that fail on their value (a `?file=` that is not
  found, a `?url=` that does not resolve). VulnShop: 33/38 → 35/38 (SSRF and path traversal), no new false
  positives.
- Out-of-band callbacks that arrive late are still counted.
- Opt-in update check.

## 0.1.0 (2026-11-07)

First public release: intercepting proxy, history, replay, fuzzer, scanner, crawler, discovery, identities and
authorization checks, the proof engine, MCP server, web UI, desktop app, Python and TypeScript SDKs.
