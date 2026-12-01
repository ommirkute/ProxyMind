# ADR-0023: Project server: many projects in one process, each with its own scope, rules and state

**Status:** Accepted (2026-11-29; roadmap work package 3.3). The owner took the recommended answer to every
open question at the end. Proposed 2026-11-28. Finding ids (F-1, F-2…) refer to `docs/threat-model.md`; findings this ADR
opens are numbered F-23 onward and go into the threat model when the ADR is accepted.

## Context
`proxymind serve --accounts` (ADR-0022) serves exactly one project: `serve_command` in `pm-cli/src/main.rs` opens one
`Store` from `--project`, builds one `Service` and one `AppState`, and starts the runtime for it (`start_runtime`:
scheduler, workflow triggers, integration notifier, checkpoint ticker, project watcher, optionally a loopback proxy).
`ServerMode.project_id` is that project's `project_id` setting, and the guard (`server_mode.rs`) looks up the caller's
membership on it. Every route is `/api/v1/<thing>` with no project in the path; the UI, both SDKs, MCP (`POST
/api/v1/mcp`), the bridge and `servers.json` all assume one project.

What already works for several projects, because ADR-0022 planned for 3.3:
- Memberships, invites and `pm3_` tokens are filed under a project id; roles are per project.
- A `Service` holds everything that belongs to one project: `Policy` (ROE, scope, tier caps), `StoreHandle` (one writer
  and a read pool, ADR-0017), event `Bus`, per-user `Redactor`s, the principal registry (`AccessState`), scan tasks,
  schedules, workflow runtime, integrations runtime, audit chain and checkpoints, `Sender` with its network settings.
- Audit v2 records carry `project_id`; checkpoints are signed over the project id.

What does not:
- No catalogue of projects, no create, list, archive, export, import, delete, backup or quota.
- `Service` cannot be closed: `start_runtime` spawns tasks that hold an `Arc<Service>` forever, and the per-user
  redactors are `Box::leak`ed (`&'static Redactor`, `pm-service/src/lib.rs`). Opening and closing projects would leak.
- Files that single-user mode keeps in the install home (`project-trust.json`, `model-keys.json`, integration secrets,
  `evidence-key.pk8`, skills) are per install, not per project.
- A project file is trusted as if the user wrote it, except for F-2's safe open, which keeps its records in the home.
- A project's ROE is its owner's. On a server that includes `deny_networks`, so an owner can remove the only thing that
  keeps the server's own network, loopback and cloud metadata out of reach of the server's `Sender`.
- Capture: F-8 and ADR-0022 say the server stores traffic and the tester's machine intercepts, but nothing yet moves
  traffic from one to the other.

Constraints: ADR-0002 (bytes unchanged), ADR-0004 and ADR-0013 (a project is one file, copied and sealed), ADR-0005 (one
service layer; lower crates never import higher ones), ADR-0022 (a server admin has no project access by itself;
memberships name projects by id; single-user mode does not change), roadmap decision (every feature stays open source).

**Assumption this ADR makes, and the owner confirms (question 2):** one server serves one team or firm whose members
trust each other not to attack the process, and separates *projects* by authorization, not by operating system. A
host for mutually distrusting tenants runs one server per tenant (one binary, cheap).

## Decision

### 1. Process model: one process, many open `Service`s
- A new `pm-service::host` module holds a `ProjectHost`: `get(project_id) -> Arc<ProjectCtx>`, where `ProjectCtx` is
  `{ id, service: Arc<Service>, assistant: Arc<Assistant>, lease }`. It opens a project's file on first use, keeps it
  open while it is in use, and closes it when idle. It knows nothing about accounts: callers check membership first.
- **Lazy open, idle close.** A project closes after `idle_close` (default 15 minutes) when nothing needs it: no request
  or event stream (each holds a lease), no running scan task, attack, AI scan or workflow run. A project with an enabled
  schedule, workflow trigger or integration notifier is **resident** (never idle-closed), because those need a live
  `Service`. Closing runs `Service::shutdown()`: cancel the runtime tasks, write a final audit checkpoint, checkpoint
  the WAL, drop the handle.
- **Limits** (all in `server.db` settings, with defaults): `max_open_projects` 16 (an open project costs a writer, up to
  `readers_per_project` read connections (default 2, not min(4, cores)), an indexer thread, a checkpointer connection and
  three file descriptors per connection; `serve` checks `ulimit -n` at start); when the cap is reached, the least recently
  used idle project closes, and if all are in use the request gets `503 busy` with `Retry-After`. Per project:
  `max_inflight_requests` 64 (a semaphore in the project middleware), `max_event_streams` 16, one AI scan at a time
  (as today), `max_running_scans` 4. Per server: `max_running_scans_total` 8, `max_outbound_connections` (the replay
  `RateLimiter` stays per project and per host; a server-wide cap sits above it), and one export or import at a time
  per project. Store closures run on the blocking pool, so a heavy search in A cannot occupy the async workers B needs.
- **Process-global state is a bug here.** Step 0 removes the leaks and a source-scan test (like ADR-0022's `require`
  scan) fails on a `static` with mutable state in `pm-service` and `pm-api` outside a reviewed allow-list.
- **Not chosen: one process per project behind a router.** It isolates memory, crashes and file access (each child could
  run as its own OS user) and gives real per-project limits from the OS. It also needs a router that proxies HTTP/1.1,
  HTTP/2 and SSE, a supervisor, a trusted channel from router to child (the child must not believe a header), a runtime
  and store pool per process, and a way for the shared `server.db` and audit signing key to reach every child. That
  cost buys nothing for the assumption above. The seam is `ProjectHost::get`; a later ADR can put a child process
  behind it for tenants who need OS-level separation.
- **What in-process isolation is and is not.** It is authorization, separate files, separate `Service` state and tests
  that prove it. It is not protection from a memory-safety bug (`unsafe` is forbidden in the workspace, so this is
  mainly a dependency risk) or from someone with a shell on the server host, who has the data anyway (ADR-0022).

### 2. Addressing: the project is in the URL
- **Canonical form: `/api/v1/projects/{project_id}/<existing route>`.** The router nests the existing `routes::api()`
  twice: under `/api/v1` (the legacy alias, below) and under `/api/v1/projects/{project_id}`. A `ProjectCtx` extractor
  replaces `st.service` and `st.assistant` in the handlers (a mechanical edit, like step 4 of ADR-0022 was for
  `st.actor`). A middleware, before `perm_layer`, resolves the id, **checks the membership on that project**, registers
  the principal on that project's `Service` and puts the `ProjectCtx` in the request.
- **Project ids** are the existing random 96-bit hex ids. The path segment is validated (`^[0-9a-f]{24}$`) before any
  lookup. Names are display data.
- **Uniform 404.** On prefixed routes a project that does not exist, is archived or is not yours answers the same
  `404 project_not_found`. There is no existence oracle, and a non-member never causes a project to be opened
  (membership is checked before `ProjectHost::get`). The legacy alias keeps today's `403 not_a_member`.
- **Second line.** `Principal` gains `project`; `Service::require` refuses a principal whose project is not this
  service's (`Forbidden`), and the audit writer checks the record's `project_id` against the service's. A handler that
  was given the wrong `Service` therefore fails closed instead of reading or writing the wrong project.
- **Legacy routes keep working unchanged.** `/api/v1/<route>` resolves to: for a `pm3_` token, the token's project (a
  token has exactly one); for a session, the server's **default project** (setting `default_project` in `server.db`,
  set when an existing single-project server is migrated, see step 3). It is never "the one project you happen to be
  in": that would silently change meaning when someone is added to a second project. No default project: `404
  no_default_project`. Responses carry `Deprecation: true` and a `Link` to the prefixed form. They are removed only by a
  later ADR (the version number changes only at the Phase 4 gate).
- **Single-user mode does not change.** `proxymind ui` and the desktop app serve the unprefixed routes as before. The
  prefixed routes also exist there (the one project, under its id; `GET /api/v1/projects` lists it), so the UI and SDKs
  can use one scheme. No account or `server.db` appears.
- **Why not a header or a subdomain.** `EventSource` (the UI's event stream) cannot send headers, a header is easy to
  omit and invisible in logs and cache keys, and it makes the project a client-chosen parameter of an otherwise
  identical URL. A subdomain per project needs wildcard DNS and wildcard certificates, conflicts with the single
  `allowed_hosts` list, the `__Host-` session cookie and the passkey RP id (one host name per server), and would turn
  every project into another origin for the UI.
- **Route classes.** The route table (`contract_table.rs`) and `route_perms.rs` gain a scope column: **server**
  (`/projects` list and create, `/auth/*`, users, invites, server settings, `/admin/projects`), **project**
  (everything else, including members and tokens, which move under the project with aliases) and **public**. A test
  fails for a route without a scope. The access matrix (`docs/access-matrix.md`) gains a project axis (below).
- **Contracts, OpenAPI, SDKs.** `operations()` stays one row per operation with a relative path. The generator emits
  `/projects/{project_id}/…` for project operations and the old path marked `deprecated`; TypeScript and Python types
  regenerate; both SDKs get `client.project(id)` (a client with the prefix) and keep the unprefixed default. `cargo
  xtask contracts --check` keeps the drift check.
- **MCP: one endpoint per project, no project argument.** `POST /api/v1/projects/{project_id}/mcp`; the legacy
  `/api/v1/mcp` follows the alias rule. A tool argument naming the project is refused as a design: it would let a
  model, including one steered by injected target content, choose a project, and it would change all 88 generated tool
  schemas. An agent is bound to one project by its credential. The bridge keeps `proxymind mcp --server URL`
  (token's project) and gains `--project ID`, which must equal the token's project or the bridge exits with a message.
  `servers.json` entries become per (server, project): `proxymind login URL --project ID` saves one, a lookup by URL
  alone with several entries asks for `--project`. Existing entries keep working (the token carries the project).
- **Event streams** are per project: `/projects/{project_id}/events`, from that project's own `Bus`, so nothing crosses
  by construction. The stream holds a lease, re-checks the session or token **and the membership on that project** every
  two seconds (`still_valid` takes the project id), and ends when it fails.
- **Access matrix per project.** `Perm`s and roles are unchanged; the role is the member's role on the addressed
  project, read from `server.db` on every request. The matrix test gains callers (below).

### 3. Project lifecycle on a server
**Layout** under the server home (all 0700, files 0600):
```
server.db  server.key  audit-checkpoint-key.pk8  server-tls.*          (as today)
projects/<project_id>/project.pmproj      (+ -wal, -shm)
projects/<project_id>/home/               what single-user mode keeps in ~/.proxymind, per project:
                                          integration secrets, model-keys.json, evidence-key.pk8, skills/
backups/<project_id>/<timestamp>.pmproj   snapshots (VACUUM INTO), kept by count
trash/<project_id>-<timestamp>/           deleted projects, kept for trash_days
incoming/                                 uploads in progress (swept at start)
```
`server.db` gets a `projects` table (pm-accounts migration): `id, name, state, created_by, created_at, path_kind
(managed|external), max_bytes, last_activity, size_bytes, exchange_count` (the last three cached, so listing never opens
a project), `project_trust` (F-2 in server mode: `project_id, digest, by_user, at, basis`, replacing
`<home>/project-trust.json`, as ADR-0022 step 0 announced), and settings (`default_project`, limits, egress policy). A
project's own `home/` is the `Service`'s home: nothing in hosted mode reads the install's `~/.proxymind`.

**States:** `active`, `archived`, `sealed`, `suspended`, `deleting`, `deleted` (in trash), `importing`. Every
transition is a row update first, then the file work, so a crash is finished at the next start (resumable state machine).

- **Create.** Default: a **server admin** creates a project and names its first owner (an existing account, possibly
  themselves). Setting `project_creation`: `admins` (default) | `flagged` (users with a `can_create_projects` flag) |
  `any_user`. The creator of a project under the last two becomes its owner. New file: ROE required (a template or an
  uploaded YAML), `Store::open` creates it, the server records `trust` as `created`, the first audit record is
  `project_created` (user, role). Created by this server means trusted (F-2), as `created_here` does today.
- **List.** `GET /projects`: only projects the caller is a member of (join over `memberships`), with role, name, state
  and the cached stats. Never opens a project. A server admin additionally gets `GET /admin/projects`: id, name, state,
  size, last activity and owner handles, never content or counters. (The admin sees project names; they are metadata a
  server cannot be run without. Question 1.)
- **Server admin and project owners.** The admin can: create, set quotas, **suspend** (the host will not open the
  project; for incidents), purge trash, and at the console restore from a backup or assign an owner to an orphaned project
  (every owner removed or disabled; audited in the security log and the project's chain). The admin cannot read,
  export, or delete a project through the API, and cannot add themselves to an existing project. Owners manage members
  (ADR-0022) and their project's lifecycle below.
- **Archive and unarchive** (owner, fresh sign-in). The project closes, is not opened by the host (no schedules, no
  checkpoint task, no tokens work: their requests get the uniform 404), and stays listed with its state. Unarchive reopens.
- **Export** (owner; fresh sign-in; audited in the project chain and the security log; one at a time per project):
  - A consistent `VACUUM INTO` snapshot on the read pool (ADR-0017), streamed as a download and deleted after.
  - **Without secrets** (default): identity credentials, session jar and macros, and upstream proxy passwords are
    blanked, accounts, tokens, model keys and integration secrets are not in the file anyway. **With secrets**: needs the
    explicit flag and a second fresh sign-in. Neither changes recorded traffic: cookies in captured requests stay,
    because ADR-0002 forbids rewriting evidence; the dialog says so.
  - **Sealed export** (`.pmlock`, ADR-0013) with a passphrase sent in the request body over TLS, held in memory for
    the Argon2id run (it counts against the hashing semaphore) and never stored or logged.
  - The file ships with the chain head and the newest signed checkpoint and the checkpoint public key, so the receiver
    can check the tail.
  - **Viewers cannot export a project.** They already read redacted reports and evidence packs (`ReportsRead`). A
    **redacted project file** is not offered: redaction is pattern-based (F-6) and a file that claims to be safe would
    mislead. Testers keep today's exports (HAR, curl, evidence pack, regression zip). Whole-file export is owner-only;
    this reads ADR-0022's table row "export only" for testers as traffic export (question 4).
- **Seal at rest** (owner): archive, then replace the file by a `.pmlock` made with `pm-vault`; state `sealed`; unseal
  needs the passphrase, from an owner, and checks the integrity of the result before the project can open. This
  protects a stolen disk, not a running server. Transparent encryption stays Phase 4.3.
- **Delete** (owner; fresh sign-in; typing the project name). State `deleting`: close the project, revoke its tokens,
  invites and memberships, remove its `trust` row. Write the **deletion record to the server security log** (project id,
  name, who, final chain head and count, size): the project's own chain dies with its file, so the record of who
  deleted what and the last known head live in the server's chain. Move the directory to `trash/` for `trash_days`
  (default 7); a server admin can restore from trash at the console. At expiry the trash **and every backup of that
  project** are removed together. Deletion is not a secure wipe (ADR-0013); full-disk encryption is still advised.
- **Backups.** `backup_keep` (default 7) daily snapshots of every project that changed, taken with `VACUUM INTO`, also
  before a migration of a project file and before delete. Backups are as sensitive as the projects: same permissions,
  never served by the API, restored only at the console. `proxymind server backup --to DIR` also copies `server.db`;
  the docs repeat that `server.key` is stored separately.
- **Quotas.** Per project `max_bytes` (default 10 GiB). At 90% an event and a security-log entry; at 100% **recording
  stops** (capture upload answers `507`, the proxy recorder, if any, drops with a counter) while reads and deletes keep
  working. Server: `max_projects`, `max_projects_per_user` (for `flagged` and `any_user`), refuse create, import and
  upload when free disk is under a watermark (default 5 GiB), `max_import_bytes` (default 2 GiB), `max_capture_batch`.

### 4. Per-project isolation, item by item
| What | Where it lives | Decision |
| --- | --- | --- |
| Scope, tiers, ROE | project file, one `Policy` per `Service` | Unchanged. The server adds an **egress floor** that no ROE can lift (below) |
| Redactors, placeholders (F-5) | `Service.redactors`, per user | Already per `Service`, so a placeholder means nothing in another project. Step 0 replaces `&'static` and `Box::leak` with `Arc` so a closed project frees them. Host binding stays per redactor |
| Audit chain, checkpoints | project file; HMAC key from the server key | The key becomes **per project** (`derive_for(AuditChain, project_id)`), so a chain cannot be spliced into another project even if records are copied. One Ed25519 signing key, with the project id inside the signed checkpoint (already so) |
| Principal registry | `Service.access` | Per `Service`, so a person who is owner in A and viewer in B is registered with each role on its own `Service`. Confirmed correct if (and only if) the one middleware computes the role for the project it resolved; `Principal.project` and the `require` check enforce it, and a test registers one account in two projects concurrently |
| Test identities (`pm-identity`) | project file | Per project. Binding to hosts is F-18, unchanged by this ADR |
| Plugins and hooks | per-user registry | **None run on the server in 3.3** (ADR-0022 already says so for hooks). Hosted mode does not call `attach_plugins`; a project file's plugin settings are ignored |
| Integrations (3.5) | project settings plus secrets | Secrets in the project's `home/`; "off until a person enables it here" (F-2) is a `project_trust` row. Outbound sends go through the egress floor; an integration's "allow private" needs the admin |
| Schedules, workflow triggers, notifier | per `Service` | Per project, started by the host, project is resident. They run as the person who vouched. **New:** at fire time that person must still be a member with at least tester; otherwise the run is skipped with a note and an event |
| Collaborator and OAST | `oast_payloads` per project; one listener per process | A project owner cannot open ports on the server: `collaborator_listen`, `collaborator_smtp` and `listeners_set` are refused in hosted mode until 3.6. 3.6 gets a shared admin-run listener that routes a callback by a random token to its project through `ProjectHost`. Payload tokens stay at least 128 random bits |
| AI model keys | `model-keys.json` | **Per project** (`home/`), owner-only (`ModelKeysWrite`), bound to the provider host as today (F-2 / B4.1). No server-wide shared key in 3.3 (question 7). The assistant's `base_url` and model endpoints go through the egress floor |
| Assistant memory, chats, AI scans | project file | Per project. Memory is per host *inside a project*: the same host in two projects does not share notes |
| Event bus, scan tasks, attacks, session jar | per `Service` | Per project |
| Host-local acts | `BrowserOpen`, `ListenersWrite`, collaborator listeners, `UpdateSettings` | Refused in hosted mode (a window or port on the server is not a project owner's to open); update settings become server-admin settings |
| Evidence signing key | `evidence-key.pk8` | Per project, in `home/` |

**The egress floor (F-23).** A project owner controls the ROE, the ROE controls where the server's `Sender` may connect,
and the `Sender` runs inside the server's network. Server settings `egress.deny` (CIDRs; default: loopback, link-local
including `169.254.169.254` and `fd00:ec2::254`, unspecified, multicast, the server's own listen and public addresses,
and the CIDRs the admin adds) are merged into every opened project's `Policy` as a floor: `Policy::set_floor`, an
optional input that `pm-policy` accepts without knowing about servers (like `Role` in ADR-0022). The check is on the
**resolved** addresses (`check_resolved`, including IPv4-mapped IPv6), for every send path (replay, race, scans, crawl,
workflows, proofs, recon, identities, streams, WebSocket), integrations, the assistant, and OIDC discovery fetches. Private
ranges (RFC 1918, ULA) are allowed by default because internal engagements are the product; the admin can deny
the management network (question 8). Upstream proxy rules in a project name only hosts in `egress.upstream_allow`
(default none; a tester who needs a customer VPN captures locally and uploads, section 5).

### 5. Capture: the tester's machine intercepts, the server stores (F-8)
**Replicate the local project; do not stream live traffic through the server.**
- The tester runs `proxymind proxy`, `ui` or the desktop app as today. The CA, intercept queue, match-and-replace rules,
  plugin hooks and live editing stay **local**: they act on live traffic in front of a person, on the tester's network,
  with the CA key on the tester's machine. The local project file is the buffer.
- A **capture sync** reads the local store, `exchanges.id > cursor`, and uploads rows to the server project. The cursor
  is a local setting; offline buffering is free (the rows are already local) and the upload resumes where it stopped.
  `proxymind capture push|status` and a background task in `ui` and the desktop app; the Setup page shows queue length,
  last acknowledgement and the last error. Configure with `proxymind login URL --project ID` (the token goes to
  `servers.json` as now) and `proxymind capture set --server URL --project ID`.
- **Credential.** A `pm3_capture_…` token (a new token kind; the `tokens.kind` CHECK needs a table-rebuilding migration
  in pm-accounts), one project, role ceiling tester, and a new permission `TrafficCapture` that is the **only** thing it
  may do: it can write captured rows and read its own cursor, it cannot read history, send traffic or touch anything
  else. A stolen laptop token can add noise, not read. It acts as a narrow non-person actor (`capture:<name>`) and so
  never counts as a human anywhere in the access table.
- **Transport.** `POST /api/v1/projects/{id}/capture` with a streamed body of length-prefixed frames
  (`application/vnd.proxymind.capture`): a small JSON header per record (`kind`, `local_id`, `instance`, times, `source`,
  `client_addr`, the lengths of the byte parts, `changes`) followed by the **raw bytes** of `request`, `response`,
  `request_original` and `response_delivered`. Raw bytes never pass through JSON or UTF-8, so ADR-0002 holds by
  construction; HTTP-level gzip is transport only. WebSocket messages and raw streams use the same frames and refer to
  their exchange by `local_id`, which the server maps through its origin table. Limits: record 64 MiB, batch 32 MiB, a
  per-token rate; over-limit records are refused whole and reported, never truncated.
- **Idempotent.** The server keeps `(instance, local_id) -> exchange id` (a table in the project file; a new append-only
  migration) so a retry after a timeout inserts nothing twice, and answers `acked_through` per instance.
- **The server does not trust the client's summary.** It derives host, port, method, path and status from the bytes
  with the same function the recorder uses (`pm-http`, read-only, bytes untouched) and stamps `source = "capture"`,
  `actor_id` (the token's actor), `client_addr` (the uploader's address) and the received time; the client's own
  timestamp is kept but clamped to a window. Bytes that do not parse are stored with an error note, as the recorder does.
- **Scope on upload.** Project setting `capture_in_scope_only`, default **on**: out-of-scope rows (the tester's personal
  browsing) are dropped on the server and counted in the answer, so third-party traffic is not stored.
- **Captured rows are leads, not proofs.** Proofs and findings are made by re-sending through the gate (no proof, no
  finding), so forged rows cannot create a finding by themselves. The row says who uploaded it.
- **History is the server's; interception is the tester's.** Teammates see uploaded rows live (the `exchanges` event
  is published after each batch commit, so latency is the batch interval, default 1 s or 100 rows). Intercept queue,
  rules and plugin hooks have no server counterpart, and only their `changes` notes travel.
- **Server-side sends** come from the server's network. An engagement whose target is only reachable from the tester's
  VPN stores and analyzes on the server and sends from the tester's machine; the owner can switch the project's
  `sending` off (the gate then refuses all tiers beyond `passive`).
- **The server's own listeners stay loopback only.** `serve --proxy` keeps its loopback-only rule (F-4), applies to the
  default project only, and is deprecated in favour of `capture`. Server-side capture for devices on a network is a
  separate decision: it needs a client allow-list and `Proxy-Authorization` (F-4), a per-project CA with
  the key held per project (F-8's per-project CA option) and its own ADR.
- **Not chosen: the local proxy writes straight to the server project.** Every request would wait for the network, offline
  work stops, and the server would sit in the interception path, which F-8 and ADR-0022 keep out.

### 6. Cross-project rules
- **No data crosses projects.** No server-level search, list of findings, model, coverage or history; no cross-project
  deduplication; assistant memory, AI scan context and an agent's tools are one project. `GET /projects` and `/admin/projects` return metadata only. Copying a finding from A to B is something a person
  does with exports, never a server feature.
- **Tokens are per project.** One token, one project (the column exists); no server-wide token; a token used at another
  project's path is a uniform 404, and the legacy alias gives a token its own project. A server admin has no token for
  projects (admin acts use a session or the console, as today).
- **Sessions are per user**, so one sign-in covers every project the person belongs to (the cookie is host-wide);
  the project is chosen by URL, and the UI has a project switcher. A stolen session reaches all of that person's projects,
  as the same person's accounts would elsewhere.
- **Roles** are per project. A server admin who is not a member sees only the metadata above.
- **Error text and timing** do not reveal other projects: uniform 404, membership before open, random ids. Resource
  interference is limited by section 1.

### 7. The open findings, and what 3.3 opens
- **F-4 (unauthenticated listeners).** 3.3 adds no listener: capture is an authenticated API, hosted mode refuses
  `listeners_set`, and `--proxy` stays loopback and default-project only. F-4 (open for `ui` and `proxy` when this was written) was fixed on
  2026-11-29 by an independent allow-list; hosted mode still refuses `listeners_set`.
- **F-18 (identities not bound to hosts).** Identities are per project, so nothing crosses projects; within a project the
  finding was unchanged when this was written; it was fixed on 2026-11-29 (identities carry hosts, set at capture). More agents on a server makes it more worth deciding, and capture gives it its data (the hosts an
  identity was seen on). It does not block 3.3 (question 10).
- **F-1.** A member's agent has an MCP bridge or a token, never a shell on the server. The laptop side keeps F-1 as
  documented; a capture token limits what a stolen one can do.
- **F-2 on a server.** Trust records move to `project_trust` in `server.db`. Created by the server is trusted; an
  imported project is untrusted, opens in safe mode, and is trusted by a **project owner** confirming the digest
  (`ProjectTrust`). Hosted mode additionally refuses, whatever the trust, what a project must never do on a server
  (listeners, browser, plugins, collaborator listeners).
- **F-6, F-8.** Per-project audit keys (section 4). The server never holds an interception CA.
- **New, proposed:**
  - **F-23 (High on a multi-owner server): egress pivot** (section 4).
  - **F-24 (High until fixed): hostile project file on import.** A SQLite file is an attack surface (corrupt pages,
    extra triggers and views, virtual tables), its settings are active content, its `project_id` can be another project's
    id (memberships and trust are keyed by it), and its blobs can decompress large. Fix: import is a rebuild (step 6).
  - **F-25 (Medium): noisy neighbour.** One project's load starves others (section 1 limits).
  - **F-26 (Medium): wrong `Service` for a principal,** the cross-project confusion bug (section 2's second line and the
    isolation matrix).
  - **F-27 (Low): capture token abuse** (poisoned rows, flooding): write-only, quotas, rate limits, rows are leads.
  - **F-28 (Low): residue after delete** (backups, trash): removed together at expiry, documented as not a secure wipe.

### 8. Import: a rebuild, not an adoption
A project file from elsewhere is never opened as a live project. `POST /projects/import` (and `proxymind server project
import FILE`, the same code) works like this:
1. **Who:** the same people as create. Streamed to `incoming/` with a size limit (`max_import_bytes`), hashed, 0600.
2. **Sealed files** (`.pmlock`) need the passphrase; unsealing happens into `incoming/`, never over an existing project.
3. **Quarantine open.** Read-only, `trusted_schema=OFF` and defensive mode on the connection, `PRAGMA quick_check`, a
   cap on page count. The `sqlite_master` rows must equal what our migrations produce at the file's `user_version`
   (computed by migrating an empty database once): an extra table, trigger, view, index or virtual table rejects the
   file. A newer `user_version` rejects it; an older one is migrated in the copy.
4. **Rebuild.** A new file is created by this server and rows are copied table by table through `ATTACH` with explicit
   column lists, so only schema we know enters. A test fails when a new migration adds a table that is neither copied nor
   listed as deliberately skipped. Decompressed blob sizes are bounded as they are read.
5. **A fresh project id** is always assigned (the original is recorded as `imported_from`), so a file cannot inherit
   another project's members, trust or secrets, and a path-like id in a file is never used. (A server **adopting its own
   already-served project** at migration keeps its id: step 3.)
6. **Settings are copied but untrusted:** `project_trust` row `untrusted`, safe mode until a project owner confirms the
   digest. Listener, plugin, integration and schedule settings that hosted mode refuses are copied inert and shown as
   such.
7. **Audit.** The imported chain becomes a read-only **imported segment**: the server writes a keyed `project_imported`
   record (uploader, file SHA-256, the imported head and count, original id); `verify` checks records before it with
   their original method (v1 or v2, unkeyed) and records after it with the keyed method.
8. The result is a file this server made, created `imported`, whose owner is the person the creating admin named.
   The quarantine copy is deleted.

## Alternatives considered
- **One process per project behind a router.** Strongest isolation, highest cost; kept as a later backend behind
  `ProjectHost::get` (section 1).
- **A project chosen by header, cookie or subdomain.** Rejected (section 2).
- **A `project` argument on every MCP tool.** Rejected: model-chosen project, 88 schemas change, and agents are bound by
  credential (section 2).
- **Legacy routes resolving to "your only project".** Rejected: silent change on joining a second project.
- **Adopting an uploaded file after validating it.** Cheaper, but any validator gap becomes a live hostile file. A rebuild
  makes the output ours; the validator is then defence in depth (section 8).
- **Streaming live traffic to the server, or running the interception proxy on the server for all testers.** Puts the
  CA key and the interception path on the server (F-8) and an unauthenticated listener beyond loopback (F-4).
- **A server-wide search or cross-project dashboard.** Useful, and exactly what the isolation rule forbids.
- **Server-wide tokens.** One credential reaching every project is the thing a per-project token avoids.
- **A shared pool of model keys now.** Cost attribution and key custody need their own design (question 7).
- **Redacted whole-project export.** A promise the pattern-based redactor cannot keep (F-6).
- **Process isolation by OS user inside one process.** Not possible without a process per user.

## Consequences
- Single-user mode, the unprefixed routes, tokens and MCP bridges that exist keep working. Only server mode gains
  projects, and an existing one-project server migrates by registering its project as the default.
- `pm-service` grows `host` and a closeable `Service`; `pm-api` handlers change mechanically to `ProjectCtx` (about 145
  call sites), as step 4 of ADR-0022 changed `st.actor`. The contract table, OpenAPI document, SDKs and access matrix
  get a project axis.
- `pm-accounts` gets a `projects` table, `project_trust` and a capture token kind. The install-level files (trust,
  model keys, integration secrets) have a per-project home on a server; the code path that reads `~/.proxymind` for a
  hosted `Service` must be found and removed, and a test proves it is gone.
- The server becomes a place where the data of several clients lives in one process. The mitigations are tests, not
  walls: the isolation matrix, the second `require` line, uniform 404, per-project keys and limits. A bug in any of them
  is a cross-client leak, which is why the matrix is a gate for each step.
- Import costs code (a copy per table, kept in step with migrations by a test) and refuses some files that a plain
  `proxymind ui` would open. A tester imports locally, then uploads captured traffic, or asks the admin.
- Capture needs a second UI: the tester's local one for interception, the server's for shared analysis. Server-side sends
  come from the server's network, which may not reach a customer VPN.
- Resident projects (schedules, triggers, notifier) are never idle-closed, so `max_open_projects` is also a limit on how
  many such projects a server can hold.
- Risks: the process-global leftovers step 0 does not find; SQLite or a decompression bug reached by a hostile file; a
  server admin with console access has the data (documented in ADR-0022); backups outliving a delete until trash expiry.

## Migration
Each step ships alone with tests and keeps single-user mode and every existing client working.

0. **A closeable `Service` (no feature).** `redactors` hold `Arc<Redactor>`, not leaked statics. Extract the runtime
   that `start_runtime` starts (scheduler, triggers, notifier, checkpoint ticker, `ai_scan_recover`, project and ROE
   watchers) into `pm-service` as `Service::start_background() -> Runtime` with a cancellation token, and
   `Service::shutdown()`; `ui` and `serve` use it. Test: open, use and close one project 500 times; thread count, open
   file descriptors and RSS return to the baseline (Linux), the indexer thread exits, nothing still holds the `Arc`.

   *Done 2026-11-29.* What is owned where:
   - `Service.redactors` is a map of `Arc<Redactor>` (`redactor_of`, `redactor_for` and `redactor_scope` return the `Arc`;
     a caller that keeps one past an `await` holds it), so a closed project frees its placeholders. Nothing is leaked.
   - `Service.indexer` is the full-text indexer thread's handle (a stop flag, a wake-up channel, the `JoinHandle`);
     `shutdown` stops and joins it (before, the thread only ended when the last `Arc<StoreHandle>` went). The thread's
     checkpoint connection closes with it. `StoreHandle::close` closes the read pool (idle readers now, borrowed ones as
     they return; later reads use the write connection) and folds the WAL into the file; the write connection closes when
     the `Service` is dropped.
   - `pm-service/src/runtime.rs` holds the rest. `Service::start_background(BackgroundOptions) -> Runtime` starts the AI
     scan recovery, the scheduler, workflow triggers, integration notifier, the audit checkpoint ticker (server mode), the
     project watcher (it owns its own connection to the file), the ROE watcher and, when asked (`ProxyOptions`), the
     interception proxy with its recorder, intercept queue, rewriter, plugin hooks and extra listeners. `Runtime` is the
     handle (task names, the proxy's address and CA, the `CancelToken`); the `Service` keeps the tasks, the recorder and
     its writer thread. `CancelToken` is a flag plus a `tokio::sync::Notify` (no new dependency); every loop ends on it and
     drops its `Arc<Service>`. `watch_roe` and `watch_project` take the token and return their task.
   - `Service::shutdown() -> ShutdownReport` cancels and awaits the tasks (5 s in all, then aborts and names the stragglers),
     stops the extra listeners (`Service.listeners` is now clearable; `Listeners::stop_all`), waits for the recorder's queue
     to be written (`Recorder::flush`, a barrier record) and for its writer thread to exit (3 s), signs the final audit
     checkpoint when the project has a signing key (server mode; `serve` writes its `server_stop` record first and prints the
     report, as step 9 of ADR-0022 did), stops the indexer and closes the read pool. Idempotent (the second call returns
     `already_closed`); it works without `start_background` (it then does the last three steps). `ui`, `serve` and the
     desktop app call it on Ctrl-C, SIGTERM and exit; `proxymind mcp` and `proxymind proxy` live as long as their
     process and keep never-cancelled watchers.
   - What stays static, and why (`pm-service/tests/no_process_globals.rs` fails on any other `static`, `Box::leak`,
     `mem::forget` or `lazy_static!` in `pm-service` and `pm-api`, and on a stale entry): compiled regular expressions and
     the approval-id and timestamp counters (immutable or project-independent); the request task-local (dropped with the
     request); `trust::MEMORY` (trust records of a process with no home folder: one small record per project id, so a
     reopened project stays trusted in tests and library use; every real process has a home, and step 3 moves a server's
     trust into `server.db`); in `pm-store`, `CREATED_HERE` (the canonical path of each file this process created, for
     the "created here" trust rule; one path per created project) and a debug-only thread-local re-entrancy guard.
   - Not covered by `shutdown`: work that holds its own `Arc<Service>` until it ends (a running scan task, attack, AI scan,
     workflow run, a trigger or notification already started) and a proxy client connection that is still open (it holds
     the proxy, and so the recorder's thread, until the client goes). The host in step 3 already keeps a project open
     while such work runs (section 1), and `shutdown` reports a recorder that could not be joined
     (`recorder_detached`). A `Service` can be used after `shutdown`, but is meant to be dropped.
   - Test: `crates/pm-service/tests/lifecycle.rs` opens one project file, starts the background work with the proxy,
     writes rows, sends a request through the proxy, searches as an agent, shuts down and drops, 500 times (a debug build
     takes about 20 s; `PM_LIFECYCLE_CYCLES` shortens it). After every close the indexer and recorder threads are gone, the
     pool has no reader, and `Weak<Service>` no longer upgrades. After a 10-cycle warm-up, over 500 cycles on Linux: threads
     that are not the runtime's 2 -> 2 (the runtime's own pool varies by about one thread, bound +3), descriptors 11 -> 11,
     RSS +0.5 to +2.3 MiB between runs (bound 8 MiB: RSS is noisy, but a leak of 16 KB a cycle would pass 8 MiB).
     `tests/shutdown.rs` covers a failed start, the second start, the final checkpoint and the idempotent close.
   - Not built here: the desktop app (`desktop/`, outside the workspace) was changed to use the new API but could not be
     compiled in the build sandbox (no WebKitGTK); it was reviewed by reading only, and CI's desktop job is the check.
1. **Addressing with one project.** `ProjectCtx` extractor, `/api/v1/projects/{id}/…` beside the legacy routes,
   `Principal.project` and its `require` check, uniform 404, scope column in the contract table and `route_perms`,
   OpenAPI and SDK `project()`, per-project MCP endpoint and `--project`, `servers.json` per (server, project), events
   per project, `GET /projects` listing the one project. Test: the existing API suites run once with each prefix; a wrong
   or foreign id is the same 404 as a missing one; the legacy alias answers as before (`403 not_a_member`); a token
   at a path of another project fails; a source scan: every handler takes `ProjectCtx` or is on the server-scope list.

   *Done 2026-11-29.* What was built, and where it differs from the text above:
   - **`ProjectCtx`** (`pm-api/src/project.rs`) is `{ id, service, assistant }`, put in the request by the guard; handlers of project routes
     take it instead of `st.service` and `st.assistant` (about 210 handlers, a mechanical edit). `pm-service` has no `host` module yet
     (step 3), so the context of the one served project is built from `AppState`. `ProjectCtx` is in `pm-api`, not `pm-service::host`.
   - **One route table, a rewritten path.** The ADR says the router nests `routes::api()` twice. Axum's `Path<T>` extractor takes *every*
     parameter of the matched route, so a nest under `/projects/{project_id}` would have changed the extraction of every `{id}` handler. The
     guard instead reads `/api/v1/projects/{id}/<route>`, decides about the project, and rewrites the request path to `/api/v1/<route>` before
     routing, so the router, `MatchedPath`, `route_perms` and every handler see one form. For that the guard moved from a layer on the routes
     to a wrapper around the whole router (`router()` builds the inner router and wraps it; a `Router::layer` runs after the route matched).
     `routes::api()` is now `project_api().merge(server_api())`; `server_api()` is the explicit server-scope list (the account and sign-in
     routes and `GET /projects`); a prefixed path whose route is on it is `404 not_found`, before authentication.
   - **Server scope** is narrower than the text lists: `/status`, `/setup`, `/setup/mobile` and `/ca.pem` read the project's `Service`, so they
     are project routes (the unprefixed paths still work). The members routes keep their names (`/projects/{id}/auth/members`); tokens, MCP and
     events are project routes. There are no `/members` and `/tokens` aliases beyond that.
   - **Principal and second line.** `Principal.project` (set by the guard from the resolved project, also in single-user mode);
     `Service::require` refuses a principal whose project is not the service's (`Forbidden`), the audit writer refuses a record whose context
     names another project (`audit_principal` now carries the principal's project), and `Service::project_id()` is a cached field (it was a
     store write on every call). Tests: `pm-service/tests/project_scope.rs`.
   - **Uniform 404.** A malformed id (`^[0-9a-f]{24}$` is checked before anything), an unknown id, an id that is not the served project and a
     caller who is not a member all answer `404 {"code":"project_not_found"}` produced by one function at one point of the request, after
     authentication and before anything else (so before `token_restrictions` too); `tests/projects.rs` compares status, body and headers across
     those cases for sessions and tokens, and a median-of-40 timing check between a real project the caller is not in and an unknown one. A
     token valid for the served project at another id gets that 404; a token made for a project this server does not serve is `401`, as a token
     that never existed. Legacy: `403 not_a_member` as before. Unauthenticated: `401` for every id.
   - **Legacy alias.** In server mode a response to a legacy project path carries `Deprecation: true` and `Link: <canonical>; rel="successor-version"`
     (query kept); server routes carry neither; single-user mode has no deprecation headers. `default_project` does not exist yet: the served
     project is the default (step 3).
   - **Contracts.** `Operation.scope` (`Server` | `Project`; `.server()` marks a row), `route_perms::route_scope`, tests that the scope column, the
     router function a route is in and `project::is_server_path` agree and that a server route is `Open` in `route_perms`. OpenAPI: a project
     operation appears under `/api/v1/projects/{project_id}/...` (with its operation id and a `project_id` path parameter) and under the unprefixed
     path as `<id>_legacy`, `deprecated`. New type `ProjectView`. `cargo xtask contracts --check` keeps the drift check.
   - **MCP, bridge, `servers.json`, events.** `POST /api/v1/projects/{id}/mcp` (legacy `/api/v1/mcp` follows the alias rule, no project argument
     on a tool). `proxymind mcp --server URL --project ID`: the bridge asks `GET /projects` what the token reaches, exits with a message naming the
     token's project when `ID` is not it, and posts to the project's endpoint (against a server older than this step it uses the legacy address and
     `--project` is an error). `--project` is the CLI's existing global option (a project *file* for local commands); with `login`, `logout` and `mcp
     --server` its value is the id, and a path-like value is ignored so `proxymind -p file.pmproj mcp --server URL` keeps working. `proxymind login URL [--project ID]` saves the project with the token; `servers.json` entries are keyed by (server,
     project), entries without a project keep working, a lookup by address with several entries asks for `--project`. Event streams re-check the
     membership on the stream's own project (`still_valid` reads the project from the request's `Me`). `GET /projects` lists the one project (role,
     name, `default: true`); a token sees its own.
   - **A finding on the way (F-29 in the threat model, fixed).** The guard tested `path.starts_with("/api/v1/auth")` for "an account endpoint",
     which also matched `/api/v1/authz/...`: a member of nothing was let past the membership check there (and could read `GET /authz/results`
     and `/authz/candidates`), and an agent token was refused those routes. `is_account_path` checks the boundary; the access matrix now drives
     every project route as a member of nothing and shows the authz routes open to tokens as the role table says.
   - **Access matrix and tests.** `docs/access-matrix.md` has a project axis; `tests/matrix.rs` runs every route and tool under both forms for
     six callers (equal class of answer), as a member of nothing (uniform 404 prefixed, 403 legacy) and at an id that is foreign or names nothing.
     The `api` and `tokens` suites run once with each prefix, the CSRF walk covers both forms, `tests/project_scope.rs` is the source scan (every
     project handler takes `ProjectCtx` and does not use `st.service`; the server-scope list equals the scope column). New: `tests/projects.rs`.
   - **Not done here:** the web UI and the SDKs' default clients keep the legacy paths (the SDKs have `project(id)` and `projects()`); `server_mode.rs`'s
     own suite runs on the legacy paths only (its flows are account flows). Several projects, `default_project` and the project host are step 3.
2. **Egress floor and hosted-mode refusals (F-23).** Server settings, `Policy::set_floor`, resolved-address checks in
   every send path, integrations, assistant and upstream rules; refusals of listeners, browser, plugins and collaborator
   listeners in hosted mode. Works with one project, so it also protects servers today. Test: a project whose ROE scopes
   `127.0.0.1`, `[::1]`, `::ffff:127.0.0.1`, `169.254.169.254`, the server's own address, and a name that resolves to
   each, cannot send through replay, race, scan, crawl, workflow, proof, identity login, stream replay, an integration or
   the assistant; no redirect or upstream rule gets around it; the public and RFC 1918 targets still work.

   *Done 2026-11-29.* What was built, and where it differs from the text above:
   - **One enforcement point, below every send path.** `pm_replay::Egress` (a trait with `check_host`, `check_addrs`, `check_upstream` and
     `active`) lives in the `Network` that a project's senders share, as an `EgressHandle`. `Sender::connect_alpn` (HTTP/1.1, HTTP/2, races,
     streams, tunnels, WebSocket, the proxy) and the QUIC connect of HTTP/3 ask it **inside the connect path**: the name before any lookup, then
     **every address the name resolved to**, once, and the connection goes to one of exactly those addresses (no second resolution; a hostname
     override and a transparent-mode pin are checked like any other address). It runs on top of the caller's own check and cannot be lifted by it.
     Because it is in the sender, the replay, race, group, scan, crawl, discover, fuzzer, workflow, proof, identity login, recon, stream and
     WebSocket paths need no change of their own, and neither do the proxy, the integration sender, the assistant's two senders (the "local" one
     is given the handle with `Sender::with_egress`), OIDC discovery and the update check. A redirect is never followed inside a send: every hop
     a scan, crawl or macro follows is a new send through the same point. With no floor (single-user mode) the handle is empty or inactive and the
     sender behaves exactly as before: no extra lookups, same bytes.
   - **`Policy::set_floor(Floor)`** (`pm-policy/src/floor.rs`; `Floor::off()` is the default, `Floor::hosted(config, own_addresses)` the server's).
     `Policy::scope_check` and `Policy::check_resolved` consult it before the ROE, so a ROE (include, exclude, `deny_networks`, a rules change)
     cannot lift it, and an in-scope literal address or name is refused at the gate with the floor's reason. `Service::set_egress_floor` sets it
     live; `pm-service`'s `PolicyEgress` reads it on every connection, so a change reaches senders that already exist.
   - **What is denied** (`Floor`, always on the resolved address; candidates are the address, its IPv4-mapped form, and the IPv4 address embedded by
     NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, the deprecated `::a.b.c.d` and ISATAP): `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16` (the metadata
     service), `224.0.0.0/4`, `240.0.0.0/4` (reserved and broadcast), `100.100.100.200` (Alibaba Cloud), `168.63.129.16` (Azure wire server),
     `::`, `::1`, `fe80::/10`, `fec0::/10`, `ff00::/8`, `fd00:ec2::254` (AWS, IPv6), Teredo `2001::/32` and local-use NAT64 `64:ff9b:1::/48`;
     the server's own addresses (listen addresses, interface addresses from `/proc/net` on Linux and the default routes' source addresses
     elsewhere, what the public origin's host and the machine's host name resolve to; a snapshot, refreshed whenever the settings are saved);
     and what the admin lists. Names refused before any lookup: `localhost`, `*.localhost`, `metadata.google.internal`, `metadata.goog`, `metadata`,
     `instance-data`, `instance-data.ec2.internal`. RFC 1918, unique-local and shared (100.64/10) ranges stay allowed (question 8).
   - **Upstream proxies.** Under a floor a project may name only hosts in `egress.upstream_allow` (default none): `network_set` refuses others
     when they are saved and the sender refuses them at every connection (an older file's rule cannot send), the proxy's own addresses go through
     the same address check, and the proxy is given the **checked address** of the target, never the name, for SOCKS5 and CONNECT (so it cannot
     resolve again). Two consequences: a name only the proxy can resolve (remote DNS) is refused under a floor, and plain HTTP through an HTTP
     proxy still goes by name (the proxy takes `Host` from the absolute-form target), so that one second resolution happens on the proxy's side.
   - **Server settings** `egress` in `server.db` (`server_settings`): `deny` (CIDRs or addresses), `upstream_allow`, `integrations_allow_private`.
     `GET`/`PUT /api/v1/auth/settings/egress` (server admin; the change needs a fresh sign-in; audited as `egress_settings_changed`); the
     built-in list cannot be shortened. `proxymind serve --egress-deny CIDR` and `--egress-upstream-allow HOST` add to what is saved (shown as
     `command_line`). `serve` applies the floor and hosted mode **before** anything connects or opens a port; a saved text that does not parse
     stops the start (fail closed). The settings are a server's, not a project's: they are not in the project file, so an import or an export
     neither carries nor reads them.
   - **An operator's exemption** (not in the text above): `serve --egress-allow ADDRESS`, command line only, exempts loopback and the server's own
     addresses (an identity provider on the same machine; the plain-HTTP OIDC provider of the browser test needs it) and nothing else: metadata,
     link-local, multicast, reserved ranges and the admin's `deny` entries cannot be exempted, and no API setting reaches it.
   - **Integrations.** `allow_private` only counts when the admin set `integrations_allow_private` (saving it without that is refused with a
     message naming the setting; at send time the flag is `allow_private && floor.integrations_allow_private()`); the floor still refuses
     loopback, link-local and the server's own addresses even then.
   - **Hosted mode** (`Service::set_hosted`, set by `serve` and by `AppState::with_server_mode`; it is a flag of the `TrustGate`, so the
     watchers see it): `listeners_set` and any saved `proxy_listeners` (never synced), `browser_open`, `collaborator_listen`,
     `collaborator_smtp`, plugin enable, hook and permission changes, and the update settings and check are refused with `403` and "… is not
     available on a project server" after the role check; no plugin is listed or runs (`installed_plugins` and the registry are empty, so the
     passive checks, hooks, panels and active checks find none). The access matrix lists these routes as denied for every caller.
   - **Not done here, left as stated:** the project host's `ProjectHost` and a per-project egress override (step 3 and later); the shared
     Collaborator listener (3.6); the UI page for the egress settings (step 8, the API is there); an outbound call that no `Sender` makes (the
     headless browser reaches targets only through the sender, by request interception; `proxymind ci` and the standalone `run_regression` are
     single-user and have no floor). `own_addresses` is a snapshot.
   - **Tests.** `pm-policy` unit tests (every encoding, the allowed ranges, names); `pm-replay/tests/egress.rs` (name, override, pin, mapped,
     upstream, tunnels, handle-only sender, inactive floor, bytes); `pm-service/tests/egress_floor.rs` (the step's test: 11 targets, replay,
     race, scan, crawl, workflow, proof, identity login, stream replay, WebSocket replay and an integration, the canary on loopback never sees a
     connection; the floor changes live and a rules change cannot lift it; allowed traffic is byte for byte; RFC 1918 and public targets pass;
     upstream and integration rules), `pm-service/tests/hosted.rs`, `pm-assistant/tests/egress.rs`, the settings and refusals through the
     real router in `pm-api/tests/server_mode.rs`, the access matrix, and `pm-cli/tests/serve.rs` against a running `proxymind serve`.
3. **Catalogue and host with several projects.** `projects` and `project_trust` tables, layout, `ProjectHost` with lazy
   open, idle close, residency and limits, `default_project`, per-project home and audit key, `serve --accounts` without
   `--project` (empty catalogue), console `proxymind server project create|list`. An existing server started with
   `--project FILE` registers it in place (`path_kind external`) **under its current id**, as the default project, so memberships and
   trust survive. Test: the **isolation matrix** (below) for the first time; LRU close and reopen keep state; `503 busy`
   when all are pinned; a heavy search in A does not stall B beyond a stated bound; a hosted `Service` creates nothing
   in the install home (tripwire `HOME`).

   *Done 2026-11-29.* What was built, and where it differs from the text above:
   - **`ProjectHost` is in `pm-api` (`host.rs`), not `pm-service::host`**, because it opens files, needs the accounts' trust table and the assistant,
     and `pm-service` must not import `pm-accounts` or `pm-api`. `get(id)` returns a `Lease` (`ProjectCtx` carries it, an event stream keeps it); the
     fast path pins an open project under one short lock, the slow path takes that project's gate, reads the catalogue row (only `active` projects open),
     reserves a slot and opens on the blocking pool. At `max_open_projects` it closes the least recently used project that has no lease, is not fixed or
     resident and has no `busy_work`, choosing only among projects whose gate is free (so two opens cannot wait for each other); none: `HostError::Busy`,
     which the guard answers `503 busy` + `Retry-After`. A sweeper task closes idle projects (`idle_close`); closing is `Service::shutdown` (step 0) plus a
     catalogue update (size, exchange count, activity, residency). A request holds a slot of a per-project semaphore (`max_inflight_requests`, `503 busy`) and
     an event stream a slot of `max_event_streams` (`429 too_many_streams`). `busy_work` and `resident` are new on `Service` (`hosted.rs`).
   - **Storage.** Migration 5 in `pm-accounts`: `projects` (the ADR's columns, plus `path` for an external file, `resident`, and `audit_key`: `project` or
     `server`) and `project_trust` (`project_id, digest, by_user, at, basis`). Managed projects are `projects/<id>/project.pmproj` and `.../home/`; the home
     is the hosted `Service`'s `plugin_home`, so integration secrets and their trust, model keys, the evidence key and skills live there. Trust goes through a
     `TrustBackend` trait (pm-service) implemented over `project_trust`; a gate with a backend never touches `project-trust.json` or process memory and never
     records "created" by itself (the host does, naming the owner). `server_settings` holds `default_project` and `project_limits`; `proxymind serve` flags
     `--max-open-projects` and `--idle-close-minutes` override the limits. Not built: the disk watermark, `max_bytes` enforcement and `backups/`, `trash/`,
     `incoming/` (step 4).
   - **Audit key per project:** `ServerKey::derive_for(AuditChain, project_id)`. A project registered with an existing keyed chain (a server that served it
     before) keeps the server-wide key (`audit_key = server`), because its earlier records only verify under it; re-keying a chain needs the imported-segment
     mechanism of step 6. New and created projects use the per-project key.
   - **`--project FILE`** registers the file in place (`path_kind external`, canonical path) under the id it has, as the default project when none is set,
     copies the trust record from the install home's `project-trust.json` once, and opens the project at once (a broken file stops the start; `server_start`
     is in its chain). `serve --accounts` without it starts with an empty catalogue (legacy routes answer `404 no_default_project`). `--proxy` needs a default
     project, which is then fixed open; its CA is made in that project's `home/` (no longer the install home).
   - **Console:** `proxymind server project create --name N --owner USERNAME --roe FILE` (the rules are required, as the ADR says; the first project made is the
     default) and `list [--json]`. Creation through the API is step 4.
   - **Accounts with several projects.** Server-scoped routes get no `ProjectCtx` and open nothing. The first server owner, accounts an identity provider
     creates and the account page's role mean the **default project**; an invite names its project (`project_id`, default: the default project) and needs a server
     admin or an owner of that project; the member and token routes use the project of the URL. A principal's change that must reach open projects (enrolment
     link, group-claim role change) goes through `ProjectHost::for_each_open`. The server's own senders (OIDC) share a `Network` held to the server floor
     (`ProjectHost::network`). A token's legacy path is its own project (`Accounts::token_project`, then the full check); a token whose project is not an active
     catalogue row is `401`.
   - **Library path:** `AppState::new(..).with_server_mode(sm)` still works with one service: it is adopted as a fixed project (registered, made the default when there
     is none) of a host that opens nothing else. `AppState::for_host(host, sm)` is `serve`'s.
   - **Heavy work on the blocking pool:** `POST /search`, `/search/ws` and `GET /sitemap` now run in `spawn_blocking` (the ADR said store closures already did; the
     handlers called them directly). Other long synchronous handlers still run on the async workers (listed in the threat model, F-25).
   - **Tests.** `pm-api/tests/isolation.rs` (the isolation matrix: 217 REST operations + 88 MCP tools x 6 callers x 3 projects = 5,490 answers compared with
     `docs/access-matrix.md`, canaries absent from every answer, a stream under concurrent writes to both projects, one account with two roles, the legacy form and
     the project list), `tests/host.rs` (LRU close and reopen keep state and free the `Service`, `503 busy` when all are pinned, idle close and residency,
     non-members open nothing, the hosted home and trust table, registering an existing server in place, and the noisy-neighbour bound: B's p95 < 200 ms while A
     runs a regex search over 12,000 exchanges; measured p95 about 3 ms, A's search about 1.6 s each in a debug build), `pm-service/tests/no_install_home.rs`
     (the source scan: no home folder is worked out inside `pm-service`, and the handed-over home is the only one used), `pm-cli/tests/serve.rs` (a subprocess with
     `HOME` at an empty folder: a served project, a console-made project and their use leave it empty), `pm-accounts` catalogue tests. The existing scans
     (`no_process_globals`, `project_scope`) pass unchanged. The matrix found no cross-project leak; the bugs it and the existing suites caught while building were
     in the new code (the legacy member routes and the token security log).
4. **Lifecycle.** Create (API, UI, CLI), list, rename, archive, unarchive, suspend, delete with trash, quotas, daily
   backups, restore at the console; `Perm` entries (`ProjectsCreate`, `ProjectArchive`, `ProjectDelete`) in the access
   table and generated doc; security-log and project-chain records; resumable state machine. Test: list shows only
   memberships; delete removes memberships, tokens, trust, secrets and home and leaves a security-log record with the
   last head; trash expiry removes backups; archive stops schedules; recording stops at the quota and deletes still
   work; a crash after `deleting` finishes at the next start.

   *Done 2026-11-29.* What was built, and where it differs from the text above:
   - **Routes and permissions.** Server scope (the handler decides, `route_perms` says `Open`): `POST /projects` (create; a server
     administrator; body `name`, optional `owner` username, `roe` YAML, optional `max_bytes`), `GET /admin/projects` (id, name, state,
     size, quota, last activity, last backup, owners: metadata only, a test pins the key set and the isolation matrix checks no canary is in
     it), `POST /admin/projects/{id}/suspend` and `/unsuspend`, `PUT /admin/projects/{id}/quota` (administrator, fresh sign-in).
     Project scope (also under `/projects/{project_id}/`): `PATCH /project` (rename), `POST /project/archive` (body `confirm: true`),
     `POST /project/unarchive`, `DELETE /project` (body `confirm_name`, the project's name; answers `202` and `deleting`). Rename,
     archive, unarchive and delete are `Perm::ProjectArchive` / `Perm::ProjectDelete`: owner, **people only**, a fresh sign-in, a token
     gets `403 token_not_allowed` (and `401` once its project is not active). `Perm::ProjectsCreate` is in the table as an owner's kind of act
     (the creator names the first owner) but, the project not existing yet, the account side checks who (`project_creation = admins`
     only; the `flagged` and `any_user` modes and `max_projects_per_user` are not built: nobody but an administrator creates). The
     access table (`docs/access.md`), the access matrix and the isolation matrix list all of it.
   - **Unarchive and delete work on a project that is not open** (an archived project answers the uniform 404 everywhere else). They are
     the two `project::CLOSED_ROUTES`: the guard checks the membership and that the catalogue says `active` or `archived`
     (`ProjectHost::lifecycle_state`; suspended, deleting, deleted and unknown are the uniform 404), opens nothing and hands the handler a
     `ProjectRef`; `perm_layer` checks the same table (`Principal::allows`) for them. `tests/project_scope.rs` allows `ProjectRef` for exactly those two.
   - **The state machine** is rows in the catalogue (pm-accounts migration 6 adds `state_at`, `prior_state`, `trash_dir`, `deleted_by`,
     `delete_logged`, `last_backup_at`, `quota_level`, `chain_notes`), in `pm-accounts/src/lifecycle.rs`: `active <-> archived`,
     `active|archived <-> suspended` (back to the state it came from), `active|archived|suspended -> deleting -> deleted -> row removed`.
     There is no `archiving` state: archive, unarchive and suspend are **one transaction** (row, security-log record, chain note), the
     host then reacts to the row (closing is idempotent, and nothing opens a project that is not `active`), so there is nothing half done
     to finish. `deleting` is the multi-step transition and each step can be run again: close the project, a last snapshot, the
     **deletion record** (project id, who, name, size, and the chain's **last head and record count** read from the closed file) and the
     removal of memberships, tokens, invites, trust and the default-project setting in one transaction guarded by `delete_logged`
     (so it is written once), the directory moved to `trash/<id>-<seconds>/` (an external project's file moves in beside its `home/`),
     then `deleted`, which starts the trash clock. `ProjectHost::recover` (called by `serve` before anything opens, and every
     maintenance pass) finds `deleting` rows and finishes them; a test stops after the records step and after only `deleting`.
     At expiry (`trash_days`, default 7) the trash directory, **every backup of the project** and the row go together
     (`Lifecycle::purge_expired`; the console can purge at once). The security log keeps `project_deleted` and `project_purged`.
   - **Chain notes.** A project's own chain cannot be written while it is closed, so each transition leaves a note in the row (`project_created`,
     `project_renamed`, `project_archived`, `project_unarchived`, `project_suspended`, `project_unsuspended`, `project_restored`,
     `project_quota_*`, `owner_assigned`) that the host writes into the chain when the project opens and before it closes.
   - **The host** (`pm-api/src/host.rs`, files in `pm-api/src/lifecycle.rs` as `Lifecycle`, which the console shares) gains `retire`
     (nothing pins a retired project, its running scans and attacks are asked to stop, it closes when what holds it lets go, event streams
     end), `archive`, `suspend`, `delete`, `finish_delete`, `maintenance` (every `maintenance_every`, 60 s: states of the open projects, the
     disk, quotas, backups, the trash, unfinished deletions: a project the console archived, suspended or deleted in another process is
     taken out of service within a pass) and `recover`. AI scans and workflow runs are not cancelled by archive (they end by themselves);
     scan tasks and attacks are.
   - **Quotas.** A quota is SQLite's `max_page_count` on the project's write connection (`Service::set_storage`), so it holds for the
     recorder, replays, findings, the indexer and everything else that writes, with no per-call check: a write that needs room fails with
     `ServiceError::StorageFull`, **`507` with code `storage_quota`** over the API, and the recorder drops what it cannot store and counts
     it (`Recorder::dropped_for_storage`, one log line per episode). Reads and **deletes keep working** (pages freed are reused first).
     Levels are written once each (security log, chain, event `ProjectNotice` on the new topic `project`): `storage_warning` at 90%,
     `storage_full` when fewer than 8 pages are left, `storage_ok` when room returns. The limit is applied when a project opens and each
     maintenance pass; `PUT /admin/projects/{id}/quota` applies it at once. The **free-disk watermark** (default 5 GiB, read with `df -Pk`
     because the workspace forbids `unsafe`; without `df` it is not enforced and `serve` says so) freezes every open project at its current size
     (`freeze_growth`) and refuses `POST /projects` with `507 disk_low`; projects opened while it is low start frozen. A transaction that
     must add an audit row onto a new page fails at the limit too: a delete whose audit record needs a new page is refused until room is made
     (the audit table's last page usually has room).
   - **Backups** (`Lifecycle::backup`, `pm_store::snapshot`: `VACUUM INTO` on its own read-only connection, so it neither blocks the project's
     writer nor needs it open): `backups/<id>/<UTC timestamp>.pmproj`, mode 0600 in 0700 directories, the newest `backup_keep` (7) kept;
     taken every `backup_interval_secs` (a day) for a project whose file changed since the last one, **before a migration** of a project
     file (when it opens) and **before delete**. Never served: the API has no route that lists or restores one (a test walks the contract table).
     **Restore is the console's:** `proxymind server project restore ID [--backup NAME]` needs the project `suspended` or `archived`, keeps the
     file it replaces among the backups as `<timestamp>-replaced.pmproj`, checks the backup opens, and the chain is told on the next open;
     `restore ID --trash --owner USER` takes a deleted project out of the trash (its members and trust went with the delete, so it comes back
     with the named owner and in safe mode until an owner confirms its settings).
   - **Console:** `server project create|list|archive|unarchive|suspend|unsuspend|delete --yes|restore|backups|backup|purge --yes|quota|set-owner|limits`
     (`set-owner` is ADR section 3's "assign an owner to an orphaned project": refused while the project has an active owner). A running
     server takes a console change of state within a maintenance pass.
   - **UI:** a **Projects** page in the Account group (server mode): your projects with state, role, size and quota; for an owner Rename,
     Archive (a confirmation), Unarchive and Delete (the name typed); for a server administrator also creating a project (name, first owner,
     rules, with a template) and every project's metadata with Suspend, Lift and Quota. No new dependency; the project switcher is step 8.
   - **Items step 3 deferred, done here:** `max_running_scans` (4 per project) and `max_running_scans_total` (8): a `SlotPool` held for as
     long as a scan task runs, start and resume refused with the limit named; `max_outbound_connections` (256): a slot per outbound
     connection, taken in `Sender`'s connect path (and held by the QUIC exchange), shared by every project, above the per-host rate limiter;
     `/admin/projects`; and **"the person who vouched must still be a member at fire time"**: `Service::run_as` (schedules and workflow
     triggers) asks the host (`RunAsCheck`), and a person who is no longer an active member with at least the tester role skips the run with a
     note on the schedule, a log line and a `scheduled_run_skipped` event. API and UI creation, archive, delete, quotas, backups: above.
     The limits are the `project_limits` setting (`proxymind server project limits`).
   - **A bug found on the way (step 2's floor and every cap):** `Sender::new` made its own `Network` and a *separate* empty egress handle, so
     what a `Service` attached to `sender.network()` was read by nobody inside that sender's connect path; the floor held for the service's own
     sends only through the policy's `check_resolved` at the gate. `Sender::new` now makes the sender's egress handle the network's, so the floor and
     the caps are enforced at the connection for the service's own sender too (as step 2 said they were).
   - **Not done here, and where the ADR places it:** whole-file export, seal and unseal, the `sealed` state (step 5); import, `incoming/`, the `importing`
     state, `max_import_bytes` (step 6); the capture upload, its `507`, `max_capture_batch` and the proxy recorder's counter wired to a capture
     (step 7; the recorder's counter exists and counts); the project switcher, import and export in the UI, members in the Projects page, the egress
     settings page (step 8); `project_creation` modes beyond `admins` and `max_projects_per_user` (they only matter once non-administrators may
     create; the ADR lists them in section 3, no step is named); a count of audit-chain notes lost if a project is never opened again (the newest
     50 notes are kept); the desktop app was not changed.
   - **Tests.** `pm-accounts` `tests/lifecycle.rs` (the state machine, who may drive it, the deletion's records and their idempotence, trash expiry,
     quota levels, the membership check); `pm-store` (the page limit stops writes and not reads or deletes, snapshots); `pm-api/tests/lifecycle.rs`
     (14 tests over the real router: the list shows only memberships and the administrator's view is metadata, create and its chain record, rename,
     archive and unarchive with the fresh sign-in and a resident schedule stopping and returning, suspend, **delete removes memberships, tokens,
     trust, invites, secrets and the home and leaves a record with the last head**, **trash expiry removes the backups**, **a crash after
     `deleting` and after the records step is finished at the next start**, restore from the trash, **recording stops at the quota (`507`, reads and
     deletes work, the recorder counts)**, the watermark, daily backups kept by count and restored at the console only, a backup before a migration,
     a person who left skips scheduled work, both scan caps and the outbound-connection cap); `pm-replay/tests/connection_cap.rs`;
     `pm-cli/tests/server_projects.rs` (the whole life at the console); the access matrix and the isolation matrix with the new routes and a test that
     no list or administrator view carries a canary; `e2e-server.mjs` (the Projects page).
5. **Export and seal.** Export with and without secrets, sealed export, seal at rest and unseal, checkpoint in the
   bundle. Test: a round trip opens with the same data; credentials are blank without the flag; the sealed export
   fails with a wrong passphrase; the passphrase is in no log, audit detail or error; fresh sign-in is required; a
   viewer and a tester get 403 on whole-file export.

   *Done 2026-11-29.* What was built, and where it differs from the text above:
   - **What an export is.** `POST /project/export` (project scope, also `/projects/{id}/project/export`) answers with the project file itself, a
     consistent `VACUUM INTO` copy on its own read-only connection (so it never blocks the project's writer), streamed in 64 KiB pieces and deleted
     when the response ends or the client goes (`<server home>/exports/`, 0700, swept at start). It opens as a project anywhere (`proxymind ui
     --project`), so a round trip needs no unpacking and there is **no archive format**: the stored-ZIP writer of `pm-tools` builds in memory and is
     capped at 512 MiB, which a 10 GiB project does not fit. "The bundle" is the file plus the checkpoint that travels beside it: the response header
     `X-ProxyMind-Checkpoint` (base64 of the checkpoint JSON), `X-ProxyMind-Export-SHA256` (of the bytes sent) and `X-ProxyMind-Export-Secrets` and
     `-Sealed`; the UI saves the checkpoint as `<name>.checkpoint.json` next to the download. Only an active (open) project can be exported; one
     export, seal or unseal at a time per project (`409 operation_in_progress`); room for the copies above the free-disk watermark is checked first
     (`507 disk_low`).
   - **The checkpoint.** The export is written into the project's own chain first (`project_exported`, or `project_exported_with_secrets`, with
     `{"secrets": .., "sealed": ..}` and never a passphrase), then a signed checkpoint of the chain is stored, then the file is copied. So the file
     carries the chain up to its own export and a signed checkpoint that covers it (in `audit_checkpoints`, the signer's public key inside it), and the
     header is the copy that is not inside a file whose writer can delete it (F-6 (b)). `verify_audit_report` with the project's key and the header's
     checkpoint passes on the exported file (tested). The security log has `project_exported`, `project_exported_with_secrets` and
     `project_export_secrets_armed`; a failed export leaves `project_export_failed` in the chain.
   - **What is scrubbed** (`pm_service::scrub_secrets`, on a private temporary copy; the live project is never touched; the file that is sent is a
     second `VACUUM INTO` of the scrubbed copy, so no free page holds a secret): test identities' cookie and header values (blank) and their login
     steps' and health checks' requests and set-header values (hidden as an agent sees them: `[hidden]`, variable references kept); session macros'
     requests and rules' set values; upstream proxy passwords (blank); workflow request templates and edit and transform values (as `Workflow::for_agent`).
     The list is a little longer than section 3's (workflows hold passwords in login steps, which the code says). **A setting that cannot be read is
     emptied, not kept** (fail closed). Accounts, tokens, model keys and integration secrets are not in a project file. **Recorded traffic is not
     changed** (ADR-0002): a cookie in a captured request is in the file either way, and the UI dialog says so. Tests grep both the rows and the raw
     bytes of the export for each seeded secret and compare the recorded exchanges byte for byte (invalid UTF-8 included).
   - **The second fresh sign-in.** Owner (`Perm::ProjectExport`, people only, so a token gets `403 token_not_allowed`; a tester and a viewer get `403`
     from the role check before anything else) with a sign-in within ten minutes, as for every lifecycle act. **With `secrets: true`** the first request is
     only recorded (`ServerMode::second_sign_in`: `(user, project)` -> time, in memory, security-log entry `project_export_secrets_armed`) and answers
     `403 second_sign_in_required`; the owner signs in again (a new session: `authenticated_at` after the request, which the same sign-in can never
     satisfy, a sign-in made before it neither) and repeats it within fifteen minutes (`SECRETS_ARMED`) while that sign-in is no older than five
     (`SECRETS_SIGN_IN`); the request is then used up (the next export with secrets asks again). A request nobody follows up expires and is made again. The
     UI treats `second_sign_in_required` like `fresh_login_required`: it opens the sign-in dialog and repeats the request once.
   - **Sealed export.** `passphrase` in the body (12 characters at least) seals the file with `pm-vault` as it is (Argon2id 64 MiB x 3 passes, ChaCha20-Poly1305
     in 1 MiB chunks, authenticated header): the download is a `.pmlock` that `proxymind project unlock` opens, and a wrong passphrase, a cut file or a
     changed byte fails with the vault's one error. The derivation runs inside one of the accounts' hashing slots (`Accounts::with_hash_slot`: the same cap and
     queue limit as a sign-in, `429` when full). `Passphrase` (pm-api `host.rs`) has no `Debug` text, overwrites its bytes when dropped and a deserializer that
     says only "the passphrase must be text" (a number sent as a passphrase is not echoed back); it is in no audit record (`sealed: true` only), security-log
     entry, log line or error. `tests/export.rs` greps the security log, the project's audit records and rows, every answer and **every tracing line the
     test binary emitted** for the right and the wrong passphrase.
   - **Seal at rest and unseal** (`POST /project/seal` with `{passphrase, confirm: true}`, `POST /project/unseal` with `{passphrase}`; `Perm::ProjectSeal`,
     owner, people only, fresh sign-in; both are closed routes taking a `ProjectRef`, and **`CLOSED_STATES` is now active, archived and sealed**, so the
     role is checked first and the handler says `409 project_state`). The server **does not hold the key**: the passphrase is supplied for each seal and
     unseal and used for the one derivation, so a sealed project is closed for good until an owner unseals it, whatever happens to the process (close,
     idle close, restart: nothing opens a project whose row is not `active`). Sealing archives an active project first (it closes; the host's gate is held
     for the file work), seals a snapshot to `project.pmlock.partial`, **opens it again with the passphrase to prove it decrypts**, renames it into place,
     marks the row `sealed` (an `archived -> sealed` transition, `Accounts::seal_project`, with its security-log record and chain note), and only then
     removes the plaintext file, its log and **every backup of the project** (backups are plaintext copies; a sealed project is left out of the daily backups).
     Unsealing decrypts to `project.pmproj.unsealing`, checks it (`pm_store::verify_project_file`: opens read-only, schema not newer than this build,
     `quick_check`, the file's own `project_id` is this project's), renames it into place, marks the row `archived` and removes the `.pmlock`. Five wrong
     passphrases in a quarter of an hour stop further tries for that project (`429`). There are no `sealing` or `unsealing` states: the sealed file is
     complete and checked before the row changes, so `Lifecycle::settle_sealed` (run at every start, when nothing can be in progress) finishes any stop
     from the files alone: a `sealed` row with plaintext beside its `.pmlock` loses the plaintext; a non-sealed project with a `.pmlock` beside its plaintext
     loses the `.pmlock`; `.partial`, `.unsealing` and snapshot leftovers go. **A sealed project cannot be deleted** (unseal it first: `409`); it is listed
     with state `sealed`, owners see Unseal. What it does not do: the project's `home/` (model keys, integration secrets, the evidence key) stays plaintext, and
     the sealed file is a stolen-disk protection, not a running server's (transparent encryption is still Phase 4.3).
   - **Not done here, and where the ADR places it:** import of an export (step 6; `proxymind project unlock` and a copy of the file are how an export opens
     today); console commands for export, seal and unseal (the ADR asks for none; the console has `restore`, `suspend` and the rest); a redacted whole-project
     file (the ADR refuses it); the project switcher and the export of an archived or suspended project (an administrator cannot export at all, as
     section 3 says; the owner exports an active project, or unarchives it first).
   - **Tests.** `pm-api/tests/export.rs` (nine: a scrubbed export opens with the same data byte for byte, no credential in rows or bytes, chain and checkpoint
     verify, the live project keeps its credentials, the temporary file is removed; a setting that cannot be read is emptied; the second sign-in in every
     case (same sign-in, an earlier one, a stale request, a stale sign-in, used up); viewer, tester, token, stranger, administrator and stale sign-in refused
     with no record; sealed export opens only with its passphrase and the passphrase is nowhere; one export at a time and the disk watermark; seal at rest
     and unseal with the same data, wrong passphrase, fresh sign-in, tester and token refused; five wrong passphrases stop the tries; a start after a stop in
     the middle settles the files), `pm-service/tests/export.rs`, `pm-accounts` lifecycle tests for `sealed`, the access table, the access matrix and the
     isolation matrix with the three new routes, `project_scope.rs` (four closed routes), and `ui/tests/e2e-server.mjs` (export, sealed export, seal, wrong
     and right passphrase).
6. **Import by rebuild (F-24).** Section 8. Test: a corpus of hostile files (extra trigger, view, virtual table, wrong
   schema for the version, page count lie, a blob that decompresses huge, another project's `project_id`, a forged
   `created_by`, a `0.0.0.0` listener, enabled schedules and triggers, an absurd assistant `base_url`) is rejected or
   rebuilt inert, never affects another project or the server, and is in safe mode; the imported audit segment verifies;
   a table-coverage test fails when a migration adds an uncovered table; a fuzz target `project_import` joins the
   Nightly matrix.

   *Done 2026-11-29.* What was built, and where it differs from the text above:
   - **Where the code is.** `pm-store/src/import.rs` is the rebuild (quarantine open, schema equality, typed reader, copy; it knows nothing of
     accounts or of the audit record format), `pm-service/src/import.rs` is the policy it is given (`setting_rule`, the audit chain check,
     `verify_imported_segments`), `pm-api/src/import_api.rs` is the API route and `import_managed`, which the console shares, `pm-accounts`
     (`lifecycle.rs`) has the `importing` state machine.
   - **The pipeline** (`pm_store::rebuild_project`; every step before the next, any failure removes the new file and leaves nothing):
     1. *Header*, before SQLite sees the file: the magic, a page size that is a power of two, UTF-8 text, no reserved page region, and **the page
        count in the header equal to the file's length in pages** (a lie is refused), the file within `max_import_bytes`.
     2. *Quarantine open*: `immutable=1` and read-only (no locks, no journal or WAL is read or made, nothing is written beside the file),
        `SQLITE_DBCONFIG_DEFENSIVE` on, triggers, views and untrusted schemas off, `trusted_schema=OFF`, `query_only`, tight limits (SQL length, columns,
        expression depth, compound selects, attached databases 0, variables, trigger depth, function arguments). The bundled SQLite loads no extension.
     3. *Schema equality, before any table is read*: `user_version` must be 1 to this build's, and `sqlite_master` must equal what the migrations
        produce at that version (computed by migrating an in-memory database), table, trigger, view, index and virtual table by name, table and
        text. Anything extra, missing or changed rejects the file; a newer version rejects it; an older one is brought forward by the copy (a column
        it lacks takes the current schema's default). The text of the full-text index's shadow tables is compared by name only (SQLite's wording of
        its own tables may differ between releases).
     4. *`PRAGMA quick_check`*, only now that nothing in the schema can act.
     5. *Rebuild* into a file this server made (`Store::open`, the current migrations). **Row by row through typed readers**, not `ATTACH` with
        column lists as the text says: `INSERT .. SELECT` cannot check a value, a typed reader checks every column's storage class (a blob in an
        integer column is refused), length, UTF-8 and NUL, JSON (with serde's depth limit), 32-byte hashes, short tokens, 0/1 flags. A bad value
        rejects the file; an unknown column or table cannot appear after step 3. The new file's foreign keys are checked at the end.
     6. *Blobs* are copied only when something refers to them, decompressed with the size bound as they are read (`take(declared + 1)`, a window
        limit, a per-blob and a total ceiling), checked against their declared length and their blake3 hash, and **stored again** by this build
        (the bytes read back are the bytes that were recorded: ADR-0002, tested with invalid UTF-8 and NUL). An unreferenced blob is left out
        and counted; a reference to a missing blob rejects the file.
   - **Table coverage.** `COPIED` (typed column lists, in copy order), `SPECIAL` (blobs, settings, the audit tables) and `SKIPPED` (with the reason).
     `every_table_is_covered` fails when a migration adds a table in none of them **or a column the copy does not know**. Skipped on purpose:
     `scan_tasks` and `workflow_runs` (live job state that would resume), `oast_payloads` and `oast_probes` (callback tokens are live credentials on
     this server), the full-text index and its state (derived; the indexer rebuilds it), `sqlite_sequence`.
   - **What is reset or dropped.** Settings go through `setting_rule`: only the keys this release knows are copied (`ui:*` and the known project
     settings); `proxy_listeners`, `oast_smtp`, `oast_public_url`, `oast_dns_domain`, `update_check` are dropped; the assistant's `base_url` and
     **`api_key_env`** are reset (a file could otherwise name an environment variable of the server as the key and an address to send it to);
     workflow triggers and integrations are copied off; the rules of engagement are kept when they parse. Rows: identities and scan schedules get
     `created_by` of the importing person, identities `status = unknown`, schedules `enabled = 0` (also inside their JSON); **approvals that were
     pending or approved become denied** (an approved one would let an action through) and lose their requester fields; AI scans that were running are
     marked failed. The report lists what was dropped (`dropped_settings`), copied inert (`inert`) and skipped, in the answer and in the first chain record.
   - **Identity of the imported project.** A fresh id from `random_id()` always; the original is recorded in the setting `imported_from` and in the
     audit segment, only when it is a plausible id (a path-like value is not recorded). The file's own signed checkpoint is checked against the
     original id: **a file whose `project_id` was edited to another project's is refused** when its checkpoint says otherwise (tested). No trust record
     is written, so the project opens in safe mode until an owner confirms its digest (F-2); `run_as` already ignores the stored `created_by`.
   - **The audit segment** is not appended to the new chain (the file's records are keyed under another server's key, if at all). Migration 29 adds
     `imported_audit_segments`, `imported_audit` and `imported_audit_checkpoints` (append-only triggers, `segment` numbered from 1; a file that
     carried segments from earlier imports carries them along, numbers kept). Before anything is written the caller checks the source's chain
     (`audit::verify`, plain: no key, so a rebuilt chain is not authenticated, only consistent) and each checkpoint (signature, head, original
     project id); a chain that does not hold rejects the file. The new project's **own chain starts with a keyed `project_imported` record**
     (written by `import_managed` with the project's own key; who, the file's SHA-256, the original id, the segment's head and count, what was
     reset) that vouches for each segment. `verify_audit_report` (and so `GET /audit/verify`) gains `imported_segments`: each is checked on its own
     terms (chain, checkpoints, count, head) and must be named by a `project_imported` record of the keyed chain, or the report is not intact.
   - **Routes, permissions, state.** `POST /projects/import?name=&owner=&max_bytes=` (server scope, `Open` in `route_perms`; the handler: a server
     administrator, a person, a fresh sign-in; `Perm::ProjectsImport` in the access table for the text). It is spelled under the project prefix, so
     `project::addressing` treats exactly that path as a server route. The body is the file, **streamed to `incoming/` (0600) and counted**, refused at
     once by `Content-Length` and by the running count above `max_import_bytes` (a limit in the host limits, 2 GiB by default, console
     `limits --max-import-bytes`); a sealed file takes its passphrase in the `X-ProxyMind-Passphrase` header (`Passphrase`, one hashing slot, in no log or
     record) and is opened into `incoming/`, never over a project. Checks before reading: `max_projects`, the disk watermark and room for the copies
     (`507 disk_low`), one import at a time (`409 operation_in_progress`), the owner exists and is active. The catalogue row is `importing` from before
     the first byte of the project file is written (nobody is a member, every route is the uniform 404); `finish_import_project` makes it `active`, adds
     the owner and removes any trust row in one transaction; a failure removes the row and the directory; **a stop in between is cleaned up by
     `Lifecycle::settle_imports` at the next start** (rows still `importing`, their directories, `incoming/`). Answers: `201` with the project and
     the import report, `422 import_rejected` (the reason is safe to show), `400 passphrase_required | wrong_passphrase | not_sealed`, `413
     import_too_large`. Security log: `project_import_started`, `project_imported`, `project_import_failed`.
   - **Console and UI.** `proxymind server project import FILE --name N --owner U [--max-bytes N] [--json]` (a sealed file asks for its passphrase
     through `PROXYMIND_PASSPHRASE` or a prompt) calls the same `import_managed`. The Projects page has an **Import a project file** form for
     administrators (file, name, owner, passphrase for a sealed file; the browser streams the file) and shows what was dropped and switched off. No
     new runtime dependency.
   - **Fuzz.** `fuzz/fuzz_targets/project_import.rs` (raw bytes, and a valid file with up to 64 single-byte patches; asserts no panic, the source
     unchanged, no file left when refused, and an integrity-checked, reference-intact file when accepted) is in `fuzz/Cargo.toml` and the Nightly
     matrix. `cargo check` of it passes on stable; cargo-fuzz and a nightly toolchain are not installed in the build sandbox, so it has not been
     run under libFuzzer. `bytes_changed_anywhere_in_a_good_file_are_refused_or_rebuilt_whole` runs the same invariants on a fixed walk in every test run.
   - **Not done here, and where the ADR places it:** the project switcher and the rest of the Projects page (step 8); `project_creation` modes beyond
     `admins` (so import is administrators' only, as answer 5 says); a bound on the time a quarantine `quick_check` takes (SQLite's progress handler
     is not enabled in the bundled build; the size limit bounds it); authenticating the imported chain (it carries no key we know: only a checkpoint
     signed by a key an owner pins, `proxymind audit verify --checkpoint-key`, does that); importing a file into an existing project (never: a new project
     only).
   - **Tests.** `pm-store/src/import.rs` (table coverage, the typed reader), `pm-store/tests/import.rs` (12: a good file with its traffic byte for byte
     and its live rows inert; extra trigger, view, index, table and virtual table; changed definition, older, newer and zero version; page count lie,
     bad headers, UTF-16, reserved space, a sealed file; a damaged page; a blob that decompresses huge, lies about its length, does not match its
     hash, or is referenced and missing; wrong types, lengths, NUL, JSON, tokens, hashes; a path-like original id; the audit check and segment and
     their append-only triggers and carrying; the size limit; the mutation walk), `pm-api/tests/import.rs` (7: an export imported end to end:
     new id, owner, no trust, safe mode, traffic, inert settings, the audit segment verifying and tamper detection, isolation from another
     project and the listing; the forged id with and without a checkpoint and the corpus through the API leaving no row, directory or file;
     administrator-only, token and stale sign-in; the limit and one at a time; sealed with wrong, missing and right passphrase and the passphrase in
     no log; a stop mid-import settled at start; the settings rules), `pm-cli/tests/server_projects.rs` (console import), the access table and matrix,
     the isolation matrix, `project_scope.rs`, and `ui/tests/e2e-server.mjs` (import, refusal, sealed import).
7. **Capture upload (F-27).** Token kind `capture`, `TrafficCapture`, the frame format, the endpoint, the origin table,
   in-scope filtering, quota and rate limits, `proxymind capture push|status|set`, the background sync, the Setup page.
   Test: a corpus (invalid UTF-8, folded and duplicate headers, HTTP/2 text form, chunked bodies, a 40 MB body, WebSocket
   messages, raw streams) reads back **byte for byte** from the server; a killed upload resumes without duplicates; a
   capture token cannot read, send or change anything; a record whose claimed path differs from its bytes is stored under
   the derived one; out-of-scope rows are dropped and counted; offline for an hour, then catch-up.
   *Done 2026-11-30.* What was built, and where it differs from the text above:
   - **Token kind and permission.** `TokenKind::Capture` (`pm3_capture_<64 hex>`; pm-accounts migration 7 rebuilds `tokens` for the CHECK, tested with rows
     kept; the single-user file store refuses the kind, a tier cap is dropped) acts as `ActorKind::Capture` (`capture:<name>`, every tier denied by the gate). Its
     only permission is the new `Perm::TrafficCapture` (owner and tester roles, so a viewer's capture token stores nothing): `Principal::allows` gives a capture
     actor that perm and nothing else, and gives the perm to no agent, plugin, scanner or CI actor; a person with a working role may also take it. The guard's
     allow-list (`server_mode::capture_route`) lets a capture token reach exactly `POST /capture` and `GET /capture/cursor`, before anything is opened (so not
     the project list, events or MCP either). The access table, route_perms, contract table, SDK types, access matrix (a capture-token section: every route
     and tool driven with one, only those two allowed) and the isolation matrix (token B is now a capture token; `tok_b_agent` serves the checks that need to
     read) are updated.
   - **Frame format** (`pm-service/src/capture_frame.rs`, pure): the 8-byte magic `PMCAP\x01\0\0`, then frames of a big-endian u32 header length (1 to 256 KiB), a JSON
     header and raw byte parts. Every header has `kind` (`exchange`, `ws_message`, `stream`) and `parts`, the length of each part (`null` for an absent one), so
     framing is independent of meaning: a record the server refuses (over `max_capture_record`, unknown kind, bad fields) is skipped without buffering or losing
     the next. Exchange parts: request, response, request as sent, response as delivered; a WebSocket message refers to its exchange by `exchange_local_id`; a
     stream goes whole, once ended (one part: every chunk's kept bytes). Not used: HTTP-level gzip. `instance` and `local_id` are in each header.
   - **Endpoint and resumption.** `POST /capture` reads the body as a stream and commits every 100 records, after one second of quiet, or at the end, one
     transaction per batch (`Store::capture_commit`). The origin table (project migration 30: `capture_origins`, keyed by the token's actor, the local project's
     `instance`, the kind and the local id, mapping to the row or to NULL for a dropped record; `capture_marks`, the high-water mark and counters per kind)
     makes a repeat a duplicate. The answer is a report (`stored`, `duplicates`, `dropped_out_of_scope`, `rejected`, `corrected`, `clamped_times`, the first
     rejections with reasons, `acked_through` per instance, `complete`, `stopped`). `GET /capture/cursor` gives the marks. Two tokens never share an origin.
   - **Derived, not claimed** (`pm_http::summary`, read-only, lenient about folded or odd headers because a replayed edit is recorded as sent): method and path from
     the request line (an absolute-form target is reduced to its path), host and port from the `Host` header (default port of the claimed scheme), status from
     the status line. A request that does not parse is stored with method `?` and an error note (host: the claimed one if plausible). The host of a stream and of
     a request with no `Host` header can only be the claim. A mismatch with the claim is counted in `corrected`; `source` is `capture`, `actor_id` the token's,
     `client_addr` the uploader's connection, the time clamped to 90 days back and 5 minutes ahead, `changes` bounded, identity and hypothesis dropped.
   - **Scope, quota, rate.** `capture_in_scope_only` (project setting `capture`, default on; `GET/PUT /capture`, owners, `Perm::NetworkWrite`) is checked on the
     derived values with `Policy::roe_scope_check` (the rules alone: the egress floor guards sends, and nothing here sends); a dropped record is remembered, so a
     resend is a duplicate, and a WebSocket message of a dropped exchange is dropped. Host limits `max_capture_batch` (32 MiB, several records only up to it, else `413`),
     `max_capture_record` (64 MiB), `capture_records_per_min` (60,000) and `capture_bytes_per_min` (1 GiB) per token (`429` + `Retry-After`, what came before stays);
     the project's quota ends the upload with `507 storage_quota`. Every upload writes one `capture_upload` audit record, and committed rows publish the usual
     events after each batch.
   - **Client** (`pm-service/src/capture_sync.rs`): `<home>/capture.json` (0600, refused if others can read it; `http://` for loopback only; a pin for a self-signed
     server); cursors and the instance id are settings of the local project; the cursor moves only when the server answered (or by its `acked_through` after a partial
     answer); WebSocket messages wait for their exchange, an open stream waits to end (24 h grace after a crash); with `in_scope_only` (default) the client leaves out
     what its own rules call out of scope. `Service::start_background` runs the task (`BackgroundOptions.capture_home`; `ui` and the desktop app set it, `proxymind proxy`
     spawns it): every 2 s, debounce of 1 s of quiet (5 s at most), 2 s doubling to 5 minutes after an error, 5 minutes at once for an error waiting will not mend
     (refused token, wrong project, full project). `proxymind capture set | push | status | off | clear`; `set` takes the server's `--project ID` (the global option, as with `login`)
     and asks the server first. A hosted `Service` never runs it. UI: the Setup page's capture section (status on a machine, setting and uploaders on a server) and the
     `capture` token kind; `GET /capture/sync` feeds it.
   - **Tests.** `pm-api/tests/capture.rs` (14: the corpus of invalid UTF-8, folded and duplicate headers, bare LF, HTTP/2 text form, chunked, a 40 MB body, a change by a
     rule, no response, WebSocket messages and streams read back byte for byte with no row corrected; a connection cut mid-upload resumes without duplicates; a
     claimed summary that differs from the bytes; scope drops and the owner's setting; client-side scope; a capture token reads, sends and changes nothing, an agent
     token and a viewer's capture token cannot upload, a revoked one stops; offline for an hour, then catch-up with the recorded times, across a restart; the background
     sync's backoff and recovery; record, batch, rate and quota limits; damaged bodies; events), `pm-store/tests/capture.rs`, `pm-cli/tests/capture.rs` (the binary against a running
     `serve`), the matrix and isolation tests, `pm-accounts` (the kind, the migration), `pm-http` and `capture_frame` unit tests, the access table test, the UI e2e (both
     scripts), fuzz target `capture_frames` (checked, not run under libFuzzer).
   - **Not done here:** gzip of the body, a "sync now" button, noticing two copies of one project file (they share an instance id; documented), the desktop app was changed
     (`capture_home`) but could not be compiled here.
8. **UI.** Project switcher and Projects pages (members, lifecycle, quotas, import, export), capture status, the
   unprefixed UI routes keep working for the default project. Test: the server browser test (`e2e-server.mjs`) with two
   projects and three accounts (owner of A and viewer of B, owner of B, a stranger).

   *Done 2026-11-30.* What was built, and where it differs from the text above:
   - **The project in the address.** `?project=<id>` (a query parameter, so the app's `#/page` links keep it and a reload or a shared link carries it). With none, the default
     project and the unprefixed routes are used (every address that worked keeps working); when the default is not one of the person's, the first project they may open is
     picked and written to the address. A project that is not in `GET /projects` is "Project not found" (the same words whether it exists or not, like the API's uniform 404),
     or, for a person with no project at all, the empty state; one that is archived, suspended or being deleted gives a screen with the Projects page (an owner unarchives).
   - **API client.** `setApiProject` / `apiUrl` / `isServerRoute` in `ui/src/api.ts`: every call and link (`api.*`, the event stream, report, evidence and CA downloads) goes to
     `/api/v1/projects/{id}/<route>` for the selected project, except the server routes (`/projects…`, `/admin/projects…`, `/auth/…` other than the members), which is the server's
     own `is_server_path` rule. Single-user mode and the unprefixed form set no project. A 404 `project_not_found` on the selected project makes the shell read its list again.
   - **Switching.** The shell renders `<App key={project id}>`: a switch unmounts the whole app (every page's state and fetched data), its cleanup closes the old `EventSource`,
     and the new app opens the new project's stream; the replay draft in `sessionStorage` is cleared. Nothing is cached in module state.
   - **Role per project.** `GET /projects` carries the role; the `AuthCtx` the pages read has `role` and `project_id` of the selected project (the server's `/auth/me` role is
     the default project's), so the sidebar, the viewer class and the Account page follow it; a `role` event, a stream error, the tab becoming visible, the switcher getting focus
     and a change on the Projects page read the list again (no timers).
   - **Pages.** Header switcher; Projects page (Open, members and invites of any project the person owns, the selected project's capture section; lifecycle, export, seal, quotas and
     import were there); the no-project screen. No Rust change: the routes were all there (`/projects/{id}/auth/members` and `/auth/invites` with `project_id` included).
   - **Test.** `ui/tests/e2e-server.mjs`, section "Projects: a switcher...": Atlas and Borax with a canary host each, alice (owner of Atlas, viewer of Borax), bob (owner of Borax), carol
     (removed from Atlas, so a member of nothing); the switcher lists exactly a person's projects, a canary of one project is never on the other's screen, the event stream of the old project is closed
     and exactly one is open, viewer controls in Borax, the 404 body for Atlas is bob's 404 for a project that does not exist, carol's empty state, the back button keeps the project,
     a reload keeps it, and the administrator's unprefixed address uses the unprefixed routes.
   - **Not done:** a per-project default page, unread counters for the other projects, SDK default clients on the prefixed form.
9. **Security review for 3.3.** Review against this ADR, add F-23 to F-28 to the threat model with closed or accepted
   status and the owner's name, extend `docs/security-review-phase3.md` or a sibling, update the Phase 3 gate status.

   *Done 2026-11-30.* The review is `docs/security-review-3.3.md` (checklist with evidence, findings, the gate statement). What it found and where it differs from the text above:
   - **The owner's name is not recorded.** The step asks for "closed or accepted status and the owner's name"; F-23 to F-29 have final statuses in the threat model, and every
     acceptance field stays `pending owner`: nothing is recorded as accepted by anyone.
   - **Fixed, with tests that fail without the fix:** F-30 (an abandoned request leaked a project slot: `ProjectHost::get` now runs the open as its own task), F-31 (a stalled request
     body held a request slot: `HostConfig::request_body_idle`, 30 s), F-32 (request rules and session rule values in the audit chain and in an export without secrets: audit
     records hide them, the scrub hides them and switches request rules off, and two tests fail when a setting or table has no export decision), F-33 (the import had no time bound:
     `RebuildLimits::max_time`, a watchdog interrupt). F-25's residual was reduced (`/exchanges`, HAR export, audit verify, evidence pack and regression export run on the blocking pool).
     A redirect test was added for the egress floor.
   - **Open:** F-34 (an export without secrets still carries replay drafts, approval parameters, workflow run variables, callback tokens and earlier audit records), F-35 (two copies of
     one project file lose captured rows under one token), F-36 (an administrator can invite into any project, against section 3's "cannot add themselves"), F-37 (no connection-level
     timeouts before authentication). None is high. **Update (2026-11-30): all four were then fixed with the recommended fixes** (`docs/threat-model.md`, `docs/security-review-3.3.md`). Not run: `cargo deny`, `cargo audit`, libFuzzer.

**The isolation matrix** (`crates/pm-api/tests/isolation.rs`, from step 3, grown with each step): projects A and B with
canary data in each (a finding title, an exchange host, a note, a model snapshot, an audit entry); accounts alice
(owner of A, viewer of B), bob (owner of B), carol (none), tokens for A (agent) and B (capture), an anonymous caller.
For **every operation of the contract table, every MCP tool and the event stream**, as each caller against each project,
compare with the committed expectation (`docs/access-matrix.md`, now with a project axis): allowed, denied (403) or
not found (uniform 404, body identical to a nonexistent project's). For every allowed answer for project A, assert
B's canaries are absent; with concurrent writes to both, a stream on A never carries an event of B. Source-scan tests
add: no mutable `static` outside an allow-list; every handler takes `ProjectCtx` or is server-scoped; no path inside
`pm-service` is built from the install home in hosted mode.

## Open questions for the owner
Answered 2026-11-29: the owner took the recommended answer to every question below.

1. **Who creates projects?** A server admin only, who names the first owner (recommended); or users with a flag; or any
   user. And may the admin see project names and sizes in `/admin/projects` (recommended: yes, never content)?
2. **Isolation level.** One process, projects separated by authorization, for a team or firm whose members trust each
   other (recommended); or require a process per project now (large, and the router and supervisor become new
   security-critical code). Mutually distrusting tenants get a server each.
3. **The legacy routes.** Keep `/api/v1/<route>` working for the default project (sessions) and the token's project
   (tokens) until a later major version, with a `Deprecation` header (recommended); or stop serving them in server mode
   one release after the UI moves.
4. **Whole-file export.** Owner only, with secrets behind a second fresh sign-in (recommended); testers keep HAR, curl,
   evidence pack and regression zip; viewers get redacted reports. Or let testers export the file too, as ADR-0022's
   table can be read.
5. **Import.** Server admin only, by rebuild, 2 GiB limit (recommended); or any owner of a new project; or allow
   adoption of a validated file without rebuild (faster, weaker).
6. **Capture.** Replicate the local project to the server, with `capture_in_scope_only` on by default (recommended);
   or let the local proxy write straight to the server (no offline mode, the server in the interception path).
7. **Model keys.** Per project, owner-set (recommended); or also an admin-provided server key that projects may opt
   into, with a cost cap per project (needs its own design).
8. **Egress floor default.** Deny loopback, link-local and metadata, the server's own addresses and what the admin lists,
   and allow RFC 1918 ranges because internal engagements are the product (recommended); or also deny private ranges
   by default and make the admin list what is allowed.
9. **Defaults.** `max_open_projects` 16, 10 GiB per project, 7 daily backups, 7 days of trash, idle close after 15
   minutes, 5 GiB free-disk watermark (recommended); or other numbers. Delete removes backups when the trash expires, not
   at once (recommended).
10. **F-18 (identity hosts).** Decide it separately, before the Phase 3 gate, and do not make 3.3 wait for it
    (recommended: record the hosts at capture, default to the capture host and its registrable domain, owner can add,
    refuse rather than approve, as for F-5); or make it a precondition of the first multi-project release.
