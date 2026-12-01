# ADR-0025: Shared work: assignment, comments on exchanges, findings and issues, and presence over the event bus

**Status:** Accepted (2026-11-30; recommended answers taken under the owner's standing instruction of 2026-11-29; roadmap work package 3.4). The
questions at the end are listed with the recommendation taken for each, so the owner can revisit any of them. Proposed 2026-11-30. Finding ids
(F-1, F-2…) refer to `docs/threat-model.md`. The 3.3 review used F-30 to F-37, so findings this ADR opens are numbered **F-38 onward** and go into
the threat model at step 5 (ADR-0024 had reserved F-29 to F-35 before the 3.3 review used them; its findings were renumbered F-46 to F-52 on 2026-12-01).

## Context
What exists (`docs/handoff.md`, ADR-0018, ADR-0022, ADR-0023):
- **Notes are single-voice.** An exchange has `tags` and one free-text `notes` column (`PUT /exchanges/{id}/annotation`, `Perm::NotesWrite`); the
  Organizer (`organizer` table, `pm-service/src/organizer.rs`) keeps exchanges aside with a status (`new`, …) and one `note`. A finding
  (`findings` table: `status` `suspected | proven | confirmed | false_positive | reported`, `actor`, `evidence`, `issue_links`) has a description and no
  discussion. The **Issues page** (`ui/src/pages/Issues.tsx`, `GET /scan/issues`) lists passive scanner issues (`ScanIssue`: `check`, `origin`, `path`,
  `exchange_ids`): they are computed from traffic, **not stored**, and are leads that a person promotes to a finding.
- **Nobody owns anything.** There is no assignee, no work state apart from a finding's verdict, no "mine" list. `actor` on a row says who made it.
- **Roles exist.** ADR-0022 gives `owner`, `tester` and `viewer` per project; a viewer reads redacted history, findings and reports and
  "comment only (3.4)": the table row exists, the feature was deferred here. `Perm` (`pm-service/src/access.rs`) is deny by default, every public
  `Service` method asks `require` first, the route table (`pm-api/src/route_perms.rs`) and the MCP tool table (`pm-mcp::tool_perm`) ask again, and
  `docs/access-matrix.md` is generated and tested. `redacts_for` is true for a viewer and, when the ROE says so, for an agent; `json_for` redacts and
  wraps; there is one `Redactor` per user and project (F-5, F-6: pattern based, not a promise).
- **The bus exists.** `Service` publishes typed `Event`s after commit on a `broadcast` channel; `GET /api/v1/events?topics=` streams them as SSE with
  `seq`, per-actor filtering in `event_for` (`topic_perm`: topic to `Perm`; agents lose out-of-scope targets), `resync` on lag, a session re-check every two
  seconds (`WATCH_EVERY`) and keep-alives. Events carry ids and state words only, never text (ADR-0018). The bus is per project (ADR-0023: one `Service` per
  project, so a stream never carries another project's event).
- **Server mode gives identities.** On a project server a `Principal` has `user_id`, role, token and session; members come from `pm-accounts`
  (`members_of_project`); audit records carry the principal. Single-user mode has one implicit owner (`human:local`) and no accounts.
- **Export and import are strict.** An export without secrets (`pm-service/src/export.rs`, `scrub_secrets`) must have a decision for every table and
  setting (`TABLE_DECISIONS` in `crates/pm-service/tests/export.rs` fails otherwise); the import by rebuild (`pm-store/src/import.rs`) fails
  `every_table_is_covered` for an unknown table and rebuilds from a typed column list; actors of a file are never trusted (ADR-0023 section 8).
- 3.5's notifier (`integration_events.rs`) already turns bus events into Slack and signed webhook messages with ids and state words.

What does not exist: more than one voice on an exchange, finding or issue; a viewer able to ask a question; a way to say who works on what and how far
they are; a way to see that a colleague is on the same finding right now (two testers prove the same finding twice).

Constraints: ADR-0002 (traffic bytes untouched; comments are not traffic), ADR-0005 (one service layer), ADR-0018 (typed events, ids only, no polling),
ADR-0022 (roles, people-only sets, per-principal audit, viewer redaction), ADR-0023 (per-project files, isolation matrix, export and import decisions per
table), "target content is untrusted, including when shown to a model", no `unsafe`, UI free of extra runtime dependencies.

**Assumption:** a project has a handful of members (two to ten people). This is a work list and a thread, not a chat product, and not a ticket system
(3.5 already syncs with trackers).

## Decision

### 1. Assignment
- **What can be assigned: findings and Organizer items.** A finding is the unit of work a team shares; an Organizer item is the existing "exchange I
  want someone to look at" list, so **an exchange is assigned by putting it in the Organizer** (one mechanism, no per-row column on the largest table).
  Not assignable: raw exchanges (millions of rows, no work meaning), scan tasks, fuzzer attacks and workflow runs (machine runs, already owned by whoever
  started them, `RunsReadAll`), scanner issue leads (not stored: promote to a finding first, which the Issues page already does).
- **To whom:** one **person** who is a member of the project with `owner` or `tester`. Never a token, agent, plugin or viewer. One assignee per item
  (a second person gets a comment and a mention).
- **State** is independent of the finding's verdict: `open` → `in_progress` → `review` → `done` (any move between them allowed; `done` is not a finding
  status and closes nothing). The verdict (`suspected`, `proven`, …) keeps its own rules (`FindingStatusFinal`). A new assignment starts at `open`; an
  item that has no row is "unassigned".
- **Storage:** new table `assignments(target_kind, target_id, assignee_user, assignee_name, state, assigned_by, assigned_ms, updated_ms)`, primary key
  `(target_kind, target_id)`, `target_kind` in `finding | organizer` (CHECK). One current row per target; the history is the audit chain (every change is an
  audit record with the principal), not a second table.
- **Who may assign and move:** owner and tester may assign and reassign any item to any working member, take an item themselves, and move its state;
  a tester may also move the state of an item assigned to someone else (the owner of the work is a convention, not a lock). **Viewers cannot assign or
  see assignments. Agents cannot assign, claim, read or move** (people only): handing work to an agent is a person's act through the normal tools, and
  the roster of a team is not something an agent needs.
- **Leaving the team.** A demotion to `viewer` or a removal releases that person's items (`assignee` cleared, state back to `open`, one
  `AssignmentChanged` each, audit `assignment_released`), triggered from the same hook that updates registered principals
  (`principals_of_user_changed`). Open work is never silently stuck with a person who cannot see it.
- **Notification** is the event, nothing more: `AssignmentChanged` reaches the assignee's open UI (a toast and a nav badge: "N open for you") and, through
  3.5's notifier, an integration that has switched on the new kinds `assignment_changed` (off by default). The message carries kind, id, assignee handle,
  state; never a title, description or comment text. No email in 3.4 (question 7).
- **"Mine":** `GET /assignments?assignee=me&state=open,in_progress` and a "My work" card on Overview plus a Findings filter. A finding the person is
  assigned to shows in their list whatever its verdict.

### 2. Comments
- **Targets:** `exchange` (by exchange id), `finding` (by id) and `issue` (a scanner lead, by `issue_key`: the first 16 hex characters of blake3 over
  `check | origin | path`, so the same lead has the same thread after a re-scan; `target_id` is 0). **Not** reports (a report is generated: discuss the
  findings it cites, question 9), not Organizer items (they have a note and are assigned; comment on the exchange they point at), not scan tasks.
- **A thread, flat.** No nesting, no reactions, no attachments. Plain text up to 8 KiB (UTF-8), at most 200 live comments per target and 20,000 per
  project; beyond that `422 comment_limit`. Rendered in the UI **as plain text** with whitespace kept, never as markdown or HTML, and links are shown as
  text, not clickable (a crafted `<img>` or link in a quote must not call out, and a quote may hold target-controlled text).
- **Storage** (one append-only migration, applied in step 1):
  - `comments(id, target_kind, target_id, issue_key, author_user, author_name, author_kind, author_role, audience, body, mentions, revision,
    created_ms, edited_ms, deleted_ms, deleted_by)`: the current head. `author_kind` is `human` or `agent`; `author_role` is the role at the time of writing.
  - `comment_revisions(comment_id, revision, body, audience, actor, ts_ms)`: **append-only** (UPDATE and DELETE triggers refuse, like the audit log's).
    Revision 1 is the first text.
  - Nothing in `exchanges` or `findings` changes; counts for badges come from `GET /comments/counts?kind=exchange&ids=…` (at most 500 ids per call), not
    from a column.
- **Who may comment:** owner, tester and **viewer** (the deferral of ADR-0022 is closed: a viewer may comment on anything they can read, which is what a
  client asks questions with, limited to 4 KiB and 20 comments per hour per viewer; question 1), and agents (below). A comment is not a write to the project's findings or notes: `CommentsWrite` is a
  separate permission, so the "viewers cannot write" rule of ADR-0022 stays true for everything else.
- **Audience** (`working` or `all`) is the privacy rule:
  - A comment by an owner or tester is **`working` by default** (owners, testers and agents see it; viewers do not) and can be shared with viewers per
    comment (`audience: all`). A comment by a viewer is always `all`. A comment by an agent is always `working`; a person may publish it after reading it.
  - Changing the audience is an edit (a revision). Narrowing hides the comment from viewers at once.
- **Redaction: the secret never reaches a viewer or an agent, in two places.**
  1. **At write, for `audience: all`.** The server runs the body through the project's shared comment redactor (`redactor_scope("comments")`: its
     placeholders are never sent back). If it finds a secret (a token, cookie, key, password: the same patterns as everywhere, so F-6's limits apply) the
     request is refused with `422 secret_in_shared_comment`, listing the replaced text as the **already redacted preview**; resending with
     `accept_redacted: true` stores the redacted body. The same pass runs when a `working` comment is widened to `all`. So what is in the database for a
     shared comment is already redacted, and a pattern the redactor misses is the only residue.
  2. **At read, for viewers and agents.** `comment_view(actor, row)` in `pm-service/src/comments.rs` passes every comment text through
     `redactor_for(actor)` (the per-user redactor: viewers always, agents when the ROE asks, as for findings). A `working` comment is not sent to a viewer at all.
  - Placeholders are **never expanded** in a comment (a comment is not a request): `[REDACTED:…]` written by anyone stays text.
  - **Quoting.** The UI "quote selection" button copies the selection from the exchange view **as that user sees it** (a viewer's selection is
    already redacted; a tester's is raw). Nothing else inserts traffic into a comment. The composer shows a warning chip when audience is `all`
    and the text looks like it holds a secret (the same pass as the write check, run through `POST /comments/check`, which stores nothing).
- **Edit, delete, purge.** The author edits their own comment (new revision, `edited_ms`; the UI shows "edited" and the history to the author and owners).
  The author and an owner delete a comment: it becomes a **tombstone** (`deleted_ms`, `deleted_by`; the text is hidden from everyone, revisions stay for
  owners' audit view `GET /comments/{id}/history`). An owner can **purge** (`DELETE /comments/{id}?purge=true`, fresh sign-in on a server), which blanks
  every revision's text and keeps the metadata, for the day a real secret was posted. Nobody else edits another person's words; an owner cannot rewrite a
  comment, only remove it. If a target can ever be deleted, its comments are purged in the same transaction (a test fails otherwise).
- **Mentions.** `@handle` in the body is matched server-side against the project's working members (and viewers, only for `all` comments); the matches are
  stored in `mentions` (user ids) and named in the event. An unknown handle stays plain text. A mention notifies in the UI and, if enabled, 3.5's
  notifier (ids and handles only).
- **Agents.** An agent with `CommentsRead` reads comments of targets it may read (history or findings, scope checked as for `ExchangeRecorded`), through
  the redactor and **wrapped as untrusted** (`<untrusted_target_content>` with the author, role and kind in the wrapper): a comment can quote a target
  and a viewer's words are not instructions, so **no comment is ever an instruction to a model**. An agent with `CommentsWrite` adds comments
  (`comment_add`: `author_kind: agent`, shown with an "agent" badge and its token name, audience `working`, 30 comments per hour per token, 2 KiB, no
  mentions of viewers, no edit or delete of anything). The text an agent writes may hold target-derived content: it is stored as written and shown
  wrapped to other agents and as plain text to people; it is not trusted by the project (it never changes a verdict or a status).
- **Audit:** `comment_added`, `comment_edited`, `comment_deleted`, `comment_purged`, `comment_audience_changed`, each with the principal and the target, and the
  **byte length, never the text and never a hash of it** (a short secret would be guessable from a hash). A test greps the audit chain for a seeded secret.

### 3. Presence
- **Ephemeral, in memory, no table.** `PresenceHub` in `pm-service/src/presence.rs`: a map from `presence_id` to `{ user, name, page, object, last_seen }`. A
  restart or a closed project empties it. Nothing is exported, imported, audited or backed up.
- **No polling and no new heartbeat (ADR-0018).** A person is present **while their event stream is open**. The stream (`GET /events` with topic `presence`)
  starts with one `hello { presence_id }` event; a drop guard removes the entry when the stream ends. The stream task already wakes every two
  seconds for its session check and stamps its entry, and one sweep per project removes entries that were not stamped for 30 s (a laptop that went to
  sleep), so presence needs **no client timer and no extra request**.
- **What the client sends:** only when the view changes, `PUT /presence { presence_id, page, object? }` (debounced to one per second, rate limited to two per second per
  presence id, 30 per minute per person), and `page: null` when the tab is hidden (the browser's visibility event: "away"). `page` is a value of a fixed
  enum (`history`, `findings`, `issues`, `replay`, `organizer`, …), `object` is `{ kind: exchange | finding, id }` or nothing. **Never a URL, a query, a search
  text, a host, a path or a title.**
- **Multi-tab.** Each tab has its own stream and `presence_id`. The hub shows one row per person with their views (`alice: Findings #12, History #455`, "2 tabs");
  a person who closes one tab stays present through the other.
- **What is published:** `PresenceChanged { user, name, views: [{page, object}] }` on the new topic `presence`, an empty `views` meaning "left", coalesced to
  at most one event per person per 250 ms. A new stream asks `GET /presence` once for the current rows, then follows events (`resync` refetches it).
  Cap: 200 entries per project and 8 streams per person (`429` beyond).
- **Who sees what:** `PresenceUse` is for **owners and testers, people only**. **Viewers neither appear nor see anyone, and agents never see presence**: a client
  looking at a finding is not the team's business to display, and presence says nothing an agent needs (question 6).
- **Privacy:** presence is **on by default and opt-out per person** (account preference `presence_share`, `PUT /auth/preferences`, a session-only account
  endpoint like the other account routes; stored in `server.db` in a new append-only migration `user_prefs`), and an owner can switch it off for the whole
  project (`presence.enabled`, a project setting, default on when the project has two or more working members). When off, the stream still opens, no
  entry is created and `hello` carries `presence_id: null`. Single-user mode: no hub, no UI.

### 4. Events
Three new topics and event variants, each with ids, handles and state words only (ADR-0018's rule: a variant with free text is a new leak path; bodies, titles
and descriptions are never in an event, a consumer fetches through the actor-checked call):

| Topic | Event | Fields | `topic_perm` | Who gets it |
| --- | --- | --- | --- | --- |
| `comments` | `CommentChanged` | `id`, `target_kind`, `target_id` (`issue_key` for leads), `what` (`added`, `edited`, `deleted`, `purged`, `audience_changed`), `author` handle, `author_kind`, `audience`, `mentions` handles | `CommentsRead` | owner, tester, viewer (only for `audience: all`), agent (in scope, `audience` any) |
| `assignments` | `AssignmentChanged` | `target_kind`, `target_id`, `assignee` handle or null, `state`, `by` handle | `AssignmentsRead` | owner, tester only |
| `presence` | `PresenceChanged` | `user`, `name`, `views` | `PresenceUse` | owner, tester only |

- **Filtering is in `event_for`**, the one place (ADR-0018): the topic check by `Perm` first; then `CommentChanged` with `audience: working` is dropped for a
  viewer; for an agent, a comment on an exchange or finding whose target is out of scope is dropped, and one whose scope cannot be determined is dropped (as
  `ExchangeRecorded`); the `author` of a `deleted`/`purged` event is kept (a handle is not a secret). The per-project bus makes isolation structural (ADR-0023).
- **Published after commit**, like every event; a rolled-back comment publishes nothing. `resync` makes the UI refetch the open thread, the counts and its
  assignments. The stream's session re-check already ends a stream of a demoted person; a demotion also removes their presence entry.

### 5. Access and audit
New `Perm` entries (generated into `docs/access.md` and `docs/access-matrix.md`; `people_only` as marked):

| `Perm` | Owner | Tester | Viewer | People only | Covers |
| --- | --- | --- | --- | --- | --- |
| `CommentsRead` | yes | yes | yes (`audience: all`, redacted) | no | list, count and history of comments on what the role can read |
| `CommentsWrite` | yes | yes | yes | no | add; edit and delete one's own; agents add only |
| `CommentsModerate` | yes | no | no | yes | delete another person's comment, purge, read comment history of others |
| `AssignmentsRead` | yes | yes | no | yes | list assignments, "mine", assignable members |
| `AssignmentsWrite` | yes | yes | no | yes | assign, reassign, unassign, move state |
| `PresenceUse` | yes | yes | no | yes | open the `presence` topic, `GET`/`PUT /presence` |

- **Routes** (all project scope, so also under `/projects/{id}/…`): `GET /comments?kind=&id=` and `?kind=issue&issue_key=`, `GET /comments/counts`,
  `POST /comments`, `POST /comments/check`, `PATCH /comments/{id}` (text and audience), `DELETE /comments/{id}[?purge=true]`, `GET /comments/{id}/history`;
  `GET /assignments`, `PUT /assignments/{kind}/{id}`, `GET /assignments/members`; `GET /presence`, `PUT /presence`; the account route
  `PUT /auth/preferences`. Each is a row of `route_perms.rs` and of the contract table (so of the OpenAPI document and SDKs, ADR-0019).
- **MCP tools for agents: `comment_list` and `comment_add` only** (`tool_perm`: `CommentsRead`, `CommentsWrite`). No assignment tool, no presence tool, no edit or
  delete of comments, no moderation. People-only: assignment, moderation, presence.
- **Capture tokens and viewer tokens.** A capture token takes none of these (it may only upload). A token's role is the lower of its ceiling and its owner's, so a
  viewer-ceiling token may read and comment (as a viewer would) and nothing more.
- **Audit with the principal** (user, token, session, address, as ADR-0022 step 6): `comment_*` as above, `assignment_set`, `assignment_released`, `assignment_state`,
  `presence_pref_set`, `presence_project_set`. Presence updates are not audited (ephemeral, high volume, no data). No audit detail holds comment text.
- **Isolation matrix** (`crates/pm-api/tests/isolation.rs`) gains the new routes, both tools and the three topics, with canaries in project A and B: a comment
  text, an assignee name, a presence page. Source scan: every handler of the new routes takes `ProjectCtx`; no new mutable `static` (the hub is in `Service`).

### 6. Export and import
- **Export without secrets** (`TABLE_DECISIONS`, `scrub_secrets`): `comments` and `comment_revisions` are **scrubbed: all bodies replaced by a marker, revisions
  dropped**, metadata kept (target, author handle, times, audience, deleted flag) so counts and "who talked" survive. Reason: a working comment is raw text a
  tester typed and may quote a credential, and the pattern redactor is not a promise (ADR-0023 refuses a redacted whole-file export for the same reason). A
  test seeds a secret in a working comment, an edited revision and a tombstone and finds no byte of it in the exported file. `assignments`: **kept** (a handle,
  a state, ids: no credential). Presence: no table, nothing to decide. The `settings` row `presence.enabled` goes in `SETTING_DECISIONS` as no secret.
- **Export with secrets** (second sign-in, owner) keeps comments and revisions as they are: it is the project as the owner holds it.
- **Import by rebuild** (`pm-store/src/import.rs`): `comments`, `comment_revisions` and `assignments` join `COPIED` with typed columns (kinds, CHECKed enums, lengths
  bounded as above, text valid UTF-8 at most 8 KiB, ids positive; the revision chain checked: revision numbers consecutive from 1). **Authors and assignees of a
  file are never trusted**: `author_user` and `assignee_user` are cleared, the name is kept as a label (`alice (imported)`) and `author_role` as written, every
  imported assignment becomes `open` and unassigned with the old handle in a note, so no account of the new server is impersonated and nobody is "assigned" something
  they never saw. `every_table_is_covered` and the column check fail until this is done (migration and import land in the same step).

### 7. Single-user mode
There is one person, so there is nobody to assign to or to be present with: the assignment controls and presence are **hidden** (no hub, no `hello` presence id,
`GET /assignments/members` has one entry), and the API still works (an assignment to `human:local` is allowed, for scripts and tests). **Comments stay**: a
thread on an exchange, finding or lead is a better notebook than the single `notes` string, and an agent's comments become the way it leaves a reasoned note on a
finding for the person (audience is hidden and always `working`; with no viewers it means nothing). Existing `exchanges.notes` and Organizer notes are untouched
and not migrated. A single-user project that becomes a team project (export, import into a server) carries its comments as above.

## Alternatives considered
- **Comments as more `notes` columns / one JSON thread on the row.** No history, no per-comment audience, rewrites a large `exchanges` row, cannot be
  append-only, and a leaked secret cannot be purged without losing the thread.
- **Viewers cannot comment (read-only).** Simplest, and the redaction question disappears. But a client who cannot ask "is this fixed?" goes to email, which carries
  the finding with no redaction at all. The audience flag and the write-time check are the price of keeping the question inside the product.
- **Comments visible to all by default.** Convenient for clients and wrong for the day a tester types "client's dev is being difficult". Internal by default, shared on purpose.
- **Redaction at read only.** The same machinery as findings, but it leaves a raw secret at rest in a row a viewer's token can reach through any bug in the read path. Redacting
  the shared comment at write as well removes the secret from the rows that matter, at the cost of one `422` round trip.
- **Assignment as a column on `findings` and `organizer`.** Fewer tables, but two places to teach the notifier, the release-on-demotion sweep and the import, and nothing for
  other targets later. One `assignments` table is one rule.
- **Assigning exchanges and scanner leads directly.** Exchanges are not a work unit; leads are not stored. The Organizer and "promote to finding" are the existing ways to make
  them one.
- **Assigning to agents.** Would need claim semantics, a lease and a timeout, and makes an agent a worker with a roster entry. Not now; an agent works through a scan or a person's prompt.
- **A presence table with `last_seen` and a poll.** Violates ADR-0018, writes the store for nothing, and survives a restart as stale rows. The stream is the heartbeat.
- **Presence through a WebSocket.** The bus already carries the events and the client's rare "I moved" is a REST `PUT`; a second socket adds framing for nothing.
- **Email notifications.** Needs an SMTP sender, an egress rule and bounce handling; the UI and 3.5's notifier cover the need for now.
- **Real-time co-editing of findings** (cursors, merge). Out of scope; findings have `updated_ms` and an audit chain, and presence tells two people not to edit at once.

## Consequences
- A team can ask, answer and hand over work inside the project; a viewer finally has the comment right ADR-0022 promised, without more write access.
- Two migrations (project: `comments`, `comment_revisions`, `assignments`; `server.db`: `user_prefs`), six `Perm` entries, three topics, two MCP tools, about a dozen
  routes. The contract table, OpenAPI document, SDKs, access table, access matrix and isolation matrix all grow.
- **New risks, each going into the threat model at step 5:** F-38 a secret quoted in a comment reaching a viewer, an agent, an export or a log; F-39 a viewer or agent
  using comments as a channel (prompt injection into agents, stored XSS in the UI, a flood of comments or presence updates); F-40 presence disclosing who works on
  what and when (also inside a team) and being used as a side channel by a compromised tab; F-41 assignment stale after a demotion, or a handle spoofed through import.
  Mitigations are in the sections above and in the tests below.
- The pattern redactor (F-6) is still the last line for `audience: all` text it does not recognise as a secret; the UI says so next to the audience switch.
- Comment text never leaves the project except in a file export with secrets, a chosen audience view, and an agent's wrapped view: the notifier and the audit chain carry
  none.
- Presence is a soft feature: after a restart it is empty until streams reconnect (seconds), and a person with a stuck stream shows for up to 30 s.
- Comments of a deleted target are purged with it (none can be deleted today); retention is the project's.

## Migration
Each step ships alone with tests and extends the access matrix and the isolation matrix. Order: the thing viewers were promised first, assignment next, presence last
(it needs the other two to be worth showing).

1. **Comments, redaction and events.** Migration (`comments`, `comment_revisions` with append-only triggers), `pm-service/src/comments.rs`
   (`comment_add`, `comment_edit`, `comment_delete`, `comment_list`, `comment_counts`, `comment_history`, `comment_check`, `comment_view`), `Perm::CommentsRead|Write|Moderate`,
   `topic comments` and `Event::CommentChanged`, `event_for` rules, routes and `route_perms.rs`, MCP `comment_list` and `comment_add`, audit records, the
   `TABLE_DECISIONS` entries and the scrub (bodies and revisions), `COPIED` entries in the import, regenerated `docs/access.md` and `docs/access-matrix.md`, the isolation matrix.
   Tests: a viewer comments on a readable exchange and a finding and cannot on anything else (matrix, all callers); a viewer never gets a `working` comment (list, count,
   history, event, stream); a secret in an `all` comment is refused with a redacted preview, stored redacted with `accept_redacted`, and a `working` comment widened to
   `all` goes through the same pass; a viewer's and an agent's read of a `working` comment holding a token shows a placeholder (per-user redactor, two users get different
   placeholders), wrapped for the agent; a placeholder in a comment is not expanded; edits keep revisions, triggers refuse revision UPDATE and DELETE, owner purge blanks
   them and leaves metadata, an author cannot purge, a tester cannot delete another's comment; tombstones hide text; 8 KiB, 200 per target, 20,000 per project and an
   agent's 30 per hour hold; mentions resolve only to members and not to viewers on `working` text; an agent's comment is `working`, badged, and cannot edit or delete;
   the audit chain and every tracing line have no comment text (seeded secret, grep); events are published after commit and a rolled-back comment publishes nothing;
   an agent gets no event for an out-of-scope exchange; export without secrets has no byte of a seeded secret from a body, a revision or a tombstone and keeps the counts;
   export with secrets keeps all; the import rebuilds with cleared authors, rejects a gap in the revision chain, an over-long body, an invalid enum and invalid UTF-8,
   and `every_table_is_covered` passes (proptest on the body check, fuzz target `project_import` extended); a stored `<img onerror>` and `javascript:` text render as text (e2e).
   *Done 2026-11-30.* What was built, and where it differs from the text above:
   - **Store.** Migration 31 (`comments`, `comment_revisions`; `crates/pm-store/src/comments.rs`). The revision table's UPDATE trigger refuses every change except one that only sets `body`
     to the empty text (that is what an owner's purge does); the DELETE trigger refuses everything. A tombstone keeps its head row with an empty `body`; a purge of a live comment
     deletes it as well. Checks in the schema: kinds, audience, author kind and role, a lead has a key and nothing else has, 8 KiB. An export scrubs on a private copy by taking the two
     triggers off, deleting, and putting back the very SQL `sqlite_master` held, so the schema still equals the migrations' (the import compares it).
   - **Service.** `pm-service/src/comments.rs`: `comment_add`, `comment_edit`, `comment_delete` (with `purge`), `comment_list`, `comment_counts`, `comment_history`, `comment_check` and
     `comment_view`. Audience, the secret check at write (shared redactor `redactor_scope("comments")`, `422 secret_in_shared_comment` with `preview`, `accept_redacted`, the same pass when a
     comment is widened or a shared text is edited), redaction at read through the reader's own redactor (never un-redacted), the agent wrapper
     (`<untrusted_target_content source="comment" author=".." role=".." kind="..">`), limits (8 KiB, viewer 4 KiB, agent 2 KiB; 200 live per target and 20,000 per project as `422 comment_limit`;
     20 an hour per viewer and 30 per token as `429 comment_rate`; at most 100 revisions of one comment, which the ADR did not name), mentions, audit (`comment_added`, `comment_edited`,
     `comment_audience_changed`, `comment_deleted`, `comment_purged`: target, audience, author kind and **byte length**, no text, no hash). `ServiceError::Unprocessable { code, message, preview }`
     is the new refusal (422, and 429 for the rate).
   - **Who.** `Perm::CommentsRead|CommentsWrite|CommentsModerate`; `Principal::allows` gives the first two to people and agents only (a plugin, scanner, pipeline or capture token has no voice) and
     `Principal::is_person()`/`is_agent()` carry the kind rules (an agent adds, reads and counts; it never edits, deletes or reads a history). A viewer-ceiling token is a viewer: it reads only
     what is for everyone and may add a comment; `viewer_may` in the guard lets `POST /comments` and `POST /comments/check` through for it (reads were the only thing it could do), and the comment is
     the agent's (internal, 2 KiB, 30 an hour). Agents are held to the scope of the target; a target whose scope cannot be told is out of scope, as for the event stream.
   - **Leads.** `ScanIssue` gained `issue_key` (the first 16 hex characters of blake3 over `check | origin | path`, joined with ` | `); every passive scan remembers where its leads are in memory
     (`note_issue_leads`), so an agent's scope check and the event's scope work without a new scan, and a comment on a lead needs the lead to be in the current passive scan (a scan is run when the key
     is not known). A lead is not stored, so a thread outlives its lead and a person can still list it.
   - **Events.** `Topic::Comments`, `Event::CommentChanged` (ids, handles and state words; `issue_key` only for leads), `topic_perm` `CommentsRead`; `event_for` drops `audience: working` for a viewer and
     anything out of scope for an agent. One deliberate consequence of "a viewer only gets `audience: all`": narrowing a comment sends the viewer nothing (the event says the new audience), so the
     viewer's page learns of it when it refetches; the ADR's wording is kept.
   - **API and MCP.** The routes of the text, in `routes.rs`, `route_perms.rs`, the contract table and the OpenAPI document (`GET /comments/counts` takes `ids` as ids for exchanges and findings and as keys
     for leads); a purge needs a recent sign-in on a server; `comment_list` and `comment_add` for agents (`CommentAddArgs` has no audience and no accept flag). `@handle` is matched through a
     `MemberDirectory` the project host installs (`ProjectHost::entry`, from `server.db`; none in single-user mode, so no mention is resolved there).
   - **Export and import.** `comments` and `comment_revisions` have `TABLE_DECISIONS` entries and a scrub (`Store::scrub_comments`); `COPIED` has typed columns for both, `fix_row` clears `author_user` and
     `mentions` and marks names `(imported)`, and `check_comment_chains` refuses a revision chain with a gap, a head that disagrees with its revisions, and revisions of a comment the file does not have
     (a scrubbed export, with no revisions at all, is accepted). The fuzz target `project_import` has comments with revisions in its template and checks the same in what it rebuilds.
   - **Tests.** `pm-store` (store unit tests, `tests/import.rs`), `pm-service/tests/comments.rs` (20 tests: every rule above), `tests/export.rs`, `tests/access.rs`, `pm-api/tests/comments.rs`
     (REST, MCP, 422/429, purge with a fresh sign-in, mentions against the accounts, the stream by role, audience and scope, a secret stored raw), the access matrix, and the isolation matrix with a
     comment canary and comment events on both projects' streams.
   - **Differences.** No `proptest` (not a dependency of the workspace): the body check has a property test over generated texts in `comments.rs`. The e2e of hostile text (`<img onerror>`, `javascript:`) is
     step 4's, since the step ships no UI; step 1 proves the API stores and returns such text byte for byte as plain JSON strings and never interprets it. The pattern redactor is line-anchored for headers
     (F-6): `Authorization: Bearer ..` in the middle of a sentence is not caught by the write-time pass, `password=..` and a header on a line of its own are.
2. **Assignment.** Migration (`assignments`), `pm-service/src/assignments.rs`, `Perm::AssignmentsRead|Write`, `topic assignments` and `Event::AssignmentChanged`, routes,
   release on demotion or removal (`principals_of_user_changed`), notifier kinds `assignment_changed` and `comment_added` (off by default, ids and handles only,
   `integration_events.rs`), `COPIED` and `TABLE_DECISIONS` entries, matrices. Tests: owner and tester assign any working member, a viewer and an agent (REST and MCP)
   are refused and cannot list; assigning to a viewer, a token or a non-member is `422`; states move freely and are audited with the principal; a demotion to viewer and
   a removal release every item with one event each, in one transaction; a viewer's stream never gets `assignments`; export keeps assignments; import clears assignees
   and sets `open`; the webhook for an assignment carries no title or text (golden payload) and is off until enabled; two testers racing to assign the same item end with
   one row and a last-writer audit trail; single-user: assignment to `human:local` works and the members list has one entry.
   *Done 2026-12-01.* What was built, and where it differs from the text above:
   - **Store.** Migration 32 (`assignments`; `crates/pm-store/src/assignments.rs`): primary key `(target_kind, target_id)`, CHECKs on the kind (`finding | organizer`), the id (at least 1) and the state, and
     one more: a row with no holder is always `open`. `assignee_user` is the member's account id (the actor id `human:local` in single-user mode) and is NULL for an item nobody holds: the table keeps the row
     after an unassign, a release and an import, rather than deleting it, because the ADR says "assignee cleared, state back to `open`" and "open and unassigned with the old handle". `assignee_name` holds the
     handle (for an imported row, the old handle as a label: that is the "note" of the ADR, which has no column for one). Reads and writes that depend on each other are one transaction (`put_assignment`,
     `release_assignments_of`).
   - **Service.** `pm-service/src/assignments.rs`: `assignments_list`, `assignable_members`, `assignment_set` (one call for assign, reassign, unassign and state: `{assignee}`, `{unassign}`, `{state}`; a
     request that changes nothing makes no record and no event), `release_assignments_of` and `assignments_sweep`. `Perm::AssignmentsRead|Write` are `people_only` for owners and testers, so a viewer, an agent,
     a plugin, a scanner, a pipeline and a capture token are refused by the table alone. An assignee must be a working member by the project's `MemberDirectory` (the host's, from the accounts): a viewer, a token,
     a stranger and an unknown name give the same `422 assignee_not_assignable`. Moving the state of an item nobody holds is `422 not_assigned`. A new holder starts the item at `open` unless the request says a
     state. The whole of a change (read, write, audit, event) is under one lock per project, so two testers racing end with one row and the last `assignment_set` record is the row's. Single-user mode: the one
     implicit person `local` (`human:local`), whatever the local actor is called; the members list has that one entry.
   - **Leaving the team.** `principals_of_user_changed` releases when the role is `None` or `viewer` (reasons `removed` and `demoted` in the audit detail). An enrolment link (the account is reset, not
     removed) calls `principals_of_user_signed_out` instead: its sessions stop counting at once, and its assigned work stays with it. Two additions the ADR did not name, because the hook only reaches the projects that are open and only the
     routes that call it: `Service::assignments_sweep` releases the items of anyone who is no longer an owner or tester according to the directory, run by the project host when it opens a project (members
     who left while it was closed) and for every open project when an administrator disables an account; `MemberDirectory::try_members` tells an unreadable account store from an empty team, and the sweep
     does nothing for the former. The audit principal of a release is the request's when it belongs to this project (the owner who demoted), else `scanner:assignments`; the event's `by` is `system` then. The
     release itself is one transaction; its audit records follow it one by one (as everywhere in this code, an audit write is its own transaction).
   - **Events.** `Topic::Assignments`, `Event::AssignmentChanged { target_kind, target_id, assignee, state, by }`, `topic_perm` `AssignmentsRead` (so owners and testers who are people, and nobody else),
     published with no scope (people only). Deleting an Organizer item deletes its assignment and publishes an unassigned event (a finding cannot be deleted).
   - **Notifier.** `IntegrationEvent::AssignmentChanged` and `CommentAdded` (`assignment_changed`, `comment_added`), never in an integration's list unless a person put them there; the payload `data` gains
     `assignment` and `comment` (ids, handles and words, no text; `WEBHOOK_VERSION` stays 1, a field was added). `comment_added` is the step's second kind because the ADR lists it here; it fires for every
     added comment whatever the audience, which is why it holds no text. The Integrations page lists both.
   - **Routes.** `GET /assignments` (`kind`, `assignee` = `me | none | <handle>`, `state` = comma-separated), `GET /assignments/members`, `PUT /assignments/{kind}/{id}`: in `routes.rs`, `route_perms.rs`, the
     contract table and the OpenAPI document. No MCP tool (the ADR names none).
   - **Export and import.** `TABLE_DECISIONS`: `assignments` kept. `COPIED` has typed columns; `fix_row` clears `assignee_user`, resets `state` to `open` (so a bad state word in a file is reset, not refused),
     marks `assignee_name` and `assigned_by` as imported labels and notes it in the report's `inert` list; a pass after the copy leaves out an assignment of a finding or Organizer item the file does not have.
     The fuzz target `project_import` has assignments in its template and checks the same in what it rebuilds.
   - **Tests.** `pm-store` (unit tests, `tests/import.rs`), `pm-service/tests/assignments.rs` (18 tests: every rule above), `tests/export.rs`, `tests/integrations.rs` (golden payload, off until enabled),
     `tests/access.rs`, `pm-api/tests/assignments.rs` (REST by caller, 422, no MCP tool, demotion, removal and disabling through the real routes, the stream by role), the access matrix, and the isolation matrix
     (a tester per project who holds the work, read through the routes, events on both streams).
3. **Presence.** `PresenceHub`, `topic presence`, `hello` event, `GET`/`PUT /presence`, `Perm::PresenceUse`, `server.db` migration `user_prefs` and `PUT /auth/preferences`,
   project setting `presence.enabled` (and its `SETTING_DECISIONS` row), the 30 s sweep and the stream drop guard. Tests: a stream's close removes its entry and publishes
   "left"; a stalled stream is swept after 30 s (injected clock); two tabs of one person show one row with two views and one remaining after one closes; viewers, agents
   and capture tokens are refused the topic and the routes (matrix) and never appear; opt-out creates no entry and sends no event; the project switch turns the feature off
   for all; `page` outside the enum, a URL or an over-long field is `422`; update rate limits (2 per second per id, 30 per minute per person), 200 entries and 8 streams
   per person hold; events are coalesced (250 ms) under a storm of `PUT`s; the isolation matrix shows a stream on A never carries B's presence; a restart empties the hub;
   no table is created (the table-coverage tests still pass unchanged).
   *Done 2026-12-01.* What was built, and where it differs from the text above:
   - **Hub.** `pm-service/src/presence.rs`: `PresenceHub` (a `Mutex` over `entries: presence_id -> { person, handle, view, seq, seen }` and the two rate windows), owned by `Service` and made with its bus. A
     stream with the `presence` topic calls `Service::presence_open(actor)` once; it returns an RAII `PresenceGuard` whose drop removes the entry (whatever ended the stream: the client closing, a revoked session,
     an error), or `None` when no entry is made (single-user mode, the project switch is off, the person opted out). The API tells the client the id in a first SSE event `hello { presence_id }` (`null` for `None`),
     which is not a bus event. The heartbeat is what the ADR says and nothing new: the stream's own two-second wake (`still_allowed`) calls `presence_tick`, which stamps the entry, checks the person may still use
     presence (a demotion removes the entry) and runs the sweep when it is due. The sweep removes entries not stamped for 30 s ([`PRESENCE_STALE`]); it runs at most every 5 s, driven by those wakes and by
     `GET /presence`, so there is no timer of its own and a project with no stream has nothing to sweep. A swept entry is not brought back by a late wake (its `PUT` is `404`; the browser's `EventSource` reconnects
     and gets a new id). One honest limit: the server-side wake proves the stream task is being polled, not that the client reads it, so a client that vanishes without closing is caught by the connection
     closing (hyper drops the stream; keep-alives are written every 15 s) or by the sweep once the stream stops being polled (a full socket buffer); the 30 s bound is for that case.
   - **Multi-tab.** One entry per tab, one row per person: `PresenceRow { user, name, views, you }` with one view per tab that has said a page, in the order the tabs opened. A tab that has not said its view yet,
     or is hidden (`page: null`), is present but shows no view; a person with no view at all is "left" to everyone else (the event's empty `views`). Closing one tab leaves the other(s).
   - **Pages.** `PRESENCE_PAGES`, the UI's page ids that are about the team's work: `overview search findings evidence issues scans approvals audit sitemap model engage engagement intercept history wshistory streams
     rules setup aiscan replay fuzzer workflows authz collaborator organizer tools checks plugins library sessions network integrations trust about`. Account, administration, project list and assistant pages are
     left out on purpose (they are about one person). Objects are `exchange` or `finding` with an id of at least 1. A page outside the list is `422 presence_page` (the text is not echoed), a bad object is `422 presence_object`,
     and the body type has `deny_unknown_fields`, so a `url`, `title`, `path` or any other key is refused as a whole (`422`).
   - **Routes.** `GET /presence` (`{ enabled, set, rows }`), `PUT /presence` (`{ presence_id, page, object? }`), both `Perm::PresenceUse`; and **one route the ADR does not list**, `PUT /presence/settings`
     (`{ enabled }`), the owner's switch, because the ADR names the setting but no way to set it. It needs `Perm::MembersManage` (owner, people only) rather than a seventh `Perm`; the summary of that permission says so. The account route is
     `PUT /auth/preferences` (`{ presence_share }`, a session only; answers the preferences as they are now), and `GET /auth/me` gained `presence_share`. All are rows of `route_perms.rs`, the contract table and the OpenAPI document.
   - **Storage.** The preference is `user_prefs(user_id, presence_share, updated_at)` in `server.db` (pm-accounts migration 8, `prefs.rs`; no row means the default, on; a change is a security-log record `presence_pref_set`
     with the account and `presence_share=on|off`). The owner's switch is the project setting `presence.enabled` (`true` or `false`; missing means on once the project has two working members), with a `SETTING_DECISIONS`
     entry, kept by an import when it is one of those two words, and an audit record `presence_project_set` with the principal. The host reads the preference through `MemberDirectory::shares_presence` (fail closed:
     an unreadable account store means "does not share").
   - **Opt-out and the switch take effect** at once for what is shown: `PUT /auth/preferences` with `false` tells every open project (`presence_pref_changed`), which removes the person's entries and publishes "left";
     the owner's switch off empties the hub the same way. Turning either back on shows the person from their **next stream** (an open stream has no id to use; the UI of step 4 reopens it). An opted-out person still
     sees the others (no reciprocity; the ADR does not ask for it).
   - **Events.** `Topic::Presence`, `Event::PresenceChanged { user, name, views }` (`user` the account id, `name` the handle), `topic_perm` `PresenceUse`, published through the bus's progress pacing keyed by person: the
     first change at once, the newest held change when the 250 ms window ends, "left" at once (it supersedes anything held). Published while the hub's lock is held, so two changes of one person reach the bus in the
     order they were made. No scope target (people only). `topics=all` includes `presence` for an owner or tester, so such a stream gets an entry and a `hello`.
   - **Limits.** 200 entries per project (`429 presence_full`), 8 streams per person (`429 presence_streams`, answered before the stream starts; a stream that gets presence only through `topics=all`, which is
     what the web UI opens, is not refused for it: no entry, `hello` says `null`, so a ninth tab keeps its live updates), updates 2 a second per presence id and 30 a minute per person
     (`429 presence_rate`; a refused update is not counted). The hub's clock can be moved by a test (`Service::presence_advance_clock`, hidden), so nothing waits 30 real seconds.
   - **Who.** `Perm::PresenceUse` is `WORKERS`, people only: a viewer, an agent, a plugin, a scanner, a viewer token and a capture token are refused the routes and the topic by the table alone, never appear, and get no
     event (`event_for` drops it by the topic check). A demotion to viewer or a removal, and an enrolment link, remove the person's entries (`principals_of_user_changed`, `principals_of_user_signed_out`).
   - **Tests.** `pm-service/tests/presence.rs` (18: lifecycle, sweep with the moved clock, multi-tab, the page list and the unknown keys, who, opt-out, the switch and the default, limits, coalescing, the event's exact
     shape, close of the project, no table and no byte in the project file), `pm-api/tests/presence.rs` (12 over real sockets: a stream's close removes the person, two tabs, a hidden tab, refusals by caller, the preference
     route, the switch, the limits, `hello` and `topics=all`), the isolation matrix (each project's stream carries its own person and never the other's, an id of A is `404` at B, the routes by caller), the access table and
     matrix (`PUT /presence/settings`, `GET`/`PUT /presence`, `PUT /auth/preferences`), `pm-accounts` (`tests/prefs.rs`, the table count). Waits poll for the state with a deadline; none sleeps for a fixed time.
   - **Not done:** the UI (step 4). The load run of presence updates is step 5's.
4. **UI.** History (comment count badge, a comments panel on the exchange detail with "quote selection", audience switch, edited marker), Findings (thread, assignee and state
   control, "assigned to me" filter, presence dots beside rows and on the open finding), Issues (thread on a lead), Organizer (assignee and state), Overview ("My work"),
   header avatars for who is present, a nav badge for open items and mentions, Account (presence preference), Projects page (owner's presence switch). All through the live
   store on `comments`, `assignments` and `presence` (no timers). Tests: `ui/tests/e2e-server.mjs` with two signed-in browsers: one comments and the other sees it without a
   timer; a viewer browser sees only shared comments, redacted; assigning shows a toast and badge; presence appears, collapses with two tabs and disappears on close; the
   composer's secret warning appears; plain-text rendering of hostile text; Playwright fake clock proves no polling.
   *Done 2026-12-01.* What was built, and where it differs from the text above:
   - **Comments.** `ui/src/commentparts.tsx`: `CommentThread` (History's exchange detail, Findings' open finding, a row of Issues that opens under "Discuss"), `CommentForm`, `CommentBadge`, `useCommentCounts`.
     A comment shows author, role badge, an "agent" badge, an internal/shared marker (server mode only), the time, "edited" and its tombstone; text is React text with the whitespace kept (never markup, no clickable
     link; an `@handle` the server resolved is bold). The composer has the audience choice for owners and testers on a server (a viewer has none and always writes for everyone; single-user mode shows none),
     `@` autocomplete from the members (`GET /assignments/members`, so only for people who may read it; a viewer types handles by hand), "Quote selection" (History only: the text selected in the request or
     response view, as that person sees it) and a warning chip. The chip asks `POST /comments/check` when the audience is shared and the person leaves the box, changes the audience or ends a word with a space or
     new line: each question is an act of the person, so no timer is needed. The `422 secret_in_shared_comment` flow (add and edit) shows the **redacted preview** with "Store redacted" (`accept_redacted`),
     "Keep internal" (not offered to a viewer) and "Edit the text". Edit keeps revisions; "History" lists them for the author and, on a tombstone, only for owners; Delete (author or owner) asks to confirm and
     leaves a tombstone; Purge (owner) asks to confirm and, on a server, goes through the usual fresh sign-in dialog. `ApiError` gained `detail` (the parsed body) so the preview reaches the form.
     Live: the thread refetches on a `comments` event for its target (an issue by its `issue_key`) and on `resync`; counts refetch on any `comments` event. A viewer is sent no event for an internal comment, and
     narrowing a comment sends the viewer nothing (step 1's note), so the viewer's open page learns of it when it next refetches.
   - **Assignment.** `ui/src/sharedwork.tsx` (`SharedWorkProvider`, around the app shell) loads `GET /assignments` and `GET /assignments/members` only for an owner or tester on a server and refetches both on an
     `assignments` event or `resync`; a toast says "owner assigned you finding #3" when an item just became yours by someone else's act, and "N open for you" is a badge on the Dashboard group and the Findings tab.
     `ui/src/assignparts.tsx`: `AssignControl` (assignee picker with "Take it", and the work state; on the open finding and in an Organizer row), `AssigneeTag` (a row's holder and state), the filter
     ("anyone, assigned to me, unassigned", then a state for "me") on Findings and the Organizer, and `MyWork` on Overview (by state, with links). "My work" is derived from the one list the provider holds
     (the `mine` flag of each row) rather than a second request with `assignee=me`. Nothing of it exists in single-user mode or for a viewer.
   - **Presence.** `ui/src/presencemap.ts` (pure: the page list, `presenceTarget`, the one-second spacing), `presence.ts` (the store, the reporter, the sync hooks), `presenceparts.tsx` (header avatars, "is here"
     tags, row initials, the account and project controls). Page mapping: a UI page id is reported when it is in the server's `PRESENCE_PAGES` (the unit test reads the Rust list and compares), with an object only
     for History with an exchange id (`exchange`) and Findings with a finding id (`finding`), each a positive whole number; Account, administration, the project list and the assistant are not in the list. A page
     outside the list is reported as **away** (`page: null`, the same word a hidden tab uses) rather than not at all, so the previous view does not stay standing while the person is on their account page; the
     page's name is never sent. Rules: the stream's `hello` gives the tab its `presence_id` (`live.ts` passes it on; a stream with `null` sends nothing); a `PUT /presence` goes out only when page, object or
     visibility changes, immediately if a second has passed since the last one, else after one one-shot `setTimeout` for the newest value (the only timer, in `presence.ts`, added to the e2e's allowlist); a new
     id is told the view at once; a `404` (the entry was swept or the owner switched presence off and on) reopens the stream, at most three times in a row. `GET /presence` is read on each `hello` and on
     `resync`; the `presence` topic's events then update the rows (an empty `views` removes the person). The header shows the **other** people, one avatar per person ("2" for two tabs) with the pages in its tooltip; the
     open exchange or finding says who else is on it, and Findings rows carry their initials. An opted-out person gets `hello` with `null` yet still reads the rows. Controls: Account has the person's opt-out
     (`PUT /auth/preferences`), Projects has the owner's switch for a project they manage (`PUT /projects/{id}/presence/settings`); turning either back on calls `reopenLive()` (`live.ts` closes the event
     stream and opens a new one, which is what makes a presence entry), and turning the project switch back on does not reach the **other** people's open streams: they appear from their next move (the `404` above)
     or reload. Hidden for viewers (their stream has no presence topic and no hello), agents (they have no UI) and single-user mode.
   - **A bug the UI found in step 1 and 2.** The audit records of comments and assignments name their target as `finding:3` in a `target` field, which the evidence pack's scope check read as a request address and
     reported as "sent outside roe.yaml". `evidence.rs` now counts a `target` only when it is an address (`://`); `tests/evidence.rs` has a test with a comment and an assignment in the log.
   - **Tests.** `ui/tests/shared.test.mjs` (page list against the Rust list, route mapping, object ids, spacing, mention rules as the server's, completion, plain-text splitting); `ui/tests/e2e-server.mjs`
     "Shared work" with the owner, a tester and a viewer in three browsers (a comment appears live for the tester with her timers frozen; hostile text stays text, also on a lead; a shared comment with a password is
     warned about, refused with the preview, stored redacted, or kept internal; the viewer sees only the shared one, redacted, and has no assignment or presence; a viewer's comment reaches the owner; mention
     autocomplete and toast; edit with history, delete and purge as tombstones; assignment live in "My work" with toast and badge, an Organizer item, state and filters; presence avatars, tags and row initials,
     the reported view, a hidden tab, two tabs, closing a tab, opt-out and back, the owner's switch and the reopened stream, nothing for the viewer); `ui/tests/e2e.mjs` "Comments in single-user mode" (a thread, no
     audience, no assignment or presence control anywhere).
   - **Not done:** a comment count on History's list rows (the thread's header has it; a virtual list would need a count request per window), "quote selection" on findings, the mention autocomplete for a viewer, and
     the notification toast for an `audience_changed` event. The load run and the security review stay step 5's.
5. **Security review of 3.4.** `docs/security-review-3.4.md` against this ADR: the isolation and access matrices, redaction at write and read, wrapping for agents, the
   audit and log greps, the export scrub and import checks against the final schema, event filtering, presence privacy and limits, a load run (200 comments a minute and
   20 streams of presence updates with the 1.1 recorder targets unchanged). Add F-38 to F-41 to the threat model with statuses, update `docs/handoff.md`, `docs/roadmap.md`
   and the Phase 3 gate status.
   *Done 2026-12-01* (`docs/security-review-3.4.md`). What it found, and where the build now differs from the text above:
   - **F-38 to F-41 are closed** in the threat model (section 8) with their residuals. New findings **F-42 to F-45**: F-42 the hourly comment limits (viewer, agent token) were checked, then the comment written, then
     the window noted, so a burst passed the check (now `Service::rate_take`, which checks and takes the place under one lock, with a drop guard that gives it back when the comment is refused); F-43 a viewer's edits
     were not metered although each keeps a revision for good (now 60 an hour for a viewer, `VIEWER_EDITS_PER_HOUR`; a text that is refused costs nothing; owners and testers are not metered); F-44 a comment on an
     unlisted lead key ran a passive scan over up to 20,000 exchanges every time (now at most one such scan in ten seconds for the project, `lead_scan_due`); F-45 (Low, open, the owner's decision) a viewer can
     confirm that a guessed `@handle` is a working member. Each fix has a test that fails without it.
   - **Where the text said "20 comments an hour per viewer"** that is now also "and 60 edits an hour"; the ADR's per-hour rule for an agent (30 per token) is unchanged.
   - **New tests that keep the claims true:** `pm-service/tests/shared_work_logs.rs` (no log call in the shared-work modules, the API or the MCP server can carry a comment; no text-like field in the three events),
     `ui/tests/shared.test.mjs` (the shared-work UI has no HTML sink, link, `eval`, poll or browser storage), and the manual load run `pm-service/tests/shared_load.rs` (`#[ignore]`; run by hand).
   - **Load run** (debug build, 4 cores): 200 comments a minute plus 20 presence streams (five testers, four tabs each, every tab asking for a view twice a second) with the recorder paced at 2,000 a second:
     2,000 records a second kept, the proxy never waited more than 4.5 ms to hand an exchange over (gate 50 ms), enqueue-to-commit p99 37 to 44 ms (not a gate). Numbers in the review.
   - **Not done:** `cargo deny` / `cargo audit` (not installed here); F-45's decision; a limit on `POST /comments/check` (CPU only, bounded by the 8 KiB limit).

**Test strategy in short.** The access matrix gets six `Perm`s and the new routes and tools for owner, tester, viewer, agent and anonymous callers; the isolation
matrix adds canaries in comments, assignments and presence for projects A and B across every route, tool and the three topics; redaction is tested as an equality
("the viewer's and agent's view of any comment contains none of the seeded secrets, for a set of secret shapes") at write, list, history, event, export and
import; event tests follow ADR-0018 (after commit, filtered by role and scope, `resync`); table-coverage tests (`every_table_has_a_decision_in_the_export_scrub`,
`every_table_is_covered`) fail until each new table has a decision, which is what keeps this feature from leaking through the next export; a source scan keeps
comment text out of `audit`, `tracing` and `Event` definitions (no `String` field named `body` or `text` on the new variants).

## Open questions for the owner
Taken 2026-11-30 under the owner's standing instruction of 2026-11-29: the recommended answer to every question below.

1. **Viewers comment.** Yes, on what they can read, always visible to everyone, redacted, rate limited, 4 KiB (recommended); or viewers stay read-only and clients use another channel.
2. **Default audience of a working member's comment.** `working` (internal) by default, shared per comment (recommended); or shared by default, internal on request.
3. **Agents.** May read comments (redacted, wrapped as untrusted, never instructions) and add comments badged as agent, audience `working`, rate limited; no edit, delete or assignment
   (recommended); or read-only agents, or agents may also publish to viewers.
4. **What is assignable.** Findings and Organizer items, to one working member, states `open`, `in_progress`, `review`, `done` (recommended); or also scanner leads and
   exchanges directly, or a second assignee, or assigning to agents.
5. **Export without secrets.** Comment bodies and revisions replaced by a marker, assignments kept (recommended); or keep shared comments (already redacted at write), or keep
   everything (then a file export would need the second sign-in for comments too).
6. **Presence.** On by default, opt-out per person, owner switch per project, owners and testers only; viewers neither seen nor seeing, agents never (recommended); or let owners
   see viewers, or make presence opt-in.
7. **Notifications.** The UI (toast, badge) and 3.5's notifier with ids and handles only, switched on per integration; no email in 3.4 (recommended); or add email now (needs an
   SMTP sender and an egress rule).
8. **Edit and delete.** The author edits with history; the author or an owner deletes to a tombstone; an owner can purge text for a leaked secret; nobody edits another's words
   (recommended); or comments are immutable, or hard delete with no revisions.
9. **Reports.** Comments are not part of reports or evidence packs; the findings they discuss are (recommended); or an optional "discussion" appendix for working-role exports
   (a later change: it would need its own redaction decision).
