# ADR-0024: Hosted callback server: a self-hostable OAST server with per-project ids and tokens

**Status:** Accepted (2026-11-29; roadmap work package 3.6). The owner took the recommended answer to every
open question at the end. Proposed 2026-11-28. Finding ids (F-1, F-2…) refer to `docs/threat-model.md`; ADR-0023 opens F-23
to F-29 and the 3.3 and 3.4 reviews used F-30 to F-45, so findings this ADR opens are numbered F-46 to F-52 (renumbered 2026-12-01 from
F-29 to F-35, which clashed) and go into the threat model at step 7.

## Context
What exists (roadmap 2.x and the Collaborator work, `docs/handoff.md`):
- `pm-oast` holds the listeners: `serve` (HTTP; reads one head of up to 8 KiB in 10 s, answers `200 ok`), `dns::serve`
  (authoritative for one delegated zone, UDP only, sans-I/O `parse_query` and `answer`, A record with TTL 0, REFUSED
  outside the zone, never recursive) and `smtp::serve` (bounded: 1 KiB lines, 20 recipients, 64 KB, 30 s; accepts and
  delivers nothing). `proxymind oast-server` runs them in one process **on top of one project file**: every callback
  goes through `Service::record_oast` into the project's `oast_interactions` table.
- A token is `new_token()`: 20 lowercase hex characters (80 bits). `extract_token` finds it as the first path segment, a
  Host label, a DNS label or an SMTP recipient label. Tokens are not bound to anyone: a callback that carries a
  well-formed token is stored whoever sent it. Caps are in the project: 20 interactions per token, 100,000 in all
  (`OAST_PER_TOKEN`, `OAST_TOTAL` in `proof.rs`), 10,000 payloads.
- The client side is the same process: the scanner and the proofs make tokens (`ssrf_oob`, `xxe_oob`, `proof_oast`),
  `oast_probes` remember each probe and its deadline, a first callback after the deadline becomes a "late callback"
  finding, and `CollaboratorHit` goes on the event bus. Where payloads point comes from two **project settings**,
  `oast_public_url` and `oast_dns_domain` (plus `oast_smtp`). `Perm::CollaboratorUse` guards payloads, interactions and
  probes; starting a listener is `ListenersWrite`, people only.
- `proxymind ci` ignores a project's OAST settings and has no listener, so blind probes are skipped (`docs/ci.md`).
- ADR-0023 refuses `collaborator_listen`, `collaborator_smtp` and `listeners_set` in hosted mode "until 3.6" and sketches a
  shared admin-run listener that routes a callback by a random token to its project.
- `docs/threat-model.md` B9.3 rates the existing listeners Medium: fine for a lab, "not for a shared service": no per-source
  rate limit, no cap on stored data, a token is a bearer secret.

What does not exist: a callback server that runs without a project, serves several projects or people, authenticates who
reads an interaction, limits abuse, runs on ports 53, 25, 80 and 443 without root, has TLS, and can be used from CI. Teams
today use commercial hosted callback services, which means test traffic and evidence go to a third party.

Constraints: ADR-0002 (callback bytes are evidence; never rewritten), ADR-0005 (lower crates never import higher ones; the
client side goes through `pm-service` and the gate), ADR-0022 (people-only configuration, `pm3_` tokens, redaction for
viewers and agents), ADR-0023 (per-project home, F-2 on a server, egress floor), the roadmap decision "every feature stays
open source", the owner's rule that certificates are bought only after all features are done, `unsafe` forbidden.

**Assumption this ADR makes, and the owner confirms (question 3):** a callback server is run by one team or firm for its
own projects, on a small VPS with a domain it controls. It is not a public service for strangers.

## Decision

### 1. Shape: a separate process, `proxymind oast-host`, in a new crate
- **New crate `pm-oastd`** (library: `store`, `limits`, `listeners`, `api`, `config`) and a subcommand **`proxymind oast-host`**
  in the one binary (`run`, `project add|list|suspend|remove`, `token create|revoke`, `status`, `doctor`). It depends on
  `pm-oast`, `pm-core` and `pm-tls`, never on `pm-service`, `pm-store` or a project file. `pm-oast` stays the home of the
  sans-I/O parsers and gains an `ids` module (section 2).
- The existing `proxymind oast-server` (listeners on top of one local project) **stays as the lab mode** and is not changed
  by this ADR. Its tokens, its settings and its F-2 handling keep working.
- **Why not part of `proxymind serve`.** `serve` holds every project's data, its session secrets and the server key. The callback server is
  internet-facing on four protocols and parses input from attackers; a bug in it must not sit in the process that holds
  client evidence. It also needs privileged ports (53, 25, 80, 443) that a project server should never have. Different
  lifecycle too: the callback server must keep answering during a project-server upgrade, and the other way round.
- **Why not a separate repository or binary.** One binary, one CI, one release and one Docker build are cheaper; the
  subcommand is the seam. A later split into its own binary is a packaging change.
- **Protocols in step 1:** DNS (authoritative for one delegated zone, UDP **and TCP**, because a resolver may retry over
  TCP) and HTTP, plus the authenticated API. **Step 2:** SMTP. **Step 3:** HTTPS. Not planned: SMTPS and STARTTLS (a
  sending server falls back to plain), LDAP, RMI, FTP (listed as later work; the listener trait in `pm-oastd::listeners`
  takes them without changing the store or API).
- **Listeners.** Callback listeners (DNS 53, HTTP 80, HTTPS 443, SMTP 25) answer the same thing whatever the path or Host
  header and never serve API routes. The **API has its own listener** (default `127.0.0.1:7878`, or `--api-listen` with
  TLS), never on a callback port: a payload path such as `/v1/interactions` must not reach it. All ports are configurable.
- **Privileges without root (recommended: capabilities).** The process runs as an unprivileged user. In the systemd unit:
  `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, `NoNewPrivileges=yes`,
  `ProtectSystem=strict`, `StateDirectory=proxymind-oast`. In Docker: `--cap-drop ALL --cap-add NET_BIND_SERVICE`, read-only
  root, one volume. Options not chosen for step 1:
  - **Socket activation** (systemd opens the sockets). Adopting inherited file descriptors needs `unsafe` or a dependency
    (`listenfd`); the workspace forbids `unsafe`, so this waits for a reason (question 7).
  - **A front** (nftables or iptables REDIRECT from 53, 25, 80 to high ports; Caddy or HAProxy for 80 and 443 TCP). Works
    with any port setting and is documented as the fallback for hosts that refuse capabilities. DNS and SMTP cannot sit behind an
    HTTP front, and a front hides the client address unless PROXY protocol is used, so it is not the default.
  - **Start as root and drop.** More code in the most dangerous place; no.
- **TLS and the certificate rule.** The server works **without any certificate**: DNS, HTTP and SMTP callbacks need none, and
  `GET /v1/info` then advertises no `https_url`, so ProxyMind makes `http://` and DNS payloads. The API listener without a
  certificate is plain on loopback (behind a front) or uses the self-signed certificate and **pin** that `serve` already
  has (`pm-tls`, `docs/server-mode.md`: P-256 key, pin printed at start, client compares), so a remote API is safe before any
  certificate is bought. Step 3 adds HTTPS for callbacks:
  - **Provided certificate** (`--tls-cert`, `--tls-key`, PEM, for `<zone>` and `*.<zone>`), re-read when the file changes,
    the old one kept if the new one is bad.
  - **DNS-01 without a client in the server.** The server is authoritative for the zone, so it can answer
    `_acme-challenge` TXT queries itself: `proxymind oast-host acme-txt set|clear VALUE` writes the record into `oast.db`
    and an external ACME client (certbot, lego, acme.sh with a hook) obtains the wildcard certificate. A built-in ACME
    client is a later, optional step (new dependency, new attack surface; question 6).
  - Free ACME certificates are not "bought", but the owner decides whether the rule covers them (question 6).

### 2. Correlation ids and tokens
**The id.** `pm_oast::ids` (pure, no I/O, shared by server and client, so both agree by construction):
- 20 bytes: `kid` (2 bytes, which project key) | `day` (2 bytes, days since 2026-01-01, the issue date) | `nonce` (10 random bytes) |
  `mac` (6 bytes, truncated HMAC-SHA256 of the first 14 bytes under the project's id key).
- Encoded as **32 characters of lower-case RFC 4648 base32** (`a-z2-7`, no padding). It is a valid DNS label (63 maximum),
  URL path segment, Host label and email local part; it contains no character a resolver, proxy or mail server changes
  when it folds case (DNS 0x20 randomisation, case-insensitive hosts). Decoding is case-insensitive.
- **128 secret bits** (80 nonce plus 48 MAC) per id, meeting ADR-0023's "at least 128 random bits". The old 20-hex token stays
  valid for lab mode; the two formats differ in length, and `is_token` accepts both on the client.
- A DNS name may carry the id in any label (resolvers using QNAME minimisation send the full name only at the end, which
  is when the server sees it). The first label that decodes and verifies wins; data after it (`<id>.<data>.zone`, used for DNS
  exfiltration) is kept in the interaction.

**Who can make an id: whoever holds the project's id key, offline.** On `oast-host project add NAME` the server derives the
project's id key from its server key (`HMAC(server_key, "oast-id" | project | epoch)`; nothing extra is stored, rotating the epoch
revokes every id) and prints a one-time **enrollment string** holding the API URL, the pin if any, the token and the id key.
The client derives ids without a round trip, so a scan that needs 2,000 probes and an offline laptop both work. The server
**verifies the MAC before storing anything**: a callback whose id does not verify (junk, a guess, a probe by a scanner of the
internet, an id from a revoked epoch) is counted and dropped, never stored. That is the abuse control for "free OAST
service" and for storage fill (section 4).

**The token** (to read). `pm3_oast_<64 hex>` (256 random bits, shown once, stored as an HMAC under the callback server's own key,
compared in constant time, same format family as ADR-0022's tokens so secret scanners find a leak). It belongs to **one
project**, has an expiry (default 90 days, at most one year), last use, and revocation. It can `GET /v1/info`, read and
acknowledge that project's interactions, and nothing else; it cannot mint ids (the id key does) or manage projects.
A project (a name the admin chooses; it need not be a ProxyMind project id) can have several tokens, for example one
per CI pipeline, so a leaked CI token is revoked alone. The new kind is a row in the callback server's own table: it does not
touch `pm-accounts` (`tokens.kind` CHECK) because the callback server has no accounts.
- **Isolation.** Every store call takes the project resolved from the token or the id's `kid`, and every query has it in the
  `WHERE`. A token at another project's cursor, or a cursor value from another project, is the same `404` as nothing. An id
  verified under project A can never be stored under B.
- **Console administration only.** Projects and tokens are managed by `proxymind oast-host …` on the host (file access to
  `oast.db`), as `server reset-owner` is for the project server. There is no network admin API, so no admin credential
  to steal over the internet (question 5).

**Retention and limits** (settings in `oast.db`, defaults): 14 days per interaction; an hourly purge; after the client acknowledges
(`POST /v1/ack {through: seq}`) an interaction is kept 24 more hours, then removed. Per project: 20,000 interactions, 50 distinct
interactions per id (identical repeats from one source are folded into a `count` and `last_ms`, so a hit storm on one id
cannot push out the first ones), 64 KiB stored per interaction, 5,000 live ids written per day. Server: 2 GiB for `oast.db`; above it only counters are kept and
`/v1/info` says `storage_full`. When a cap stops a store, the next answer to the client carries `dropped: N`, so a
client can say "callbacks were lost" rather than "no callback came".

### 3. Client side
- **A source, not a mode.** `pm-service` gets `oast_remote.rs`: `OastSource` (`ids`, `info`, `poll`, `ack`) with two
  implementations: the existing local listener and a **remote callback server**. The scanner (`ssrf_oob`, `xxe_oob`),
  proofs (`prove_oast`), Collaborator payloads and probes ask the source for ids and base URLs; nothing else in them
  changes. Remote and local can both be on; the payload tells which (`source` field).
- **Configuration is people-only and lives outside the project.** `proxymind oast remote add ENROLLMENT [--name]`,
  `status`, `remove`, and the Collaborator page card "Callback server". The enrollment (URL, pin, token, id key) is saved
  with the same rules as integration secrets: a private file in the home folder (`oast-servers.json`, 0600, atomic write),
  or `env:NAME` references, never in the project file, never returned by the API or shown to an agent. On a project
  server it is **per project, in the project's `home/`** (ADR-0023), changed only with the owner-level permission that
  guards "Configure listeners, upstream rules, integrations, OAST" in ADR-0022's table, and audited (who, which server, no
  secrets). `Perm::CollaboratorUse` keeps its meaning (payloads, interactions, probes); no new permission is needed.
- **F-2.** A project file's OAST settings (`oast_public_url`, `oast_dns_domain`, `oast_smtp`) point probes at a host the file's author
  chose, so they are ignored until a person enables them in this install (the same `project-trust` record that guards integrations),
  and `ci` keeps ignoring them. The remote source is not read from the project at all, so a downloaded project cannot select one.
- **Outbound.** The client uses the integrations' outbound path (TLS always verified, no redirects, the destination guard:
  a private, loopback or link-local address is refused unless the person allows it for that server, and on a project
  server the egress floor applies, F-23). The API pin is checked when set. The callback server's host is never a "target", so
  it is not scope-checked or gated; it is a configured service, as an integration is.
- **Polling, then push.** Step 4 uses **long polling**: `GET /v1/interactions?since=<seq>&wait=25` returns at once with anything newer
  than the cursor or after 25 s with an empty list. The cursor is a per-project monotonic `seq`. A local poller runs only while something
  can use it: a scan or proof with a pending probe, the Collaborator page open, or `oast_probes` rows that have not passed
  their deadline; otherwise one catch-up poll runs when the project opens and on a slow timer (60 s) while it stays open.
  Interactions are inserted into `oast_interactions` through the existing `record_oast_in` (so the per-token caps,
  late-callback logic and `CollaboratorHit` event are unchanged), with a new column `remote_seq` and a unique
  `(source, remote_seq)` so a re-poll inserts nothing twice (an append-only `pm-store` migration). The cursor is saved
  with the source row. Only after the insert commits does the client ack. SSE from the server (`/v1/stream`) is a later
  optimisation behind the same `poll` method (question 8).
- **A project server does not keep projects open for OAST.** ADR-0023 makes schedules and notifiers resident. OAST is not: a project
  that is closed catches up when it opens, and a scan or workflow holds a lease while it runs. A late callback that arrives
  while the project is closed becomes a finding at the next open, with its true callback time. If the owner wants live
  late-callback findings with nobody watching, the project is resident because of a schedule, as before.
- **Offline.** The callback server unreachable: ids are made locally, so payloads still go out; `status` shows "last
  contact" and the error; polling retries with backoff (5 s up to 5 min); callbacks wait on the server for the retention
  period. A proof or scan whose deadline passes with the server unreachable reports **"callback server unreachable"**,
  never "no callback" (no false negative presented as a negative); the existing late-callback path files a finding when
  the poll later succeeds. A server that answers `dropped > 0` or `storage_full` has the same effect.
- **Interactions are untrusted.** Stored and shown as today (wrapped `<untrusted_target_content>` for models, prompt-injection
  signals flagged); the `raw` bytes pass through the per-user `Redactor` for viewers and agents (ADR-0022), because a callback often
  carries the target's cookies, tokens and headers (a Referer, an `Authorization` header an SSRF forwarded). Redaction is
  pattern-based (F-6) and the page says so. Evidence packs keep the raw bytes, as ADR-0002 requires for evidence.
- **CI mode (step 5).** `proxymind ci --oast PROXYMIND_OAST` takes the enrollment from an environment variable (a CI secret),
  because `ci` reads nothing from the project's or the home's OAST settings. A pipeline gets **its own callback-server project**, so a
  leaked CI secret reads only CI callbacks. The run polls until each probe's deadline plus a grace period; if the server is
  unreachable at the start, OAST probes are skipped and reported, and the run fails unless `--allow-skipped`, as for every
  skipped piece of work in CI mode. Baseline fingerprints are unchanged.

### 4. Security of the callback server
The server's job is to accept bytes from anyone and keep some of them for one reader. The rules:

**Parsing limits** (all in `pm-oast`, sans-I/O, each with proptest and a fuzz target):
- **DNS.** One question only; names at most 255 bytes, labels 63; compression pointers are never followed in the
  question (the existing parser's rule) and no pointer loop is possible because none is followed; EDNS0 OPT is read and
  ignored (we never answer larger than 512 bytes, so we never set TC); opcodes other than QUERY give NOTIMP; truncated or
  malformed packets are dropped silently. Types: A and AAAA (the server address), ANY (A only), NS and SOA at the apex,
  TXT only for a stored `_acme-challenge`. Everything else in the zone is an empty NOERROR; outside the zone REFUSED. TCP
  framing: 2-byte length, at most 512 bytes, 10 s idle, 4 queries per connection.
- **HTTP.** Head at most 16 KiB, 10 s for the head and 30 s in all; at most 16 KiB of body is read and stored, then the
  connection is closed after the answer; one request per connection (`Connection: close`); no HTTP/2, no upgrade, no chunked
  decoding (the bytes are kept as received, chunk framing included). The answer is `200 ok` with fixed headers and no reflection of
  input. Request-smuggling concerns do not apply (nothing is forwarded).
- **SMTP.** As today (1 KiB lines, 20 recipients, 64 KB, 30 s), plus: `RCPT TO` is accepted only when the address's domain is
  the zone or below and a label verifies as an id; anything else gets `550` at RCPT time. `VRFY`, `EXPN`, `AUTH`, `STARTTLS`
  get 502. Nothing is forwarded and **no bounce is ever generated** (no backscatter, no open relay by construction: the
  server has no outbound SMTP code at all, and a test asserts it opens no outbound socket).
- **Caps on concurrency:** 1,024 connections in all and 32 per source address for HTTP and SMTP; the accept loop stops
  accepting above the cap rather than queueing.

**No open resolver, no amplification.** The DNS side is authoritative only: `RA` is never set, recursion is never done,
out-of-zone queries get REFUSED, and a response is never more than a few times larger than the query (A answer: question
plus 16 bytes). **Response rate limiting:** per source prefix (/24 for IPv4, /56 for IPv6) at most 200 answers per second and
5,000 per second in all; beyond that the server drops, which also bounds reflection against a spoofed victim. Stored
interactions have a separate limit (below).

**Rate and storage limits.** Per source address, 20 interactions stored per minute per project; per project the caps in section
2; the global 2 GiB cap. One writer task owns SQLite writes (ADR-0017 style) fed by a bounded queue (10,000); a full queue drops and
counts, so a flood costs counters, not memory or disk.

**What is stored.** For each interaction: project, seq, id, protocol, remote address and port, time, and the **request bytes as
received** (DNS: the question as wire bytes plus type and name text; HTTP: head and up to 16 KiB of body; SMTP: envelope
and message up to 64 KB), capped at 64 KiB, plus the `count` fold. Bytes are kept as bytes (no lossy UTF-8) and returned
base64 with a text rendering; the client treats both as untrusted. Reasons for keeping bodies: blind injection and XXE often
exfiltrate in a query, a header or a POST body, and DNS exfiltration in labels. **The operator of the VPS can read every
interaction** (they hold the disk); the docs say so, and that a callback server is as sensitive as the evidence it holds.
`oast.db` and the key file are 0600 in a 0700 directory; disk encryption is advised, not provided.

**Authenticating interactions to the client.** Over the API with the project's `pm3_oast_` token in `Authorization: Bearer`, over
TLS or loopback only (the API refuses to start on a non-loopback address without a certificate or the pinned self-signed one). A bad
token gets 401 with the same body and timing whatever the reason (unknown, expired, revoked), failures are throttled per source,
and a token is never logged or put in a URL.

**Abuse: someone else using your server.** The zone's name can be queried by anyone, but only holders of a project id key produce ids
that verify, enrollment is console-only, tokens expire, a project can be suspended (`project suspend` makes its ids stop storing
at once, with no change to the others), and per-project quotas bound what one project can use. A callback-server operator who wants to
share it between teams gives each team a project; a team that needs to hide its callbacks from the operator needs its own server.

**Logging.** The server logs lifecycle, listener errors and limit hits as counters and source prefixes. It never logs request
content, ids, tokens or key material. `status` prints per-project counts, dropped counts and disk use, not content.

**Threat-model entries this adds (proposed):**
- **F-46 (High until the fuzzing and limits ship): internet-facing parsers.** DNS, HTTP and SMTP input from anyone. Fix: the limits above,
  proptest and fuzz targets in the Nightly matrix, no `unsafe`, unprivileged user, systemd sandboxing.
- **F-47 (High): cross-project read.** A project's token reads or learns of another's interactions. Fix: project in every query, the
  id's `kid`+MAC binding, uniform 404, an isolation test matrix as a gate for each step.
- **F-48 (Medium): forged or incidental callbacks.** Anyone who sees an id (a log, a link previewer, a mail gateway) can
  call back and make a false "proof". Fix: unverifiable ids are dropped; ids carry their issue day; the proof records the remote address and
  the interaction class and refuses a callback from ProxyMind's own egress address; a callback proves "something fetched this id",
  and the finding says so (unchanged).
- **F-49 (Medium): exhaustion.** Floods fill disk, queue, sockets or the writer. Fix: section 4 caps, one writer, MAC-before-store.
- **F-50 (Medium): reflection and relay.** DNS reflection, SMTP relay or backscatter. Fix: authoritative-only DNS with rate limit, no outbound SMTP.
- **F-51 (Medium): secrets in stored interactions.** The VPS holds target cookies and tokens that callbacks carry. Fix: retention and
  ack deletion, 0600, redaction for non-owners, documentation; not removable (it is the evidence).
- **F-52 (Low): zone takeover or lapse.** Lost NS delegation or an expired domain lets someone else answer for the zone. Fix: `doctor` checks
  delegation; the docs advise a dedicated registered domain with registry lock and renewal reminders.

### 5. Deployment
- **DNS delegation.** Use a dedicated domain, or a dedicated subdomain of one you control (not the company's main zone, so cookies,
  mail reputation and a takeover never touch it). For zone `oast.example.net` on a VPS at `203.0.113.10`:
  ```
  ; at the parent zone (example.net), or as registrar "child nameserver" glue if the zone is the registered domain itself
  oast.example.net.      IN NS   ns1.oast.example.net.
  oast.example.net.      IN NS   ns2.oast.example.net.      ; may be the same host on a second address
  ns1.oast.example.net.  IN A    203.0.113.10               ; glue (and AAAA if the VPS has IPv6)
  ns2.oast.example.net.  IN A    203.0.113.11
  oast.example.net.      IN MX 10 oast.example.net.         ; only when SMTP runs
  ```
  The server answers the apex's own SOA, NS, A and MX and `*.oast.example.net` A. `proxymind oast-host doctor --zone oast.example.net`
  asks a public resolver for a canary id over A, TCP and HTTP, shows the delegation it sees, and says which record is wrong.
- **Docker.** A new `oast-host` stage in the `Dockerfile` (the binary only; no Chromium, no UI) published by `release.yml` to GHCR next to the
  main image, with SBOM and provenance, as `ghcr.io/<owner>/proxymind-oast:<version>`. Run with `--cap-drop ALL --cap-add NET_BIND_SERVICE
  --read-only -v oast:/data -p 53:53/udp -p 53:53/tcp -p 80:80 -p 25:25`; the API listens on the container's loopback unless
  published on purpose.
- **systemd.** `examples/oast-host/proxymind-oast.service` (hardening above; `Restart=on-failure`; `LimitNOFILE=65536`) and an
  `oast-host.toml` example. One small VPS (1 vCPU, 1 GB) is enough for the limits in this ADR.
- **Health.** `GET /healthz` on the API listener (no authentication; answers `ok` and the version, nothing else); `proxymind oast-host status`
  (counters, disk, dropped); a loopback-only `/metrics` in Prometheus text format with counters (queries, stored, dropped by cause).
- **Upgrades.** One binary swap and restart. `oast.db` has append-only migrations that run at start after a backup copy; listeners are
  down for the restart only, and unacknowledged interactions stay. API version in `/v1/info` (`api: 1`); a newer server keeps answering older
  clients within one API version, and a client that sees a higher `min_client` says "update ProxyMind" rather than guessing.
  `proxymind oast-host backup --to FILE` uses `VACUUM INTO`.

### 6. Relation to ADR-0023
- **Per-project OAST on a project server = per-project enrollment.** Each ProxyMind project (ADR-0023) holds its own enrollment in
  its `home/`, which maps to its own project on the callback server. Two ProxyMind projects never share a token, an id key or a
  cursor, so the callback server enforces the same isolation the project server does, with different code that does not have to open projects.
- **ADR-0023's sketch is replaced:** instead of a listener inside the project server that routes a callback to a project through
  `ProjectHost`, the callback server is separate and each project **pulls**. The project server needs no inbound port and no admin-run
  listener, so ADR-0023's refusal of `collaborator_listen`, `collaborator_smtp` and `listeners_set` in hosted mode stays as it is, permanently. What
  step 4 lifts in hosted mode is only the **client** (add, status, remove a remote source, owner-level, per project).
- **Can the project server host the callback server itself? Not as part of `serve`.** Recommended: no. The reasons are in section 1
  (privileged ports, internet-facing parsers next to every client's evidence, different upgrade cadence), plus a failure mode: a callback flood or
  parser bug would take the project server down. **Co-locating two processes on one host is fine** (a compose file or two units, the
  project server reaching the callback API on loopback), and the docs show it; the processes, users and keys stay separate. A team
  that insists on one process can ask for a later ADR; the `ProjectHost::get` seam is not involved.
- **Tokens.** `pm3_oast_` is not an ADR-0022 token kind and the project server's `tokens` table does not hold it: it is a credential for a
  different service, kept like an integration secret. Revoking a person's access to a ProxyMind project does not revoke
  the callback token; removing the project's enrollment does (and so does `token revoke` on the callback host). The docs say so.
- **Egress floor (F-23).** The callback server's host is reached through the same destination guard as integrations; on a server the
  admin's `egress.deny` applies, so a callback server on a private address needs the admin to allow it (the usual case: a VPS has a public address).

## Alternatives considered
- **Run the callback listeners inside `proxymind serve` (ADR-0023's earlier sketch).** Fewer processes; puts the internet-facing parsers, privileged ports and
  every client's evidence together. Rejected (section 1, 6).
- **One shared token for the whole server, ids unbound.** What lab mode does. Cannot isolate projects; rejected.
- **Server-minted ids (a lease per id, or batches of ids from `POST /v1/ids`).** Easy to reason about and revocable per id, but a
  round trip per batch, scans stall or fail offline, and the server must store every id. Client-derived keyed ids give the same
  "unknown ids are dropped" result without a table. Kept as the fallback if the owner prefers it (question 2).
- **Stateless ids with a project tag and no MAC.** The server could not tell a real id from junk, so it would store everything sent to the zone.
- **Per-project subdomains (`<project>.zone`).** Reveals the project name to the target and a wildcard-per-project certificate is not possible;
  rejected. The id carries the binding opaquely.
- **A network admin API for projects and tokens.** More convenient, and one more internet-facing credential. Console only (question 5).
- **Built-in ACME client in step 3.** Convenient for the operator; a new dependency, a stateful account key, more code in the exposed
  process. Left optional and later (question 6); DNS-01 through an external client works with a one-command TXT hook.
- **Push by default (SSE or WebSocket).** Better latency; long polling works through every proxy and is enough for scans, which wait for
  deadlines of seconds. SSE can come later behind the same method.
- **Forwarding interactions from the callback server into the project server's API (callback server calls the project).** Needs an inbound
  route and a credential into every project server; pulling needs neither.
- **Recording the raw bytes only up to the head.** Cheaper, and loses exfiltrated bodies.
- **A community-run public instance as the default.** Sends every user's test callbacks to a third party, the problem this work package removes.
  ProxyMind ships no default server and no baked-in URL.

## Consequences
- ProxyMind gets a self-hosted alternative to commercial hosted callback services; the evidence stays on a host the team controls.
- A new crate `pm-oastd`, a new subcommand, a new image and a new document (`docs/oast-server.md`); `pm-oast` gains `ids` and hardening;
  `pm-service` gains `oast_remote.rs`; `pm-store` gets one append-only migration (`remote_seq`, `source`); the contract table, OpenAPI
  document and SDKs gain the source/status operations (people-only), not the callback server's own API (documented in the doc, with
  its own small schema checked by a test).
- One more internet-facing service to run, patch and keep delegated. The ADR bounds it (limits, no forwarding, no accounts, no
  recursion) and the operator must still watch disk, domain renewal and the host.
- Lab mode and old tokens are untouched; remote tokens are 128 bits (the old 80 stay valid locally).
- Late-callback findings on a closed project appear at next open, not at callback time.
- Risks: a parser bug in an exposed process (F-46); a misconfigured delegation or lapsed domain (F-52); an operator reading evidence; callbacks produced by third parties
  that are read as proof (F-48, unchanged in kind); wildcard DNS and an HTTP answer on every name making the zone attractive to scanners (their traffic costs counters only).

## Migration
Each step ships alone with tests, keeps lab mode and every existing client working, and gets the isolation matrix extended.

0. **Pure pieces in `pm-oast` (no feature).** `ids` (derive, verify, base32, `kid`/`day`/`mac`), DNS: TCP framing, SOA/NS/TXT/AAAA answers, apex
   handling, RRL token bucket (pure, injected clock), HTTP head and body limits as a sans-I/O reader, SMTP RCPT validation hook. Lab-mode
   behaviour is unchanged. Test: id round trip, case folding (`ABC` and `abc`), a flipped bit or wrong key fails, wrong `kid`, an old-epoch id; proptest on
   `parse_query`, the HTTP reader and the SMTP state machine (no panic, limits hold, bytes in equals bytes stored); new fuzz targets `oast_dns_query`,
   `oast_http_head`, `oast_smtp_session`, `oast_id` in the Nightly matrix; golden DNS packets for each type.
   *Done 2026-12-01.* What was built, and where it differs from the text above. Nothing here has a listener, a database or a process: it is six pure modules in `pm-oast` (no sockets, files, threads or clock
   reads; time is a parameter), and lab mode (`lib.rs`, `dns.rs` apart from one field made `pub(crate)`, `smtp.rs`) is unchanged, with its tests untouched.
   - **`ids.rs`.** `IdKey` (`from_bytes`, `derive(server_key, project, epoch)` = `HMAC(server_key, "oast-id" 0x00 project 0x00 epoch)`), `KeyRing` (`kid` to key), `derive` (pure: key, `kid`, `day`, nonce to the 32
     characters), `generate` (adds the day from `now_ms` and a random nonce), `verify(id, keys, now_ms, Window) -> Result<VerifiedId, IdError>`, `find_in_labels`, `base32_encode`/`base32_decode` (lower-case RFC 4648
     without padding, decoding folds case and refuses non-zero spare bits, so two spellings never decode alike), `day_from_ms` (days since 2026-01-01 UTC, clamped to 16 bits), `looks_like_id`. The layout is
     exactly as above (`kid` 2, `day` 2, nonce 10, 6-byte truncated HMAC-SHA256 over the first 14 bytes; a golden id pins it). `verify` checks length, characters, `kid`, then the MAC, and only then the day, so a forged
     id learns nothing about the window. The MAC comparison is constant time through a small fold (`ring` deprecated its slice comparison and has none for a truncated tag).
     **Deviation: the day window.** The ADR names an epoch only as part of the key derivation (raising it revokes everything) and gives no window for the issue day. `Window { max_age_days, max_future_days }` with
     `Window::DEFAULT` of 366 days and 1 day of clock skew is a proposal: a long retest still stores, and a leaked id stops storing within a year even before an epoch change. Step 1 reads it from `oast.db` settings.
   - **`dns_zone.rs`.** `Zone::new(ZoneConfig {name, ns, v4, v6, serial})` and `Zone::respond(packet, txt_lookup) -> Option<Response {bytes, query}>`; `Zone::find_id` (the first label left of the zone that verifies, with
     the labels before and after it kept for the interaction). Answers as section 4: A and AAAA with TTL 0 at the apex and below (a family with no address answers empty), ANY gives A only, NS and SOA at the apex only
     (TTL 60; the SOA's primary is the first name server, the contact is `hostmaster.<zone>`), TXT only for `_acme-challenge.<zone>` (values cut to 255 bytes, records that do not fit are left out), any other
     type in the zone an empty `NOERROR`, outside the zone (and a class other than IN) `REFUSED`, opcodes other than QUERY `NOTIMP` (header only), a response, a truncated packet, two questions, a compression pointer or a
     name over 255 bytes dropped without an answer. `AA` in the zone, `RD` copied, `RA` and `TC` never set; the question is echoed as sent (0x20 case kept); EDNS0 `OPT` is ignored and not echoed; an answer never
     exceeds 512 bytes. **Not in this step:** MX at the apex (the ADR's deployment text lists it; it belongs with the SMTP listener in step 2), glue in the additional section, an SOA in the authority section of an empty answer.
     Zone and name-server names are limited to 80 bytes, letters, digits, `-` and `_`, so the apex answers always fit.
   - **`dns_tcp.rs`.** `TcpReader` (`feed`, `next_message`): 2-byte length, never empty, at most 512 bytes (refused as soon as the header is read), at most 4 messages per connection (the fifth is an error), a bounded buffer;
     `frame` writes the prefix. The 10 s idle limit is a timer and so is the caller's (`IDLE` is the constant).
   - **`rrl.rs`.** `Rrl::new(now_ms)`, `allow(ip, now_ms) -> bool`: token buckets in integer thousandths of a token, one second of burst, 200 per second per prefix (/24 for IPv4 and IPv4-mapped IPv6, /56 for IPv6) and 5,000
     per second in all; a refused query spends nothing; a clock that goes backwards adds nothing. **Bounded memory (an addition to the ADR):** at most 65,536 prefixes; when the table is full, prefixes idle for a second are
     dropped (at most one sweep a second), and if it is still full new prefixes share one overflow bucket, so a flood of spoofed prefixes costs answers for the newcomers, not memory or CPU.
   - **`http_reader.rs`.** `HttpReader` (`feed(bytes) -> Step::{More, Done}`, `finish() -> Capture`) with the limits: head at most 16 KiB and 100 header lines, body at most 16 KiB read and kept (`End::BodyCapped` when the
     declared length is larger), 64 KiB per interaction (`MAX_INTERACTION`, `cap_interaction` for the other protocols). `Capture.raw` is always a prefix of the bytes fed: head plus kept body, no normalisation of line
     endings, case, whitespace or encoding, nothing after the request; the parsed head (`pm_http`) is only for finding the id. Heads that do not parse, have too many headers, are too large (the first 16 KiB are kept) or
     have a bad `Content-Length` are still captured, with the reason in `End`. The outcome does not depend on how the input was cut. **Chunked bodies are not decoded:** the reader keeps the bytes as received and stops at
     the first `0 CRLF CRLF` at the start of a line (so a client waiting for an answer is not held until the deadline) or at the 16 KiB cap. The 10 s and 30 s timers are the caller's.
   - **`smtp_session.rs`.** A sans-I/O `Session` (`feed(bytes) -> Output {reply, messages, close}`) with a recipient hook `Fn(&str) -> Option<String>` (the address without brackets, lower-cased; `Some(id)` accepts, `None`
     gives `550 5.1.1`), and `zone_validator(zone, keys, now_ms, window)`: the domain is the zone or below and a label of the local part or of the domain left of the zone verifies as an id. It sits beside `smtp.rs`
     (lab mode keeps that listener as it is, including its behaviour of accepting every recipient); step 2 builds the hosted listener on `Session`. Limits: command lines of 1 KiB (`500` and close), 20 recipients (the
     21st gets `452`, as lab mode says), a message of 64 KiB (`552` and close the moment it is passed, so memory is bounded; a closing dot line may sit past the limit). `VRFY`, `EXPN`, `AUTH`, `STARTTLS`, `BDAT` and
     unknown commands get `502`; `MAIL` needs `EHLO` first, and `RCPT` and `DATA` need `MAIL` (`503`). `Message.data` is the message as received without the closing dot line, dot-stuffing and line endings untouched.
     The session can only write replies, so a sender that is a victim, or the null sender, never produces a bounce; the test for "no outbound socket" is step 2's source scan.
   - **Tests.** 77 unit tests in `pm-oast` (lab mode's 9 untouched, plus the new ones) including: id round trip, case folding (`ABC`/`abc`), RFC 4648 base32 vectors, a golden id, every one of the 160 bits flipped fails, wrong
     key, wrong `kid`, an id made under another epoch's key, the day window at its edges, malformed ids, constant-time compare; golden packets for A, AAAA, ANY, NS, SOA, TXT, empty, `REFUSED` and `NOTIMP`; the 512-byte
     bound with a hostile TXT store; TCP framing in any chunking, its limits and buffer bound; RRL with an injected clock (200 and 5,000 a second, refusals spend nothing, a backward clock, the memory bound under a flood of
     prefixes); HTTP limits at their edges, bytes kept as received, chunked bodies, bad heads; SMTP: a valid message stored as received, `550` for an unknown domain, a lookalike domain, a bad id, another key's id, a flipped bit
     and an expired id, the 21st recipient, an oversize message, an endless line, sequencing, no bounce. **proptest** (a new dev-dependency of `pm-oast` only, default features off): `Zone::respond` and `parse_query` on any
     bytes, the TCP reader, the HTTP reader (any chunking: limits hold, bytes in are bytes stored, the same capture whatever the cuts), the SMTP session (never panics, bounded buffer, 64 KiB and 20 recipients hold,
     messages are contiguous input, chunking does not matter) and RRL (never more than burst plus refill). `crates/pm-oast/tests/pure_modules.rs` scans the six modules for sockets, files, threads, clocks and `unsafe`.
     **Fuzz targets** `oast_dns_query` (a datagram and a TCP stream), `oast_http_head`, `oast_smtp_session` and `oast_id` are in `fuzz/Cargo.toml` and the Nightly matrix; they build with `cargo check` and were not run
     (that needs nightly and `cargo-fuzz`).
   - **Not done:** everything from step 1 on (`pm-oastd`, listeners and timers, `oast.db`, the API, the enrollment string, `proxymind oast-host`); the `is_token` change on the client (step 4); the threat-model entries
     (step 7); MX, glue and authority records; the `pm_tools::dns`-based in-process test resolver (step 1; `pm-oast` does not import `pm-tools`, and its golden packets are built by hand).
1. **`pm-oastd` with DNS (UDP, TCP), HTTP and the API.** `oast.db` (migrations, one writer task, retention purge), `project add|list|suspend|remove`,
   `token create|revoke`, enrollment string, `/v1/info`, `/v1/interactions` (long poll, cursor), `/v1/ack`, `/healthz`, limits and RRL, `status`,
   and `proxymind oast-host run`. Test with an in-process harness: the I/O-free DNS client from `pm_tools::dns` as test resolver over UDP and TCP, a raw HTTP
   client, an API client. A callback with a valid id is stored and polled; an invalid id is counted and not stored; cursors are monotonic and acked data
   is purged; **isolation matrix**: projects A and B with canary callbacks, A's token never sees B's (list, cursor, ack, a guessed `seq`), a token from one
   project at the other's cursor is a 404; suspended project stores nothing; caps, per-source limits and queue-full drops hold under a flood without memory growth
   (RSS bound); an unauthenticated API call and a bad token give identical answers; the API is unreachable from the callback port.
   *Done 2026-12-01.* What was built, and where it differs from the text above. The new crate `pm-oastd` depends on `pm-oast` and `pm-core` only (`pm-tools` is a dev-dependency, for the test resolver); `proxymind oast-host` is in
   `pm-cli/src/oast_host.rs`. Lab mode is unchanged. `pm-oast` gained one function, `IdKey::derive_bytes` (the bytes of the derived key, which the enrollment string carries; `derive` now calls it).
   - **Crate layout.** `config.rs` (`Config`, `DnsConfig`, `Enrollment`), `limits.rs` (`Limits` with the ADR's defaults, `SourceLimits`, `AuthThrottle`, `ConnLimits`, the counters), `store.rs` (`oast.db`, `Store`), `hub.rs`
     (the key ring, the bounded queue, per-source limits; `Hub::callback` is the one door), `listeners.rs` (DNS over UDP and TCP, HTTP), `api.rs`, `server.rs` (`Server::start`, the writer thread, the refresher, the hourly purge
     and the ten-second counter save), `lib.rs` (`Clock`, which tests can move or freeze).
   - **Store.** Append-only migrations (`PRAGMA user_version`); WAL; `server.key` (64 hex characters) and `oast.db` 0600 in a 0700 directory. Tables `projects` (`kid`, name, `epoch`, `suspended`, per-project `next_seq` and `live`),
     `tokens` (HMAC-SHA256 under the server key, label, expiry, last use, revocation), `interactions` (primary key `(project, seq)`; id, protocol, remote, first and last time, `count`, name, detail, a fold hash, the raw bytes,
     `acked_ms`), `settings`, `counters`, `meta`. **One writer thread** owns every run-time write (store, ack, purge, token last use, counters) behind a queue of 10,000; a full queue drops and counts. The console opens its own
     `Store` and bumps `meta.generation`; the server polls it every second and re-reads the key ring, and the writer re-checks the project (suspended or removed) inside the transaction, so a suspension stops storing at once.
     The token lookup reads the database on every request, so a revoked token stops at once. Retention: first seen more than 14 days ago, or acknowledged more than 24 hours ago; an hourly purge. Caps per project (20,000 stored,
     50 distinct per id, 5,000 new ids a day), 64 KiB per interaction, 2 GiB (pages in use; above it `/v1/info` says `storage_full` and only counters grow); identical repeats from one source fold into `count` and `last_ms`.
     Limits are read from `settings` at start (`proxymind oast-host limit set NAME VALUE`).
   - **Ids and projects.** `kid` and `epoch` come from counters that never go back, so a removed project's enrollment cannot mint ids for a later project of the same name (a deviation: the ADR derives the key from the name and
     an epoch only). `project rotate` takes a new epoch (every earlier id stops verifying; enroll again with `token create`). The id window (`id_max_age_days`, default 366) is the proposal made in step 0.
   - **Listeners.** DNS: UDP and TCP on one address, response rate limiting (200 a second per prefix, 5,000 in all) before the answer, `Zone::respond` for the answer, `Zone::find_id` for the id (any label); the interaction's
     bytes are the question as sent, its name the lower-cased query name (data around the id stays in it), `detail` the type; protocols `dns` and `dns-tcp`. A name below the apex without a verifying id counts as `invalid`;
     the apex, REFUSED names and other types in the zone are not callbacks. HTTP: `HttpReader` (16 KiB head, 16 KiB body), the id from path segments (and the parts between dots), then Host labels, the same fixed `200 ok` for
     everything, then the client's remaining input is read and discarded for up to 2 seconds or 256 KiB so closing does not reset the connection and lose the answer. 1,024 connections in all and 32 per source for HTTP and DNS over
     TCP (above that the connection is closed at once and counted); 10 seconds for the next bytes and 30 seconds in all (the ADR's separate 10-second head limit is folded into the idle limit, which also bounds a head that drips).
   - **API.** Its own listener (`--api`, default `127.0.0.1:7878`), one request per connection, `Connection: close`: `GET /healthz` (no token), `GET /v1/info` (`api`, `min_client`, `project`, `suspended`, `zone`, `http_url`,
     `dns`, `storage_full`, `dropped`, `latest`; no `https_url`), `GET /v1/interactions?since=&wait=&limit=` (long poll of at most 25 seconds, pages of at most 500, `next`, `latest`, `dropped`, each interaction with `raw_b64`, a
     lossy `text` and `count`), `POST /v1/ack {"through": N}`. The project comes from the token; no route takes one. **A `since` or `through` beyond the token's own project's newest `seq` is the same 404 as an unknown path**
     (the cursors are plain integers, so "another project's cursor" is told apart only that way), and every route under `/v1/` asks for a token before it says whether it exists. Without a token, with an unknown, expired or
     revoked one, or with the token of a removed project: the identical 401 (same bytes). A source that fails more than 20 times a minute gets 429 for its failures (a valid token is never throttled, so a front's shared
     address cannot lock the owner out). `dropped` is cumulative per project (saved every ten seconds and at shutdown, so it survives a restart).
   - **Console.** `oast-host run [--api --http --http-url --dns --zone --ns --ip4 --ip6]`, `project add|list|suspend|resume|remove --yes|rotate`, `token create|revoke|list`, `status [--json]`, `limit set`. `project add` and
     `token create` print the enrollment on stdout alone and nothing else of it anywhere; the string is `oast1.` and URL-safe base64 of JSON (`v`, `api_url`, `pin`, `project`, `token`, `kid`, `id_key`).
   - **Tests.** 14 unit tests (store: kids and epochs, hashed tokens, expiry, revocation, caps, folding, retention, limits; limits; the enrollment; DNS question bytes), and in `crates/pm-oastd/tests`: `callbacks.rs` (10: every
     transport stored and polled, folding, invalid ids counted and not stored, an id in a later label, cursors and pages, a long poll, ack and purge with a moved clock, the HTTP byte limits, the API unreachable from the callback
     port and the reverse, the refused public bind), `isolation.rs` (7: the matrix, see below), `limits.rs` (8: per-source, project and id caps, a full database, a stuck writer with the queue full, bounded source tables under
     80,000 distinct sources, RRL, the connection cap, the auth throttle), `source_scan.rs` (4: no `pm-service`, `pm-store` or other higher imports or dependencies, no outbound connect or process or `unsafe`, no log line that
     mentions a token, key, body or raw bytes, and the API and the callback listeners never reference each other), and `crates/pm-cli/tests/oast_host.rs` (2, with the real binary). The harness runs a real server on port-0 sockets
     with a manual clock; DNS queries are built and read with `pm_tools::dns` over UDP and TCP; waits are polls of a condition, never fixed sleeps. **Isolation matrix** (`isolation.rs`): projects A (3 interactions) and B (5)
     with canaries; each token lists, reads `info` and acks only its own (nothing of the other's canary in any answer); B's cursors (4, 5, 99, 9,999,999) at A's token are 404 even as a long poll; A acking B's `seq` is 404 and
     changes nothing; ids made under the other project's `kid` and key never store; no query, header or repeated parameter names a project; an unknown, revoked, expired and removed-project token and no token answer
     byte-for-byte alike on six routes while the valid token gets the committed status; suspending, revoking and removing touch only that project.
   - **Not done in this step:** SMTP (step 2); HTTPS, the self-signed pinned certificate and a provided certificate, so **a non-loopback API bind is refused** (`pm-tls` is not a dependency yet) and `acme-txt` and TXT answers
     (step 3; the zone's TXT lookup is empty); the client (step 4); `doctor`, `/metrics`, `backup`, the Docker stage and the systemd unit (step 6); MX, glue and SOA-in-authority (the zone module's step 0 list). Not tested: the 10
     and 30 second read timers (a test would need to wait that long), the hourly purge timer itself (`purge_now` is tested), and resident memory (the bounds of the queue and the tracking tables are asserted instead of an
     RSS figure). The per-source rule limits stored interactions (20 a minute for a source and project); `status` shows counters only as of the last save (at most ten seconds old).
2. **SMTP.** Listener with RCPT validation, `550` for anything else, storage as above, no outbound socket. Test: an in-process SMTP client sends to a valid
   address (stored), an unknown domain or bad id (`550`, not stored), 21 recipients and an oversize message (limits), a slow client (timeout), a `MAIL FROM` to a
   victim never produces a bounce; a source scan fails the build if `pm-oastd` imports an outbound SMTP or `TcpStream::connect`.
3. **HTTPS and certificates.** HTTPS listener for callbacks with a provided certificate (reload on change, keep the old on error), the API with the
   self-signed pinned certificate or a provided one, `acme-txt set|clear` and TXT answers. Test: a client with the test CA gets the callback over TLS; a bad
   replacement certificate leaves the old one serving; without any certificate the server starts, `/v1/info` has no `https_url`, and HTTP, DNS and SMTP
   work; the API refuses a non-loopback bind with neither certificate nor pin option; the TXT record is served and removed.
4. **Client integration.** `OastSource` trait with the local and remote implementations, home or per-project-home `oast-servers.json`, `proxymind oast remote
   add|status|remove`, Collaborator page card, long-poll task and catch-up on open, `remote_seq` migration, the "unreachable" and `dropped` outcomes, F-2 handling,
   redaction of `raw` for viewers and agents, scanner and proofs asking the source for ids, hosted-mode permission (owner-level, per project, audited). Test: against
   an in-process `pm-oastd`, `ssrf_oob` and `proof_oast` against VulnShop prove an SSRF through the remote server; a late callback becomes a finding once; a re-poll
   inserts nothing twice; the server killed mid-scan then restarted loses nothing; the deadline with the server down says "unreachable"; a project file with `oast_public_url`
   set is ignored until trusted; the enrollment is in no API response, MCP result, audit detail or log (grep the captured output); a viewer and an agent get redacted `raw`;
   two projects on one project server cannot see each other's interactions (extends ADR-0023's isolation matrix).
5. **CI mode.** `ci --oast ENV`, skipped-probe reporting, `--allow-skipped`, docs in `docs/ci.md`, a sample in `examples/ci/`. Test: `crates/pm-cli/tests/ci.rs` with an in-process callback server finds and
   proves the blind SSRF in VulnShop; with the server down the run exits 2 and names the skipped probes; with `--allow-skipped` it finishes; the CI token cannot read another project.
6. **Packaging and operations.** `oast-host` Docker stage and GHCR publish, systemd unit, `oast-host.toml` example, `docs/oast-server.md` (delegation, ports, certificates, upgrades,
   backup, what the operator can see), `doctor`, `/metrics`, `backup`. Test: the unit file is linted in CI (`systemd-analyze verify`), the image starts and answers a canary over DNS and HTTP in CI
   (compose job on Linux), `doctor` against a local zone, the docs' commands are the ones the tests run.
7. **Security review for 3.6.** Review against this ADR, a run of every fuzz target for the agreed time, add F-46 to F-52 to the threat model with status (acceptance stays `pending owner` until the owner signs), update
   B9.3, `docs/security-review-phase3.md` and the Phase 3 gate status.

**Test strategy in short.** In-process clients for each protocol (no real network or root): UDP and TCP DNS through the `pm_tools::dns` builder and parser, a raw HTTP client, an SMTP
client. Proptest and fuzz targets on every parser. The **isolation matrix** (`crates/pm-oastd/tests/isolation.rs`): two projects with canaries, tokens for each, an unknown token and an unauthenticated
caller, against every API route and listener, expectation committed in the test; every step extends it. Limit tests with an injected clock. A source scan keeps `pm-oastd` free of `pm-service`
and `pm-store` imports, of `unsafe` and of outbound SMTP.

## Open questions for the owner
Answered 2026-11-29: the owner took the recommended answer to every question below.

1. **Shape.** A separate process, `proxymind oast-host`, in a new crate `pm-oastd`, with lab mode (`oast-server`) kept as is (recommended); or listeners inside `proxymind serve`.
2. **Ids.** Client-derived keyed ids, 32 base32 characters with 128 secret bits, dropped by the server unless the MAC verifies (recommended); or server-minted ids in batches (simpler to audit, needs a
   round trip and a table).
3. **Who it is for.** One team or firm running its own server on a VPS (recommended); or also a shared public instance (needs abuse handling, billing-like quotas and open enrollment, and its own ADR).
4. **Defaults.** 14 days retention, 24 h after ack, 20,000 interactions and 50 distinct per id per project, 64 KiB per interaction, 2 GiB for the database, 200 answers per second per source prefix (recommended); or other numbers.
5. **Administration.** Projects and tokens by console only, no admin API on the network (recommended); or an admin API with its own credential.
6. **Certificates.** Provided wildcard certificate plus an `acme-txt` hook for an external ACME client in step 3, built-in ACME later if wanted, and nothing bought now (recommended); and confirm that free ACME
   certificates are outside the "buy certificates last" rule; or require a built-in ACME client before 3.6 is done.
7. **Privileges.** `CAP_NET_BIND_SERVICE` in systemd and Docker, with a redirect front as the documented fallback (recommended); or support socket activation now (needs a small dependency such as `listenfd`, since `unsafe` is forbidden).
8. **Delivery to the client.** Long polling in step 4, SSE later if latency matters (recommended); or build SSE first.
9. **What is stored.** Request bytes as received, head plus up to 16 KiB of body, 64 KiB per interaction, so exfiltrated data is evidence (recommended); or head only (less to protect, loses exfiltration in bodies).
10. **Co-hosting with a project server.** Never inside `serve`; two processes on one host allowed (recommended); or a later ADR for an in-process mode. Also: ProxyMind ships no default callback server and no
    baked-in URL (recommended), or a community-run instance is offered.
