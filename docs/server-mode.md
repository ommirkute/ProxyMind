# Running a project server (accounts, sessions, TLS)

`proxymind ui` is for one person on one machine. `proxymind serve --accounts` is the same web UI and API for a small
team: people sign in with a passkey, or a password and an authenticator app, a browser holds a session instead of the install token,
and the server listens on a network address over TLS. The design is ADR-0022; this page is how to run it and what is
not finished.

**What is finished.** Accounts, roles, passkeys, OIDC, tokens, TLS, the keyed audit chain with its signed checkpoint schedule and
the per-host binding of secret placeholders are built, and the Phase 3 security review (ADR-0022 step 9,
`docs/security-review-phase3.md`) has been done: read its list of open findings before you expose a server. The owner's
sign-off on the threat model's findings is still pending.

## What you need

- A project file with rules of engagement (`proxymind roe use roe.yaml`), as for `ui`.
- A **server home**, a folder only the server's user can read (default `~/.proxymind/server`, or `--server-home DIR`):
  `server.db` (accounts, hashes, sessions, the security log) and `server.key` (32 random bytes, mode 0600; the server
  refuses to start if other users can read it). **Back up `server.key` separately from `server.db`**: the database is
  useless without it, and with both a thief gets the encrypted TOTP secrets. Never put either in the project file.
- Accounts are separate from the project: handing a `.pmproj` to a client carries no password hash or session.

## Starting it

The server refuses to start rather than listen beyond loopback in plain HTTP. Pick one.

**1. Your own certificate (recommended for a team).** certbot, Caddy's store or a corporate CA:

```bash
proxymind serve --accounts --project client.pmproj \
  --listen 0.0.0.0:443 --public-url https://pm.example.com \
  --tls-cert /etc/letsencrypt/live/pm.example.com/fullchain.pem \
  --tls-key  /etc/letsencrypt/live/pm.example.com/privkey.pem
```

The files are looked at every few seconds when someone connects and reloaded when their modification time or size
changes, so a renewal needs no restart. A new pair that does not parse or does not match is logged as a warning and the old
certificate stays in use. HSTS (`Strict-Transport-Security`) is sent.

**2. Behind a reverse proxy** (Caddy, nginx, Traefik terminate TLS):

```bash
proxymind serve --accounts --project client.pmproj \
  --listen 127.0.0.1:7777 --public-url https://pm.example.com \
  --behind-proxy --trusted-proxy 127.0.0.1
```

The server then listens on loopback or a private address only, never on `0.0.0.0` or a public one. It believes
`X-Forwarded-Proto` and `X-Forwarded-For` **only from the addresses in `--trusted-proxy`** (repeat it for each proxy); any
other peer is treated as a direct client. Cookies are the `Secure` `__Host-` kind, and the proxy must pass the original
`Host` header (`proxy_set_header Host $host;` in nginx) and set `X-Forwarded-Proto https` and `X-Forwarded-For`. The
client address in the security log is the first address from the right of `X-Forwarded-For` that is not a trusted proxy.

**3. Self-signed with a pinned key** (a lab, one tester's server, agents on a trusted network):

```bash
proxymind serve --accounts --project client.pmproj \
  --listen 0.0.0.0:8443 --public-url https://10.0.0.5:8443 --tls-self-signed
```

On first start it makes a P-256 key and a one-year certificate in the server home (`server-tls.key.pem`, mode 0600, and
`server-tls.crt.pem`) with the host names and addresses from `--public-url`, `--allowed-host` and the listen address as
subject alternative names, and prints the **pin**: `sha256:` and the base64 SHA-256 of the certificate's public key
(`sha256:<44 characters>`; the same value in hex is accepted wherever a pin is read). The same key is reused at every
start, so the pin stays the same; the certificate is made again, with the same key, when it has under 30 days left or
the names changed. A new key (the key file was deleted) is a new pin, and the server says so. Clients that pin the
server (`pm_tls::server::pin_client_config`, used by `proxymind login` once step 5 lands) accept exactly that key and
fail on any other, with both pins in the error. A browser needs you to accept the certificate once; that is why this is
the lab option. HSTS is not sent for a self-signed certificate.

The certificate of the server is never issued by, or related to, the interception CA, whose key stays on the tester's machine.

### Other options

| Option | Meaning |
| --- | --- |
| `--listen ADDR` | Default `127.0.0.1:7777`. Loopback with no TLS flag is plain HTTP (for a first look); the cookie is `pm_session` without `Secure`. |
| `--public-url URL` | The address people type, no path. Browsers must send an `Origin` equal to it on every state-changing request. Required beyond loopback and behind a proxy; with plain loopback the loopback names and the port are used. |
| `--allowed-host H` | Another `Host` name to answer to (repeatable). Anything else gets 403 (DNS-rebinding defence). |
| `--server-home DIR` | Default `<home>/server`; also `PROXYMIND_SERVER_HOME`. |
| `--header-read-timeout SECONDS` | Default 10. How long a connection may take to send the head of a request (request line and headers): from when it connects, or, on a kept-alive HTTP/1 connection, from the first byte of the next request. A client that connects and sends nothing, or sends the head slowly, is disconnected. 0 turns it off. |
| `--idle-timeout SECONDS` | Default 60. How long a connection with no request in flight may stay open (keep-alive), how long a response may make no progress because the client reads nothing, and how long a request body may go without data. A request being handled, an event stream or a long download is never idle. 0 turns it off. |
| `--proxy ADDR` | Also run the interception proxy here. **Off by default**: the CA key belongs on the tester's machine. Loopback addresses only (an exposed proxy has no client login). |

**Connection timeouts (F-37).** Every connection, over TLS or not, is served under the two limits above, before any sign-in: the server
no longer holds a file descriptor for a client that opens a connection and says nothing, or sends a head a byte at a time. The limits are
applied to the listener `serve` runs and to the `ui` listener (the same two flags). HTTP/2 connections also get keep-alive pings while a
stream is open, so a client that vanished mid-stream is noticed. A reverse proxy in front is still welcome (it can also limit connections
per client), but a server without one is no longer open to the slow-client form of the problem. Event streams (SSE) are in flight until
they end and send a heartbeat every 15 s, so they are not cut; a response is cut only when a client has read nothing for the idle time.

`serve` starts the same things `ui` does around the service (plugins, scheduler, workflow triggers, notifications, the
file watchers) and keys the project's audit chain with a key derived from `server.key`.

## First start: the owner

A server whose `server.db` has no owner answers only `GET /api/v1/auth/state` and `POST /api/v1/auth/setup`; everything
else is 503 with `"code": "setup_required"`. It prints once per start:

```
This server has no owner yet. Open this URL within the hour to create one (it works once):
  https://pm.example.com/#setup=pmset_...
```

The token is 128 random bits, stored only as an HMAC, valid for one hour and one use. It is in the URL's **fragment**, which
browsers never send to a server. Setup is served only over TLS (or behind a trusted proxy that says HTTPS) or, on plain
loopback, to a peer on the same machine; otherwise the setup endpoint answers 403. Setup creates the account (password of
at least 12 characters), makes it **server admin and owner of the served project**, and goes straight into TOTP
enrolment: there is no session until an authenticator is confirmed. The recovery codes shown at that moment are shown once.
**Or with a passkey instead** (recommended, see "Passkeys"): the setup page asks for a username and a passkey, creates an
owner with no password at all, and signs in; nothing is made and the setup token is not used until the passkey registers.

In the browser, open that URL: the web UI shows the setup screen (see "The web UI" below). Invited people do the same through an invite (`POST /api/v1/auth/invites`, or the link
`https://pm.example.com/#invite=<token>`): choose a username and password, enrol an authenticator, sign in.

### Lost the owner

```bash
proxymind server reset-owner --server-home ~/.proxymind/server --public-url https://pm.example.com
```

Run on the server host as the user that owns the server home (write access to it is the same authority as the data). It ends
every session, voids older setup tokens, writes a `local_console` entry to the security log and prints a new setup URL that
creates a new owner, with a password and authenticator or with a passkey (disable the old account afterwards). It works
while the server runs.

## What the server enforces

- **Sessions:** a random 256-bit id in the cookie, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`; `Secure` and named
  `__Host-pm_session` over TLS or behind a proxy, `pm_session` without `Secure` only on loopback plain HTTP. Only a hash is
  stored. Idle 8 hours, absolute 7 days. A new id at every sign-in; a cookie the client brings to the sign-in is never
  promoted. Signing in again while signed in ends the old session of that user (this is also how a person becomes "fresh").
- **Fresh sign-in (10 minutes)** for creating or revoking invites, disabling, enabling or resetting a user's second factor,
  enrolling or removing an authenticator, new recovery codes and changing the password. Without it: 403 with
  `"code": "fresh_login_required"`; sign in again and repeat.
- **CSRF:** every state-changing `/api/` request (the sign-in endpoints too) needs `X-ProxyMind: 1` and an `Origin` equal to the
  public origin, or no `Origin` and `Sec-Fetch-Site: same-origin`; anything else is 403. No CORS header is ever sent. The one
  exception is a request that carries a `pm3_` bearer token and **no session cookie**: it has no ambient credential for a
  page to ride on, so it needs neither (curl, CI jobs and the MCP bridge send neither). With the session cookie present the
  checks apply in full, whatever else the request carries.
- **Membership:** a signed-in user may use the project's API only with a membership (any role) on the served project, else
  403 `not_a_member`. The project id is the random `project_id` stored inside the project file. A server admin without a
  membership keeps the account endpoints.
- **Sign-in:** one error text for a wrong password, unknown user, disabled user and wrong code; throttling per account and per
  client address with growing delays (429 with `Retry-After`; never a lock), checked again once a password check has a slot, so a
  burst of parallel guesses cannot all pass before the first failure is counted; the number of concurrent password hashes is
  capped (4) and so is the number waiting for one (32): a flood of sign-ins gets `429` at once instead of tying up the server.
- **Host name:** the `Host` header, or an HTTP/2 request's `:authority`, must be one of the server's names (`--public-url`,
  `--allowed-host`); a request that names two different hosts is refused. Browsers use HTTP/2 over TLS, so this matters.
- **Security log:** `pm-accounts` writes every sign-in, failure, logout, credential change, invite and administrator action to a
  chained log in `server.db`. No password, TOTP secret, session id or token is written to it, to the project's audit log, to
  the process log or into an error message (a test greps for them).
- **Not accepted in server mode:** the install token (`/auth?token=` is 404, `Authorization: Bearer <install token>` is 401).
  What replaces it for scripts, CI and agents is a `pm3_` token (next section).

## Where the server may connect: the egress floor

A project owner writes the project's rules of engagement, and the rules decide where the server sends traffic, so the server
holds a floor under every project that no rules can lift (ADR-0023, threat model F-23). `proxymind serve` turns it on before
anything connects. It is checked inside the connect path of every sender, on the **resolved** addresses: a name is resolved once,
every address it gave is checked, and the connection goes to one of exactly those addresses. So replay, race, scans, crawl,
workflows, proofs, identity logins, stream and WebSocket replay, integrations, the assistant's model calls and OIDC discovery
are all held to it, whether the target is written as an address, as a name, through a hostname override or after a redirect a
scan or crawl follows. Allowed traffic is not changed in any way: the floor only refuses a connection.

Refused by default (`address` includes its IPv4-mapped form, and the IPv4 address inside a NAT64, 6to4 or ISATAP address):

- loopback (`127.0.0.0/8`, `::1`), `0.0.0.0/8` and `::`, multicast, the reserved block `240.0.0.0/4` and broadcast;
- link-local (`169.254.0.0/16`, `fe80::/10`), which holds the cloud metadata service `169.254.169.254`, plus the other metadata
  addresses `fd00:ec2::254`, `100.100.100.200` and `168.63.129.16`, and the names `metadata.google.internal`, `metadata.goog`,
  `metadata`, `instance-data`, `localhost` and `*.localhost`;
- **this server's own addresses**: what it listens on, its interfaces' addresses (read from `/proc/net` on Linux; elsewhere the
  addresses of the default routes), and what the public origin's host and the machine's host name resolve to. This is a snapshot
  taken at start and whenever the settings are saved.

**Allowed**: public addresses and RFC 1918, unique-local and shared (100.64/10) ranges, because internal engagements are the
product. If your management network is one of them, list it.

**Admin settings** (server admins, a fresh sign-in for a change, audited as `egress_settings_changed`; stored in `server.db`):

```bash
curl -b cookie https://pm.example.com/api/v1/auth/settings/egress                       # what is saved, and every network refused now
curl -b cookie -X PUT -H 'X-ProxyMind: 1' -H 'Content-Type: application/json' https://pm.example.com/api/v1/auth/settings/egress \
  -d '{"deny": ["10.99.0.0/16", "192.168.1.5"], "upstream_allow": ["proxy.corp"], "integrations_allow_private": false}'
proxymind serve --accounts … --egress-deny 10.99.0.0/16 --egress-upstream-allow proxy.corp     # added to the saved lists
```

- `deny`: more networks to refuse (CIDRs or single addresses). The built-in list cannot be shortened; a saved text that does not
  parse stops the server from starting.
- `upstream_allow`: the upstream proxy hosts a project may name. **None by default**: a tester who needs a customer VPN captures
  locally and uploads. A proxy is also refused when its own address is in the floor. Under a floor the proxy is handed the checked
  address of the target, never the name, so it cannot resolve again; a name that only the proxy can resolve is refused, and plain HTTP
  through an HTTP proxy still goes by name (the proxy resolves it on its side).
- `integrations_allow_private`: lets an integration's "allow private destinations" flag take effect (an office Jira on the
  private network). Without it the flag cannot be saved. Loopback, link-local and this server's own addresses are refused either way.

- `proxymind serve --egress-allow ADDRESS` (command line only, repeatable) exempts an address for something on this machine that the
  server must reach, such as an identity provider on loopback. Only loopback and the server's own addresses can be exempted; metadata,
  link-local, multicast, reserved ranges and your own `deny` entries stay refused. No setting of the API can do this.

A refused connection says `the egress floor refuses <address>: …` in the exchange's error, the scan or the integration's delivery
log. A name that resolves to a refused address is refused like the address.

### Hosted mode: acts that belong to the machine

On a project server these are refused to everyone, owners included, with `403` and "… is not available on a project server":
adding or changing proxy listeners (a saved `proxy_listeners` setting is never started), opening a browser window, starting the
Collaborator HTTP or SMTP listener, turning plugins or plugin hooks on, accepting plugin permissions, and the update settings
and check. No plugin runs on a server (none is listed, no passive check, hook, panel or active check). Run those on your own
machine with `proxymind ui` and upload (capture is ADR-0023 step 7), or ask the server's administrator. The access matrix
(`docs/access-matrix.md`) shows each of these routes as denied for every caller. The single-user commands keep today's behaviour:
there is no floor and every one of these works.

## The audit log, its checkpoints and the keys

- The project's audit log is **keyed** on a server: every record carries an HMAC under a key derived from `server.key`, so
  someone who can only write the project file cannot rebuild the chain. Verification (`GET /api/v1/audit/verify`, or the
  Audit page) refuses a log with no keyed record.
- **Signed checkpoints** (head hash, record count, time, project id; Ed25519) are written to the project every 100 records, every
  hour while the log has grown, and when the server stops on Ctrl-C or `SIGTERM` (`server_start` and `server_stop` are audit records
  of their own). The signing key is `audit-checkpoint-key.pk8` in the server home (0600). Cutting records off the end is detected by
  comparing the log with a checkpoint that was kept elsewhere: **export one now and then** (Audit page, or
  `proxymind audit checkpoint -o FILE`) and keep it where the people who can write the project file cannot; check with
  `proxymind audit verify --checkpoint FILE`. A checkpoint stored only in the project file can be deleted by whoever writes it.
- **Back up `server.key`, `audit-checkpoint-key.pk8` and `server.db` separately**, and never in the same place as a project
  file copy: the database is useless without the key (that is the point), and the key with the database exposes TOTP secrets and
  OIDC client secrets. Losing the key loses every sign-in credential: owners then use `reset-owner`. Rotating the key is not
  supported (every hash, sealed secret and session depends on it).
- The server never creates or uses the interception CA: its certificate is yours (`--tls-cert`), a reverse proxy's, or a
  self-signed one made in the server home. `--proxy` (off by default) accepts loopback addresses only.

## Passkeys

A **passkey** (WebAuthn) is the recommended way in: the browser asks the person's device (fingerprint, face, PIN, a
security key, a phone) to sign a challenge for this server, so there is no shared secret to phish or leak. User
verification is always required, so a passkey sign-in is **a complete sign-in on its own** and counts as the owner's required
second factor. Password plus authenticator app stays as the fallback for devices without passkeys; both are allowed from the
start, and an owner can **require** passkeys (below). ADR-0022 step 7 has the design.

- **Add one:** Account → Passkeys → "Add a passkey" (a name is optional; it asks for a fresh sign-in). Add one per device; at
  most ten per account. List, rename and remove are on the same panel. Removing one ends your other sessions.
- **Sign in:** the sign-in page has "Sign in with a passkey". With no username typed, the browser offers the passkeys it holds
  for this server (usernameless); the re-authentication dialog uses the signed-in account's own.
- **Setup and invites** offer a passkey (recommended) or a password; with a passkey the account has no password.
- **The host name is the RP id.** A passkey belongs to the server's host name, the host of `--public-url` (`pm.example.com`), never
  an IP address: a server whose public URL is an IP address has no passkeys, and the sign-in page says so. A loopback-only
  server started without `--public-url` offers `localhost`, so a first look works at `http://localhost:7777` but not at
  `http://127.0.0.1:7777`. The page must be at that host name (or below it) to add or use a passkey. **Renaming the server
  invalidates every passkey.** Plan the name before people enrol, or keep an owner with a password and an authenticator so the
  server can be re-enrolled, and issue enrolment links (below) after a rename.
- **What the server checks** (`clientDataJSON` type, the single-use five-minute challenge bound to who asked, the exact origin,
  the RP id hash, user presence and verification, the signature; ES256, EdDSA and RS256 only; attestation is not requested and not
  verified) is in ADR-0022's step 7 note. The signature **counter** must grow: if it does not (and either count is non-zero) the
  sign-in is refused like any failure and the security log says `passkey_clone_suspected`; authenticators that always report zero
  are fine.
- **Throttling and audit** are the password sign-in's: the same account and address counters, one `invalid credentials` answer for
  every refusal, every success and failure in the security log (a credential id, key or signature is never written).
- **Usernames are not revealed.** The options for a name that has no passkey (unknown, disabled, or none enrolled) list stable
  decoy credential ids, so asking does not tell. (An account with more than three passkeys shows a count a decoy does not.)
- **Require a passkey** (Users & invites → "Passkeys on this server"; server administrators, fresh sign-in, audited; you need a passkey
  yourself first). The rule: **every account must have a passkey.** An account without one can still sign in with its password
  and authenticator, but only to add one: the session is *restricted*, the server answers 403 `passkey_enrolment_required` to
  everything except who-am-I, sign-out and the passkey endpoints, and the app shows only "Add a passkey to continue". An account
  with a passkey **cannot sign in with a password** (403 `passkey_required` after the right password, so a phished password
  gets no session) and cannot remove its last passkey. Recovery codes are part of the password route, so they stop working for
  such an account too. `pm3_` tokens are machine credentials and are not affected.
- **Without the rule,** an account that has a passkey and no authenticator also cannot finish a password sign-in (a password alone is never
  enough, and a password holder is not offered to enrol an authenticator); one that has both may use either. An authenticator
  can be turned off by an account that has a passkey.
- **The owner always needs a second factor.** A passkey is one; so is an authenticator. Removing the last one of an owner or
  administrator who has a password is refused (409 `second_factor_required`), as is removing the last passkey of a passkey-only account (409 `last_passkey`).
- **Recovery.** Recovery codes work for accounts that have a password and authenticator. Someone who lost every way in, a passkey-only
  user who lost their device included, is recovered by an **enrolment link**: an owner (Members → "Recovery link", for a tester or
  viewer; an administrator, in Users, for anyone else) makes a one-time link `…/#enrol=<token>` that lives an hour and works once
  (a fresh sign-in is needed; the link is shown once). **Making it ends the person's sessions and revokes their tokens; using it replaces how
  they sign in**: their passkeys, password, authenticator and recovery codes are removed and they register a new passkey (signed
  in at once) or choose a new password (then enrol an authenticator). A project owner cannot issue one for a peer owner or an
  administrator, nor for themselves. If the last owner is locked out, `proxymind server reset-owner` (above) prints a setup URL for a new
  owner, who can enrol a passkey.
- **Browsers.** Passkeys need a secure context: HTTPS, or `localhost`. Chromium, Firefox and Safari work; an authenticator that cannot do
  user verification (a security key with no PIN set) is refused with a message.

## Signing in with an identity provider (OIDC)

A server can also let people sign in with an OpenID Connect provider (Keycloak, Entra ID, Google, GitLab, Okta, Authentik,
anything that follows the standard). Local accounts stay the base: they are the break-glass path when a provider is down or
compromised, and the owner role never depends on a provider. SAML, SCIM and back-channel logout are not supported (put an OIDC
bridge such as Keycloak in front of SAML).

**How it works.** The browser is sent to the provider with the authorization code flow and PKCE (S256), comes back to one fixed
address, and ProxyMind verifies the ID token: its signature with the provider's published keys (RS256, ES256 or EdDSA; never
`none`, never `HS*`), the issuer exactly, the audience, `azp`, `exp`, `iat`, and the `nonce` it stored for this sign-in. It also
checks the `iss` response parameter (RFC 9207) against mix-up attacks. Keys come only from the `jwks_uri` of the provider's
discovery document, never from anything inside a token. A person is identified by the pair **(issuer, subject)**; the email and
name are shown on the Account page and used for nothing else.

**Configure a provider** (server administrators, Users & invites → Identity providers; a sign-in within ten minutes made with a
password, authenticator or passkey, not through a provider; every change is in the security log):

1. At the provider, register ProxyMind as a *confidential web client* (or a public one with PKCE only) with the **redirect URI**
   shown on that page: your public origin plus `/api/v1/auth/oidc/callback`, for example
   `https://proxymind.example.com/api/v1/auth/oidc/callback`. Providers compare it exactly, so use the `--public-url` host name
   and sign in from that address.
2. Enter the display name, the **issuer** (exactly as the provider writes it; ProxyMind reads `<issuer>/.well-known/openid-configuration`
   and refuses a document whose `issuer` differs), the client id and secret (the secret is stored encrypted under a key derived
   from the server key, shown as `********`, never returned by the API, never logged), and the scopes (`openid` is always sent;
   `profile email` by default).
3. Press **Test**: it fetches the discovery document and the keys and says what it found.

| Provider | Issuer | Scopes and groups |
| --- | --- | --- |
| Keycloak | `https://KEYCLOAK/realms/REALM` | Add a "Group Membership" mapper to the client (token claim name `groups`, full path off) and use group claim `groups`. |
| Microsoft Entra ID | `https://login.microsoftonline.com/TENANT-ID/v2.0` (the single-tenant issuer, not `common`) | Register a web app, add the redirect URI, create a client secret. Groups: set `groupMembershipClaims` in the app manifest and use group claim `groups` with the groups' **object ids** as values (a user in more than 200 groups gets no `groups` claim: use app roles and claim `roles`). `email` is not always verified in Entra: leave email linking off. |
| Google | `https://accounts.google.com` | Scopes `profile email`. No groups. Google sets `email_verified`; a Workspace domain works for auto-create (`example.com`). |
| GitLab (gitlab.com or self-managed) | `https://gitlab.com` or your instance | Scopes `read_user` in addition to `profile email`; group claim `groups_direct` (the groups the user belongs to directly) or `groups`. |

**Who may join.** By invite, as always: an invite link also has "Sign in with …" buttons, which create the account (with the
invite's role, a username taken from the provider's `preferred_username` or the email) and link the identity. An **owner** invite
cannot be redeemed this way: an owner needs a local way in (a passkey, or a password and authenticator). Two optional settings,
both off by default:

- **Auto-create** for listed email domains (exact domains, no wildcards or sub-domains; the provider must say the email is
  verified): a new account is made on first sign-in with the **viewer** role.
- **Link by email**: a person with no linked identity whose verified email equals an existing account's username is linked to it
  (local accounts have no email field, so give the account the email as its username). Never for an owner or an administrator.
  Audited as `oidc_identity_linked` with the way it was linked.

Anyone else is refused with "ask an owner for an invite". Refusals count against the client address like other failed sign-ins.

**Group claims to roles.** Name the claim that lists the user's groups and map group values to **tester** or **viewer** (one per
line, `group = role`). The mapping cannot say `owner`, and a claim can never make anyone a server administrator. At each
sign-in: an owner or server administrator is left alone; a role a person gave is only ever raised by a claim, never lowered; a
role the provider made (auto-create, or one a claim raised) follows the claim and falls back to viewer when no group matches any
more; a claim never adds a membership for someone who has none. Demotions end the account's other sessions.

**Owners and administrators.** An owner or server administrator can link and use a provider only if the account also has a passkey
(or a password with an authenticator): sign-in and linking are refused otherwise (`owner_needs_local_factor`). Local MFA is not
asked of provider sign-ins; the provider's assurance is used, and a provider may carry a required `acr` (any of) or `amr` (all of).
A session made through a provider is not held to "require a passkey", and cannot change provider settings. Redeeming an **enrolment link** (recovery) also unlinks every provider account, like it removes passkeys and passwords, so a recovery cuts off whoever got in that way. If the provider is
compromised it can sign in as anyone who linked an identity there, up to the roles they hold: that is why an owner should link
one only if they accept it, and why provider settings need a local sign-in.

**Account page.** Signed-in people see the identities linked to their account (provider, email as shown, how it was linked, when,
last use), can link another one (a sign-in within ten minutes; the round trip is bound to that session) and unlink one (also
fresh; refused when it is the last way to sign in; it ends the other sessions).

**Routes** (all under `/api/v1/auth`; `GET /state` lists the enabled providers as `{id, name}`):

| Endpoint | Session | What it does |
| --- | --- | --- |
| `GET /oidc/{provider}/start?next=` | no | Sets the state cookie and redirects to the provider. `next` must be a path on this server. |
| `GET /oidc/callback` | no (state cookie) | Where the provider sends the browser back; signs in, links or refuses, and redirects to `next` or to `?oidc_error=<code>`. |
| `POST /oidc/{provider}/link` `{next?}` | fresh | Starts linking an identity to the signed-in account; answers `{url}` and sets the state cookie. |
| `POST /oidc/{provider}/invite` `{invite, next?}` | no | Starts redeeming an invite through the provider; answers `{url}`. |
| `GET /oidc/identities`, `DELETE /oidc/identities/{id}` | yes (unlink: fresh) | The account's linked identities; unlink. |
| `GET/POST /oidc/providers`, `PUT/DELETE /oidc/providers/{id}`, `POST /oidc/providers/{id}/test` | admin (+fresh, not through a provider) | Provider configuration. The secret is `********` in every answer; on `PUT`, leave it out or send `********` to keep it, send `""` to remove it. |

**The callback is a GET that changes state** (it signs someone in), because the provider can only redirect the browser to it. It
is protected by the **state cookie** (`pm_oidc`, `__Host-pm_oidc` over TLS; `HttpOnly`, `SameSite=Lax` because it must travel on
that cross-site redirect, ten minutes, single use) holding a random binding to a server-side record of the `state`, `nonce` and
PKCE verifier; the record is removed before the `state` is even compared, so a callback replayed or carried from another
browser finds nothing. The session cookie stays `Strict`, so it is not sent on the redirect back and a link is bound to its
session by reference instead. The server must be reached at its public address (the state cookie is host-only); the start route
redirects there from another allowed name.

**Network.** Discovery, the key set and the token request go out from the server over HTTPS with certificate verification
against the public web roots (never the interception CA; no switch turns it off), through the project's upstream-proxy
settings. `http` is accepted only for a provider on this machine (`localhost`, `127.0.0.1`, `::1`). Each fetch has a 15 s
deadline, reads at most 512 KiB and does not follow redirects; link-local addresses (cloud metadata) are refused. Discovery and
keys are cached for an hour; a token signed with an unknown key id makes the key set be fetched again, at most once every 30
seconds, so rotation works and forged tokens cannot make the server hammer the provider.

## Roles and members

A member has one role on the project. The whole table is `docs/access.md`; the effect of it on every route and tool is
`docs/access-matrix.md` (generated, and a test fails when it drifts).

| | owner | tester | viewer |
| --- | --- | --- | --- |
| Read history, findings, reports, model, coverage | yes | yes | yes, **with secrets replaced by placeholders**, as agents see them |
| Send traffic (replay, fuzz, scan, crawl, workflows, proofs) through the gate | yes | yes | no |
| Write findings, hypotheses, notes, identities, workflows, schedules, checks | yes | yes | no |
| Comment on what they can read (see "Comments") | yes | yes | yes, always for everyone, 20 an hour |
| Decide approvals | any | only what their own tokens (or they) asked; with `approvals.testers_decide_team: true` also other testers' tokens | none |
| ROE, scope, network, listeners, integrations, model keys and settings, trust, updates | yes | no | no |
| Members and roles, other people's tokens | yes | no | no |

- **Agents and tokens.** A token is its own actor with the lower of its ceiling and its owner's current role, and never above
  `tester`: an owner's token cannot approve, change the ROE or manage members. The people-only rules (approve, ROE, rules,
  listeners, keys, workflow triggers, plugins, schedules) hold whatever the role.
- **Deny by default.** An actor the server did not register on a request is a viewer. Every public service method that
  takes an actor asks for its permission first; the API checks the route's permission before the handler and the MCP
  endpoint the tool's.
- **Takes effect on the next request.** The role is read from `server.db` on every request. A demotion or removal ends the
  member's sessions; their tokens follow the new role at once (removal revokes them). A promotion shows at the next
  request, with no new sign-in. An open event stream checks its session or token every two seconds and ends when it no
  longer holds; its topics follow the role (a viewer gets no intercept, approvals, audit, plugin or Collaborator events).
- **Members** (owners; a fresh sign-in for changes): `GET /api/v1/auth/members`, `PUT /api/v1/auth/members/{user_id}` with
  `{"role": "owner|tester|viewer"}`, `DELETE /api/v1/auth/members/{user_id}`; the **Members** panel on Account, Users & invites.
  The last owner cannot be demoted or removed. Invites still make new accounts.
- **A server administrator is not a member (F-36, ADR-0023 section 3).** An administrator who is not an owner of a project may invite into
  it, change or remove its members only when the project has **no active owner** (every owner disabled: the recovery case); otherwise the
  answer is `403 project_has_owner` ("a server administrator can grant access only to a project that has no active owner; ask one of the
  project's owners, or use the server console to set an owner"), and nothing is written. Owners are unaffected, and an invite with no
  project (a bare account) is still the administrator's. An invite an administrator made while a project had no owner is void if the
  project has an owner again when it is redeemed (`invalid_invite`). What stays: the **console** (`proxymind server project set-owner`,
  `reset-owner`, restore and import) is the server-home authority, as for `server.db` and `server.key`, and may set an owner of an ownerless
  project; the setup token holder becomes owner of the served project (so after `reset-owner` the new administrator takes it over).
  Administrators with a shell on the server host have the data anyway (ADR-0022), so this rule is about the web and API surface and the
  audit trail: an administrator cannot quietly put a second account into someone's project.
- **Four eyes.** `approvals: { require_other_person: true }` in the ROE: an owner cannot decide an approval that they or
  their own tokens asked, so a different owner must. `testers_decide_team: true` lets a tester also decide approvals asked by
  other testers' tokens. Both default to false. Approvals record who asked (account, token, role).
- **The audit log** names the account, the session or token and the address of every action made over the API or MCP
  (version 2 records). Work a request starts (scan tasks, fuzzer attacks) runs after the request: its records name the
  account and token, and the session and address last seen for that actor.
- **The web UI** hides what a viewer cannot do (sidebar entries and buttons) and reads its role again when the event stream says it changed (or the tab is shown again), so a
  promotion shows without signing in again; the server is the authority.

## Comments

ADR-0025 step 1. A thread of plain-text comments on an **exchange**, a **finding** or a **passive-scan lead** (the Issues page's leads, named by their `issue_key`), for the
people on the project and the agents they run. It is a better notebook than the single `notes` string, and it is how a viewer asks "is this fixed?" without leaving the product.
The web UI is described in "The shared-work screens" below; the API and the agent tools are what it and agents use.

| | owner | tester | viewer | agent token |
| --- | --- | --- | --- | --- |
| Read the thread | everything | everything | **only comments for everyone**, secrets replaced by placeholders | everything in scope, wrapped as untrusted content |
| Add a comment | internal by default, or for everyone | internal by default, or for everyone | always for everyone, 4 KiB, 20 an hour | always internal, 2 KiB, 30 an hour per token |
| Edit | their own | their own | their own | never |
| Delete | any (a tombstone) | their own | their own | never |
| Purge the text for good | yes (fresh sign-in) | no | no | no |

- **Audience.** `working` (owners, testers and agents) or `all` (viewers too). A comment is internal unless its author shares it; changing the audience is an edit with a revision, and
  narrowing hides the comment from viewers at once. A viewer is never sent an internal comment: not in a list, a count, a history or the event stream.
- **A secret never reaches a viewer or an agent, in two places.** A comment for everyone goes through the project's comment redactor when it is written: if it holds what looks like a token,
  cookie, key or password the request is refused with `422 secret_in_shared_comment` and the **redacted text as a `preview`**; send it again with `"accept_redacted": true` to store the redacted text, or keep it
  internal. The same check runs when an internal comment is shared or a shared one is edited (`POST /comments/check` tells you first and stores nothing). And every comment is redacted again when it is read
  for a viewer (always) or an agent (when the rules of engagement ask), with that reader's own placeholders. Placeholders are never expanded: `{{secret:..}}` in a comment is text. The check is the same
  pattern redactor as everywhere (threat model F-6): it is not a promise, and a secret it does not recognise (a header in the middle of a sentence, say) stays; an owner can purge a comment.
- **Limits.** 8 KiB a comment, 200 live comments per target and 20,000 per project (`422 comment_limit`), at most 100 revisions of one comment; 20 comments and 60 edits an hour per viewer and 30 comments per agent token (`429 comment_rate`; the limits hold for concurrent requests too).
- **Edit, delete, purge.** Only the author edits (a new revision; the author and the owners read the history with `GET /comments/{id}/history`). The author or an owner deletes to a **tombstone**: the text is
  hidden from everyone and the revisions stay for the owners. `DELETE /comments/{id}?purge=true` (an owner, a person, a recent sign-in) blanks the text of every revision and keeps who wrote what and when,
  for the day a real secret was posted. Nobody rewrites another person's words.
- **Mentions.** `@handle` names a member (an owner or tester; a viewer only in a comment for everyone); the handles are in the event and in the comment's `mentions`. An unknown handle is text.
- **Routes** (also under `/projects/{id}/…`): `GET /comments?kind=exchange|finding&id=N` or `?kind=issue&issue_key=…`, `GET /comments/counts?kind=…&ids=…` (at most 500; ids, or issue keys for leads),
  `POST /comments`, `POST /comments/check`, `PATCH /comments/{id}`, `DELETE /comments/{id}[?purge=true]`, `GET /comments/{id}/history`. A viewer token may read and add comments (as an agent: internal, limited)
  and nothing else; a capture token has none of these.
- **Events.** The `comments` topic (`CommentChanged`: id, target, `added | edited | deleted | purged | audience_changed`, author handle and kind, audience, mentioned handles; never the text) goes to owners, testers
  and agents in scope, and to viewers only for comments for everyone.
- **Audit and export.** `comment_added`, `comment_edited`, `comment_audience_changed`, `comment_deleted` and `comment_purged` name the account, session or token and the target, with the **byte length** and
  never the text (not even a hash). An export without secrets replaces every comment's text with a marker and drops the revisions (who wrote what, when and for whom stays, so counts survive); an export with
  secrets keeps it all. Importing a file keeps the comments with the accounts cleared: authors become `alice (imported)`, nobody is notified.
- **Single-user mode** keeps comments as notes on an exchange, finding or lead, for you and your agents (an agent's comment is how it leaves a reasoned note on a finding); there are no viewers, so the audience means nothing.

## Assignment

ADR-0025 step 2. A finding or an Organizer item can be handed to **one person**, with a work state that is separate from a finding's verdict. An exchange is assigned by putting it in the Organizer. Raw
exchanges, scan tasks, fuzzer attacks, workflow runs and scanner leads (promote a lead to a finding first) are not assignable. The web UI is described in "The shared-work screens" below; the API is what it uses.

- **Who.** Owners and testers, people only: they list, assign, reassign, unassign and move the state of any item (a tester may move the state of an item someone else holds). A viewer, an agent, a viewer token,
  a capture token and an anonymous caller can neither read nor change anything about assignments, and there is no MCP tool for it. The roster of a team is not something an agent needs; handing work to an agent is
  a person's act through the normal tools.
- **To whom.** A member of the project whose role is `owner` or `tester` and whose account is active, by handle. A viewer, a token, a stranger and an unknown name all answer the same
  `422 assignee_not_assignable`, so the answer does not say which it was. `GET /assignments/members` lists who can be assigned.
- **State.** `open`, `in_progress`, `review`, `done`; a new assignment starts at `open` and any move between states is allowed. `done` closes nothing: a finding's verdict (`suspected`, `proven`, ...) keeps its own
  rules. Moving the state of an item nobody holds is `422 not_assigned`. Unassigning frees the item and sets it back to `open` (the row stays, without a holder).
- **Routes** (also under `/projects/{id}/…`): `GET /assignments[?kind=finding|organizer&assignee=me|none|<handle>&state=open,in_progress]` ("my work" is `assignee=me&state=open,in_progress`),
  `GET /assignments/members`, and `PUT /assignments/{kind}/{id}` with `{"assignee": "<handle>"}`, `{"unassign": true}` and/or `{"state": "<state>"}`. A request that changes nothing is answered with the item as it is and
  makes no audit record and no event. Two people assigning one item end with one row: the last writer's, and the last `assignment_set` record in the audit chain is that writer's.
- **Leaving the team.** A demotion to `viewer` or a removal releases everything the person held, in one transaction: the holder is cleared, the state goes back to `open`, every item gets one event and one
  `assignment_released` audit record (the owner who made the change is the principal; `system` when nobody did). A disabled account is released as well, and a project that was closed while a member left
  releases their items when it is opened (the host sweeps once against the accounts, and does nothing when the accounts cannot be read). Open work is never stuck with someone who cannot see it.
  An enrolment link (it replaces how an account signs in) goes through the same hook and also releases the person's items.
- **Events.** The `assignments` topic (`AssignmentChanged`: `target_kind`, `target_id`, `assignee` handle or `null`, `state`, `by` handle; never a title or any text) goes to owners and testers who are people, and to
  nobody else: a viewer's or an agent's stream never carries it, and a stream never carries another project's events.
- **Notifications.** The notifier of the integrations page can send `assignment_changed` (the same fields) and `comment_added` (id, target, author handle and kind, audience, mentioned handles; never the text) to
  Slack and webhooks. Both are **off** until an integration lists them; see `docs/integrations.md`.
- **Audit.** `assignment_set` (assigned, reassigned, unassigned: target, handles, state), `assignment_state` (from and to) and `assignment_released` (target, who held it, why) name the account, session or token
  and carry no free text. The history of an item is that chain; there is no second table.
- **Export and import.** An export keeps assignments as they are (a target id, a handle, a state word and times hold no credential). Importing a file keeps the rows but **trusts none of its people**: the holder is
  cleared, the old handle stays only as a label (`alice (imported)`), the state is reset to `open`, and an assignment of an item the file does not have is left out.
- **Single-user mode** has one implicit owner (`human:local`, handle `local`): assigning to that person works (for scripts and tests), `GET /assignments/members` has that one entry, and the UI does not show
  the controls.

## Presence

ADR-0025 step 3. Presence shows who on the team is looking at what right now. It lives in memory only: nothing is stored in the project, exported, imported, audited or backed up, and a restart empties it. The web UI
is described in "The shared-work screens" below; the API is what it uses.

- **Who.** Owners and testers who are people. A viewer neither appears nor sees anyone; an agent, a plugin, a scanner, a viewer token and a capture token never do (`403` on the routes and the topic). In
  single-user mode there is one person and no presence: `GET /presence` is empty and the stream's `hello` says `null`.
- **How a person is present.** While their event stream with the `presence` topic is open (`GET /events?topics=presence`, or `all`). The first event of such a stream is `hello` with `{"presence_id": "pr_…"}`: that id
  belongs to this tab. There is no client timer and no extra request: the stream's own two-second wake keeps the entry alive, closing the stream removes it, and a sweep removes an entry nobody stamped for 30 s.
- **What a tab says.** Only when its view changes, `PUT /presence` with `{"presence_id": "pr_…", "page": "findings", "object": {"kind": "finding", "id": 12}}`. `page` is one of a fixed list (the web UI's pages about the
  team's work: `overview`, `findings`, `history`, `replay`, `organizer`, …; `docs/adr/0025-shared-work.md` has it whole) or `null` while the tab is hidden; `object` is optional and is an `exchange` or a `finding` by id.
  **Never a URL, a query, a search text, a host, a path or a title**: a page outside the list is `422 presence_page`, and any other key in the body is refused (`422`). Two updates a second per tab and thirty a minute
  per person (`429 presence_rate`).
- **What others see.** `GET /presence` answers `{ "enabled", "set", "rows": [ { "user", "name", "views": [ { "page", "object"? } ], "you" } ] }`: **one row per person**, with one view per visible tab (a person with two
  tabs open shows two views, and stays present when one closes). The `presence` topic carries `PresenceChanged { user, name, views }` whenever a person's views change (an empty `views` means they left), at most one
  event per person per 250 ms; a new stream reads `GET /presence` once and then follows the events.
- **Limits.** 200 entries per project (`429 presence_full`) and 8 streams per person (`429 presence_streams`, before the stream starts). A stream that only gets presence through `topics=all` (what the web UI opens) is
  never refused for these: past a limit it works as before and its `hello` says `null`.
- **Opting out.** Presence is **on by default**, and each person can turn it off for themselves: `PUT /auth/preferences` with `{"presence_share": false}` (a signed-in session, not a token; `GET /auth/me` shows the current
  value). They leave presence in every project at once, and a stream they open afterwards still works but its `hello` says `null` and nothing of them is shown or sent. Turning it on again shows them from their next
  stream. Opting out does not hide anyone else from them.
- **The owner's switch.** An owner turns presence off or on for the whole project: `PUT /presence/settings` with `{"enabled": false}` (it is recorded in the project's audit log as `presence_project_set`; updates of a view are
  never audited). Off empties presence at once and new streams get `null`. Until an owner sets it, presence is on once the project has **two or more** owners and testers.

## The shared-work screens

ADR-0025 step 4: comments, assignment and presence in the web UI. All of it is live from the event stream (the `comments`, `assignments` and `presence` topics); nothing polls.

- **Comments** are on the exchange you have open in HTTP history, on an open finding, and on a scanner lead (Issues: "Discuss" on its row). The thread shows who wrote each comment, their role, an "agent" badge for an
  agent's note, whether it is **internal** (owners, testers and agents) or **shared** (viewers too), when it was edited, and a tombstone for a deleted one. Text is plain text: markup, `<img>` and links in a comment
  or in a quote are shown as characters and never run or open. Owners and testers choose the audience per comment (internal by default); a viewer always writes for everyone and sees only shared comments, with
  secrets replaced by placeholders. If a comment for everyone holds what looks like a password, token or key, the screen shows the **redacted text** the server would store and asks: **Store redacted**, **Keep
  internal** (not for a viewer) or **Edit the text**; the box also warns before you send when the text looks that way. The check is pattern based and not a promise: do not paste credentials. You edit your own
  comments (the history lists every revision, to you and to owners), delete your own (owners delete anyone's) and owners can **purge** a comment, which erases the text of every revision for the day a real secret was
  posted (it needs a recent sign-in). `@name` autocompletes from the project's owners and testers, and the person gets a toast. **Quote selection** in History puts the text you selected in the request or
  response, as you see it, into the box. Findings and leads show a comment count.
- **Assignment** (owners and testers; viewers and single-user mode see none of it). A finding and each Organizer row have an assignee picker ("Take it" for yourself) and a work state; the Findings list and the
  Organizer filter by "assigned to me", "unassigned" and, for yours, a state. **My work** on Overview lists what you hold by state, and a badge on Dashboard and Findings counts what is still open for you. When someone
  assigns you an item you get a toast that names them.
- **Presence** (owners and testers; viewers and single-user mode see none of it). The header shows an avatar for each other person who is on the team's work pages now (a "2" when they have two tabs, their pages in the
  tooltip), the exchange or finding you have open says who else is on it, and Findings rows carry their initials. The page is reported when you move, never a URL, a title or what you type, and only for the pages of
  the fixed list; your account, the project list, administration and the assistant are reported as "away" (never by name), and so is a hidden tab. **My account → Presence** switches yourself off (you still see the others);
  **Projects → Members → Presence** is an owner's switch for the whole project. Turning either back on reopens your event stream so you appear; other people's open tabs show you again from their next move.

## The web UI

The same web UI as single-user mode, with a few screens in front of it. When it loads it asks `GET /api/v1/auth/state`; in
single-user mode that does not answer 200 and nothing changes (no extra screen, no extra navigation entry).

- **Setup** (`/#setup=<token>`): choose username, display name and password, then add an authenticator (QR code, or
  type the secret, then a code), then save the ten recovery codes, which are shown once with copy and download. The
  token is taken out of the address bar as soon as it is read. Without the token the page says the link is printed on
  the server console (and lets you paste it); where setup is not served (no TLS and not the server's own machine) it says so.
- **Sign-in:** "Sign in with <provider>" buttons when providers are configured (a refusal comes back as a sentence on the sign-in
  screen, never as text from the provider), "Sign in with a passkey" (usernameless), or username and password, then the code from the authenticator app, or "Use a recovery code". An account without
  an authenticator goes through the enrolment first. A wrong password, unknown user and wrong code all show the same
  text; a throttled attempt shows the server's message with the wait.
- **Invite** (`/#invite=<token>`): choose username and display name, then a passkey (recommended) or a password (then the same
  enrolment and recovery codes), or join with a provider's "Sign in with …" button (not for an owner invite).
- **Enrolment link** (`/#enrol=<token>`): says whose account it recovers and that it replaces how they sign in; then a new passkey or
  a new password. The token is taken out of the address bar.
- **Add a passkey to continue:** what an account without a passkey sees after signing in while passkeys are required.
- **Session lost:** when the server answers 401 (session expired, signed out elsewhere, password changed) the app is
  replaced by the sign-in with "Your session ended", and after signing in you are back on the page you were on.
- **Fresh sign-in:** actions that need one (invites, users, password, authenticator, recovery codes) open a "Confirm it's
  you" dialog (password, then code); the action is then repeated once. Cancelling leaves it undone.
- **No projects:** a signed-in account that is a member of no project (or whose projects are all archived or suspended) gets a screen that says
  so and how to get one: a server administrator creates a project and names its first owner, and a project owner adds people or sends an invite.
  Administrators and owners get the Projects page on that screen (to create a project, or unarchive one); everyone gets a sign-out button.
- **The project switcher** (the header, server mode only): a list of the projects you are a member of (`GET /projects`, so only memberships;
  a project that cannot be opened is shown with its state and cannot be picked). Choosing one starts the app again on it: the old
  project's event stream is closed, the new one opens, and no page, cache or draft of the old project stays. **The selected project is in the
  address as `?project=<id>`** (for example `https://pm.example.com/?project=ID#/history`), so a link, a reload and the back button keep
  it, and the app's own `#/page` links keep it too. With no `?project=` the server's default project is meant and the UI uses the unprefixed
  routes, so every address that worked before still works; if the default project is not one of yours, the first project you may open is
  picked and written to the address. A `?project=` that is not one of yours (or does not exist: the same words, as the API's uniform 404) shows
  "Project not found" with the projects you can open. The app talks to `/api/v1/projects/{id}/<route>` for the selected project; sign-in and
  account routes, the project list and the administrator's views have no project and are never prefixed. **Your role is per project**: the
  sidebar, the viewer's read-only controls and the Account page follow your role in the selected project (read from the project list,
  and again whenever the server says the role changed). Single-user mode has no switcher and still uses the unprefixed routes.
- **Account** (navigation entry "Account", server mode only): who you are (user, actor, role, project), your sessions
  (this one is marked; sign one out, or sign out everywhere else), passkeys (add, rename, remove), linked identity-provider accounts (link, unlink), change password, set up a new authenticator or turn it
  off (some accounts must keep one), new recovery codes, sign out.
- **Projects** (Account group): your projects with state, role, size and quota, each with **Open**; for an owner **Members…** (the project's members,
  roles and recovery links, and invites to it: shown for any project you own, not only the selected one), Rename, Export…, Seal…, Archive, Delete; for a server
  administrator creating a project, importing a project file, every project's metadata, Suspend and Quota; and, for the selected project, the capture
  section (the setting and who has uploaded).
- **Users & invites** (server administrators and project owners): "Passkeys on this server" (the require rule; administrators), "Identity providers"
  (add, edit, test, delete; the secret shown masked; the redirect URI to register; administrators), members
  with roles and a recovery link (owners), users with disable, enable, reset second factor and a recovery link (administrators);
  invites with role and expiry, the link shown once with a copy button, the list and revoke.

Nothing secret is written to browser storage or the console. `next` is followed only if it is a path on this origin.
`POST /auth/login/enrol` and `POST /auth/totp/begin` also return `qr_svg`, the authenticator URI as an SVG QR code (the UI
has no QR library).

## The auth endpoints (for the UI and scripts)

All under `/api/v1/auth`, JSON, described with their request and response types in `docs/api/openapi.json`. Every
state-changing call needs the CSRF headers above. Errors are `{"error": "<text>", "code": "<machine code>"}`.

| Endpoint | Session | What it does |
| --- | --- | --- |
| `GET /state` | no | `{server_mode, setup_required, setup_allowed, passkey_supported, passkey_rp_id, passkey_note, passkey_required, passkey_count?, oidc_providers}` (`passkey_count` only with a live session cookie; `oidc_providers` is `[{id, name}]` of the enabled providers) |
| `POST /setup` `{setup_token, username, display_name?, password, next?}` | no | First owner; answers like `login` (`enrolment_required`). |
| `POST /login` `{username, password, next?}` | no | `{step, pending?, expires_at?, user?, recovery_codes?, next}` with `step` = `authenticated` (cookie set), `second_factor_required` or `enrolment_required`. |
| `POST /login/second-factor` `{pending, code, next?}` | no | TOTP code or recovery code (`ABCD-EFGH-IJKL-MNOP`); `authenticated` and the cookie. |
| `POST /login/enrol` `{pending}` | no | `{secret_base32, otpauth_uri, qr_svg}`, once. |
| `POST /login/enrol/confirm` `{pending, code, next?}` | no | Confirms, sets the cookie, returns `recovery_codes` once. |
| `POST /invite/accept` `{invite, username, display_name?, password, next?}` | no | Creates the account, continues like `login`. |
| `GET /me` | yes | `{user, actor, project_id, role, session, fresh, passkey_count, passkey_enrolment_required}` |
| `POST /logout` | yes | Ends this session. |
| `GET /sessions`, `DELETE /sessions/{reference}`, `POST /sessions/revoke-all` `{keep_current?}` | yes | List, end one, "sign out everywhere". |
| `POST /password` `{current, new_password}` | fresh | Ends other sessions, renews this one. |
| `POST /totp/begin`, `POST /totp/confirm` `{code}`, `POST /totp/disable`, `POST /recovery-codes` | fresh | Authenticator and recovery codes. |
| `GET /users`, `POST /users/{id}/disable`, `/enable`, `/reset-second-factor` | admin (+fresh) | Account administration. |
| `GET /invites`, `POST /invites` `{role, ttl_hours?}`, `DELETE /invites/{id}` | admin or project owner (+fresh) | Invites; the token is returned once, with `url` = `<origin>/#invite=<token>`. |
| `POST /passkey/login/options` `{username?}`, `POST /passkey/login` `{response, next?}` | no | Sign in with a passkey (options, then the assertion); sets the cookie. |
| `POST /setup/passkey/options` `{setup_token, username, display_name?}`, `POST /setup/passkey` `{name?, response, next?}` | no | First owner with a passkey (no password); signs in. |
| `POST /invite/passkey/options` `{invite, username, display_name?}`, `POST /invite/passkey` `{name?, response, next?}` | no | Accept an invite with a passkey; signs in. |
| `POST /enrol-link/info` `{token}`, `POST /enrol-link/passkey/options` `{token}`, `POST /enrol-link/passkey` `{name?, response, next?}`, `POST /enrol-link/password` `{token, new_password, next?}` | no | Redeem a one-time enrolment link: whom it is for, a new passkey (signs in) or a new password (`enrolment_required`). |
| `GET /passkeys`; `POST /passkeys/options`, `POST /passkeys` `{name?, response}`; `PUT /passkeys/{id}` `{name}`; `DELETE /passkeys/{id}` | yes (adding and removing: fresh) | List (no key material), add, rename and remove the signed-in account's passkeys. Adding and removing give the session a new id; removing ends the other sessions. |
| `PUT /settings/passkey-required` `{required}` | admin (+fresh) | Require a passkey of every account, or stop. |
| `POST /users/{id}/enrolment-link` | admin or project owner (+fresh) | A one-time recovery link (an hour); ends the person's sessions and revokes their tokens. The token is returned once, with `url` = `<origin>/#enrol=<token>`. |

The provider routes are in "Signing in with an identity provider (OIDC)" above.

`next` is a path on this server: it must start with exactly one `/`, hold only visible ASCII and no backslash, else the answer
says `/`.

In single-user mode these endpoints answer 404, except `GET /state`, which answers `{"server_mode": false, …}` so the UI
knows which mode it is in.

## Projects in the URL

The project is part of the address (ADR-0023). A project's id is the `project_id` setting inside the project file (24 hex
digits; `GET /api/v1/projects` lists the projects you belong to with their ids, role and name, and never opens one), and every
project route has a canonical form `/api/v1/projects/{project_id}/<route>`:

```bash
curl -H "Authorization: Bearer $PROXYMIND_TOKEN" https://pm.example.com/api/v1/projects                   # [{"id": "…", "role": "tester", …}]
curl -H "Authorization: Bearer $PROXYMIND_TOKEN" https://pm.example.com/api/v1/projects/ID/exchanges
```

- **The same operations.** `/api/v1/projects/{project_id}/exchanges` and `/api/v1/exchanges` are one route table (`docs/api/openapi.json`
  lists each project operation under the canonical path, and the unprefixed path marked `deprecated`). The id is the project's
  own (see "Several projects" below).
- **The legacy paths keep working** and answer exactly as before: a session means the server's project, a token means its own,
  and a signed-in person who is not a member still gets `403 not_a_member`. Every answer to a legacy project path now carries
  `Deprecation: true` and `Link: </api/v1/projects/ID/<route>>; rel="successor-version"`; they are removed only by a later
  major version. The web UI uses the prefixed form for the selected project (see "The web UI") and the legacy form only when none is named. Account and sign-in routes (`/api/v1/auth/...`) and the
  project list have no prefixed form. In single-user mode (`proxymind ui`, the desktop app) the prefixed paths work too, with the
  project's own id and no deprecation headers.
- **One answer for a project you cannot address.** A malformed id, an id that names nothing, a project this server does not
  serve, and a project you are not a member of all answer the same `404 {"code": "project_not_found"}`: same body, same headers,
  decided before anything is opened, so the answer does not say which it was. An unauthenticated request is `401` first.
- **A token belongs to one project.** At another project's path it gets that same 404; a token made for a project this server
  does not have in its catalogue is simply not valid here (`401`, as for a token that never existed).
- **Members, tokens, MCP and events** are project routes: `/api/v1/projects/{project_id}/auth/members` (the member routes keep their
  `/auth/` name), `/tokens`, `/mcp` and `/events` (an event stream carries only its project's events and re-checks your
  membership of *that* project every two seconds).

## Several projects

One server process serves many projects (ADR-0023 step 3). Each project is its own file with its own rules of engagement,
members, tokens, findings, audit chain and background work; what separates them is authorization, separate files and
separate `Service` state, and `crates/pm-api/tests/isolation.rs` proves it (see below). A server for people who must not trust
each other at all runs one server each: this is not an operating-system boundary.

**The catalogue.** `server.db` has a `projects` table (id, name, state, where the file is, the cached size, exchange count and
last activity, whether the project is resident) and a `project_trust` table (F-2's trust records, which on a server live here
and not in `project-trust.json`). Listing a person's projects (`GET /api/v1/projects`: the projects they are a member of, with
role, name, state and the cached numbers) is a join over their memberships and never opens a project. A server administrator
who is a member of nothing sees none by themselves.

**Layout** under the server home (directories 0700, files 0600):

```
server.db  server.key  audit-checkpoint-key.pk8  server-tls.*
projects/<project_id>/project.pmproj   (+ -wal, -shm)       a managed project's file
projects/<project_id>/home/            what single-user mode keeps in ~/.proxymind, for this project: integration secrets and
                                       trust, model keys, the evidence signing key, skills (and the proxy's CA, when `--proxy`
                                       is on for the default project)
```

A registered project (`--project FILE`) stays where it is (`path_kind external`); its `home/` is still under the server home.
A hosted `Service` reads and writes nothing in the install's home folder (`~/.proxymind`): a test runs a server with `HOME`
pointing at an empty folder and finds it empty afterwards. If a server that served one project before kept model keys or
integration secrets there, they are **not** carried over (a project owner would otherwise be handed keys of the machine's
user): enter them again in the project.

**Starting.** `proxymind serve --accounts` with no `--project` starts with an empty catalogue (only the server-scoped routes
work until a project exists; the first owner of the server is a server administrator and a member of nothing). With
`--project FILE` the file is registered **in place, under the id it already has, as the default project** (when there is none),
and opened at once so a broken file stops the start. Memberships, tokens and trust filed under that id carry over, and the
trust record the old single-project server kept in `<home>/project-trust.json` is copied into the table once. Restarting with
the same flag registers nothing new.

**The console** (write access to the server home is the authority, as for `reset-owner`):

```bash
proxymind server project create --name "Acme web test" --owner alice --roe roe.yaml   # alice must have an account
proxymind server project list [--json]                                              # id, name, state, size, owners; * marks the default
```

Creation makes `projects/<id>/project.pmproj` with the rules of engagement (required: a project with none could not open),
the catalogue row, `alice`'s membership as owner and a trust record `created` (the server made the file, F-2); the first project
made is the default project. A running server finds the project at once. Creating, archiving, deleting, quotas and backups
are in "Project lifecycle" below.

**The default project** (`default_project` in `server.db`) is what the legacy `/api/v1/<route>` form means for a signed-in
person; a token's legacy path is its own project. With no default project the legacy form is `404 no_default_project`. It is
also where a first server owner, and accounts an identity provider creates, get their first membership. An invite names its
project (`project_id` in the body of `POST /auth/invites`, the default when omitted); only a server administrator or an owner of
that project may make it; an administrator who is not an owner only when the project has no active owner (see "Roles and members").

**Opening and closing** (the project host, `crates/pm-api/src/host.rs`):

- A project is opened on first use, after the caller's membership was checked: someone who may not use a project never causes
  it to open, and cannot tell whether it exists.
- At most `max_open_projects` (default 16) are open. At the cap, the least recently used project that nothing needs closes; if
  every one is needed the request gets `503 busy` with `Retry-After`. A project nothing has needed for `idle_close` (default 15
  minutes) closes by itself (final audit checkpoint, the write-ahead log folded into the file, every thread stopped).
- **What keeps a project open:** an open request or event stream; a running scan task, attack, AI scan, workflow run or
  integration delivery; and **residency**: an enabled scan schedule, workflow trigger or integration that would run (work that
  safe mode holds back does not count). Resident projects are never idle-closed and are opened when the server starts (the
  catalogue remembers which they are), so `max_open_projects` is also a limit on how many such projects a server can hold. With
  `--proxy` the default project is kept open for the proxy.
- Limits are `server_settings` (`project_limits`, JSON) with defaults, and `serve --max-open-projects N` and
  `--idle-close-minutes N` override them: `max_open_projects` 16, `idle_close_secs` 900, `max_inflight_requests` 64 (a project
  at its limit answers `503 busy`), `max_event_streams` 16 (the next stream is `429 too_many_streams`).
- **A heavy search in one project does not stall another.** Searches and the site map run on the blocking pool, so one project's
  search holds a blocking thread and never an async worker another project needs. The bound that is tested
  (`crates/pm-api/tests/host.rs`): while project A runs a regular-expression search over 12,000 exchanges (about 1.5 s in a debug
  build), simple requests to project B keep being answered with a 95th percentile under 200 ms (measured: about 3 ms).
- Each project's **audit chain** is keyed with its own key, derived from the server key and the project id (HKDF), so records
  copied into another project's chain do not verify there. A registered project that already had a chain keyed with the old
  server-wide key keeps that key (`audit_key = server` in the catalogue) until the segment mechanism of a later step.
- The egress floor (F-23) and the hosted-mode refusals apply to every project, as they were opened.

**Isolation, as tested** (`crates/pm-api/tests/isolation.rs`): two projects with canary data (a finding title, an exchange host,
a note, a model snapshot, an audit entry), alice (owner of A, viewer of B), bob (owner of B), carol (a member of nothing), an agent
token for each project and an anonymous caller. Every operation of the contract table and every MCP tool is driven as each caller
against A, B and a project that does not exist (5,490 answers), and each answer must be the one `docs/access-matrix.md` gives that
role, or the one `404 project_not_found` for anyone who is not a member (byte for byte the same everywhere), or `401`. No allowed
answer contains the other project's canaries, a stream on one project never carries an event of the other while both are written
to, and one account with two roles gets each on its own project when its requests interleave.

## Project lifecycle, quotas, backups and restore

ADR-0023 step 4. **Create** (a server administrator: the web UI's Projects page, `POST /api/v1/projects`, or `proxymind server project create`;
the rules of engagement are required and the administrator names the first owner), **list** (`GET /projects`: only your memberships; an
administrator also has `GET /admin/projects`: names, states, sizes, quotas and owners, never content), **rename, archive, unarchive and
delete** (the project's owner, a person, with a fresh sign-in; delete needs the project's name typed and answers `202`), and **suspend**
(an administrator, for incidents). Archived and suspended projects stay listed with their state, are never opened (no schedules, tokens and
requests get the uniform 404) and an archive stops running scans and attacks.

**Delete** closes the project, takes a last backup, writes the deletion record to the server's security log (project id, who, name, size,
the chain's **last head** and record count), removes its memberships, tokens, invites and trust, and moves its directory to `trash/` for
`trash_days` (7). A stop in the middle is finished at the next start. At expiry the trash **and every backup of the project** are removed
together. Not a secure wipe: use full-disk encryption.

**Quotas.** Each project has a size limit (`max_bytes`, default 10 GiB; an administrator changes it). At 90% the project gets an event, a
security-log entry and a chain record; at the limit recording and writes stop (`507` with code `storage_quota`; the proxy recorder drops
and counts) while reads and deletes keep working. Below the **free-disk watermark** (5 GiB, `free_disk_watermark`; read with `df`) no
project grows and no project is created.

**Backups** are consistent copies (`VACUUM INTO`) in `backups/<id>/`, taken daily for a project that changed, before a migration of its file
and before delete; the newest 7 are kept. They are as sensitive as the projects, never served by the API, and **restored only at the
console**. `proxymind server backup`-style copying of `server.db` is yours to schedule; `server.key` is stored separately.

Console (a running server takes a change of state within a minute):

```bash
proxymind server project archive|unarchive|suspend|unsuspend ID [--reason TEXT]
proxymind server project backup ID        # now;  backups ID  lists them
proxymind server project restore ID [--backup NAME]      # project must be suspended or archived; the replaced file is kept
proxymind server project delete ID --yes                  # to the trash
proxymind server project restore ID --trash --owner USER  # out of the trash, in safe mode until an owner confirms its settings
proxymind server project purge ID --yes   # trash and backups now
proxymind server project quota ID BYTES
proxymind server project set-owner ID USER                # a project with no active owner
proxymind server project limits [--backup-keep N --trash-days N --free-disk-watermark BYTES --max-running-scans N ...]
```

**Server limits** (setting `project_limits`, shown and changed by `limits`, applied at the next start): `max_running_scans` 4 per project,
`max_running_scans_total` 8, `max_outbound_connections` 256 (one slot per open connection, shared by all projects), `backup_keep`,
`backup_interval_secs`, `trash_days`, `free_disk_watermark`, `max_projects`, `default_max_bytes`.

**Scheduled work and membership.** A schedule or workflow trigger runs as the person who vouched for the project; at fire time that person
must still be an active member with at least the tester role, or the run is skipped with a note on the schedule and a `project` event.

## Export, sealed export and seal at rest

ADR-0023 step 5. A project's **owner** (a person, never a token; a tester gets HAR, cURL, the evidence pack and the regression zip, a viewer gets
redacted reports) can take the whole project file. The Projects page has **Export…**, **Seal…** and **Unseal**; the routes are
`POST /projects/{id}/project/export`, `.../seal` and `.../unseal`.

**Export** is a consistent copy of the project file (`VACUUM INTO`, taken while the project is in use) that opens as a project anywhere. By default
it is **scrubbed**: identity cookie and header values are blank, login recipes and health checks have their requests and header values hidden,
session macros and rules lose their request text and values, upstream proxy passwords are blank, and workflow request templates are hidden as an
agent sees them. **Recorded traffic is not changed**: a cookie in a captured request is in the file either way (ADR-0002 forbids rewriting evidence),
so treat every export as sensitive. Accounts, tokens, model keys and integration secrets are not in a project file at all. Free-form and derived state
that can hold a credential or a request is also removed (F-34): every `ui:*` setting (Replay drafts and the other saved state of the web UI) is deleted,
approvals lose their parameters, hash and summary (who asked, what, when and how it ended stay, and one still pending or granted is marked denied), workflow
runs lose the values of their variables, and callback tokens are blanked (notes, titles and the callbacks that arrived stay: those are recorded traffic).
The **audit chain is kept whole** and still verifies; it is designed to hold no credential (rules and session values are hidden before they are written, a
test drives the actions that take a secret and reads the chain), but records written by a release before F-32 keep what they hold.

**With credentials** (`secrets: true`) needs a **second sign-in**: the first request is only recorded (`403 second_sign_in_required`); sign in again, and
repeat it within fifteen minutes while that new sign-in is no older than five. It is then used up. The web UI does this for you (it opens the sign-in
dialog and repeats the request). Without the flag the ordinary rule applies: a sign-in within the last ten minutes.

**Sealed export**: give a `passphrase` (12 characters or more) and the download is a `.pmlock` (Argon2id and ChaCha20-Poly1305, as `proxymind project
lock`); `proxymind project unlock FILE.pmlock` opens it. The passphrase is sent in the request body, so use TLS (the server insists on it off
loopback); it is held only while the key is derived and is in no log, audit record or error. Lose it and the file cannot be opened.

**The checkpoint.** Each export is recorded in the project's audit log (`project_exported`, or `project_exported_with_secrets`) and in the server's
security log, a signed checkpoint of the chain is taken, and then the file is copied: the file carries its chain up to the export and the checkpoint.
The response also carries the checkpoint in the `X-ProxyMind-Checkpoint` header (base64 of its JSON; the UI saves it as `NAME.checkpoint.json`
beside the file) and the file's SHA-256 in `X-ProxyMind-Export-SHA256`. **Keep the checkpoint where the people who can write the file cannot**; the
receiver checks the log up to that point with `proxymind audit verify --checkpoint FILE`.

**Seal at rest** (`seal`, then `unseal`): the project is archived, its file is replaced by `projects/<id>/project.pmlock` made with your passphrase
(and opened again to prove it decrypts), and the plaintext and **every backup of the project** are removed, because backups are plaintext copies. The
state is `sealed`: nothing opens it, no schedule runs, and the server never holds the key, so a restart changes nothing. **Unseal** needs the
passphrase again, decrypts and checks the file (it opens, passes `quick_check`, and is this project's), and leaves the project `archived`; unarchive
it to use it. Five wrong passphrases in fifteen minutes stop further tries. A sealed project cannot be deleted until it is unsealed. This protects a
stolen disk or backup, not a running server (transparent encryption is a Phase 4 item), and the project's `home/` (model keys, integration secrets,
the evidence key) is not sealed. If sealing fails (the disk is full, say) the project is left archived with its plaintext file as it was. A server that stops half way through is settled at its next start from the files alone.

An export, seal or unseal takes one at a time per project (`409`), needs room on the disk above the free-space watermark (`507 disk_low`), and
makes its temporary file under `exports/` in the server home (0700), removed when the download ends and swept at start. A server administrator
cannot export a project (they are not a member); the owner can.

## Importing a project file

ADR-0023 step 6. A **server administrator** (a person, with a sign-in within the last ten minutes) can bring a project file from elsewhere onto the
server: the Projects page has **Import a project file**, the route is `POST /projects/import?name=NAME&owner=USERNAME`, and at the console it is
`proxymind server project import FILE --name NAME --owner USERNAME`. The body is the file (a `.pmproj`, or a sealed `.pmlock` with its passphrase in
the `X-ProxyMind-Passphrase` header; the console asks for it). ProxyMind never logs that header, but a reverse proxy in front of
the server may log request headers: turn that off for this route, or import sealed files at the console. The file is streamed to disk, never held in memory, and may be as large as
`max_import_bytes` (2 GiB; `proxymind server project limits --max-import-bytes N`). The first owner is the account you name (you, when you name nobody).
An administrator is not a member of what they import unless they name themselves.

**The file is never opened as a project.** It is a hostile input until it has been rebuilt: the server reads it read-only in quarantine, refuses it
unless its schema is exactly the one this release makes (an extra table, trigger, view, index or virtual table, a changed definition, a newer
version, a page count that lies, a damaged page, a value of the wrong type or length, a blob that does not match its hash or decompresses beyond the
limits), and writes a **new project file** from what it holds. Recorded traffic comes through byte for byte. Then:

| What the file had | What the new project has |
| --- | --- |
| its `project_id` | a new id; the original is only recorded (`imported_from`) |
| proxy listeners, collaborator addresses, update-check settings, settings this release does not know | not copied (the answer lists them) |
| scan schedules | copied, switched off |
| workflow triggers, integrations | copied, switched off |
| the assistant's address and the name of the environment variable that holds its key | reset: an owner sets them for this server |
| identities and schedules' `created_by`, an identity's status | the importer, `unknown` |
| approvals that were pending or approved | denied, without their requester |
| running AI scans | marked failed |
| scan tasks, workflow runs, collaborator payloads and probes, the full-text index | left out (live state; the index is rebuilt) |
| its audit log and the checkpoints it carried | kept whole as a read-only **imported segment**; the project's own chain starts with a keyed `project_imported` record that names the segment's head and count |

The project has **no trust record**, so it opens in **safe mode** (threat model F-2): its rules of engagement, network and rewrite rules, schedules and
triggers are held back until an owner reads them and confirms. `GET /audit/verify` checks each imported segment (chain, checkpoints, count, head) and that
the project's keyed chain names it. The segment was written under another server's key, so it is **consistent, not authenticated**: pin the signer of its
checkpoint (`proxymind audit verify --checkpoint-key`) if you need to know who wrote it. A file that does not pass is refused with `422 import_rejected` and the reason;
nothing is left behind (no row, no directory, nothing in `incoming/`). One import runs at a time. A stop in the middle (a crash, a power cut) is cleaned up
at the next start: the project is `importing` from before its file is written, nobody can reach it, and the next start removes it.

## Capture: testers' machines upload their traffic

The server stores and analyses; the tester's machine intercepts. Each tester runs `proxymind ui`, `proxy` or the desktop app as usual (their own CA, rules, intercept queue
and hooks stay local) and their **local project replicates to the server project** (ADR-0023 section 5). The server never sits in the interception path and never holds
a CA.

1. **A project owner makes a capture token** for the tester: Account, Tokens, kind `capture` (or `proxymind token create --kind capture --name laptop --server-home DIR
   --user NAME --project-id ID` on the server host). It acts as `capture:<name>`, belongs to its owner (a demotion narrows it, a removal or revocation ends it, a viewer's
   token stores nothing) and has one permission, `TrafficCapture`: it can call `POST /capture` and `GET /capture/cursor` of its project and nothing else. A stolen laptop
   token can add noise within its rate limit and the quota, not read.
2. **The tester sets it up once**: `proxymind capture set --server https://pm.example.com --project PROJECT_ID --token-env CAPTURE_TOKEN [--pin sha256:...]
   [--all-traffic]` (the project id is on the Projects page). The server is asked first; the setup goes to `<home>/capture.json` (0600), the token is in no output.
3. **New rows go up on their own** while `ui`, `proxy` or the desktop app run: the sync reads `exchanges.id > cursor` (and WebSocket messages and ended streams) of
   the local project, waits a moment after the last new row, sends batches of about 30 MiB and, after an error, waits 2 s, 4 s ... up to 5 minutes. Cursors are local
   settings, moved only when the server answered, so a killed upload or an hour offline just resumes. `proxymind capture push` sends now, `capture status` shows what
   waits, the last answer and error and the server's own cursor, `capture off` pauses, `capture clear` forgets. The Setup page shows the same.
4. **What the server stores.** The bytes exactly as recorded. Method, path, host, port and status come from the bytes (a request that does not parse is stored with an
   error note); a mismatch with the client's claim is ignored and counted (`corrected`). `source` is `capture`, the actor the token's, the address the uploader's; the
   client's time is kept inside a window (90 days back, 5 minutes ahead). A port is the `Host` header's, else the scheme's default; the host of a stream, and of a
   request with no `Host` header, is the uploader's claim. Rows are leads: a finding still needs a proof the gate made.
5. **Scope.** The client leaves out what its own rules call out of scope (`--all-traffic` turns that off); the server drops, and counts, what the **project's** rules call
   out of scope while `capture_in_scope_only` is on (the default; owners change it on the Setup page or with `PUT /capture`). The egress floor does not apply: nothing
   is sent.
6. **Limits** (`proxymind server project limits`): `max_capture_record` 64 MiB (a larger record is refused whole and reported, never cut), `max_capture_batch` 32 MiB
   (a request holds several records only up to it), `capture_records_per_min` 60,000 and `capture_bytes_per_min` 1 GiB per token (`429` with `Retry-After`; what came before
   stays), and the project's quota (`507`, as everywhere). Uploads go under an **instance id** that is the local project's own id plus the machine's (F-35): `<project instance>_<machine id>`, where the
   machine id is 16 random hex digits made once in `<home>/capture-machine` (0600, beside `capture.json`; it survives `capture clear` and a new token and is
   never inside a project file). Two copies of one project file on different machines, or with different homes, are therefore two origins and both upload in
   full under one token. Upgrading is automatic: the first upload of a machine-qualified instance that has no history on the server takes over the origins
   and counters of the plain project instance (the first machine to upload after the upgrade claims the old history, so an upload that was under way resumes
   and nothing already stored is stored again); a copy on another machine finds nothing left to claim and starts clean. Rows a second copy lost before the
   upgrade (they were taken for duplicates) are not recovered. A process with no home folder (an embedded service) has no machine to name and keeps using the plain
   project instance.

The wire format is in `pm-service/src/capture_frame.rs`; `GET /capture` shows owners and testers who uploaded and what happened to their rows.

## Tokens, login and the MCP bridge

Agents, CI jobs and plugins use **`pm3_` tokens**, one credential per actor, owned by a person. A token is
`pm3_<kind>_<64 hex digits>` with kind `agent`, `ci` or `plugin`; the `pm3_` prefix lets secret scanners find a leak. It is
shown once when it is made; the server stores only an HMAC-SHA256 of it under a key derived from `server.key`. A token carries:

- its **owner** (an account) and the project; it works only while the owner is an active member, so disabling, removing or
  (for what it may do) demoting the owner takes effect at its next request;
- an **actor**: requests with it are `agent:<name>`, `ci:<name>` or `plugin:<name>`, never anything the client sends. A name
  is unique among live tokens of its kind;
- a **role ceiling**, `tester` (default) or `viewer`, never `owner`: the token acts with the lower of this and its owner's
  current role. Enforced now: a *viewer* (either way) may only read on the REST API (`403 read_only_token`), may list tools
  but not call them over MCP, and is held to tier `passive`, which sends nothing. The finer role rules come with step 6;
- an optional **tier cap** (`read`, `passive`, `active_safe`, `active_intrusive`): the policy gate refuses anything above it,
  before scope and the rules, also for approved actions; the rules of engagement can only narrow it further;
- an **expiry** (default 30 days, 1 hour to 365 days in the UI and API, 1 minute to 365 days on the command line), a last-use
  time and use count (written at most once a minute) and revocation.

**Making tokens.** In the web UI: Account → API tokens (create with kind, name, role, highest tier and expiry; the value is
shown once with a copy button; the list shows last use and a Revoke button). Owners can list everyone's (`Everyone's
tokens`) and make a token for another member (`For user`), which asks for a fresh sign-in; one's own need none. Through the
API: `POST /api/v1/tokens` `{kind, name, role?, tier_cap?, expires_days?, for_user?}` answers with the token once;
`GET /api/v1/tokens[?all=true]`; `DELETE /api/v1/tokens/{id}`. A token **cannot** create, list or revoke tokens, or use the
`/auth` endpoints; a viewer cannot manage tokens. On the server host, with write access to the server home:

```bash
proxymind token create --server-home ~/.proxymind/server --user alice --kind agent --name claude \
    --role tester --tier-cap active_safe --expires 30d        # prints the token, once, on stdout
proxymind token list   --server-home ~/.proxymind/server --user alice     # --all for everyone's
proxymind token revoke --server-home ~/.proxymind/server t_0123456789abcdef
```

(The security log records `local_console` as the actor of those.) Away from the host, use the UI or the API. A token belongs
to exactly one project (the one it was made in).

**Using a token.** `Authorization: Bearer pm3_…`, and nowhere else (not a query string, not a cookie):

```bash
curl -H "Authorization: Bearer $PROXYMIND_TOKEN" https://pm.example.com/api/v1/status      # {"you_are": "agent:claude", …}
curl -H "Authorization: Bearer $PROXYMIND_TOKEN" https://pm.example.com/api/v1/projects/ID/status    # the same, addressed
```

`proxymind login` checks a server and saves what is needed to use it:

```bash
proxymind login https://pm.example.com --token-env PROXYMIND_TOKEN             # certificate from a public CA
proxymind login https://10.0.0.5:7777 --pin sha256:…                           # self-signed: the pin the server printed
```

It asks for the token without echo (or reads `--token-env VAR`, or one line of stdin when there is no terminal) and writes
`<home>/servers.json` (mode 0600) with the address, the pin and the token only after `GET /api/v1/status` has answered for
that token over a verified connection. Without `--pin` the certificate must verify against the public roots built into
ProxyMind (a private CA needs `--pin`); with it the server's public key must hash to the pin, whatever its name or dates say.
A wrong pin fails with both pins named, is never retried with weaker checks and saves nothing. Run again without `--pin` it
keeps using the saved pin; `proxymind logout URL` forgets a server. `http://` works for loopback addresses only.

`servers.json` is keyed by (server, project): `proxymind login URL --project ID` saves the token for that project (the server
is asked which projects the token reaches and the login fails, saving nothing, when `ID` is not one of them); without
`--project` the token's own project is looked up and saved with it. Several projects on one server are several entries, each
with its own token. A lookup by address alone (`proxymind mcp --server URL`, `proxymind logout URL`) with several entries asks
for `--project ID` rather than guessing (`logout` without it forgets them all). Entries saved before projects were addressable
(no id) keep working: the token carries the project. `--project` is ProxyMind's global option, which for local commands names the
project *file*; with `login`, `logout` and `mcp --server` it is the project's id on the server (24 hex digits), and a file path
given there (as in `proxymind -p file.pmproj mcp --server URL`, which always worked) is ignored, since these commands read no
project file; anything else that is not an id is an error.

**MCP for agents.** `POST /api/v1/projects/{project_id}/mcp` (`POST /api/v1/mcp` is the legacy address of the same endpoint:
the token's own project) takes one JSON-RPC message (or a batch) and runs the same tools as `proxymind mcp`
under the token's actor, through the same service and gate: scope, tiers, approvals, redaction and untrusted-content tagging
are unchanged, and an agent's pending approvals are decided by people in the UI or `proxymind approvals`. The bridge makes it a
stdio server for any MCP client:

```bash
proxymind mcp --server https://pm.example.com                      # uses the pin and token `proxymind login` saved
proxymind mcp --server https://pm.example.com --token-env PROXYMIND_TOKEN
proxymind mcp --server https://pm.example.com --project ID         # which project, when several are saved
claude mcp add proxymind -- proxymind mcp --server https://pm.example.com --project ID
```

There is one endpoint per project and no project argument on a tool: an agent is bound to one project by its credential, and
the tools cannot name another one (a model, including one steered by text from a target, never chooses the project).
`--project` must be the token's own project; the bridge exits with a message naming the project the token does belong to when
it is not, and posts to `/api/v1/projects/ID/mcp`. Against a server older than project addressing the bridge uses the legacy
address, and `--project` is an error there.

It checks the server and the token first and exits with the reason on a bad certificate, a wrong pin or a refused token; later
a revoked token turns each call into a JSON-RPC error, and a certificate or pin failure ends the bridge. The actor is the
token's: `--actor` means nothing here.

## Limits to know

- A viewer's token reads on REST (GET only) and calls the read tools of the MCP endpoint; everything else is refused.
- A tier cap is kept for the actor id until another token of that name sets another, also after the token is revoked.

- A placeholder of a secret is per user and bound to the hosts its secret was **seen on** (threat model F-5): a send that carries
  a placeholder toward another host is refused before the gate (`secret placeholders ... were not taken from HOST`). Text that
  belongs to no exchange (a finding's description, a stored scanner result) makes placeholders that go nowhere. An identity's
  cookies and headers are bound to hosts since 2026-11-29 (F-18): an identity is applied to the hosts it was captured on (and their subdomains) and to hosts a member added, and a send that would apply it elsewhere is refused and audited (`identity_host_refused`). Members with a working role can capture; changing an identity's hosts is for people (`PUT /identities/{name}/hosts`); a token reads the list and cannot change it.
- Listeners beyond loopback need a client allow-list (F-4). `serve` itself is covered by TLS and sign-in and its `--proxy` stays loopback only; `proxymind ui` and `proxymind proxy` take `--allow-client`, `--proxy-allow-client` and the Setup page's Allowed clients (`docs/capture.md`), and hosted mode still refuses `listeners_set`.
- REST reads by an agent token get the same redacted view as MCP (findings, the model, ...), and `GET /approvals` shows an agent
  token only its own approvals.
- Import is for server administrators only, and makes a new project: there is no import into an existing one. The imported audit log is consistent, not authenticated (see "Importing a project file").
- Export, delete and seal of the project are file operations, not service methods yet (3.3); "viewers comment" waits for 3.4.
- Step-up is "sign in again" (with a passkey or a password and code); there is no password-only re-check endpoint.
- Passkeys: attestation is not requested or verified, there is no browser autofill for the username field, and unused enrolment links
  cannot be listed or revoked (a newer one replaces them; they expire in an hour).
- OIDC: no SAML, SCIM or back-channel logout; no refresh tokens or userinfo calls (the ID token is the whole answer); a provider's later changes to a
  person's groups apply at their next sign-in, not while a session lives; an email is never an identity, so a person who changes provider
  account is a new identity; deleting a provider unlinks its identities.
- Checkpoints are only as good as the copy you keep elsewhere (see "The audit log, its checkpoints and the keys").
- The egress floor's own-address list is a snapshot (see "Where the server may connect"); the web UI has no page for the egress settings yet
  (the API and `--egress-deny` are there).
- Open findings of the security review are in `docs/security-review-phase3.md`.
