// Browser end-to-end test of server mode (ADR-0022 step 4): `proxymind serve --accounts` on plain loopback HTTP.
//
//   npm run build && (cd .. && cargo build) && node tests/e2e-server.mjs      (also run by `npm run test:e2e`)
//
// Covers setup, TOTP enrolment, recovery codes, invites, sign-out, wrong passwords, sign-in with a code and with a
// recovery code, the account page, sessions, a lost session (401) and the re-authentication dialog (403
// fresh_login_required). The last sections are passkeys (ADR-0022 step 7), with Chromium's virtual authenticator
// (CDP `WebAuthn.addVirtualAuthenticator`: ctap2, internal, resident keys, user verification): add, sign in, rename,
// remove, the "require a passkey" rule, an enrolment link and setup with a passkey. WebAuthn needs a secure context
// and a host name for its RP id, so those sections use http://localhost:PORT. The section before them is OIDC sign-in
// (ADR-0022 step 8) against a small fake provider written in this file (node:http, ES256 with node:crypto): the
// administrator configures it, an invite is redeemed through it, a linked person signs in with it, an unknown identity
// is refused, and an owner links and unlinks an identity. TOTP codes are computed here (RFC 6238); the server refuses a code for a step it has already
// seen, so `nextCode` never repeats a step for one secret and waits for the clock when it has to. The "Projects: a switcher"
// section (ADR-0023 step 8) makes two projects and three accounts (alice: owner of one and viewer of the other; bob: owner of
// the other; carol: none) and checks the switcher, the per-project role, the address, the event streams and that nothing of
// one project is on the other's screen.
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync, mkdirSync, existsSync, readdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import net from "node:net";
import { createHmac, createHash, generateKeyPairSync, randomBytes, sign as cryptoSign } from "node:crypto";
import http from "node:http";
import { chromium } from "playwright-core";

const BIN = process.env.PROXYMIND ?? new URL("../../target/debug/proxymind", import.meta.url).pathname;
const SHOTS = process.env.SCREENSHOTS ?? join(tmpdir(), "proxymind-ui-shots");
const dir = mkdtempSync(join(tmpdir(), "pm-ui-e2e-server-"));
const project = join(dir, "server.pmproj");
const home = join(dir, "home");
const children = [];
let failures = 0;

const PW = "correct horse battery staple";
const PW2 = "another long passphrase here";
const PW3 = "a third passphrase for this account";

const freePort = () =>
  new Promise((res) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => res(p));
    });
  });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function check(cond, msg) {
  if (cond) console.log(`  ✓ ${msg}`);
  else {
    console.log(`  ✗ ${msg}`);
    failures++;
  }
}
/** Runs one part; a failure is counted and a screenshot of every open page is saved, then the next part runs. */
const pages = [];
async function section(name, body) {
  console.log(name);
  try {
    await body();
  } catch (e) {
    failures++;
    const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
    console.log(`  ✗ ${name} stopped: ${String(e?.message ?? e).split("\n").slice(0, 4).join(" / ")} (screenshots failed-${slug}-N.png)`);
    for (const [i, p] of pages.entries()) await p.screenshot({ path: join(SHOTS, `failed-${slug}-${i}.png`), fullPage: true }).catch(() => {});
  }
}

// ---- TOTP (RFC 6238: HMAC-SHA1, 30 s, 6 digits) -------------------------------------------------------------------

function b32decode(s) {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, buf = 0;
  const out = [];
  for (const c of s.replace(/=+$/, "").toUpperCase()) {
    buf = (buf << 5) | A.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((buf >> bits) & 0xff);
      buf &= (1 << bits) - 1;
    }
  }
  return Buffer.from(out);
}
function totpAt(secret, step) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", b32decode(secret)).update(msg).digest();
  const o = h[h.length - 1] & 0xf;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1_000_000).padStart(6, "0");
}
const stepNow = () => Math.floor(Date.now() / 30000);
const lastStep = new Map();
/**
 * A code the server has not seen: the server takes the current step and one on either side, but only a step later
 * than the last one it accepted. So use max(last + 1, now); when that is more than one step ahead, wait for the clock.
 */
async function nextCode(secret) {
  const want = (lastStep.get(secret) ?? -1) + 1;
  const deadline = Date.now() + 35_000;
  while (want > stepNow() + 1 && Date.now() < deadline) await sleep(250);
  const step = Math.max(want, stepNow());
  lastStep.set(secret, step);
  return totpAt(secret, step);
}


// ---- a fake OpenID Connect provider -----------------------------------------------------------------------------
// Discovery, a key set, an authorize endpoint that sends the browser straight back (the person always approves), and a
// token endpoint that checks the client's credentials, the redirect URI, PKCE S256 and that a code is used once.

const b64u = (b) => Buffer.from(b).toString("base64url");
function startFakeProvider({ port, redirectUri, clientId, clientSecret }) {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: "e2e-1", use: "sig", alg: "ES256" };
  const issuer = `http://127.0.0.1:${port}`;
  const codes = new Map();
  const idp = { issuer, grant: { sub: "sub-nobody", email: "nobody@corp.example", name: "Nobody", groups: [] }, tokens: 0, bad: [] };
  const json = (res, status, body) => {
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(body));
  };
  idp.server = http.createServer((req, res) => {
    const url = new URL(req.url, issuer);
    if (url.pathname === "/.well-known/openid-configuration") {
      return json(res, 200, {
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        jwks_uri: `${issuer}/jwks`,
        response_types_supported: ["code"],
        code_challenge_methods_supported: ["S256"],
        id_token_signing_alg_values_supported: ["ES256"],
        token_endpoint_auth_methods_supported: ["client_secret_basic"],
        authorization_response_iss_parameter_supported: true,
      });
    }
    if (url.pathname === "/jwks") return json(res, 200, { keys: [jwk] });
    if (url.pathname === "/authorize") {
      const q = url.searchParams;
      if (q.get("redirect_uri") !== redirectUri || q.get("client_id") !== clientId || q.get("code_challenge_method") !== "S256" || q.get("response_type") !== "code") {
        idp.bad.push(`authorize: ${url.search}`);
        res.writeHead(400);
        return res.end("bad request");
      }
      const code = b64u(randomBytes(18));
      codes.set(code, { challenge: q.get("code_challenge"), nonce: q.get("nonce"), grant: { ...idp.grant }, used: false });
      const back = new URL(redirectUri);
      back.searchParams.set("code", code);
      back.searchParams.set("state", q.get("state"));
      back.searchParams.set("iss", issuer);
      res.writeHead(302, { location: back.toString() });
      return res.end();
    }
    if (url.pathname === "/token" && req.method === "POST") {
      let body = "";
      req.on("data", (d) => (body += d));
      req.on("end", () => {
        const f = new URLSearchParams(body);
        const basic = (req.headers.authorization ?? "").replace(/^Basic /, "");
        const [id, secret] = Buffer.from(basic, "base64").toString().split(":").map(decodeURIComponent);
        if (id !== clientId || secret !== clientSecret) return json(res, 401, { error: "invalid_client" });
        const rec = codes.get(f.get("code"));
        if (!rec || rec.used || f.get("redirect_uri") !== redirectUri) return json(res, 400, { error: "invalid_grant" });
        rec.used = true;
        if (b64u(createHash("sha256").update(f.get("code_verifier") ?? "").digest()) !== rec.challenge) {
          idp.bad.push("token: PKCE verifier does not match");
          return json(res, 400, { error: "invalid_grant" });
        }
        const now = Math.floor(Date.now() / 1000);
        const header = { alg: "ES256", typ: "JWT", kid: "e2e-1" };
        const claims = {
          iss: issuer, sub: rec.grant.sub, aud: clientId, iat: now, exp: now + 300, nonce: rec.nonce,
          email: rec.grant.email, email_verified: true, name: rec.grant.name, preferred_username: rec.grant.username, groups: rec.grant.groups,
        };
        const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(claims))}`;
        const sig = cryptoSign("sha256", Buffer.from(input), { key: privateKey, dsaEncoding: "ieee-p1363" });
        idp.tokens++;
        json(res, 200, { access_token: "not-used", token_type: "Bearer", id_token: `${input}.${b64u(sig)}` });
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });
  return new Promise((resolve) => idp.server.listen(port, "127.0.0.1", () => resolve(idp)));
}

// ---- helpers for the screens --------------------------------------------------------------------------------------

const buttonNamed = (p, name) => p.getByRole("button", { name, exact: true });
async function typePassword(p, user, pw) {
  await p.getByLabel("Username", { exact: true }).fill(user);
  await p.getByLabel("Password", { exact: true }).fill(pw);
  await buttonNamed(p, "Sign in").click();
}
async function verifyTotp(p, secret) {
  const code = await nextCode(secret);
  await p.getByLabel("Authentication code").fill(code);
  await buttonNamed(p, "Verify").click();
}
async function verifyRecovery(p, code) {
  await p.getByTestId("auth-toggle-recovery").click();
  await p.getByLabel("Recovery code").fill(code);
  await buttonNamed(p, "Verify").click();
}
/** The enrolment screen: reads the secret, confirms with a code, reads the recovery codes and says they are saved. */
async function enrolAndSave(p) {
  await p.getByTestId("totp-qr").waitFor();
  const secret = (await p.getByTestId("totp-secret").textContent()).trim();
  await p.getByLabel("Authentication code").fill(await nextCode(secret));
  await buttonNamed(p, "Confirm and sign in").click();
  await p.getByTestId("recovery-code-list").waitFor();
  const codes = await p.locator('[data-testid="recovery-code-list"] li').allTextContents();
  await p.getByTestId("recovery-done").click();
  return { secret, codes };
}
const appLoaded = (p) => p.getByTestId("tab-dashboard").waitFor();
const go = async (p, id) => {
  await p.evaluate((h) => (window.location.hash = h), `#/${id}`);
  await p.waitForFunction((h) => window.location.hash === h, `#/${id}`);
};

try {
  mkdirSync(SHOTS, { recursive: true });
  const preinstalled = () => {
    try {
      return readdirSync("/opt/pw-browsers")
        .filter((d) => /^chromium-\d+$/.test(d))
        .sort((a, b) => Number(b.slice(9)) - Number(a.slice(9)))
        .flatMap((d) => ["chrome-linux64", "chrome-linux"].map((sub) => `/opt/pw-browsers/${d}/${sub}/chrome`))
        .find(existsSync);
    } catch {
      return undefined;
    }
  };
  const exe = process.env.CHROMIUM ?? preinstalled();

  // The server: a project with rules of engagement, a server home, plain HTTP on a free loopback port.
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  writeFileSync(join(dir, "roe.yaml"), `version: 1\nscope:\n  include: ["http://127.0.0.1:9/"]\n`);
  execFileSync(BIN, ["-p", project, "--home", home, "roe", "use", join(dir, "roe.yaml")], { encoding: "utf8" });
  let setupUrl = "";
  const server = spawn(
    BIN,
    ["-p", project, "--home", home, "serve", "--accounts", "--server-home", join(dir, "server"), "--listen", `127.0.0.1:${port}`, "--egress-allow", "127.0.0.1"],
    { stdio: ["pipe", "pipe", "pipe"] },
  );
  children.push(server);
  let out = "";
  server.stdout.on("data", (d) => {
    out += String(d);
    const m = out.match(/(http:\/\/\S+#setup=\S+)/);
    if (m) setupUrl = m[1];
  });
  server.stderr.on("data", () => {});
  for (let i = 0; i < 300 && !setupUrl; i++) await sleep(100);
  if (!setupUrl) throw new Error("proxymind serve did not print a setup URL");
  check(setupUrl.startsWith(`${base}/#setup=pmset_`), "the server prints a one-time setup URL with the token in the fragment");

  const browser = await chromium.launch({ executablePath: exe });
  const pageErrors = [];
  const newPage = async (ctx) => {
    const p = await ctx.newPage();
    p.on("pageerror", (e) => pageErrors.push(String(e)));
    p.setDefaultTimeout(15_000);
    pages.push(p);
    return p;
  };
  const ctx1 = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await newPage(ctx1);
  // Secrets must never reach the console.
  const consoleText = [];
  page.on("console", (m) => consoleText.push(m.text()));
  let owner = { secret: "", codes: [] };
  let tess = { secret: "", codes: [] };
  let inviteUrl = "";

  await section("Setup: the link, the owner, the authenticator", async () => {
    // Without the link: the page explains where it is.
    const bare = await newPage(await browser.newContext());
    await bare.goto(base);
    await bare.getByTestId("setup-no-token").waitFor();
    check(/console/.test(await bare.getByTestId("setup-no-token").textContent()), "without the link the page says it is printed on the server console");
    await bare.close();
    pages.pop();

    await page.goto(setupUrl);
    await page.getByRole("heading", { name: "Create the owner account" }).waitFor();
    await page.waitForFunction(() => !window.location.hash.includes("setup="));
    check(!page.url().includes("pmset_"), "the setup token is removed from the address bar");
    await page.screenshot({ path: join(SHOTS, "server-1-setup.png") });

    await page.getByLabel("Username", { exact: true }).fill("owner");
    await page.getByLabel("Display name (optional)").fill("Olivia Owner");
    await page.getByLabel("Password", { exact: true }).fill(PW);
    await page.getByLabel("Confirm password").fill("not the same password");
    await buttonNamed(page, "Create account").click();
    await page.getByText("not the same").waitFor();
    check(true, "mismatching passwords are refused in the form");
    await page.getByLabel("Confirm password").fill(PW);
    await buttonNamed(page, "Create account").click();

    await page.getByRole("heading", { name: "Set up your authenticator" }).waitFor();
    check((await page.getByTestId("totp-qr").getAttribute("src")).startsWith("data:image/svg+xml;base64,"), "the enrolment shows a QR code");
    const secret = (await page.getByTestId("totp-secret").textContent()).trim();
    check(/^[A-Z2-7]{16,}$/.test(secret), "and the secret as text");
    await page.screenshot({ path: join(SHOTS, "server-2-enrol.png") });
    // a wrong code is refused and the form stays
    await page.getByLabel("Authentication code").fill("000000");
    await buttonNamed(page, "Confirm and sign in").click();
    await page.getByRole("alert").waitFor();
    check((await page.getByRole("alert").textContent()).includes("invalid code"), "a wrong code is refused with a plain message");
    await page.getByLabel("Authentication code").fill(await nextCode(secret));
    await buttonNamed(page, "Confirm and sign in").click();

    await page.getByTestId("recovery-code-list").waitFor();
    const codes = await page.locator('[data-testid="recovery-code-list"] li').allTextContents();
    check(codes.length === 10 && codes.every((c) => /^[A-Z0-9]{4}(-[A-Z0-9]{4}){3}$/.test(c)), "ten recovery codes are shown once");
    check((await page.getByTestId("recovery-download").getAttribute("href")).startsWith("data:text/plain"), "with a download as a data: URL");
    await page.screenshot({ path: join(SHOTS, "server-3-recovery.png") });
    await page.getByTestId("recovery-done").click();
    owner = { secret, codes };

    await appLoaded(page);
    await go(page, "overview");
    await page.getByRole("heading", { name: "Overview" }).waitFor();
    check(true, "the app loads after setup (Overview renders)");
    await page.screenshot({ path: join(SHOTS, "server-4-app.png") });

    const stored = await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }]));
    check(![PW, secret, ...codes].some((s) => stored.includes(s)), "no password, secret or recovery code is in browser storage");
  });

  await section("Account page and invites", async () => {
    await page.getByTestId("tab-account").click();
    await page.getByTestId("account-page").waitFor();
    check((await page.getByTestId("account-actor").textContent()) === "human:owner", "the account page shows the actor");
    check((await page.getByTestId("account-role").textContent()) === "owner", "and the role in this project");
    check((await page.getByTestId("session-current").count()) === 1, "the current session is marked");
    await page.getByRole("button", { name: "Users & invites" }).click();
    await page.getByTestId("admin-page").waitFor();
    await page.getByTestId("user-owner").waitFor();
    check((await page.getByTestId("user-owner").count()) === 1, "the admin page lists the users");

    // a first invite that is revoked again (it is the only one, so the Revoke button is unambiguous)
    await buttonNamed(page, "Create invite").click();
    await page.getByTestId("invite-url").waitFor();
    const thrown = await page.getByTestId("invite-url").inputValue();
    await page.getByRole("button", { name: "Revoke" }).click();
    await page.getByText("revoked", { exact: true }).waitFor();
    check(true, "an invite can be revoked");

    await page.getByTestId("invite-role").selectOption("tester");
    await buttonNamed(page, "Create invite").click();
    await page.waitForFunction((old) => document.querySelector('[data-testid="invite-url"]')?.value !== old, thrown);
    inviteUrl = await page.getByTestId("invite-url").inputValue();
    check(inviteUrl.startsWith(`${base}/#invite=`), "an invite link is shown once, with the token in the fragment");
    await page.screenshot({ path: join(SHOTS, "server-5-invite.png") });
    await go(page, "account");
    await page.getByTestId("account-sign-out").click();
    await page.getByRole("heading", { name: "Sign in" }).waitFor();
    check(true, "signing out shows the sign-in screen");
  });

  await section("Invite: accept, enrol, sign in as the new user", async () => {
    const ctx2 = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const p2 = await newPage(ctx2);
    await p2.goto(inviteUrl);
    await p2.getByRole("heading", { name: "Join this project" }).waitFor();
    await p2.waitForFunction(() => !window.location.hash.includes("invite="));
    check(!p2.url().includes("pminv"), "the invite token is removed from the address bar");
    await p2.getByLabel("Username", { exact: true }).fill("tess");
    await p2.getByLabel("Display name (optional)").fill("Tess Tester");
    await p2.getByLabel("Password", { exact: true }).fill(PW2);
    await p2.getByLabel("Confirm password").fill(PW2);
    await buttonNamed(p2, "Create account").click();
    tess = await enrolAndSave(p2);
    await appLoaded(p2);
    await p2.getByTestId("tab-account").click();
    await p2.getByTestId("account-page").waitFor();
    check((await p2.getByTestId("account-actor").textContent()) === "human:tess" && (await p2.getByTestId("account-role").textContent()) === "tester", "signed in as the new user, a tester");
    check((await p2.getByRole("button", { name: "Users & invites" }).count()) === 0, "a tester has no admin page");

    // the same invite cannot be used twice
    const ctx3 = await browser.newContext();
    const p3 = await newPage(ctx3);
    await p3.goto(inviteUrl);
    await p3.getByLabel("Username", { exact: true }).fill("tess2");
    await p3.getByLabel("Password", { exact: true }).fill(PW2);
    await p3.getByLabel("Confirm password").fill(PW2);
    await buttonNamed(p3, "Create account").click();
    await p3.getByRole("alert").waitFor();
    check((await p3.getByRole("alert").textContent()).includes("invalid or expired invite"), "a used invite is refused");
    await ctx3.close();
    pages.pop();

    // sign out; a wrong password and an unknown user get the same constant text; then password + TOTP
    await p2.getByTestId("account-sign-out").click();
    await p2.getByRole("heading", { name: "Sign in" }).waitFor();
    const attempt = async (user, pw) => {
      await p2.getByLabel("Username", { exact: true }).fill(user);
      await p2.getByLabel("Password", { exact: true }).fill(pw);
      const [res] = await Promise.all([
        p2.waitForResponse((r) => r.url().endsWith("/api/v1/auth/login")),
        buttonNamed(p2, "Sign in").click(),
      ]);
      return { status: res.status(), body: await res.json() };
    };
    const badPassword = await attempt("tess", "wrong wrong wrong wrong");
    const badUser = await attempt("nobody-here", "wrong wrong wrong wrong");
    await p2.getByRole("alert").waitFor();
    check(
      badPassword.status === 401 && badPassword.body.error === "invalid credentials" && JSON.stringify(badPassword) === JSON.stringify(badUser),
      "a wrong password and an unknown user get the same constant answer",
    );
    check((await p2.getByRole("alert").textContent()).trim() === "invalid credentials", "which the screen shows as a generic error");
    await typePassword(p2, "tess", PW2);
    await p2.getByRole("heading", { name: "Two-step verification" }).waitFor();
    await verifyTotp(p2, tess.secret);
    await appLoaded(p2);
    check(true, "password + authenticator code signs in");
    await p2.getByTestId("tab-account").click();
    await p2.getByTestId("account-sign-out").click();
    await p2.getByRole("heading", { name: "Sign in" }).waitFor();
    await typePassword(p2, "tess", PW2);
    await verifyRecovery(p2, tess.codes[0]);
    await appLoaded(p2);
    check(true, "password + recovery code signs in");
    await ctx2.close();
    pages.pop();
  });

  // The owner again, with recovery codes (no waiting for the clock).
  let rc = 0;
  const ownerSignIn = async (p, pw = PW) => {
    await typePassword(p, "owner", pw);
    await p.getByRole("heading", { name: "Two-step verification" }).waitFor();
    await verifyRecovery(p, owner.codes[rc++]);
    await appLoaded(p);
  };

  await section("A lost session returns to sign-in and back to the same page", async () => {
    await page.getByRole("heading", { name: "Sign in" }).waitFor();
    await ownerSignIn(page);
    check(true, "the owner signs in with a recovery code");
    await go(page, "findings");
    // The server ends the session: the next call is a 401.
    let once = true;
    await page.route("**/api/v1/auth/sessions", async (route) => {
      if (once && route.request().method() === "GET") {
        once = false;
        await route.fulfill({ status: 401, contentType: "application/json", body: JSON.stringify({ error: "not signed in", code: "unauthenticated" }) });
      } else await route.continue();
    });
    await go(page, "account");
    await page.getByTestId("auth-notice").waitFor();
    check(/session ended/i.test(await page.getByTestId("auth-notice").textContent()), "an API 401 shows the sign-in screen with a notice");
    await page.unroute("**/api/v1/auth/sessions");
    await page.screenshot({ path: join(SHOTS, "server-6-expired.png") });
    await typePassword(page, "owner", PW);
    await verifyRecovery(page, owner.codes[rc++]);
    await page.getByTestId("account-page").waitFor();
    check(new URL(page.url()).hash === "#/account", "after signing in the person is back on the page they were on");
  });

  await section("Fresh sign-in: the dialog and the retry", async () => {
    await go(page, "admin");
    await page.getByTestId("admin-page").waitFor();
    let once = true;
    await page.route("**/api/v1/auth/invites", async (route) => {
      if (once && route.request().method() === "POST") {
        once = false;
        await route.fulfill({ status: 403, contentType: "application/json", body: JSON.stringify({ error: "this needs a recent sign-in", code: "fresh_login_required" }) });
      } else await route.continue();
    });
    await buttonNamed(page, "Create invite").click();
    await page.getByTestId("reauth-dialog").waitFor();
    await page.screenshot({ path: join(SHOTS, "server-7-reauth.png") });
    const dialog = page.getByTestId("reauth-dialog");
    // cancelling leaves the action undone, with the server's message
    await dialog.getByTestId("reauth-cancel").click();
    await dialog.waitFor({ state: "detached" });
    check(await page.getByRole("alert").filter({ hasText: "recent sign-in" }).count() === 1, "cancelling shows the server's message and does nothing");
    once = true;
    await buttonNamed(page, "Create invite").click();
    await dialog.waitFor();
    await dialog.getByLabel("Password", { exact: true }).fill(PW);
    await dialog.getByRole("button", { name: "Sign in again", exact: true }).click();
    await dialog.getByRole("heading", { name: "Two-step verification" }).waitFor();
    await verifyRecovery(dialog, owner.codes[rc++]);
    await dialog.waitFor({ state: "detached" });
    await page.getByTestId("invite-url").waitFor();
    check(true, "after signing in again the action is repeated once and succeeds");
    await page.unroute("**/api/v1/auth/invites");
  });

  await section("Sessions, password, recovery codes", async () => {
    await go(page, "account");
    await page.getByTestId("account-page").waitFor();
    // a second browser signs in as the owner
    const ctx4 = await browser.newContext();
    const p4 = await newPage(ctx4);
    await p4.goto(base);
    await ownerSignIn(p4);
    await page.reload();
    await page.getByTestId("session-other").waitFor();
    check((await page.getByTestId("session-other").count()) === 1 && (await page.getByTestId("session-current").count()) === 1, "the account page lists both sessions");
    await page.getByTestId("sessions-revoke-others").click();
    await page.getByTestId("session-other").waitFor({ state: "detached" });
    check(true, "sign out everywhere else ends the other session");
    // the other browser finds out on its next call
    await go(p4, "findings");
    await p4.getByTestId("auth-notice").waitFor();
    check(true, "the other browser is sent to the sign-in screen");
    await ctx4.close();
    pages.pop();

    // change the password
    await page.getByLabel("Current password").fill(PW);
    await page.getByLabel("New password", { exact: true }).fill(PW3);
    await page.getByLabel("Confirm new password").fill(PW3);
    await page.getByTestId("pw-submit").click();
    await page.getByText("Password changed").waitFor();
    check(true, "the password changes");

    // new recovery codes
    page.once("dialog", (d) => void d.accept());
    await page.getByTestId("recovery-regenerate").click();
    await page.getByTestId("recovery-code-list").waitFor();
    const fresh = await page.locator('[data-testid="recovery-code-list"] li').allTextContents();
    check(fresh.length === 10 && !fresh.some((c) => owner.codes.includes(c)), "new recovery codes replace the old ones");
    await page.getByTestId("recovery-done").click();
    owner.codes = fresh;
    rc = 0;
  });

  await section("Sign in again with the new password and a code", async () => {
    await page.getByTestId("account-sign-out").click();
    await page.getByRole("heading", { name: "Sign in" }).waitFor();
    await typePassword(page, "owner", PW);
    await page.getByRole("alert").waitFor();
    check((await page.getByRole("alert").textContent()).trim() === "invalid credentials", "the old password no longer works");
    await typePassword(page, "owner", PW3);
    await page.getByRole("heading", { name: "Two-step verification" }).waitFor();
    await verifyTotp(page, owner.secret);
    await appLoaded(page);
    check(true, "the new password + authenticator code signs in");
  });

  await section("API tokens (pm3_): make one, use it with only a bearer header, revoke it", async () => {
    await go(page, "account");
    await page.getByTestId("account-page").waitFor();
    await page.getByTestId("tokens-intro").waitFor();
    await page.getByTestId("token-kind").selectOption("agent");
    await page.getByTestId("token-name").fill("e2e-agent");
    await page.getByTestId("token-cap").selectOption("passive");
    await page.getByTestId("token-days").fill("7");
    await page.getByTestId("token-create").click();
    await page.getByTestId("token-made").waitFor();
    const secret = await page.getByTestId("token-value").inputValue();
    check(/^pm3_agent_[0-9a-f]{64}$/.test(secret), "the token is shown once, as pm3_agent_ and 64 hex digits");
    await page.screenshot({ path: join(SHOTS, "server-9-tokens.png"), fullPage: true });
    const call = (method, path, body, headers = {}) =>
      fetch(`${base}/api/v1${path}`, { method, headers: { Authorization: `Bearer ${secret}`, ...(body ? { "Content-Type": "application/json" } : {}), ...headers }, body: body && JSON.stringify(body) });
    // Only a bearer header: no cookie, no Origin, no X-ProxyMind. Node's fetch sends none of them.
    const who = await (await call("GET", "/status")).json();
    check(who.you_are === "agent:e2e-agent", `a script with the token is ${who.you_are}`);
    const post = await call("POST", "/findings", { nothing: "useful" });
    check(post.status !== 403 || (await post.json()).code !== "csrf", "a bearer request needs no Origin or X-ProxyMind");
    const replay = await (await call("POST", "/replay", { url: "http://127.0.0.1:9", raw: "GET / HTTP/1.1\r\nHost: x\r\n\r\n" })).json();
    check(replay.status === "denied" && /limited to passive/.test(replay.reasons?.[0] ?? ""), "the tier cap denies a request above it");
    for (const [m, p, b] of [["POST", "/tokens", { kind: "agent", name: "child" }], ["GET", "/tokens"], ["GET", "/auth/me"]]) {
      const r = await call(m, p, b);
      check(r.status === 403, `a token cannot use ${m} ${p} (${r.status})`);
    }
    const mcp = await (await call("POST", "/mcp", { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "roe_get", arguments: {} } })).json();
    check(JSON.parse(mcp.result.content[0].text).you_are === "agent:e2e-agent", "the MCP endpoint runs the tools as the token's agent");
    // The install token of single-user mode is no credential here.
    check((await fetch(`${base}/api/v1/status`, { headers: { Authorization: "Bearer pm2_nothing" } })).status === 401, "the install token is not accepted");
    await page.getByTestId("token-dismiss").click();
    await page.reload();
    await page.getByTestId("token-agent:e2e-agent").waitFor();
    check((await page.getByTestId("token-agent:e2e-agent").textContent()).includes("passive"), "the list shows the token and its cap");
    check(!(await page.content()).includes(secret), "the page never holds the token after it was dismissed");
    const stored = await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }]));
    check(!stored.includes(secret), "the token is not in browser storage");
    check(!consoleText.some((t) => t.includes(secret)), "the token never reached the console");
    // The owner may see everyone's tokens.
    await page.getByTestId("tokens-all").check();
    await page.getByTestId("token-agent:e2e-agent").waitFor();
    page.once("dialog", (d) => void d.accept());
    await page.getByTestId("token-revoke-agent:e2e-agent").click();
    await page.locator('[data-testid="token-agent:e2e-agent"] .chip.bad').waitFor();
    check((await call("GET", "/status")).status === 401, "after revoking, the token gets 401");
  });

  await section("Capture upload: a capture token uploads and does nothing else; the Setup page shows the server's side", async () => {
    await go(page, "account");
    await page.getByTestId("token-kind").selectOption("capture");
    check(await page.getByTestId("token-cap").isDisabled(), "a capture token has no tier cap to pick");
    await page.getByTestId("token-name").fill("e2e-laptop");
    await page.getByTestId("token-create").click();
    await page.getByTestId("token-made").waitFor();
    const secret = await page.getByTestId("token-value").inputValue();
    check(/^pm3_capture_[0-9a-f]{64}$/.test(secret), "the token is shown once, as pm3_capture_ and 64 hex digits");
    await page.getByTestId("token-dismiss").click();
    // One upload, in the wire format, built here: the magic, then a length-prefixed JSON header and the raw bytes.
    const frame = (kind, header, parts) => {
      const h = Buffer.from(JSON.stringify({ ...header, kind, parts: parts.map((p) => (p ? p.length : null)) }));
      const len = Buffer.alloc(4);
      len.writeUInt32BE(h.length);
      return Buffer.concat([len, h, ...parts.filter(Boolean)]);
    };
    const body = (...frames) => Buffer.concat([Buffer.from("PMCAP\x01\0\0", "latin1"), ...frames]);
    const instance = "e2e-instance-0001";
    const upload = (...frames) =>
      fetch(`${base}/api/v1/capture`, { method: "POST", headers: { Authorization: `Bearer ${secret}`, "Content-Type": "application/vnd.proxymind.capture" }, body: body(...frames) });
    const exchange = (id, host, path) => {
      const req = Buffer.from(`GET ${path} HTTP/1.1\r\nHost: ${host}\r\n\r\n`);
      const resp = Buffer.from("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
      return frame("exchange", { instance, local_id: id, ts_ms: Date.now(), scheme: "http", host: "claimed.example", port: 1, method: "POST", path: "/claimed", status: 500 }, [req, resp, null, null]);
    };
    const first = await upload(exchange(1, "127.0.0.1:9", "/e2e-in-scope"), exchange(2, "elsewhere.example", "/e2e-personal"));
    const report = await first.json();
    check(first.status === 200 && report.stored === 1 && report.dropped_out_of_scope === 1, `one record stored, the out-of-scope one dropped and counted (${JSON.stringify(report).slice(0, 120)})`);
    check(report.corrected === 1 && report.acked_through[instance].exchange === 2, "the claimed summary was corrected from the bytes, and the server says how far it got");
    const again = await (await upload(exchange(1, "127.0.0.1:9", "/e2e-in-scope"))).json();
    check(again.duplicates === 1 && again.stored === 0, "the same record again is a duplicate, not a second row");
    const call = (method, path, b) => fetch(`${base}/api/v1${path}`, { method, headers: { Authorization: `Bearer ${secret}`, ...(b ? { "Content-Type": "application/json" } : {}) }, body: b && JSON.stringify(b) });
    for (const [m, p, b] of [["GET", "/exchanges"], ["GET", "/status"], ["GET", "/events"], ["POST", "/replay", { raw: "GET / HTTP/1.1\r\n\r\n" }], ["PUT", "/capture", { in_scope_only: false }], ["POST", "/mcp", { jsonrpc: "2.0", id: 1, method: "tools/list" }]]) {
      const r = await call(m, p, b);
      check(r.status === 403, `a capture token cannot use ${m} ${p} (${r.status})`);
    }
    check((await call("GET", "/capture/cursor")).status === 200, "it can read its own upload cursor");
    // The owner reads what was uploaded, as history, with the upload's mark on it.
    const rows = await page.evaluate(async () => (await (await fetch("/api/v1/exchanges?path=e2e-")).json()).exchanges.map((x) => [x.path, x.source, x.actor_id]));
    check(rows.length === 1 && rows[0][0] === "/e2e-in-scope" && rows[0][1] === "capture" && rows[0][2] === "capture:e2e-laptop", `the row is in history under the derived path, source capture (${JSON.stringify(rows)})`);
    // The Setup page, on the server: the setting, and who uploaded.
    await go(page, "setup");
    await page.getByTestId("capture-server").waitFor();
    await page.getByTestId("capture-sources").waitFor();
    const sources = await page.getByTestId("capture-sources").textContent();
    check(sources.includes("capture:e2e-laptop"), "the page lists the token that uploaded");
    check(await page.getByTestId("capture-in-scope").isChecked(), "out-of-scope uploads are dropped by default");
    await page.screenshot({ path: join(SHOTS, "server-9b-capture.png"), fullPage: true });
    await page.getByTestId("capture-in-scope").uncheck();
    await page.waitForFunction(async () => (await (await fetch("/api/v1/capture")).json()).settings.in_scope_only === false);
    const second = await (await upload(exchange(3, "elsewhere.example", "/e2e-kept"))).json();
    check(second.stored === 1 && second.dropped_out_of_scope === 0, "with the setting off the owner keeps everything uploaded");
    await page.getByTestId("capture-in-scope").check();
    await page.waitForFunction(async () => (await (await fetch("/api/v1/capture")).json()).settings.in_scope_only === true);
    check(!consoleText.some((t) => t.includes(secret)), "the token never reached the console");
  });

  await section("Projects: the administrator creates one, its owner renames, archives, unarchives and deletes it", async () => {
    await go(page, "projects");
    await page.getByTestId("projects-page").waitFor();
    await page.getByTestId("projects-table").waitFor();
    check((await page.getByTestId("admin-projects-table").textContent()).includes("owner"), "the administrator's table lists the projects with their owners");
    await page.getByTestId("project-create-name").fill("E2E Project");
    await page.getByTestId("project-create").click();
    await page.getByTestId("project-E2E Project").waitFor();
    await page.getByTestId("admin-project-E2E Project").waitFor();
    check((await page.getByTestId("project-E2E Project").textContent()).includes("owner"), "the new project is listed, and the administrator who made it is its first owner");
    await page.screenshot({ path: join(SHOTS, "server-9b-projects.png"), fullPage: true });
    // A bad rule set is refused with the reason, and nothing is made.
    await page.getByTestId("project-create-roe").fill("not: [valid");
    await page.getByTestId("project-create-name").fill("Refused");
    await page.getByTestId("project-create").click();
    await page.getByRole("alert").waitFor();
    check((await page.getByTestId("admin-projects-table").textContent()).includes("Refused") === false, "a project with invalid rules is not made");

    // Rename.
    await page.getByTestId("project-rename-E2E Project").click();
    await page.getByTestId("project-rename-name").fill("E2E Renamed");
    await page.getByTestId("project-rename-save").click();
    await page.getByTestId("project-E2E Renamed").waitFor();
    check(true, "the owner renames the project");

    // Archive (with a confirmation) and unarchive.
    page.once("dialog", (d) => void d.accept());
    await page.getByTestId("project-archive-E2E Renamed").click();
    await page.locator('[data-testid="project-E2E Renamed"] .chip:text("archived")').waitFor();
    await page.getByTestId("project-unarchive-E2E Renamed").waitFor();
    check(true, "an archived project stays listed with its state");
    await page.getByTestId("project-unarchive-E2E Renamed").click();
    await page.locator('[data-testid="project-E2E Renamed"] .chip:text("active")').waitFor();
    check(true, "and comes back");

    // Export (ADR-0023 step 5): the project file without credentials, with the signed checkpoint saved beside it.
    const got = [];
    const onDownload = (d) => got.push(d);
    page.on("download", onDownload);
    const waitDownloads = async (n) => {
      for (let i = 0; i < 1200 && got.length < n; i++) await sleep(100);
      return got.splice(0, got.length);
    };
    await page.getByTestId("project-export-E2E Renamed").click();
    await page.getByTestId("project-export-form").waitFor();
    await page.getByTestId("project-export-go").click();
    const plain = await waitDownloads(2);
    const projectFile = plain.find((d) => d.suggestedFilename().endsWith(".pmproj"));
    const checkpointFile = plain.find((d) => d.suggestedFilename().endsWith(".checkpoint.json"));
    check(!!projectFile && readFileSync(await projectFile.path()).subarray(0, 15).toString("latin1") === "SQLite format 3", "an export downloads the project file");
    const checkpoint = checkpointFile ? JSON.parse(readFileSync(await checkpointFile.path(), "utf8")) : {};
    check(checkpoint.format === "proxymind-audit-checkpoint-1" && checkpoint.seq > 0 && checkpoint.signature, "and the signed audit checkpoint is saved beside it");
    // A sealed export needs a passphrase of 12 characters, typed twice, and downloads a sealed file.
    await page.getByTestId("project-export-E2E Renamed").click();
    await page.getByTestId("project-export-seal").check();
    await page.getByTestId("project-export-pass").fill("sealed export passphrase");
    await page.getByTestId("project-export-again").fill("not the same passphrase");
    check(await page.getByTestId("project-export-go").isDisabled(), "a sealed export waits for the passphrase to be typed twice");
    await page.getByTestId("project-export-again").fill("sealed export passphrase");
    await page.getByTestId("project-export-go").click();
    const sealedDl = await waitDownloads(2);
    const lockFile = sealedDl.find((d) => d.suggestedFilename().endsWith(".pmlock"));
    check(!!lockFile && readFileSync(await lockFile.path()).subarray(0, 7).toString("latin1") === "PMLOCK1", "a sealed export downloads a .pmlock");
    page.off("download", onDownload);

    // Import (ADR-0023 step 6): the administrator imports the exported file. It is rebuilt as a new project (listed, the
    // administrator its owner), and the page says what was done. A file that is no project file is refused with its
    // reason and nothing is made; a sealed file needs its passphrase.
    await page.getByTestId("project-import-file").setInputFiles(await projectFile.path());
    await page.getByTestId("project-import-name").fill("E2E Imported");
    await page.getByTestId("project-import").click();
    await page.getByTestId("project-import-result").waitFor({ timeout: 120000 });
    await page.getByTestId("project-E2E Imported").waitFor();
    check((await page.getByTestId("project-import-result").textContent()).includes("safe mode"), "an imported project is reported as in safe mode");
    check((await page.getByTestId("admin-project-E2E Imported").textContent()).includes("active"), "and is listed as a project of its own");
    await page.getByTestId("project-import-file").setInputFiles({ name: "junk.pmproj", mimeType: "application/octet-stream", buffer: Buffer.from("this is not a project file".repeat(20)) });
    await page.getByTestId("project-import-name").fill("E2E Junk");
    await page.getByTestId("project-import").click();
    await page.getByRole("alert").waitFor();
    check((await page.getByRole("alert").first().textContent()).includes("not accepted") && (await page.getByTestId("admin-project-E2E Junk").count()) === 0, "a file that is not a project file is refused and makes nothing");
    await page.getByTestId("project-import-file").setInputFiles(await lockFile.path());
    await page.getByTestId("project-import-name").fill("E2E Sealed Import");
    await page.getByTestId("project-import-pass").fill("not the sealed export passphrase");
    await page.getByTestId("project-import").click();
    await page.getByRole("alert").waitFor({ timeout: 120000 });
    check((await page.getByTestId("admin-project-E2E Sealed Import").count()) === 0, "a sealed file with the wrong passphrase makes nothing");
    await page.getByTestId("project-import-pass").fill("sealed export passphrase");
    await page.getByTestId("project-import").click();
    await page.getByTestId("project-E2E Sealed Import").waitFor({ timeout: 120000 });
    check(true, "the right passphrase imports a sealed file");
    for (const name of ["E2E Imported", "E2E Sealed Import"]) {
      await page.getByTestId(`project-delete-${name}`).click();
      await page.getByTestId("project-delete-name").fill(name);
      await page.getByTestId("project-delete-confirm").click();
      for (let i = 0; i < 100; i++) {
        await page.reload();
        await page.getByTestId("projects-page").waitFor();
        await page.getByTestId("projects-table").waitFor();
        if ((await page.getByTestId(`project-${name}`).count()) === 0) break;
        await sleep(150);
      }
    }

    // Seal at rest, and unseal: a wrong passphrase leaves it sealed, the right one brings it back as archived.
    await page.getByTestId("project-seal-E2E Renamed").click();
    await page.getByTestId("project-seal-pass").fill("seal at rest passphrase");
    await page.getByTestId("project-seal-again").fill("seal at rest passphrase");
    await page.getByTestId("project-seal-go").click();
    await page.locator('[data-testid="project-E2E Renamed"] .chip:text("sealed")').waitFor({ timeout: 120000 });
    await page.getByTestId("project-unseal-E2E Renamed").click();
    await page.getByTestId("project-unseal-pass").fill("not the passphrase at all");
    await page.getByTestId("project-unseal-go").click();
    await page.getByRole("alert").waitFor({ timeout: 120000 });
    check((await page.locator('[data-testid="project-E2E Renamed"] .chip:text("sealed")').count()) === 1, "a wrong passphrase leaves the project sealed");
    await page.getByTestId("project-unseal-pass").fill("seal at rest passphrase");
    await page.getByTestId("project-unseal-go").click();
    await page.locator('[data-testid="project-E2E Renamed"] .chip:text("archived")').waitFor({ timeout: 120000 });
    check(true, "the right passphrase unseals it, as archived");
    await page.getByTestId("project-unarchive-E2E Renamed").click();
    await page.locator('[data-testid="project-E2E Renamed"] .chip:text("active")').waitFor();

    // Delete: the name is typed, and the button waits for it.
    await page.getByTestId("project-delete-E2E Renamed").click();
    await page.getByTestId("project-delete-form").waitFor();
    check(await page.getByTestId("project-delete-confirm").isDisabled(), "delete is disabled until the name is typed");
    await page.getByTestId("project-delete-name").fill("E2E Renamed");
    await page.getByTestId("project-delete-confirm").click();
    let gone = false;
    for (let i = 0; i < 100 && !gone; i++) {
      await page.reload();
      await page.getByTestId("projects-page").waitFor();
      await page.getByTestId("projects-table").waitFor();
      gone = (await page.getByTestId("project-E2E Renamed").count()) === 0;
      if (!gone) await sleep(150);
    }
    check(gone, "a deleted project leaves its owner's list");
  });

  await section("Roles: a viewer reads redacted traffic, a promotion and a removal take effect without signing in again", async () => {
    const COOKIE = "SECRETCOOKIEVALUE123456";
    // History with a secret in it, imported by the owner.
    const har = {
      log: { version: "1.2", entries: [{
        startedDateTime: new Date().toISOString(), time: 5,
        request: { method: "GET", url: "http://127.0.0.1:9/account", httpVersion: "HTTP/1.1", headers: [{ name: "Host", value: "127.0.0.1:9" }, { name: "Cookie", value: `session=${COOKIE}` }], queryString: [], cookies: [], headersSize: -1, bodySize: 0 },
        response: { status: 200, statusText: "OK", httpVersion: "HTTP/1.1", headers: [{ name: "Content-Type", value: "text/plain" }], cookies: [], content: { size: 2, mimeType: "text/plain", text: "hi" }, redirectURL: "", headersSize: -1, bodySize: 2 },
        cache: {}, timings: { send: 0, wait: 5, receive: 0 },
      }] },
    };
    const imp = await page.evaluate(async (h) => {
      const r = await fetch("/api/v1/import/har", { method: "POST", headers: { "X-ProxyMind": "1", "Content-Type": "application/json" }, body: JSON.stringify({ har: JSON.stringify(h) }) });
      return { status: r.status, body: await r.text() };
    }, har);
    check(imp.status === 200 && /"imported":1/.test(imp.body), `the owner imports history that holds a cookie (${imp.status})`);

    // Invite a viewer.
    await go(page, "admin");
    await page.getByTestId("admin-page").waitFor();
    // The member list loads for the selected project after the page itself: wait for it, then count.
    await page.getByTestId("member-owner").first().waitFor({ timeout: 10000 }).catch(() => {});
    check((await page.getByTestId("member-owner").count()) === 1, "the Members panel lists the owner");
    await page.getByTestId("invite-role").selectOption("viewer");
    const before = await page.getByTestId("invite-url").count() ? await page.getByTestId("invite-url").inputValue() : "";
    await buttonNamed(page, "Create invite").click();
    await page.waitForFunction((old) => (document.querySelector('[data-testid="invite-url"]')?.value ?? "") !== old, before);
    const viewerInvite = await page.getByTestId("invite-url").inputValue();
    const ctxV = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const pv = await newPage(ctxV);
    await pv.goto(viewerInvite);
    await pv.getByLabel("Username", { exact: true }).fill("vera");
    await pv.getByLabel("Password", { exact: true }).fill(PW2);
    await pv.getByLabel("Confirm password").fill(PW2);
    await buttonNamed(pv, "Create account").click();
    await enrolAndSave(pv);
    await appLoaded(pv);
    await pv.getByTestId("tab-account").click();
    check((await pv.getByTestId("account-role").textContent()) === "viewer", "the invited person is a viewer");

    // What a viewer sees: history with the secret hidden, and no way to send.
    await go(pv, "history");
    await pv.getByText("/account").first().waitFor();
    await pv.getByText("/account").first().click();
    await pv.getByTestId("tab-request").click().catch(() => {});
    await sleep(500);
    const html = await pv.content();
    check(!html.includes(COOKIE), "the viewer's history page does not contain the cookie value");
    const viewerDetail = await pv.evaluate(async () => {
      const list = await (await fetch("/api/v1/exchanges")).json();
      const id = list.exchanges[0].id;
      return await (await fetch(`/api/v1/exchanges/${id}`)).text();
    });
    check(!viewerDetail.includes(COOKIE) && viewerDetail.includes("{{secret:"), "the exchange the API gives a viewer has the secret replaced by a placeholder");
    const ownerDetail = await page.evaluate(async () => {
      const list = await (await fetch("/api/v1/exchanges")).json();
      return await (await fetch(`/api/v1/exchanges/${list.exchanges[0].id}`)).text();
    });
    check(ownerDetail.includes(COOKIE), "while the owner sees the real value");
    check((await pv.getByTestId("tab-replay").count()) === 0 && (await pv.getByTestId("tab-fuzzer").count()) === 0, "a viewer's sidebar has no Replay or Fuzzer");
    const attempt = (p, path, body) =>
      p.evaluate(async ([path, body]) => (await fetch(`/api/v1${path}`, { method: "POST", headers: { "X-ProxyMind": "1", "Content-Type": "application/json" }, body: JSON.stringify(body) })).status, [path, body]);
    const replayBody = { url: "http://127.0.0.1:9", raw: "GET / HTTP/1.1\r\nHost: x\r\n\r\n" };
    check((await attempt(pv, "/replay", replayBody)) === 403, "the server refuses a viewer's replay (403)");
    check((await attempt(pv, "/scan/tasks", { url: "http://127.0.0.1:9/" })) === 403, "and a viewer's scan (403)");
    await pv.screenshot({ path: join(SHOTS, "server-10-viewer.png") });

    // Promote: the owner changes the role; the viewer's open page follows without signing in again.
    await page.reload();
    await page.getByTestId("member-role-vera").waitFor();
    await page.getByTestId("member-role-vera").selectOption("tester");
    await page.getByText("vera is now tester").waitFor();
    check(true, "the owner makes the viewer a tester in the Members panel");
    check((await attempt(pv, "/replay", replayBody)) !== 403, "at once the server lets that session send");
    await pv.getByTestId("tab-replay").waitFor({ timeout: 25_000 });
    check(true, "and the open page shows Replay without a new sign-in");

    // Remove: the session ends.
    page.once("dialog", (d) => void d.accept());
    await page.getByTestId("member-remove-vera").click();
    await page.getByText("vera removed").waitFor();
    const gone = await pv.evaluate(async () => (await fetch("/api/v1/status")).status);
    check(gone === 401, `the removed member's session is refused at once (${gone})`);
    await pv.getByTestId("auth-notice").waitFor({ timeout: 25_000 });
    check(true, "and their open page shows the sign-in");
    // The last owner cannot be removed or demoted.
    const lastOwner = await page.evaluate(async () => {
      const members = await (await fetch("/api/v1/auth/members")).json();
      const me = members.find((m) => m.you);
      const r = await fetch(`/api/v1/auth/members/${me.user_id}`, { method: "PUT", headers: { "X-ProxyMind": "1", "Content-Type": "application/json" }, body: JSON.stringify({ role: "viewer" }) });
      return { status: r.status, code: (await r.json()).code };
    });
    check(lastOwner.status === 409 && lastOwner.code === "last_owner", "the last owner cannot be demoted");
    await ctxV.close();
    pages.splice(pages.indexOf(pv), 1);
  });

  // ---- shared work: comments, assignment and presence (ADR-0025 step 4) -----------------------------------------------------
  // Three signed-in browsers in one project: the owner (`page`), a tester (tess) and a viewer (vic). Every wait is on a
  // condition. The tester's page runs with its timers frozen while the owner comments, which shows that what arrives
  // comes from the event stream and not from a timer.
  await section("Shared work: comments, assignment and presence", async () => {
    const api = (p, method, path, body) =>
      p.evaluate(
        async ([method, path, body]) => {
          const r = await fetch(`/api/v1${path}`, { method, headers: { "X-ProxyMind": "1", "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
          const text = await r.text();
          let json = null;
          try { json = JSON.parse(text); } catch { /* not JSON */ }
          return { status: r.status, json, text };
        },
        [method, path, body],
      );
    const SECRET = "Hunter2SecretValue9";
    const here = { width: 1440, height: 900 };

    // Something to talk about: an exchange (the Roles section imported one), two findings and an Organizer item.
    const ex = (await api(page, "GET", "/exchanges")).json.exchanges[0].id;
    const f1 = (await api(page, "POST", "/findings", { title: "Shared IDOR", vuln_class: "idor", severity: "high", description: "first", evidence: [ex] })).json.id;
    const f2 = (await api(page, "POST", "/findings", { title: "Second finding", vuln_class: "bfla", severity: "medium", description: "second", evidence: [ex] })).json.id;
    const org = (await api(page, "POST", "/organizer", { exchange_id: ex, note: "look at this" })).json.id;
    check(Number.isInteger(f1) && Number.isInteger(f2) && f1 !== f2 && Number.isInteger(org), `the owner has two findings (#${f1}, #${f2}) and an Organizer item (#${org}) to talk about`);

    // The tester signs in with a recovery code; the viewer comes in by invite.
    const ctxT = await browser.newContext({ viewport: here });
    let pT = await newPage(ctxT);
    await pT.goto(base);
    await typePassword(pT, "tess", PW2);
    await verifyRecovery(pT, tess.codes[1]);
    await appLoaded(pT);
    const invite = await api(page, "POST", "/auth/invites", { role: "viewer", ttl_hours: 1 });
    check(invite.status === 200 || invite.status === 201, `the owner invites a viewer (${invite.status})`);
    const ctxV = await browser.newContext({ viewport: here });
    const pV = await newPage(ctxV);
    await pV.goto(invite.json.url);
    await pV.getByLabel("Username", { exact: true }).fill("vic");
    await pV.getByLabel("Password", { exact: true }).fill(PW2);
    await pV.getByLabel("Confirm password").fill(PW2);
    await buttonNamed(pV, "Create account").click();
    await enrolAndSave(pV);
    await appLoaded(pV);

    const finding = (id) => `findings/${id}`;
    const comment = (p, text) => p.locator('[data-testid="comment"]', { hasText: text });
    const composer = (p) => p.getByTestId("comment-form");
    const write = async (p, text, audience) => {
      const f = composer(p);
      if (audience) await f.getByTestId("comment-audience").selectOption(audience);
      await f.getByTestId("comment-text").fill(text);
      await f.getByTestId("comment-submit").click();
    };
    for (const p of [page, pT, pV]) await go(p, finding(f1));
    for (const p of [page, pT, pV]) await p.getByTestId("finding-detail").waitFor();
    for (const p of [page, pT]) await p.getByTestId("comment-empty").waitFor();
    check(true, "all three open finding #" + f1 + " with an empty thread");

    // ---- comments ------------------------------------------------------------------------------------------------------
    const frozenAt = Date.now();
    await pT.clock.install({ time: frozenAt });
    await pT.clock.pauseAt(frozenAt + 60_000);
    await write(page, "internal note for the team");
    await comment(pT, "internal note for the team").waitFor();
    await pT.clock.resume();
    check(true, "a comment by the owner appears live for the tester while the tester's timers are frozen");
    const mine = comment(page, "internal note for the team");
    check((await mine.getByTestId("comment-author").textContent()) === "owner", "it names its author");
    check(/owner/.test(await mine.locator(".chip").first().textContent()), "with the author's role as a badge");
    check((await comment(pT, "internal note for the team").getByTestId("comment-audience-chip").textContent()) === "internal", "and is marked internal");
    check((await comment(pT, "internal note for the team").getByTestId("comment-delete").count()) === 0 && (await comment(pT, "internal note for the team").getByTestId("comment-purge").count()) === 0, "a tester has no way to delete or purge another person's comment");
    check((await pV.getByTestId("comment-empty").count()) === 1 && (await pV.getByTestId("comment").count()) === 0, "the viewer sees none of it (internal comments never reach a viewer)");
    check((await pV.getByTestId("comment-audience").count()) === 0, "and has no audience choice (a viewer's comment is always for everyone)");

    // Hostile text is text.
    const hostile = `<img src=x onerror="window.__xss=1"> javascript:alert(1) <a href="javascript:alert(2)">click</a>`;
    await write(page, hostile);
    await comment(pT, "javascript:alert(1)").waitFor();
    const hostileBody = comment(pT, "javascript:alert(1)").getByTestId("comment-body");
    check((await hostileBody.textContent()).includes(`<img src=x onerror="window.__xss=1">`), "a comment with markup shows the markup as text");
    check((await hostileBody.locator("img, a, script, iframe").count()) === 0 && !(await pT.evaluate(() => "__xss" in window)), "and no element, link or script comes out of it");

    // The secret flow: shared text with a password is refused with a redacted preview.
    const secretText = `the admin login uses\npassword=${SECRET}`;
    const f = composer(page);
    await f.getByTestId("comment-audience").selectOption("all");
    await f.getByTestId("comment-text").fill(secretText);
    await f.getByTestId("comment-text").blur();
    await f.getByTestId("comment-warning").waitFor();
    check(true, "the composer warns when text for everyone looks like it holds a secret");
    await f.getByTestId("comment-submit").click();
    await f.getByTestId("comment-secret").waitFor();
    const preview = await f.getByTestId("comment-preview").textContent();
    check(!preview.includes(SECRET) && preview.includes("{{secret:"), "the refusal shows the redacted preview, without the secret");
    check((await page.getByTestId("comment-list").textContent()).includes(SECRET) === false, "nothing was stored yet");
    await f.getByTestId("comment-store-redacted").click();
    await comment(page, "the admin login uses").waitFor();
    const stored = await comment(page, "the admin login uses").getByTestId("comment-body").textContent();
    check(!stored.includes(SECRET) && stored.includes("{{secret:"), "'Store redacted' stores the redacted text");
    check((await comment(page, "the admin login uses").getByTestId("comment-audience-chip").textContent()) === "shared", "as a shared comment");
    check((await page.evaluate(async ([id]) => (await (await fetch(`/api/v1/comments?kind=finding&id=${id}`)).text()).includes("Hunter2SecretValue9"), [f1])) === false, "the owner's own API read has no trace of the secret either");
    await comment(pT, "the admin login uses").waitFor();
    check(!(await pT.getByTestId("comment-list").textContent()).includes(SECRET), "the tester sees it redacted too");
    // "Keep internal": the same text, kept for the team (a working comment is not scanned, by design).
    await f.getByTestId("comment-audience").selectOption("all");
    await f.getByTestId("comment-text").fill(`second try password=${SECRET}`);
    await f.getByTestId("comment-submit").click();
    await f.getByTestId("comment-keep-internal").click();
    await comment(page, "second try").waitFor();
    check((await comment(page, "second try").getByTestId("comment-audience-chip").textContent()) === "internal", "'Keep internal' stores it as an internal comment instead");

    // The viewer sees only the shared one, redacted.
    await comment(pV, "the admin login uses").waitFor();
    check((await pV.getByTestId("comment").count()) === 1, "the viewer sees exactly the one shared comment");
    check(!(await pV.getByTestId("comment-list").textContent()).includes(SECRET) && !(await pV.content()).includes(SECRET), "and the secret is nowhere in the viewer's page");
    check((await pV.getByTestId("comment-purge").count()) === 0 && (await pV.getByTestId("comment-delete").count()) === 0, "a viewer cannot delete or purge anything");
    // A viewer's comment reaches the team live; their own secret goes through the same flow, without "keep internal".
    const fv = composer(pV);
    await fv.getByTestId("comment-text").fill(`is this fixed? password=${SECRET}`);
    await fv.getByTestId("comment-submit").click();
    await fv.getByTestId("comment-secret").waitFor();
    check((await fv.getByTestId("comment-keep-internal").count()) === 0, "a viewer's refusal offers 'store redacted' and no 'keep internal'");
    await fv.getByTestId("comment-store-redacted").click();
    await comment(page, "is this fixed?").waitFor();
    check((await comment(page, "is this fixed?").locator(".chip").first().textContent()).includes("viewer"), "the viewer's comment reaches the owner live, with the viewer role badge");
    check(!(await comment(page, "is this fixed?").textContent()).includes(SECRET), "redacted");

    // Counts on the list, and a mention.
    await go(page, "findings");
    await page.getByTestId(`finding-comments-${f1}`).waitFor();
    check(Number((await page.getByTestId(`finding-comments-${f1}`).textContent()).trim().split(" ")[0]) >= 4, "the Findings list shows the number of comments on a finding");
    await go(page, finding(f1));
    await page.getByTestId("finding-detail").waitFor();
    await composer(pT).getByTestId("comment-text").fill("ping @ow");
    await composer(pT).getByTestId("comment-text").press("End");
    await pT.getByTestId("mention-list").waitFor();
    check((await pT.getByTestId("mention-owner").count()) === 1 && (await pT.getByTestId("mention-tess").count()) === 0, "typing @ow offers the members whose handle starts with it");
    await pT.getByTestId("mention-owner").click();
    check((await composer(pT).getByTestId("comment-text").inputValue()) === "ping @owner ", "choosing one completes the handle");
    await composer(pT).getByTestId("comment-submit").click();
    await page.locator('[data-testid="toast"]', { hasText: "tess mentioned you" }).waitFor();
    check(true, "the owner gets a toast that tess mentioned them (the event names handles, never text)");
    await comment(page, "ping @owner").getByTestId("comment-mention").waitFor();
    check((await comment(page, "ping @owner").getByTestId("comment-mention").textContent()) === "@owner", "and the mention is shown in bold");

    // Edit with history, delete (tombstone), purge.
    const ping = comment(pT, "ping @owner");
    await ping.getByTestId("comment-edit").click();
    await pT.getByTestId("comment-edit-form").getByTestId("comment-text").fill("ping @owner, now edited");
    await pT.getByTestId("comment-edit-form").getByTestId("comment-submit").click();
    await comment(pT, "now edited").getByTestId("comment-edited").waitFor();
    await comment(page, "now edited").getByTestId("comment-edited").waitFor();
    check(true, "an author edits their comment: 'edited' shows for them and, live, for the owner");
    await comment(pT, "now edited").getByTestId("comment-history").click();
    await comment(pT, "now edited").getByTestId("comment-revision").nth(1).waitFor();
    const revs = await comment(pT, "now edited").getByTestId("comment-revision").allTextContents();
    check(revs.length === 2 && revs.some((r) => r.includes("now edited")) && revs.some((r) => r.includes("ping @owner") && !r.includes("now edited")), "the history lists both revisions, the first text and the edit");
    page.once("dialog", (d) => void d.accept());
    await comment(page, "now edited").getByTestId("comment-delete").click();
    await pT.locator('[data-testid="comment"] [data-testid="comment-deleted"]').waitFor();
    check(/Deleted by owner/.test(await pT.getByTestId("comment-deleted").textContent()), "an owner deletes another person's comment: a tombstone with no text appears live for them");
    check(!(await pT.getByTestId("comment-list").textContent()).includes("now edited"), "and the text is gone from the tester's page");
    await comment(page, "javascript:alert(1)").waitFor();
    page.once("dialog", (d) => void d.accept());
    await comment(page, "javascript:alert(1)").getByTestId("comment-purge").click();
    // A purge needs a recent sign-in: answer the dialog if it comes.
    const dialog = page.getByTestId("reauth-dialog");
    await page.waitForFunction(() => document.querySelector('[data-testid="reauth-dialog"]') || document.querySelectorAll('[data-testid="comment-deleted"]').length >= 2);
    if (await dialog.count()) {
      await dialog.getByLabel("Password", { exact: true }).fill(PW3);
      await dialog.getByRole("button", { name: "Sign in again", exact: true }).click();
      await dialog.getByRole("heading", { name: "Two-step verification" }).waitFor();
      await verifyRecovery(dialog, owner.codes[rc++]);
      await dialog.waitFor({ state: "detached" });
    }
    await pT.locator('[data-testid="comment"]', { hasText: "javascript:alert(1)" }).waitFor({ state: "detached" });
    check(true, "an owner purges a comment: it is gone for everyone, live");
    check((await page.getByTestId("comment-deleted").count()) >= 2, "and both tombstones show for the owner");
    // The first tombstone is the purged comment (oldest first); its revisions stay as metadata with the text erased.
    await page.getByTestId("comment-deleted").first().locator("xpath=..").getByTestId("comment-history").click();
    await page.getByTestId("comment-revisions").first().waitFor();
    const erased = await page.getByTestId("comment-revisions").first().textContent();
    check(/text erased/.test(erased) && !erased.includes("javascript"), "the owner's history of a purged comment shows who and when, and no text");

    // A passive-scan lead has a thread too, named by its key so that it outlives a re-scan.
    const har = { log: { version: "1.2", entries: [{
      startedDateTime: new Date().toISOString(), time: 5,
      request: { method: "GET", url: "http://127.0.0.1:9/lead", httpVersion: "HTTP/1.1", headers: [{ name: "Host", value: "127.0.0.1:9" }], queryString: [], cookies: [], headersSize: -1, bodySize: 0 },
      response: { status: 200, statusText: "OK", httpVersion: "HTTP/1.1", headers: [{ name: "Content-Type", value: "text/html" }, { name: "Set-Cookie", value: "sid=abc123; Path=/" }, { name: "Server", value: "Apache/2.2.8 (Ubuntu)" }], cookies: [], content: { size: 40, mimeType: "text/html", text: "<html><body><form action=/x></form></body></html>" }, redirectURL: "", headersSize: -1, bodySize: 40 },
      cache: {}, timings: { send: 0, wait: 5, receive: 0 },
    }] } };
    const imported = await api(page, "POST", "/import/har", { har: JSON.stringify(har) });
    check(imported.status === 200, `the owner imports a page that sets a cookie (${imported.status})`);
    const leads = (await api(page, "GET", "/scan/issues?min_severity=info")).json ?? [];
    console.log(`  (the passive scan has ${leads.length} lead(s) on the imported history)`);
    check(leads.length > 0 && leads.every((l) => /^[0-9a-f]{16}$/.test(l.issue_key)), "the passive scan has leads, each with a 16-digit issue key");
    if (leads.length > 0) {
      await go(page, "issues");
      await page.getByTestId("issue-discuss").first().click();
      await page.getByTestId("issue-thread").waitFor();
      const lead = page.getByTestId("issue-thread");
      await lead.getByTestId("comment-text").fill("lead note <b>bold?</b>");
      await lead.getByTestId("comment-submit").click();
      await lead.locator('[data-testid="comment"]', { hasText: "lead note" }).waitFor();
      check((await lead.getByTestId("comment-body").textContent()) === "lead note <b>bold?</b>" && (await lead.getByTestId("comment-body").locator("b").count()) === 0, "a comment on a scanner lead shows as plain text");
      await page.reload();
      await page.getByTestId("issue-discuss").first().waitFor();
      await page.waitForFunction(() => /1/.test(document.querySelector('[data-testid="issue-discuss"]')?.textContent ?? ""));
      check(true, "the lead's row shows its comment count after a reload (the thread is named by the lead's key)");
    }

    // ---- assignment ----------------------------------------------------------------------------------------------------
    await go(pT, "overview");
    await pT.getByTestId("my-work").waitFor();
    check((await pT.getByTestId("my-work-item").count()) === 0, "the tester's 'My work' is empty at first");
    await go(page, finding(f1));
    await page.getByTestId("finding-detail").getByTestId("assignee").selectOption("tess");
    await pT.locator('[data-testid="my-work-item"]', { hasText: "Finding #" + f1 }).waitFor();
    check(true, "the owner assigns the finding to tess: it appears live in her 'My work'");
    await pT.locator('[data-testid="toast"]', { hasText: `owner assigned you finding #${f1}` }).waitFor();
    check(true, "with a toast that says who assigned it");
    await pT.getByTestId("mywork-badge").waitFor();
    check((await pT.getByTestId("mywork-badge").textContent()) === "1", "and a badge: 1 open for her");
    check((await pT.getByTestId("my-work-open").textContent()).includes("(1)"), "the 'Open' tab of My work counts it");
    // Hand over an Organizer item too, then take it back.
    await go(page, "organizer");
    await page.getByTestId(`assign-organizer-${org}`).getByTestId("assignee").selectOption("tess");
    await pT.locator('[data-testid="my-work-item"]', { hasText: `Organizer #${org}` }).waitFor();
    check((await pT.getByTestId("mywork-badge").textContent()) === "2", "an Organizer item assigned to her shows live too (2 open)");
    await page.getByTestId(`assign-organizer-${org}`).getByTestId("assignee").selectOption("");
    await pT.locator('[data-testid="my-work-item"]', { hasText: `Organizer #${org}` }).waitFor({ state: "detached" });
    check((await pT.getByTestId("mywork-badge").textContent()) === "1", "and unassigning it takes it away live");
    // The tester moves the state; the owner's list shows it; the filter shows only hers.
    await go(pT, finding(f1));
    await pT.getByTestId("finding-detail").getByTestId("assign-state").selectOption("in_progress");
    await go(page, "findings");
    await page.getByTestId(`assignee-tag-finding-${f1}`).filter({ hasText: "In progress" }).waitFor();
    check(true, "the tester moves the state to 'In progress'; the owner's Findings list shows it live");
    await go(pT, "findings");
    await pT.getByTestId(`finding-row-${f2}`).waitFor();
    await pT.getByTestId("assign-filter").selectOption("me");
    await pT.getByTestId(`finding-row-${f2}`).waitFor({ state: "detached" });
    check((await pT.getByTestId(`finding-row-${f1}`).count()) === 1, "the 'assigned to me' filter keeps only her finding");
    await pT.getByTestId("assign-state-filter").selectOption("done");
    await pT.getByTestId(`finding-row-${f1}`).waitFor({ state: "detached" });
    check(true, "and narrows by state");
    await pT.getByTestId("assign-filter").selectOption("");
    // What a viewer does not get.
    await go(pV, "overview");
    await pV.getByRole("heading", { name: "Overview" }).waitFor();
    await go(pV, finding(f1));
    await pV.getByTestId("finding-detail").waitFor();
    check((await pV.locator('[data-testid^="assign"]').count()) === 0 && (await pV.getByTestId("my-work").count()) === 0 && (await pV.getByTestId("mywork-badge").count()) === 0, "a viewer sees no assignment control, no 'My work' and no badge");
    check((await pV.evaluate(async () => (await fetch("/api/v1/assignments")).status)) === 403, "and the server refuses a viewer the list");

    // ---- presence ------------------------------------------------------------------------------------------------------
    const avatar = (p, name) => p.getByTestId(`presence-avatar-${name}`);
    await go(page, finding(f1));
    await go(pT, finding(f1));
    await avatar(page, "tess").waitFor();
    await avatar(pT, "owner").waitFor();
    check(true, "owner and tester see each other's avatar in the header");
    await page.getByTestId(`here-finding-${f1}`).waitFor();
    check(/tess/.test(await page.getByTestId(`here-finding-${f1}`).textContent()), "and on the finding they both have open");
    await go(page, "findings");
    await page.getByTestId(`presence-finding-${f1}`).waitFor();
    check(true, "the Findings list shows who has a finding open beside its row");
    await go(page, finding(f1));
    // Navigation is what is reported: the tester moves to an exchange.
    await go(pT, `history/${ex}`);
    await page.waitForFunction(([n, label]) => document.querySelector(`[data-testid="presence-avatar-${n}"]`)?.getAttribute("title")?.includes(label), ["tess", `History #${ex}`]);
    check(true, `moving to an exchange is reported (the avatar says History #${ex})`);
    await go(pT, finding(f1));
    await page.waitForFunction(([n, label]) => document.querySelector(`[data-testid="presence-avatar-${n}"]`)?.getAttribute("title")?.includes(label), ["tess", `Findings #${f1}`]);
    // Pages that are not about the team's work report nothing: no page name, only "away".
    const sent = [];
    pT.on("request", (r) => r.method() === "PUT" && r.url().includes("/presence") && sent.push(r.postData() ?? ""));
    await go(pT, "account");
    await page.waitForFunction(() => !document.querySelector('[data-testid="presence-avatar-tess"]'));
    check(sent.length >= 1 && sent.every((b) => !/account/.test(b)), "the account page is never named in what is sent");
    check(sent.every((b) => Object.keys(JSON.parse(b)).every((k) => ["presence_id", "page", "object"].includes(k))), "an update holds only presence_id, page and object");
    await go(pT, finding(f1));
    await avatar(page, "tess").waitFor();
    // A hidden tab is "away": it shows no view until it is visible again.
    const visibility = (p, state) =>
      p.evaluate((state) => {
        Object.defineProperty(document, "visibilityState", { configurable: true, get: () => state });
        document.dispatchEvent(new Event("visibilitychange"));
      }, state);
    await visibility(pT, "hidden");
    await avatar(page, "tess").waitFor({ state: "detached" });
    check(true, "a hidden tab is reported as away and the avatar goes");
    await visibility(pT, "visible");
    await avatar(page, "tess").waitFor();
    check(true, "and comes back with the tab");
    // A second tab of the same person is one avatar with "2"; closing it leaves the first.
    const pT2 = await newPage(ctxT);
    await pT2.goto(`${base}/#/${finding(f2)}`);
    await appLoaded(pT2);
    await avatar(page, "tess").locator(".avatar-n").waitFor();
    check((await avatar(page, "tess").locator(".avatar-n").textContent()) === "2", "two tabs are one avatar marked 2");
    await pT2.close();
    pages.splice(pages.indexOf(pT2), 1);
    await avatar(page, "tess").locator(".avatar-n").waitFor({ state: "detached" });
    check((await avatar(page, "tess").count()) === 1, "closing one tab leaves the person present through the other");
    // Closing the last tab: gone.
    await pT.close();
    pages.splice(pages.indexOf(pT), 1);
    await avatar(page, "tess").waitFor({ state: "detached" });
    check(true, "when the tester's tab closes the avatar disappears");
    pT = await newPage(ctxT);
    await pT.goto(`${base}/#/${finding(f1)}`);
    await appLoaded(pT);
    await avatar(page, "tess").waitFor();
    // Opt-out hides a person; they still see the others. Opting back in needs the stream reopened.
    await go(pT, "account");
    await pT.getByTestId("presence-share").waitFor();
    await pT.getByTestId("presence-share").uncheck();
    await avatar(page, "tess").waitFor({ state: "detached" });
    check(true, "a person who opts out in their account disappears from the others' view at once");
    await avatar(pT, "owner").waitFor();
    check(true, "and still sees the others");
    await pT.getByTestId("presence-share").check();
    await go(pT, finding(f1));
    await avatar(page, "tess").waitFor();
    check(true, "turning it back on shows them again (the stream is reopened so an entry is made)");
    // The owner's switch for the whole project.
    await go(page, "projects");
    const pname = (await page.locator('[data-testid^="project-current-"]').first().getAttribute("data-testid")).replace("project-current-", "");
    await page.getByTestId(`project-members-${pname}`).click();
    await page.getByTestId("presence-project").waitFor();
    await page.waitForFunction(() => document.querySelector('[data-testid="presence-project"]')?.checked === true);
    await page.getByTestId("presence-project").uncheck();
    await avatar(pT, "owner").waitFor({ state: "detached" });
    check(true, "the owner's project switch turns presence off for everyone");
    await page.getByTestId("presence-project").check();
    await go(page, finding(f1));
    await avatar(pT, "owner").waitFor();
    await go(pT, finding(f2));
    await avatar(page, "tess").waitFor();
    check(true, "and on again: the owner shows from a reopened stream and the tester from her next move");
    // A viewer never appeared.
    check((await avatar(page, "vic").count()) === 0 && (await avatar(pT, "vic").count()) === 0 && (await pV.getByTestId("presence-avatars").count()) === 0, "the viewer neither appears nor sees anyone");
    check((await pV.evaluate(async () => (await fetch("/api/v1/presence")).status)) === 403, "and the server refuses a viewer the presence list");

    // ---- tidy up so the next sections see the project as before ----------------------------------------------------------
    const members = (await api(page, "GET", "/auth/members")).json;
    const vic = members.find((m) => m.username === "vic");
    if (vic) await api(page, "DELETE", `/auth/members/${vic.user_id}`);
    await ctxV.close();
    pages.splice(pages.indexOf(pV), 1);
    await ctxT.close();
    pages.splice(pages.indexOf(pT), 1);
    await go(page, "overview");
  });

  // ---- several projects on one server (ADR-0023 step 8) -----------------------------------------------------------------
  // Two projects, Atlas and Borax, each with a canary host in its history, and three accounts: alice (owner of Atlas,
  // viewer of Borax), bob (owner of Borax) and carol (a member of nothing). The role is per project, the selected project
  // is in the address (?project=<id>), switching closes the old event stream and leaves nothing of the old project on
  // screen, and the unprefixed address keeps meaning the default project.
  await section("Projects: a switcher, a role per project, nothing of one project on another's screen", async () => {
    const hdrs = { "X-ProxyMind": "1", "Content-Type": "application/json" };
    const callApi = (p, method, path, body) =>
      p.evaluate(
        async ([method, path, body, hdrs]) => {
          const r = await fetch(`/api/v1${path}`, { method, headers: hdrs, body: body === undefined ? undefined : JSON.stringify(body) });
          const text = await r.text();
          let json = null;
          try { json = JSON.parse(text); } catch { /* not JSON */ }
          return { status: r.status, json, text };
        },
        [method, path, body, hdrs],
      );
    // A fresh sign-in for the administrator: creating projects and invites needs one.
    await callApi(page, "POST", "/auth/logout", {});
    await page.reload();
    await page.getByRole("heading", { name: "Sign in" }).waitFor();
    await typePassword(page, "owner", PW3);
    await verifyRecovery(page, owner.codes[rc++]);
    await appLoaded(page);

    const mk = async (name, host) => {
      const r = await callApi(page, "POST", "/projects", { name, roe: `version: 1\nscope:\n  include: ["http://${host}/"]\n` });
      if (r.status !== 201 && r.status !== 200) throw new Error(`creating ${name}: ${r.status} ${r.text}`);
      const id = r.json.id;
      const har = { log: { version: "1.2", entries: [{
        startedDateTime: new Date().toISOString(), time: 5,
        request: { method: "GET", url: `http://${host}/canary`, httpVersion: "HTTP/1.1", headers: [{ name: "Host", value: host }], queryString: [], cookies: [], headersSize: -1, bodySize: 0 },
        response: { status: 200, statusText: "OK", httpVersion: "HTTP/1.1", headers: [{ name: "Content-Type", value: "text/plain" }], cookies: [], content: { size: 2, mimeType: "text/plain", text: "hi" }, redirectURL: "", headersSize: -1, bodySize: 2 },
        cache: {}, timings: { send: 0, wait: 5, receive: 0 },
      }] } };
      const imp = await callApi(page, "POST", `/projects/${id}/import/har`, { har: JSON.stringify(har) });
      if (imp.status !== 200) throw new Error(`importing into ${name}: ${imp.status} ${imp.text}`);
      return id;
    };
    const A = await mk("Atlas", "canary-a.example");
    const B = await mk("Borax", "canary-b.example");
    const invite = async (project, role) => {
      const r = await callApi(page, "POST", "/auth/invites", { role, project_id: project, ttl_hours: 2 });
      if (r.status !== 200) throw new Error(`invite: ${r.status} ${r.text}`);
      return r.json.url;
    };
    // A browser that records every event stream the page opens and whether it was closed.
    const esSpy = () => {
      const Native = window.EventSource;
      window.__es = [];
      window.EventSource = class extends Native {
        constructor(u, o) {
          super(u, o);
          const rec = { url: String(u), closed: false };
          window.__es.push(rec);
          const close = this.close.bind(this);
          this.close = () => {
            rec.closed = true;
            close();
          };
        }
      };
    };
    const joinWith = async (url, username) => {
      const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      await ctx.addInitScript(esSpy);
      const p = await newPage(ctx);
      await p.goto(url);
      await p.getByLabel("Username", { exact: true }).fill(username);
      await p.getByLabel("Password", { exact: true }).fill(PW2);
      await p.getByLabel("Confirm password").fill(PW2);
      await buttonNamed(p, "Create account").click();
      const creds = await enrolAndSave(p);
      return { ctx, page: p, ...creds };
    };
    const alice = await joinWith(await invite(A, "owner"), "alice");
    const bob = await joinWith(await invite(B, "owner"), "bob");
    const carol = await joinWith(await invite(A, "viewer"), "carol");
    await appLoaded(alice.page);
    await appLoaded(bob.page);

    // Alice is also a viewer of Borax; carol is taken out of Atlas, so she belongs to nothing.
    const membersOfA = (await callApi(page, "GET", `/projects/${A}/auth/members`)).json;
    const idOf = (name) => membersOfA.find((m) => m.username === name)?.user_id;
    const put = await callApi(page, "PUT", `/projects/${B}/auth/members/${idOf("alice")}`, { role: "viewer" });
    check(put.status === 200, `an owner of Borax adds alice as a viewer (${put.status})`);
    const del = await callApi(page, "DELETE", `/projects/${A}/auth/members/${idOf("carol")}`);
    check(del.status === 200, `and removes carol from Atlas (${del.status})`);

    // ---- alice: two projects, two roles
    const pa = alice.page;
    await pa.reload();
    await appLoaded(pa);
    await pa.getByTestId("project-switcher").waitFor();
    const names = (await pa.locator('[data-testid="project-switcher"] option').allTextContents()).sort();
    check(JSON.stringify(names) === JSON.stringify(["Atlas", "Borax"]), `alice's switcher lists her two projects and no other (${names.join(", ")})`);
    await pa.waitForFunction(() => new URLSearchParams(window.location.search).get("project"));
    check(true, "with no project in the address, the shell picks one she may open and keeps it in the address");
    const projectParam = (p) => p.evaluate(() => new URLSearchParams(window.location.search).get("project"));
    const asProject = async (p, id) => {
      await p.getByTestId("project-switcher").selectOption(id);
      await p.waitForFunction((x) => new URLSearchParams(window.location.search).get("project") === x, id);
    };
    const canaries = async (p) => ({
      a: (await p.getByText("canary-a.example").count()) > 0,
      b: (await p.getByText("canary-b.example").count()) > 0,
    });

    await asProject(pa, A);
    await go(pa, "history");
    await pa.getByText("canary-a.example").first().waitFor();
    let seen = await canaries(pa);
    check(seen.a && !seen.b, "Atlas selected: its traffic shows and Borax's does not");
    check(!(await pa.evaluate(() => document.body.classList.contains("viewer"))), "alice is an owner in Atlas: write controls are there");
    check((await pa.getByTestId("tab-replay").count()) === 1, "Atlas: her sidebar has Replay");
    check((await projectParam(pa)) === A && new URL(pa.url()).hash === "#/history", "the project is in the address beside the page");
    await go(pa, "findings");
    check((await projectParam(pa)) === A, "going to another page keeps the project in the address");
    const streamsA = await pa.evaluate(() => window.__es.map((s) => ({ url: s.url, closed: s.closed })));
    check(streamsA.some((s) => s.url.includes(`/api/v1/projects/${A}/events`) && !s.closed), "the event stream is Atlas's own");

    // Switch to Borax: the old stream is closed, the new one is Borax's, and Atlas's data is gone from the page.
    await go(pa, "history");
    await pa.getByText("canary-a.example").first().waitFor();
    await asProject(pa, B);
    await pa.getByText("canary-b.example").first().waitFor();
    seen = await canaries(pa);
    check(seen.b && !seen.a, "Borax selected: its traffic shows and Atlas's is gone");
    check(!(await pa.content()).includes("canary-a.example"), "nothing of Atlas is left anywhere in the page");
    const streamsB = await pa.evaluate(() => window.__es.map((s) => ({ url: s.url, closed: s.closed })));
    check(streamsB.filter((s) => s.url.includes(`/projects/${A}/events`)).every((s) => s.closed), "switching closed Atlas's event stream");
    check(streamsB.some((s) => s.url.includes(`/api/v1/projects/${B}/events`) && !s.closed), "and opened Borax's");
    check(streamsB.filter((s) => !s.closed).length === 1, "exactly one stream is open");
    // The back button goes back to the other project, with its own data (the address says which), and forward returns.
    await pa.goBack();
    await pa.waitForFunction((x) => new URLSearchParams(window.location.search).get("project") === x, A);
    await pa.getByText("canary-a.example").first().waitFor();
    check(!(await pa.content()).includes("canary-b.example"), "the back button returns to the other project and shows only its data");
    await pa.goForward();
    await pa.waitForFunction((x) => new URLSearchParams(window.location.search).get("project") === x, B);
    await pa.getByText("canary-b.example").first().waitFor();
    check(!(await pa.content()).includes("canary-a.example"), "and forward returns to Borax with nothing of Atlas");
    check(await pa.evaluate(() => document.body.classList.contains("viewer")), "alice is a viewer in Borax: the page switches to the viewer's controls");
    check((await pa.getByTestId("tab-replay").count()) === 0 && (await pa.getByTestId("tab-fuzzer").count()) === 0, "Borax: no Replay or Fuzzer in her sidebar");
    await go(pa, "account");
    await pa.getByTestId("account-page").waitFor();
    check((await pa.getByTestId("account-role").textContent()) === "viewer", "the account page shows the role in the selected project");
    check((await pa.getByRole("button", { name: "Users & invites" }).count()) === 0, "Borax: a viewer has no users and invites page");
    const replayBody = { url: "http://127.0.0.1:9", raw: "GET / HTTP/1.1\r\nHost: x\r\n\r\n" };
    check((await callApi(pa, "POST", `/projects/${B}/replay`, replayBody)).status === 403, "the server refuses her replay in Borax (403)");
    check((await callApi(pa, "POST", `/projects/${A}/replay`, replayBody)).status !== 403, "and does not in Atlas");

    // A reload keeps the project; the back button returns to the other one.
    await go(pa, "history");
    await pa.reload();
    await pa.getByText("canary-b.example").first().waitFor();
    check((await projectParam(pa)) === B && (await pa.getByTestId("project-switcher").inputValue()) === B, "a reload keeps the selected project");
    check(!(await pa.content()).includes("canary-a.example"), "and still shows nothing of the other");
    await asProject(pa, A);

    // The Projects page: members of a project she owns, no way to manage the one she only views.
    await go(pa, "projects");
    await pa.getByTestId("projects-table").waitFor();
    check((await pa.getByRole("button", { name: "Users & invites" }).count()) === 1, "Atlas: an owner has the users and invites page");
    check((await pa.getByTestId("project-current-Atlas").count()) === 1 && (await pa.getByTestId("project-open-Borax").count()) === 1, "the Projects page marks the current project and offers to open the other");
    check((await pa.getByTestId("project-members-Atlas").count()) === 1 && (await pa.getByTestId("project-members-Borax").count()) === 0, "Members are offered for the project she owns, not the one she views");
    await pa.getByTestId("project-members-Atlas").click();
    await pa.getByTestId("member-alice").waitFor();
    check((await pa.getByTestId("member-carol").count()) === 0 && (await pa.getByTestId("member-bob").count()) === 0, "Atlas's members are Atlas's: not bob, not the removed carol");
    await pa.screenshot({ path: join(SHOTS, "server-11-projects-switcher.png"), fullPage: true });
    await pa.getByTestId("project-open-Borax").click();
    await pa.waitForFunction((x) => new URLSearchParams(window.location.search).get("project") === x, B);
    await pa.getByTestId("project-current-Borax").waitFor();
    check((await pa.getByTestId("project-manage").count()) === 0, "opening another project from the page closes the members panel");

    // ---- bob: only Borax
    const pb = bob.page;
    await pb.reload();
    await appLoaded(pb);
    const bobNames = await pb.locator('[data-testid="project-switcher"] option').allTextContents();
    check(JSON.stringify(bobNames) === JSON.stringify(["Borax"]), `bob's switcher lists only Borax (${bobNames.join(", ")})`);
    await go(pb, "history");
    await pb.getByText("canary-b.example").first().waitFor();
    check(!(await pb.content()).includes("canary-a.example"), "bob never sees Atlas's traffic");
    check((await callApi(pb, "GET", "/projects")).json.map((p) => p.name).join() === "Borax", "GET /projects gives bob only his membership");
    // Atlas's address: the same answer as for a project that does not exist.
    const gone = "0".repeat(24);
    const rA = await callApi(pb, "GET", `/projects/${A}/status`);
    const rG = await callApi(pb, "GET", `/projects/${gone}/status`);
    check(rA.status === 404 && rA.text === rG.text && rA.json.code === "project_not_found", `Atlas's API address answers bob 404 project_not_found, as one that does not exist does (${rA.status})`);
    check((await callApi(pb, "GET", `/projects/${A}/exchanges`)).status === 404, "and so does its traffic");
    await pb.goto(`${base}/?project=${A}#/history`);
    await pb.getByTestId("project-not-found").waitFor();
    check(!(await pb.content()).includes("canary-a.example"), "Atlas's address in the browser shows 'project not found' and nothing of Atlas");
    await pb.getByTestId("open-project-Borax").click();
    await pb.getByText("canary-b.example").first().waitFor();
    check((await projectParam(pb)) === B, "which offers the project he may open");

    // ---- carol: no project at all
    const pc = carol.page;
    await pc.reload();
    await pc.getByRole("heading", { name: "Sign in" }).waitFor(); // removing her from Atlas ended her session
    await typePassword(pc, "carol", PW2);
    await pc.getByRole("heading", { name: "Two-step verification" }).waitFor();
    await verifyRecovery(pc, carol.codes[0]);
    await pc.getByTestId("no-projects").waitFor();
    check(/not a member of any project/.test(await pc.getByTestId("no-projects").textContent()), "carol sees an empty state that says she belongs to no project");
    check(/administrator/.test(await pc.getByTestId("no-projects").textContent()) && /invite/.test(await pc.getByTestId("no-projects").textContent()), "and how to get one (an administrator, an invite)");
    check((await pc.getByTestId("tab-dashboard").count()) === 0 && (await pc.getByTestId("project-switcher").count()) === 0, "with no sidebar and no switcher");
    await pc.screenshot({ path: join(SHOTS, "server-12-no-projects.png") });
    for (const id of [A, B]) {
      const r = await callApi(pc, "GET", `/projects/${id}/status`);
      check(r.status === 404 && r.json.code === "project_not_found", `carol gets 404 for a project's API address (${r.status})`);
    }
    check((await callApi(pc, "GET", "/projects")).json.length === 0, "and GET /projects is empty for her");
    await pc.goto(`${base}/?project=${A}#/history`);
    await pc.getByTestId("no-projects").waitFor();
    check(!(await pc.content()).includes("canary-a.example"), "a project's address in her browser shows the same empty state");

    // ---- the administrator: the default project's unprefixed address still works
    const seenRequests = [];
    const onRequest = (r) => seenRequests.push(r.url());
    page.on("request", onRequest);
    await page.goto(`${base}/#/overview`);
    await page.reload();
    await appLoaded(page);
    await page.getByTestId("project-switcher").waitFor();
    page.off("request", onRequest);
    check(new URLSearchParams(new URL(page.url()).search).get("project") === null, "with no project in the address the default project is meant");
    check(seenRequests.some((u) => u.endsWith("/api/v1/status")) && !seenRequests.some((u) => /\/api\/v1\/projects\/[0-9a-f]{24}\//.test(u)), "and the page uses the unprefixed routes");
    const def = (await callApi(page, "GET", "/projects")).json.find((p) => p.default);
    check(!!def && (await page.getByTestId("project-switcher").inputValue()) === def.id, "the switcher shows the default project as selected");
    await go(page, "history");
    seen = await canaries(page);
    check(!seen.a && !seen.b, "the default project holds neither canary");
    await asProject(page, A);
    await page.getByText("canary-a.example").first().waitFor();
    await asProject(page, def.id);
    await go(page, "history");
    await page.waitForFunction(() => !document.body.textContent.includes("canary-a.example"));
    check(!(await page.content()).includes("canary-a.example"), "switching back to the default project leaves Atlas's data behind");
    // The unprefixed form is still there for scripts.
    check((await callApi(page, "GET", "/status")).status === 200, "the unprefixed API route still answers");
    await page.goto(`${base}/#/overview`);
    await appLoaded(page);

    for (const x of [alice, bob, carol]) {
      await x.ctx.close();
      pages.splice(pages.indexOf(x.page), 1);
    }
  });

  await section("No projects", async () => {
    // A signed-in account that belongs to no project gets an empty state, not a broken app (checked with the list faked
    // empty: the administrator here is a member of several).
    await page.route("**/api/v1/projects", async (route) => {
      if (route.request().method() === "GET") await route.fulfill({ status: 200, contentType: "application/json", body: "[]" });
      else await route.continue();
    });
    await page.reload();
    await page.getByTestId("no-projects").waitFor();
    check((await page.getByTestId("no-projects").textContent()).includes("not a member of any project"), "a signed-in account without a membership gets a clear screen");
    check((await page.getByTestId("no-projects-admin").count()) === 1, "which tells an administrator that they can create one");
    await page.unroute("**/api/v1/projects");
    await page.getByTestId("sign-out").click();
    await page.getByRole("heading", { name: "Sign in" }).waitFor();
    check(true, "with a way to sign out");
  });

  // ---- passkeys (ADR-0022 step 7): Chromium's virtual authenticator (CDP WebAuthn domain) plays the device ----------
  // A passkey belongs to a host name, and the server run here has no --public-url, so its RP id is `localhost`: these
  // sections use http://localhost:PORT (a secure context), not the 127.0.0.1 address of the sections above.
  const lbase = `http://localhost:${port}`;
  /** A fresh browser context whose WebAuthn requests are answered by a virtual platform authenticator. */
  const withAuthenticator = async () => {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const p = await newPage(ctx);
    const cdp = await ctx.newCDPSession(p);
    await cdp.send("WebAuthn.enable");
    const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });
    return { ctx, page: p, cdp, authenticatorId, credentials: async () => (await cdp.send("WebAuthn.getCredentials", { authenticatorId })).credentials };
  };
  const meOf = (p) => p.evaluate(async () => (await fetch("/api/v1/auth/me")).json());
  const statusOf = (p, path = "/api/v1/status") => p.evaluate(async (u) => (await fetch(u)).status, path);
  const adminTab = async (p) => {
    await go(p, "account");
    await p.getByTestId("account-page").waitFor();
    await p.getByRole("button", { name: "Users & invites" }).click();
    await p.getByTestId("admin-page").waitFor();
  };
  const owner2 = { pw: PW3 };
  let ownerDevice = null;
  let tessDevice = null;

  await section("OIDC sign-in: configure a provider, redeem an invite through it, sign in, link and unlink", async () => {
    const clientSecret = "e2e-client-secret-7c1f0b2d9a";
    const idpPort = await freePort();
    const callback = `${base}/api/v1/auth/oidc/callback`;
    const idp = await startFakeProvider({ port: idpPort, redirectUri: callback, clientId: "pm-e2e", clientSecret });
    children.push({ kill: () => idp.server.close() });

    // The owner (password and authenticator, at 127.0.0.1) configures the provider.
    const op = await newPage(await browser.newContext({ viewport: { width: 1440, height: 900 } }));
    const opConsole = [];
    op.on("console", (m) => opConsole.push(m.text()));
    await op.goto(base);
    await typePassword(op, "owner", owner2.pw);
    await verifyTotp(op, owner.secret);
    await appLoaded(op);
    await adminTab(op);
    await op.getByTestId("oidc-add").click();
    await op.getByTestId("oidc-name").fill("Corp SSO");
    await op.getByTestId("oidc-issuer").fill(idp.issuer);
    await op.getByTestId("oidc-client-id").fill("pm-e2e");
    await op.getByTestId("oidc-client-secret").fill(clientSecret);
    await op.getByTestId("oidc-group-claim").fill("groups");
    await op.getByTestId("oidc-group-roles").fill("pm-owners = owner");
    await op.getByTestId("oidc-save").click();
    await op.getByRole("alert").waitFor();
    check(/never owner/.test(await op.getByRole("alert").textContent()), "a group cannot be mapped to owner (the form says so)");
    await op.getByTestId("oidc-group-roles").fill("pm-testers = tester");
    await op.getByTestId("oidc-save").click();
    await op.getByTestId("oidc-provider-row").waitFor();
    check((await op.getByTestId("oidc-secret-cell").textContent()) === "********", "the client secret is shown masked");
    check((await op.getByTestId("oidc-redirect-uri").textContent()).trim() === callback, "the page says which redirect URI to register");
    await op.getByTestId("oidc-test").click();
    await op.getByTestId("oidc-test-result").waitFor();
    check(/answers as ProxyMind needs/.test(await op.getByTestId("oidc-test-result").textContent()), "the test fetches discovery and keys and reports them");
    await op.screenshot({ path: join(SHOTS, "server-oidc-1-admin.png") });
    const apiText = await op.evaluate(async () => (await fetch("/api/v1/auth/oidc/providers")).text());
    check(!apiText.includes(clientSecret), "the provider list from the API holds no client secret");

    // An invite redeemed by signing in with the provider.
    await op.getByTestId("invite-role").selectOption("viewer");
    await op.getByTestId("invite-create").click();
    await op.getByTestId("invite-url").waitFor();
    const ivyInvite = await op.getByTestId("invite-url").inputValue();
    idp.grant = { sub: "sub-ivy", email: "ivy@corp.example", name: "Ivy Invited", username: "ivy", groups: [] };
    const ip = await newPage(await browser.newContext({ viewport: { width: 1440, height: 900 } }));
    await ip.goto(ivyInvite);
    await ip.getByRole("heading", { name: "Join this project" }).waitFor();
    await ip.locator('[data-testid^="oidc-invite-"]').click();
    await appLoaded(ip);
    const ivy = await meOf(ip);
    check(ivy.user.username === "ivy" && ivy.role === "viewer" && ivy.session.auth_method === "oidc", "the invite is redeemed through the provider: a viewer, session method oidc");
    check(!ip.url().includes("code=") && !ip.url().includes("state="), "the address bar holds no code or state afterwards");
    await ip.getByTestId("tab-account").click();
    await ip.getByTestId("identity-row").waitFor();
    check((await ip.getByTestId("identity-email").textContent()) === "ivy@corp.example" && (await ip.getByTestId("identity-provider").textContent()) === "Corp SSO", "her Account page lists the linked identity");
    await ip.screenshot({ path: join(SHOTS, "server-oidc-2-identity.png") });
    // It is her only way in: unlinking is refused.
    ip.once("dialog", (d) => void d.accept());
    await ip.getByTestId("identity-unlink").click();
    await ip.getByRole("alert").waitFor();
    check(/last way to sign in/.test(await ip.getByRole("alert").textContent()), "the last way to sign in cannot be unlinked");

    // Signed out, the sign-in page offers the provider and a linked person gets in with it.
    await ip.getByTestId("account-sign-out").click();
    await ip.getByRole("heading", { name: "Sign in" }).waitFor();
    await ip.locator('[data-testid^="oidc-signin-"]').waitFor();
    check((await ip.locator('[data-testid^="oidc-signin-"]').textContent()).includes("Sign in with Corp SSO"), "the sign-in page offers \"Sign in with Corp SSO\"");
    await ip.screenshot({ path: join(SHOTS, "server-oidc-3-signin.png") });
    await ip.locator('[data-testid^="oidc-signin-"]').click();
    await appLoaded(ip);
    check((await meOf(ip)).user.username === "ivy", "a linked person signs in through the provider");

    // An identity nobody linked is refused, with the way forward.
    idp.grant = { sub: "sub-nobody", email: "nobody@corp.example", name: "Nobody", groups: [] };
    const np = await newPage(await browser.newContext());
    await np.goto(base);
    await np.locator('[data-testid^="oidc-signin-"]').click();
    await np.getByTestId("auth-notice").waitFor();
    check(/ask a project owner for an invite/i.test(await np.getByTestId("auth-notice").textContent()), "an unknown identity is refused: ask an owner for an invite");
    check(!np.url().includes("oidc_error"), "and the error code is taken out of the address bar");
    await np.close();
    pages.pop();

    // The owner links an identity from the Account page (a round trip bound to the session), then unlinks it.
    idp.grant = { sub: "sub-owner", email: "olivia@corp.example", name: "Olivia", groups: [] };
    await go(op, "account");
    await op.getByTestId("account-page").waitFor();
    await op.locator('[data-testid^="oidc-link-"]').click();
    // The tab bar is already there before the round trip starts: wait for what only the finished one shows.
    // The toast only: the Account page's empty list says "No identity linked.", which a plain text match also finds.
    await op.getByTestId("toast").getByText("Identity linked", { exact: true }).waitFor();
    await appLoaded(op);
    await go(op, "account");
    await op.getByTestId("identity-row").waitFor();
    check((await op.getByTestId("identity-email").textContent()) === "olivia@corp.example", "the owner's identity is linked from the Account page");
    await op.screenshot({ path: join(SHOTS, "server-oidc-4-linked.png") });
    op.once("dialog", (d) => void d.accept());
    await op.getByTestId("identity-unlink").click();
    await op.getByText("Identity unlinked").waitFor();
    // The toast comes before the list is read again: give the row a moment to go (it stays if the unlink failed).
    await op.getByTestId("identity-row").first().waitFor({ state: "detached", timeout: 5000 }).catch(() => {});
    check((await op.getByTestId("identity-row").count()) === 0, "and unlinked again (the owner keeps a password and an authenticator)");
    check(idp.bad.length === 0, `the provider saw only well-formed requests: the exact redirect URI and PKCE S256${idp.bad.length ? " (" + idp.bad.join("; ") + ")" : ""}`);
    check(idp.tokens >= 3, "the provider issued tokens for each round trip");
    const everything = [...opConsole, ...consoleText, await op.content(), await ip.content()].join("\n");
    check(!everything.includes(clientSecret), "the client secret appears neither in the console nor in the pages");
  });

  await section("Passkeys: add one, sign in with it, rename it, remove it", async () => {
    // At 127.0.0.1 a passkey cannot work (the RP id is localhost): the sign-in page offers none, the account page says why.
    const wrong = await newPage(await browser.newContext());
    await wrong.goto(base);
    await wrong.getByRole("heading", { name: "Sign in" }).waitFor();
    check((await wrong.getByTestId("passkey-signin").count()) === 0, "at 127.0.0.1 the sign-in page offers no passkey (they are bound to localhost)");
    await wrong.close();
    pages.pop();

    ownerDevice = await withAuthenticator();
    const pk = ownerDevice.page;
    await pk.goto(lbase);
    await pk.getByRole("heading", { name: "Sign in" }).waitFor();
    await pk.getByTestId("passkey-signin").waitFor();
    check(true, "at localhost the sign-in page offers \"Sign in with a passkey\"");
    await pk.screenshot({ path: join(SHOTS, "server-11-passkey-signin.png") });
    await typePassword(pk, "owner", owner2.pw);
    await verifyTotp(pk, owner.secret);
    await appLoaded(pk);
    await pk.getByTestId("tab-account").click();
    await pk.getByTestId("account-page").waitFor();
    check((await pk.getByTestId("passkey-rp").textContent()).trim() === "localhost", "the account page names the host name passkeys are bound to");

    await pk.getByTestId("passkey-name").fill("Test authenticator");
    await pk.getByTestId("passkey-add").click();
    await pk.getByTestId("passkey-row").waitFor();
    check((await pk.getByTestId("passkey-name-cell").textContent()) === "Test authenticator", "a passkey is added and listed under its name");
    const creds = await ownerDevice.credentials();
    check(creds.length === 1 && creds[0].rpId === "localhost" && creds[0].isResidentCredential, "the authenticator holds a discoverable credential for localhost");
    await pk.screenshot({ path: join(SHOTS, "server-12-passkeys.png") });
    const stored = await pk.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }]));
    check(!stored.includes(creds[0].credentialId), "no credential id is in browser storage");

    // Sign out and in again with the passkey: no username, no password.
    await pk.getByTestId("account-sign-out").click();
    await pk.getByRole("heading", { name: "Sign in" }).waitFor();
    await pk.getByTestId("passkey-signin").click();
    await appLoaded(pk);
    const me = await meOf(pk);
    check(me.user.username === "owner" && me.session.auth_method === "passkey" && me.passkey_count === 1, "the passkey signs in as the owner (session method passkey)");
    check((await ownerDevice.credentials())[0].signCount >= 1, "the authenticator's counter moved");

    // Rename.
    await pk.getByTestId("tab-account").click();
    await pk.getByTestId("passkey-rename").click();
    await pk.getByTestId("passkey-rename-input").fill("Work laptop");
    await pk.getByTestId("passkey-rename-save").click();
    await pk.getByTestId("passkey-name-cell").getByText("Work laptop").waitFor();
    check(true, "a passkey can be renamed");

    // Remove (the owner still has a password and an authenticator, so this is allowed), then it no longer signs in.
    pk.once("dialog", (d) => void d.accept());
    await pk.getByTestId("passkey-remove").click();
    await pk.getByText("No passkeys yet.").waitFor();
    check(true, "removing the passkey empties the list");
    await pk.getByTestId("account-sign-out").click();
    await pk.getByRole("heading", { name: "Sign in" }).waitFor();
    await pk.getByTestId("passkey-signin").click();
    await pk.getByRole("alert").waitFor();
    check((await pk.getByRole("alert").textContent()).includes("invalid credentials"), "the removed passkey is refused, with the plain message");
  });

  await section("Require a passkey: accounts without one are sent to add one", async () => {
    const pk = ownerDevice.page;
    // The password still works while the rule is off; add a passkey again, then turn the rule on.
    await pk.reload();
    await typePassword(pk, "owner", owner2.pw);
    await verifyTotp(pk, owner.secret);
    await appLoaded(pk);
    await pk.getByTestId("tab-account").click();
    await pk.getByTestId("passkey-add").click();
    await pk.getByTestId("passkey-row").waitFor();
    await adminTab(pk);
    check((await pk.getByTestId("passkey-rule-text").textContent()).includes("every account must have a passkey"), "the admin page explains the rule");
    await pk.getByTestId("passkey-required-toggle").click();
    await pk.getByText("Passkeys are now required").waitFor();
    check(true, "the administrator requires a passkey");
    await pk.screenshot({ path: join(SHOTS, "server-13-require-passkey.png") });

    // tess has a password and an authenticator but no passkey: she may only add one.
    tessDevice = await withAuthenticator();
    const tp = tessDevice.page;
    await tp.goto(lbase);
    await typePassword(tp, "tess", PW2);
    await verifyTotp(tp, tess.secret);
    await tp.getByTestId("passkey-gate").waitFor();
    check(true, "an account without a passkey is sent to add one after signing in");
    check((await statusOf(tp)) === 403 && (await statusOf(tp, "/api/v1/auth/sessions")) === 403, "and the server refuses everything else to that session (403)");
    await tp.screenshot({ path: join(SHOTS, "server-14-passkey-gate.png") });
    await tp.getByTestId("passkey-add").click();
    await appLoaded(tp);
    check((await statusOf(tp)) === 200, "once a passkey is added the session works normally");

    // The owner has a passkey: a password sign-in is refused with the reason, the passkey works.
    await go(pk, "account");
    await pk.getByTestId("account-page").waitFor();
    await pk.getByTestId("account-sign-out").click();
    await pk.getByRole("heading", { name: "Sign in" }).waitFor();
    await typePassword(pk, "owner", owner2.pw);
    await pk.getByRole("alert").waitFor();
    check((await pk.getByRole("alert").textContent()).includes("signs in with a passkey"), "with passkeys required, an account that has one cannot sign in by password");
    await pk.getByTestId("passkey-signin").click();
    await appLoaded(pk);
    check(true, "the passkey signs in");
  });

  await section("Enrolment link: recover an account with a new passkey", async () => {
    const pk = ownerDevice.page;
    await adminTab(pk);
    pk.once("dialog", (d) => void d.accept());
    await pk.getByTestId("member-recover-tess").click();
    await pk.getByTestId("enrol-link-url").waitFor();
    const url = await pk.getByTestId("enrol-link-url").inputValue();
    check(url.startsWith(`${lbase}/#enrol=pmenr_`), "the owner gets a one-time link on the address they used");
    check((await statusOf(tessDevice.page)) === 401, "making it ended tess's sessions");
    await pk.screenshot({ path: join(SHOTS, "server-15-recovery-link.png") });

    const rc = await withAuthenticator();
    await rc.page.goto(url);
    await rc.page.getByTestId("enrol-link-who").waitFor();
    check((await rc.page.getByTestId("enrol-link-who").textContent()).includes("tess"), "the link's page says whose account it recovers");
    check(!rc.page.url().includes("pmenr_"), "and takes the token out of the address bar");
    await rc.page.getByTestId("passkey-name").fill("Replacement phone");
    await rc.page.getByTestId("auth-submit").click();
    await appLoaded(rc.page);
    const me = await meOf(rc.page);
    check(me.user.username === "tess" && me.session.auth_method === "passkey" && me.passkey_count === 1, "a new passkey recovers the account and signs in");
    // The old passkey is gone, and the link is spent.
    await tessDevice.page.goto(lbase);
    await tessDevice.page.getByTestId("passkey-signin").click();
    await tessDevice.page.getByRole("alert").waitFor();
    check(true, "tess's old passkey no longer signs in");
    const again = await newPage(await browser.newContext());
    await again.goto(url);
    await again.getByTestId("enrol-link-bad").waitFor();
    check(true, "the link works once");
    await again.close();
    pages.pop();
    await rc.page.getByTestId("tab-account").click();
    await rc.page.getByTestId("passkey-row").waitFor();
    check((await rc.page.getByTestId("passkey-name-cell").textContent()) === "Replacement phone", "tess's list holds only the new passkey");
  });

  await section("Setup with a passkey on a new server", async () => {
    const dir2 = mkdtempSync(join(tmpdir(), "pm-ui-e2e-server2-"));
    const project2 = join(dir2, "server.pmproj");
    const port2 = await freePort();
    writeFileSync(join(dir2, "roe.yaml"), `version: 1\nscope:\n  include: ["http://127.0.0.1:9/"]\n`);
    execFileSync(BIN, ["-p", project2, "--home", join(dir2, "home"), "roe", "use", join(dir2, "roe.yaml")], { encoding: "utf8" });
    const server2 = spawn(
      BIN,
      ["-p", project2, "--home", join(dir2, "home"), "serve", "--accounts", "--server-home", join(dir2, "server"), "--listen", `127.0.0.1:${port2}`],
      { stdio: ["pipe", "pipe", "pipe"] },
    );
    children.push(server2);
    let out2 = "";
    let setup2 = "";
    server2.stdout.on("data", (d) => {
      out2 += String(d);
      const m = out2.match(/(http:\/\/\S+#setup=\S+)/);
      if (m) setup2 = m[1];
    });
    server2.stderr.on("data", () => {});
    for (let i = 0; i < 300 && !setup2; i++) await sleep(100);
    if (!setup2) throw new Error("the second server did not print a setup URL");
    const dev = await withAuthenticator();
    await dev.page.goto(setup2.replace("127.0.0.1", "localhost"));
    await dev.page.getByRole("heading", { name: "Create the owner account" }).waitFor();
    check(await dev.page.getByTestId("choice-passkey").isChecked(), "setup offers a passkey first");
    check((await dev.page.getByTestId("auth-password").count()) === 0, "and asks for no password with it");
    await dev.page.screenshot({ path: join(SHOTS, "server-16-setup-passkey.png") });
    await dev.page.getByLabel("Username", { exact: true }).fill("solo");
    await buttonNamed(dev.page, "Create account with a passkey").click();
    await appLoaded(dev.page);
    const me = await meOf(dev.page);
    check(me.user.username === "solo" && me.user.server_admin && me.role === "owner" && me.passkey_count === 1, "the owner is made with a passkey and nothing else (no authenticator app, no recovery codes)");
    await dev.page.getByTestId("tab-account").click();
    await dev.page.getByTestId("account-sign-out").click();
    await dev.page.getByRole("heading", { name: "Sign in" }).waitFor();
    await dev.page.getByTestId("passkey-signin").click();
    await appLoaded(dev.page);
    check(true, "and it signs in with that passkey");
    server2.kill();
  });

  const leaked = consoleText.filter((t) => [PW, PW2, PW3, owner.secret, tess.secret, ...owner.codes, ...tess.codes].some((s) => s && t.includes(s)));
  check(leaked.length === 0, "no secret appears in the browser console");
  check(pageErrors.length === 0, `no uncaught errors in the page${pageErrors.length ? ": " + pageErrors.join(" | ") : ""}`);
  await browser.close();
} catch (e) {
  console.error(e);
  failures++;
} finally {
  for (const c of children) c.kill();
}
console.log(failures ? `\n${failures} check(s) failed` : `\nAll server-mode UI checks passed. Screenshots: ${SHOTS}`);
process.exit(failures ? 1 : 0);
