// Integration tests: a real `proxymind ui` and VulnShop.
//   npm run build && PROXYMIND=../../target/debug/proxymind npm test
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import net from "node:net";
import { Client, ApiError, Denied, PendingApproval } from "../dist/index.js";

const BIN = process.env.PROXYMIND ?? new URL("../../../target/debug/proxymind", import.meta.url).pathname;
const skip = !existsSync(BIN) && `no proxymind binary at ${BIN}`;

const freePort = () =>
  new Promise((res) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => res(p));
    });
  });
const waitPort = async (port) => {
  for (let i = 0; i < 300; i++) {
    const ok = await new Promise((res) => {
      const s = net.connect(port, "127.0.0.1", () => (s.end(), res(true)));
      s.on("error", () => res(false));
    });
    if (ok) return;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`nothing on port ${port}`);
};

let pm, url, procs = [];
before(async () => {
  if (skip) return;
  const dir = mkdtempSync(join(tmpdir(), "pm-ts-sdk-"));
  const [shop, ui] = [await freePort(), await freePort()];
  const base = ["-p", join(dir, "p.pmproj"), "--home", join(dir, "home")];
  procs.push(spawn(BIN, [...base, "demo-target", "--listen", `127.0.0.1:${shop}`], { stdio: "ignore" }));
  writeFileSync(join(dir, "roe.yaml"), `version: 1\nscope:\n  include: ["http://127.0.0.1:${shop}/"]\n`);
  execFileSync(BIN, [...base, "roe", "use", join(dir, "roe.yaml")]);
  procs.push(spawn(BIN, [...base, "ui", "--no-proxy", "--listen", `127.0.0.1:${ui}`, "--as", "human:sdk"], { stdio: "ignore" }));
  await waitPort(shop);
  await waitPort(ui);
  url = `http://127.0.0.1:${shop}`;
  pm = await Client.connect({ baseUrl: `http://127.0.0.1:${ui}`, token: readFileSync(join(dir, "home", "api-token"), "utf8").trim() });
});
after(() => procs.forEach((p) => p.kill()));

const get = async (path) => {
  const r = await pm.replay({ url, raw: `GET ${path} HTTP/1.1\r\nHost: shop\r\n\r\n` });
  assert.equal(r.status, "sent");
  return r.exchange_id;
};

test("replay, history and reports", { skip }, async () => {
  const ex = await get("/api/products");
  assert.ok((await pm.history({ path: "/api/products" })).some((e) => e.id === ex));
  assert.match((await pm.exchange(ex)).response, /Coffee/);
  assert.equal((await pm.status()).you_are, "human:sdk");
  assert.match(await pm.report("sarif"), /"version": "2.1.0"/);
  assert.equal((await pm.auditVerify()).intact, true);
  assert.equal((await pm.annotate(ex, { highlight: "blue", comment: "ts" })).highlight, "blue");
  assert.deepEqual((await pm.history({ annotated: true })).map((e) => e.id), [ex]);
  await pm.annotate(ex);
  assert.deepEqual(await pm.wsHistory(), []);
});

test("projects: the list, a project client, and the one 404", { skip }, async () => {
  const list = await pm.projects();
  assert.equal(list.length, 1);
  assert.equal(list[0].role, "owner");
  const p = pm.project(list[0].id);
  // The same operation under the canonical path as under the legacy one.
  assert.equal((await p.status()).you_are, "human:sdk");
  assert.deepEqual((await p.history()).map((e) => e.id), (await pm.history()).map((e) => e.id));
  // A project client keeps its prefix for a server route's sibling too: `projects()` is never prefixed.
  assert.equal((await p.projects()).length, 1);
  assert.throws(() => pm.project("../etc"), /not a project id/);
  const other = pm.project("0".repeat(24));
  await assert.rejects(other.status(), (e) => e instanceof ApiError && e.status === 404);
});

test("scans, tools and errors", { skip }, async () => {
  const ex = await get("/greet?name=ann");
  assert.ok((await pm.scanActive(ex)).issues.some((i) => i.check === "ssti"));
  assert.equal((await pm.decode("JTNDc2NyaXB0JTNF")).at(-1).output, "<script>");
  const plugins = await pm.plugins();
  assert.deepEqual(plugins.plugins, []);
  assert.ok(typeof plugins.sandbox.summary === "string");
  await assert.rejects(pm.pluginCheck("missing", ex), (e) => e instanceof ApiError && e.status === 404);
  await assert.rejects(pm.exchange(999999), (e) => e instanceof ApiError && e.status === 404);
  await assert.rejects(pm.replay({ url: "http://example.org", raw: "GET / HTTP/1.1\r\nHost: example.org\r\n\r\n" }), Denied);
});

test("approvals", { skip }, async () => {
  const raw = 'POST /api/orders HTTP/1.1\r\nHost: shop\r\nContent-Type: application/json\r\n\r\n{"product_id":1,"qty":1}';
  // A human's POST is allowed outright under the default rules; DELETE needs approval.
  const del = "DELETE /api/orders/1001 HTTP/1.1\r\nHost: shop\r\n\r\n";
  let pending;
  try {
    await pm.replay({ url, raw: del });
  } catch (e) {
    pending = e;
  }
  assert.ok(pending instanceof PendingApproval, String(pending));
  await pm.approve(pending.approvalId);
  assert.equal(await pm.waitForApproval(pending.approvalId, 5000, 100), "approved");
  assert.equal((await pm.replay({ url, raw: del, approval_id: pending.approvalId })).status, "sent");
  assert.equal((await pm.replay({ url, raw, fix_content_length: true })).status, "sent");
});

test("HAR, cURL, search and site map", { skip }, async () => {
  const ex = await get("/api/products");
  const cmd = await pm.curl(ex);
  assert.ok(cmd.startsWith("curl "));
  assert.equal((await pm.curlParse(cmd)).url, url);
  const har = await pm.exportHar({ ids: [ex] });
  har.log.entries[0].request.url = "https://elsewhere.test/ts-copied";
  assert.equal((await pm.importHar(JSON.stringify(har))).imported, 1);
  assert.equal((await pm.history({ source: "import", path: "/ts-copied" })).length, 1);
  assert.ok((await pm.search("coffee", { part: "response" })).hits.length > 0);
  assert.ok((await pm.siteMap()).some((s) => s.origin === url));
  const item = await pm.organizerAdd(ex, "ts note");
  await pm.organizerUpdate(item.id, { status: "postponed" });
  assert.deepEqual((await pm.organizer("postponed")).map((i) => i.id), [item.id]);
  await pm.organizerDelete(item.id);
  assert.ok((await pm.engageAnalyze({ in_scope: false })).requests > 0);
  assert.ok("framable" in (await pm.clickjacking(ex)));
  const post = await pm.requestTransform("GET /a?x=1 HTTP/1.1\r\nHost: h\r\n\r\n");
  assert.ok(post.startsWith("POST /a ") && post.endsWith("x=1"));
  assert.ok((await pm.requestTransform(post, "json")).endsWith('{"x":"1"}'));
  assert.ok("hits" in (await pm.searchWs("anything")));
  assert.ok((await pm.code(ex, "javascript")).includes("await fetch("));
  const one = { url, raw: "GET /api/products HTTP/1.1\r\nHost: shop\r\n\r\n" };
  assert.deepEqual((await pm.replayGroup([one, one])).results.map((r) => r.status), [200, 200]);
  assert.ok((await pm.matchReplacePresets()).some((p) => p.id === "remove_scripts"));
  await pm.customCheckSave("id: products-ok\ntitle: Products answer\nseverity: info\nrun: per_request\nrequest:\n  add_query: {x: \"1\"}\nmatch:\n  status: [200]\n");
  assert.equal((await pm.customScan(ex, { checks: ["products-ok"] })).findings.length, 1);
  // Workflows: save a two-step chain, run it, read the run back.
  await pm.workflowCreate("ts-products", [
    { type: "send", url, raw: "GET /api/products HTTP/1.1\r\nHost: shop\r\n\r\n" },
    { type: "assert", status: "200", message: "products answer" },
  ], "sdk test");
  assert.ok((await pm.workflows()).some((w) => w.name === "ts-products"));
  const wr = await pm.workflowRun("ts-products");
  assert.deepEqual([wr.status, wr.sends], ["ok", 1]);
  assert.equal((await pm.workflowRunGet(wr.id)).steps[1].kind, "assert");
  assert.equal((await pm.workflowRuns({ workflow: "ts-products", limit: 5 }))[0].id, wr.id);
});

test("rules of engagement, discovery and GraphQL", { skip }, async () => {
  const current = await pm.roe();
  await assert.rejects(pm.checkRoe("version: 1\nscope:\n  include: []\n"), ApiError);
  assert.equal((await pm.setRoe(current.text + "engagement:\n  name: ts\n")).summary.engagement.name, "ts");
  await pm.setRoe(current.text);
  const d = await pm.discover(`${url}/`, { words: [".git/config", "nothing-here"] });
  assert.deepEqual(d.found.map((f) => f.url), [`${url}/.git/config`]);
  const g = await pm.graphqlImport({ url: `${url}/graphql`, fetch: true });
  assert.deepEqual(g.operations.map((o) => o.name), ["me", "invoice", "products"]);
});

test("live events", { skip }, async () => {
  const ac = new AbortController();
  const it = pm.events(ac.signal);
  const first = (await it.next()).value;
  assert.equal(typeof first.exchanges, "number");
  ac.abort();
});
