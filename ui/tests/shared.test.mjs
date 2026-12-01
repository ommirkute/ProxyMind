// Unit tests for src/presencemap.ts and src/mentions.ts (ADR-0025 step 4). Run with `npm run test:unit`.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as P from "../src/presencemap.ts";
import * as M from "../src/mentions.ts";

let failures = 0;
const test = (name, fn) => {
  try {
    fn();
    console.log(`  ok   ${name}`);
  } catch (e) {
    failures++;
    console.log(`  FAIL ${name}\n       ${e.message.split("\n").join("\n       ")}`);
  }
};

// ---- presence: the page list and the route mapping --------------------------------------------------------------------

test("the page list is the server's list", () => {
  // The Rust list is the source of truth: read it from the source so the two cannot drift apart.
  const rust = readFileSync(new URL("../../crates/pm-service/src/presence.rs", import.meta.url), "utf8");
  const block = rust.match(/pub const PRESENCE_PAGES: \[&str; \d+\] = \[([\s\S]*?)\];/);
  assert.ok(block, "PRESENCE_PAGES not found in presence.rs");
  const server = [...block[1].matchAll(/"([a-z]+)"/g)].map((m) => m[1]).sort();
  assert.deepEqual([...P.PRESENCE_PAGES].sort(), server);
});

test("a page of the list is reported by its id", () => {
  assert.deepEqual(P.presenceTarget("organizer"), { page: "organizer" });
  assert.deepEqual(P.presenceTarget("issues", "abc"), { page: "issues" });
  assert.deepEqual(P.presenceTarget("replay", 12), { page: "replay" });
});

test("pages about one person or outside the list send nothing", () => {
  for (const page of ["account", "admin", "projects", "assistant", "nope", "", "__proto__", "constructor"]) {
    assert.equal(P.presenceTarget(page), null, page);
  }
});

test("History carries the exchange, Findings the finding", () => {
  assert.deepEqual(P.presenceTarget("history", "455"), { page: "history", object: { kind: "exchange", id: 455 } });
  assert.deepEqual(P.presenceTarget("findings", 12), { page: "findings", object: { kind: "finding", id: 12 } });
});

test("an argument that is not a positive whole number is no object", () => {
  for (const arg of ["0", "-1", "1.5", "1e3", "12abc", " 12", "0x10", "99999999999999999999", "", undefined]) {
    assert.deepEqual(P.presenceTarget("history", arg), { page: "history" }, String(arg));
  }
});

test("a target is never more than a page and an object", () => {
  const t = P.presenceTarget("history", "7?q=secret");
  assert.deepEqual(Object.keys(t), ["page"]);
  assert.equal(JSON.stringify(P.presenceTarget("findings", "3")).includes("http"), false);
});

test("targets compare by page and object", () => {
  const a = P.presenceTarget("history", "1");
  assert.ok(P.sameTarget(a, P.presenceTarget("history", "1")));
  assert.ok(!P.sameTarget(a, P.presenceTarget("history", "2")));
  assert.ok(!P.sameTarget(a, P.presenceTarget("history")));
  assert.ok(!P.sameTarget(a, P.presenceTarget("findings", "1")));
  assert.ok(P.sameTarget(null, null));
  assert.ok(!P.sameTarget(a, null));
});

test("updates are spaced one second apart", () => {
  assert.equal(P.sendDelay(10_000, 0), 0);
  assert.equal(P.sendDelay(10_000, 9_900), 900);
  assert.equal(P.sendDelay(10_000, 9_000), 0);
  assert.equal(P.sendDelay(10_000, 10_000), 1000);
});

test("labels and initials", () => {
  assert.equal(P.viewLabel({ page: "findings", object: { kind: "finding", id: 12 } }), "Findings #12");
  assert.equal(P.viewLabel({ page: "wshistory" }), "WebSockets");
  assert.equal(P.viewLabel({ page: "organizer" }), "Organizer");
  assert.equal(P.initials("alice"), "AL");
  assert.equal(P.initials("t"), "T");
  assert.equal(P.initials("..."), "?");
});

// ---- mentions ----------------------------------------------------------------------------------------------------------

test("handles are found as the server finds them", () => {
  assert.deepEqual(M.mentionHandles("hi @Tess and @owner."), ["tess", "owner"]);
  assert.deepEqual(M.mentionHandles("@a@b mail me@example.com"), ["a"]);
  assert.deepEqual(M.mentionHandles("@tess @TESS @tess"), ["tess"]);
  assert.deepEqual(M.mentionHandles("@-x @_y @ z"), []);
  assert.deepEqual(M.mentionHandles("(@tess)"), ["tess"]);
  assert.deepEqual(M.mentionHandles("@tess.smith, then @bo-"), ["tess.smith", "bo"]);
});

test("the mention being typed is found at the caret", () => {
  assert.deepEqual(M.mentionQuery("hello @te", 9), { start: 6, query: "te" });
  assert.deepEqual(M.mentionQuery("@", 1), { start: 0, query: "" });
  assert.deepEqual(M.mentionQuery("hello @te more", 9), { start: 6, query: "te" });
  assert.equal(M.mentionQuery("mail me@te", 10), null);
  assert.equal(M.mentionQuery("no mention", 5), null);
  assert.equal(M.mentionQuery("@tess done", 10), null);
});

test("completing a mention puts the handle and a space where the typing was", () => {
  assert.deepEqual(M.completeMention("hello @te", 6, 9, "tess"), { text: "hello @tess ", caret: 12 });
  assert.deepEqual(M.completeMention("a @t b", 2, 4, "tess"), { text: "a @tess  b", caret: 8 });
});

test("suggestions start with the prefix, then contain it", () => {
  const hs = ["owner", "tess", "vera", "ester"];
  assert.deepEqual(M.suggestHandles(hs, "te"), ["tess", "ester"]);
  assert.deepEqual(M.suggestHandles(hs, ""), hs);
  assert.deepEqual(M.suggestHandles(hs, "zz"), []);
  assert.deepEqual(M.suggestHandles(hs, "", 2), ["owner", "tess"]);
});

test("a text is cut at resolved mentions only, and all of it stays text", () => {
  const parts = M.splitMentions("hi @tess, see <img src=x onerror=alert(1)> and @nobody", ["tess"]);
  assert.deepEqual(parts.filter((p) => p.mention).map((p) => p.text), ["@tess"]);
  assert.equal(parts.map((p) => p.text).join(""), "hi @tess, see <img src=x onerror=alert(1)> and @nobody");
  assert.deepEqual(M.splitMentions("", ["tess"]), []);
  assert.deepEqual(M.splitMentions("@tess.", ["tess"]).map((p) => [p.text, p.mention]), [["@tess", true], [".", false]]);
});

// ---- the text of other people is text (ADR-0025 F-39, security review of 3.4) ------------------------------------------------

test("no file of the shared-work UI turns text into markup, a link, a script or a poll", () => {
  const files = ["commentparts.tsx", "assignparts.tsx", "sharedwork.tsx", "presenceparts.tsx", "presence.ts", "presencemap.ts", "mentions.ts"];
  const banned = [
    [/dangerouslySetInnerHTML/, "dangerouslySetInnerHTML"],
    [/\.innerHTML|\.outerHTML|insertAdjacentHTML|document\.write/, "an HTML sink"],
    [/\beval\(|new Function\(/, "eval"],
    [/<a[\s>]|href\s*=|window\.open|location\.(href|assign|replace)/, "a link or navigation from text"],
    [/setInterval\(/, "a poll"],
    [/localStorage|sessionStorage/, "browser storage of shared text"],
  ];
  for (const f of files) {
    const src = readFileSync(new URL(`../src/${f}`, import.meta.url), "utf8")
      .split("\n")
      .filter((l) => !l.trim().startsWith("//") && !l.trim().startsWith("*"))
      .join("\n");
    for (const [re, what] of banned) assert.ok(!re.test(src), `${f} uses ${what}`);
  }
});

console.log(failures ? `\n${failures} test(s) failed` : "\nAll shared-work unit tests passed");
process.exit(failures ? 1 : 0);
