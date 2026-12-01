// Presence: which of the UI's pages are reported, and what is said about them (ADR-0025 section 3). Pure, no imports,
// so a unit test can load it. The server holds the same fixed list (`PRESENCE_PAGES` in pm-service); a page that is not
// in it is refused with `422 presence_page`, so the UI sends nothing for such a page.

/** The pages the server accepts: the UI's page ids that are about the team's work. */
export const PRESENCE_PAGES: ReadonlySet<string> = new Set([
  "overview", "search", "findings", "evidence", "issues", "scans", "approvals", "audit", "sitemap", "model", "engage",
  "engagement", "intercept", "history", "wshistory", "streams", "rules", "setup", "aiscan", "replay", "fuzzer",
  "workflows", "authz", "collaborator", "organizer", "tools", "checks", "plugins", "library", "sessions", "network",
  "integrations", "trust", "about",
]);

export interface PresenceObjectRef {
  kind: "exchange" | "finding";
  id: number;
}

/** What one tab says it shows: a page of the list and perhaps an exchange or a finding. */
export interface PresenceTarget {
  page: string;
  object?: PresenceObjectRef;
}

/** A positive whole number written in plain digits (the route argument of an exchange or a finding). */
function objectId(arg: string | number | undefined): number | null {
  const s = String(arg ?? "");
  if (!/^[1-9][0-9]{0,15}$/.test(s)) return null;
  const n = Number(s);
  return Number.isSafeInteger(n) ? n : null;
}

/**
 * The target for a UI route: its page id when the page is in the list, with the exchange (History) or finding
 * (Findings) the route opens. `null` for a page that is not reported (the account, administration, project list and
 * assistant pages are about one person). Never a URL, a query, a search text or a title.
 */
export function presenceTarget(page: string, arg?: string | number): PresenceTarget | null {
  if (!PRESENCE_PAGES.has(page)) return null;
  const id = objectId(arg);
  if (id !== null && page === "history") return { page, object: { kind: "exchange", id } };
  if (id !== null && page === "findings") return { page, object: { kind: "finding", id } };
  return { page };
}

/** Whether two targets say the same thing. */
export function sameTarget(a: PresenceTarget | null, b: PresenceTarget | null): boolean {
  if (a === null || b === null) return a === b;
  return a.page === b.page && a.object?.kind === b.object?.kind && a.object?.id === b.object?.id;
}

/** The least time between two updates of one tab (the ADR's "one per second"). */
export const MIN_GAP_MS = 1000;

/** How long to wait before sending an update, given when the last one went out (0 means send now). */
export function sendDelay(now: number, lastSent: number, gap = MIN_GAP_MS): number {
  return Math.max(0, lastSent + gap - now);
}

const LABELS: Record<string, string> = {
  wshistory: "WebSockets",
  aiscan: "AI scan",
  sitemap: "Site map",
  checks: "Custom checks",
  authz: "Authz",
  engage: "Engagement tools",
  engagement: "Scope & rules",
  setup: "Proxy setup",
};

/** A view in words for a tooltip: `Findings #12`, `History #455`, `Organizer`. */
export function viewLabel(v: { page: string; object?: { kind: string; id: number } | null }): string {
  const name = LABELS[v.page] ?? v.page.charAt(0).toUpperCase() + v.page.slice(1);
  return v.object ? `${name} #${v.object.id}` : name;
}

/** The letters for an avatar: the first two of a handle. */
export function initials(name: string): string {
  return name.replace(/[^A-Za-z0-9]/g, "").slice(0, 2).toUpperCase() || "?";
}
