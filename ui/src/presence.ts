// Presence in the UI (ADR-0025 section 3, step 4): who else is on which page, from the event stream. Nothing here polls.
//
// * The stream's first event is `hello { presence_id }` (live.ts hands it to `setPresenceId`); the id is `null` when this
//   stream is not shown (single-user mode, the person's opt-out, the project's switch).
// * `GET /presence` is read once when a stream says hello and again on `resync`; after that the `presence` topic's
//   events keep the rows up to date.
// * The tab says what it shows with `PUT /presence { presence_id, page, object? }` only when the view changes (page, the
//   exchange or finding, or the tab being hidden: `page: null`), one a second at most. The one setTimeout here is the
//   one-shot that holds the newest change until that second is over; it never re-arms itself.
import { useEffect, useSyncExternalStore } from "react";
import { api, ApiError } from "./api";
import type { PresenceList, PresenceRow } from "./api-types.gen";
import { reopenLive, useLiveEvent } from "./live";
import { presenceTarget, sameTarget, sendDelay, type PresenceTarget } from "./presencemap";

export interface PresenceState {
  /** The id of this tab's stream; null when it has none (no entry is made for it). */
  id: string | null;
  /** Whether the project shows presence at all (`GET /presence`). */
  enabled: boolean;
  /** Everyone present with a visible tab, as of the last read and the events since. */
  rows: PresenceRow[];
}

let state: PresenceState = { id: null, enabled: false, rows: [] };
const listeners = new Set<() => void>();
const set = (next: Partial<PresenceState>) => {
  state = { ...state, ...next };
  for (const l of [...listeners]) l();
};
const subscribe = (l: () => void) => {
  listeners.add(l);
  return () => {
    listeners.delete(l);
  };
};

/** The presence state, re-rendering when it changes. */
export function usePresence(): PresenceState {
  return useSyncExternalStore(subscribe, () => state);
}

// ---- reporting this tab's view ---------------------------------------------------------------------------------------

/** What the tab wants shown: a target, or null while hidden. `undefined`: nothing decided yet. */
let want: PresenceTarget | null | undefined;
let sentKey = "";
let lastSent = 0;
let timer: ReturnType<typeof setTimeout> | undefined;
let reopens = 0;

const bodyOf = (id: string, t: PresenceTarget | null) =>
  t === null ? { presence_id: id, page: null } : { presence_id: id, page: t.page, ...(t.object ? { object: t.object } : {}) };

function send() {
  timer = undefined;
  const id = state.id;
  if (!id || want === undefined) return;
  const body = bodyOf(id, want);
  const key = JSON.stringify(body);
  if (key === sentKey) return;
  sentKey = key;
  lastSent = Date.now();
  api
    .put("/presence", body)
    .then(() => {
      reopens = 0;
    })
    .catch((e) => {
      sentKey = ""; // say it again at the next change
      // 404: the server dropped this stream's entry (it was swept); a new stream brings a new id. Not more than a few
      // times in a row, so a refusal that keeps coming cannot make a loop.
      if (e instanceof ApiError && e.status === 404 && reopens < 3) {
        reopens++;
        reopenLive();
      }
    });
}

function flush(now: boolean) {
  if (!state.id || want === undefined) return;
  if (JSON.stringify(bodyOf(state.id, want)) === sentKey) return;
  clearTimeout(timer);
  const wait = now ? 0 : sendDelay(Date.now(), lastSent);
  if (wait <= 0) send();
  else timer = setTimeout(send, wait);
}

/** Says what this tab shows (null: hidden). Sent when it differs from what was last sent, no more than once a second. */
export function reportPresence(target: PresenceTarget | null) {
  if (want !== undefined && sameTarget(want, target)) return;
  want = target;
  flush(false);
}

// ---- the rows ----------------------------------------------------------------------------------------------------------

/** Reads who is here now (and whether the project shows presence at all). */
export function refreshPresence(myUser: string | null) {
  api
    .get<PresenceList>("/presence")
    .then((l) => set({ enabled: l.enabled, rows: l.rows.map((r) => ({ ...r, you: r.user === myUser || r.you })) }))
    .catch(() => {
      // A person who may not use presence (a role that changed) gets a 403: nothing to show.
      set({ enabled: false, rows: [] });
    });
}

/**
 * The stream's `hello` (`hello` true): its presence id, or null when this tab is not shown (an opted-out person still
 * sees the others, so the rows are read either way). A new id is told the view at once. `hello` false: the stream ended
 * and its id is gone; the rows stay until the next hello.
 */
export function setPresenceId(id: string | null, hello: boolean, myUser: string | null) {
  if (id !== state.id) {
    sentKey = "";
    lastSent = 0;
    clearTimeout(timer);
    timer = undefined;
    set({ id });
  }
  if (!hello) return;
  refreshPresence(myUser);
  if (id) flush(true);
}

/** Forgets everything (sign-out, a project switch). */
export function resetPresence() {
  clearTimeout(timer);
  timer = undefined;
  want = undefined;
  sentKey = "";
  lastSent = 0;
  reopens = 0;
  set({ id: null, enabled: false, rows: [] });
}

/**
 * Keeps the rows from the `presence` topic and `resync` (which refetch the list). `active` is false where presence is not
 * shown to this person (single-user mode, a viewer): nothing is read then. `myUser` is this account's id.
 */
export function usePresenceSync(active: boolean, myUser: string | null) {
  useLiveEvent(["presence"], (e) => {
    if (!active) return;
    if (e.topic === "resync") {
      if (state.id) refreshPresence(myUser);
      return;
    }
    const user = typeof e.data.user === "string" ? e.data.user : null;
    const name = typeof e.data.name === "string" ? e.data.name : null;
    const views = Array.isArray(e.data.views) ? (e.data.views as PresenceRow["views"]) : null;
    if (!user || !name || !views) return refreshPresence(myUser);
    const rest = state.rows.filter((r) => r.user !== user);
    const rows = views.length === 0 ? rest : [...rest, { user, name, views, you: user === myUser }];
    set({ rows: rows.sort((a, b) => a.name.localeCompare(b.name)) });
  });
}

/**
 * Reports the page the person is on (`page` and the route's `arg`) while `active`, and `null` while the tab is hidden.
 * Pages outside the list send nothing at all (they are reported as "no view": the previous one is not left standing,
 * so the person is shown as being on no page of the team's work).
 */
export function usePresenceReporter(active: boolean, page: string, arg: string | number | undefined) {
  const { id } = usePresence();
  useEffect(() => {
    if (!active) return;
    const apply = () => {
      if (document.visibilityState === "hidden") return reportPresence(null);
      const t = presenceTarget(page, arg);
      reportPresence(t ?? null);
    };
    apply();
    document.addEventListener("visibilitychange", apply);
    return () => document.removeEventListener("visibilitychange", apply);
  }, [active, page, arg, id]);
}

/** The handles of the others who have this exchange or finding open right now. */
export function usePresenceHere(kind: "exchange" | "finding", objectId: number): string[] {
  const { rows } = usePresence();
  return rows.filter((r) => !r.you && r.views.some((v) => v.object?.kind === kind && v.object.id === objectId)).map((r) => r.name);
}
