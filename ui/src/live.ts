import { useEffect, useRef, useState } from "react";
import { apiUrl, type Counters } from "./api";

/**
 * The UI's one server-event connection (ADR-0018). `connectLive` opens a single EventSource for every topic the
 * UI reacts to and fans events out to subscribers; pages never open their own. Events say that something
 * changed (ids only), so a page refetches what it shows through the normal API.
 */

/** Topics the server publishes (the `counters` event is handled by `connectLive`'s caller). */
export type LiveTopic =
  | "exchanges"
  | "findings"
  | "approvals"
  | "audit"
  | "intercept"
  | "collaborator"
  | "websockets"
  | "scans"
  | "proofs"
  | "fuzzer"
  | "ai_scan"
  | "plugins"
  | "streams"
  | "workflows"
  | "project"
  | "comments"
  | "assignments"
  | "presence";

const TOPICS: LiveTopic[] = [
  "exchanges",
  "findings",
  "approvals",
  "audit",
  "intercept",
  "collaborator",
  "websockets",
  "scans",
  "proofs",
  "fuzzer",
  "ai_scan",
  "plugins",
  "streams",
  "workflows",
  "project",
  "comments",
  "assignments",
  "presence",
];

/** What a subscriber gets: a typed event with its parsed JSON, or `resync` (refetch everything you show). */
export type LiveEvent = { topic: LiveTopic; data: Record<string, unknown> } | { topic: "resync"; data: { missed?: number } };

interface Subscriber {
  topics: ReadonlySet<LiveTopic>;
  fn: (e: LiveEvent) => void;
}

const subscribers = new Set<Subscriber>();

/** Delivers to subscribers of the topic; `resync` goes to everyone. A throwing handler does not stop the others. */
function dispatch(e: LiveEvent) {
  for (const s of [...subscribers]) {
    if (e.topic !== "resync" && !s.topics.has(e.topic)) continue;
    try {
      s.fn(e);
    } catch (err) {
      console.error("live event handler failed:", err);
    }
  }
}

/**
 * Opens the connection (call once, after sign-in) and returns a function that closes it. `onCounters` gets the nav
 * counters, `onState` whether the stream is up. EventSource reconnects by itself; every open after the first
 * counts as a resync, since events published while it was down are not replayed. `onHello` gets the `presence_id` of
 * each new stream (`null` when this stream is not shown in presence) with `true`, and `(null, false)` when a stream
 * ended; the hello is not a bus event.
 */
export function connectLive(
  onCounters: (c: Counters) => void,
  onState: (up: boolean) => void,
  onHello?: (presenceId: string | null, hello: boolean) => void,
): () => void {
  let es: EventSource;
  let opened = false;
  let closed = false;
  const open = () => {
    const mine = new EventSource(apiUrl("/events?topics=counters,all"));
    es = mine;
    // Nothing of a stream that was replaced reaches the page.
    const live = (fn: (e: MessageEvent) => void) => (e: Event) => {
      if (mine === es) fn(e as MessageEvent);
    };
    mine.addEventListener("counters", live((e) => onCounters(JSON.parse(e.data))));
    for (const topic of TOPICS) {
      mine.addEventListener(
        topic,
        live((e) => {
          try {
            dispatch({ topic, data: JSON.parse(e.data) });
          } catch {
            dispatch({ topic: "resync", data: {} }); // an event we cannot read: refetch instead of guessing
          }
        }),
      );
    }
    mine.addEventListener(
      "hello",
      live((e) => {
        let id: string | null = null;
        try {
          const v = JSON.parse(e.data)?.presence_id;
          id = typeof v === "string" ? v : null;
        } catch {
          // an unreadable hello means no presence id
        }
        onHello?.(id, true);
      }),
    );
    mine.addEventListener(
      "resync",
      live((e) => {
        let data: { missed?: number } = {};
        try {
          data = JSON.parse(e.data);
        } catch {
          // the resync itself is what matters
        }
        dispatch({ topic: "resync", data });
      }),
    );
    mine.onopen = () => {
      if (mine !== es) return;
      onState(true);
      if (opened) dispatch({ topic: "resync", data: {} });
      opened = true;
    };
    // Server mode: the server sends `role` when this account's role changed and closes the stream when the session
    // or membership ended; the app then reads who it is again (a lost session shows the sign-in).
    mine.addEventListener("role", live(() => window.dispatchEvent(new Event("pm-role-changed"))));
    mine.onerror = () => {
      if (mine !== es) return;
      onState(false);
      onHello?.(null, false); // the old stream's presence id is gone; a reconnect brings a new `hello`
      window.dispatchEvent(new Event("pm-role-changed"));
    };
  };
  open();
  reopenCurrent = () => {
    if (closed) return;
    es.close();
    onHello?.(null, false);
    open();
  };
  return () => {
    closed = true;
    es.close();
    reopenCurrent = null;
  };
}

/** The one open connection's replacement hook (see `reopenLive`). */
let reopenCurrent: (() => void) | null = null;

/**
 * Closes the event stream and opens a new one. A presence entry is made when a stream opens, so a person who turns
 * their presence (or the project's switch) back on needs a new stream to appear. The new open counts as a resync.
 */
export function reopenLive() {
  reopenCurrent?.();
}

/** Calls `handler` for events of these topics (and for every `resync`). The latest handler is always used. */
export function useLiveEvent(topics: LiveTopic[], handler: (e: LiveEvent) => void) {
  const latest = useRef(handler);
  latest.current = handler;
  const key = topics.join(",");
  useEffect(() => {
    const s: Subscriber = { topics: new Set(key.split(",") as LiveTopic[]), fn: (e) => latest.current(e) };
    subscribers.add(s);
    return () => {
      subscribers.delete(s);
    };
  }, [key]);
}

/**
 * A number that goes up whenever one of these topics has an event (or on resync), for `useLoad` dependency
 * lists: `useLoad(load, [tick])` refetches on each change.
 */
export function useLiveTick(topics: LiveTopic[]): number {
  const [tick, setTick] = useState(0);
  useLiveEvent(topics, () => setTick((t) => t + 1));
  return tick;
}
