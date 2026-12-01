// Shared work in the UI (ADR-0025 step 4): the assignments of the project, the people they can go to, and the toasts for
// work handed to you and for mentions. Assignment is for owners and testers of a project server: in single-user mode and for a
// viewer nothing is loaded and nothing is shown (the server would refuse a viewer anyway). Everything is event driven: the
// `assignments` topic refetches the list, `resync` refetches it too; there is no timer.
import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from "react";
import { api, toast } from "./api";
import type { AssignableMember, AssignmentView } from "./api-types.gen";
import { useAuth } from "./authparts";
import { useLoad } from "./components";
import { useLiveEvent } from "./live";

export type AssignState = "open" | "in_progress" | "review" | "done";
export const ASSIGN_STATES: readonly [AssignState, string][] = [
  ["open", "Open"],
  ["in_progress", "In progress"],
  ["review", "In review"],
  ["done", "Done"],
];
export const stateLabel = (s: string) => ASSIGN_STATES.find(([v]) => v === s)?.[1] ?? s;

export interface SharedWork {
  /** Whether assignment is shown to this person: a project server, and an owner or tester. */
  enabled: boolean;
  /** The members an item can go to (owners and testers). */
  members: AssignableMember[];
  /** Every assignment of the project with a holder or a history, as the caller sees it. */
  all: AssignmentView[];
  /** What is held by this person and not done yet. */
  open: number;
  /** The assignment of one finding or Organizer item, if it has a row. */
  of: (kind: "finding" | "organizer", id: number) => AssignmentView | undefined;
  /** Hands an item over (`{ assignee }`), takes it away (`{ unassign: true }`) or moves its state (`{ state }`). */
  set: (kind: "finding" | "organizer", id: number, change: { assignee?: string; unassign?: boolean; state?: AssignState }) => Promise<void>;
  /** Whether the first list has arrived. */
  ready: boolean;
}

const OFF: SharedWork = { enabled: false, members: [], all: [], open: 0, of: () => undefined, set: async () => {}, ready: true };
const SharedContext = createContext<SharedWork>(OFF);
export const useSharedWork = () => useContext(SharedContext);

const key = (kind: string, id: number) => `${kind}:${id}`;

/** Loads the assignments when they are shown, keeps them current from events and says "assigned to you" in a toast. */
export function SharedWorkProvider({ children }: { children: ReactNode }) {
  const auth = useAuth();
  const enabled = !!auth && !!auth.me.role && auth.me.role !== "viewer";
  const handle = auth?.me.user.username ?? "";
  const [tick, setTick] = useState(0);
  const list = useLoad(() => (enabled ? api.get<AssignmentView[]>("/assignments") : Promise.resolve([])), [enabled, tick]);
  const people = useLoad(() => (enabled ? api.get<AssignableMember[]>("/assignments/members") : Promise.resolve([])), [enabled]);
  // Who held each item as of the last list, for "assigned to you": a toast only when it just became yours, by someone else.
  const holder = useRef(new Map<string, string | null>());
  const known = useRef(false);
  const all = list.data ?? [];
  if (list.data) {
    for (const a of list.data) holder.current.set(key(a.target_kind, a.target_id), a.assignee);
    known.current = true;
  }

  useLiveEvent(["assignments"], (e) => {
    if (!enabled) return;
    if (e.topic !== "resync") {
      const k = key(String(e.data.target_kind), Number(e.data.target_id));
      const was = holder.current.get(k) ?? null;
      const now = typeof e.data.assignee === "string" ? e.data.assignee : null;
      holder.current.set(k, now);
      if (known.current && now === handle && was !== handle && e.data.by !== handle) {
        toast(`${String(e.data.by)} assigned you ${String(e.data.target_kind) === "finding" ? "finding" : "an Organizer item"} #${String(e.data.target_id)}`);
      }
    }
    setTick((t) => t + 1);
  });

  const by = useMemo(() => new Map(all.map((a) => [key(a.target_kind, a.target_id), a])), [all]);
  const of = useCallback((kind: "finding" | "organizer", id: number) => by.get(key(kind, id)), [by]);
  const set = useCallback<SharedWork["set"]>(
    async (kind, id, change) => {
      await api.put(`/assignments/${kind}/${id}`, change);
      setTick((t) => t + 1);
    },
    [],
  );
  const value = useMemo<SharedWork>(
    () => ({
      enabled,
      members: people.data ?? [],
      all,
      open: all.filter((a) => a.mine && a.state !== "done").length,
      of,
      set,
      ready: !enabled || list.data !== null,
    }),
    [enabled, people.data, all, of, set, list.data],
  );
  return <SharedContext.Provider value={value}>{children}</SharedContext.Provider>;
}
