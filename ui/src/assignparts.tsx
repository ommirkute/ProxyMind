// Assignment controls (ADR-0025 step 4): who holds a finding or Organizer item and how far they are, the "My work" list and the
// filter pages use. All of it is hidden where assignment is not shown (single-user mode, a viewer): `useSharedWork().enabled`.
import { useState } from "react";
import { api, type ExchangeSummary, type Finding } from "./api";
import { Chip, ErrorBox, ExchangeLink, Panel, useLoad, useNav } from "./components";
import { useLiveTick } from "./live";
import { ASSIGN_STATES, stateLabel, useSharedWork, type AssignState } from "./sharedwork";

type Kind = "finding" | "organizer";

/** The assignee picker and the state control of one item. Nothing for a viewer or in single-user mode. */
export function AssignControl({ kind, id }: { kind: Kind; id: number }) {
  const shared = useSharedWork();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  if (!shared.enabled) return null;
  const a = shared.of(kind, id);
  const holder = a?.assignee ?? "";
  const run = async (change: { assignee?: string; unassign?: boolean; state?: AssignState }) => {
    setBusy(true);
    setError(null);
    try {
      await shared.set(kind, id, change);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const me = shared.members.find((m) => m.you);
  return (
    <span className="row small" data-testid={`assign-${kind}-${id}`} style={{ gap: 6 }}>
      <label className="row small" style={{ gap: 4 }}>
        <span className="muted">Assignee</span>
        <select
          aria-label={`Assignee of ${kind} ${id}`}
          data-testid="assignee"
          value={holder}
          disabled={busy}
          onChange={(e) => void run(e.target.value ? { assignee: e.target.value } : { unassign: true })}
        >
          <option value="">Unassigned</option>
          {holder && !shared.members.some((m) => m.handle === holder) && <option value={holder}>{holder}</option>}
          {shared.members.map((m) => (
            <option key={m.user_id} value={m.handle}>{m.handle}{m.you ? " (you)" : ""} · {m.role}</option>
          ))}
        </select>
      </label>
      {me && holder !== me.handle && (
        <button className="btn sm" disabled={busy} data-testid="assign-take" onClick={() => void run({ assignee: me.handle })}>Take it</button>
      )}
      <select
        aria-label={`Work state of ${kind} ${id}`}
        data-testid="assign-state"
        value={a?.state ?? "open"}
        disabled={busy || !holder}
        onChange={(e) => void run({ state: e.target.value as AssignState })}
      >
        {ASSIGN_STATES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
      </select>
      <ErrorBox error={error} />
    </span>
  );
}

/** A short "who and how far" for a list row; nothing for an item nobody holds, or where assignment is not shown. */
export function AssigneeTag({ kind, id }: { kind: Kind; id: number }) {
  const shared = useSharedWork();
  const a = shared.enabled ? shared.of(kind, id) : undefined;
  if (!a?.assignee) return null;
  return (
    <span className="small" data-testid={`assignee-tag-${kind}-${id}`} title={`${a.assignee}: ${stateLabel(a.state)}`}>
      <Chip value={a.mine ? "you" : a.assignee} /> <span className="muted">{stateLabel(a.state)}</span>
    </span>
  );
}

/** The filter pages offer: everyone's items, mine, or those nobody holds; and a state for "mine". */
export interface AssignFilter {
  who: "" | "me" | "none";
  state: "" | AssignState;
}
export const NO_FILTER: AssignFilter = { who: "", state: "" };

/** Whether an item passes the filter (an item with no row is unassigned and `open`). */
export function passes(f: AssignFilter, a: { assignee: string | null; mine: boolean; state: string } | undefined): boolean {
  if (f.who === "me" && !a?.mine) return false;
  if (f.who === "none" && a?.assignee) return false;
  if (f.state && f.who !== "none" && (a?.state ?? "open") !== f.state) return false;
  return true;
}

/** The filter's two selects. Nothing where assignment is not shown. */
export function AssignFilterBar({ value, onChange }: { value: AssignFilter; onChange: (f: AssignFilter) => void }) {
  const shared = useSharedWork();
  if (!shared.enabled) return null;
  return (
    <span className="row small" style={{ gap: 6 }}>
      <select aria-label="Assigned to" data-testid="assign-filter" value={value.who} onChange={(e) => onChange({ who: e.target.value as AssignFilter["who"], state: value.state })}>
        <option value="">anyone</option>
        <option value="me">assigned to me{shared.open ? ` (${shared.open})` : ""}</option>
        <option value="none">unassigned</option>
      </select>
      {value.who === "me" && (
        <select aria-label="Work state" data-testid="assign-state-filter" value={value.state} onChange={(e) => onChange({ who: value.who, state: e.target.value as AssignFilter["state"] })}>
          <option value="">any state</option>
          {ASSIGN_STATES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
      )}
    </span>
  );
}

interface OrganizerRow {
  id: number;
  exchange_id: number;
  note: string;
  exchange?: ExchangeSummary;
}

/**
 * "My work": the findings and Organizer items held by this person, by work state. Fed by the assignments the provider keeps
 * current (the `assignments` topic), joined with the findings and the Organizer for what to show.
 */
export function MyWork({ findings }: { findings: Finding[] }) {
  const shared = useSharedWork();
  const { go, counters } = useNav();
  const [state, setState] = useState<"" | AssignState>("");
  const tick = useLiveTick(["assignments"]);
  const organizer = useLoad(() => (shared.enabled ? api.get<OrganizerRow[]>("/organizer") : Promise.resolve([])), [shared.enabled, tick, counters?.audit_records]);
  if (!shared.enabled) return null;
  const mine = shared.all.filter((a) => a.mine && a.assignee);
  const count = (s: AssignState) => mine.filter((a) => a.state === s).length;
  const shown = mine.filter((a) => !state || a.state === state);
  const fById = new Map(findings.map((f) => [f.id, f]));
  const oById = new Map((organizer.data ?? []).map((o) => [o.id, o]));
  return (
    <Panel title="My work" actions={<span className="small muted">{shared.open} open for you</span>}>
      <div className="row small" role="group" aria-label="Work state" style={{ marginBottom: 8 }}>
        <button className={`seg ${state === "" ? "on" : ""}`} aria-pressed={state === ""} onClick={() => setState("")}>All ({mine.length})</button>
        {ASSIGN_STATES.map(([v, l]) => (
          <button key={v} className={`seg ${state === v ? "on" : ""}`} aria-pressed={state === v} onClick={() => setState(v)} data-testid={`my-work-${v}`}>
            {l} ({count(v)})
          </button>
        ))}
      </div>
      <div data-testid="my-work">
        {shown.length === 0 && <div className="empty">Nothing assigned to you{state ? ` in “${stateLabel(state)}”` : ""}.</div>}
        {shown.length > 0 && (
          <table className="grid small">
            <thead><tr><th>Item</th><th>What</th><th>State</th><th /></tr></thead>
            <tbody>
              {shown.map((a) => {
                const f = a.target_kind === "finding" ? fById.get(a.target_id) : undefined;
                const o = a.target_kind === "organizer" ? oById.get(a.target_id) : undefined;
                return (
                  <tr key={`${a.target_kind}:${a.target_id}`} data-testid="my-work-item">
                    <td>{a.target_kind === "finding" ? `Finding #${a.target_id}` : `Organizer #${a.target_id}`}</td>
                    <td style={{ overflowWrap: "anywhere" }}>
                      {f ? <>{f.title} <span className="muted mono">{f.url}</span></> : o?.exchange ? <span className="mono">{o.exchange.method} {o.exchange.host}{o.exchange.path}</span> : <span className="muted">…</span>}
                      {o && <> <ExchangeLink id={o.exchange_id} /></>}
                    </td>
                    <td><Chip value={a.state} /></td>
                    <td><button className="btn sm" onClick={() => go(a.target_kind === "finding" ? "findings" : "organizer", a.target_kind === "finding" ? a.target_id : undefined)}>Open</button></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </Panel>
  );
}
