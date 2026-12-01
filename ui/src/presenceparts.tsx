// Presence in the UI (ADR-0025 step 4): who else is here, as avatars in the header and as a tag on the exchange or
// finding they have open. Shown only where presence is: a project server, an owner or tester, the project's switch on and
// somebody else actually present. Never for a viewer or in single-user mode (their stream has no presence at all).
import { useState } from "react";
import { api, toast } from "./api";
import type { PreferencesResponse, PresenceList, PresenceState } from "./api-types.gen";
import { useAuth } from "./authparts";
import { ErrorBox, Panel, useAction, useLoad } from "./components";
import { reopenLive } from "./live";
import { usePresence, usePresenceHere } from "./presence";
import { initials, viewLabel } from "./presencemap";

/** The people (other than you) on the team who are present now, in the header. */
export function PresenceAvatars() {
  const { rows, enabled } = usePresence();
  const others = rows.filter((r) => !r.you);
  if (!enabled || others.length === 0) return null;
  return (
    <span className="presence" data-testid="presence-avatars" aria-label="Who else is here">
      {others.map((r) => {
        const tabs = r.views.length;
        const where = r.views.map(viewLabel).join(", ");
        return (
          <span
            key={r.user}
            className="avatar sm"
            data-testid={`presence-avatar-${r.name}`}
            title={`${r.name}: ${where}${tabs > 1 ? ` (${tabs} tabs)` : ""}`}
          >
            {initials(r.name)}
            {tabs > 1 && <span className="avatar-n">{tabs}</span>}
          </span>
        );
      })}
    </span>
  );
}

/** Who else has this exchange or finding open right now. Nothing when nobody does. */
export function HereTag({ kind, id, testid }: { kind: "exchange" | "finding"; id: number; testid?: string }) {
  const names = usePresenceHere(kind, id);
  const { enabled } = usePresence();
  if (!enabled || names.length === 0) return null;
  return (
    <span className="presence" data-testid={testid ?? `here-${kind}-${id}`} title={`Also looking at this ${kind} now: ${names.join(", ")}`}>
      {names.map((n) => (
        <span key={n} className="avatar sm" data-testid={`here-${n}`}>{initials(n)}</span>
      ))}
      <span className="small muted">{names.join(", ")} {names.length === 1 ? "is" : "are"} here</span>
    </span>
  );
}

/** Small initials beside a list row: who has that exchange or finding open. */
export function HereDots({ kind, id }: { kind: "exchange" | "finding"; id: number }) {
  const names = usePresenceHere(kind, id);
  const { enabled } = usePresence();
  if (!enabled || names.length === 0) return null;
  return (
    <span className="presence" data-testid={`presence-${kind}-${id}`} title={`${names.join(", ")} ${names.length === 1 ? "has" : "have"} this open`}>
      {names.map((n) => (
        <span key={n} className="avatar xs">{initials(n)}</span>
      ))}
    </span>
  );
}

/**
 * Account preference: whether this person shows in presence (`PUT /auth/preferences`). Turning it on again reopens the event
 * stream, because a presence entry is made only when a stream opens.
 */
export function PresencePreference() {
  const auth = useAuth();
  const { run, error } = useAction();
  const [busy, setBusy] = useState(false);
  // The box shows the choice at once and follows the account again when the change is done (or failed).
  const [choice, setChoice] = useState<boolean | null>(null);
  if (!auth || !auth.me.role || auth.me.role === "viewer") return null;
  const on = choice ?? auth.me.presence_share;
  const change = (share: boolean) =>
    void run(async () => {
      setBusy(true);
      setChoice(share);
      try {
        await api.put<PreferencesResponse>("/auth/preferences", { presence_share: share });
        await auth.refresh();
        if (share) reopenLive();
        toast(share ? "You show in presence again" : "You no longer show in presence");
      } finally {
        setChoice(null);
        setBusy(false);
      }
    });
  return (
    <Panel title="Presence">
      <label className="row" style={{ gap: 8 }}>
        <input type="checkbox" data-testid="presence-share" checked={on} disabled={busy} onChange={(e) => change(e.target.checked)} />
        <span>Show others on the team which page, exchange or finding I have open</span>
      </label>
      <p className="small muted">
        Presence is a name and a page, never a URL or what you type, and it lives in memory only. Turning it off removes you from
        everyone's view at once; you still see who else is here. A project owner can also switch it off for a whole project.
      </p>
      <ErrorBox error={error} />
    </Panel>
  );
}

/** The owner's switch for one project (`PUT /presence/settings`); `project` is the id of a project this person owns. */
export function PresenceSwitch({ project, current }: { project: string; current: boolean }) {
  const path = (tail: string) => `/projects/${encodeURIComponent(project)}${tail}`;
  const state = useLoad(() => api.get<PresenceList>(path("/presence")), [project]);
  const { run, error } = useAction();
  const [busy, setBusy] = useState(false);
  const [choice, setChoice] = useState<boolean | null>(null);
  const enabled = choice ?? state.data?.enabled ?? false;
  const change = (next: boolean) =>
    void run(async () => {
      setBusy(true);
      setChoice(next);
      try {
        const r = await api.put<PresenceState>(path("/presence/settings"), { enabled: next });
        state.setData((d) => (d ? { ...d, enabled: r.enabled, set: r.set } : d));
        // A stream opened while the switch was off has no presence entry: open a new one so this person shows up.
        if (current && next) reopenLive();
        toast(next ? "Presence is on for this project" : "Presence is off for this project");
      } finally {
        setChoice(null);
        setBusy(false);
      }
    });
  return (
    <Panel title="Presence">
      <label className="row" style={{ gap: 8 }}>
        <input type="checkbox" data-testid="presence-project" checked={enabled} disabled={busy || !state.data} onChange={(e) => change(e.target.checked)} />
        <span>Show who on the team is looking at what in this project</span>
      </label>
      <p className="small muted">
        {state.data?.set === null || state.data?.set === undefined
          ? "Not set: it is on once the project has two owners or testers. "
          : ""}
        Each person can still opt out in their account. Viewers and agents neither appear nor see it.
      </p>
      <ErrorBox error={error ?? state.error} />
    </Panel>
  );
}
