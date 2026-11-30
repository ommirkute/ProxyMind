import { api, toast } from "./api";
import { Empty, ErrorBox, Panel, useAction, useLoad } from "./components";
import { useLiveTick } from "./live";
import type { CaptureInfo, CaptureSettings, CaptureSyncStatus } from "./api-types.gen";

const when = (ms: number | null | undefined) => (ms ? new Date(ms).toLocaleString() : "never");

/**
 * The Setup page's capture section (ADR-0023 step 7). On a tester's machine: where the sync of the local project to a
 * project server stands (what waits, the last answer, the last error) and the command that sets it up. On a project
 * server: the project's capture setting and who has uploaded. The server never sends captures, so it is one or the other.
 */
export function CapturePanel({ title = "5. Send what you record to a project server" }: { title?: string } = {}) {
  // The sync works in the background and says so with a `project` event (ADR-0018: no polling): the status is read again
  // after each answer of the server, each error and each change of the setup.
  const tick = useLiveTick(["project"]);
  const sync = useLoad(() => api.get<CaptureSyncStatus>("/capture/sync"), [tick]);
  const s = sync.data;
  return (
    <Panel title={title}>
      <ErrorBox error={sync.error} />
      {s?.available && <Local s={s} />}
      {s?.hosted && <Server />}
      {s && !s.available && !s.hosted && (
        <Empty>This process keeps no setup folder, so it cannot sync. Use <code>proxymind ui</code> or the desktop app.</Empty>
      )}
    </Panel>
  );
}

function Local({ s }: { s: CaptureSyncStatus }) {
  const waiting = s.queue.exchanges + s.queue.ws_messages + s.queue.streams;
  return (
    <div data-testid="capture-local">
      <p className="small muted" style={{ marginTop: 0 }}>
        The proxy, the CA, your rules and the intercept queue stay on this machine; this project is the buffer. New rows are
        sent to a team's project server (the recorded bytes, unchanged) while ProxyMind runs, and catch up after you were offline.
        Needs a <code>capture</code> token, which can upload and do nothing else.
      </p>
      {s.problem && <div className="error" role="alert" data-testid="capture-problem">{s.problem}</div>}
      {!s.configured && !s.problem && (
        <>
          <p data-testid="capture-unconfigured">Not set up. A project owner makes a capture token (Account → Tokens → kind capture); then:</p>
          <pre className="raw" data-testid="capture-command">{s.setup_command}</pre>
        </>
      )}
      {s.configured && (
        <>
          <table className="grid small" data-testid="capture-status">
            <tbody>
              <tr><th>Server</th><td className="mono">{s.server}</td></tr>
              <tr><th>Project</th><td className="mono">{s.project}</td></tr>
              <tr><th>State</th><td data-testid="capture-state">{s.enabled ? "on" : "switched off"}{s.in_scope_only ? ", in scope only" : ", all traffic"}</td></tr>
              <tr><th>Waiting</th><td data-testid="capture-queue">{waiting === 0 ? "nothing: up to date" : `${s.queue.exchanges} exchanges, ${s.queue.ws_messages} WebSocket messages, ${s.queue.streams} streams`}</td></tr>
              <tr><th>Last answer</th><td data-testid="capture-last-ok">{when(s.state.last_ok_ms)}</td></tr>
              <tr><th>Sent</th><td>{s.state.uploaded} stored; {s.state.server_dropped} dropped by the server (out of its scope), {s.state.rejected} refused; {s.state.skipped_out_of_scope} left out here (out of this machine's scope)</td></tr>
              {s.instance && <tr><th>This project</th><td className="mono">{s.instance}</td></tr>}
            </tbody>
          </table>
          {s.state.last_error && (
            <div className="error" role="alert" data-testid="capture-error">
              {s.state.last_error} ({when(s.state.last_error_ms)}). It tries again with a growing pause; nothing is lost, the rows wait here.
            </div>
          )}
          <p className="small muted">
            <code>proxymind capture status</code> shows the same in a terminal, <code>proxymind capture push</code> sends now,
            <code> proxymind capture off</code> stops.
          </p>
        </>
      )}
    </div>
  );
}

function Server() {
  const info = useLoad(() => api.get<CaptureInfo>("/capture"), []);
  const action = useAction();
  const set = (settings: CaptureSettings) => {
    const before = info.data;
    if (before) info.setData({ ...before, settings }); // shown at once; undone if saving fails
    void action.run(async () => {
      try {
        await api.put<CaptureSettings>("/capture", settings);
        toast(settings.in_scope_only ? "Out-of-scope uploads are dropped" : "Everything uploaded is kept");
      } catch (e) {
        info.setData(before);
        throw e;
      }
    });
  };
  const d = info.data;
  return (
    <div data-testid="capture-server">
      <p className="small muted" style={{ marginTop: 0 }}>
        This server stores what testers' machines upload. Each tester runs their own proxy and sends their local project here with
        a <code>capture</code> token (Account → Tokens, kind capture; it can upload and do nothing else), then{" "}
        <code>proxymind capture set --server {window.location.origin} --project &lt;this project's id&gt;</code> (the id is on the Projects page).
        Uploaded rows are leads: a finding still needs a proof the gate made.
      </p>
      <ErrorBox error={info.error ?? action.error} />
      {d && (
        <>
          <label className="row small" style={{ gap: 6 }}>
            <input
              type="checkbox"
              data-testid="capture-in-scope"
              checked={d.settings.in_scope_only}
              disabled={action.busy}
              onChange={(e) => set({ in_scope_only: e.target.checked })}
            />
            Drop uploaded records that are out of this project's scope (and count them), so a tester's personal browsing is never stored.
            Only an owner can change this.
          </label>
          {d.sources.length === 0 ? (
            <Empty>Nobody has uploaded to this project yet.</Empty>
          ) : (
            <table className="grid small" data-testid="capture-sources" style={{ marginTop: 8 }}>
              <thead>
                <tr><th>Token</th><th>From</th><th>Stored</th><th>Dropped</th><th>Refused</th><th>Corrected</th><th>Last upload</th></tr>
              </thead>
              <tbody>
                {d.sources.map((x) => (
                  <tr key={`${x.actor}/${x.instance}`}>
                    <td className="mono">{x.actor}</td>
                    <td className="mono">{x.last_addr ?? ""}</td>
                    <td>{x.stored}</td>
                    <td>{x.dropped_out_of_scope}</td>
                    <td>{x.rejected}</td>
                    <td title="Stored under values worked out from the bytes that differ from what the uploader claimed">{x.corrected}</td>
                    <td className="muted">{when(x.last_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </div>
  );
}
