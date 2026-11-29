// Server mode only: the projects on this server (ADR-0023 step 4). Everyone lists the projects they are a member of; the
// owner of a project renames, archives, unarchives and deletes it (each with a confirmation, and a fresh sign-in that
// the API client asks for); a server administrator also creates projects (naming the first owner) and sees every
// project's name, state, size and owners — metadata, never content. The full project switcher is a later step.
import { useState, type FormEvent } from "react";
import { api, fmtDateTime, toast } from "../api";
import type { AdminProjectView, ProjectView } from "../api-types.gen";
import { Field, useAuth } from "../authparts";
import { Empty, ErrorBox, Panel, useAction, useLoad } from "../components";

const when = (secs: number | null | undefined) => (secs ? fmtDateTime(secs * 1000) : "never");

function size(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

const STATE: Record<string, string> = { active: "ok", archived: "", suspended: "warn", deleting: "warn", deleted: "bad" };

const ROE_TEMPLATE = `version: 1
engagement:
  name: "Engagement name"
scope:
  include:
    - "https://app.example.com/"
`;

/** `PATCH`, `POST` and `DELETE` on a project the person owns: the canonical prefixed form, so any project works. */
const at = (id: string, tail: string) => `/projects/${encodeURIComponent(id)}/project${tail}`;

function Mine({ rows, reload }: { rows: ProjectView[]; reload: () => void }) {
  const { busy, error, run } = useAction();
  const [renaming, setRenaming] = useState<{ id: string; name: string } | null>(null);
  const [deleting, setDeleting] = useState<{ id: string; name: string; typed: string } | null>(null);
  const rename = (e: FormEvent) => {
    e.preventDefault();
    if (!renaming) return;
    void run(async () => {
      await api.patch(at(renaming.id, ""), { name: renaming.name });
      toast("Renamed");
      setRenaming(null);
      reload();
    });
  };
  const archive = (p: ProjectView) =>
    void run(async () => {
      if (!window.confirm(`Archive ${p.name}? It closes for everyone: its schedules stop and nothing opens it until you unarchive it.`)) return;
      await api.post(at(p.id, "/archive"), { confirm: true });
      toast(`${p.name} archived`);
      reload();
    });
  const unarchive = (p: ProjectView) =>
    void run(async () => {
      await api.post(at(p.id, "/unarchive"));
      toast(`${p.name} is active again`);
      reload();
    });
  const remove = (e: FormEvent) => {
    e.preventDefault();
    if (!deleting) return;
    void run(async () => {
      await api.del(at(deleting.id, ""), { confirm_name: deleting.typed });
      toast(`${deleting.name} is being deleted`);
      setDeleting(null);
      reload();
    });
  };
  if (rows.length === 0) return <Empty>You are not a member of any project on this server.</Empty>;
  return (
    <>
      <ErrorBox error={error} />
      <table className="grid" data-testid="projects-table">
        <thead>
          <tr>
            <th>Name</th>
            <th>State</th>
            <th>Your role</th>
            <th>Size / quota</th>
            <th>Exchanges</th>
            <th>Last activity</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {rows.map((p) => (
            <tr key={p.id} data-testid={`project-${p.name}`}>
              <td>
                {p.name}
                {p.default && <span className="chip info" title="the legacy /api/v1 paths mean this project"> default</span>}
                <div className="small muted mono">{p.id}</div>
              </td>
              <td><span className={`chip ${STATE[p.state] ?? ""}`}>{p.state}</span></td>
              <td>{p.role}</td>
              <td>{size(p.size_bytes)} / {size(p.max_bytes)}</td>
              <td>{p.exchange_count}</td>
              <td>{when(p.last_activity)}</td>
              <td>
                {p.role === "owner" && (p.state === "active" || p.state === "archived") && (
                  <span className="row" style={{ gap: 6 }}>
                    <button className="btn sm" disabled={busy} onClick={() => setRenaming({ id: p.id, name: p.name })} data-testid={`project-rename-${p.name}`}>Rename</button>
                    {p.state === "active" ? (
                      <button className="btn sm" disabled={busy} onClick={() => archive(p)} data-testid={`project-archive-${p.name}`}>Archive</button>
                    ) : (
                      <button className="btn sm" disabled={busy} onClick={() => unarchive(p)} data-testid={`project-unarchive-${p.name}`}>Unarchive</button>
                    )}
                    <button className="btn sm bad" disabled={busy} onClick={() => setDeleting({ id: p.id, name: p.name, typed: "" })} data-testid={`project-delete-${p.name}`}>Delete</button>
                  </span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {renaming && (
        <form onSubmit={rename} className="row" style={{ alignItems: "flex-end", marginTop: 12 }} data-testid="project-rename-form">
          <Field label="New name" value={renaming.name} onChange={(name) => setRenaming({ ...renaming, name })} testid="project-rename-name" />
          <button className="btn primary" type="submit" disabled={busy || !renaming.name.trim()} data-testid="project-rename-save">Save</button>
          <button className="btn" type="button" onClick={() => setRenaming(null)}>Cancel</button>
        </form>
      )}
      {deleting && (
        <form onSubmit={remove} className="notice" style={{ marginTop: 12 }} data-testid="project-delete-form">
          <p>
            Deleting <b>{deleting.name}</b> removes its members, tokens and invites at once and moves its files to the
            server's trash, where a server administrator can restore them for a few days. After that the project and
            its backups are removed for good. Type the project's name to confirm.
          </p>
          <div className="row" style={{ alignItems: "flex-end" }}>
            <Field label="Project name" value={deleting.typed} onChange={(typed) => setDeleting({ ...deleting, typed })} testid="project-delete-name" />
            <button className="btn bad" type="submit" disabled={busy || deleting.typed.trim() !== deleting.name} data-testid="project-delete-confirm">Delete the project</button>
            <button className="btn" type="button" onClick={() => setDeleting(null)}>Cancel</button>
          </div>
        </form>
      )}
    </>
  );
}

/** A server administrator: every project's metadata, suspend and lift, the quota, and creating a project. */
function Administration({ reloadMine }: { reloadMine: () => void }) {
  const list = useLoad(() => api.get<AdminProjectView[]>("/admin/projects"), []);
  const { busy, error, run } = useAction();
  const [name, setName] = useState("");
  const [owner, setOwner] = useState("");
  const [roe, setRoe] = useState(ROE_TEMPLATE);
  const [quotaOf, setQuotaOf] = useState<{ id: string; gb: string } | null>(null);
  const reloadAll = () => {
    list.reload();
    reloadMine();
  };
  const create = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => {
      const body: Record<string, unknown> = { name: name.trim(), roe };
      if (owner.trim()) body.owner = owner.trim();
      const made = await api.post<AdminProjectView>("/projects", body);
      toast(`${made.name} created`);
      setName("");
      setOwner("");
      reloadAll();
    });
  };
  const suspend = (p: AdminProjectView) =>
    void run(async () => {
      const reason = window.prompt(`Suspend ${p.name}? Its members lose access until you lift it. Why?`, "");
      if (reason === null) return;
      await api.post(`/admin/projects/${p.id}/suspend`, { reason });
      toast(`${p.name} suspended`);
      reloadAll();
    });
  const lift = (p: AdminProjectView) =>
    void run(async () => {
      await api.post(`/admin/projects/${p.id}/unsuspend`);
      toast(`${p.name} is back`);
      reloadAll();
    });
  const saveQuota = (e: FormEvent) => {
    e.preventDefault();
    if (!quotaOf) return;
    void run(async () => {
      const bytes = Math.round(Number(quotaOf.gb) * 1024 * 1024 * 1024);
      await api.put(`/admin/projects/${quotaOf.id}/quota`, { max_bytes: bytes });
      toast("Quota saved");
      setQuotaOf(null);
      reloadAll();
    });
  };
  const rows = list.data ?? [];
  return (
    <Panel title="All projects (administrator)">
      <p className="small muted">
        Names, states, sizes and owners are what a server cannot be run without; an administrator never sees a
        project's content, and is not a member of one unless its owner added them.
      </p>
      <ErrorBox error={error ?? list.error} />
      <form onSubmit={create} data-testid="project-create-form" style={{ marginBottom: 12 }}>
        <div className="row" style={{ alignItems: "flex-end", flexWrap: "wrap" }}>
          <Field label="Project name" value={name} onChange={setName} testid="project-create-name" />
          <Field label="First owner (username)" value={owner} onChange={setOwner} testid="project-create-owner" hint="empty: you" />
        </div>
        <div className="field">
          <label>
            <span>Rules of engagement (YAML, with at least one scope include)</span>
            <textarea className="mono" rows={7} value={roe} onChange={(e) => setRoe(e.target.value)} data-testid="project-create-roe" spellCheck={false} />
          </label>
        </div>
        <button className="btn primary" type="submit" disabled={busy || !name.trim()} data-testid="project-create">Create project</button>
      </form>
      {rows.length === 0 ? (
        <Empty>No projects yet.</Empty>
      ) : (
        <table className="grid" data-testid="admin-projects-table">
          <thead>
            <tr>
              <th>Name</th>
              <th>State</th>
              <th>Owners</th>
              <th>Size / quota</th>
              <th>Last activity</th>
              <th>Last backup</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.map((p) => (
              <tr key={p.id} data-testid={`admin-project-${p.name}`}>
                <td>{p.name}<div className="small muted mono">{p.id}</div></td>
                <td><span className={`chip ${STATE[p.state] ?? ""}`}>{p.state}</span></td>
                <td>{p.owners.join(", ") || <span className="chip warn">none</span>}</td>
                <td>
                  {size(p.size_bytes)} / {size(p.max_bytes)}
                  {p.quota_level === 1 && <span className="chip warn"> 90%</span>}
                  {p.quota_level >= 2 && <span className="chip bad"> full</span>}
                </td>
                <td>{when(p.last_activity)}</td>
                <td>{when(p.last_backup_at)}</td>
                <td>
                  <span className="row" style={{ gap: 6 }}>
                    <button className="btn sm" disabled={busy} onClick={() => setQuotaOf({ id: p.id, gb: String(Math.round(p.max_bytes / 1024 / 1024 / 1024) || 1) })} data-testid={`admin-quota-${p.name}`}>Quota</button>
                    {(p.state === "active" || p.state === "archived") && (
                      <button className="btn sm" disabled={busy} onClick={() => suspend(p)} data-testid={`admin-suspend-${p.name}`}>Suspend</button>
                    )}
                    {p.state === "suspended" && (
                      <button className="btn sm" disabled={busy} onClick={() => lift(p)} data-testid={`admin-unsuspend-${p.name}`}>Lift suspension</button>
                    )}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {quotaOf && (
        <form onSubmit={saveQuota} className="row" style={{ alignItems: "flex-end", marginTop: 12 }} data-testid="admin-quota-form">
          <Field label="Quota (GiB)" value={quotaOf.gb} onChange={(gb) => setQuotaOf({ ...quotaOf, gb })} testid="admin-quota-gb" inputMode="numeric" hint="At 100% recording and writes stop; reads and deletes keep working." />
          <button className="btn primary" type="submit" disabled={busy || !(Number(quotaOf.gb) > 0)} data-testid="admin-quota-save">Save</button>
          <button className="btn" type="button" onClick={() => setQuotaOf(null)}>Cancel</button>
        </form>
      )}
      <p className="small muted">
        Backups, restoring a backup or a deleted project, and emptying the trash are done at the server's console:
        <span className="mono"> proxymind server project backups|restore|purge</span>.
      </p>
    </Panel>
  );
}

export default function Projects() {
  const auth = useAuth();
  const mine = useLoad(() => api.get<ProjectView[]>("/projects"), []);
  if (!auth) return <Empty>Projects are listed when ProxyMind runs as a project server (proxymind serve).</Empty>;
  return (
    <div className="content" data-testid="projects-page">
      <div className="page-head">
        <div>
          <h1>Projects</h1>
          <p>The projects you are a member of on this server, and what you may do with them.</p>
        </div>
      </div>
      <Panel title="My projects">
        <ErrorBox error={mine.error} />
        <Mine rows={mine.data ?? []} reload={mine.reload} />
      </Panel>
      {auth.me.user.server_admin && <Administration reloadMine={mine.reload} />}
    </div>
  );
}
