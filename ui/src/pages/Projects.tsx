// Server mode only: the projects on this server (ADR-0023 step 4). Everyone lists the projects they are a member of; the
// owner of a project renames, archives, unarchives and deletes it (each with a confirmation, and a fresh sign-in that
// the API client asks for), exports its file (without credentials, with them after a second sign-in, or sealed under a
// passphrase; ADR-0023 step 5) and seals it at rest; a server administrator also creates projects (naming the first
// owner), imports a project file (rebuilt, never opened as it is: ADR-0023 step 6) and sees every project's name,
// state, size and owners — metadata, never content. Step 8 adds the project switcher (header; see projectparts.tsx): each
// row can be opened, an owner manages a project's members and invites from here, and the selected project's capture
// status and uploaders are shown. This page is also what a person with no usable project sees (embedded).
import { useState, type FormEvent } from "react";
import { api, fmtDateTime, toast } from "../api";
import type { AdminProjectView, ProjectImportedView, ProjectView } from "../api-types.gen";
import { Field, useAuth } from "../authparts";
import { Empty, ErrorBox, Panel, useAction, useLoad } from "../components";
import { CapturePanel } from "../capturepanel";
import { PresenceSwitch } from "../presenceparts";
import { Invites, Members } from "./Account";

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

const STATE: Record<string, string> = { active: "ok", archived: "", sealed: "info", suspended: "warn", deleting: "warn", deleted: "bad", importing: "warn" };

const ROE_TEMPLATE = `version: 1
engagement:
  name: "Engagement name"
scope:
  include:
    - "https://app.example.com/"
`;

/** `PATCH`, `POST` and `DELETE` on a project the person owns: the canonical prefixed form, so any project works. */
const at = (id: string, tail: string) => `/projects/${encodeURIComponent(id)}/project${tail}`;

function Mine({
  rows,
  reload,
  current,
  onOpen,
  managing,
  onManage,
}: {
  rows: ProjectView[];
  reload: () => void;
  current: string | null;
  onOpen: (id: string) => void;
  managing: string | null;
  onManage: (id: string | null) => void;
}) {
  const { busy, error, run } = useAction();
  const [renaming, setRenaming] = useState<{ id: string; name: string } | null>(null);
  const [deleting, setDeleting] = useState<{ id: string; name: string; typed: string } | null>(null);
  const [exporting, setExporting] = useState<{ id: string; name: string; secrets: boolean; seal: boolean; pass: string; again: string } | null>(null);
  const [sealing, setSealing] = useState<{ id: string; name: string; pass: string; again: string } | null>(null);
  const [unsealing, setUnsealing] = useState<{ id: string; name: string; pass: string } | null>(null);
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
  /** Saves a blob under a name through a temporary link (the browser's own download, nothing is kept in the page). */
  const save = (blob: Blob, filename: string) => {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  };
  const doExport = (e: FormEvent) => {
    e.preventDefault();
    if (!exporting) return;
    const x = exporting;
    void run(async () => {
      const body: Record<string, unknown> = { secrets: x.secrets };
      if (x.seal) body.passphrase = x.pass;
      const got = await api.download(at(x.id, "/export"), body);
      save(got.blob, got.filename);
      // The checkpoint is worth keeping apart from the file: the log's writers cannot delete a copy that is not in it.
      if (got.checkpoint) save(new Blob([got.checkpoint], { type: "application/json" }), got.filename.replace(/\.[a-z]+$/, "") + ".checkpoint.json");
      toast(`Exported ${x.name}${x.seal ? " (sealed)" : x.secrets ? " (with credentials)" : ""}`);
      setExporting(null);
    });
  };
  const doSeal = (e: FormEvent) => {
    e.preventDefault();
    if (!sealing) return;
    const x = sealing;
    void run(async () => {
      await api.post(at(x.id, "/seal"), { passphrase: x.pass, confirm: true });
      toast(`${x.name} is sealed`);
      setSealing(null);
      reload();
    });
  };
  const doUnseal = (e: FormEvent) => {
    e.preventDefault();
    if (!unsealing) return;
    const x = unsealing;
    void run(async () => {
      await api.post(at(x.id, "/unseal"), { passphrase: x.pass });
      toast(`${x.name} is unsealed (archived: unarchive it to use it)`);
      setUnsealing(null);
      reload();
    });
  };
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
                {p.id === current && <span className="chip ok" data-testid={`project-current-${p.name}`}> current</span>}
                <div className="small muted mono">{p.id}</div>
              </td>
              <td><span className={`chip ${STATE[p.state] ?? ""}`}>{p.state}</span></td>
              <td>{p.role}</td>
              <td>{size(p.size_bytes)} / {size(p.max_bytes)}</td>
              <td>{p.exchange_count}</td>
              <td>{when(p.last_activity)}</td>
              <td>
                {p.state === "active" && p.id !== current && (
                  <button className="btn sm primary" disabled={busy} onClick={() => onOpen(p.id)} data-testid={`project-open-${p.name}`}>Open</button>
                )}
                {p.role === "owner" && p.state === "active" && (
                  <button className="btn sm" onClick={() => onManage(managing === p.id ? null : p.id)} data-testid={`project-members-${p.name}`}>
                    {managing === p.id ? "Hide members" : "Members…"}
                  </button>
                )}
                {p.role === "owner" && p.state === "sealed" && (
                  <button className="btn sm" disabled={busy} onClick={() => setUnsealing({ id: p.id, name: p.name, pass: "" })} data-testid={`project-unseal-${p.name}`}>Unseal</button>
                )}
                {p.role === "owner" && (p.state === "active" || p.state === "archived") && (
                  <span className="row" style={{ gap: 6 }}>
                    <button className="btn sm" disabled={busy} onClick={() => setRenaming({ id: p.id, name: p.name })} data-testid={`project-rename-${p.name}`}>Rename</button>
                    {p.state === "active" && (
                      <button className="btn sm" disabled={busy} onClick={() => setExporting({ id: p.id, name: p.name, secrets: false, seal: false, pass: "", again: "" })} data-testid={`project-export-${p.name}`}>Export…</button>
                    )}
                    <button className="btn sm" disabled={busy} onClick={() => setSealing({ id: p.id, name: p.name, pass: "", again: "" })} data-testid={`project-seal-${p.name}`}>Seal…</button>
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
      {exporting && (
        <form onSubmit={doExport} className="notice" style={{ marginTop: 12 }} data-testid="project-export-form">
          <p>
            Export <b>{exporting.name}</b> as a project file. Identity credentials, session macros, upstream proxy
            passwords and workflow secrets are left out unless you ask for them. <b>Recorded traffic is never changed</b>:
            a cookie or token in a captured request is in the file either way, so treat the file as sensitive.
          </p>
          <label style={{ display: "block", margin: "6px 0" }}>
            <input type="checkbox" checked={exporting.secrets} onChange={(e) => setExporting({ ...exporting, secrets: e.target.checked })} data-testid="project-export-secrets" />{" "}
            Include credentials (needs a second sign-in: you will be asked to sign in again)
          </label>
          <label style={{ display: "block", margin: "6px 0" }}>
            <input type="checkbox" checked={exporting.seal} onChange={(e) => setExporting({ ...exporting, seal: e.target.checked })} data-testid="project-export-seal" />{" "}
            Seal the file with a passphrase (a .pmlock; unlock it with <span className="mono">proxymind project unlock</span>)
          </label>
          {exporting.seal && (
            <div className="row" style={{ alignItems: "flex-end", flexWrap: "wrap" }}>
              <Field label="Passphrase (12+ characters)" value={exporting.pass} onChange={(pass) => setExporting({ ...exporting, pass })} type="password" autoComplete="new-password" testid="project-export-pass" />
              <Field label="Repeat it" value={exporting.again} onChange={(again) => setExporting({ ...exporting, again })} type="password" autoComplete="new-password" testid="project-export-again" />
            </div>
          )}
          <p className="small muted">The signed checkpoint of the project's audit log is saved beside the file, so the receiver can check the log up to this export.</p>
          <div className="row">
            <button className="btn primary" type="submit" disabled={busy || (exporting.seal && (exporting.pass.length < 12 || exporting.pass !== exporting.again))} data-testid="project-export-go">Export</button>
            <button className="btn" type="button" onClick={() => setExporting(null)}>Cancel</button>
          </div>
        </form>
      )}
      {sealing && (
        <form onSubmit={doSeal} className="notice" style={{ marginTop: 12 }} data-testid="project-seal-form">
          <p>
            Sealing <b>{sealing.name}</b> archives it for everyone, replaces its file with a passphrase-protected one and
            removes its backups (they are plaintext copies). Nothing on the server keeps the passphrase: <b>if you lose it
            the project cannot be opened again</b>. This protects a stolen disk, not a running server.
          </p>
          <div className="row" style={{ alignItems: "flex-end", flexWrap: "wrap" }}>
            <Field label="Passphrase (12+ characters)" value={sealing.pass} onChange={(pass) => setSealing({ ...sealing, pass })} type="password" autoComplete="new-password" testid="project-seal-pass" />
            <Field label="Repeat it" value={sealing.again} onChange={(again) => setSealing({ ...sealing, again })} type="password" autoComplete="new-password" testid="project-seal-again" />
            <button className="btn bad" type="submit" disabled={busy || sealing.pass.length < 12 || sealing.pass !== sealing.again} data-testid="project-seal-go">Seal the project</button>
            <button className="btn" type="button" onClick={() => setSealing(null)}>Cancel</button>
          </div>
        </form>
      )}
      {unsealing && (
        <form onSubmit={doUnseal} className="notice" style={{ marginTop: 12 }} data-testid="project-unseal-form">
          <p>Unsealing <b>{unsealing.name}</b> decrypts its file and checks it; the project is then archived until you unarchive it.</p>
          <div className="row" style={{ alignItems: "flex-end" }}>
            <Field label="Passphrase" value={unsealing.pass} onChange={(pass) => setUnsealing({ ...unsealing, pass })} type="password" autoComplete="current-password" testid="project-unseal-pass" />
            <button className="btn primary" type="submit" disabled={busy || !unsealing.pass} data-testid="project-unseal-go">Unseal</button>
            <button className="btn" type="button" onClick={() => setUnsealing(null)}>Cancel</button>
          </div>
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
  const [file, setFile] = useState<File | null>(null);
  const [importName, setImportName] = useState("");
  const [importOwner, setImportOwner] = useState("");
  const [importPass, setImportPass] = useState("");
  const [imported, setImported] = useState<ProjectImportedView | null>(null);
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
  const importIt = (e: FormEvent) => {
    e.preventDefault();
    if (!file) return;
    void run(async () => {
      setImported(null);
      const q = new URLSearchParams({ name: importName.trim() });
      if (importOwner.trim()) q.set("owner", importOwner.trim());
      const made = await api.upload<ProjectImportedView>(`/projects/import?${q.toString()}`, file, importPass || undefined);
      toast(`${made.project.name} imported`);
      setImported(made);
      setFile(null);
      setImportName("");
      setImportOwner("");
      setImportPass("");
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
      <form onSubmit={importIt} data-testid="project-import-form" style={{ marginBottom: 12 }}>
        <h3>Import a project file</h3>
        <p className="small muted">
          The file is never opened as a project. It is checked, and a new project is built from what it holds, with a new
          id: listeners, plugins, schedules, workflow triggers and integrations come in switched off, the assistant's
          address is reset, and its audit log is kept as a read-only segment. The project opens in safe mode until an
          owner trusts it. A sealed file (.pmlock) needs its passphrase.
        </p>
        <div className="row" style={{ alignItems: "flex-end", flexWrap: "wrap" }}>
          <div className="field">
            <label>
              <span>Project file</span>
              <input
                type="file"
                data-testid="project-import-file"
                onChange={(e) => {
                  const f = e.target.files?.[0] ?? null;
                  setFile(f);
                  if (f && !importName.trim()) setImportName(f.name.replace(/\.(pmproj|pmlock)$/i, ""));
                }}
              />
            </label>
          </div>
          <Field label="Project name" value={importName} onChange={setImportName} testid="project-import-name" />
          <Field label="First owner (username)" value={importOwner} onChange={setImportOwner} testid="project-import-owner" hint="empty: you" />
          <Field label="Passphrase (sealed file)" value={importPass} onChange={setImportPass} type="password" testid="project-import-pass" />
        </div>
        <button className="btn primary" type="submit" disabled={busy || !file || !importName.trim()} data-testid="project-import">Import project</button>
      </form>
      {imported && (
        <div className="notice" data-testid="project-import-result" style={{ marginBottom: 12 }}>
          <p>
            <b>{imported.project.name}</b> was imported ({imported.import.exchanges} exchanges, {size(imported.import.bytes)}). It is in safe mode
            until an owner trusts it.
          </p>
          {imported.import.dropped_settings.length > 0 && (
            <>
              <p className="small">Not copied:</p>
              <ul className="small">
                {imported.import.dropped_settings.map((d) => (
                  <li key={d}>{d}</li>
                ))}
              </ul>
            </>
          )}
          {imported.import.inert.length > 0 && (
            <>
              <p className="small">Copied, switched off or reset:</p>
              <ul className="small">
                {imported.import.inert.map((d) => (
                  <li key={d}>{d}</li>
                ))}
              </ul>
            </>
          )}
          <button className="btn sm" type="button" onClick={() => setImported(null)}>Dismiss</button>
        </div>
      )}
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

export default function Projects({ embedded = false }: { embedded?: boolean }) {
  const auth = useAuth();
  const mine = useLoad(() => api.get<ProjectView[]>("/projects"), []);
  const [managing, setManaging] = useState<string | null>(null);
  if (!auth) return <Empty>Projects are listed when ProxyMind runs as a project server (proxymind serve).</Empty>;
  const { project } = auth;
  // A change here (a name, a state, a new project) changes the header's switcher and what the shell may open.
  const reload = () => {
    mine.reload();
    void auth.refresh();
  };
  const managed = (mine.data ?? []).find((p) => p.id === managing && p.role === "owner" && p.state === "active");
  return (
    <div className={embedded ? undefined : "content"} data-testid="projects-page">
      {!embedded && (
        <div className="page-head">
          <div>
            <h1>Projects</h1>
            <p>The projects you are a member of on this server, and what you may do with them.</p>
          </div>
        </div>
      )}
      <Panel title="My projects">
        <ErrorBox error={mine.error} />
        <Mine rows={mine.data ?? []} reload={reload} current={project?.id ?? null} onOpen={auth.selectProject} managing={managing} onManage={setManaging} />
      </Panel>
      {managed && (
        <div data-testid="project-manage">
          <Members selfId={auth.me.user.id} project={managed.id} title={`Members of ${managed.name}`} />
          <Invites project={managed.id} title={`Invites to ${managed.name}`} />
          <PresenceSwitch key={managed.id} project={managed.id} current={managed.id === project?.id} />
        </div>
      )}
      {project && !embedded && project.role !== "viewer" && (
        <div data-testid="project-capture">
          <CapturePanel title={`Capture into ${project.name}`} />
        </div>
      )}
      {auth.me.user.server_admin && <Administration reloadMine={reload} />}
    </div>
  );
}
