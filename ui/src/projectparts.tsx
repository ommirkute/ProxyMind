// Server mode: choosing the project the page shows (ADR-0023 step 8). The choice is in the address as `?project=<id>`:
// it survives a reload, a link and the `#/page` links inside the app (they change only the fragment). Without it the
// server's default project is meant, which keeps every unprefixed URL working.
import type { ProjectView } from "./api-types.gen";
import { AuthScreen, useAuth } from "./authparts";
import Projects from "./pages/Projects";

const ID = /^[0-9a-f]{24}$/;

/** The project named in the address: its id, `invalid` for something that is not an id, or null when none is named. */
export function readProjectParam(): string | null {
  const v = new URLSearchParams(window.location.search).get("project");
  if (v === null || v === "") return null;
  return ID.test(v) ? v : "invalid";
}

/**
 * What to show for the address and the projects the person belongs to. `legacy`: no project is named and the default
 * project is usable, so the unprefixed routes are used (they mean the default project). A project that is archived,
 * suspended or being deleted cannot be opened; one that is not in the list is "unknown" whether it exists or not (the
 * server answers the same).
 */
export type Picked =
  | { k: "ok"; project: ProjectView; legacy: boolean }
  | { k: "gate"; why: "none" | "unknown" | "inactive" };

export function pickProject(projects: ProjectView[], asked: string | null): Picked {
  if (asked) {
    const p = projects.find((x) => x.id === asked);
    // With no project at all there is nothing to choose between: the empty state says more than "not found".
    if (!p) return { k: "gate", why: projects.length > 0 ? "unknown" : "none" };
    return p.state === "active" ? { k: "ok", project: p, legacy: false } : { k: "gate", why: "inactive" };
  }
  const def = projects.find((x) => x.default && x.state === "active");
  if (def) return { k: "ok", project: def, legacy: true };
  const first = projects.find((x) => x.state === "active");
  if (first) return { k: "ok", project: first, legacy: false };
  return { k: "gate", why: projects.length > 0 ? "inactive" : "none" };
}

/** The header's project list: every project this account is a member of; one that cannot be opened is shown, not selectable. */
export function ProjectSwitcher() {
  const auth = useAuth();
  if (!auth || !auth.project) return null;
  const { projects, project, selectProject } = auth;
  return (
    <label className="pill project-switch" title={`Role in this project: ${project.role}`}>
      <span className="visually-hidden">Project</span>
      <select
        aria-label="Project"
        data-testid="project-switcher"
        value={project.id}
        onChange={(e) => selectProject(e.target.value)}
        // Memberships change elsewhere (an owner adds you, a project is made): read the list when the person reaches for it.
        onFocus={() => void auth.refresh()}
      >
        {projects.map((p) => (
          <option key={p.id} value={p.id} disabled={p.state !== "active"}>
            {p.name}
            {p.state !== "active" ? ` (${p.state})` : ""}
          </option>
        ))}
      </select>
    </label>
  );
}

/**
 * Shown instead of the app when the person has no project they can open: none at all, the one in the address is not
 * theirs (or does not exist: the same words), or every project of theirs is archived or suspended. The Projects page is
 * on it for whoever can use it (an owner unarchives, an administrator creates one).
 */
export function NoProject({ why, asked }: { why: "none" | "unknown" | "inactive"; asked: string | null }) {
  const auth = useAuth()!;
  const { me, projects, selectProject } = auth;
  const usable = projects.filter((p) => p.state === "active");
  const who = me.user.display_name || me.user.username;
  return (
    <AuthScreen wide>
      {why === "none" && (
        <>
          <h2>No projects yet</h2>
          <p data-testid="no-projects">
            You're signed in as <b>{who}</b> ({me.user.username}), but you are not a member of any project on this server.
            A server administrator creates a project and names its first owner; after that, a project owner adds people or
            sends them an invite link. Ask one of them to add you, then reload this page.
          </p>
          {me.user.server_admin && (
            <p className="small muted" data-testid="no-projects-admin">
              You are a server administrator: create a project below (it makes you its first owner unless you name someone
              else). Being an administrator manages accounts and projects; it gives no access to a project's data.
            </p>
          )}
        </>
      )}
      {why === "unknown" && (
        <>
          <h2>Project not found</h2>
          <p data-testid="project-not-found">
            There is no project with that address, or you are not a member of it. These look the same on purpose.
          </p>
          {asked && asked !== "invalid" && <p className="small muted mono">{asked}</p>}
        </>
      )}
      {why === "inactive" && (
        <>
          <h2>This project cannot be opened</h2>
          <p data-testid="project-inactive">
            {asked ? "The project in the address is" : "Every project you belong to is"} archived, suspended or being deleted.
            An owner can unarchive an archived project on the Projects page below.
          </p>
        </>
      )}
      {usable.length > 0 && (
        <div className="row" style={{ flexWrap: "wrap" }} data-testid="project-choices">
          {usable.map((p) => (
            <button key={p.id} className="btn primary" onClick={() => selectProject(p.id)} data-testid={`open-project-${p.name}`}>
              Open {p.name}
            </button>
          ))}
        </div>
      )}
      {(projects.length > 0 || me.user.server_admin) && (
        <div style={{ marginTop: 16, textAlign: "left" }}>
          <Projects embedded />
        </div>
      )}
      <div className="auth-actions">
        <button className="btn ghost" data-testid="sign-out" onClick={() => void auth.logout()}>Sign out</button>
      </div>
    </AuthScreen>
  );
}
