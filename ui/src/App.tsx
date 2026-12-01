import { useEffect, useMemo, useRef, useState } from "react";
import { api, openBrowser, toast, type Counters, type Status } from "./api";
import { NavContext, PageBoundary, usePref, type Page } from "./components";
import { Icon } from "./icons";
import { connectLive, useLiveEvent } from "./live";
import { resetPresence, setPresenceId, usePresenceReporter, usePresenceSync } from "./presence";
import { PresenceAvatars } from "./presenceparts";
import { SharedWorkProvider, useSharedWork } from "./sharedwork";
import Overview from "./pages/Overview";
import Scans from "./pages/Scans";
import Library from "./pages/Library";
import { CommandPalette } from "./palette";
import History from "./pages/History";
import Intercept from "./pages/Intercept";
import Replay from "./pages/Replay";
import Fuzzer from "./pages/Fuzzer";
import Rules from "./pages/Rules";
import Approvals from "./pages/Approvals";
import Assistant from "./pages/Assistant";
import Authz from "./pages/Authz";
import Model from "./pages/Model";
import Integrations from "./pages/Integrations";
import Trust from "./pages/Trust";
import Network from "./pages/Network";
import About, { type UpdateStatus } from "./pages/About";
import Findings from "./pages/Findings";
import Issues from "./pages/Issues";
import Tools from "./pages/Tools";
import Plugins from "./pages/Plugins";
import Audit from "./pages/Audit";
import SiteMap from "./pages/SiteMap";
import Engagement from "./pages/Engagement";
import Setup from "./pages/Setup";
import WsHistory from "./pages/WsHistory";
import Sessions from "./pages/Sessions";
import Collaborator from "./pages/Collaborator";
import Engage from "./pages/Engage";
import Search from "./pages/Search";
import Organizer from "./pages/Organizer";
import CustomChecks from "./pages/CustomChecks";
import AiScan from "./pages/AiScan";
import Evidence from "./pages/Evidence";
import Streams from "./pages/Streams";
import Workflows from "./pages/Workflows";
import Account, { Admin } from "./pages/Account";
import Projects from "./pages/Projects";
import { useAuth } from "./authparts";
import { ProjectSwitcher } from "./projectparts";

interface Group {
  id: string;
  label: string;
  icon: string;
  /** Sidebar section the group sits in. */
  section: string;
  pages: { id: Page; label: string }[];
}

/** Sidebar entries and their sub-pages (shown as tabs in the header). */
const GROUPS: Group[] = [
  { id: "dashboard", label: "Dashboard", icon: "dashboard", section: "Workspace", pages: [
    { id: "overview", label: "Overview" },
    { id: "search", label: "Search" },
    { id: "findings", label: "Findings" },
    { id: "evidence", label: "Evidence & coverage" },
    { id: "issues", label: "Scanner issues" },
    { id: "scans", label: "Scans" },
    { id: "approvals", label: "Approvals" },
    { id: "audit", label: "Audit log" },
  ] },
  { id: "target", label: "Target", icon: "target", section: "Workspace", pages: [
    { id: "sitemap", label: "Site map & Search" },
    { id: "model", label: "Model & Coverage" },
    { id: "engage", label: "Engagement tools" },
    { id: "engagement", label: "Scope & rules" },
  ] },
  { id: "proxy", label: "Proxy", icon: "proxy", section: "Testing", pages: [
    { id: "intercept", label: "Intercept" },
    { id: "history", label: "HTTP history" },
    { id: "wshistory", label: "WebSockets history" },
    { id: "streams", label: "Streams" },
    { id: "rules", label: "Match & replace" },
    { id: "setup", label: "Proxy setup" },
  ] },
  { id: "aiscan", label: "AI scan", icon: "scan", section: "Testing", pages: [{ id: "aiscan", label: "AI scan" }] },
  { id: "replay", label: "Replay", icon: "replay", section: "Testing", pages: [{ id: "replay", label: "Replay" }] },
  { id: "fuzzer", label: "Fuzzer", icon: "fuzzer", section: "Testing", pages: [{ id: "fuzzer", label: "Fuzzer" }] },
  { id: "workflows", label: "Workflows", icon: "activity", section: "Testing", pages: [{ id: "workflows", label: "Workflows" }] },
  { id: "authz", label: "Authz", icon: "authz", section: "Testing", pages: [{ id: "authz", label: "Identities & Authz" }] },
  { id: "collaborator", label: "Collaborator", icon: "collab", section: "Testing", pages: [{ id: "collaborator", label: "Collaborator" }] },
  { id: "organizer", label: "Organizer", icon: "list", section: "Testing", pages: [{ id: "organizer", label: "Organizer" }] },
  { id: "tools", label: "Tools", icon: "tools", section: "Utilities", pages: [{ id: "tools", label: "Codec, Diff, Token analyzer" }, { id: "checks", label: "Custom checks" }, { id: "plugins", label: "Plugins" }, { id: "library", label: "Issue library" }] },
  { id: "assistant", label: "Assistant", icon: "assistant", section: "Utilities", pages: [{ id: "assistant", label: "Assistant" }] },
  { id: "settings", label: "Settings", icon: "settings", section: "Utilities", pages: [{ id: "sessions", label: "Sessions" }, { id: "network", label: "Network" }, { id: "integrations", label: "Integrations" }, { id: "trust", label: "Project trust" }, { id: "about", label: "About & updates" }] },
];

/** Server mode only: who I am, my sessions, and (for administrators and project owners) users and invites. */
function accountGroup(admin: boolean): Group {
  return {
    id: "account",
    label: "Account",
    icon: "authz",
    section: "Account",
    pages: [
      { id: "account", label: "My account" },
      { id: "projects" as Page, label: "Projects" },
      ...(admin ? [{ id: "admin" as Page, label: "Users & invites" }] : []),
    ],
  };
}

/** What a viewer's role reaches (docs/access.md): reading. The server is the authority; this only avoids dead pages. */
const VIEWER_PAGES = new Set<Page>([
  "overview", "search", "findings", "evidence", "issues", "scans", "sitemap", "model", "engagement", "history",
  "wshistory", "streams", "library", "about", "tools", "account", "projects",
]);

const groupOf = (groups: Group[], p: Page) => groups.find((g) => g.pages.some((x) => x.id === p)) ?? GROUPS[2];
/** The sub-tab last opened in each group, so a top tab returns to it. */
const lastIn: Record<string, Page> = {};

function parseHash(groups: Group[]): { page: Page; arg?: string } {
  const [p, arg] = window.location.hash.replace(/^#\/?/, "").split("/");
  const page = (groups.flatMap((g) => g.pages).find((x) => x.id === p)?.id ?? "history") as Page;
  return { page, arg: arg ? decodeURIComponent(arg) : undefined };
}

/** The app, with the project's assignments (ADR-0025) available to everything in it. */
export default function App() {
  return (
    <SharedWorkProvider>
      <AppShell />
    </SharedWorkProvider>
  );
}

function AppShell() {
  const auth = useAuth();
  const shared = useSharedWork();
  const admin = !!auth && (auth.me.user.server_admin || auth.me.role === "owner");
  const viewer = auth?.me.role === "viewer";
  const groups = useMemo(() => {
    const all = auth ? [...GROUPS, accountGroup(admin)] : GROUPS;
    if (!viewer) return all;
    return all
      .map((g) => ({ ...g, pages: g.pages.filter((p) => VIEWER_PAGES.has(p.id)) }))
      .filter((g) => g.pages.length > 0);
  }, [!!auth, admin, viewer]); // eslint-disable-line react-hooks/exhaustive-deps
  // Controls that change the project carry `data-write`; a viewer does not see them (the server refuses them anyway).
  useEffect(() => {
    document.body.classList.toggle("viewer", viewer);
    return () => document.body.classList.remove("viewer");
  }, [viewer]);
  const [route, setRoute] = useState(() => parseHash(groups));
  const [status, setStatus] = useState<Status | null>(null);
  const [counters, setCounters] = useState<Counters | null>(null);
  const [live, setLive] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [theme, setTheme] = usePref<"system" | "light" | "dark">("pm-theme", "system");
  const [collapsed, setCollapsed] = usePref<boolean>("pm-sidebar-collapsed", false);
  const [palette, setPalette] = useState(false);
  const [browserOk, setBrowserOk] = useState(false);
  // The daily update check runs only if the user turned it on (the server
  // also skips it when the last answer is under a day old).
  const [update, setUpdate] = useState<UpdateStatus | null>(null);
  useEffect(() => {
    api
      .get<UpdateStatus>("/update")
      .then((s) => (s.enabled ? api.post<UpdateStatus>("/update/check", {}) : s))
      .then(setUpdate)
      .catch(() => {});
  }, []);
  const [notice, setNotice] = useState<{ message: string; kind: string } | null>(null);
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const onToast = (e: Event) => {
      setNotice((e as CustomEvent).detail);
      clearTimeout(timer);
      timer = setTimeout(() => setNotice(null), 4500);
    };
    window.addEventListener("pm-toast", onToast);
    return () => window.removeEventListener("pm-toast", onToast);
  }, []);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette((p) => !p);
      } else if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === "f") {
        e.preventDefault();
        window.location.hash = "#/search";
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  useEffect(() => {
    if (theme === "system") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  useEffect(() => {
    const onHash = () => setRoute(parseHash(groups));
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, [groups]);

  useEffect(() => {
    const load = () =>
      api
        .get<Status>("/status")
        .then((s) => {
          setStatus(s);
          setCounters(s.counters);
        })
        .catch((e) => setAuthError(e.message));
    load();
    api.get<{ browser_available?: boolean }>("/setup").then((s) => setBrowserOk(!!s.browser_available)).catch(() => {});
    // Pages that change what the header shows (e.g. the engagement) ask for a refresh.
    window.addEventListener("pm-status-changed", load);
    return () => window.removeEventListener("pm-status-changed", load);
  }, []);

  // While in safe mode, a trust given elsewhere (the CLI, another window) shows up as an audit record: look again.
  const safe = status?.safe_mode ?? false;
  const audits = counters?.audit_records;
  useEffect(() => {
    if (safe) window.dispatchEvent(new Event("pm-status-changed"));
  }, [safe, audits]);

  // Live updates: one event stream feeds the nav counters here and the pages' refetches (see live.ts).
  const signedIn = status != null;
  // Presence (ADR-0025) is for owners and testers of a project server; a viewer's stream has none and single-user mode has no
  // hub. The stream's `hello` carries this tab's presence id, and what the tab shows is reported only when it changes.
  const presenceOn = !!auth && !!auth.me.role && auth.me.role !== "viewer";
  const presenceUser = auth?.me.user.id ?? null;
  const presenceCfg = useRef({ on: presenceOn, user: presenceUser });
  presenceCfg.current = { on: presenceOn, user: presenceUser };
  useEffect(() => {
    if (!signedIn) return undefined;
    const close = connectLive(setCounters, setLive, (id, hello) => {
      if (presenceCfg.current.on) setPresenceId(id, hello, presenceCfg.current.user);
    });
    return () => {
      close();
      resetPresence();
    };
  }, [signedIn]);
  usePresenceSync(presenceOn, presenceUser);
  usePresenceReporter(presenceOn, route.page, route.arg);
  // Somebody mentioned you in a comment (the event names the handles, never the text).
  const handle = auth?.me.user.username;
  useLiveEvent(["comments"], (e) => {
    if (e.topic === "resync" || !handle) return;
    const d = e.data;
    if ((d.what === "added" || d.what === "edited") && Array.isArray(d.mentions) && d.mentions.includes(handle) && d.author !== handle) {
      toast(`${String(d.author)} mentioned you in a comment on ${d.target_kind === "issue" ? "a scanner lead" : `${String(d.target_kind)} #${String(d.target_id)}`}`);
    }
  });

  // The header's sub-tabs scroll sideways when narrow: keep the current one in view.
  useEffect(() => {
    document.querySelector(".subtab.active")?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, [route.page, signedIn]);

  const nav = useMemo(
    () => ({
      page: route.page,
      arg: route.arg,
      counters,
      go: (page: Page, arg?: number | string) => {
        window.location.hash = arg === undefined ? `#/${page}` : `#/${page}/${encodeURIComponent(String(arg))}`;
      },
    }),
    [route, counters],
  );

  if (authError) {
    return (
      <div className="signin">
        <div className="signin-card">
          <div className="brand">
            <span className="brand-mark"><Icon name="logo" size={17} stroke={2} /></span>
            <span className="brand-name">Proxy<span>Mind</span></span>
          </div>
          <h2>Not signed in</h2>
          <p>{authError}</p>
          <p className="small">
            Open the link printed by <code style={{ display: "inline" }}>proxymind ui</code>. It looks like
            <code>http://127.0.0.1:7777/auth?token=…</code>
          </p>
        </div>
      </div>
    );
  }

  const PageView = {
    overview: Overview,
    scans: Scans,
    library: Library,
    history: History,
    assistant: Assistant,
    intercept: Intercept,
    rules: Rules,
    replay: Replay,
    fuzzer: Fuzzer,
    approvals: Approvals,
    authz: Authz,
    model: Model,
    issues: Issues,
    tools: Tools,
    plugins: Plugins,
    sitemap: SiteMap,
    engagement: Engagement,
    setup: Setup,
    wshistory: WsHistory,
    streams: Streams,
    workflows: Workflows,
    sessions: Sessions,
    findings: Findings,
    evidence: Evidence,
    audit: Audit,
    network: Network,
    integrations: Integrations,
    trust: Trust,
    collaborator: Collaborator,
    engage: Engage,
    search: Search,
    organizer: Organizer,
    checks: CustomChecks,
    about: About,
    aiscan: AiScan,
    account: Account,
    admin: Admin,
    projects: Projects,
  }[route.page];

  const group = groupOf(groups, route.page);
  lastIn[group.id] = route.page;
  const badge = (id: Page) =>
    id === "intercept" ? counters?.intercepted ?? 0 : id === "approvals" ? counters?.pending_approvals ?? 0 : 0;
  const groupBadge = (g: Group) => g.pages.reduce((n, p) => n + badge(p.id), 0);

  const sections = [...new Set(groups.map((g) => g.section))];
  const nextTheme = { system: "light", light: "dark", dark: "system" } as const;
  const scope = status?.in_scope.join(", ") ?? "";

  return (
    <NavContext.Provider value={nav}>
      <div className={`app ${collapsed ? "collapsed" : ""}`}>
        <aside className="sidebar">
          <div className="brand">
            <span className="brand-mark"><Icon name="logo" size={17} stroke={2} /></span>
            <span className="brand-name">Proxy<span>Mind</span></span>
          </div>
          <nav className="maintabs" aria-label="Main">
            {sections.map((sec) => (
              <div key={sec} style={{ display: "contents" }}>
                <div className="nav-section">{sec}</div>
                {groups.filter((g) => g.section === sec).map((g) => (
                  <button
                    key={g.id}
                    className={`maintab ${group.id === g.id ? "active" : ""}`}
                    aria-current={group.id === g.id ? "page" : undefined}
                    onClick={() => nav.go(lastIn[g.id] ?? g.pages[0].id)}
                    data-testid={`tab-${g.id}`}
                    title={g.label}
                  >
                    <Icon name={g.icon} size={17} />
                    <span className="label">{g.label}</span>
                    {groupBadge(g) > 0 && (
                      <span
                        className="badge"
                        data-testid={g.id === "proxy" ? "intercept-badge" : g.id === "dashboard" ? "approvals-badge" : undefined}
                      >
                        {groupBadge(g)}
                      </span>
                    )}
                    {g.id === "dashboard" && shared.open > 0 && (
                      <span className="badge" data-testid="mywork-group-badge" title={`${shared.open} open for you`}>{shared.open}</span>
                    )}
                    {g.id === "dashboard" && groupBadge(g) === 0 && shared.open === 0 && (counters?.findings ?? 0) > 0 && (
                      <span className="chip plain">{counters?.findings}</span>
                    )}
                  </button>
                ))}
              </div>
            ))}
          </nav>
          <div className="sidebar-foot">
            <div className="project-card" title={status?.project}>
              <span className="avatar">{(status?.you_are ?? "?").replace(/^\w+:/, "").slice(0, 2)}</span>
              <div className="who">
                <b>{status?.you_are ?? "…"}</b>
                <span>{(status?.project ?? "").split(/[\\/]/).pop()}</span>
              </div>
            </div>
            <div className="foot-actions">
              <button
                className="icon-btn"
                onClick={() => setTheme(nextTheme[theme])}
                aria-label={`Theme: ${theme}`}
                title={`Theme: ${theme} (click to change)`}
              >
                <Icon name={theme === "dark" ? "moon" : theme === "light" ? "sun" : "monitor"} size={15} />
                <span className="label">{theme === "system" ? "Auto" : theme === "dark" ? "Dark" : "Light"}</span>
              </button>
              <button
                className="icon-btn"
                onClick={() => setCollapsed(!collapsed)}
                aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
                title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              >
                <Icon name="panel" size={15} />
                <span className="label">v{status?.version}</span>
              </button>
            </div>
          </div>
        </aside>
        <div className="main-col">
          <header className="topnav">
            <div className="crumbs">
              {group.pages.length === 1 && group.pages[0].label !== group.label ? (
                <>
                  <span>{group.label}</span>
                  <Icon name="chevron" size={14} />
                  <b>{group.pages[0].label}</b>
                </>
              ) : group.pages.length === 1 ? (
                <b>{group.label}</b>
              ) : (
                <span>{group.label}</span>
              )}
            </div>
            {group.pages.length > 1 && (
              <nav className="subtabs" aria-label={group.label}>
                {group.pages.map((p) => (
                  <button
                    key={p.id}
                    className={`subtab ${route.page === p.id ? "active" : ""}`}
                    aria-current={route.page === p.id ? "page" : undefined}
                    onClick={() => nav.go(p.id)}
                  >
                    {p.label}
                    {badge(p.id) > 0 && <span className="badge">{badge(p.id)}</span>}
                    {p.id === "findings" && shared.open > 0 && (
                      <span className="badge" data-testid="mywork-badge" title={`${shared.open} open for you`}>{shared.open}</span>
                    )}
                  </button>
                ))}
              </nav>
            )}
            <div className="topnav-status">
              {auth && <ProjectSwitcher />}
              <PresenceAvatars />
              {browserOk && (
                <button
                  className="btn primary sm"
                  data-testid="open-browser"
                  title="Open a browser that goes through ProxyMind and trusts its CA"
                  onClick={() =>
                    openBrowser()
                      .then((b) => toast(`Browser opened at ${b.url}`))
                      .catch((e) => toast(e.message, "bad"))
                  }
                >
                  <Icon name="globe" size={14} /> Open browser
                </button>
              )}
              {update?.available && (
                <a className="pill" href="#/about" title="A newer ProxyMind release is out" data-testid="update-available">
                  <Icon name="activity" size={13} /> {update.latest} available
                </a>
              )}
              <button className="pill search-pill" onClick={() => setPalette(true)} aria-label="Open command palette">
                <Icon name="search" size={13} />
                <span className="hide-narrow">Jump to…</span>
                <kbd>{/Mac/.test(navigator.platform) ? "⌘K" : "Ctrl K"}</kbd>
              </button>
              <span className="pill hide-narrow" title={`Scope: ${scope}`}>
                <Icon name="globe" size={13} />
                <span className="ellipsis-text meta">
                  {status?.engagement ? <b>{status.engagement}</b> : "No engagement"} · {scope || "no scope"}
                </span>
              </span>
              <span className="pill" title={live ? "Live: updates stream in" : "Reconnecting…"}>
                <span className={`live ${live ? "" : "off"}`} />
                {(counters?.exchanges ?? 0).toLocaleString()} exchanges
              </span>
            </div>
          </header>
          <main className="main">
            {status?.safe_mode && (
              <div className="safe-banner" role="alert" data-testid="safe-banner">
                <Icon name="alert" size={15} />
                <span>
                  <b>Safe mode.</b> This project did not come from this installation, or its settings changed since you trusted
                  it. Its listeners, schedules, triggers, rewrite and upstream rules are off, and agents cannot send.
                </span>
                <button className="btn sm primary" data-testid="safe-banner-review" onClick={() => nav.go("trust")}>
                  Review and trust this project
                </button>
              </div>
            )}
            <PageBoundary resetKey={route.page}>
              <PageView />
            </PageBoundary>
          </main>
          {notice && (
            <div className={`toast ${notice.kind}`} role="status" data-testid="toast">
              <Icon name={notice.kind === "bad" ? "alert" : "check"} size={15} />
              <span>{notice.message}</span>
            </div>
          )}
          <CommandPalette
            open={palette}
            onClose={() => setPalette(false)}
            items={groups.flatMap((g) =>
              g.pages.map((p) => ({
                id: p.id,
                label: p.label,
                group: g.label,
                icon: g.icon,
                run: () => nav.go(p.id),
              })),
            )}
          />
        </div>
      </div>
    </NavContext.Provider>
  );
}
