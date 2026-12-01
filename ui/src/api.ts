// Thin client for the ProxyMind REST API. Auth is the HttpOnly cookie set
// by the /auth link; state-changing calls add the X-ProxyMind header the
// server requires.

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    /** The machine code of an `{error, code}` answer (server mode), e.g. `fresh_login_required`. */
    public code?: string,
    /** Seconds from `Retry-After` (throttled sign-ins). */
    public retryAfter?: number,
    /** The parsed JSON body of the answer, when it was an object (a 422 may carry a `preview`). */
    public detail?: Record<string, unknown>,
  ) {
    super(message);
  }
}

/**
 * Hooks the server-mode shell installs (see auth.tsx). In single-user mode nothing is installed and `call` behaves as
 * it always did. `reauthenticate` resolves true once the person signed in again.
 */
export const authHooks: {
  serverMode: boolean;
  onUnauthenticated?: () => void;
  onNotMember?: () => void;
  /** A 403 `forbidden`: the role may have changed since the page last read it. */
  onForbidden?: () => void;
  /** A 404 `project_not_found` on the selected project: it was archived, deleted or this account was removed from it. */
  onProjectGone?: () => void;
  reauthenticate?: () => Promise<boolean>;
} = { serverMode: false };

// ---- the selected project (ADR-0023 step 8) ------------------------------------------------------------------------
// In server mode the UI addresses the selected project by `/api/v1/projects/{id}/<route>`; with none selected (single-user
// mode, or no `?project=` in the address of a server) the unprefixed legacy form is used, which the server resolves to the
// default project. Routes with no project of their own (sign-in and accounts, the project list, the administrator's
// views) are never prefixed. This must agree with the server's `is_server_path`.

let currentProject: string | null = null;

/** Sets the project every later call addresses (null: the legacy unprefixed form). Called by the shell before it renders. */
export function setApiProject(id: string | null) {
  currentProject = id;
}

/** The project the API client addresses now (null: the legacy form). */
export const apiProject = () => currentProject;

/** True for a route that belongs to the server rather than a project (`/projects…`, `/admin/projects…`, `/auth…` but not the members). */
export function isServerRoute(path: string): boolean {
  const p = path.split("?")[0];
  if (p === "/projects" || p.startsWith("/projects/") || p === "/admin/projects" || p.startsWith("/admin/projects/")) return true;
  return (p === "/auth" || p.startsWith("/auth/")) && p !== "/auth/members" && !p.startsWith("/auth/members/");
}

/** The URL of an API route for the selected project (use it for links and `fetch` that do not go through `api`). */
export function apiUrl(path: string): string {
  return currentProject && !isServerRoute(path) ? `/api/v1/projects/${currentProject}${path}` : `/api/v1${path}`;
}

function parseError(res: Response, text: string): ApiError {
  let msg = text;
  let code: string | undefined;
  let detail: Record<string, unknown> | undefined;
  try {
    const j = JSON.parse(text);
    msg = j.error ?? text;
    code = typeof j.code === "string" ? j.code : undefined;
    detail = j && typeof j === "object" && !Array.isArray(j) ? j : undefined;
  } catch {
    /* plain text error */
  }
  const ra = Number(res.headers.get("Retry-After"));
  return new ApiError(res.status, msg || res.statusText, code, Number.isFinite(ra) && ra > 0 ? ra : undefined, detail);
}

/** In server mode: a lost session sends the person to the sign-in screen, a missing membership to its own screen. */
function noteAuthFailure(e: ApiError) {
  if (!authHooks.serverMode) return;
  if (e.status === 401 && e.code === "unauthenticated") authHooks.onUnauthenticated?.();
  else if (e.status === 403 && e.code === "not_a_member") authHooks.onNotMember?.();
  else if (e.status === 403 && e.code === "forbidden") authHooks.onForbidden?.();
  else if (e.status === 404 && e.code === "project_not_found") authHooks.onProjectGone?.();
}

async function call<T>(method: string, path: string, body?: unknown, retried = false): Promise<T> {
  const headers: Record<string, string> = {};
  if (method !== "GET") headers["X-ProxyMind"] = "1";
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(apiUrl(path), {
    method,
    headers,
    credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  if (!res.ok) {
    const err = parseError(res, text);
    // A sensitive action needs a recent sign-in: ask once, then repeat it once.
    if (authHooks.serverMode && !retried && needsSignIn(err) && authHooks.reauthenticate) {
      if (await authHooks.reauthenticate()) return call<T>(method, path, body, true);
      throw err;
    }
    noteAuthFailure(err);
    throw err;
  }
  return (text ? JSON.parse(text) : null) as T;
}

/** `fresh_login_required`, and `second_sign_in_required` (an export with secrets: sign in again, then repeat it). */
function needsSignIn(err: ApiError): boolean {
  return err.status === 403 && (err.code === "fresh_login_required" || err.code === "second_sign_in_required");
}

/** A file the server made for the person: its bytes, the name it suggested and the audit checkpoint beside it. */
export interface Downloaded {
  blob: Blob;
  filename: string;
  /** The signed checkpoint of the project's audit chain, as JSON text (`X-ProxyMind-Checkpoint`), when sent. */
  checkpoint: string | null;
  sha256: string | null;
}

/** A POST whose answer is a file (the whole-project export). Asks for a sign-in once, like `call`. */
async function download(path: string, body: unknown, retried = false): Promise<Downloaded> {
  const res = await fetch(apiUrl(path), {
    method: "POST",
    headers: { "X-ProxyMind": "1", "Content-Type": "application/json" },
    credentials: "same-origin",
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const err = parseError(res, await res.text());
    if (authHooks.serverMode && !retried && needsSignIn(err) && authHooks.reauthenticate) {
      if (await authHooks.reauthenticate()) return download(path, body, true);
      throw err;
    }
    noteAuthFailure(err);
    throw err;
  }
  const named = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") ?? "");
  const header = res.headers.get("X-ProxyMind-Checkpoint");
  let checkpoint: string | null = null;
  try {
    checkpoint = header ? atob(header) : null;
  } catch {
    checkpoint = null;
  }
  return {
    blob: await res.blob(),
    filename: named?.[1] ?? "project.pmproj",
    checkpoint,
    sha256: res.headers.get("X-ProxyMind-Export-SHA256"),
  };
}

/**
 * A POST whose body is a file (importing a project): the browser streams it from disk, so nothing is held in memory.
 * Asks for a sign-in once, like `call`. A passphrase (for a sealed file) goes in a header, because the body is the file.
 */
async function upload<T>(path: string, file: Blob, passphrase?: string, retried = false): Promise<T> {
  const headers: Record<string, string> = { "X-ProxyMind": "1", "Content-Type": "application/octet-stream" };
  if (passphrase) headers["X-ProxyMind-Passphrase"] = passphrase;
  const res = await fetch(apiUrl(path), { method: "POST", headers, credentials: "same-origin", body: file });
  const text = await res.text();
  if (!res.ok) {
    const err = parseError(res, text);
    if (authHooks.serverMode && !retried && needsSignIn(err) && authHooks.reauthenticate) {
      if (await authHooks.reauthenticate()) return upload<T>(path, file, passphrase, true);
      throw err;
    }
    noteAuthFailure(err);
    throw err;
  }
  return (text ? JSON.parse(text) : null) as T;
}

export const api = {
  /** A POST whose body is a file (importing a project). */
  upload,
  get: <T>(path: string) => call<T>("GET", path),
  post: <T>(path: string, body?: unknown) => call<T>("POST", path, body ?? {}),
  patch: <T>(path: string, body: unknown) => call<T>("PATCH", path, body),
  put: <T>(path: string, body: unknown) => call<T>("PUT", path, body),
  /** A POST that answers with a file (exporting a project). */
  download,
  /** `body`: for the few DELETE routes that take one (deleting a project asks for its name). */
  del: <T>(path: string, body?: unknown) => call<T>("DELETE", path, body),
  /** A GET whose body is text (not JSON), e.g. a rendered report. */
  text: async (path: string): Promise<string> => {
    const res = await fetch(apiUrl(path), { credentials: "same-origin" });
    const text = await res.text();
    if (!res.ok) {
      const err = parseError(res, text);
      noteAuthFailure(err);
      throw err;
    }
    return text;
  },
};

/** Saves text as a file in the browser (for downloads that need a POST). */
export function saveText(name: string, text: string, type = "application/json") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function qs(params: Record<string, string | number | boolean | undefined | null>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

// ---- types ----------------------------------------------------------------
// Types that match the API contract come from api-types.gen.ts (cargo xtask contracts).

import type { IssueLink, IntegrationView, ExchangeSummary, BodyView, WsPage, IdentityInfo, LoginRecording, LoggedOutLearned, AuthzRow, AuthzCandidate, CoverageCell, Coverage, IssueType, Retest, FindingProve, ProofResult, ReplayResult, AuditRecord, AuditVerification, BrowserOpened, ApprovalRow as Approval } from "./api-types.gen";
export type { IssueLink, IntegrationView, ExchangeSummary, BodyView, WsPage, IdentityInfo, LoginRecording, LoggedOutLearned, AuthzRow, AuthzCandidate, CoverageCell, Coverage, IssueType, Retest, FindingProve, ProofResult, ReplayResult, AuditRecord, AuditVerification, BrowserOpened, Approval };

// Hand-written types: narrower than the contract or shaped for the UI.


export interface Counters {
  exchanges: number;
  last_exchange_id: number;
  pending_approvals: number;
  findings: number;
  audit_records: number;
  intercepted: number;
}

export interface Status {
  version: string;
  project: string;
  you_are: string;
  engagement: string | null;
  in_scope: string[];
  counters: Counters;
  /** This installation does not trust the project file (threat model F-2): its settings are held back. */
  safe_mode?: boolean;
}

export interface ExchangePage {
  /** With a query: how many exchanges were looked at. */
  scanned?: number;
  exchanges: ExchangeSummary[];
  next_before_id?: number;
}

export interface DiffLine { op: "same" | "added" | "removed"; text: string }
export interface LineDiff { lines: DiffLine[]; added: number; removed: number; truncated: boolean }

/** One change rules or the intercept editor made to an exchange's traffic. */
export interface TrafficChange {
  phase: "request" | "response";
  by: "rule" | "intercept" | "hook";
  /** The rule (its comment, or part and match) or a label for the editor. */
  name: string;
  note?: string;
}

export interface ExchangeDetail {
  summary: ExchangeSummary;
  request: string;
  response: string | null;
  request_b64?: string;
  response_b64?: string | null;
  /** Full length when the text was cut (`?max=`). */
  request_truncated?: number;
  response_truncated?: number;
  /** Body as people read it: de-chunked, decompressed, markup kept (null when absent or binary). For Pretty/Render. */
  request_body?: string | null;
  response_body?: string | null;
  /** gRPC / Protobuf message as editable text (one `@message` per gRPC message); absent for other traffic. */
  request_protobuf?: string;
  response_protobuf?: string;
  /** When rules or the intercept editor changed the traffic: `request` is what went to the server and `response` is
   *  what the server sent. `request_original` is the request as the browser sent it, `response_delivered` the response
   *  as the browser received it. Each is absent when unchanged. */
  request_original?: string;
  response_delivered?: string;
  request_original_truncated?: number;
  response_delivered_truncated?: number;
  request_original_b64?: string;
  response_delivered_b64?: string;
  /** What changed the traffic; empty when nothing did. */
  changes: TrafficChange[];
  /** One line diff per changed message: request from the browser's to the one sent, response from the server's to the
   *  delivered one. */
  diffs: { phase: "request" | "response"; from_label: string; to_label: string; lines: LineDiff }[];
  view: {
    url: string;
    request: { start_line: string; body?: BodyView };
    response?: { start_line: string; body?: BodyView };
    possible_prompt_injection?: string[];
  };
}

export interface WsMessage {
  id: number;
  ts_ms: number;
  from: "client" | "server";
  kind: string;
  len: number;
  text?: string;
  hex?: string;
  truncated: boolean;
  compressed: boolean;
  possible_prompt_injection?: string[];
}

export interface Operation {
  key: string;
  method: string;
  origin: string;
  template: string;
  kind: string;
  object_type?: string;
  query_params: string[];
  body_params: string[];
  count: number;
  statuses: Record<string, number>;
  identities: string[];
  authenticated: boolean;
  examples: number[];
}

export interface ModelObject {
  object_type: string;
  id: string;
  owner?: string;
  owner_source?: string;
  accessed_by: string[];
}

export interface Proof {
  proof_id: number;
  oracle: string;
  proven: boolean;
  confidence: string;
  reasons: string[];
  exchange_ids: number[];
  created_ms: number;
  actor: string;
}

export interface Finding {
  id: number;
  title: string;
  vuln_class: string;
  severity: string;
  status: string;
  url: string;
  description: string;
  evidence: number[];
  actor: string;
  created_ms: number;
  proofs?: Proof[];
  issue?: IssueType;
  retest?: Retest | null;
  duplicates?: number;
  /** Issues created for it in Jira, GitHub or GitLab. */
  issue_links?: IssueLink[];
  /** Model-written explanation and fix (Markdown), if someone asked for one. */
  explanation?: string;
}

export interface ReportTemplate {
  name: string;
  description: string;
  format: "html" | "md";
  body: string;
  builtin: boolean;
}

export const cweUrl = (n: number) => `https://cwe.mitre.org/data/definitions/${n}.html`;

export const fmtTime = (ms: number) => new Date(ms).toLocaleTimeString();
export const fmtDateTime = (ms: number) => new Date(ms).toLocaleString();
export const fmtBytes = (n: number | null | undefined) =>
  n == null ? "–" : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
export const originOf = (e: ExchangeSummary) => {
  const def = e.scheme === "https" ? 443 : 80;
  const host = e.host.includes(":") ? `[${e.host}]` : e.host;
  return `${e.scheme}://${host}${e.port === def ? "" : `:${e.port}`}`;
};

/** Opens ProxyMind's browser window (through the proxy, trusting its CA). */
export const openBrowser = (url?: string) => api.post<BrowserOpened>("/browser/open", url ? { url } : {});

/** Shows a short message in the corner (the app shell listens). */
export function toast(message: string, kind: "ok" | "bad" = "ok") {
  window.dispatchEvent(new CustomEvent("pm-toast", { detail: { message, kind } }));
}
