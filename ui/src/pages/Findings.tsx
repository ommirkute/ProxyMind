import { useState } from "react";
import { AttackGraph } from "../AttackGraph";
import { api, apiUrl, cweUrl, fmtDateTime, toast, type Finding, type FindingProve, type IdentityInfo, type IssueLink, type IntegrationView, type IssueType, type ProofResult, type ReportTemplate, type Retest } from "../api";
import { AssignControl, AssignFilterBar, AssigneeTag, NO_FILTER, passes, type AssignFilter } from "../assignparts";
import { CommentBadge, CommentThread, useCommentCounts } from "../commentparts";
import { Chip, Empty, ErrorBox, ExchangeLink, Panel, useAction, useLoad, useNav } from "../components";
import { HereDots, HereTag } from "../presenceparts";
import { useSharedWork } from "../sharedwork";

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

export default function Findings() {
  const { arg, go, counters } = useNav();
  const list = useLoad(() => api.get<Finding[]>("/findings"), [counters?.findings, counters?.audit_records]);
  const selected = arg ? Number(arg) : undefined;
  const [creating, setCreating] = useState(false);
  const shared = useSharedWork();
  const [assign, setAssign] = useState<AssignFilter>(NO_FILTER);
  const sorted = [...(list.data ?? [])]
    .filter((f) => !shared.enabled || passes(assign, shared.of("finding", f.id)))
    .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || b.id - a.id);
  const counts = useCommentCounts("finding", sorted.map((f) => f.id));

  return (
    <div className="content">
      <div className="split">
        <Panel
          title="Findings"
          actions={
            <>
              <span className="small muted">Report:</span>
              {[["md", "Markdown"], ["html", "HTML"], ["json", "JSON"], ["sarif", "SARIF"]].map(([f, label]) => (
                <a key={f} className="btn" href={apiUrl(`/report?format=${f}`)} download={`proxymind-report.${f}`} data-testid={`report-${f}`}
                  style={{ textDecoration: "none", padding: "6px 10px", border: "1px solid var(--border)", borderRadius: 6 }}>
                  {label}
                </a>
              ))}
              <button data-write className="btn primary" onClick={() => setCreating((c) => !c)}>New finding</button>
            </>
          }
        >
          <ErrorBox error={list.error} />
          <AssignFilterBar value={assign} onChange={setAssign} />
          {creating && <NewFinding onDone={(id) => { setCreating(false); list.reload(); go("findings", id); }} />}
          {sorted.length === 0 && !creating && <Empty>No findings yet.</Empty>}
          <ReportBuilder />
          {sorted.length > 0 && (
            <table className="grid" data-testid="findings">
              <thead><tr><th>#</th><th>Severity</th><th>Title</th><th>Status</th></tr></thead>
              <tbody>
                {sorted.map((f) => (
                  <tr key={f.id} className="clickable" data-testid={`finding-row-${f.id}`} onClick={() => go("findings", f.id)} style={selected === f.id ? { background: "var(--accent-soft)" } : undefined}>
                    <td className="muted">{f.id}</td>
                    <td><Chip value={f.severity} /></td>
                    <td>
                      {f.title} <CommentBadge n={counts[String(f.id)]} testid={`finding-comments-${f.id}`} /> <HereDots kind="finding" id={f.id} /> <AssigneeTag kind="finding" id={f.id} />
                      <div className="small muted mono">{f.url}</div>
                      {f.issue && <div className="small muted">{f.issue.name} · {f.issue.cwe.map((n) => `CWE-${n}`).join(", ")}</div>}
                    </td>
                    <td><Chip value={f.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
        {selected ? <FindingDetail key={selected} id={selected} onChange={list.reload} /> : <Panel><Empty>Select a finding.</Empty></Panel>}
      </div>
      <AttackGraph refresh={counters?.audit_records} />
    </div>
  );
}

function NewFinding({ onDone }: { onDone: (id: number) => void }) {
  const [f, setF] = useState({ title: "", vuln_class: "idor", severity: "medium", description: "", evidence: "" });
  const action = useAction();
  const save = () =>
    action.run(async () => {
      const evidence = f.evidence.split(/[ ,]+/).filter(Boolean).map(Number);
      const created = await api.post<Finding>("/findings", { ...f, evidence });
      onDone(created.id);
    });
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>) =>
    setF((x) => ({ ...x, [k]: e.target.value }));
  return (
    <div className="panel" style={{ background: "var(--panel-2)" }}>
      <div className="row">
        <input aria-label="Title" className="grow" placeholder="Title" value={f.title} onChange={set("title")} />
        <select aria-label="Class" value={f.vuln_class} onChange={set("vuln_class")}>
          {["idor", "bfla", "authn", "sqli", "xss", "ssrf", "mass_assignment", "business_logic", "other"].map((c) => <option key={c}>{c}</option>)}
        </select>
        <select aria-label="Severity" value={f.severity} onChange={set("severity")}>
          {SEVERITY_ORDER.map((c) => <option key={c}>{c}</option>)}
        </select>
      </div>
      <textarea aria-label="Description" rows={3} placeholder="What is wrong, impact, how to reproduce" value={f.description} onChange={set("description")} style={{ marginTop: 6 }} />
      <div className="row" style={{ marginTop: 6 }}>
        <input aria-label="Evidence" className="grow" placeholder="Evidence exchange ids, e.g. 12, 15" value={f.evidence} onChange={set("evidence")} />
        <button data-write className="btn primary" disabled={!f.title || !f.evidence || action.busy} onClick={save}>Save</button>
      </div>
      <ErrorBox error={action.error} />
    </div>
  );
}

function FindingDetail({ id, onChange }: { id: number; onChange: () => void }) {
  const f = useLoad(() => api.get<Finding>(`/findings/${id}`), [id]);
  const ids = useLoad(() => api.get<IdentityInfo[]>("/identities"), []);
  const [attacker, setAttacker] = useState("");
  const [exchange, setExchange] = useState("");
  const [result, setResult] = useState<ProofResult | null>(null);
  const [xss, setXss] = useState<{ url: string; raw: string } | null>(null);
  const action = useAction();

  if (f.error) return <Panel><ErrorBox error={f.error} /></Panel>;
  if (!f.data) return <Panel><span className="muted">Loading…</span></Panel>;
  const d = f.data;
  const ex = exchange || String(d.evidence[0] ?? "");

  const setStatus = (status: string) =>
    action.run(async () => {
      await api.patch(`/findings/${id}`, { id, status });
      f.reload();
      onChange();
    });
  const prove = () =>
    action.run(async () => {
      const r = await api.post<ProofResult>("/proofs", { oracle: "differential_authz", exchange_id: Number(ex), attacker, finding_id: id });
      setResult(r);
      f.reload();
      onChange();
    });
  const xssForm = xss ?? xssTemplate(d.url);
  const proveXss = () =>
    action.run(async () => {
      const r = await api.post<ProofResult>("/proofs", { oracle: "reflection", url: xssForm.url, raw: xssForm.raw, finding_id: id });
      setResult(r);
      f.reload();
      onChange();
    });
  const retest = () =>
    action.run(async () => {
      const r = await api.post<Retest>(`/findings/${id}/retest`);
      toast(r.reproduced === false ? "Not reproduced" : r.reproduced ? "Still reproduces" : "Retest couldn't run", r.reproduced ? "bad" : "ok");
      f.reload();
      onChange();
    });
  const autoProve = () =>
    action.run(async () => {
      const r = await api.post<FindingProve>(`/findings/${id}/prove`);
      toast(r.proven ? `Proven by ${r.oracle}` : `Not proven: ${r.reasons[0] ?? ""}`, r.proven ? "ok" : "bad");
      f.reload();
      onChange();
    });
  const rerun = (proofId: number) =>
    action.run(async () => {
      setResult(await api.post<ProofResult>(`/proofs/${proofId}/rerun`));
      f.reload();
    });

  return (
    <div style={{ minWidth: 0 }} data-testid="finding-detail">
    <Panel title={<>#{d.id} {d.title}</>}>
      <div className="row small" style={{ marginBottom: 8 }}>
        <Chip value={d.severity} />
        <Chip value={d.status} />
        <span className="muted">{d.vuln_class}</span>
        <span className="muted">by {d.actor} · {fmtDateTime(d.created_ms)}</span>
        <HereTag kind="finding" id={id} />
      </div>
      <div className="row small" style={{ marginBottom: 8 }}>
        <AssignControl kind="finding" id={id} />
      </div>
      <div className="mono small" style={{ wordBreak: "break-all" }}>{d.url}</div>
      <p style={{ whiteSpace: "pre-wrap" }}>{d.description || <span className="muted">No description.</span>}</p>
      <div className="small">
        Evidence: {d.evidence.length ? d.evidence.map((e) => <span key={e}><ExchangeLink id={e} /> </span>) : "–"}
        {!!d.duplicates && <span className="muted"> · {d.duplicates} duplicate report(s) merged in</span>}
      </div>
      {d.issue && <IssueCard issue={d.issue} />}
      <TrackerIssues id={id} links={d.issue_links ?? []} onDone={() => { f.reload(); onChange(); }} />
      <div className="row" style={{ marginTop: 8 }}>
        <button data-write className="btn" disabled={action.busy} onClick={retest} data-testid="retest">
          {action.busy ? "Retesting…" : "Retest"}
        </button>
        {d.status !== "proven" && (
          <button data-write className="btn" disabled={action.busy} onClick={autoProve} data-testid="auto-prove" title="Pick the oracle that fits this issue's class and try to prove it">
            {action.busy ? "Proving…" : "Auto-prove"}
          </button>
        )}
        {d.retest ? (
          <span className="small" data-testid="retest-result">
            <Chip value={d.retest.reproduced === null ? "not checked" : d.retest.reproduced ? "reproduced" : "not reproduced"} />{" "}
            {d.retest.summary} <span className="muted">({fmtDateTime(d.retest.ts_ms)})</span>
          </span>
        ) : (
          <span className="small muted">Re-runs the proof, or the scanner check for this issue type, to see if it's fixed.</span>
        )}
      </div>

      <Explain id={id} text={d.explanation ?? ""} onDone={f.reload} />

      <h3>Proofs</h3>
      {d.proofs?.length ? (
        d.proofs.map((p) => (
          <div key={p.proof_id} className="panel" style={{ background: "var(--panel-2)" }} data-testid={`proof-${p.proof_id}`}>
            <div className="row">
              <Chip value={p.proven ? "proven" : "not proven"} />
              <strong className="grow">{p.oracle}</strong>
              <span className="small muted">{p.confidence} confidence · #{p.proof_id}</span>
              <button data-write className="btn" disabled={action.busy} onClick={() => rerun(p.proof_id)}>Re-run</button>
            </div>
            <ul className="small">{p.reasons.map((r) => <li key={r}>{r}</li>)}</ul>
            <div className="small muted">Requests: {p.exchange_ids.map((e) => <span key={e}><ExchangeLink id={e} /> </span>)}</div>
          </div>
        ))
      ) : (
        <p className="muted small">Not proven yet. A finding becomes proven only when ProxyMind verifies it.</p>
      )}

      <div className="row" style={{ marginTop: 8 }}>
        <span className="small">Prove access control: replay</span>
        <input aria-label="Owner exchange" value={ex} onChange={(e) => setExchange(e.target.value)} style={{ width: 70 }} />
        <span className="small">as</span>
        <select aria-label="Attacker" value={attacker} onChange={(e) => setAttacker(e.target.value)}>
          <option value="">choose identity…</option>
          {ids.data?.map((i) => <option key={i.name} value={i.name}>{i.name}</option>)}
        </select>
        <button data-write className="btn primary" disabled={!attacker || !ex || action.busy} onClick={prove} data-testid="prove">
          {action.busy ? "Proving…" : "Prove"}
        </button>
      </div>
      <details style={{ marginTop: 8 }} open={d.vuln_class.toLowerCase().includes("xss")}>
        <summary className="small">Prove XSS in a headless browser</summary>
        <p className="small muted">
          Put <code>{"{{xss_url}}"}</code> (percent-encoded payload), <code>{"{{xss}}"}</code> (as is) or <code>{"{{token}}"}</code> (in
          your own payload calling <code>pmProof()</code> or <code>alert()</code>) where the payload goes. The recorded response is
          rendered offline with every other request blocked; it is proven only if the script runs.
        </p>
        <div className="row">
          <input aria-label="XSS target" className="grow mono" placeholder="http://host:port" value={xssForm.url}
            onChange={(e) => setXss({ ...xssForm, url: e.target.value })} />
          <button data-write className="btn primary" disabled={!xssForm.url || !xssForm.raw || action.busy} onClick={proveXss} data-testid="prove-xss">
            {action.busy ? "Proving…" : "Prove XSS"}
          </button>
        </div>
        <textarea aria-label="XSS request" className="mono" rows={4} value={xssForm.raw} style={{ marginTop: 6, width: "100%" }}
          onChange={(e) => setXss({ ...xssForm, raw: e.target.value })} />
      </details>
      {result?.status === "completed" && (
        <div className={result.proven ? "notice" : "error"} data-testid="proof-result">
          {result.proven ? "Proven" : "Not proven"} ({result.confidence}): {result.reasons.join(" · ")}
        </div>
      )}
      {result && result.status !== "completed" && <div className="error">{result.status}: {result.reasons.join("; ")}</div>}
      <ErrorBox error={action.error} />

      <h3>Decision</h3>
      <div className="row">
        <button data-write className="btn" onClick={() => setStatus("confirmed")} disabled={action.busy}>Confirm</button>
        <button data-write className="btn" onClick={() => setStatus("false_positive")} disabled={action.busy}>False positive</button>
        <button data-write className="btn" onClick={() => setStatus("reported")} disabled={action.busy}>Reported</button>
        <button data-write className="btn" onClick={() => setStatus("fixed")} disabled={action.busy}>Fixed</button>
        <button data-write className="btn" onClick={() => setStatus("accepted_risk")} disabled={action.busy}>Accept risk</button>
        <button data-write className="btn" onClick={() => setStatus("suspected")} disabled={action.busy}>Back to suspected</button>
      </div>
    </Panel>
    <CommentThread target={{ kind: "finding", id }} />
    </div>
  );
}

/** Issues created for a finding in Jira, GitHub or GitLab, and a way to create one. */
function TrackerIssues({ id, links, onDone }: { id: number; links: IssueLink[]; onDone: () => void }) {
  const integrations = useLoad(() => api.get<IntegrationView[]>("/integrations"), []);
  const [name, setName] = useState("");
  const action = useAction();
  const trackers = (integrations.data ?? []).filter((i) => ["jira", "github", "gitlab"].includes(i.kind) && i.active);
  const chosen = name || trackers[0]?.name || "";
  const has = links.some((l) => l.integration === chosen);
  const send = () =>
    action.run(async () => {
      const l = await api.post<IssueLink>(`/findings/${id}/issue`, { integration: chosen, update: has });
      toast(`${has ? "Updated" : "Created"} ${l.key} in ${l.integration}`, "ok");
      onDone();
    });
  return (
    <div style={{ marginTop: 8 }} data-testid="tracker-issues">
      {links.map((l) => (
        <div key={l.integration} className="small" data-testid="issue-link">
          Issue in {l.integration} ({l.kind}):{" "}
          <a href={l.url} target="_blank" rel="noopener noreferrer">{l.key}</a>
          <span className="muted"> · {fmtDateTime(l.updated_ms)}</span>
        </div>
      ))}
      {trackers.length > 0 && (
        <div className="row">
          <select aria-label="Tracker" value={chosen} onChange={(e) => setName(e.target.value)}>
            {trackers.map((t) => <option key={t.name} value={t.name}>{t.name} ({t.kind})</option>)}
          </select>
          <button data-write className="btn" disabled={action.busy || !chosen} onClick={send} data-testid="create-issue">
            {action.busy ? "Sending…" : has ? "Update issue in…" : "Create issue in…"}
          </button>
          <span className="small muted">Text and requests are redacted before they leave.</span>
        </div>
      )}
      <ErrorBox error={action.error} />
    </div>
  );
}

/** A starting point for an XSS proof: the finding's URL with its first query value (or a new q) as the payload. */
function xssTemplate(findingUrl: string): { url: string; raw: string } {
  try {
    const u = new URL(findingUrl);
    const pairs = u.search.slice(1).split("&").filter(Boolean);
    const query = pairs.length
      ? [`${pairs[0].split("=")[0]}={{xss_url}}`, ...pairs.slice(1)].join("&")
      : "q={{xss_url}}";
    return { url: u.origin, raw: `GET ${u.pathname}?${query} HTTP/1.1\nHost: ${u.host}\n\n` };
  } catch {
    return { url: "", raw: "GET /?q={{xss_url}} HTTP/1.1\nHost: x\n\n" };
  }
}

/** What the issue library says about a finding's kind of issue. */
export function IssueCard({ issue }: { issue: IssueType }) {
  return (
    <div className="panel" style={{ background: "var(--panel-2)", marginTop: 8 }} data-testid="issue-card">
      <div className="row small">
        <strong>{issue.name}</strong>
        {issue.cwe.map((n) => <a key={n} href={cweUrl(n)} target="_blank" rel="noreferrer noopener">CWE-{n}</a>)}
        <span className="muted">{issue.owasp}</span>
        {issue.owasp_api && <span className="muted">{issue.owasp_api}</span>}
      </div>
      <p className="small" style={{ margin: "6px 0" }}><b>What it is.</b> {issue.background}</p>
      <p className="small" style={{ margin: "6px 0" }}><b>Impact.</b> {issue.impact}</p>
      <p className="small" style={{ margin: "6px 0" }}><b>How to fix.</b> {issue.remediation}</p>
      {issue.references.length > 0 && (
        <div className="small muted">
          {issue.references.map((r) => <div key={r}><a href={r} target="_blank" rel="noreferrer noopener">{r}</a></div>)}
        </div>
      )}
    </div>
  );
}

const FORMATS = [["html", "HTML"], ["pdf", "PDF"], ["md", "Markdown"], ["json", "JSON"], ["sarif", "SARIF"]];

/** Choose a template, format and filters; preview or download the report. */
function ReportBuilder() {
  const templates = useLoad(() => api.get<ReportTemplate[]>("/report/templates"), []);
  const [open, setOpen] = useState(false);
  const [opts, setOpts] = useState({ template: "technical", format: "html", min: "", evidence: true });
  const [preview, setPreview] = useState<string | null>(null);
  const names = [...new Set((templates.data ?? []).map((t) => t.name))];
  const formatsFor = (name: string) => (templates.data ?? []).filter((t) => t.name === name).map((t) => t.format as string);
  const templated = opts.format === "html" || opts.format === "md" || opts.format === "pdf";
  const params = new URLSearchParams({ format: opts.format });
  if (templated) params.set("template", opts.template);
  if (opts.min) params.set("min_severity", opts.min);
  if (!opts.evidence) params.set("evidence", "false");
  const href = apiUrl(`/report?${params}`);
  const canRender = !templated || formatsFor(opts.template).includes(opts.format === "pdf" ? "html" : opts.format);

  return (
    <details open={open} onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)} style={{ marginBottom: 12 }} data-testid="report-builder">
      <summary className="small"><b>Report builder</b> <span className="muted">· executive, technical, compliance or your own template</span></summary>
      <ErrorBox error={templates.error} />
      <div className="row" style={{ marginTop: 8 }}>
        <select aria-label="Report template" value={opts.template} onChange={(e) => setOpts({ ...opts, template: e.target.value })} disabled={!templated}>
          {names.map((n) => <option key={n} value={n}>{n}</option>)}
        </select>
        <select aria-label="Report format" value={opts.format} onChange={(e) => setOpts({ ...opts, format: e.target.value })}>
          {FORMATS.map(([f, l]) => <option key={f} value={f}>{l}</option>)}
        </select>
        <select aria-label="Report floor" value={opts.min} onChange={(e) => setOpts({ ...opts, min: e.target.value })}>
          <option value="">all severities</option>
          {SEVERITY_ORDER.map((s) => <option key={s} value={s}>{s} and above</option>)}
        </select>
        <label className="small"><input type="checkbox" aria-label="Show HTTP traffic" checked={opts.evidence} onChange={(e) => setOpts({ ...opts, evidence: e.target.checked })} /> requests &amp; responses</label>
        {opts.format === "html" && canRender && (
          <button
            className="btn"
            onClick={() => api.text(`/report?${params}`).then(setPreview).catch((e) => toast(String(e), "bad"))}
            data-testid="report-preview"
          >
            Preview
          </button>
        )}
        {canRender ? (
          <a className="btn primary" href={href} download={`proxymind-report.${opts.format}`} data-testid="report-download" style={{ textDecoration: "none" }}>
            Download
          </a>
        ) : (
          <span className="small muted">{opts.template} has no {opts.format} version</span>
        )}
      </div>
      {preview && (
        <iframe title="Report preview" sandbox="" srcDoc={preview} style={{ width: "100%", height: 480, border: "1px solid var(--border)", borderRadius: 8, marginTop: 8, background: "#fff" }} />
      )}
      <TemplateEditor templates={templates.data ?? []} reload={templates.reload} />
    </details>
  );
}

function TemplateEditor({ templates, reload }: { templates: ReportTemplate[]; reload: () => void }) {
  const [form, setForm] = useState<{ name: string; format: "html" | "md"; description: string; body: string }>({ name: "", format: "md", description: "", body: "" });
  const action = useAction();
  const saved = templates.filter((t) => !t.builtin);
  const copy = (t: ReportTemplate) =>
    setForm({ name: t.builtin ? `my-${t.name}` : t.name, format: t.format, description: t.description, body: t.body });
  const save = () =>
    action.run(async () => {
      await api.post("/report/templates", form);
      toast("Template saved");
      reload();
    });
  const remove = (name: string) =>
    action.run(async () => {
      await api.del(`/report/templates/${encodeURIComponent(name)}`);
      reload();
    });
  return (
    <details style={{ marginTop: 8 }}>
      <summary className="small">Your templates ({saved.length})</summary>
      <p className="small muted">
        MiniJinja templates. They get <code>r</code> (title, client, scope, risk, severity_counts, findings with issue,
        proof and evidence, issue_types, owasp), <code>css</code> and <code>cwe_url(n)</code>. HTML templates escape every
        value automatically. Start from a copy of a built-in one:
      </p>
      <div className="row small">
        {templates.filter((t) => t.body).map((t) => (
          <button key={`${t.name}.${t.format}`} className="btn" onClick={() => copy(t)}>Copy {t.name}.{t.format}</button>
        ))}
      </div>
      {saved.map((t) => (
        <div key={`${t.name}.${t.format}`} className="row small" style={{ marginTop: 4 }}>
          <strong>{t.name}</strong><span className="muted">{t.format}</span>
          <button data-write className="btn" onClick={() => copy(t)}>Edit</button>
          <button data-write className="btn" onClick={() => remove(t.name)}>Delete</button>
        </div>
      ))}
      <ErrorBox error={action.error} />
      <div className="row" style={{ marginTop: 8 }}>
        <input aria-label="Template name" placeholder="name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} style={{ width: 140 }} />
        <select aria-label="Template format" value={form.format} onChange={(e) => setForm({ ...form, format: e.target.value as "html" | "md" })}>
          <option value="md">Markdown</option>
          <option value="html">HTML</option>
        </select>
        <input aria-label="Template description" placeholder="description" className="grow" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
        <button data-write className="btn primary" disabled={!form.name || !form.body || action.busy} onClick={save}>Save template</button>
      </div>
      <textarea aria-label="Template body" className="mono" rows={8} value={form.body} onChange={(e) => setForm({ ...form, body: e.target.value })} style={{ width: "100%", marginTop: 6 }} />
    </details>
  );
}

/** Asks the assistant's model to explain the finding for developers, with a fix. */
function Explain({ id, text, onDone }: { id: number; text: string; onDone: () => void }) {
  const [framework, setFramework] = useState("");
  const action = useAction();
  const run = () =>
    action.run(async () => {
      await api.post(`/findings/${id}/explain`, { framework: framework || undefined });
      onDone();
    });
  return (
    <div style={{ marginTop: 12 }}>
      <div className="row">
        <h3 style={{ margin: 0 }}>Explanation and fix</h3>
        <input aria-label="Framework" placeholder="framework (optional): Express, Django, Spring…" value={framework} onChange={(e) => setFramework(e.target.value)} style={{ width: 260 }} />
        <button data-write className="btn" onClick={() => void run()} disabled={action.busy} data-testid="explain">
          {action.busy ? "Writing…" : text ? "Rewrite" : "Explain & fix"}
        </button>
      </div>
      <ErrorBox error={action.error} />
      {text ? (
        <pre className="raw small" style={{ whiteSpace: "pre-wrap" }} data-testid="explanation">{text}</pre>
      ) : (
        <p className="small muted">
          The assistant's model explains the issue for developers, why it matters, a code fix for the framework you name,
          and how to verify it. Evidence is redacted as for any agent; the result goes into the report. Review it before
          applying.
        </p>
      )}
    </div>
  );
}
