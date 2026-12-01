// Comment threads (ADR-0025 step 4) on exchanges, findings and scanner leads: a flat thread of plain text.
//
// * Text is rendered as text: React text nodes with the whitespace kept, never markup, and no link is clickable (a
//   quote may hold target-controlled text). `@handle` the server resolved is shown in bold, still as text.
// * The thread refetches on `comments` events for its target and on `resync`; there is no timer.
// * A comment for everyone that holds a secret is refused (`422 secret_in_shared_comment`) with the redacted text as a
//   preview: the person stores it redacted (`accept_redacted`), keeps it internal, or edits it. Viewers always write for
//   everyone, so for them there is no "keep internal".
import { useLayoutEffect, useRef, useState } from "react";
import { api, ApiError, fmtDateTime, qs } from "./api";
import type { CommentCheck, CommentCounts, CommentRevisionView, CommentView } from "./api-types.gen";
import { useAuth, useRole } from "./authparts";
import { Chip, ErrorBox, Panel, useLoad } from "./components";
import { useLiveEvent } from "./live";
import { completeMention, mentionQuery, splitMentions, suggestHandles } from "./mentions";
import { useSharedWork } from "./sharedwork";

export interface ThreadTarget {
  kind: "exchange" | "finding" | "issue";
  /** The exchange's or finding's id. */
  id?: number;
  /** A scanner lead's `issue_key`. */
  issueKey?: string;
}

const targetQuery = (t: ThreadTarget) => qs({ kind: t.kind, id: t.kind === "issue" ? undefined : t.id, issue_key: t.kind === "issue" ? t.issueKey : undefined });
const targetBody = (t: ThreadTarget) => (t.kind === "issue" ? { kind: t.kind, issue_key: t.issueKey } : { kind: t.kind, id: t.id });

/** Whether a `comments` event is about this target. */
function about(t: ThreadTarget, d: Record<string, unknown>): boolean {
  if (d.target_kind !== t.kind) return false;
  return t.kind === "issue" ? d.issue_key === t.issueKey : Number(d.target_id) === t.id;
}

/** The number of live comments per target, as this person may see them, kept current from events. */
export function useCommentCounts(kind: "exchange" | "finding" | "issue", ids: (number | string)[]): Record<string, number> {
  const list = ids.slice(0, 500).join(",");
  const [tick, setTick] = useState(0);
  useLiveEvent(["comments"], () => setTick((t) => t + 1));
  const counts = useLoad(
    () => (list ? api.get<CommentCounts>(`/comments/counts${qs({ kind, ids: list })}`).then((c) => c.counts) : Promise.resolve({} as Record<string, number>)),
    [kind, list, tick],
  );
  return counts.data ?? {};
}

/** A small count badge for a row; nothing when there are no comments. */
export function CommentBadge({ n, testid }: { n: number | undefined; testid?: string }) {
  return n ? <span className="chip plain" title={`${n} comment${n === 1 ? "" : "s"}`} data-testid={testid}>{n} 💬</span> : null;
}

// ---- the redacted preview ----------------------------------------------------------------------------------------------

/** What the server would store for a comment that holds a secret, and what the person can do about it. */
function RedactedNotice(props: { preview: string; canKeepInternal: boolean; busy: boolean; onStore: () => void; onInternal: () => void; onEdit: () => void }) {
  return (
    <div className="notice" role="alert" data-testid="comment-secret">
      <p style={{ marginTop: 0 }}>
        <b>This looks like it holds a secret</b>, so it cannot be shared with everyone as written. Stored redacted, it would read:
      </p>
      <pre className="raw small" style={{ whiteSpace: "pre-wrap" }} data-testid="comment-preview">{props.preview}</pre>
      <div className="row">
        <button className="btn primary" disabled={props.busy} onClick={props.onStore} data-testid="comment-store-redacted">Store redacted</button>
        {props.canKeepInternal && (
          <button className="btn" disabled={props.busy} onClick={props.onInternal} data-testid="comment-keep-internal">Keep internal</button>
        )}
        <button className="btn" disabled={props.busy} onClick={props.onEdit} data-testid="comment-edit-text">Edit the text</button>
      </div>
    </div>
  );
}

// ---- the form (a new comment, or an edit) -----------------------------------------------------------------------------

interface FormValue {
  body: string;
  audience: "working" | "all";
  accept_redacted: boolean;
}

function CommentForm(props: {
  initialText: string;
  initialAudience: "working" | "all";
  /** An owner or tester on a project server may pick who sees it; everyone else has no choice. */
  canChooseAudience: boolean;
  /** A viewer's comment is always for everyone. */
  viewer: boolean;
  submitLabel: string;
  handles: string[];
  quote?: () => string;
  onSubmit: (v: FormValue) => Promise<void>;
  onCancel?: () => void;
  testid: string;
}) {
  const { canChooseAudience, viewer } = props;
  const [text, setText] = useState(props.initialText);
  const [audience, setAudience] = useState<"working" | "all">(viewer ? "all" : props.initialAudience);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [refusal, setRefusal] = useState<string | null>(null);
  const [warn, setWarn] = useState(false);
  const [caret, setCaret] = useState(0);
  const [pick, setPick] = useState(0);
  const [closed, setClosed] = useState<number | null>(null);
  const area = useRef<HTMLTextAreaElement>(null);
  const pending = useRef<number | null>(null);
  const checking = useRef(0);
  const shared = viewer || (canChooseAudience && audience === "all");

  useLayoutEffect(() => {
    if (pending.current !== null && area.current) {
      area.current.focus();
      area.current.setSelectionRange(pending.current, pending.current);
      pending.current = null;
    }
  });

  // The composer's warning: does this text look like it holds a secret? Asked on blur, on a change of audience and when a
  // word ends (a space or a new line), so each question is an action of the person and nothing is timed.
  const check = (body: string, forAll: boolean) => {
    const mine = ++checking.current;
    if (!forAll || !body.trim()) return setWarn(false);
    api
      .post<CommentCheck>("/comments/check", { body })
      .then((r) => mine === checking.current && setWarn(r.holds_secret))
      .catch(() => mine === checking.current && setWarn(false));
  };

  const submit = async (accept: boolean, as: "working" | "all" = audience) => {
    setBusy(true);
    setError(null);
    try {
      await props.onSubmit({ body: text, audience: as, accept_redacted: accept });
      setRefusal(null);
      setWarn(false);
      if (!props.onCancel) setText("");
    } catch (e) {
      if (e instanceof ApiError && e.code === "secret_in_shared_comment") setRefusal(typeof e.detail?.preview === "string" ? e.detail.preview : "");
      else setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const mq = props.handles.length > 0 && closed !== caret ? mentionQuery(text, caret) : null;
  const options = mq ? suggestHandles(props.handles, mq.query) : [];
  const choose = (handle: string) => {
    if (!mq) return;
    const next = completeMention(text, mq.start, caret, handle);
    setText(next.text);
    setCaret(next.caret);
    pending.current = next.caret;
  };

  return (
    <div data-testid={props.testid}>
      <div style={{ position: "relative" }}>
        <textarea
          ref={area}
          aria-label="Comment text"
          data-testid="comment-text"
          rows={3}
          placeholder="Write a comment (plain text). @name mentions a member."
          value={text}
          style={{ width: "100%" }}
          onChange={(e) => {
            setText(e.target.value);
            setCaret(e.target.selectionStart);
            setClosed(null);
            if (/\s$/.test(e.target.value)) check(e.target.value, shared);
          }}
          onSelect={(e) => setCaret(e.currentTarget.selectionStart)}
          onBlur={() => check(text, shared)}
          onKeyDown={(e) => {
            if (options.length > 0) {
              if (e.key === "ArrowDown" || e.key === "ArrowUp") {
                e.preventDefault();
                setPick((p) => (p + (e.key === "ArrowDown" ? 1 : options.length - 1)) % options.length);
                return;
              }
              if (e.key === "Enter" || e.key === "Tab") {
                e.preventDefault();
                choose(options[Math.min(pick, options.length - 1)]);
                return;
              }
              if (e.key === "Escape") {
                e.preventDefault();
                setClosed(caret);
                return;
              }
            }
            if (e.key === "Enter" && (e.ctrlKey || e.metaKey) && text.trim() && !busy) {
              e.preventDefault();
              void submit(false);
            }
          }}
        />
        {options.length > 0 && (
          <ul className="ctxmenu" role="listbox" aria-label="Members" data-testid="mention-list" style={{ position: "absolute", left: 8, bottom: "100%", margin: 0, padding: 4, listStyle: "none" }}>
            {options.map((h, i) => (
              <li key={h} role="option" aria-selected={i === pick}>
                <button
                  className="ctx-item"
                  style={i === pick ? { background: "var(--accent-soft)" } : undefined}
                  data-testid={`mention-${h}`}
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => choose(h)}
                >
                  @{h}
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
      <div className="row small" style={{ marginTop: 6 }}>
        {canChooseAudience && (
          <label className="row small" style={{ gap: 4 }}>
            <span className="muted">Who sees it</span>
            <select
              aria-label="Audience"
              data-testid="comment-audience"
              value={audience}
              onChange={(e) => {
                const a = e.target.value as "working" | "all";
                setAudience(a);
                setRefusal(null);
                check(text, a === "all");
              }}
            >
              <option value="working">Internal: owners and testers</option>
              <option value="all">Shared: viewers too</option>
            </select>
          </label>
        )}
        {props.quote && (
          <button
            className="btn sm"
            type="button"
            data-testid="comment-quote"
            title="Quote the text selected in the request or response"
            onClick={() => {
              const q = props.quote?.() ?? "";
              if (!q) return setError("Select some text in the request or response first.");
              setError(null);
              setText((t) => `${t && !t.endsWith("\n") ? `${t}\n` : t}${q.split("\n").map((l) => `> ${l}`).join("\n")}\n`);
            }}
          >
            Quote selection
          </button>
        )}
        <span className="grow" />
        {props.onCancel && <button className="btn sm" onClick={props.onCancel} disabled={busy}>Cancel</button>}
        <button className="btn primary sm" data-testid="comment-submit" disabled={busy || !text.trim()} onClick={() => void submit(false)}>
          {props.submitLabel}
        </button>
      </div>
      {shared && warn && !refusal && (
        <div className="chip warn" role="status" data-testid="comment-warning" style={{ marginTop: 6 }}>
          This looks like it holds a secret: it would be refused for everyone as written.
        </div>
      )}
      {shared && (
        <p className="small muted" style={{ margin: "6px 0 0" }}>
          {viewer ? "Your comments are visible to the whole team. " : "Shared comments are visible to viewers. "}
          They are checked for secrets, but the check is pattern based and not a promise: do not paste credentials.
        </p>
      )}
      {refusal !== null && (
        <RedactedNotice
          preview={refusal}
          canKeepInternal={canChooseAudience}
          busy={busy}
          onStore={() => void submit(true)}
          onInternal={() => {
            setAudience("working");
            void submit(false, "working");
          }}
          onEdit={() => {
            setRefusal(null);
            area.current?.focus();
          }}
        />
      )}
      <ErrorBox error={error} />
    </div>
  );
}

// ---- one comment -------------------------------------------------------------------------------------------------------

function CommentItem(props: { c: CommentView; owner: boolean; serverMode: boolean; viewer: boolean; canChooseAudience: boolean; handles: string[]; onChanged: () => void }) {
  const { c, owner, serverMode } = props;
  const [editing, setEditing] = useState(false);
  const [history, setHistory] = useState<CommentRevisionView[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const agent = c.author_kind === "agent";
  const canEdit = c.mine && !c.deleted && !agent;
  const canDelete = !c.deleted && (c.mine || owner);
  // The revisions of a deleted comment stay for the owners' audit view only (the author no longer reads them).
  const canHistory = (owner || (c.mine && !c.deleted)) && (c.edited_ms != null || c.deleted) && !agent;

  const act = async (fn: () => Promise<unknown>) => {
    setError(null);
    try {
      await fn();
      props.onChanged();
    } catch (e) {
      setError((e as Error).message);
    }
  };
  const showHistory = () => (history ? setHistory(null) : void act(async () => setHistory(await api.get<CommentRevisionView[]>(`/comments/${c.id}/history`))));

  return (
    <li className="panel" style={{ background: "var(--panel-2)", listStyle: "none", margin: "0 0 8px" }} data-testid="comment" data-comment-id={c.id}>
      <div className="row small">
        <b data-testid="comment-author">{c.author}</b>
        <Chip value={c.author_role} title="Role when it was written" />
        {agent && <span className="chip accent" data-testid="comment-agent">agent</span>}
        {serverMode && !c.deleted && (
          <span className={`chip ${c.audience === "all" ? "info" : "plain"}`} data-testid="comment-audience-chip" title={c.audience === "all" ? "Visible to viewers too" : "Visible to owners, testers and agents"}>
            {c.audience === "all" ? "shared" : "internal"}
          </span>
        )}
        <span className="muted">{fmtDateTime(c.created_ms)}</span>
        {c.edited_ms != null && !c.deleted && <span className="muted" data-testid="comment-edited">edited {fmtDateTime(c.edited_ms)}</span>}
        <span className="grow" />
        {canEdit && !editing && <button className="btn sm" data-testid="comment-edit" onClick={() => setEditing(true)}>Edit</button>}
        {canHistory && <button className="btn sm" data-testid="comment-history" onClick={showHistory}>{history ? "Hide history" : "History"}</button>}
        {canDelete && (
          <button
            className="btn sm"
            data-testid="comment-delete"
            onClick={() => window.confirm("Delete this comment? Its text is hidden from everyone; owners can still read the history.") && void act(() => api.del(`/comments/${c.id}`))}
          >
            Delete
          </button>
        )}
        {owner && !c.deleted && (
          <button
            className="btn sm bad"
            data-testid="comment-purge"
            title="Blank the text of every revision (for the day a real secret was posted)"
            onClick={() => window.confirm("Purge this comment? The text of every revision is erased for good; who wrote it and when stays.") && void act(() => api.del(`/comments/${c.id}?purge=true`))}
          >
            Purge
          </button>
        )}
      </div>
      {c.deleted ? (
        <p className="small muted" data-testid="comment-deleted" style={{ margin: "6px 0 0" }}>
          Deleted{c.deleted_by ? ` by ${c.deleted_by}` : ""}{c.deleted_ms ? ` · ${fmtDateTime(c.deleted_ms)}` : ""}.
        </p>
      ) : editing ? (
        <div style={{ marginTop: 6 }}>
          <CommentForm
            testid="comment-edit-form"
            initialText={c.body}
            initialAudience={c.audience === "all" ? "all" : "working"}
            canChooseAudience={props.canChooseAudience}
            viewer={props.viewer}
            submitLabel="Save"
            handles={props.handles}
            onCancel={() => setEditing(false)}
            onSubmit={async (v) => {
              const change: Record<string, unknown> = { accept_redacted: v.accept_redacted || undefined };
              if (v.body !== c.body) change.body = v.body;
              if (props.canChooseAudience && v.audience !== c.audience) change.audience = v.audience;
              await api.patch(`/comments/${c.id}`, change);
              setEditing(false);
              props.onChanged();
            }}
          />
        </div>
      ) : (
        <div data-testid="comment-body" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", marginTop: 6 }}>
          {splitMentions(c.body, c.mentions).map((p, i) => (p.mention ? <b key={i} data-testid="comment-mention">{p.text}</b> : <span key={i}>{p.text}</span>))}
        </div>
      )}
      {history && canHistory && (
        <ol className="small" data-testid="comment-revisions" style={{ margin: "8px 0 0", paddingLeft: 18 }}>
          {history.map((r) => (
            <li key={r.revision} data-testid="comment-revision">
              <span className="muted">#{r.revision} · {r.actor} · {fmtDateTime(r.ts_ms)} · {r.audience === "all" ? "shared" : "internal"}</span>
              <div style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{r.body || <span className="muted">(text erased)</span>}</div>
            </li>
          ))}
        </ol>
      )}
      <ErrorBox error={error} />
    </li>
  );
}

// ---- the thread --------------------------------------------------------------------------------------------------------

/**
 * The comment thread of an exchange, a finding or a scanner lead: the comments, a composer and (for people who may) the
 * audience choice, edit, delete, history and purge. `quote` returns the text selected in the view next to it, if any.
 */
export function CommentThread({ target, quote }: { target: ThreadTarget; quote?: () => string }) {
  const auth = useAuth();
  const role = useRole();
  const shared = useSharedWork();
  const serverMode = auth !== null;
  const viewer = role === "viewer";
  const canChooseAudience = serverMode && !viewer;
  const handles = shared.enabled ? shared.members.map((m) => m.handle) : [];
  const [tick, setTick] = useState(0);
  const list = useLoad(() => api.get<CommentView[]>(`/comments${targetQuery(target)}`), [target.kind, target.id, target.issueKey, tick]);
  useLiveEvent(["comments"], (e) => {
    if (e.topic === "resync" || about(target, e.data)) setTick((t) => t + 1);
  });
  const comments = list.data ?? [];
  const live = comments.filter((c) => !c.deleted).length;

  return (
    <Panel title={<>Comments <span className="muted small" data-testid="comment-count">({live})</span></>}>
      <ErrorBox error={list.error} />
      {list.data && comments.length === 0 && <div className="empty" data-testid="comment-empty">No comments yet.</div>}
      {comments.length > 0 && (
        <ul style={{ margin: 0, padding: 0 }} data-testid="comment-list">
          {comments.map((c) => (
            <CommentItem
              key={c.id}
              c={c}
              owner={role === "owner"}
              serverMode={serverMode}
              viewer={viewer}
              canChooseAudience={canChooseAudience}
              handles={handles}
              onChanged={() => setTick((t) => t + 1)}
            />
          ))}
        </ul>
      )}
      <CommentForm
        testid="comment-form"
        initialText=""
        initialAudience="working"
        canChooseAudience={canChooseAudience}
        viewer={viewer}
        submitLabel="Add comment"
        handles={handles}
        quote={quote}
        onSubmit={async (v) => {
          await api.post("/comments", {
            ...targetBody(target),
            body: v.body,
            ...(canChooseAudience ? { audience: v.audience } : {}),
            accept_redacted: v.accept_redacted || undefined,
          });
          setTick((t) => t + 1);
        }}
      />
    </Panel>
  );
}
