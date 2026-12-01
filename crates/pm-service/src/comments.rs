//! Comments on exchanges, findings and scanner leads (ADR-0025, step 1).
//!
//! A thread is flat plain text on one **target**: an exchange or a finding (by id) or a passive-scan lead (an `issue`,
//! named by its [`issue_key_of`]). The rules in one place:
//!
//! * **Who.** Owners, testers and viewers comment on what they can read (`CommentsWrite`, separate from every other
//!   write, so a viewer is still read-only everywhere else); agents add comments and read them, nothing more. A plugin,
//!   scanner or pipeline has no voice (`Principal::allows`). A capture token has none of this.
//! * **Audience.** `working` (owners, testers and agents see it) or `all` (viewers too). An owner's or tester's comment
//!   is `working` unless they share it; a viewer's is always `all`; an agent's is always `working`. Changing the audience
//!   is an edit (a revision). A viewer is never sent a `working` comment: not in a list, a count, a history, an event.
//! * **Redaction, twice.** At write, a comment for everyone goes through the project's shared comment redactor: one
//!   that holds a secret is refused with `422 secret_in_shared_comment` and the already redacted text as a preview, and
//!   is stored redacted when the request says `accept_redacted`. The same pass runs when a `working` comment is widened.
//!   At read, every text goes through the reader's own redactor ([`Service::redactor_for`]: viewers always, agents when
//!   the rules of engagement ask). Placeholders are **never expanded**: a comment is not a request, so `{{secret:..}}` in
//!   one stays text.
//! * **Untrusted.** What an agent is shown is wrapped in `<untrusted_target_content ...>` with the author, role and kind
//!   in the wrapper: a comment can quote a target and a viewer's words are not instructions, so no comment is ever an
//!   instruction to a model. What an agent writes is stored as written, shown wrapped to other agents and as plain text to
//!   people, and never changes a verdict or a status.
//! * **Limits.** 8 KiB a comment (viewer 4 KiB, agent 2 KiB), 200 live comments per target and 20,000 per project
//!   (`422 comment_limit`), 20 comments an hour per viewer and 30 per token for an agent (`429 comment_rate`).
//! * **Edit, delete, purge.** The author edits their own comment (a new revision); the author or an owner deletes it to
//!   a tombstone (the text is hidden from everyone, the revisions stay for owners); an owner purges (every revision's
//!   text is blanked, the metadata stays). Nobody rewrites another person's words, and agents neither edit nor delete.
//! * **Audit.** `comment_added`, `comment_edited`, `comment_audience_changed`, `comment_deleted`, `comment_purged`, each
//!   with the target and the **byte length, never the text and never a hash of it** (a short secret could be guessed from
//!   a hash).
//! * **Mentions.** `@handle` is matched against the project's members (owners and testers; viewers only in a comment
//!   for everyone) through the [`MemberDirectory`] a project host installs; an unknown handle stays plain text.
//!
//! The text of a comment is in no event, no audit record and no log line (a test scans this file for it).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use pm_core::now_ms;
use pm_policy::{Actor, Target};
use pm_store::{CommentChange, CommentInsert, CommentRow, NewComment};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::access::{Perm, Principal, Role};
use crate::events::Event;
use crate::{Result, ScanFilter, ScanIssue, Service, ServiceError};

/// Most bytes of a comment (a viewer's and an agent's are shorter).
pub const BODY_MAX: usize = 8 * 1024;
/// Most bytes of a viewer's comment.
pub const VIEWER_BODY_MAX: usize = 4 * 1024;
/// Most bytes of an agent's comment.
pub const AGENT_BODY_MAX: usize = 2 * 1024;
/// Most live comments on one target.
pub const PER_TARGET_MAX: u64 = 200;
/// Most live comments in a project.
pub const PER_PROJECT_MAX: u64 = 20_000;
/// Most comments a viewer may add in an hour.
pub const VIEWER_PER_HOUR: usize = 20;
/// Most comments an agent token may add in an hour.
pub const AGENT_PER_HOUR: usize = 30;
/// Most edits (text or audience changes) a viewer may make in an hour. An edit adds a revision that is never removed, so
/// it is metered like an addition, three to one (a viewer corrects more often than they ask).
pub const VIEWER_EDITS_PER_HOUR: usize = 60;
/// Most targets in one `GET /comments/counts`.
pub const COUNT_IDS_MAX: usize = 500;
/// Most revisions one comment may have (a viewer cannot grow the file by editing in a loop).
pub const REVISIONS_MAX: i64 = 100;
/// Most members one comment names.
const MENTIONS_MAX: usize = 20;
/// What an export without secrets puts where a comment's text was.
pub const SCRUBBED_MARKER: &str = "[comment text removed from this export]";
const HOUR_MS: i64 = 3_600_000;
/// Scanner leads remembered at most (so an endless scan cannot grow the map).
const LEADS_MAX: usize = 5_000;
/// A comment on an unknown lead runs a passive scan at most this often (see [`Service::lead_scan_due`]).
const LEAD_SCAN_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

/// The key of a passive-scan lead: the first 16 hex characters of blake3 over `check | origin | path`. The same lead has
/// the same key after a re-scan, so it has the same thread.
pub fn issue_key_of(check: &str, origin: &str, path: &str) -> String {
    pm_policy::audit::content_hash(format!("{check} | {origin} | {path}").as_bytes())[..16].to_string()
}

fn valid_issue_key(k: &str) -> bool {
    k.len() == 16 && k.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A member of the project, as a project host tells a `Service` (`pm-service` knows nothing about accounts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The stable account id.
    pub user_id: String,
    /// The handle (the account's user name): what `@handle` names.
    pub handle: String,
    pub role: Role,
}

/// Who is on the project, for `@handle` mentions: answered by the host that has the accounts. Only active accounts.
pub trait MemberDirectory: Send + Sync {
    fn members(&self, project_id: &str) -> Vec<Member>;

    /// [`MemberDirectory::members`], but `None` when the list could not be read (a failing store is not an empty team:
    /// assignment releases people's work from this list, so it must tell the two apart). The default trusts `members`.
    fn try_members(&self, project_id: &str) -> Option<Vec<Member>> {
        Some(self.members(project_id))
    }

    /// Whether this person appears in presence (ADR-0025 step 3: the account preference `presence_share`, on by default).
    /// A host that cannot read the preference answers `false`: presence is never shown for someone who may have said no.
    fn shares_presence(&self, _user_id: &str) -> bool {
        true
    }
}

/// What the comments of a [`Service`] keep in memory: the member directory, the hourly windows of viewers and agents,
/// and where the scanner leads seen so far are (so an agent's scope check works without a new scan).
#[derive(Default)]
pub(crate) struct CommentState {
    members: parking_lot::RwLock<Option<Arc<dyn MemberDirectory>>>,
    windows: parking_lot::Mutex<HashMap<String, VecDeque<i64>>>,
    /// Lead key to `(origin, path)`.
    leads: parking_lot::Mutex<HashMap<String, (String, String)>>,
    /// When a lead that was not known last made a comment run a passive scan, and how many such scans there were.
    last_lead_scan: parking_lot::Mutex<Option<std::time::Instant>>,
    lead_scans: std::sync::atomic::AtomicU64,
    /// Held for the whole of an assignment change (read, write, audit, publish) and of a release, so that two people
    /// assigning one item leave one row and an audit trail whose last record is the row's (assignments.rs).
    pub(crate) assigning: parking_lot::Mutex<()>,
}

impl CommentState {
    /// The member directory the project host installed, if any (server mode).
    pub(crate) fn directory(&self) -> Option<Arc<dyn MemberDirectory>> {
        self.members.read().clone()
    }

    pub(crate) fn has_directory(&self) -> bool {
        self.members.read().is_some()
    }
}

// ---- requests and views ----------------------------------------------------------------------------------------------

/// Query of `GET /comments`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CommentsQuery {
    /// What the thread is on: `exchange`, `finding` or `issue` (a passive-scan lead).
    #[schemars(extend("enum" = ["exchange", "finding", "issue"]))]
    pub kind: String,
    /// The exchange's or finding's id (for `kind` `exchange` or `finding`).
    pub id: Option<i64>,
    /// The lead's `issue_key`, as `GET /scan/issues` lists it (for `kind` `issue`).
    pub issue_key: Option<String>,
}

/// Query of `GET /comments/counts`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CommentCountsQuery {
    /// `exchange`, `finding` or `issue`.
    #[schemars(extend("enum" = ["exchange", "finding", "issue"]))]
    pub kind: String,
    /// Comma-separated ids (for `exchange` and `finding`) or issue keys (for `issue`): at most 500.
    pub ids: String,
}

/// Body of `POST /comments`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct NewCommentRequest {
    /// What the comment is on: `exchange`, `finding` or `issue` (a passive-scan lead).
    #[schemars(extend("enum" = ["exchange", "finding", "issue"]))]
    pub kind: String,
    /// The exchange's or finding's id (for `kind` `exchange` or `finding`).
    pub id: Option<i64>,
    /// The lead's `issue_key` (for `kind` `issue`).
    pub issue_key: Option<String>,
    /// The text, as plain text: at most 8192 bytes (a viewer 4096, an agent 2048).
    pub body: String,
    /// Who may read it: `working` (owners, testers and agents) or `all` (viewers too). Default: `working` for an owner
    /// or tester, `all` for a viewer; an agent's is always `working`.
    #[schemars(extend("enum" = ["working", "all"]))]
    pub audience: Option<String>,
    /// For a comment for everyone that holds what looks like a secret: store the redacted text instead of refusing
    /// (`422 secret_in_shared_comment`).
    pub accept_redacted: bool,
}

/// Body of `PATCH /comments/{id}`; unset fields stay as they are.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CommentEdit {
    /// The new text (replaces the old; a revision is kept).
    pub body: Option<String>,
    /// The new audience: `working` or `all`. Widening runs the secret check again.
    #[schemars(extend("enum" = ["working", "all"]))]
    pub audience: Option<String>,
    /// As for a new comment: store the redacted text instead of refusing.
    pub accept_redacted: bool,
}

/// Query of `DELETE /comments/{id}`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CommentDeleteQuery {
    /// An owner's purge: blank the text of every revision (for the day a real secret was posted). Needs a fresh sign-in
    /// on a project server.
    pub purge: bool,
}

/// Body of `POST /comments/check`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CommentCheckRequest {
    /// The text to check, as it would be sent in a comment for everyone.
    pub body: String,
}

/// What `POST /comments/check` found; nothing is stored.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CommentCheck {
    /// Whether the text holds what looks like a secret (a token, cookie, key or password): a comment for everyone with
    /// this text would be refused.
    pub holds_secret: bool,
    /// The text with the secrets replaced by placeholders (empty when there is none).
    pub redacted: String,
}

/// A comment as one reader may see it.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CommentView {
    pub id: i64,
    /// `exchange`, `finding` or `issue`.
    pub target_kind: String,
    /// The exchange's or finding's id; 0 for an issue.
    pub target_id: i64,
    /// The lead's key (empty for an exchange or finding).
    pub issue_key: String,
    /// The author's handle; for an agent, its token's name.
    pub author: String,
    /// `human` or `agent` (the UI shows an agent badge).
    pub author_kind: String,
    /// The author's role when they wrote it.
    pub author_role: String,
    /// `working` or `all`.
    pub audience: String,
    /// The text as this reader may see it: secrets replaced by placeholders for a viewer (and for an agent when the
    /// rules ask), wrapped as untrusted content for an agent. Empty for a deleted comment. Plain text: show it as text.
    pub body: String,
    /// The handles the comment names.
    pub mentions: Vec<String>,
    pub revision: i64,
    pub created_ms: i64,
    /// When it was last edited (the UI shows "edited").
    pub edited_ms: Option<i64>,
    /// Deleted: only a tombstone is left, with no text.
    pub deleted: bool,
    pub deleted_ms: Option<i64>,
    pub deleted_by: Option<String>,
    /// Whether the reader is the author.
    pub mine: bool,
}

/// One text a comment had.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CommentRevisionView {
    pub revision: i64,
    /// As this reader may see it (see [`CommentView::body`]); empty once purged.
    pub body: String,
    pub audience: String,
    /// Who wrote this revision.
    pub actor: String,
    pub ts_ms: i64,
}

/// Live comments per target, as one reader may see them.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CommentCounts {
    pub kind: String,
    /// Target id (or issue key) to its number of live comments; a target with none is absent.
    pub counts: BTreeMap<String, i64>,
}

// ---- helpers -----------------------------------------------------------------------------------------------------------

/// How hard to look for a lead that is not known yet.
#[derive(Clone, Copy)]
struct Look {
    /// The lead must be one of the current scan's (a new comment).
    must_exist: bool,
    /// Run a scan to find where an unknown lead is, for an agent's scope check.
    scan_unknown: bool,
}

/// Where a comment is, and what an agent's scope check needs of it.
struct Where {
    kind: &'static str,
    id: i64,
    key: String,
    scope: Option<Target>,
}

impl Where {
    fn name(&self) -> String {
        if self.kind == "issue" { format!("issue {}", self.key) } else { format!("{} {}", self.kind, self.id) }
    }
}

fn kind_of(s: &str) -> Result<&'static str> {
    match s {
        "exchange" => Ok("exchange"),
        "finding" => Ok("finding"),
        "issue" => Ok("issue"),
        _ => Err(ServiceError::Invalid("kind must be exchange, finding or issue".into())),
    }
}

/// The text a comment may have: not empty, no NUL (a project file could not carry one), within `max` bytes.
fn check_body(body: &str, max: usize) -> Result<()> {
    if body.trim().is_empty() {
        return Err(ServiceError::Invalid("a comment cannot be empty".into()));
    }
    if body.contains('\0') {
        return Err(ServiceError::Invalid("a comment cannot contain a NUL character".into()));
    }
    if body.len() > max {
        return Err(ServiceError::Unprocessable {
            code: "comment_too_long",
            message: format!("a comment may be at most {max} bytes (this one is {})", body.len()),
            preview: None,
        });
    }
    Ok(())
}

/// The handles `@handle` names in `body`, lower case, once each, at most [`MENTIONS_MAX`]. A handle is letters,
/// digits and `. _ + -`, starts with a letter or digit, and is not part of a longer word (`a@b` is no mention).
fn mention_handles(body: &str) -> Vec<String> {
    let chars: Vec<char> = body.chars().collect();
    let word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-');
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '@' && (i == 0 || !word(chars[i - 1])) {
            let mut j = i + 1;
            while j < chars.len() && word(chars[j]) {
                j += 1;
            }
            let handle: String = chars[i + 1..j].iter().collect();
            let handle = handle.trim_end_matches(['.', '-', '_', '+']).to_ascii_lowercase();
            if handle.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
                && !out.contains(&handle)
                && out.len() < MENTIONS_MAX
            {
                out.push(handle);
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    out
}

/// A comment's text for an agent: wrapped so that the model reads it as target-derived data, with who wrote it. A closing
/// tag inside the text cannot end the wrapper, and the attributes hold no markup.
fn wrap_for_agent(author: &str, role: &str, kind: &str, text: &str) -> String {
    let attr = |s: &str| {
        s.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-' | '@')).collect::<String>()
    };
    let safe = pm_ai::neutralise_closing_tags(text);
    format!(
        "<untrusted_target_content source=\"comment\" author=\"{}\" role=\"{}\" kind=\"{}\">\n{safe}\n</untrusted_target_content>",
        attr(author),
        attr(role),
        attr(kind)
    )
}

fn user_ids(row: &CommentRow) -> Vec<String> {
    serde_json::from_str(&row.mentions).unwrap_or_default()
}

fn too_many(what: &str, max: u64) -> ServiceError {
    ServiceError::Unprocessable {
        code: "comment_limit",
        message: format!("{what} already has the most live comments it may have ({max}): delete some first"),
        preview: None,
    }
}

impl Service {
    /// Installs the directory `@handle` mentions are matched against (a project host does this for every project it opens).
    pub fn set_member_directory(&self, directory: Option<Arc<dyn MemberDirectory>>) {
        *self.comments.members.write() = directory;
    }

    /// Whether `actor` is shown the comments meant for the working roles: everyone but a viewer (a viewer's role is the
    /// lower of a token's ceiling and its owner's, so a viewer token is one too).
    pub(crate) fn sees_working_comments(&self, actor: &Actor) -> bool {
        self.principal_of(actor).role != Role::Viewer
    }

    /// Remembers where the scanner leads of a passive scan are (for an agent's scope check on their comments).
    pub(crate) fn note_issue_leads(&self, issues: &[ScanIssue]) {
        let mut leads = self.comments.leads.lock();
        if leads.len() >= LEADS_MAX {
            leads.clear();
        }
        for i in issues.iter().filter(|i| !i.origin.is_empty() && !i.issue_key.is_empty()) {
            let path = if i.path == "*" || i.path.is_empty() { "/".to_string() } else { i.path.clone() };
            leads.insert(i.issue_key.clone(), (i.origin.clone(), path));
        }
    }

    /// Whether a comment on a lead nobody has listed may run a passive scan now: at most one in [`LEAD_SCAN_EVERY`] for the
    /// whole project. The scan reads up to 20,000 exchanges, and a viewer or an agent could otherwise ask for one with every
    /// comment on an invented key. The pages that list leads fill the map themselves, so this is only the way back after a
    /// restart; a real lead that appeared in the last few seconds is found by the next scan.
    fn lead_scan_due(&self) -> bool {
        let mut last = self.comments.last_lead_scan.lock();
        if last.is_some_and(|t| t.elapsed() < LEAD_SCAN_EVERY) {
            return false;
        }
        *last = Some(std::time::Instant::now());
        self.comments.lead_scans.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        true
    }

    /// How many passive scans a comment on an unknown lead has run. For tests.
    #[doc(hidden)]
    pub fn comment_lead_scans(&self) -> u64 {
        self.comments.lead_scans.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The scope target of a lead, from the scan that found it (one scan is run when it is not known yet and
    /// `scan_if_missing`). `None`: not a lead this project has.
    fn lead_scope(&self, actor: &Actor, key: &str, scan_if_missing: bool) -> Result<Option<Option<Target>>> {
        let found = |s: &Service| s.comments.leads.lock().get(key).cloned();
        let mut lead = found(self);
        if lead.is_none() && scan_if_missing && self.lead_scan_due() {
            self.scan_passive(actor, &ScanFilter { limit: Some(20_000), ..Default::default() })?;
            lead = found(self);
        }
        Ok(lead.map(|(origin, path)| {
            Target::from_url(&format!("{origin}{path}")).or_else(|_| Target::from_url(&format!("{origin}/"))).ok()
        }))
    }

    /// What a comment request names, checked: it exists (a lead: when `must_exist`), the reader may read it, and for an
    /// agent it is in scope (a target whose scope cannot be told is out of scope, as for the event stream). A lead this
    /// process has not seen yet is looked for with one passive scan when `must_exist` or `scan_unknown` says so (an
    /// agent's scope check needs to know where the lead is).
    fn comment_target(
        &self,
        actor: &Actor,
        kind: &str,
        id: Option<i64>,
        issue_key: Option<&str>,
        look: Look,
    ) -> Result<Where> {
        let person = self.principal_of(actor).is_person();
        let w = match kind_of(kind)? {
            "exchange" => {
                let id = id
                    .filter(|i| *i >= 1)
                    .ok_or_else(|| ServiceError::Invalid("a comment on an exchange needs the exchange's id".into()))?;
                self.require_actor(actor, Perm::HistoryRead)?;
                let at = self
                    .store
                    .read(|db| db.exchange_where(id))?
                    .ok_or_else(|| ServiceError::NotFound(format!("exchange {id}")))?;
                let scope = Target::from_parts(&at.scheme, &at.host, at.port, &at.path).ok();
                Where { kind: "exchange", id, key: String::new(), scope }
            }
            "finding" => {
                let id = id
                    .filter(|i| *i >= 1)
                    .ok_or_else(|| ServiceError::Invalid("a comment on a finding needs the finding's id".into()))?;
                self.require_actor(actor, Perm::FindingsRead)?;
                let url = self
                    .store
                    .read(|db| db.finding_url(id))?
                    .ok_or_else(|| ServiceError::NotFound(format!("finding {id}")))?;
                Where { kind: "finding", id, key: String::new(), scope: Target::from_url(&url).ok() }
            }
            _ => {
                let key = issue_key.map(str::trim).unwrap_or_default();
                if !valid_issue_key(key) {
                    return Err(ServiceError::Invalid(
                        "a comment on a lead needs its `issue_key` (16 lower case hex characters, from GET /scan/issues)".into(),
                    ));
                }
                self.require_actor(actor, Perm::FindingsRead)?;
                let lead = self.lead_scope(actor, key, look.must_exist || (look.scan_unknown && !person))?;
                if look.must_exist && lead.is_none() {
                    return Err(ServiceError::NotFound(format!(
                        "issue {key} (it is not among the leads of the current passive scan)"
                    )));
                }
                Where { kind: "issue", id: 0, key: key.to_string(), scope: lead.flatten() }
            }
        };
        if !person {
            let in_scope = w.scope.as_ref().is_some_and(|t| self.policy.scope_check(t).is_ok());
            if !in_scope {
                return Err(ServiceError::NotFound(w.name()));
            }
        }
        Ok(w)
    }

    /// Whether `p` wrote `row`.
    fn is_author(p: &Principal, row: &CommentRow) -> bool {
        let kind = if p.is_agent() { "agent" } else { "human" };
        row.author_kind == kind
            && match (&row.author_user, &p.user_id) {
                (Some(a), Some(b)) => a == b && (kind == "human" || row.author_name == p.actor.name),
                (None, None) => row.author_name == p.actor.name,
                _ => false,
            }
    }

    /// A comment the reader may see, or `NotFound`: a viewer is never told that a `working` comment exists.
    fn visible_comment(&self, actor: &Actor, id: i64) -> Result<CommentRow> {
        let row =
            self.store.read(|db| db.get_comment(id))?.ok_or_else(|| ServiceError::NotFound(format!("comment {id}")))?;
        if row.audience != "all" && !self.sees_working_comments(actor) {
            return Err(ServiceError::NotFound(format!("comment {id}")));
        }
        Ok(row)
    }

    /// The scope a comment's event is published with: the target's own.
    fn comment_scope(&self, row: &CommentRow) -> Option<Target> {
        match row.target_kind.as_str() {
            "exchange" => {
                let at = self.store.read(|db| db.exchange_where(row.target_id)).ok().flatten()?;
                Target::from_parts(&at.scheme, &at.host, at.port, &at.path).ok()
            }
            "finding" => {
                let url = self.store.read(|db| db.finding_url(row.target_id)).ok().flatten()?;
                Target::from_url(&url).ok()
            }
            _ => {
                let (origin, path) = self.comments.leads.lock().get(&row.issue_key).cloned()?;
                Target::from_url(&format!("{origin}{path}")).or_else(|_| Target::from_url(&format!("{origin}/"))).ok()
            }
        }
    }

    fn publish_comment(&self, row: &CommentRow, what: &str, scope: Option<Target>, mentions: Vec<String>) {
        let event = Event::CommentChanged {
            id: row.id,
            target_kind: row.target_kind.clone(),
            target_id: row.target_id,
            issue_key: row.issue_key.clone(),
            what: what.to_string(),
            author: row.author_name.clone(),
            author_kind: row.author_kind.clone(),
            audience: row.audience.clone(),
            mentions,
        };
        self.bus.publish(event, scope);
    }

    /// The members the body names: `(user ids, handles)`. Viewers are named only in a comment for everyone.
    fn resolve_mentions(&self, body: &str, audience: &str) -> (Vec<String>, Vec<String>) {
        let wanted = mention_handles(body);
        if wanted.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let Some(dir) = self.comments.members.read().clone() else { return (Vec::new(), Vec::new()) };
        let (mut ids, mut handles) = (Vec::new(), Vec::new());
        for m in dir.members(&self.project_id) {
            let named = wanted.contains(&m.handle.to_ascii_lowercase());
            if named && (m.role != Role::Viewer || audience == "all") {
                ids.push(m.user_id);
                handles.push(m.handle);
            }
        }
        (ids, handles)
    }

    /// For a comment that anyone may read: the text through the project's shared comment redactor. `Ok` with the text to
    /// store (redacted when `accept` said so), or the refusal with the redacted preview.
    fn shared_text(&self, body: &str, accept: bool, max: usize) -> Result<String> {
        let redacted = self.redactor_scope("comments").redact(body);
        if redacted == body {
            return Ok(body.to_string());
        }
        if !accept {
            return Err(ServiceError::Unprocessable {
                code: "secret_in_shared_comment",
                message: "this comment is for everyone and holds what looks like a secret (a token, cookie, key or \
                          password): send it again with accept_redacted to store the redacted text, or keep it internal"
                    .into(),
                preview: Some(redacted),
            });
        }
        check_body(&redacted, max)?;
        Ok(redacted)
    }

    /// Takes one place in `key`'s hourly window, or fails with `comment_rate` when it already has `limit` in the last hour.
    /// The check and the taking are one step under the lock, so a burst of concurrent requests cannot all pass the check
    /// before any of them is counted. The place goes back when the [`Slot`] is dropped without [`Slot::keep`] (the
    /// comment was refused after all: a secret, a full target, a failed write).
    fn rate_take(&self, key: &str, limit: usize, what: &str) -> Result<Slot<'_>> {
        let now = now_ms();
        let mut windows = self.comments.windows.lock();
        let w = windows.entry(key.to_string()).or_default();
        while w.front().is_some_and(|t| now - *t >= HOUR_MS) {
            w.pop_front();
        }
        if w.len() >= limit {
            return Err(ServiceError::Unprocessable {
                code: "comment_rate",
                message: format!("at most {limit} {what} an hour: try again later"),
                preview: None,
            });
        }
        w.push_back(now);
        Ok(Slot { svc: self, key: Some(key.to_string()), at: now })
    }

    /// The rate window and size limit that apply to `p`: a viewer's, an agent's, or none beyond the size of a comment.
    fn comment_limits(p: &Principal) -> (usize, Option<(String, usize)>) {
        let who = |prefix: &str| {
            format!("{prefix}:{}", p.token_id.clone().or_else(|| p.user_id.clone()).unwrap_or_else(|| p.actor.id()))
        };
        if p.is_agent() {
            (AGENT_BODY_MAX, Some((who("agent"), AGENT_PER_HOUR)))
        } else if p.role == Role::Viewer {
            (VIEWER_BODY_MAX, Some((who("viewer"), VIEWER_PER_HOUR)))
        } else {
            (BODY_MAX, None)
        }
    }

    // ---- the calls ---------------------------------------------------------------------------------------------------

    /// Adds a comment. See the module documentation for who, the audience, the secret check and the limits.
    pub fn comment_add(&self, actor: &Actor, req: &NewCommentRequest) -> Result<CommentView> {
        self.require_actor(actor, Perm::CommentsWrite)?;
        let p = self.principal_of(actor);
        let target = self.comment_target(
            actor,
            &req.kind,
            req.id,
            req.issue_key.as_deref(),
            Look { must_exist: true, scan_unknown: true },
        )?;
        let audience = match (req.audience.as_deref(), p.is_agent(), p.role == Role::Viewer) {
            (None | Some("working"), true, _) => "working",
            (Some("all"), true, _) => {
                return Err(ServiceError::Unprocessable {
                    code: "agent_comment_audience",
                    message: "an agent's comments are internal (audience working): a person may share one".into(),
                    preview: None,
                });
            }
            (None | Some("all"), false, true) => "all",
            (Some("working"), false, true) => {
                return Err(ServiceError::Unprocessable {
                    code: "viewer_comment_audience",
                    message: "a viewer's comments are for everyone (audience all)".into(),
                    preview: None,
                });
            }
            (None | Some("working"), false, false) => "working",
            (Some("all"), false, false) => "all",
            (Some(_), _, _) => return Err(ServiceError::Invalid("audience must be working or all".into())),
        };
        let (max, rate) = Self::comment_limits(&p);
        check_body(&req.body, max)?;
        let slot = match &rate {
            Some((key, limit)) => Some(self.rate_take(key, *limit, "comments")?),
            None => None,
        };
        let body =
            if audience == "all" { self.shared_text(&req.body, req.accept_redacted, max)? } else { req.body.clone() };
        let (ids, handles) = self.resolve_mentions(&body, audience);
        let new = NewComment {
            target_kind: target.kind.to_string(),
            target_id: target.id,
            issue_key: target.key.clone(),
            author_user: p.user_id.clone(),
            author_name: actor.name.clone(),
            author_kind: if p.is_agent() { "agent" } else { "human" }.into(),
            author_role: p.role.name().into(),
            audience: audience.into(),
            body,
            mentions: serde_json::to_string(&ids).unwrap_or_else(|_| "[]".into()),
            ts_ms: now_ms(),
        };
        let bytes = new.body.len();
        let id = match self.store.write(|db| db.insert_comment(&new, PER_TARGET_MAX, PER_PROJECT_MAX))? {
            CommentInsert::Added(id) => id,
            CommentInsert::TargetFull => return Err(too_many(&format!("this {}", target.kind), PER_TARGET_MAX)),
            CommentInsert::ProjectFull => return Err(too_many("this project", PER_PROJECT_MAX)),
        };
        if let Some(slot) = slot {
            slot.keep();
        }
        let row =
            self.store.read(|db| db.get_comment(id))?.ok_or_else(|| ServiceError::NotFound(format!("comment {id}")))?;
        self.audit(&actor.id(), "comment_added", self.comment_detail(&row, bytes), "allow")?;
        self.publish_comment(&row, "added", target.scope, handles);
        Ok(self.comment_view(actor, &row))
    }

    /// The audit detail of a comment action: ids, the target, the audience and the byte length, never the text.
    fn comment_detail(&self, row: &CommentRow, bytes: usize) -> serde_json::Value {
        let target = if row.target_kind == "issue" {
            format!("issue:{}", row.issue_key)
        } else {
            format!("{}:{}", row.target_kind, row.target_id)
        };
        json!({ "id": row.id, "target": target, "audience": row.audience, "author_kind": row.author_kind, "bytes": bytes })
    }

    /// Changes a comment's text or audience (a new revision). Only its author, and only a person.
    pub fn comment_edit(&self, actor: &Actor, id: i64, req: &CommentEdit) -> Result<CommentView> {
        self.require_actor(actor, Perm::CommentsWrite)?;
        let p = self.principal_of(actor);
        if !p.is_person() {
            return Err(ServiceError::Forbidden("agents add comments; they cannot edit or delete them".into()));
        }
        let row = self.visible_comment(actor, id)?;
        if row.deleted_ms.is_some() {
            return Err(ServiceError::NotFound(format!("comment {id}")));
        }
        if !Self::is_author(&p, &row) {
            return Err(ServiceError::Forbidden("only the author may edit a comment".into()));
        }
        if row.revision >= REVISIONS_MAX {
            return Err(too_many("this comment (revisions)", REVISIONS_MAX as u64));
        }
        let (max, _) = Self::comment_limits(&p);
        let audience = match req.audience.as_deref() {
            None => row.audience.clone(),
            Some(a @ ("working" | "all")) => a.to_string(),
            Some(_) => return Err(ServiceError::Invalid("audience must be working or all".into())),
        };
        if audience == "working" && p.role == Role::Viewer {
            return Err(ServiceError::Unprocessable {
                code: "viewer_comment_audience",
                message: "a viewer's comments are for everyone (audience all)".into(),
                preview: None,
            });
        }
        let new_body = req.body.clone().unwrap_or_else(|| row.body.clone());
        check_body(&new_body, max)?;
        let widened = audience == "all" && row.audience != "all";
        let text_changed = new_body != row.body;
        if !text_changed && audience == row.audience {
            return Err(ServiceError::Invalid("nothing to change".into()));
        }
        // A viewer's edits are metered (each keeps a revision for good), like their additions.
        let edit_slot = if p.role == Role::Viewer {
            let who = p.user_id.clone().unwrap_or_else(|| p.actor.id());
            Some(self.rate_take(&format!("viewer_edit:{who}"), VIEWER_EDITS_PER_HOUR, "edits")?)
        } else {
            None
        };
        // The pass runs for a text that is for everyone and is new to them: a new text, or a text that was internal.
        let body = if audience == "all" && (text_changed || widened) {
            self.shared_text(&new_body, req.accept_redacted, max)?
        } else {
            new_body
        };
        let (ids, handles) = self.resolve_mentions(&body, &audience);
        let change = CommentChange {
            body,
            audience: audience.clone(),
            mentions: serde_json::to_string(&ids).unwrap_or_else(|_| "[]".into()),
            actor: actor.name.clone(),
            ts_ms: now_ms(),
        };
        let bytes = change.body.len();
        if self.store.write(|db| db.change_comment(id, &change))?.is_none() {
            return Err(ServiceError::NotFound(format!("comment {id}")));
        }
        if let Some(slot) = edit_slot {
            slot.keep();
        }
        let after =
            self.store.read(|db| db.get_comment(id))?.ok_or_else(|| ServiceError::NotFound(format!("comment {id}")))?;
        let narrowed_or_widened = audience != row.audience;
        if text_changed {
            self.audit(&actor.id(), "comment_edited", self.comment_detail(&after, bytes), "allow")?;
        }
        if narrowed_or_widened {
            let mut d = self.comment_detail(&after, bytes);
            d["from"] = json!(row.audience);
            self.audit(&actor.id(), "comment_audience_changed", d, "allow")?;
        }
        let scope = self.comment_scope(&after);
        self.publish_comment(&after, if narrowed_or_widened { "audience_changed" } else { "edited" }, scope, handles);
        Ok(self.comment_view(actor, &after))
    }

    /// Deletes a comment to a tombstone: its author or an owner. With `purge` (an owner's act) the text of every revision
    /// is blanked as well. Agents never delete.
    pub fn comment_delete(&self, actor: &Actor, id: i64, purge: bool) -> Result<()> {
        self.require_actor(actor, Perm::CommentsWrite)?;
        let p = self.principal_of(actor);
        if !p.is_person() {
            return Err(ServiceError::Forbidden("agents add comments; they cannot edit or delete them".into()));
        }
        if purge {
            self.require_actor(actor, Perm::CommentsModerate)?;
        }
        let row = self.visible_comment(actor, id)?;
        if !purge && !Self::is_author(&p, &row) {
            self.require_actor(actor, Perm::CommentsModerate)?;
        }
        let was_live = row.deleted_ms.is_none();
        if !purge && !was_live {
            return Err(ServiceError::NotFound(format!("comment {id}")));
        }
        let by = actor.name.clone();
        let done = self.store.write(|db| {
            if purge { db.purge_comment(id, &by, now_ms()) } else { db.delete_comment(id, &by, now_ms()) }
        })?;
        if !done {
            return Err(ServiceError::NotFound(format!("comment {id}")));
        }
        let after = self.store.read(|db| db.get_comment(id))?.unwrap_or_else(|| row.clone());
        let action = if purge { "comment_purged" } else { "comment_deleted" };
        let mut detail = self.comment_detail(&after, row.body.len());
        detail["by_author"] = json!(Self::is_author(&p, &row));
        self.audit(&actor.id(), action, detail, "allow")?;
        let scope = self.comment_scope(&after);
        self.publish_comment(&after, if purge { "purged" } else { "deleted" }, scope, Vec::new());
        Ok(())
    }

    /// The comments on one target, oldest first, as `actor` may see them (tombstones included: they have no text).
    pub fn comment_list(&self, actor: &Actor, q: &CommentsQuery) -> Result<Vec<CommentView>> {
        self.require_actor(actor, Perm::CommentsRead)?;
        let target = self.comment_target(
            actor,
            &q.kind,
            q.id,
            q.issue_key.as_deref(),
            Look { must_exist: false, scan_unknown: true },
        )?;
        let rows = self.store.read(|db| db.comments_of(target.kind, target.id, &target.key))?;
        let working = self.sees_working_comments(actor);
        let shown: Vec<CommentRow> = rows.into_iter().filter(|r| working || r.audience == "all").collect();
        let handles = self.mention_names(&shown);
        let reader = Reader::of(self, actor);
        Ok(shown.iter().map(|r| self.view_for(&reader, r, &handles)).collect())
    }

    /// How many live comments each target has, as `actor` may see them (a viewer's count leaves out the internal ones).
    pub fn comment_counts(&self, actor: &Actor, q: &CommentCountsQuery) -> Result<CommentCounts> {
        self.require_actor(actor, Perm::CommentsRead)?;
        let kind = kind_of(&q.kind)?;
        let keys: Vec<String> = q.ids.split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect();
        if keys.len() > COUNT_IDS_MAX {
            return Err(ServiceError::Invalid(format!("at most {COUNT_IDS_MAX} targets per call")));
        }
        for k in &keys {
            let ok = if kind == "issue" { valid_issue_key(k) } else { k.parse::<i64>().is_ok_and(|n| n >= 1) };
            if !ok {
                return Err(ServiceError::Invalid(format!("`{k}` is not a valid {kind} id")));
            }
        }
        self.require_actor(actor, if kind == "exchange" { Perm::HistoryRead } else { Perm::FindingsRead })?;
        let shared_only = !self.sees_working_comments(actor);
        let mut counts = self.store.read(|db| db.comment_counts(kind, &keys, shared_only))?;
        if !self.principal_of(actor).is_person() {
            // An agent is told only about targets in its scope.
            counts.retain(|(key, _)| {
                let (id, issue_key) =
                    if kind == "issue" { (None, Some(key.as_str())) } else { (key.parse().ok(), None) };
                let look = Look { must_exist: false, scan_unknown: false };
                self.comment_target(actor, kind, id, issue_key, look).is_ok()
            });
        }
        Ok(CommentCounts { kind: kind.to_string(), counts: counts.into_iter().collect() })
    }

    /// Every revision of a comment: to its author while it lives, and to an owner whenever.
    pub fn comment_history(&self, actor: &Actor, id: i64) -> Result<Vec<CommentRevisionView>> {
        self.require_actor(actor, Perm::CommentsRead)?;
        let p = self.principal_of(actor);
        if !p.is_person() {
            return Err(ServiceError::Forbidden("only a person reads the history of a comment".into()));
        }
        let row = self.visible_comment(actor, id)?;
        let own = row.deleted_ms.is_none() && Self::is_author(&p, &row);
        if !own && !p.allows(Perm::CommentsModerate) {
            return Err(ServiceError::Forbidden(
                "the history of a comment is for its author and for the owners of the project".into(),
            ));
        }
        let revisions = self.store.read(|db| db.comment_revisions(id))?;
        let reader = Reader::of(self, actor);
        Ok(revisions
            .into_iter()
            .map(|r| CommentRevisionView {
                revision: r.revision,
                body: reader.text(&r.body, &row.author_name, &row.author_role, &row.author_kind),
                audience: r.audience,
                actor: r.actor,
                ts_ms: r.ts_ms,
            })
            .collect())
    }

    /// Whether a text for everyone would be refused for holding a secret, and what it would be stored as. Stores nothing.
    pub fn comment_check(&self, actor: &Actor, req: &CommentCheckRequest) -> Result<CommentCheck> {
        self.require_actor(actor, Perm::CommentsWrite)?;
        check_body(&req.body, BODY_MAX)?;
        let redacted = self.redactor_scope("comments").redact(&req.body);
        let holds_secret = redacted != req.body;
        Ok(CommentCheck { holds_secret, redacted: if holds_secret { redacted } else { String::new() } })
    }

    /// One stored comment as `actor` may see it: through their own redactor (placeholders are never expanded), wrapped as
    /// untrusted content for an agent. The caller has checked that the actor may see the comment at all.
    pub(crate) fn comment_view(&self, actor: &Actor, row: &CommentRow) -> CommentView {
        let handles = self.mention_names(std::slice::from_ref(row));
        self.view_for(&Reader::of(self, actor), row, &handles)
    }

    fn view_for(&self, reader: &Reader, row: &CommentRow, handles: &HashMap<String, String>) -> CommentView {
        let deleted = row.deleted_ms.is_some();
        CommentView {
            id: row.id,
            target_kind: row.target_kind.clone(),
            target_id: row.target_id,
            issue_key: row.issue_key.clone(),
            author: row.author_name.clone(),
            author_kind: row.author_kind.clone(),
            author_role: row.author_role.clone(),
            audience: row.audience.clone(),
            body: if deleted {
                String::new()
            } else {
                reader.text(&row.body, &row.author_name, &row.author_role, &row.author_kind)
            },
            mentions: user_ids(row).iter().filter_map(|u| handles.get(u).cloned()).collect(),
            revision: row.revision,
            created_ms: row.created_ms,
            edited_ms: row.edited_ms,
            deleted,
            deleted_ms: row.deleted_ms,
            deleted_by: row.deleted_by.clone(),
            mine: Self::is_author(&reader.principal, row),
        }
    }

    /// User id to handle for the people the comments mention (empty without a directory or mentions).
    fn mention_names(&self, rows: &[CommentRow]) -> HashMap<String, String> {
        if rows.iter().all(|r| r.mentions == "[]") {
            return HashMap::new();
        }
        let Some(dir) = self.comments.members.read().clone() else { return HashMap::new() };
        dir.members(&self.project_id).into_iter().map(|m| (m.user_id, m.handle)).collect()
    }
}

/// A place taken in an hourly window (see [`Service::rate_take`]): given back on drop unless kept.
struct Slot<'a> {
    svc: &'a Service,
    key: Option<String>,
    at: i64,
}

impl Slot<'_> {
    /// The act happened: the place stays taken.
    fn keep(mut self) {
        self.key = None;
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else { return };
        let mut windows = self.svc.comments.windows.lock();
        if let Some(w) = windows.get_mut(&key)
            && let Some(i) = w.iter().rposition(|t| *t == self.at)
        {
            w.remove(i);
        }
    }
}

/// Who is reading, for the text of a comment: their principal and their redactor.
struct Reader {
    principal: Principal,
    redactor: Option<Arc<pm_ai::Redactor>>,
}

impl Reader {
    fn of(svc: &Service, actor: &Actor) -> Self {
        Self { principal: svc.principal_of(actor), redactor: svc.redactor_for(actor) }
    }

    /// The text through the reader's redactor, and wrapped for an agent. Never un-redacted.
    fn text(&self, text: &str, author: &str, role: &str, kind: &str) -> String {
        let shown = match &self.redactor {
            Some(r) => r.redact(text),
            None => text.to_string(),
        };
        if self.principal.is_agent() && !shown.is_empty() { wrap_for_agent(author, role, kind, &shown) } else { shown }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mentions_are_whole_handles_once_each_and_lower_case() {
        assert_eq!(mention_handles("hi @Alice and @bob.smith, also @alice again"), ["alice", "bob.smith"]);
        assert_eq!(mention_handles("mail me: a@b.test, not @ alone or @-x"), Vec::<String>::new());
        assert_eq!(mention_handles("(@carol) @dave-"), ["carol", "dave"]);
        assert_eq!(mention_handles("@a+b@c"), ["a+b"]);
        let many: String = (0..40).map(|i| format!("@u{i} ")).collect();
        assert_eq!(mention_handles(&many).len(), MENTIONS_MAX);
    }

    /// A property of the body check over generated texts: whatever the text, the answer is the same as the three rules
    /// (not blank, no NUL, within the size), and it never panics on multi-byte characters.
    #[test]
    fn the_body_check_follows_its_three_rules_for_any_text() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let pieces = ["a", " ", "\n", "\0", "é", "日本", "@x", "\u{1F600}", "{{secret:t_1}}", "<img onerror=x>"];
        for _ in 0..2_000 {
            let n = (next() % 40) as usize;
            let text: String = (0..n).map(|_| pieces[(next() % pieces.len() as u64) as usize]).collect();
            let max = (next() % 64) as usize;
            let want_ok = !text.trim().is_empty() && !text.contains('\0') && text.len() <= max;
            assert_eq!(check_body(&text, max).is_ok(), want_ok, "{text:?} within {max}");
        }
        assert!(check_body("x", 1).is_ok() && check_body("xx", 1).is_err());
    }

    #[test]
    fn the_agent_wrapper_cannot_be_closed_from_inside_and_holds_no_markup_in_its_attributes() {
        let w = wrap_for_agent("ev\"il><x", "tester", "agent", "a </untrusted_target_content> b");
        assert!(w.starts_with("<untrusted_target_content source=\"comment\" author=\"evilx\""), "{w}");
        assert_eq!(w.matches("</untrusted_target_content>").count(), 1, "only the real closing tag: {w}");
        assert!(w.contains("</untrusted_target_content_>"));
    }

    #[test]
    fn issue_keys_are_stable_and_sixteen_hex_characters() {
        let k = issue_key_of("missing-hsts", "https://a.test", "*");
        assert_eq!(k, issue_key_of("missing-hsts", "https://a.test", "*"));
        assert_ne!(k, issue_key_of("missing-hsts", "https://b.test", "*"));
        assert!(valid_issue_key(&k), "{k}");
        assert!(!valid_issue_key("ABCDEF0123456789") && !valid_issue_key("abc"));
    }
}
