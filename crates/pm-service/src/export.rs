//! Whole-file export of a project (ADR-0023 step 5): a consistent copy of the project file with the credentials
//! scrubbed (the default) or kept (`secrets`), and a signed audit checkpoint taken after the export is recorded.
//!
//! **What an export is.** A project file (SQLite) made with `VACUUM INTO` on its own read-only connection, so it is one
//! consistent state that never blocks the project's writer. It opens as a project anywhere (`proxymind ui --project`),
//! so a round trip needs no unpacking. A sealed export is that file under `pm-vault` (the caller does that: this crate
//! never sees a passphrase).
//!
//! **The checkpoint.** The export is recorded in the project's own chain first (`project_exported`, or
//! `project_exported_with_secrets`, with the flags and never a passphrase), then a signed checkpoint of the chain is
//! stored, and only then is the file copied. So the file carries its own chain head and the newest signed checkpoint
//! (in `audit_checkpoints`, with the signer's public key inside it), and the caller hands the same checkpoint to the
//! person next to the file: a copy that is not inside a file whose writer can delete it (`pm_policy::checkpoint`).
//!
//! **What is scrubbed** (the file as sent; the live project is never touched):
//! * test identities: cookie values and header values blank, login steps' and health checks' requests and set-header
//!   values hidden (their passwords, tokens), as an agent would see them;
//! * session handling: macro requests hidden, rules' set values hidden;
//! * upstream proxy passwords: blank;
//! * match-and-replace rules that change a request (they add and swap tokens and cookies): text hidden and the rule
//!   switched off, so `[hidden]` is never sent anywhere (rules for responses are kept);
//! * workflows: request templates, edit values and transform values hidden, as an agent sees a definition;
//! * comments (ADR-0025): every live comment's text becomes a marker and the revisions are dropped, whatever the audience
//!   (an internal comment is raw text a tester typed and may quote a credential, and the pattern redactor is not a
//!   promise); who wrote what, when, on which target and for whom is kept, so counts and "who talked" survive. A deleted
//!   comment has no text left in the file's heads, and its revisions go with the rest. An export with secrets keeps all;
//! * free-form and derived state (F-34, `pm_store::Store::scrub_state_for_export`): every `ui:*` setting is deleted (Replay
//!   drafts hold whole requests), approvals lose their parameters, hash and summary (and one still pending or granted
//!   becomes denied), workflow runs lose the values of their variables, and callback tokens (`oast_payloads`,
//!   `oast_probes`) are blanked. The audit chain is kept as it is and still verifies: what it records holds no secret
//!   by design (`tests/export.rs` reads every record of a busy project for one), and earlier records of a release
//!   before F-32 keep what they hold.
//!
//! Accounts, tokens, model keys and integration secrets are not in a project file at all. **Recorded traffic is not
//! changed**: a cookie in a captured request stays, because ADR-0002 forbids rewriting evidence. A setting that cannot
//! be read is replaced by an empty one, not kept: the scrub fails closed.
//!
//! The scrub works on a private temporary copy, then `VACUUM INTO` writes the file that is sent, so a secret that a
//! page of the temporary copy still held is not in the result.

use std::path::{Path, PathBuf};

use pm_policy::Actor;
use pm_policy::checkpoint::Checkpoint;
use pm_store::Store;
use serde_json::{Value, json};

use crate::access::Perm;
use crate::session::SESSION_SETTING;
use crate::workflow::{WORKFLOWS_SETTING, mask, mask_raw};
use crate::{NETWORK_SETTING, Result, Service, ServiceError};

/// What to export.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProjectExportOptions {
    /// Keep identity credentials, session macros, upstream proxy passwords and workflow secrets. The caller has
    /// checked the second sign-in.
    pub secrets: bool,
    /// The caller will seal the file under a passphrase (recorded in the chain as a flag; the passphrase is not here).
    pub sealed: bool,
}

/// What was scrubbed, for the audit record, the log and the tests.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ScrubReport {
    pub identities: usize,
    pub session_macro_steps: usize,
    pub session_values: usize,
    pub upstream_passwords: usize,
    pub workflow_steps: usize,
    pub rules_hidden: usize,
    /// Comments whose text was replaced by a marker.
    pub comments: usize,
    /// Comment revisions dropped.
    pub comment_revisions: usize,
    /// `ui:*` settings (Replay drafts and the like) deleted.
    pub ui_drafts: usize,
    /// Approvals whose parameters, hash and summary were blanked.
    pub approvals: usize,
    /// Workflow runs whose variables were blanked.
    pub workflow_runs: usize,
    /// Callback tokens blanked.
    pub oast_tokens: usize,
    /// Settings that could not be read and were emptied.
    pub emptied: Vec<String>,
}

/// An export made in a private directory: the file, its checkpoint and its size.
#[derive(Debug, Clone)]
pub struct ProjectExported {
    /// The project file (0600). The caller streams it and removes it.
    pub path: PathBuf,
    pub bytes: u64,
    /// The signed checkpoint of the chain, taken after the export was recorded (the file carries it too).
    pub checkpoint: Checkpoint,
    pub project_id: String,
    pub scrub: Option<ScrubReport>,
}

fn blank(v: &mut Value, key: &str) {
    if let Some(Value::String(s)) = v.get_mut(key) {
        s.clear();
    }
}

/// Rewrites a string field with `f`; true when that changed it.
fn mask_str(v: &mut Value, key: &str, f: fn(&str) -> String) -> bool {
    match v.get_mut(key) {
        Some(Value::String(s)) if !s.is_empty() => {
            let new = f(s);
            let changed = new != *s;
            *s = new;
            changed
        }
        _ => false,
    }
}

/// Blanks the value of every `[name, value]` pair in `list`.
fn blank_pairs(list: Option<&mut Value>) {
    for pair in list.and_then(Value::as_array_mut).into_iter().flatten() {
        if let Some(v) = pair.as_array_mut().and_then(|p| p.get_mut(1)) {
            *v = Value::String(String::new());
        }
    }
}

fn mask_pairs(list: Option<&mut Value>) {
    for pair in list.and_then(Value::as_array_mut).into_iter().flatten() {
        if let Some(Value::String(s)) = pair.as_array_mut().and_then(|p| p.get_mut(1)) {
            *s = mask(s);
        }
    }
}

/// One identity's stored JSON without its credentials.
fn scrub_identity(data: &str) -> Option<String> {
    let mut v: Value = serde_json::from_str(data).ok()?;
    v.as_object()?;
    if let Some(auth) = v.get_mut("auth") {
        blank_pairs(auth.get_mut("cookies"));
        blank_pairs(auth.get_mut("headers"));
    }
    if let Some(health) = v.get_mut("health").filter(|h| h.is_object()) {
        mask_str(health, "request", mask_raw);
    }
    if let Some(steps) = v.pointer_mut("/login/steps").and_then(Value::as_array_mut) {
        for step in steps {
            mask_str(step, "request", mask_raw);
            mask_pairs(step.get_mut("set_headers"));
        }
    }
    serde_json::to_string(&v).ok()
}

fn scrub_session(text: &str, report: &mut ScrubReport) -> Option<String> {
    let mut v: Value = serde_json::from_str(text).ok()?;
    v.as_object()?;
    for m in v.get_mut("macros").and_then(Value::as_array_mut).into_iter().flatten() {
        for step in m.get_mut("steps").and_then(Value::as_array_mut).into_iter().flatten() {
            if mask_str(step, "request", mask_raw) {
                report.session_macro_steps += 1;
            }
        }
    }
    for r in v.get_mut("rules").and_then(Value::as_array_mut).into_iter().flatten() {
        for s in r.get_mut("set").and_then(Value::as_array_mut).into_iter().flatten() {
            if mask_str(s, "value", mask) {
                report.session_values += 1;
            }
        }
    }
    serde_json::to_string(&v).ok()
}

fn scrub_network(text: &str, report: &mut ScrubReport) -> Option<String> {
    let mut v: Value = serde_json::from_str(text).ok()?;
    v.as_object()?;
    let mut one = |item: &mut Value| {
        if item.get("password").and_then(Value::as_str).is_some_and(|p| !p.is_empty()) {
            blank(item, "password");
            report.upstream_passwords += 1;
        }
    };
    for rule in v.get_mut("upstream_rules").and_then(Value::as_array_mut).into_iter().flatten() {
        one(rule);
    }
    if let Some(u) = v.get_mut("upstream").filter(|u| u.is_object()) {
        one(u);
    }
    serde_json::to_string(&v).ok()
}

/// Request rules with their text hidden and switched off (see the module documentation).
fn scrub_rules(text: &str, report: &mut ScrubReport) -> Option<String> {
    let mut rules: Vec<pm_proxy::rewrite::Rule> = serde_json::from_str(text).ok()?;
    report.rules_hidden += crate::rules::hide_request_values(&mut rules, true);
    serde_json::to_string(&rules).ok()
}

/// Workflows with their request templates and values hidden, the way an agent sees a definition.
fn scrub_workflows(text: &str, report: &mut ScrubReport) -> Option<String> {
    let list: Vec<crate::Workflow> = serde_json::from_str(text).ok()?;
    report.workflow_steps += list.iter().map(|w| w.steps.len()).sum::<usize>();
    serde_json::to_string(&list.iter().map(crate::Workflow::for_agent).collect::<Vec<_>>()).ok()
}

/// Removes the credentials from the project file open in `store` (a private copy: never call this on a live
/// project). See the module documentation for what goes.
pub fn scrub_secrets(store: &mut Store) -> Result<ScrubReport> {
    let mut report = ScrubReport::default();
    for mut row in store.list_identities()? {
        match scrub_identity(&row.data) {
            Some(d) => row.data = d,
            None => {
                // Fail closed: a row that cannot be read keeps its name and role and nothing else.
                row.data = json!({ "name": row.name, "role": row.role }).to_string();
                report.emptied.push(format!("identity {}", row.name));
            }
        }
        store.upsert_identity(&row)?;
        report.identities += 1;
    }
    let mut setting = |key: &str, empty: &str, f: &dyn Fn(&str, &mut ScrubReport) -> Option<String>| -> Result<()> {
        let Some(text) = store.get_setting(key)? else { return Ok(()) };
        let new = match f(&text, &mut report) {
            Some(t) => t,
            None => {
                report.emptied.push(key.to_string());
                empty.to_string()
            }
        };
        if new != text {
            store.set_setting(key, &new)?;
        }
        Ok(())
    };
    setting(SESSION_SETTING, "{}", &scrub_session)?;
    setting(NETWORK_SETTING, "{}", &scrub_network)?;
    setting(WORKFLOWS_SETTING, "[]", &scrub_workflows)?;
    setting(crate::RULES_SETTING, "[]", &scrub_rules)?;
    let (comments, revisions) = store.scrub_comments(crate::comments::SCRUBBED_MARKER)?;
    report.comments = comments as usize;
    report.comment_revisions = revisions as usize;
    let state = store.scrub_state_for_export()?;
    report.ui_drafts = state.ui_drafts;
    report.approvals = state.approvals;
    report.workflow_runs = state.workflow_runs;
    report.oast_tokens = state.oast_tokens;
    Ok(report)
}

/// The file and its sidecars (`-wal`, `-shm`, `.partial`) of a temporary copy, removed.
pub fn remove_with_companions(path: &Path) {
    for suffix in ["", "-wal", "-shm", "-journal", ".partial"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

fn private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| ServiceError::Invalid(format!("{}: {e}", dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| ServiceError::Invalid(format!("{}: {e}", dir.display())))?;
    }
    Ok(())
}

fn random_name() -> Result<String> {
    let mut b = [0u8; 12];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b)
        .map_err(|_| ServiceError::Invalid("no system randomness".into()))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

impl Service {
    /// Exports the project file into the private directory `dir` (made if need be): recorded in the chain, a signed
    /// checkpoint, a consistent copy, scrubbed unless `opts.secrets`. Owners, people only; the API has checked the
    /// sign-ins. The caller streams the file and removes it.
    pub fn project_export(&self, actor: &Actor, opts: ProjectExportOptions, dir: &Path) -> Result<ProjectExported> {
        self.require_actor(actor, Perm::ProjectExport)?;
        let project_id = self.project_id()?;
        let src = self
            .store
            .read(|s| s.path())
            .ok_or_else(|| ServiceError::Invalid("this project is not a file: nothing to export".into()))?;
        private_dir(dir)?;
        let action = if opts.secrets { "project_exported_with_secrets" } else { "project_exported" };
        // Recorded first, then checkpointed, then copied: the file carries a checkpoint that covers its own export.
        self.audit(&actor.id(), action, json!({ "secrets": opts.secrets, "sealed": opts.sealed }), "ok")?;
        let made = self.export_copy(&src, opts, dir);
        match made {
            Ok((path, bytes, checkpoint, scrub)) => Ok(ProjectExported { path, bytes, checkpoint, project_id, scrub }),
            Err(e) => {
                let _ = self.audit(&actor.id(), "project_export_failed", json!({ "secrets": opts.secrets }), "error");
                Err(e)
            }
        }
    }

    fn export_copy(
        &self,
        src: &Path,
        opts: ProjectExportOptions,
        dir: &Path,
    ) -> Result<(PathBuf, u64, Checkpoint, Option<ScrubReport>)> {
        let checkpoint = self.checkpoint_now()?;
        let name = random_name()?;
        let raw = dir.join(format!("export-{name}.pmproj"));
        let done = dir.join(format!("export-{name}-final.pmproj"));
        let result = (|| -> Result<(PathBuf, Option<ScrubReport>)> {
            pm_store::snapshot(src, &raw).map_err(|e| ServiceError::Invalid(format!("{e:#}")))?;
            if opts.secrets {
                return Ok((raw.clone(), None));
            }
            let report = {
                let mut copy = Store::open(&raw).map_err(|e| ServiceError::Invalid(format!("{e:#}")))?;
                scrub_secrets(&mut copy)?
            };
            // The file that is sent is a fresh `VACUUM INTO` of the scrubbed copy: no page of it holds a secret.
            pm_store::snapshot(&raw, &done).map_err(|e| ServiceError::Invalid(format!("{e:#}")))?;
            remove_with_companions(&raw);
            Ok((done.clone(), Some(report)))
        })();
        match result {
            Ok((path, report)) => {
                let bytes = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                Ok((path, bytes, checkpoint, report))
            }
            Err(e) => {
                remove_with_companions(&raw);
                remove_with_companions(&done);
                Err(e)
            }
        }
    }

    /// A signed checkpoint of the chain as it is now (stored in the project and returned), for an export: no role
    /// check of its own, the caller has one.
    fn checkpoint_now(&self) -> Result<Checkpoint> {
        let key = self.checkpoint_signing_key(true)?;
        Ok(self.store.write(|store| -> anyhow::Result<Checkpoint> {
            let last = store.last_audit()?.ok_or_else(|| anyhow::anyhow!("the audit log is empty"))?;
            let project_id = store.get_setting(crate::PROJECT_ID_SETTING)?.filter(|s| !s.is_empty());
            crate::audit_log::store_checkpoint(store, &key, &last, project_id.as_deref())
        })?)
    }
}
