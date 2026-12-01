//! Import of a project file by rebuild (ADR-0023 step 6, threat model F-24): the policy side. `pm_store::import` reads
//! the hostile file in quarantine and writes a new one from validated values; this module says what the settings of a
//! file may become and checks the audit chain the file brought. Nothing here opens the uploaded file as a project.
//!
//! **Settings** go through [`setting_rule`]: only the keys this release knows are copied; listeners and the
//! collaborator's addresses are dropped (a server opens no ports for a project); the assistant's endpoint and the name
//! of the environment variable that holds its key are reset (a file must not point the server's own secrets at an
//! address of its choosing); workflow triggers and integrations are copied **off**. The rest (rules of engagement,
//! network rules, rewrite rules, session handling) is copied as it is and stays held back by safe mode until an owner
//! confirms it (F-2): the rebuilt project has no trust record.
//!
//! **The audit chain** the file brought is checked before anything is written (the chain, and each checkpoint's
//! signature and head), and kept whole as a read-only segment (`pm_store::StoredSegment`). The chain cannot be checked
//! against a key (it was written under another server's, if keyed at all): what holds is that it is internally
//! consistent and that its signed checkpoints, if any, match it. [`verify_imported_segments`] repeats that for the
//! segments of an open project and checks that the project's own keyed chain vouches for each (the `project_imported`
//! record).

use std::path::Path;

use pm_policy::audit;
use pm_policy::checkpoint::{self, Checkpoint};
use pm_store::{
    AuditRecord, ImportError, RebuildLimits, RebuildOptions, RebuildReport, SettingVerdict, SourceAudit, Store,
};
use serde_json::{Value, json};

use crate::{NETWORK_SETTING, ROE_SETTING};

/// What an import is told.
#[derive(Debug, Clone)]
pub struct ProjectImportOptions {
    /// The id of the new project.
    pub new_project_id: String,
    /// Who imported it (`human:name`).
    pub imported_by: String,
    /// SHA-256 of the uploaded file, hex.
    pub source_sha256: String,
    pub limits: RebuildLimits,
}

/// The reason text for a setting that is not copied.
const KNOWN_JSON_SETTINGS: &[&str] = &[
    NETWORK_SETTING,
    "match_replace_rules",
    "session_handling",
    "devices",
    "history_recording",
    "scan_profiles",
    "report_templates",
    "custom_checks",
    "graphql_import",
    "openapi_import",
];

/// Settings of the project that a project server never uses (it opens no ports, makes no update checks).
const NOT_ON_A_SERVER: &[&str] =
    &["proxy_listeners", "oast_smtp", "oast_public_url", "oast_dns_domain", "update_check"];

fn reset_assistant(value: &str) -> SettingVerdict {
    let Ok(mut v) = serde_json::from_str::<Value>(value) else {
        return SettingVerdict::Drop("the assistant settings are not valid JSON");
    };
    let Some(o) = v.as_object_mut() else {
        return SettingVerdict::Drop("the assistant settings are not an object");
    };
    // Where the model is called and which environment variable is sent as its key are the two things a file could use to
    // send the server's own secrets somewhere: both go back to what a new project has, and an owner sets them.
    let default = crate::AssistantConfig::default();
    if o.contains_key("base_url") {
        o.insert("base_url".into(), default.base_url.into());
    }
    if o.contains_key("api_key_env") {
        o.insert("api_key_env".into(), "".into());
    }
    SettingVerdict::Inert(
        v.to_string(),
        "the model's address and key variable are reset: an owner sets them for this server",
    )
}

fn switch_off(value: &str, what: &'static str, path: &[&str], note: &'static str) -> SettingVerdict {
    let Ok(mut v) = serde_json::from_str::<Value>(value) else {
        return SettingVerdict::Drop(what);
    };
    let Some(list) = v.as_array_mut() else {
        return SettingVerdict::Drop(what);
    };
    for item in list {
        // `path` names a flag inside the item (`["trigger", "enabled"]`): it becomes false.
        let (last, parents) = path.split_last().expect("a path");
        let mut at = Some(&mut *item);
        for key in parents {
            at = at.and_then(|v| v.get_mut(*key));
        }
        if let Some(o) = at.and_then(Value::as_object_mut)
            && o.contains_key(*last)
        {
            o.insert((*last).into(), Value::Bool(false));
            if o.contains_key("enabled_by") {
                o.insert("enabled_by".into(), "".into());
            }
        }
    }
    SettingVerdict::Inert(v.to_string(), note)
}

/// What becomes of one setting of an imported file.
pub fn setting_rule(key: &str, value: &str) -> SettingVerdict {
    match key {
        "project_id" | "imported_from" | "import_notes" => SettingVerdict::Drop("replaced by this server"),
        k if NOT_ON_A_SERVER.contains(&k) => SettingVerdict::Drop("a project server uses none of this"),
        k if k == ROE_SETTING => match pm_policy::Roe::parse(value) {
            Ok(_) => SettingVerdict::Keep,
            Err(_) => SettingVerdict::Drop("not valid rules of engagement"),
        },
        "assistant" => reset_assistant(value),
        // An owner's switch for presence: a word, kept as it is when it is one.
        crate::PRESENCE_SETTING => match value {
            "true" | "false" => SettingVerdict::Keep,
            _ => SettingVerdict::Drop("not a presence switch"),
        },
        "workflows" => {
            switch_off(value, "the workflows are not valid JSON", &["trigger", "enabled"], "triggers are switched off")
        }
        "integrations" => {
            switch_off(value, "the integrations are not valid JSON", &["enabled"], "integrations are switched off")
        }
        k if KNOWN_JSON_SETTINGS.contains(&k) || k.starts_with("ui:") => SettingVerdict::Keep,
        _ => SettingVerdict::Drop("a setting this release does not know"),
    }
}

fn check_segment(
    records: &[AuditRecord],
    checkpoints: &[(i64, i64, String)],
    project: Option<&str>,
    what: &str,
) -> Result<(), String> {
    if let Err(e) = audit::verify(records) {
        return Err(format!("{what}: the audit chain does not verify: {e}"));
    }
    for (seq, _, body) in checkpoints {
        let cp: Checkpoint =
            serde_json::from_str(body).map_err(|_| format!("{what}: the checkpoint at record {seq} is unreadable"))?;
        checkpoint::check(&cp, records, None, project).map_err(|e| format!("{what}: {e}"))?;
    }
    Ok(())
}

/// Checks what the file brought of the audit log: its chain and each checkpoint, and the segments it carried.
pub fn check_source_audit(a: &SourceAudit) -> Result<(), String> {
    check_segment(&a.records, &a.checkpoints, a.project_id.as_deref(), "the file's own log")?;
    for s in &a.carried {
        check_segment(
            &s.records,
            &s.checkpoints,
            s.original_project_id.as_deref(),
            &format!("imported segment {}", s.segment),
        )?;
    }
    Ok(())
}

/// Rebuilds `src` as a new project file at `dest` (see `pm_store::import`), with this release's rules for settings and
/// the audit chain check. On any error `dest` is not left behind.
pub fn import_project_file(src: &Path, dest: &Path, o: &ProjectImportOptions) -> Result<RebuildReport, ImportError> {
    let opts = RebuildOptions {
        limits: o.limits,
        new_project_id: &o.new_project_id,
        imported_by: &o.imported_by,
        source_sha256: &o.source_sha256,
        now_ms: pm_core::now_ms(),
        setting: &setting_rule,
        audit: &check_source_audit,
    };
    pm_store::rebuild_project(src, dest, &opts)
}

/// What the importer vouches for in the new project's own chain: the first record of a rebuilt project (`project_imported`).
pub fn imported_record_detail(report: &RebuildReport, by: &str, sha256: &str) -> Value {
    json!({
        "by": by,
        "source_sha256": sha256,
        "original_project_id": report.original_project_id,
        "source_schema": report.source_version,
        "exchanges": report.exchanges,
        "segment": report.segment,
        "segment_records": report.audit_records,
        "segment_head": report.audit_head,
        "carried_segments": report.carried_segments,
        "dropped_settings": report.dropped_settings.len(),
        "inert": report.inert,
    })
}

/// The state of one imported audit segment of an open project.
#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
pub struct ImportedSegmentStatus {
    pub segment: i64,
    pub records: i64,
    /// Hex of the segment's last record hash.
    pub head: String,
    pub original_project_id: Option<String>,
    pub source_sha256: String,
    /// `ok` (the chain, the checkpoints and the vouching record all check) or `failed`.
    pub status: String,
    pub problems: Vec<String>,
}

/// Checks every imported segment of `store`: the chain by its records' own versions (no key: another server's), the
/// signed checkpoints it carried, the stored count and head, and that `own` (this project's keyed chain, already
/// verified by the caller) holds a `project_imported` record that names the segment and its head.
pub fn verify_imported_segments(store: &Store, own: &[AuditRecord]) -> Vec<ImportedSegmentStatus> {
    let Ok(segments) = store.imported_segments() else { return Vec::new() };
    let vouched: Vec<Value> = own
        .iter()
        .filter(|r| r.action == "project_imported")
        .filter_map(|r| serde_json::from_str::<Value>(&r.detail).ok())
        .collect();
    segments
        .into_iter()
        .map(|s| {
            let mut problems = Vec::new();
            let records = store.imported_audit_records(s.segment).unwrap_or_default();
            let checkpoints = store.imported_audit_checkpoints(s.segment).unwrap_or_default();
            if let Err(e) = check_segment(&records, &checkpoints, s.original_project_id.as_deref(), "the segment") {
                problems.push(e);
            }
            if records.len() as i64 != s.records {
                problems.push(format!("the segment holds {} records, {} were imported", records.len(), s.records));
            }
            let head = records.last().map(|r| audit::hex(&r.hash)).unwrap_or_default();
            if head != s.head {
                problems.push("the segment's head is not the one recorded when it was imported".into());
            }
            // The record in the project's own keyed chain that names this segment is what makes it more than a file
            // someone left beside the log. A segment a file carried is named by the import that brought it as well:
            // the newest `project_imported` record lists the segments it carried.
            let named = vouched.iter().any(|d| {
                let this = d.get("segment").and_then(Value::as_i64) == Some(s.segment)
                    && d.get("segment_head").and_then(Value::as_str) == Some(s.head.as_str());
                let carried = d
                    .get("carried_segments")
                    .and_then(Value::as_array)
                    .is_some_and(|l| l.iter().any(|x| x.as_i64() == Some(s.segment)));
                this || carried
            });
            if !named {
                problems.push("no record in the project's own chain vouches for this segment".into());
            }
            ImportedSegmentStatus {
                segment: s.segment,
                records: s.records,
                head: s.head,
                original_project_id: s.original_project_id,
                source_sha256: s.source_sha256,
                status: if problems.is_empty() { "ok" } else { "failed" }.into(),
                problems,
            }
        })
        .collect()
}
