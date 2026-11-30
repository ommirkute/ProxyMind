//! Match-and-replace rules, stored in the project and applied by the proxy.

use std::sync::Arc;

use pm_policy::{Actor, Target};
use pm_proxy::Rewriter;
use pm_proxy::rewrite::{self, Rule};
use pm_store::Store;
use serde_json::json;

use crate::access::Perm;
use crate::{Result, Service, ServiceError};

/// Project setting that holds the rules as JSON.
pub const RULES_SETTING: &str = "match_replace_rules";

/// Reads the saved rules (none if never set).
pub fn load_rules(store: &Store) -> Result<Vec<Rule>> {
    match store.get_setting(RULES_SETTING)? {
        Some(text) => serde_json::from_str(&text)
            .map_err(|e| ServiceError::Invalid(format!("saved match-and-replace rules are unreadable: {e}"))),
        None => Ok(vec![]),
    }
}

/// Loads the saved rules into `r` if they differ from what it has.
/// Returns true when the rules changed.
pub fn sync_rules(store: &Store, r: &Rewriter) -> Result<bool> {
    let rules = load_rules(store)?;
    if rules == r.rules() {
        return Ok(false);
    }
    r.set_rules(rules).map_err(ServiceError::Invalid)?;
    Ok(true)
}

/// Like [`sync_rules`], but a project that is not trusted in this installation gets no rules (safe mode).
pub(crate) fn sync_rules_gated(store: &Store, r: &Rewriter, gate: &crate::TrustGate) -> Result<bool> {
    if gate.is_trusted(store) {
        return sync_rules(store, r);
    }
    if r.rules().is_empty() {
        return Ok(false);
    }
    r.set_rules(vec![]).map_err(ServiceError::Invalid)?;
    Ok(true)
}

/// Hides what the rules that change a **request** hold (`match` and `replace`: they inject or swap tokens, cookies and
/// passwords), for the audit record and for a project export without secrets. With `disable`, such a rule is also
/// switched off, so a hidden text is never applied to traffic. Rules for responses cannot carry a credential into a
/// request and are left alone. Returns how many rules were hidden.
pub(crate) fn hide_request_values(rules: &mut [Rule], disable: bool) -> usize {
    use pm_proxy::rewrite::Part;
    let mut n = 0;
    for r in rules {
        let request = matches!(r.part, Part::RequestFirstLine | Part::RequestHeader | Part::RequestBody);
        if request && !(r.pattern.is_empty() && r.replace.is_empty()) {
            for t in [&mut r.pattern, &mut r.replace] {
                if !t.is_empty() {
                    *t = "[hidden]".into();
                }
            }
            if disable {
                r.enabled = false;
            }
            n += 1;
        }
    }
    n
}

impl Service {
    /// Connects the proxy's rewriter: in-scope-only rules use this
    /// project's rules of engagement, and saved rules are loaded now.
    pub fn attach_rewriter(&self, r: Arc<Rewriter>) -> Result<()> {
        let policy = self.policy.clone();
        r.set_scope(Arc::new(move |scheme, host, port, path| {
            Target::from_parts(scheme, host, port, path).is_ok_and(|t| policy.scope_check(&t).is_ok())
        }));
        self.store.read(|db| sync_rules_gated(db, &r, &self.trust))?;
        let _ = self.rewriter.set(r);
        Ok(())
    }

    /// Ready-made response-modification rules to add (nothing changes until added).
    pub fn match_replace_presets(&self) -> Vec<pm_proxy::presets::Preset> {
        pm_proxy::presets::presets()
    }

    pub fn match_replace_rules(&self) -> Result<Vec<Rule>> {
        self.store.read(load_rules)
    }

    /// Replaces the rules. Humans only: rules change every request the
    /// browser sends, which is not an agent's call to make.
    pub fn set_match_replace_rules(&self, actor: &Actor, rules: Vec<Rule>) -> Result<Vec<Rule>> {
        self.require_actor(actor, Perm::RulesWrite)?;
        rewrite::validate(&rules).map_err(ServiceError::Invalid)?;
        let text = serde_json::to_string(&rules).map_err(|e| ServiceError::Invalid(e.to_string()))?;
        let was_trusted = self.trust_before();
        self.store.write(|db| db.set_setting(RULES_SETTING, &text))?;
        // The chain is never rewritten and travels with every export: a rule that adds a credential is audited with
        // its text hidden.
        let mut shown = rules.clone();
        hide_request_values(&mut shown, false);
        self.audit(&actor.id(), "match_replace_rules", json!({ "rules": shown }), "allow")?;
        // Applies at once when the project is trusted (it was, and a person just edited it); in safe mode the
        // proxy keeps running without the file's rules.
        self.trust_after(actor, was_trusted);
        Ok(rules)
    }
}
