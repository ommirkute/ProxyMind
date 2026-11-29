//! Test identities: capture from history, check, log in again, list.

use pm_identity::{ANONYMOUS, Identity};
use pm_policy::{Actor, Tier};
use pm_store::IdentityRow;
use serde::Serialize;
use serde_json::json;

use crate::access::{Denial, Perm};
use crate::replay::parse_url_endpoint;
use crate::{Authorization, Result, Service, ServiceError, now_ms};

/// What anyone (including agents) may see about an identity: names, never values.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct IdentityInfo {
    pub name: String,
    pub role: String,
    pub status: String,
    pub cookies: Vec<String>,
    pub headers: Vec<String>,
    pub has_health_check: bool,
    pub has_login: bool,
    /// Whether a learned logged-out signature is set.
    pub logged_out: bool,
    /// Steps in the login recipe.
    pub login_steps: usize,
    pub created_by: String,
    /// The hosts these credentials may be sent to: each also covers its subdomains. A send as this identity toward
    /// any other host is refused (threat model F-18). Empty means nowhere, until a person adds hosts. Agents read
    /// this; only people change it.
    pub hosts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct IdentityCheck {
    pub name: String,
    /// ok, logged_out, or unknown (no health check configured)
    pub status: String,
    pub notes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exchange_id: Option<i64>,
}

fn info(row: &IdentityRow) -> IdentityInfo {
    let ident: Identity = serde_json::from_str(&row.data).unwrap_or_else(|_| Identity::anonymous());
    IdentityInfo {
        name: row.name.clone(),
        role: row.role.clone(),
        status: row.status.clone(),
        cookies: ident.auth.cookies.iter().map(|(k, _)| k.clone()).collect(),
        headers: ident.auth.headers.iter().map(|(k, _)| k.clone()).collect(),
        has_health_check: ident.health.is_some(),
        has_login: ident.login.is_some(),
        logged_out: ident.logged_out.is_some(),
        login_steps: ident.login.as_ref().map_or(0, |l| l.steps.len()),
        created_by: row.created_by.clone(),
        hosts: row.hosts.clone().unwrap_or_default(),
    }
}

/// The host of a `scheme://host[:port]` string, if it has one.
pub(crate) fn host_of_url(url: &str) -> Option<String> {
    parse_url_endpoint(url).ok().map(|e| e.host)
}

/// Adds `more` to `hosts` (normalized, without duplicates).
pub(crate) fn add_hosts(hosts: &mut Vec<String>, more: impl IntoIterator<Item = String>) {
    for h in more {
        if let Ok(h) = pm_identity::normalize_host(&h)
            && !hosts.contains(&h)
        {
            hosts.push(h);
        }
    }
}

/// The hosts a person's own definition names: where its health check and login recipe go.
pub(crate) fn hosts_named_by(ident: &Identity) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(h) = &ident.health {
        add_hosts(&mut out, host_of_url(&h.url));
    }
    if let Some(l) = &ident.login {
        add_hosts(&mut out, l.steps.iter().filter_map(|st| host_of_url(&st.url)));
    }
    out
}

impl Service {
    pub(crate) fn load_identity(&self, name: &str) -> Result<Identity> {
        if name == ANONYMOUS {
            return Ok(Identity::anonymous());
        }
        let mut row = self
            .store
            .read(|db| db.get_identity(name))?
            .ok_or_else(|| ServiceError::NotFound(format!("identity {name}")))?;
        if row.hosts.is_none() {
            self.backfill_identity_hosts()?;
            row = self
                .store
                .read(|db| db.get_identity(name))?
                .ok_or_else(|| ServiceError::NotFound(format!("identity {name}")))?;
        }
        let mut ident: Identity = serde_json::from_str(&row.data)
            .map_err(|e| ServiceError::Invalid(format!("identity {name} is corrupt: {e}")))?;
        // The column is the one place the hosts live; the JSON never carries them.
        ident.hosts = row.hosts.unwrap_or_default();
        Ok(ident)
    }

    /// Saves an identity with its hosts (normalized; the JSON `data` carries none, the column is the one place).
    pub(crate) fn save_identity(&self, ident: &Identity, created_by: &str, status: &str) -> Result<()> {
        let hosts = pm_identity::normalize_hosts(&ident.hosts).map_err(ServiceError::Invalid)?;
        let mut stored = ident.clone();
        stored.hosts.clear();
        let row = IdentityRow {
            name: ident.name.clone(),
            role: ident.role.clone(),
            data: serde_json::to_string(&stored).map_err(|e| ServiceError::Invalid(e.to_string()))?,
            created_by: created_by.into(),
            status: status.into(),
            updated_ms: now_ms(),
            hosts: Some(hosts),
        };
        self.store.write(|db| db.upsert_identity(&row))?;
        Ok(())
    }

    pub fn identity_list(&self) -> Result<Vec<IdentityInfo>> {
        let mut rows = self.store.read(|db| db.list_identities())?;
        if rows.iter().any(|r| r.hosts.is_none()) {
            self.backfill_identity_hosts()?;
            rows = self.store.read(|db| db.list_identities())?;
        }
        Ok(rows.iter().map(info).collect())
    }

    /// Identities saved before they had hosts get them once, from what the project knows about where their
    /// credentials came from: the exchange they were captured from (the audit log keeps its id), the host of their
    /// health check and of their login recipe. One that matches none of these applies nowhere until a person adds a
    /// host. Never widens anything: a saved identity used to work toward every in-scope host, and this keeps only
    /// the hosts it was set up for. Audited.
    pub(crate) fn backfill_identity_hosts(&self) -> Result<()> {
        let rows: Vec<IdentityRow> =
            self.store.read(|db| db.list_identities())?.into_iter().filter(|r| r.hosts.is_none()).collect();
        if rows.is_empty() {
            return Ok(());
        }
        let records = self.store.read(|db| db.audit_records())?;
        let mut filled = serde_json::Map::new();
        for row in rows {
            let ident: Identity = serde_json::from_str(&row.data).unwrap_or_default();
            let mut hosts = Vec::new();
            // The newest capture of this identity names the exchange its credentials were taken from.
            let captured = records.iter().rev().filter(|r| r.action == "identity_capture").find_map(|r| {
                let d: serde_json::Value = serde_json::from_str(&r.detail).ok()?;
                (d.get("name")?.as_str()? == row.name).then(|| d.get("from_exchange")?.as_i64()).flatten()
            });
            if let Some(id) = captured
                && let Some(ex) = self.store.read(|db| db.get_exchange(id))?
            {
                add_hosts(&mut hosts, [ex.summary.host]);
            }
            add_hosts(&mut hosts, hosts_named_by(&ident));
            let did = self.store.write(|db| db.fill_identity_hosts(&row.name, &hosts))?;
            if did {
                filled.insert(row.name.clone(), json!(hosts));
            }
        }
        if !filled.is_empty() {
            self.audit_system("identity_hosts_backfill", json!({ "identities": filled }))?;
        }
        Ok(())
    }

    /// F-18, the one decision: may `ident`'s credentials be put into a request to `host`? An identity that holds
    /// none (anonymous, or not logged in yet) carries nothing and may go anywhere. A refusal is audited and is an
    /// error, never an approval: only a person changes an identity's hosts.
    pub(crate) fn check_identity_host(&self, actor: &Actor, ident: &Identity, host: &str) -> Result<()> {
        if ident.covers(host) {
            return Ok(());
        }
        // Best effort: a failure to write the record must not turn the refusal into something else.
        let _ = self.audit(
            &actor.id(),
            "identity_host_refused",
            json!({ "identity": ident.name, "host": host, "hosts": ident.hosts }),
            "deny",
        );
        let allowed = if ident.hosts.is_empty() {
            "it has no hosts yet".to_string()
        } else {
            format!("it applies to {}", ident.hosts.join(", "))
        };
        Err(ServiceError::Invalid(format!(
            "identity {} is not applied to {host}: {allowed}. Its credentials were captured for those hosts only; a \
             person can add {host} to the identity's hosts if it belongs to the same app",
            ident.name
        )))
    }

    /// [`Service::check_identity_host`] by name, for the gate (before an approval is asked for something that would
    /// be refused). An unknown name is left to the code that sends, which reports it.
    pub(crate) fn check_identity_host_named(&self, actor: &Actor, name: &str, host: &str) -> Result<()> {
        match self.load_identity(name) {
            Ok(ident) => self.check_identity_host(actor, &ident, host),
            Err(ServiceError::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Puts `ident`'s credentials into `wire` (a request to `host`): the one place identity credentials enter a
    /// request, after F-18's host check. Every send path calls this and never `pm_identity::apply` itself (a source
    /// test in `tests/identity_hosts.rs` keeps it so).
    pub(crate) fn apply_identity(&self, actor: &Actor, ident: &Identity, host: &str, wire: &[u8]) -> Result<Vec<u8>> {
        self.check_identity_host(actor, ident, host)?;
        Ok(pm_identity::apply(wire, &ident.auth))
    }

    /// Creates or replaces an identity from a full definition. Humans only,
    /// because it handles real credentials.
    pub fn identity_set(&self, actor: &Actor, mut ident: Identity) -> Result<IdentityInfo> {
        self.require_actor(actor, Perm::IdentitiesWrite)?;
        if !pm_identity::valid_name(&ident.name) || ident.name == ANONYMOUS {
            return Err(ServiceError::Invalid(format!("bad identity name {:?}", ident.name)));
        }
        // The hosts the person wrote; with none given, those the definition itself names (its health check and
        // login recipe) plus what the identity already had, so editing credentials never drops hosts. An identity
        // that names no host applies nowhere until hosts are added.
        ident.hosts = pm_identity::normalize_hosts(&ident.hosts).map_err(ServiceError::Invalid)?;
        if ident.hosts.is_empty() {
            if let Ok(old) = self.load_identity(&ident.name) {
                ident.hosts = old.hosts;
            }
            let named = hosts_named_by(&ident);
            add_hosts(&mut ident.hosts, named);
        }
        self.save_identity(&ident, &actor.id(), "unknown")?;
        self.audit(
            &actor.id(),
            "identity_set",
            json!({ "name": ident.name, "role": ident.role, "hosts": ident.hosts }),
            "allow",
        )?;
        Ok(info(
            &self
                .store
                .read(|db| db.get_identity(&ident.name))?
                .ok_or_else(|| ServiceError::NotFound(ident.name.clone()))?,
        ))
    }

    /// Creates an identity from the credentials in a recorded request (its
    /// cookies and auth headers). Agents may do this: they never see the values.
    pub fn identity_capture(&self, actor: &Actor, name: &str, role: &str, exchange_id: i64) -> Result<IdentityInfo> {
        self.require_actor(actor, Perm::IdentitiesCapture)?;
        if !pm_identity::valid_name(name) || name == ANONYMOUS {
            return Err(ServiceError::Invalid(format!("bad identity name {name:?}")));
        }
        let ex = self
            .store
            .read(|db| db.get_exchange(exchange_id))?
            .ok_or_else(|| ServiceError::NotFound(format!("exchange {exchange_id}")))?;
        let auth = pm_identity::auth_from_request(&ex.request);
        if auth.is_empty() {
            return Err(ServiceError::Invalid(format!("exchange {exchange_id} carries no cookies or auth headers")));
        }
        // Keep an existing health check / login recipe if re-capturing.
        let (health, login, created_by, old_hosts) = match self.load_identity(name) {
            Ok(old) => {
                (old.health, old.login, self.store.read(|db| db.get_identity(name))?.map(|r| r.created_by), old.hosts)
            }
            Err(_) => (None, None, None, Vec::new()),
        };
        // F-18: the credentials were seen on this exchange's host, so that host (and its subdomains) is where they
        // apply. Capturing again on a host the identity already covers keeps what a person added (the same app,
        // new tokens); capturing on another host starts over with that host alone, so credentials from one site
        // are never carried to a site an older capture allowed.
        let capture_host = pm_identity::normalize_host(&ex.summary.host).map_err(ServiceError::Invalid)?;
        let hosts = if old_hosts.iter().any(|h| pm_identity::host_matches(h, &capture_host)) {
            old_hosts
        } else {
            vec![capture_host]
        };
        let ident = Identity { name: name.into(), role: role.into(), auth, health, login, logged_out: None, hosts };
        let created_by = created_by.unwrap_or_else(|| actor.id());
        self.save_identity(&ident, &created_by, "unknown")?;
        self.audit(
            &actor.id(),
            "identity_capture",
            json!({ "name": name, "role": role, "from_exchange": exchange_id, "hosts": ident.hosts }),
            "allow",
        )?;
        Ok(info(&self.store.read(|db| db.get_identity(name))?.ok_or_else(|| ServiceError::NotFound(name.into()))?))
    }

    fn exchange_url_and_raw(&self, exchange_id: i64) -> Result<(String, String, String)> {
        let ex = self
            .store
            .read(|db| db.get_exchange(exchange_id))?
            .ok_or_else(|| ServiceError::NotFound(format!("exchange {exchange_id}")))?;
        let s = &ex.summary;
        let url = pm_core::url(&s.scheme, &s.host, s.port, "");
        Ok((url, String::from_utf8_lossy(&ex.request).into_owned(), s.method.clone()))
    }

    /// Uses a recorded GET (e.g. /api/me) as the identity's health check.
    pub fn identity_set_health_from(
        &self,
        actor: &Actor,
        name: &str,
        exchange_id: i64,
        expect_contains: Option<String>,
        expect_status: Option<u16>,
    ) -> Result<IdentityInfo> {
        self.require_actor(actor, Perm::IdentitiesCapture)?;
        let (url, raw, method) = self.exchange_url_and_raw(exchange_id)?;
        if Tier::for_http_method(&method) != Tier::ActiveSafe {
            return Err(ServiceError::Invalid("health checks must use GET, HEAD or OPTIONS".into()));
        }
        let mut ident = self.load_identity(name)?;
        // The health check is sent with the credentials, so its host must be one they may go to.
        if let Some(host) = host_of_url(&url)
            && !ident.hosts.iter().any(|h| pm_identity::host_matches(h, &host))
        {
            return Err(ServiceError::Invalid(format!(
                "{host} is not one of identity {name}'s hosts ({}): a person adds it first",
                if ident.hosts.is_empty() { "none yet".to_string() } else { ident.hosts.join(", ") }
            )));
        }
        ident.health = Some(pm_identity::HealthCheck { url, request: raw, expect_status, expect_contains });
        let created_by =
            self.store.read(|db| db.get_identity(name))?.map(|r| r.created_by).unwrap_or_else(|| actor.id());
        self.save_identity(&ident, &created_by, "unknown")?;
        self.audit(&actor.id(), "identity_set_health", json!({ "name": name, "from_exchange": exchange_id }), "allow")?;
        Ok(info(&self.store.read(|db| db.get_identity(name))?.ok_or_else(|| ServiceError::NotFound(name.into()))?))
    }

    /// Uses a recorded login request as the identity's login recipe. Humans
    /// only: the request contains the password.
    pub fn identity_set_login_from(
        &self,
        actor: &Actor,
        name: &str,
        exchange_id: i64,
        token_json_pointer: Option<String>,
    ) -> Result<IdentityInfo> {
        self.require_actor_with(
            actor,
            Perm::IdentitiesWrite,
            Denial::message("only humans can set login recipes (they contain passwords)"),
        )?;
        let (url, raw, _) = self.exchange_url_and_raw(exchange_id)?;
        let mut ident = self.load_identity(name)?;
        // A person sets the recipe, and the session it gives is for the site it logs in to.
        add_hosts(&mut ident.hosts, host_of_url(&url));
        ident.login = Some(pm_identity::LoginRecipe {
            steps: vec![pm_identity::LoginStep {
                url,
                request: raw,
                token_json_pointer,
                token_header: None,
                token_prefix: None,
                ..Default::default()
            }],
        });
        self.save_identity(&ident, &actor.id(), "unknown")?;
        self.audit(&actor.id(), "identity_set_login", json!({ "name": name, "from_exchange": exchange_id }), "allow")?;
        Ok(info(&self.store.read(|db| db.get_identity(name))?.ok_or_else(|| ServiceError::NotFound(name.into()))?))
    }

    /// Replaces the hosts an identity's credentials may be sent to (threat model F-18). People only: an agent can
    /// read the list and use the identity toward these hosts, never widen it. Each entry covers itself and its
    /// subdomains; an empty list stops the identity being applied anywhere. Audited with the old and new lists.
    pub fn identity_hosts_set(&self, actor: &Actor, name: &str, hosts: &[String]) -> Result<IdentityInfo> {
        self.require_actor_with(
            actor,
            Perm::IdentitiesWrite,
            Denial::message("only humans can change which hosts an identity's credentials are sent to"),
        )?;
        if name == ANONYMOUS {
            return Err(ServiceError::Invalid("the anonymous identity has no credentials and no hosts".into()));
        }
        let hosts = pm_identity::normalize_hosts(hosts).map_err(ServiceError::Invalid)?;
        let old = self.load_identity(name)?; // also fills in hosts an older project never had
        let changed = self.store.write(|db| db.set_identity_hosts(name, &hosts))?;
        if !changed {
            return Err(ServiceError::NotFound(format!("identity {name}")));
        }
        self.audit(
            &actor.id(),
            "identity_hosts_set",
            json!({ "name": name, "before": old.hosts, "after": hosts }),
            "allow",
        )?;
        Ok(info(&self.store.read(|db| db.get_identity(name))?.ok_or_else(|| ServiceError::NotFound(name.into()))?))
    }

    pub fn identity_delete(&self, actor: &Actor, name: &str) -> Result<bool> {
        self.require_actor_with(actor, Perm::IdentitiesWrite, Denial::message("only humans can delete identities"))?;
        let deleted = self.store.write(|db| db.delete_identity(name))?;
        self.audit(&actor.id(), "identity_delete", json!({ "name": name }), if deleted { "allow" } else { "noop" })?;
        Ok(deleted)
    }

    /// Runs the identity's login recipe. Each step is checked by the policy
    /// gate as the human who set the identity up (they provided the
    /// credentials and the recipe), so agents don't need approval to keep a
    /// session alive. Returns what was learned.
    pub async fn identity_login(&self, name: &str) -> Result<Vec<String>> {
        let mut ident = self.load_identity(name)?;
        let recipe = ident.login.clone().ok_or_else(|| ServiceError::Invalid(format!("{name} has no login recipe")))?;
        let created_by = self.store.read(|db| db.get_identity(name))?.map(|r| r.created_by).unwrap_or_default();
        // A CI run logs in as the CI actor, never as the person who saved the identity in a project file.
        let owner = match self.run_guard.lock().login_actor.clone() {
            Some(a) => a,
            None => Actor::parse(&created_by).map_err(|e| ServiceError::Invalid(e.to_string()))?,
        };
        let mut learned = Vec::new();
        // What this run has learned: cookies set by its steps (sent on to
        // later steps) and values read from responses.
        let mut run = pm_identity::AuthMaterial::default();
        let mut vars = std::collections::HashMap::new();
        for (i, step) in recipe.steps.iter().enumerate() {
            let raw = crate::session::substitute(&step.request, &vars);
            let out = self.outgoing(&owner, parse_url_endpoint(&step.url)?, raw.as_bytes(), true)?;
            match self.gate_send(&owner, "identity_login", &out, None, true, None)? {
                Authorization::Allowed { .. } => {}
                other => return Err(ServiceError::Invalid(format!("login step {} not allowed: {other:?}", i + 1))),
            }
            let wire = crate::session::set_cookies(
                &self.redactor_of(&owner).unredact_for(&out.raw, &out.endpoint.host),
                &run.cookies,
            );
            let sent = self.transmit(&owner, &out, wire, None, true, "login").await?;
            let resp = sent.response.ok_or_else(|| {
                ServiceError::Invalid(format!("login step {} failed: {}", i + 1, sent.error.unwrap_or_default()))
            })?;
            learned.extend(step.absorb(&mut run, &resp));
            for x in &step.extract {
                // Target content: a line break would let it add to the next request.
                match x.find(&resp).filter(|v| crate::session::header_safe(v)) {
                    Some(v) => {
                        vars.insert(x.name.clone(), v);
                    }
                    None => learned.push(format!("step {}: {} not found", i + 1, x.name)),
                }
            }
        }
        for step in &recipe.steps {
            for (h, template) in &step.set_headers {
                let value = crate::session::substitute(template, &vars);
                if value.contains("{{") {
                    continue; // a value the run didn't find: keep the old one
                }
                run.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(h));
                run.headers.push((h.clone(), value));
                learned.push(format!("{h} header"));
            }
        }
        for (k, v) in run.cookies {
            ident.auth.cookies.retain(|(n, _)| n != &k);
            ident.auth.cookies.push((k, v));
        }
        for (h, v) in run.headers {
            ident.auth.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(&h));
            ident.auth.headers.push((h, v));
        }
        self.save_identity(&ident, &created_by, "unknown")?;
        Ok(learned)
    }

    /// Checks whether an identity's session works, logging in again if it
    /// doesn't and a recipe exists.
    pub async fn identity_check(&self, actor: &Actor, name: &str) -> Result<IdentityCheck> {
        self.require_actor(actor, Perm::SendTraffic)?;
        let ident = self.load_identity(name)?;
        let Some(health) = ident.health.clone() else {
            return Ok(IdentityCheck {
                name: name.into(),
                status: "unknown".into(),
                notes: vec!["no health check configured".into()],
                exchange_id: None,
            });
        };
        let out = self.outgoing(actor, parse_url_endpoint(&health.url)?, health.request.as_bytes(), true)?;
        if Tier::for_http_method(&out.method) != Tier::ActiveSafe {
            return Err(ServiceError::Invalid("health checks must use GET, HEAD or OPTIONS".into()));
        }
        match self.gate_send(actor, "identity_check", &out, Some(name), true, None)? {
            Authorization::Allowed { .. } => {}
            other => return Err(ServiceError::Invalid(format!("health check not allowed: {other:?}"))),
        }
        let mut notes = Vec::new();
        let mut sent = self.send_now(actor, &out, Some(&ident), true, "health").await?;
        let mut ok = sent.response.as_deref().is_some_and(|r| health.passes(r));
        if !ok && ident.login.is_some() {
            notes.push("health check failed; logging in again".into());
            match self.identity_login(name).await {
                Ok(l) => {
                    notes.push(format!("login ok ({})", l.join(", ")));
                    let fresh = self.load_identity(name)?;
                    sent = self.send_now(actor, &out, Some(&fresh), true, "health").await?;
                    ok = sent.response.as_deref().is_some_and(|r| health.passes(r));
                }
                Err(e) => notes.push(format!("login failed: {e}")),
            }
        }
        let status = if ok { "ok" } else { "logged_out" };
        let row = self.store.read(|db| db.get_identity(name))?;
        if let Some(mut row) = row {
            row.status = status.into();
            row.updated_ms = now_ms();
            self.store.write(|db| db.upsert_identity(&row))?;
        }
        Ok(IdentityCheck { name: name.into(), status: status.into(), notes, exchange_id: Some(sent.exchange_id) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pm_identity::AuthMaterial;
    use pm_policy::{Policy, Roe};
    use pm_replay::Endpoint;

    /// The send point refuses on its own, without the gate's early check: a scan, a crawl or a proof asks the gate
    /// once for a batch and then sends many requests, each through `send_now` (F-18).
    #[tokio::test]
    async fn the_send_point_refuses_a_host_outside_the_identitys_hosts_without_the_gate() {
        let roe = "version: 1\nscope:\n  include: [\"http://other.test:9/\", \"http://app.test:9/\"]\n";
        let s =
            Service::new(pm_store::Store::open_in_memory().unwrap(), Policy::new(Roe::parse(roe).unwrap())).unwrap();
        let agent = Actor::parse("agent:test").unwrap();
        let alice = Identity {
            name: "alice".into(),
            auth: AuthMaterial { cookies: vec![("session".into(), "A".into())], headers: vec![] },
            hosts: vec!["app.test".into()],
            ..Default::default()
        };
        let raw = b"GET / HTTP/1.1\r\nHost: other.test\r\n\r\n";
        let out = s.outgoing(&agent, Endpoint::new("http", "other.test", 9), raw, true).unwrap();
        let err = match s.send_now(&agent, &out, Some(&alice), true, "scan").await {
            Ok(_) => panic!("the send must be refused"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("identity alice is not applied to other.test"), "{err}");
        // Nothing was recorded, and the refusal is in the audit log.
        assert!(s.store.read(|db| db.list_exchanges(10, None)).unwrap().is_empty());
        assert!(s.audit_list(10).unwrap().iter().any(|r| r.action == "identity_host_refused" && r.decision == "deny"));
        // An identity that carries no credentials has nothing to leak.
        let bare = Identity { auth: AuthMaterial::default(), ..alice.clone() };
        assert!(s.apply_identity(&agent, &bare, "other.test", raw).is_ok());
        assert!(s.apply_identity(&agent, &Identity::anonymous(), "other.test", raw).is_ok());
        assert!(s.apply_identity(&agent, &alice, "api.app.test", raw).unwrap().starts_with(b"GET / HTTP/1.1"));
    }
}
