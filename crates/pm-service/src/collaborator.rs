//! Collaborator: out-of-band payloads to paste anywhere by hand, and the
//! interactions they cause (HTTP requests and DNS lookups reaching the OAST
//! listener). Scanner and proof payloads use the same listener; these are
//! for manual testing.
//!
//! Payloads are recorded in the project with who made them, so the
//! interactions list can say which payload fired. Interactions come from
//! the network and are untrusted content.

use std::net::SocketAddr;
use std::sync::Arc;

use pm_core::now_ms;
use pm_policy::Actor;
use serde::Serialize;
use serde_json::{Value, json};

use crate::access::{Denial, Perm};
use crate::{Result, Service, ServiceError};

const MAX_PAYLOADS: u64 = 10_000;
/// Project setting: where the SMTP listener takes mail (`host:port`).
const SMTP_SETTING: &str = "oast_smtp";

/// An address that reaches the SMTP listener with `token`: a host in the
/// delegated DNS zone (mail servers find it by its A record), else the
/// listener's own address.
fn email_for(token: &str, dns_domain: Option<&str>, smtp: Option<&str>) -> Option<String> {
    match (dns_domain, smtp) {
        (Some(d), Some(_)) => Some(format!("pm@{token}.{d}")),
        (None, Some(addr)) => {
            let host = addr.rsplit_once(':').map_or(addr, |(h, _)| h);
            let host = if host.parse::<std::net::IpAddr>().is_ok() { format!("[{host}]") } else { host.to_string() };
            Some(format!("{token}@{host}"))
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct CollaboratorStatus {
    /// Where payloads call back (`oast_public_url`), if set.
    pub public_url: Option<String>,
    /// The DNS zone delegated to the OAST listener, if set.
    pub dns_domain: Option<String>,
    /// The address this process listens on, if it runs the listener.
    pub listening: Option<String>,
    /// Where the SMTP listener takes mail (host:port), if one runs.
    pub smtp: Option<String>,
    pub payloads: u64,
    pub interactions: u64,
    /// Out-of-band probes the scanner sent (a late callback still becomes a finding).
    pub probes: u64,
    /// Findings made from callbacks that came after the scan stopped waiting.
    pub late_findings: u64,
}

/// An out-of-band probe the scanner sent.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct CollaboratorProbe {
    pub token: String,
    pub check: String,
    pub url: String,
    pub point: String,
    pub created_ms: i64,
    /// The finding a late callback made, if one came.
    pub finding_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct CollaboratorPayload {
    pub token: String,
    pub note: String,
    pub created_ms: i64,
    pub actor: String,
    /// `<public url>/<token>` when a public URL is set.
    pub http_url: Option<String>,
    /// `<token>.<dns domain>` when a DNS zone is set.
    pub dns_name: Option<String>,
    /// An email address carrying the token, when an SMTP listener is set up.
    pub email: Option<String>,
    /// Interactions seen for this payload so far.
    pub interactions: u64,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct CollaboratorInteraction {
    pub id: i64,
    pub token: String,
    /// "http" or "dns".
    pub protocol: String,
    pub remote: String,
    pub method: String,
    pub path: String,
    pub ts_ms: i64,
    /// The request head (HTTP) or a description of the lookup (DNS).
    pub raw: String,
    /// The payload's note, when the token is one of ours, or the scanner
    /// probe that sent it (`scanner: ssrf_oob on … (query url)`).
    pub note: Option<String>,
    /// The finding a late callback made, when this token's probe has one.
    pub finding_id: Option<i64>,
}

fn s(row: &serde_json::Map<String, Value>, k: &str) -> String {
    row.get(k).and_then(Value::as_str).unwrap_or_default().to_string()
}

fn i(row: &serde_json::Map<String, Value>, k: &str) -> i64 {
    row.get(k).and_then(Value::as_i64).unwrap_or_default()
}

impl Service {
    fn oast_settings(&self) -> Result<(Option<String>, Option<String>)> {
        self.store.read(|st| -> Result<_> {
            Ok((st.get_setting(crate::proof::OAST_SETTING)?, st.get_setting(crate::proof::OAST_DNS_SETTING)?))
        })
    }

    fn smtp_setting(&self) -> Result<Option<String>> {
        Ok(self.store.read(|db| db.get_setting(SMTP_SETTING))?)
    }

    /// Records where an SMTP listener takes mail (`host:port`), for payload addresses.
    pub fn set_oast_smtp(&self, addr: &str) -> Result<()> {
        Ok(self.store.write(|db| db.set_setting(SMTP_SETTING, addr))?)
    }

    /// Starts the SMTP listener in this process (once). People only: it opens a port.
    pub async fn collaborator_smtp(self: &Arc<Self>, actor: &Actor, listen: SocketAddr) -> Result<CollaboratorStatus> {
        self.require_actor_with(
            actor,
            Perm::ListenersWrite,
            Denial::message("only people can start the SMTP listener (it opens a port)"),
        )?;
        self.refuse_hosted("starting the SMTP listener")?;
        if self.smtp_listening.get().is_some() {
            return Err(ServiceError::Invalid("the SMTP listener already runs in this process".into()));
        }
        let l = tokio::net::TcpListener::bind(listen)
            .await
            .map_err(|e| ServiceError::Invalid(format!("can't listen on {listen}: {e}")))?;
        let bound = l.local_addr().map_err(|e| ServiceError::Invalid(e.to_string()))?;
        let reach = match bound.ip() {
            std::net::IpAddr::V4(ip) if ip.is_unspecified() => SocketAddr::from(([127, 0, 0, 1], bound.port())),
            _ => bound,
        };
        self.set_oast_smtp(&reach.to_string())?;
        let _ = self.smtp_listening.set(bound);
        let me = self.clone();
        let host = self.oast_settings()?.1.unwrap_or_else(|| "proxymind-oast".into());
        tokio::spawn(pm_oast::smtp::serve(l, host, move |i| {
            if let Err(e) = me.record_oast(&i) {
                tracing::warn!("could not record a mail callback: {e}");
            }
        }));
        self.audit(&actor.id(), "collaborator_smtp", json!({ "listen": bound.to_string() }), "allow")?;
        self.collaborator_status()
    }

    pub fn collaborator_status(&self) -> Result<CollaboratorStatus> {
        let (public_url, dns_domain) = self.oast_settings()?;
        self.store.read(|st| -> Result<_> {
            Ok(CollaboratorStatus {
                public_url,
                dns_domain,
                listening: self.oast_listening.get().map(ToString::to_string),
                smtp: st.get_setting(SMTP_SETTING)?,
                payloads: st.count_rows("oast_payloads", None)?,
                interactions: st.count_rows("oast_interactions", None)?,
                probes: st.count_rows("oast_probes", None)?,
                late_findings: st
                    .rows("oast_probes", None, 10_000)?
                    .iter()
                    .filter(|r| r.get("finding_id").is_some_and(|v| !v.is_null()))
                    .count() as u64,
            })
        })
    }

    /// Starts the HTTP callback listener in this process (once). Targets
    /// must be able to reach `public_url` (default `http://<listen>`).
    /// People only: it opens a port.
    pub async fn collaborator_listen(
        self: &Arc<Self>,
        actor: &Actor,
        listen: SocketAddr,
        public_url: Option<String>,
    ) -> Result<CollaboratorStatus> {
        self.require_actor_with(
            actor,
            Perm::ListenersWrite,
            Denial::message("only people can start the callback listener (it opens a port)"),
        )?;
        self.refuse_hosted("starting the callback listener")?;
        if self.oast_listening.get().is_some() {
            return Err(ServiceError::Invalid("the callback listener already runs in this process".into()));
        }
        let l = tokio::net::TcpListener::bind(listen)
            .await
            .map_err(|e| ServiceError::Invalid(format!("can't listen on {listen}: {e}")))?;
        let bound = l.local_addr().map_err(|e| ServiceError::Invalid(e.to_string()))?;
        // Without a public URL, payloads point here; "all interfaces" isn't an
        // address a target can call, so loopback stands in (local labs).
        let reach = match bound.ip() {
            std::net::IpAddr::V4(ip) if ip.is_unspecified() => SocketAddr::from(([127, 0, 0, 1], bound.port())),
            std::net::IpAddr::V6(ip) if ip.is_unspecified() => {
                SocketAddr::from(([0u16, 0, 0, 0, 0, 0, 0, 1], bound.port()))
            }
            _ => bound,
        };
        let public = public_url.filter(|u| !u.trim().is_empty()).unwrap_or_else(|| format!("http://{reach}"));
        self.set_oast_public_url(public.trim())?;
        let _ = self.oast_listening.set(bound);
        let me = self.clone();
        tokio::spawn(pm_oast::serve(l, move |i| {
            if let Err(e) = me.record_oast(&i) {
                tracing::warn!("could not record a callback: {e}");
            }
        }));
        self.audit(
            &actor.id(),
            "collaborator_listen",
            json!({ "listen": bound.to_string(), "public_url": public }),
            "allow",
        )?;
        self.collaborator_status()
    }

    /// Hands out a new payload. It sends nothing.
    pub fn collaborator_payload(&self, actor: &Actor, note: &str) -> Result<CollaboratorPayload> {
        self.require_actor(actor, Perm::CollaboratorUse)?;
        let (public_url, dns_domain) = self.oast_settings()?;
        let smtp = self.smtp_setting()?;
        if public_url.is_none() && dns_domain.is_none() && smtp.is_none() {
            return Err(ServiceError::Invalid(
                "no callback listener is set up: start one on the Collaborator page, or run `proxymind oast-server`"
                    .into(),
            ));
        }
        if self.store.read(|db| db.count_rows("oast_payloads", None))? >= MAX_PAYLOADS {
            return Err(ServiceError::Invalid(format!("at most {MAX_PAYLOADS} payloads per project")));
        }
        let token = pm_oast::new_token();
        let note: String = note.chars().filter(|c| !c.is_control()).take(200).collect();
        let mut row = serde_json::Map::new();
        row.insert("token".into(), json!(token));
        row.insert("note".into(), json!(note));
        row.insert("actor".into(), json!(actor.id()));
        row.insert("created_ms".into(), json!(now_ms()));
        self.store.write(|db| db.insert_row("oast_payloads", &row))?;
        self.audit(&actor.id(), "collaborator_payload", json!({ "token": token, "note": note }), "allow")?;
        Ok(CollaboratorPayload {
            email: email_for(&token, dns_domain.as_deref(), smtp.as_deref()),
            http_url: public_url.map(|u| format!("{}/{token}", u.trim_end_matches('/'))),
            dns_name: dns_domain.map(|d| format!("{token}.{d}")),
            token,
            note,
            created_ms: now_ms(),
            actor: actor.id(),
            interactions: 0,
        })
    }

    /// Recent payloads, newest first, with how many interactions each had.
    pub fn collaborator_payloads(&self, limit: usize) -> Result<Vec<CollaboratorPayload>> {
        let (public_url, dns_domain) = self.oast_settings()?;
        let smtp = self.smtp_setting()?;
        self.store.read(|st| -> Result<_> {
            let rows = st.rows("oast_payloads", None, limit.clamp(1, 1000))?;
            rows.iter()
                .map(|r| {
                    let token = s(r, "token");
                    Ok(CollaboratorPayload {
                        email: email_for(&token, dns_domain.as_deref(), smtp.as_deref()),
                        http_url: public_url.as_ref().map(|u| format!("{}/{token}", u.trim_end_matches('/'))),
                        dns_name: dns_domain.as_ref().map(|d| format!("{token}.{d}")),
                        interactions: st.count_rows("oast_interactions", Some(("token", &json!(token))))?,
                        note: s(r, "note"),
                        actor: s(r, "actor"),
                        created_ms: i(r, "created_ms"),
                        token,
                    })
                })
                .collect()
        })
    }

    /// Interactions, newest first: for one token, or all of them.
    pub fn collaborator_interactions(&self, token: Option<&str>, limit: usize) -> Result<Vec<CollaboratorInteraction>> {
        self.store.read(|st| -> Result<_> {
            let filter = token.map(|t| json!(t.trim().to_ascii_lowercase()));
            let rows = st.rows("oast_interactions", filter.as_ref().map(|t| ("token", t)), limit.clamp(1, 1000))?;
            let mut notes = std::collections::HashMap::new();
            Ok(rows
                .iter()
                .map(|r| {
                    let token = s(r, "token");
                    let (note, finding_id) = notes
                        .entry(token.clone())
                        .or_insert_with(|| {
                            let payload = st
                                .rows("oast_payloads", Some(("token", &json!(token))), 1)
                                .ok()
                                .and_then(|v| v.first().map(|p| s(p, "note")));
                            let probe = st
                                .rows("oast_probes", Some(("token", &json!(token))), 1)
                                .ok()
                                .and_then(|v| v.into_iter().next());
                            let finding = probe.as_ref().and_then(|p| p.get("finding_id").and_then(Value::as_i64));
                            let described = probe.map(|p| {
                                format!("scanner: {} on {} ({})", s(&p, "check_name"), s(&p, "url"), s(&p, "point"))
                            });
                            (payload.or(described), finding)
                        })
                        .clone();
                    CollaboratorInteraction {
                        id: i(r, "id"),
                        protocol: s(r, "protocol"),
                        remote: s(r, "remote"),
                        method: s(r, "method"),
                        path: s(r, "path"),
                        ts_ms: i(r, "ts_ms"),
                        raw: s(r, "raw"),
                        note,
                        finding_id,
                        token,
                    }
                })
                .collect())
        })
    }

    /// Out-of-band probes the scanner sent, newest first.
    pub fn collaborator_probes(&self, limit: usize) -> Result<Vec<CollaboratorProbe>> {
        self.store.read(|st| -> Result<_> {
            Ok(st
                .rows("oast_probes", None, limit.clamp(1, 1000))?
                .iter()
                .map(|r| CollaboratorProbe {
                    token: s(r, "token"),
                    check: s(r, "check_name"),
                    url: s(r, "url"),
                    point: s(r, "point"),
                    created_ms: i(r, "created_ms"),
                    finding_id: r.get("finding_id").and_then(Value::as_i64),
                })
                .collect())
        })
    }
}
