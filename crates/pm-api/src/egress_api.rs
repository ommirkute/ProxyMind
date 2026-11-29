//! The egress floor's server settings (ADR-0023, threat model F-23): `GET` and `PUT /api/v1/auth/settings/egress`.
//!
//! A project owner controls the rules of engagement, and the rules decide where the server's senders may connect, so
//! the server holds a floor under every project: loopback, link-local and cloud metadata addresses, the server's own
//! addresses, and whatever the administrator lists (see `pm_policy::floor`). The built-in part cannot be changed.
//! What an administrator sets here is stored in `server.db` (`server_settings`, key `egress`):
//!
//! * `deny`: more networks to refuse (the management network, say; RFC 1918 is allowed unless listed);
//! * `upstream_allow`: the upstream proxy hosts a project may name (none by default);
//! * `integrations_allow_private`: whether an integration's "allow private destinations" setting takes effect.
//!
//! Reading needs a server administrator; changing needs one with a **fresh** sign-in, and is audited. `proxymind serve`
//! also takes `--egress-deny` and `--egress-upstream-allow`, which add to what is saved and show as `command_line`.

use std::net::{IpAddr, SocketAddr};

use axum::extract::State;
use axum::http::StatusCode;
use pm_service::pm_policy::{Floor, FloorConfig};
use serde::Serialize;

use crate::AppState;
use crate::auth_api::{AuthError, AuthResult, fresh, reply, server, signed_in};
use crate::server_mode::{Me, ServerMode};

/// What the server knows for the floor beside the saved settings: where it listens, the names it is reached by, and
/// what the command line added.
#[derive(Debug, Clone, Default)]
pub struct EgressRuntime {
    pub listen: Vec<SocketAddr>,
    /// Host names to resolve for the server's own addresses (the public origin's host, the machine's host name).
    pub names: Vec<String>,
    pub command_line: FloorConfig,
    /// `serve --egress-allow`: addresses exempted from the floor (loopback and the server's own only).
    pub exceptions: Vec<String>,
}

/// The saved settings, or none (an empty config). A saved text that no longer parses stops the server: the floor
/// fails closed.
pub fn load_saved(accounts: &pm_accounts::Accounts) -> Result<FloorConfig, String> {
    match accounts.egress_settings().map_err(|e| e.to_string())? {
        Some(text) => serde_json::from_str::<FloorConfig>(&text)
            .map_err(|e| format!("the saved egress settings are unreadable: {e}"))
            .and_then(|c| c.normalized().map_err(|e| format!("the saved egress settings are unreadable: {e}"))),
        None => Ok(FloorConfig::default()),
    }
}

/// Saved settings and command line together: the lists add up.
pub fn merged(saved: &FloorConfig, command_line: &FloorConfig) -> FloorConfig {
    FloorConfig {
        deny: saved.deny.iter().chain(&command_line.deny).cloned().collect(),
        upstream_allow: saved.upstream_allow.iter().chain(&command_line.upstream_allow).cloned().collect(),
        integrations_allow_private: saved.integrations_allow_private,
    }
}

/// Builds the floor from the saved settings and the command line and the server's own addresses.
pub async fn build_floor(saved: &FloorConfig, rt: &EgressRuntime) -> Result<Floor, String> {
    let own: Vec<IpAddr> = pm_service::own_addresses(&rt.listen, &rt.names).await;
    Floor::hosted(&merged(saved, &rt.command_line), own)?.with_exceptions(&rt.exceptions)
}

/// Sets the floor of a server's service from what is saved and what the command line gave. Call it before the
/// service's runtime starts, so nothing connects before it holds. Returns the floor.
pub async fn start(
    accounts: &pm_accounts::Accounts,
    service: &pm_service::Service,
    rt: &EgressRuntime,
) -> Result<Floor, String> {
    let floor = build_floor(&load_saved(accounts)?, rt).await?;
    service.set_egress_floor(floor.clone());
    Ok(floor)
}

/// The same for a host with a catalogue: builds the floor and sets it for every project opened from now on (and the
/// server's own senders). Call it before any project opens.
pub async fn start_host(
    accounts: &pm_accounts::Accounts,
    host: &crate::host::ProjectHost,
    rt: &EgressRuntime,
) -> Result<Floor, String> {
    let floor = build_floor(&load_saved(accounts)?, rt).await?;
    host.set_floor(floor.clone());
    Ok(floor)
}

#[derive(Serialize, schemars::JsonSchema)]
pub(crate) struct EgressView {
    /// What an administrator saved here.
    pub settings: FloorConfig,
    /// What `proxymind serve` was started with (`--egress-deny`, `--egress-upstream-allow`): added to the saved lists,
    /// changed only by restarting.
    pub command_line: FloorConfig,
    /// Every network refused now: the built-in ones, the saved and the command line's.
    pub networks: Vec<String>,
    /// The server's own addresses the floor refuses (a snapshot taken when the settings were last applied).
    pub own_addresses: Vec<String>,
}

fn view(saved: FloorConfig, sm: &ServerMode, floor: &Floor) -> EgressView {
    EgressView {
        settings: saved,
        command_line: sm.egress.command_line.clone(),
        networks: floor.networks(),
        own_addresses: floor.own_addresses().iter().map(ToString::to_string).collect(),
    }
}

fn host(st: &AppState) -> Result<&std::sync::Arc<crate::host::ProjectHost>, AuthError> {
    st.host.as_ref().ok_or_else(|| AuthError::new(StatusCode::NOT_FOUND, "not_server_mode", "not a project server"))
}

fn admin(me: &Me) -> Result<&crate::server_mode::AuthContext, AuthError> {
    let c = signed_in(me)?;
    if c.user.server_admin {
        Ok(c)
    } else {
        Err(AuthError::new(StatusCode::FORBIDDEN, "server_admin_required", "only a server administrator may do this"))
    }
}

/// The saved settings and what they add up to.
pub(crate) async fn egress_get(State(st): State<AppState>, me: Me) -> AuthResult {
    let sm = server(&st)?;
    admin(&me)?;
    let saved = sm
        .run(load_saved)
        .await?
        .map_err(|e| AuthError::new(StatusCode::INTERNAL_SERVER_ERROR, "egress_unreadable", &e))?;
    let floor = host(&st)?.floor();
    Ok(reply(StatusCode::OK, &view(saved, &sm, &floor), &[]))
}

/// Replaces the saved settings (a server administrator with a fresh sign-in; audited) and applies them at once to
/// every sender of the project.
pub(crate) async fn egress_set(
    State(st): State<AppState>,
    me: Me,
    axum::Json(body): axum::Json<FloorConfig>,
) -> AuthResult {
    let sm = server(&st)?;
    let c = admin(&me)?;
    fresh(&sm, c)?;
    let config = body.normalized().map_err(|e| AuthError::new(StatusCode::BAD_REQUEST, "bad_egress_settings", &e))?;
    // Build before saving: a setting that cannot become a floor is refused, not stored.
    let floor = build_floor(&config, &sm.egress)
        .await
        .map_err(|e| AuthError::new(StatusCode::BAD_REQUEST, "bad_egress_settings", &e))?;
    let acting = c.user.id.clone();
    let json = serde_json::to_string(&config)
        .map_err(|e| AuthError::new(StatusCode::INTERNAL_SERVER_ERROR, "egress_unreadable", e.to_string()))?;
    let summary = format!(
        "deny {} network(s), allow {} upstream proxy host(s), integrations may use private addresses: {}",
        config.deny.len(),
        config.upstream_allow.len(),
        config.integrations_allow_private
    );
    sm.run(move |a| a.set_egress_settings(&acting, &json, &summary)).await??;
    host(&st)?.set_floor(floor.clone());
    Ok(reply(StatusCode::OK, &view(config, &sm, &floor), &[]))
}
