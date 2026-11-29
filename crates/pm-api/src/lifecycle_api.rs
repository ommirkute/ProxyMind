//! The project lifecycle API (ADR-0023 step 4).
//!
//! **Server scope** (no project in the path; the handler decides, `route_perms` says `Open`):
//! * `POST /projects`: create a project and name its first owner. A server administrator (`project_creation = admins`).
//! * `GET /admin/projects`: every project's id, name, state, size, last activity and owners: metadata a server cannot be
//!   run without, never content or counters.
//! * `POST /admin/projects/{id}/suspend`, `.../unsuspend`, `PUT .../quota`: a server administrator's acts (a fresh
//!   sign-in). An administrator cannot read, export or delete a project through the API.
//!
//! **Project scope** (`/projects/{project_id}/project...`, also unprefixed for the default project): the owner's, a
//! person (never a token), with a fresh sign-in, audited in the project's own chain and the security log:
//! * `PATCH /project` rename, `POST /project/archive`, `POST /project/unarchive`, `DELETE /project` (the name typed to
//!   confirm). Unarchive and delete work on a project the host does not have open ([`ProjectRef`]).
//!
//! A project that is not active answers the uniform `404 project_not_found` on every other route, whoever asks.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use pm_accounts::{AccountError, AdminProject, Project, Role};
use pm_service::access::Perm;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::auth_api::{AuthError, AuthResult, fresh, reply, server, signed_in};
use crate::host::{ProjectHost, create_managed_with};
use crate::project::{ProjectCtx, ProjectRef, ProjectView, role_name};
use crate::server_mode::{AuthContext, Me, ServerMode};

/// What an administrator sees of a project: metadata, never content.
#[derive(Serialize, JsonSchema)]
pub(crate) struct AdminProjectView {
    pub id: String,
    pub name: String,
    /// `active`, `archived`, `suspended`, `deleting` or `deleted` (in the trash).
    pub state: String,
    /// Bytes the project's file takes (cached when it was last open).
    pub size_bytes: i64,
    /// The project's storage quota in bytes.
    pub max_bytes: i64,
    /// 0 under 90% of the quota, 1 at or over 90%, 2 at the quota (recording and writes stopped).
    pub quota_level: i64,
    pub last_activity: Option<i64>,
    pub created_at: i64,
    pub last_backup_at: Option<i64>,
    /// The usernames of the project's active owners.
    pub owners: Vec<String>,
    /// The project the legacy `/api/v1/<route>` form answers for.
    pub default: bool,
}

fn admin_view(a: AdminProject, default: Option<&str>) -> AdminProjectView {
    let p = a.project;
    AdminProjectView {
        default: default == Some(p.id.as_str()),
        id: p.id,
        name: p.name,
        state: p.state,
        size_bytes: p.size_bytes,
        max_bytes: p.max_bytes,
        quota_level: p.quota_level,
        last_activity: p.last_activity,
        created_at: p.created_at,
        last_backup_at: p.last_backup_at,
        owners: a.owners,
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectCreateBody {
    /// The project's display name (1 to 120 characters).
    pub name: String,
    /// The username of the project's first owner; an administrator who leaves it out owns the project themselves.
    pub owner: Option<String>,
    /// The rules of engagement (YAML) the project starts with. Required: a project without them has no scope, and
    /// nothing may be sent. It needs at least one `include`.
    pub roe: String,
    /// The project's storage quota in bytes; the server's default (10 GiB) when left out.
    pub max_bytes: Option<i64>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectRenameBody {
    pub name: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectArchiveBody {
    /// Must be `true`: archiving stops the project's schedules and closes it for everyone until it is unarchived.
    pub confirm: bool,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectDeleteBody {
    /// The project's name, typed to confirm.
    pub confirm_name: String,
}

#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct ProjectSuspendBody {
    /// Why (it goes into the security log and the project's chain).
    pub reason: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectQuotaBody {
    /// The new storage quota in bytes (more than zero).
    pub max_bytes: i64,
}

pub(crate) fn host(st: &AppState) -> Result<&std::sync::Arc<ProjectHost>, AuthError> {
    st.host.as_ref().ok_or_else(|| AuthError::new(StatusCode::NOT_FOUND, "not_server_mode", "not a project server"))
}

pub(crate) fn not_found() -> AuthError {
    AuthError::new(StatusCode::NOT_FOUND, "project_not_found", "project not found")
}

pub(crate) fn admin(me: &Me) -> Result<&AuthContext, AuthError> {
    let c = signed_in(me)?;
    if c.user.server_admin {
        Ok(c)
    } else {
        Err(AuthError::new(StatusCode::FORBIDDEN, "server_admin_required", Perm::ProjectsCreate.spec().denial))
    }
}

/// What a lifecycle act on a project needs of the caller: a person signed in (never a token), who is an owner of the
/// project, with a recent sign-in. `perm` is the access-table entry the role is checked against.
pub(crate) fn owner(sm: &ServerMode, me: &Me, id: &str, perm: Perm) -> Result<String, AuthError> {
    let c = signed_in(me)?;
    let role = c.memberships.iter().find(|m| m.project_id == id).map(|m| m.role);
    if role.is_none() {
        return Err(not_found());
    }
    if !me.principal().allows(perm) || role != Some(Role::Owner) {
        return Err(AuthError::new(StatusCode::FORBIDDEN, "forbidden", perm.spec().denial));
    }
    fresh(sm, c)?;
    Ok(c.user.id.clone())
}

pub(crate) fn failed(e: impl std::fmt::Display) -> AuthError {
    AuthError::new(StatusCode::BAD_REQUEST, "invalid_input", e.to_string())
}

/// An account error from the lifecycle functions: a refusal of state is `409`, the rest as the accounts API says.
fn account_error(e: AccountError) -> AuthError {
    match e {
        AccountError::InvalidArgument(m) if m.contains("state") || m.contains("being deleted") => {
            AuthError::new(StatusCode::CONFLICT, "project_state", m)
        }
        other => other.into(),
    }
}

pub(crate) fn project_view(p: Project, role: Role, default: bool) -> ProjectView {
    ProjectView {
        role: role_name(crate::server_mode::access_role(role)),
        default,
        id: p.id,
        name: p.name,
        state: p.state,
        size_bytes: p.size_bytes,
        exchange_count: p.exchange_count,
        last_activity: p.last_activity,
        max_bytes: p.max_bytes,
    }
}

// ---- server scope ----------------------------------------------------------------------------------------------

/// `POST /projects`: creates a project (a server administrator).
pub(crate) async fn projects_create(
    State(st): State<AppState>,
    me: Me,
    Json(body): Json<ProjectCreateBody>,
) -> AuthResult {
    let sm = server(&st)?;
    let c = admin(&me)?;
    let host = host(&st)?.clone();
    let limits = host.limits().clone();
    let acting = c.user.id.clone();
    let accounts = sm.accounts.clone();
    let home = host.lifecycle().server_home.clone();
    // The server refuses to make projects when it is full: a catalogue limit and the disk watermark.
    let count = sm.run(|a| a.count_projects()).await??;
    if count >= limits.max_projects {
        return Err(AuthError::new(
            StatusCode::CONFLICT,
            "project_limit",
            format!("this server holds {count} projects, the most it allows (`max_projects`)"),
        ));
    }
    if host.disk_low().await {
        return Err(AuthError::new(
            StatusCode::INSUFFICIENT_STORAGE,
            "disk_low",
            "the server's disk is below its free-space watermark: it makes no new projects until room is made",
        ));
    }
    let owner_name = body.owner.clone();
    let owner_id = {
        let me_id = acting.clone();
        sm.run(move |a| -> Result<String, AccountError> {
            match owner_name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
                None => Ok(me_id),
                Some(n) => {
                    let u = a.get_user_by_username(&n.to_lowercase())?.ok_or(AccountError::NoSuchUser)?;
                    if u.status != pm_accounts::UserStatus::Active {
                        return Err(AccountError::InvalidArgument("the first owner's account is disabled"));
                    }
                    Ok(u.id)
                }
            }
        })
        .await??
    };
    let max_bytes = body.max_bytes.or(Some(limits.default_max_bytes)).filter(|n| *n > 0);
    let (name, roe) = (body.name.clone(), body.roe.clone());
    let made = tokio::task::spawn_blocking(move || {
        create_managed_with(&accounts, &home, &acting, &name, &owner_id, &roe, max_bytes)
    })
    .await
    .map_err(|_| failed("the project could not be created"))?
    .map_err(failed)?;
    let default = sm.run(|a| a.default_project()).await?.ok().flatten();
    let view = sm
        .run(move |a| a.admin_projects())
        .await??
        .into_iter()
        .find(|v| v.project.id == made.id)
        .map(|v| admin_view(v, default.as_deref()))
        .ok_or_else(not_found)?;
    Ok(reply(StatusCode::CREATED, &view, &[]))
}

/// `GET /admin/projects`: the projects of the server with their sizes and owners (a server administrator).
pub(crate) async fn admin_projects(State(st): State<AppState>, me: Me) -> AuthResult {
    let sm = server(&st)?;
    admin(&me)?;
    let (list, default) = sm.run(|a| a.admin_projects().and_then(|l| a.default_project().map(|d| (l, d)))).await??;
    let views: Vec<AdminProjectView> = list.into_iter().map(|p| admin_view(p, default.as_deref())).collect();
    Ok(reply(StatusCode::OK, &views, &[]))
}

fn checked_id(id: &str) -> Result<(), AuthError> {
    if crate::project::valid_id(id) { Ok(()) } else { Err(not_found()) }
}

pub(crate) async fn admin_view_of(sm: &std::sync::Arc<ServerMode>, id: String) -> Result<AdminProjectView, AuthError> {
    let default = sm.run(|a| a.default_project()).await?.ok().flatten();
    sm.run(move |a| a.admin_projects())
        .await??
        .into_iter()
        .find(|v| v.project.id == id)
        .map(|v| admin_view(v, default.as_deref()))
        .ok_or_else(not_found)
}

/// `POST /admin/projects/{id}/suspend`: the host will not open the project (a server administrator, fresh sign-in).
pub(crate) async fn admin_project_suspend(
    State(st): State<AppState>,
    me: Me,
    Path(id): Path<String>,
    body: Option<Json<ProjectSuspendBody>>,
) -> AuthResult {
    let sm = server(&st)?;
    let c = admin(&me)?;
    fresh(&sm, c)?;
    checked_id(&id)?;
    let reason = body.and_then(|b| b.0.reason).unwrap_or_default();
    let acting = c.user.id.clone();
    if sm
        .run({
            let id = id.clone();
            move |a| a.get_project(&id)
        })
        .await??
        .is_none()
    {
        return Err(not_found());
    }
    host(&st)?.suspend(&acting, &id, &reason).await.map_err(failed)?;
    Ok(reply(StatusCode::OK, &admin_view_of(&sm, id).await?, &[]))
}

/// `POST /admin/projects/{id}/unsuspend` (a server administrator, fresh sign-in).
pub(crate) async fn admin_project_unsuspend(State(st): State<AppState>, me: Me, Path(id): Path<String>) -> AuthResult {
    let sm = server(&st)?;
    let c = admin(&me)?;
    fresh(&sm, c)?;
    checked_id(&id)?;
    let acting = c.user.id.clone();
    let wanted = id.clone();
    let row = sm.run(move |a| a.unsuspend_project(&acting, &wanted)).await?.map_err(account_error)?;
    // A project that comes back with schedules or triggers must be running: open it now, then let go.
    if row.resident {
        let _ = host(&st)?.get(&id).await;
    }
    Ok(reply(StatusCode::OK, &admin_view_of(&sm, id).await?, &[]))
}

/// `PUT /admin/projects/{id}/quota`: sets a project's storage quota (a server administrator, fresh sign-in).
pub(crate) async fn admin_project_quota(
    State(st): State<AppState>,
    me: Me,
    Path(id): Path<String>,
    Json(body): Json<ProjectQuotaBody>,
) -> AuthResult {
    let sm = server(&st)?;
    let c = admin(&me)?;
    fresh(&sm, c)?;
    checked_id(&id)?;
    let (acting, wanted) = (c.user.id.clone(), id.clone());
    sm.run(move |a| a.set_project_max_bytes(&acting, &wanted, body.max_bytes)).await?.map_err(account_error)?;
    // An open project takes the new limit now, not at the next maintenance pass.
    host(&st)?.check_storage().await;
    Ok(reply(StatusCode::OK, &admin_view_of(&sm, id).await?, &[]))
}

// ---- project scope ---------------------------------------------------------------------------------------------

/// `PATCH /project`: renames the project (its owner, fresh sign-in).
pub(crate) async fn project_rename(
    State(st): State<AppState>,
    me: Me,
    p: ProjectCtx,
    Json(body): Json<ProjectRenameBody>,
) -> AuthResult {
    let sm = server(&st)?;
    let acting = owner(&sm, &me, &p.id, Perm::ProjectArchive)?;
    let (id, name) = (p.id.to_string(), body.name);
    let row = sm.run(move |a| a.rename_project_by(&acting, &id, &name)).await?.map_err(account_error)?;
    host(&st)?.set_name(&row.id, &row.name);
    let role = signed_in(&me)?.role.unwrap_or(Role::Owner);
    Ok(reply(StatusCode::OK, &project_view(row, role, false), &[]))
}

/// `POST /project/archive`: archives the project (its owner, fresh sign-in): it closes, nothing opens it, its
/// schedules stop and its tokens and requests get the uniform 404 until it is unarchived.
pub(crate) async fn project_archive(
    State(st): State<AppState>,
    me: Me,
    p: ProjectCtx,
    Json(body): Json<ProjectArchiveBody>,
) -> AuthResult {
    let sm = server(&st)?;
    let acting = owner(&sm, &me, &p.id, Perm::ProjectArchive)?;
    if !body.confirm {
        return Err(failed("archiving needs `confirm: true`"));
    }
    let row = host(&st)?.archive(&acting, &p.id).await.map_err(failed)?;
    let role = signed_in(&me)?.role.unwrap_or(Role::Owner);
    Ok(reply(StatusCode::OK, &project_view(row, role, false), &[]))
}

/// `POST /project/unarchive`: makes an archived project active again (its owner, fresh sign-in). It works on a
/// project that is not open.
pub(crate) async fn project_unarchive(State(st): State<AppState>, me: Me, p: ProjectRef) -> AuthResult {
    let sm = server(&st)?;
    let acting = owner(&sm, &me, &p.id, Perm::ProjectArchive)?;
    let id = p.id.to_string();
    let row = sm.run(move |a| a.unarchive_project(&acting, &id)).await?.map_err(account_error)?;
    // Open it now: its schedules and triggers run again, and the chain is told. Busy or failed is not an error here.
    let _ = host(&st)?.get(&p.id).await;
    let role = signed_in(&me)?.role.unwrap_or(Role::Owner);
    Ok(reply(StatusCode::OK, &project_view(row, role, false), &[]))
}

/// `DELETE /project`: deletes the project (its owner, fresh sign-in, the name typed). It answers `202` at once with the
/// state `deleting`: the project closes, a last snapshot is taken, the deletion is recorded in the server's security
/// log with the chain's last head, and the directory moves to the trash, where it stays for `trash_days`. A crash
/// before the end is finished at the next start.
pub(crate) async fn project_delete(
    State(st): State<AppState>,
    me: Me,
    p: ProjectRef,
    Json(body): Json<ProjectDeleteBody>,
) -> AuthResult {
    let sm = server(&st)?;
    let acting = owner(&sm, &me, &p.id, Perm::ProjectDelete)?;
    let row = host(&st)?.delete(&acting, &p.id, Some(&body.confirm_name)).await.map_err(|e| {
        if e.contains("name") || e.contains("state") {
            AuthError::new(StatusCode::CONFLICT, "project_state", e)
        } else {
            failed(e)
        }
    })?;
    let role = signed_in(&me)?.role.unwrap_or(Role::Owner);
    Ok(reply(StatusCode::ACCEPTED, &project_view(row, role, false), &[]))
}

/// Whether a request to `(method, path)` is one of the lifecycle routes a token may not use (`path` is the unprefixed
/// route): a person acts on a project's life, never an agent, and the administrator's routes are for a session.
pub(crate) fn is_lifecycle_route(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        ("PATCH", "/api/v1/project")
            | ("DELETE", "/api/v1/project")
            | ("POST", "/api/v1/project/archive" | "/api/v1/project/unarchive")
            | ("POST", "/api/v1/project/export" | "/api/v1/project/seal" | "/api/v1/project/unseal")
            | ("POST", "/api/v1/projects")
    ) || path.strip_prefix("/api/v1/admin/projects").is_some_and(|r| r.is_empty() || r.starts_with('/'))
}
