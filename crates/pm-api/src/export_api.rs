//! Whole-file export, seal and unseal of a project (ADR-0023 step 5). Project scope, owner, **a person** (a token is
//! refused before the route is reached), and a fresh sign-in; nothing here reaches a project that is not the one in
//! the URL.
//!
//! * `POST /project/export` (`ProjectExport`): a consistent copy of the project file, streamed as a download and
//!   deleted afterwards. Without `secrets` the identity credentials, session macros, upstream proxy passwords and
//!   workflow secrets are scrubbed (`pm_service::scrub_secrets`); recorded traffic is not changed (ADR-0002). With
//!   `secrets: true` the file is whole, and it takes a **second sign-in**: the first request records that it was asked
//!   for and answers `403 second_sign_in_required`; the person signs in again (a new session) and repeats it within
//!   fifteen minutes, while that sign-in is no older than five (`ServerMode::second_sign_in`). With `passphrase` the file
//!   is sealed (`pm-vault`: Argon2id, ChaCha20-Poly1305), a `.pmlock` that opens only with it. The export is recorded in
//!   the project's chain and the security log, distinctly for secrets, and the response carries the chain's signed
//!   checkpoint (`X-ProxyMind-Checkpoint`, base64 of its JSON) so the receiver can check the log up to that record.
//! * `POST /project/seal` (`ProjectSeal`): seals the project at rest (it is archived first); `POST /project/unseal`
//!   brings it back, as `archived`. Both work on a project the host does not have open (`ProjectRef`).
//!
//! **The passphrase** arrives in the request body over TLS, goes into a [`Passphrase`] (no `Debug` text, bytes
//! overwritten on drop, a deserializer whose errors never name the value), is held while Argon2id runs inside a hashing
//! slot of the accounts' cap, and is nowhere else: not in the audit record (only `sealed: true`), the security log, a
//! log line or an error.

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use pm_service::ServiceError;
use pm_service::access::Perm;
use schemars::JsonSchema;
use serde::Deserialize;
use tokio::io::AsyncReadExt;

use crate::AppState;
use crate::auth_api::{AuthError, AuthResult, reply, server, signed_in};
use crate::host::{Passphrase, SealError};
use crate::lifecycle_api::{failed, host, owner, project_view};
use crate::project::{ProjectCtx, ProjectRef};
use crate::server_mode::{SecondSignIn, ServerMode};

/// Header with the signed checkpoint of the project's audit chain (base64 of its JSON).
pub const CHECKPOINT_HEADER: &str = "x-proxymind-checkpoint";

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectExportBody {
    /// Keep the credentials (identities, session macros, upstream proxy passwords, workflow secrets) in the file. Needs a
    /// second sign-in: the first request answers `403 second_sign_in_required`; sign in again and repeat it. Recorded
    /// traffic is never changed, so a cookie in a captured request is in the file either way.
    #[serde(default)]
    pub secrets: bool,
    /// Seal the file under this passphrase (at least 12 characters; Argon2id and ChaCha20-Poly1305): the download is a
    /// `.pmlock`. Sent in the body over TLS, held for the key derivation, never stored or logged.
    #[serde(default)]
    pub passphrase: Option<Passphrase>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectSealBody {
    /// The passphrase to seal the project's file under (at least 12 characters). Nothing stores it: lose it and the
    /// project cannot be opened again.
    pub passphrase: Passphrase,
    /// Must be `true`: sealing archives the project for everyone (its schedules stop, nothing opens it) and removes its
    /// backups, which are plaintext copies.
    pub confirm: bool,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectUnsealBody {
    /// The passphrase the project was sealed with.
    pub passphrase: Passphrase,
}

fn weak() -> AuthError {
    AuthError::new(StatusCode::BAD_REQUEST, "weak_passphrase", "the passphrase must be at least 12 characters")
}

fn second_sign_in_required() -> AuthError {
    AuthError::new(
        StatusCode::FORBIDDEN,
        "second_sign_in_required",
        "exporting with secrets needs a second sign-in: sign in again (a new sign-in, after this request) and repeat it \
         within fifteen minutes",
    )
}

fn service_error(e: ServiceError) -> AuthError {
    match e {
        ServiceError::Forbidden(m) => AuthError::new(StatusCode::FORBIDDEN, "forbidden", m),
        ServiceError::StorageFull => AuthError::new(StatusCode::INSUFFICIENT_STORAGE, "storage_quota", e.to_string()),
        ServiceError::Invalid(m) => AuthError::new(StatusCode::BAD_REQUEST, "invalid_input", m),
        other => {
            tracing::error!("project export failed: {other}");
            AuthError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "the export could not be made")
        }
    }
}

fn seal_error(e: SealError) -> AuthError {
    match e {
        SealError::NotFound => crate::lifecycle_api::not_found(),
        SealError::State(m) => AuthError::new(StatusCode::CONFLICT, "project_state", m),
        SealError::Busy => AuthError::new(
            StatusCode::CONFLICT,
            "operation_in_progress",
            "an export, seal or unseal of this project is running: try again when it is done",
        ),
        SealError::Throttled => {
            pm_accounts::AccountError::Throttled { retry_after: std::time::Duration::from_secs(30) }.into()
        }
        SealError::Weak => weak(),
        SealError::Wrong => AuthError::new(
            StatusCode::BAD_REQUEST,
            "wrong_passphrase",
            "wrong passphrase, or the sealed file was changed or cut short",
        ),
        SealError::Failed(why) => {
            tracing::error!("sealing or unsealing a project failed: {why}");
            AuthError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "the project could not be sealed or unsealed")
        }
    }
}

/// A file name for the download: the project's name reduced to letters, digits, `-` and `_`, and the date.
fn download_name(project: &str, ext: &str) -> String {
    let mut slug: String =
        project.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '-' }).collect();
    slug = slug.trim_matches('-').chars().take(40).collect();
    if slug.is_empty() {
        slug = "project".into();
    }
    let day: String = crate::lifecycle::stamp(pm_core::now_ms()).chars().take(8).collect();
    format!("{slug}-{day}.{ext}")
}

/// A file that is deleted when the response that streams it is finished or abandoned.
struct Cleanup(std::path::PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        pm_service::remove_with_companions(&self.0);
    }
}

async fn stream_file(path: std::path::PathBuf) -> Result<Body, std::io::Error> {
    let file = tokio::fs::File::open(&path).await?;
    let cleanup = Cleanup(path);
    let stream = futures_util::stream::unfold((file, cleanup, false), |(mut f, c, done)| async move {
        if done {
            return None;
        }
        let mut buf = vec![0u8; 64 * 1024];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<Bytes, std::io::Error>(Bytes::from(buf)), (f, c, false)))
            }
            Err(e) => Some((Err(e), (f, c, true))),
        }
    });
    Ok(Body::from_stream(stream))
}

/// Seals `src` into `dest` (a `.pmlock`) and removes `src`. Blocking: Argon2id and a pass over the file.
fn seal_copy(
    src: &std::path::Path,
    dest: &std::path::Path,
    passphrase: &Passphrase,
    cost: pm_vault::Cost,
) -> Result<(), crate::lifecycle::SealFailure> {
    use crate::lifecycle::SealFailure;
    let io = |e: std::io::Error| SealFailure::Other(e.to_string());
    let sealed = (|| {
        let mut input = std::io::BufReader::new(std::fs::File::open(src).map_err(io)?);
        let mut output = std::io::BufWriter::new(pm_service::pm_store::create_private(dest).map_err(io)?);
        pm_vault::seal(&mut input, &mut output, passphrase.expose(), cost)?;
        output.into_inner().map_err(|e| SealFailure::Other(e.to_string()))?.sync_all().map_err(io)
    })();
    pm_service::remove_with_companions(src);
    if sealed.is_err() {
        let _ = std::fs::remove_file(dest);
    }
    sealed
}

fn sha256_hex(path: &std::path::Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut f = std::fs::File::open(path)?;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    Ok(ctx.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

async fn note(sm: &std::sync::Arc<ServerMode>, user: &str, project: &str, kind: &'static str, detail: String) {
    let (user, project) = (user.to_string(), project.to_string());
    if let Ok(Err(e)) = sm.run(move |a| a.note_project_export(&user, &project, kind, &detail)).await {
        tracing::warn!("the security log has no {kind} record: {e}");
    }
}

/// `POST /project/export`: the whole project file as a download. See the module documentation.
pub(crate) async fn project_export(
    State(st): State<AppState>,
    me: crate::server_mode::Me,
    p: ProjectCtx,
    Json(body): Json<ProjectExportBody>,
) -> AuthResult {
    let sm = server(&st)?;
    let host = host(&st)?.clone();
    let acting = owner(&sm, &me, &p.id, Perm::ProjectExport)?;
    let c = signed_in(&me)?;
    let sealed = body.passphrase.is_some();
    if body.passphrase.as_ref().is_some_and(|x| !x.is_strong_enough()) {
        return Err(weak());
    }
    if body.secrets {
        match sm.second_sign_in(&c.user.id, &p.id, &c.session) {
            SecondSignIn::Granted => {}
            SecondSignIn::Armed => {
                note(&sm, &acting, &p.id, "project_export_secrets_armed", "waiting for a second sign-in".into()).await;
                return Err(second_sign_in_required());
            }
            SecondSignIn::Waiting => return Err(second_sign_in_required()),
        }
    }
    let Some(_op) = host.begin_op(&p.id) else {
        return Err(seal_error(SealError::Busy));
    };
    // Room for the copy, the scrubbed copy and the sealed one, above the server's free-space watermark.
    let size = p.service.catalogue_stats().2;
    let copies = if body.secrets { 1 } else { 2 } + u64::from(sealed);
    if !host.has_room_for(size.saturating_mul(copies)).await {
        return Err(AuthError::new(
            StatusCode::INSUFFICIENT_STORAGE,
            "disk_low",
            "the server's disk has too little room for an export of this project: free some or ask an administrator",
        ));
    }
    let (svc, actor, dir) = (p.service.clone(), me.actor.clone(), host.exports_dir());
    let opts = pm_service::ProjectExportOptions { secrets: body.secrets, sealed };
    let made = tokio::task::spawn_blocking(move || svc.project_export(&actor, opts, &dir))
        .await
        .map_err(|_| failed("the export could not be made"))?
        .map_err(service_error)?;
    let mut path = made.path.clone();
    if let Some(pass) = body.passphrase {
        let (src, dest) = (made.path.clone(), std::path::PathBuf::from(format!("{}.pmlock", made.path.display())));
        let (acc, cost) = (sm.accounts.clone(), host.vault_cost());
        let d2 = dest.clone();
        let result = tokio::task::spawn_blocking(move || acc.with_hash_slot(|| seal_copy(&src, &d2, &pass, cost)))
            .await
            .map_err(|_| failed("the export could not be sealed"))?;
        match result {
            Err(e) => {
                pm_service::remove_with_companions(&made.path);
                return Err(e.into());
            }
            Ok(Err(f)) => return Err(seal_error(f.into())),
            Ok(Ok(())) => {}
        }
        path = dest;
    }
    let bytes = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let digest = {
        let p2 = path.clone();
        tokio::task::spawn_blocking(move || sha256_hex(&p2)).await.ok().and_then(Result::ok).unwrap_or_default()
    };
    let kind = if body.secrets { "project_exported_with_secrets" } else { "project_exported" };
    note(
        &sm,
        &acting,
        &p.id,
        kind,
        format!(
            "bytes={bytes} sealed={sealed} chain_records={} sha256={}",
            made.checkpoint.seq,
            &digest[..16.min(digest.len())]
        ),
    )
    .await;
    let stream = stream_file(path.clone()).await.map_err(|e| {
        tracing::error!("the export file cannot be read: {e}");
        pm_service::remove_with_companions(&path);
        failed("the export could not be read back")
    })?;
    let ext = if sealed { "pmlock" } else { "pmproj" };
    let mut resp = Response::new(stream);
    let h = resp.headers_mut();
    let set = |h: &mut axum::http::HeaderMap, name: &'static str, v: String| {
        if let Ok(v) = HeaderValue::from_str(&v) {
            h.insert(header::HeaderName::from_static(name), v);
        }
    };
    set(
        h,
        "content-type",
        if sealed { "application/vnd.proxymind.project-sealed" } else { "application/vnd.proxymind.project" }.into(),
    );
    set(h, "content-length", bytes.to_string());
    set(h, "content-disposition", format!("attachment; filename=\"{}\"", download_name(&p.name, ext)));
    set(h, "cache-control", "no-store".into());
    set(h, "x-proxymind-project", p.id.to_string());
    set(h, "x-proxymind-export-secrets", body.secrets.to_string());
    set(h, "x-proxymind-export-sealed", sealed.to_string());
    set(h, "x-proxymind-export-sha256", digest);
    if let Ok(json) = serde_json::to_vec(&made.checkpoint) {
        set(h, CHECKPOINT_HEADER, pm_core::base64(&json));
    }
    Ok(resp)
}

/// `POST /project/seal`: seals the project at rest (its owner, fresh sign-in): it is archived, its file becomes a
/// `.pmlock`, its plaintext and backups go.
pub(crate) async fn project_seal(
    State(st): State<AppState>,
    me: crate::server_mode::Me,
    p: ProjectRef,
    Json(body): Json<ProjectSealBody>,
) -> AuthResult {
    let sm = server(&st)?;
    let acting = owner(&sm, &me, &p.id, Perm::ProjectSeal)?;
    if !body.confirm {
        return Err(failed(
            "sealing needs `confirm: true`: it archives the project for everyone and removes its backups",
        ));
    }
    if !body.passphrase.is_strong_enough() {
        return Err(weak());
    }
    let row = host(&st)?.seal(&acting, &p.id, body.passphrase).await.map_err(seal_error)?;
    let role = signed_in(&me)?.role.unwrap_or(pm_accounts::Role::Owner);
    Ok(reply(StatusCode::OK, &project_view(row, role, false), &[]))
}

/// `POST /project/unseal`: opens a sealed project again, as `archived` (its owner, fresh sign-in).
pub(crate) async fn project_unseal(
    State(st): State<AppState>,
    me: crate::server_mode::Me,
    p: ProjectRef,
    Json(body): Json<ProjectUnsealBody>,
) -> AuthResult {
    let sm = server(&st)?;
    let acting = owner(&sm, &me, &p.id, Perm::ProjectSeal)?;
    let row = host(&st)?.unseal(&acting, &p.id, body.passphrase).await.map_err(seal_error)?;
    let role = signed_in(&me)?.role.unwrap_or(pm_accounts::Role::Owner);
    Ok(reply(StatusCode::OK, &project_view(row, role, false), &[]))
}
